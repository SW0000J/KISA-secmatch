"""판정 결과를 HTML 파일로 만든다."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from jinja2 import Environment, PackageLoader, StrictUndefined

from kisa_secmatch.batch import Checked, Failed, host_name, server_name
from kisa_secmatch.inventory import LinuxInfo
from kisa_secmatch.judge.package_versions import highest
from kisa_secmatch.judge.windows import msrc_product_name
from kisa_secmatch.models import Finding, Notice, Verdict
from kisa_secmatch.scan import Result
from kisa_secmatch.versions import parse

_KST = timezone(timedelta(hours=9), "KST")
_BRANCH_DEPTH = 2
# 이보다 오래된 설치 목록은 다시 수집하라고 알린다.
_STALE_DAYS = 7


@dataclass(frozen=True)
class Step:
    """업데이트할 버전과 그 버전으로 해결되는 취약점 수."""

    label: str
    version: str
    solved: int


@dataclass(frozen=True)
class Group:
    """제품 하나의 결과."""

    product: str
    installed: str
    steps: list[Step]
    findings: list[Finding]
    notices: list[Notice]

    @property
    def waiting(self) -> bool:
        """배포판의 수정 버전이 없어 업데이트할 수 없는 패키지인지 확인한다."""
        return bool(self.findings[0].packaging) and not self.steps

    @property
    def exploited(self) -> int:
        """실제 악용이 확인된 취약점 수."""
        return sum(finding.exploited for finding in self.findings)

    @property
    def cvss(self) -> float | None:
        """가장 높은 CVSS 점수."""
        return max((f.cvss for f in self.findings if f.cvss is not None), default=None)


def group(findings: Iterable[Finding], verdict: Verdict) -> list[Group]:
    """제품별로 묶고 먼저 볼 순서로 정렬한다."""
    items: dict[tuple[str, str], list[Finding]] = {}
    for finding in findings:
        if finding.verdict is verdict:
            items.setdefault((finding.product, finding.installed), []).append(finding)
    groups = []
    for (product, installed), members in items.items():
        members.sort(key=_priority)
        notices = list({n.id: n for member in members for n in member.notices}.values())
        groups.append(
            Group(
                product, installed, update_steps(installed, members), members, notices
            )
        )
    return sorted(groups, key=lambda item: _priority(item.findings[0]))


def _priority(finding: Finding) -> tuple[bool, bool, float, str]:
    """실제 악용, KISA 공지, CVSS 점수 순서로 앞에 둔다."""
    score = -(finding.cvss or 0.0)
    return (not finding.exploited, not finding.notices, score, finding.cve)


def update_steps(installed: str, findings: Sequence[Finding]) -> list[Step]:
    """같은 계열에서 올릴 버전과 전체를 해결하는 버전을 구한다.

    일부 취약점은 더 높은 계열에서만 수정된다. 가장 높은 버전만 보여 주면 아직
    배포되지 않은 버전을 권할 수 있어 두 단계로 나눈다.
    """
    packages = [finding for finding in findings if finding.packaging and finding.fix]
    if packages:
        needed = highest(packages[0].packaging, [finding.fix for finding in packages])
        complete = len(packages) == len(findings)
        label = "전체 해결" if complete else "일부 해결"
        return [Step(label, needed, len(packages))]
    fixes = [(version, f.fix) for f in findings if (version := parse(f.fix))]
    current = parse(installed)
    if not fixes or current is None:
        return []
    steps = []
    top, top_text = max(fixes, key=lambda item: item[0])
    branch = current.branch(_BRANCH_DEPTH)
    near = [item for item in fixes if item[0].branch(_BRANCH_DEPTH) == branch]
    if near and max(near, key=lambda item: item[0])[0] < top:
        version, text = max(near, key=lambda item: item[0])
        solved = sum(fix <= version for fix, _ in fixes)
        steps.append(Step("같은 계열", text, solved))
    steps.append(Step("전체 해결", top_text, len(fixes)))
    return steps


def safe_url(url: str) -> str:
    """외부 자료의 주소 중 http와 https만 링크로 쓴다."""
    try:
        return url if urlsplit(url).scheme in {"http", "https"} else ""
    except ValueError:
        return ""


@dataclass(frozen=True)
class Host:
    """여러 대를 점검한 결과 가운데 한 대."""

    anchor: str
    source: str
    name: str
    # 이름이 같은 서버가 있으면 파일 이름을 붙여 구분한다.
    label: str
    system: str
    result: Result
    affected: list[Group]
    waiting: list[Group]
    check: list[Group]
    collected: str
    stale: bool
    # 관제 노드에 올라온 결과면 수집 결과 안의 컴퓨터 이름. VM이 써 넣는 값이다.
    computer: str = ""
    notes: tuple[str, ...] = ()

    @property
    def exploited(self) -> int:
        """실제 악용이 확인된 취약점 수. 확인 필요인 것도 센다."""
        groups = [*self.affected, *self.waiting, *self.check]
        return sum(item.exploited for item in groups)


@dataclass(frozen=True)
class Shared:
    """여러 서버에서 업데이트해야 하는 제품."""

    product: str
    # 서버 결과의 위치, 서버 이름, 설치된 버전
    hosts: list[tuple[str, str, str]]
    exploited: bool


def render(result: Result, now: datetime) -> str:
    """결과 화면을 만든다."""
    collected = datetime.fromisoformat(result.inventory.collected_at)
    affected = group(result.findings, Verdict.AFFECTED)
    return (
        _environment()
        .get_template("report.html")
        .render(
            result=result,
            affected=[item for item in affected if not item.waiting],
            waiting=[item for item in affected if item.waiting],
            check=group(result.findings, Verdict.CHECK),
            created=_local(now),
            collected=_local(collected),
        )
    )


def render_many(
    checked: Sequence[Checked],
    failed: Sequence[Failed],
    now: datetime,
    pending: Sequence[Failed] = (),
) -> str:
    """여러 대의 결과를 한 화면에 모은다. 맨 위에 서버별 요약을 둔다."""
    names: dict[str, list[str]] = {}
    for item in checked:
        names.setdefault(server_name(item), []).append(item.source)
    hosts = [
        _host(number, item, now, unique=len(names[server_name(item)]) == 1)
        for number, item in enumerate(checked, 1)
    ]
    first = checked[0].result
    return (
        _environment()
        .get_template("servers.html")
        .render(
            hosts=hosts,
            failed=failed,
            pending=pending,
            duplicates=[
                (name, files) for name, files in names.items() if len(files) > 1
            ],
            shared=_shared(hosts),
            created=_local(now),
            days=first.days,
            notice_count=first.notice_count,
            domestic_count=first.domestic_count,
            stale_days=_STALE_DAYS,
        )
    )


def _host(number: int, item: Checked, now: datetime, *, unique: bool) -> Host:
    result = item.result
    host = server_name(item)
    system = result.inventory.system
    if isinstance(system, LinuxInfo):
        name = system.name or f"{system.id} {system.version}"
    else:
        name = f"{msrc_product_name(system) or system.product_name} {system.build}"
    collected = datetime.fromisoformat(result.inventory.collected_at)
    affected = group(result.findings, Verdict.AFFECTED)
    return Host(
        anchor=f"host-{number}",
        source=item.source,
        name=host,
        label=host if unique else f"{host} ({item.source})",
        system=name,
        result=result,
        affected=[entry for entry in affected if not entry.waiting],
        waiting=[entry for entry in affected if entry.waiting],
        check=group(result.findings, Verdict.CHECK),
        collected=_local(collected),
        stale=now - collected > timedelta(days=_STALE_DAYS),
        computer=host_name(result.inventory) if item.server else "",
        notes=item.notes,
    )


def _shared(hosts: Sequence[Host]) -> list[Shared]:
    """두 대 이상에서 업데이트해야 하는 제품을 많은 순서로 모은다.

    한 서버에 여러 버전이 있으면(Java 8과 17 등) 한 대로 센다.
    """
    found: dict[str, dict[str, tuple[str, list[str]]]] = {}
    exploited: set[str] = set()
    for host in hosts:
        for item in host.affected:
            servers = found.setdefault(item.product, {})
            servers.setdefault(host.anchor, (host.label, []))[1].append(item.installed)
            if item.exploited:
                exploited.add(item.product)
    shared = [
        Shared(
            product,
            [
                (anchor, label, ", ".join(versions))
                for anchor, (label, versions) in servers.items()
            ],
            product in exploited,
        )
        for product, servers in found.items()
        if len(servers) > 1
    ]
    return sorted(
        shared, key=lambda item: (not item.exploited, -len(item.hosts), item.product)
    )


def _environment() -> Environment:
    environment = Environment(
        loader=PackageLoader("kisa_secmatch"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.filters["safe_url"] = safe_url
    return environment


def _local(moment: datetime) -> str:
    return moment.astimezone(_KST).strftime("%Y-%m-%d %H:%M")
