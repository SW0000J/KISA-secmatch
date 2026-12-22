"""자료를 모아 설치 목록 전체를 판정한다."""

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import date, timedelta

from kisa_secmatch.feeds.http import FeedError, Fetcher, NotFoundError
from kisa_secmatch.feeds.kisa import fetch_knvd, fetch_notices
from kisa_secmatch.feeds.vulns import fetch_cve, fetch_kev
from kisa_secmatch.grype import GrypeError
from kisa_secmatch.inventory import Inventory, LinuxInfo, WindowsInfo
from kisa_secmatch.judge.apps import (
    best_fix,
    combine,
    cve_evidence,
    kisa_evidence,
    missing_cve_evidence,
)
from kisa_secmatch.judge.linux import (
    LinuxError,
    count_others,
    find_mentions,
    missing_records,
    notices_by_name,
    read_records,
    read_report,
    to_findings,
    to_sbom,
)
from kisa_secmatch.judge.linux_packages import (
    UNCOMPARED,
    Source,
    select,
    support_ended,
)
from kisa_secmatch.judge.microsoft import find_apps
from kisa_secmatch.models import (
    Coverage,
    CveRecord,
    Evidence,
    Finding,
    Notice,
    Verdict,
)
from kisa_secmatch.products import Installed, Product, load_products, match_apps
from kisa_secmatch.scan_microsoft import (
    MSRC,
    OFFICE,
    MicrosoftScan,
    is_microsoft_notice,
)
from kisa_secmatch.versions import Version

_MAX_FAILURES = 3
_ORIGINALS = {"CVE 원본", MSRC, OFFICE}
_NO_NAME = {"", "n/a", "unknown", "unspecified"}
_INCOMPLETE = "공지 일부를 읽지 못해 빠진 취약점이 있을 수 있음 (위의 경고 참고)"


@dataclass(frozen=True)
class Compared:
    """비교한 제품과 비교에 쓴 취약점 수."""

    name: str
    count: int
    # 비교하지 못한 공지나 확인할 항목이 있어 "찾지 못함"이라고 할 수 없다.
    unsure: bool = False
    windows: bool = False


@dataclass(frozen=True)
class Result:
    """한 번 실행한 결과."""

    inventory: Inventory
    findings: list[Finding]
    coverage: Coverage
    compared: list[Compared]
    notice_count: int
    domestic_count: int
    days: int

    @property
    def linux(self) -> bool:
        """Linux 서버의 결과인지 확인한다."""
        return isinstance(self.inventory.system, LinuxInfo)


# 패키지 목록과 취약점 번호를 받아, 판정 결과와 취약점별 기록을 JSON으로 돌려준다.
PackageJudge = Callable[[bytes, Sequence[str]], tuple[bytes, bytes]]


@dataclass(frozen=True)
class Sources:
    """여러 설치 목록에 함께 쓰는 공지와 실제 악용 목록."""

    today: date
    days: int
    notices: tuple[Notice, ...]
    domestic: tuple[Notice, ...]
    kev: frozenset[str]
    # 받는 중에 생긴 경고. 설치 목록마다 결과에 넣는다.
    errors: tuple[str, ...]
    # 공지 일부를 읽지 못해 빠진 취약점이 있을 수 있다.
    incomplete: bool


def fetch_sources(
    fetcher: Fetcher, progress: Callable[[str], None], *, today: date, days: int
) -> Sources:
    """KISA 보안공지, KNVD, 실제 악용 목록을 받는다."""
    errors: list[str] = []
    progress(f"KISA 보안공지 수집 (최근 {days}일, 처음에는 몇 분 걸림)")
    try:
        notices = fetch_notices(fetcher, today=today, days=days, warn=errors.append)
    except FeedError as error:
        errors.append(f"KISA 보안공지 자료를 받지 못했습니다: {error}")
        notices = []
    progress("KNVD, 실제 악용 목록 수집")
    domestic = fetch_knvd(fetcher, errors.append)
    incomplete = bool(errors)
    try:
        kev = fetch_kev(fetcher)
    except FeedError as error:
        errors.append(f"실제 악용 목록 자료를 받지 못했습니다: {error}")
        kev = set()
    return Sources(
        today,
        days,
        tuple(notices),
        tuple(domestic),
        frozenset(kev),
        tuple(errors),
        incomplete,
    )


class Scanner:
    """자료 수집 실패를 기록하면서 판정을 계속한다."""

    def __init__(
        self,
        fetcher: Fetcher,
        progress: Callable[[str], None],
        grype: PackageJudge | None = None,
    ) -> None:
        """스캐너를 준비한다.

        Args:
            fetcher: 외부 자료를 받는 수집기.
            progress: 진행 상황 문구를 받는 함수.
            grype: 패키지 목록을 판정하고, 취약점마다 자료에 기록이 있는지 조회하는
                함수. Linux 결과에만 쓴다.
        """
        self._fetcher = fetcher
        self._grype = grype
        self._progress = progress
        self._coverage = Coverage()
        self._kev: set[str] = set()
        self._records: dict[str, CveRecord | str] = {}
        self._failures = 0

    def run(self, inventory: Inventory, *, today: date, days: int) -> Result:
        """KISA 공지에 나온 취약점을 설치 목록과 비교한다."""
        sources = fetch_sources(self._fetcher, self._progress, today=today, days=days)
        return self.judge(inventory, sources)

    def judge(self, inventory: Inventory, sources: Sources) -> Result:
        """미리 받은 공지 자료로 설치 목록 하나를 판정한다."""
        # 앞서 판정한 설치 목록의 기록이 섞이지 않게 한다.
        self._coverage = Coverage()
        self._records = {}
        self._failures = 0
        self._coverage.errors.extend(inventory.warnings)
        self._coverage.errors.extend(sources.errors)
        self._coverage.shared = list(sources.errors)
        self._kev = set(sources.kev)
        notices, domestic = list(sources.notices), list(sources.domestic)
        today, days, incomplete = sources.today, sources.days, sources.incomplete
        system = inventory.system
        if isinstance(system, WindowsInfo):
            groups = self._judge_pc(
                inventory,
                system,
                notices,
                domestic,
                today=today,
                oldest=today - timedelta(days=days),
                incomplete=incomplete,
            )
        else:
            groups = self._judge_linux(
                inventory, system, [*notices, *domestic], today=today
            )
            if incomplete:
                groups[0][1].append(_system_check(system, _INCOMPLETE))
        return self._result(inventory, groups, (len(notices), len(domestic)), days)

    def _judge_pc(
        self,
        inventory: Inventory,
        system: WindowsInfo,
        notices: list[Notice],
        domestic: list[Notice],
        *,
        today: date,
        oldest: date,
        incomplete: bool,
    ) -> list[tuple[str, list[Finding]]]:
        microsoft, used = find_apps(inventory)
        others = tuple(app for app in inventory.apps if app not in used)
        installed, self._coverage.unmapped = match_apps(
            replace(inventory, apps=others), load_products()
        )
        groups: list[tuple[str, list[Finding]]] = []
        for item in installed:
            name = f"{item.product.name} {item.version_text}"
            self._progress(f"판정: {name}")
            found = self._judge_app(item, notices, domestic)
            if incomplete and all(f.verdict is Verdict.NOT_AFFECTED for f in found):
                # 읽지 못한 공지가 이 제품의 것일 수 있다.
                found.append(_check(item, _INCOMPLETE))
            groups.append((name, found))
        self._progress("판정: Windows와 Microsoft 제품 (자료가 커서 시간이 걸림)")
        scan = MicrosoftScan(
            self._fetcher,
            self._coverage.errors.append,
            [*notices, *domestic],
            self._kev,
            note=self._coverage.notes.append,
        )
        groups += scan.run(
            system,
            inventory.updates,
            microsoft,
            oldest,
            doubt=_INCOMPLETE if incomplete else "",
            today=today,
        )
        return groups

    def _judge_linux(
        self,
        inventory: Inventory,
        system: LinuxInfo,
        notices: Iterable[Notice],
        *,
        today: date,
    ) -> list[tuple[str, list[Finding]]]:
        """패키지 목록을 Grype로 비교하고 KISA 공지에 나온 것만 남긴다."""
        notices = list(notices)
        # Grype가 판정하지 못해도 알리도록 먼저 적는다.
        ended = support_ended(system, today)
        if ended is not None:
            self._coverage.errors.append(
                f"지원이 끝난 배포판입니다({ended.isoformat()}에 무료 보안 업데이트 "
                "종료). 새 취약점의 수정이 나오지 않으므로 지원 중인 버전으로 옮기세요."
            )
        targets, kernel = select(system, inventory.packages)
        known: dict[str, list[Notice]] = {}
        for notice in notices:
            for cve in notice.cves:
                known.setdefault(cve, []).append(notice)
        outside = [item for item in targets if item.source in UNCOMPARED]
        self._coverage.unmapped = sorted(
            f"{item.package.name} {item.package.version}" for item in outside
        )
        self._progress(f"판정: 패키지 {len(targets)}개")
        try:
            if self._grype is None:
                raise GrypeError("Grype가 준비되지 않았습니다.")
            mentions = find_mentions(targets, kernel, notices)
            cves = sorted({item.cve for item in mentions})
            body, listing = self._grype(to_sbom(system, targets, kernel), cves)
            report, records = read_report(body, targets), read_records(listing)
        except (GrypeError, LinuxError) as error:
            self._coverage.errors.append(str(error))
            return [(system.name, [_system_check(system, str(error))])]
        findings = to_findings(report.matches, known, self._kev)
        findings += notices_by_name(targets, notices, report.matches, findings)
        findings += missing_records(system, mentions, records, known, self._kev)
        if not kernel.name:
            reason = f"실행 중인 커널({kernel.running})의 패키지를 찾지 못함"
            findings.append(_system_check(system, reason))
        elif not report.knows(kernel.name):
            reason = f"실행 중인 커널({kernel.running})의 취약점 자료가 없음"
            findings.append(_system_check(system, reason))
        if kernel.name and kernel.others:
            self._coverage.notes.append(
                f"실행 중인 커널 {kernel.running}만 비교했습니다. 함께 설치된 커널"
                f"({', '.join(kernel.others)})이 더 새 버전이면 재부팅해야 적용됩니다."
            )
        if report.ended and ended is None:
            self._coverage.errors.append(
                "지원이 끝난 배포판이라 커널을 비롯한 새 취약점이 자료에 없을 수 "
                "있습니다. Ubuntu는 Ubuntu Pro에 수정 버전이 있을 수 있습니다."
            )
        sources = {item.source for item in targets}
        if Source.UNVERIFIED in sources and Source.DISTRO not in sources:
            self._coverage.errors.append(
                "이 도구가 버전을 비교하지 않는 배포판입니다. 관련된 취약점을 찾으면 이미 "
                "고친 것도 확인 필요로 표시하며, 찾지 못하는 취약점도 있습니다."
            )
        elif Source.DISTRO not in sources:
            self._coverage.errors.append(
                "배포판에서 받은 패키지를 하나도 확인하지 못했습니다. Ubuntu와 Debian에서 "
                "패키지 목록이 비어 있으면 apt update를 한 뒤 다시 수집하세요."
            )
        other, fixable = count_others(report.matches, known)
        self._coverage.other, self._coverage.other_fixable = other, fixable
        self._coverage.notes.append(f"Grype 취약점 자료 기준 시각: {report.built}")
        name = f"{system.name} 패키지 {len(targets) - len(outside)}개"
        return [(name, findings)]

    def _result(
        self,
        inventory: Inventory,
        groups: list[tuple[str, list[Finding]]],
        counts: tuple[int, int],
        days: int,
    ) -> Result:
        findings = [finding for _, members in groups for finding in members]
        shown = [f for f in findings if f.verdict is not Verdict.NOT_AFFECTED]
        safe = [f for f in findings if f.verdict is Verdict.NOT_AFFECTED]
        self._coverage.not_affected = len(safe)
        self._coverage.unconfirmed = sum(
            all(e.source not in _ORIGINALS for e in f.evidence) for f in safe
        )
        compared = [
            Compared(
                name,
                sum(bool(f.evidence) for f in members),
                unsure=any(f.verdict is Verdict.CHECK for f in members),
                windows=_is_windows(name),
            )
            for name, members in groups
        ]
        return Result(inventory, shown, self._coverage, compared, *counts, days)

    def _judge_app(
        self,
        item: Installed,
        notices: Iterable[Notice],
        domestic: Iterable[Notice],
    ) -> list[Finding]:
        product, version = item.product, item.version
        if version is None:
            return [_check(item, "설치 버전을 읽지 못함")]
        findings: list[Finding] = []
        related: dict[str, list[Notice]] = {}
        unnumbered: list[Notice] = []
        for notice in notices:
            cves, matched = _linked_cves(product, notice)
            for cve in cves:
                related.setdefault(cve, []).append(notice)
            if matched and not cves:
                unnumbered.append(notice)
            findings += [
                _check(item, reason, notice)
                for reason in _possible_mentions(product, notice, matched)
            ]

        for notice in unnumbered:
            # CVE 번호가 없는 공지도 버전 표가 있으면 공지마다 따로 비교한다.
            found = kisa_evidence(product, version, "", notice)
            if found:
                findings.append(self._finding(item, "", [found], (notice,), None))
        for cve, linked in sorted(related.items()):
            evidence = [
                found
                for notice in linked
                if (found := kisa_evidence(product, version, cve, notice))
            ]
            finding = self._judge_cve(item, version, cve, evidence, linked)
            if finding:
                findings.append(finding)
        findings += self._judge_domestic(item, version, domestic, set(related))
        return findings

    def _judge_cve(
        self,
        item: Installed,
        version: Version,
        cve: str,
        evidence: list[Evidence],
        notices: list[Notice],
    ) -> Finding | None:
        """CVE 하나를 원본과 대조해 판정한다.

        KISA 공지가 안전하다고 해도 원본을 확인한다. 이 제품과 관계없는 CVE로
        확인되면 ``None``을 돌려준다.
        """
        record = self._record(cve)
        if record is None:
            reason = str(self._records.get(cve, "원본을 조회하지 못함"))
            evidence.append(missing_cve_evidence(cve, reason))
        elif found := cve_evidence(item.product, version, cve, record):
            evidence.append(found)
        elif name := _similar_name(item.product, record, any_vendor=not evidence):
            reason = f"원본의 제품 이름 '{name[:80]}'이 이 제품인지 확인하지 못함"
            evidence.append(missing_cve_evidence(cve, reason))
        elif not evidence and _has_product_name(record):
            return None
        elif all(e.outcome.before_start for e in evidence):
            reason = "원본에서 이 제품을 찾지 못함"
            evidence.append(missing_cve_evidence(cve, reason))
        return self._finding(item, cve, evidence, tuple(notices), record)

    def _judge_domestic(
        self,
        item: Installed,
        version: Version,
        domestic: Iterable[Notice],
        done: set[str],
    ) -> list[Finding]:
        """KNVD 목록은 제품 이름이 문장 안에 있어 CVE 원본의 제품으로 연결한다."""
        findings = []
        linked: dict[str, list[Notice]] = {cve: [] for cve in item.product.cves}
        for notice in domestic:
            if not notice.cves and item.product.mentioned_in(notice.title):
                reason = "CVE 번호가 없는 공지의 제목에 제품 이름이 있음"
                findings.append(_check(item, reason, notice))
            for cve in notice.cves:
                linked.setdefault(cve, []).append(notice)
        for cve, notices in linked.items():
            if cve in done:
                continue
            known = cve in item.product.cves
            mentioned = any(item.product.mentioned_in(n.title) for n in notices)
            record = self._record(cve)
            if record is None:
                if known or mentioned:
                    findings.append(
                        _check(item, f"{cve} 원본을 조회하지 못함", *notices)
                    )
                continue
            found = cve_evidence(item.product, version, cve, record)
            if found:
                linked_notices = tuple(notices)
                findings.append(
                    self._finding(item, cve, [found], linked_notices, record)
                )
            elif known or mentioned:
                reason = f"{cve}가 이 제품에 해당하는지 확인하지 못함"
                findings.append(_check(item, reason, *notices))
        return findings

    def _record(self, cve: str) -> CveRecord | None:
        """CVE 원본을 받는다. 실패한 번호는 다시 요청하지 않는다."""
        saved = self._records.get(cve)
        if saved is not None:
            return saved if isinstance(saved, CveRecord) else None
        if self._failures >= _MAX_FAILURES:
            return None
        try:
            record = fetch_cve(self._fetcher, cve)
        except NotFoundError:
            self._records[cve] = "CVE 원본에 없는 번호"
            return None
        except FeedError as error:
            self._records[cve] = "원본을 조회하지 못함"
            self._failures += 1
            self._coverage.errors.append(f"{cve} 원본을 받지 못했습니다: {error}")
            if self._failures == _MAX_FAILURES:
                message = "CVE 원본 조회가 계속 실패해 중단했습니다."
                self._coverage.errors.append(message)
            return None
        self._failures = 0
        self._records[cve] = record
        return record

    def _finding(
        self,
        item: Installed,
        cve: str,
        evidence: list[Evidence],
        notices: tuple[Notice, ...],
        record: CveRecord | None,
    ) -> Finding:
        verdict, reason = combine(evidence)
        return Finding(
            product=item.product.name,
            installed=item.version_text,
            cve=cve,
            verdict=verdict,
            reason=reason,
            evidence=tuple(evidence),
            notices=notices,
            exploited=cve in self._kev,
            cvss=record.cvss if record else None,
            fix=best_fix(evidence),
        )


def _is_windows(name: str) -> bool:
    """Windows 자체의 결과인지 확인한다. 이 결과만 KISA 공지로 한정하지 않는다."""
    return re.fullmatch(r"Windows [\d.]+", name) is not None


def _linked_cves(product: Product, notice: Notice) -> tuple[list[str], bool]:
    """공지에서 이 제품과 비교할 CVE와, 버전 표에 제품이 있는지를 돌려준다."""
    rows = [row for row in notice.rows if product.matches_kisa(row.product)]
    if not rows:
        return [], False
    cves = [cve for row in rows for cve in row.cves or notice.cves]
    # 표에는 "CVE-2026-1 등 2건"처럼 일부만 적히기도 한다. 어느 줄에도 없는 번호는
    # 어느 제품의 것인지 모르므로 CVE 원본으로 확인한다.
    listed = {cve for row in notice.rows for cve in row.cves}
    cves += [cve for cve in notice.cves if cve not in listed]
    return list(dict.fromkeys(cves)), True


def _similar_name(product: Product, record: CveRecord, *, any_vendor: bool) -> str:
    """대응표와 다르지만 이 제품일 수 있는 이름을 원본에서 찾는다.

    제조사가 없는 오래된 자료는 버전을 문장으로 적어 비교할 수 없다. 다른 자료로
    판정할 수 있으면 제외하고, 이름을 확인할 자료가 이것뿐이면 포함한다.
    """
    for item in record.affected:
        name = str(item.get("product") or "")
        vendor = str(item.get("vendor") or "").casefold()
        if (any_vendor or vendor not in _NO_NAME) and product.mentioned_in(name):
            return name
    return ""


def _has_product_name(record: CveRecord) -> bool:
    return any(
        str(item.get("product") or "").casefold() not in _NO_NAME
        for item in record.affected
    )


def _possible_mentions(product: Product, notice: Notice, matched: bool) -> list[str]:
    """정확히 연결하지 못했지만 이 제품일 수 있는 내용을 찾는다."""
    names = {
        row.product
        for row in notice.rows
        if not product.matches_kisa(row.product) and product.mentioned_in(row.product)
    }
    reasons = [
        f"공지의 제품 이름 '{name[:80]}'이 이 제품인지 확인하지 못함"
        for name in sorted(names)
    ]
    if is_microsoft_notice(notice):
        # Microsoft의 정기 공지에 나오는 "Python"은 Windows에 들어 있는 같은 이름의
        # 구성 요소다. 이 공지의 취약점은 Windows와 Microsoft 제품에서 비교한다.
        return reasons
    if product.mentioned_in(notice.unread):
        reasons.append("공지의 해석하지 못한 내용에 제품 이름이 있음")
    elif not matched and not names and product.mentioned_in(notice.title):
        reasons.append("공지 제목에 제품 이름이 있지만 버전 표에서 찾지 못함")
    elif not matched and not names and product.mentioned_in(notice.text):
        reasons.append("공지 본문에 제품 이름이 있지만 버전 표에서 찾지 못함")
    return reasons


def _system_check(system: LinuxInfo, reason: str) -> Finding:
    return Finding(system.name, system.version, "", Verdict.CHECK, reason, ())


def _check(item: Installed, reason: str, *notices: Notice) -> Finding:
    installed = item.version_text or "알 수 없음"
    return Finding(
        item.product.name, installed, "", Verdict.CHECK, reason, (), tuple(notices)
    )
