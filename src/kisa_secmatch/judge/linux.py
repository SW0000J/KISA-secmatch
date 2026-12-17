"""Linux 패키지를 Grype로 판정할 수 있게 바꾸고, 결과를 KISA 공지와 연결한다.

Grype는 자료에 없는 배포판이나 이름이 다른 패키지를 오류 없이 "취약점 0건"으로
돌려준다. 여기서는 그런 경우를 찾아 "확인 필요"로 바꾸는 것이 가장 중요하다.
"""

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from kisa_secmatch.inventory import LinuxInfo
from kisa_secmatch.judge.linux_packages import (
    Kernel,
    Source,
    Target,
    uses_extended_support,
)
from kisa_secmatch.models import Evidence, Finding, Notice, Outcome, Status, Verdict

# 어느 배포판에나 있고 취약점이 계속 나온 패키지. 버전을 0으로 넣으면 반드시 취약으로
# 나와야 한다. 나오지 않으면 Grype에 이 배포판의 자료가 없는 것이다.
_PROBE = "openssl"
_PROBE_ID = "kisa-secmatch-probe"
_KERNEL_ID = "kisa-secmatch-kernel"

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


class LinuxError(Exception):
    """Grype의 결과를 해석하지 못했다."""


class Scope(IntEnum):
    """취약점을 찾을 때 물어본 범위. 값이 작을수록 정확하다."""

    VERSION = 0
    # 설치된 모듈(php:8.2)의 모든 버전
    STREAM = 1
    # 이 소프트웨어의 모든 모듈과 버전
    ANY = 2


_SUFFIX = {Scope.VERSION: "", Scope.STREAM: ":stream", Scope.ANY: ":any"}
_SCOPES = {suffix: scope for scope, suffix in _SUFFIX.items()}


@dataclass(frozen=True)
class Match:
    """패키지 하나에서 찾은 취약점 하나."""

    target: Target
    cve: str
    fixed: str
    # Grype의 fix.state: fixed, not-fixed, wont-fix, unknown
    state: str
    cvss: float | None
    url: str
    scope: Scope

    @property
    def by_version(self) -> bool:
        """설치된 버전이 취약한지 확인한 결과인지 여부."""
        return self.scope is Scope.VERSION


def to_sbom(system: LinuxInfo, targets: Sequence[Target], kernel: Kernel) -> bytes:
    """Grype가 읽는 Syft JSON 형식으로 바꾼다."""
    kind = targets[0].package.kind if targets else "deb"
    items = [_lowest(_PROBE_ID, kind, _PROBE)]
    if kernel.name:
        # 배포판 자료는 있어도 이 종류의 커널만 없을 수 있다.
        items.append(_lowest(_KERNEL_ID, kind, kernel.name))
    asked = set()
    for index, target in enumerate(targets):
        items.append(_item(str(index), target))
        module = target.package.module
        key = target.name, target.version, module, target.source
        if key in asked:
            continue
        asked.add(key)
        for scope in _extra_scopes(target, kernel):
            # 버전을 0으로 넣어 알려진 취약점을 모두 찾고, 버전 비교 결과와 구분한다.
            # 모듈을 빈 문자열로 넘기면 "모듈이 아님", None이면 "모든 모듈"이다.
            label = module if scope is Scope.STREAM else None
            items.append(_lowest(f"{index}{_SUFFIX[scope]}", kind, target.name, label))
    distro = {
        "id": system.id,
        "versionID": system.version,
        "extendedSupport": uses_extended_support(item.package for item in targets),
    }
    document = {
        "artifacts": items,
        "artifactRelationships": [],
        "source": {
            "id": "inventory",
            "name": "inventory",
            "version": "",
            "type": "directory",
            "metadata": {"path": "."},
        },
        "distro": distro,
        "descriptor": {"name": "kisa-secmatch", "version": "0"},
        "schema": {
            "version": "16.0.0",
            "url": "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.0.0.json",
        },
    }
    return json.dumps(document).encode()


def _extra_scopes(target: Target, kernel: Kernel) -> tuple[Scope, ...]:
    """버전 비교만으로는 알 수 없어 더 물어볼 범위를 정한다."""
    if not _asks_any(target):
        return ()
    if target.source in (Source.OTHER, Source.LIKELY):
        return (Scope.ANY,)
    if target.name == kernel.name:
        # 커널은 모듈로 배포하지 않으며, 결과가 만 건에 가까워 꼭 필요할 때만 묻는다.
        return (Scope.STREAM,) if target.source is Source.AHEAD else ()
    return (Scope.STREAM, Scope.ANY)


def _asks_any(target: Target) -> bool:
    """설치된 버전이 취약하지 않다고 나와도 믿을 수 없는 패키지인지 확인한다.

    배포판과 버전 체계가 다르거나, rpm처럼 지원이 끝난 모듈일 수 있는 경우다.
    """
    return target.source is not Source.DISTRO or target.package.kind == "rpm"


def _item(key: str, target: Target) -> dict[str, Any]:
    package = target.package
    arch = package.architecture
    if package.kind == "deb":
        return _deb(key, package.name, target.name, target.version, arch)
    return _rpm(
        key, package.name, package.version, package.source, arch, package.module
    )


def _lowest(
    key: str, kind: str, name: str, module: str | None = None
) -> dict[str, Any]:
    """이 원본 패키지에 알려진 취약점이 모두 나오도록 가장 낮은 버전으로 만든다."""
    if kind == "deb":
        return _deb(key, name, name, "0", "")
    return _rpm(key, name, "0:0-0", f"{name}-0-0.src.rpm", "", module)


def _deb(key: str, name: str, source: str, version: str, arch: str) -> dict[str, Any]:
    metadata = {
        "package": name,
        "source": source,
        "version": version,
        "sourceVersion": version,
        "architecture": arch,
        "files": [],
    }
    return _artifact(key, name, version, "deb", "dpkg-db-entry", metadata)


def _rpm(
    key: str, name: str, version: str, source: str, arch: str, module: str | None
) -> dict[str, Any]:
    epoch, _, rest = version.rpartition(":")
    number, _, release = rest.partition("-")
    metadata = {
        "name": name,
        "version": number,
        "epoch": int(epoch) if epoch.isdecimal() else 0,
        "release": release,
        "architecture": arch,
        "sourceRpm": source,
        "modularityLabel": module,
        "files": [],
    }
    return _artifact(key, name, version, "rpm", "rpm-db-entry", metadata)


def _artifact(
    key: str, name: str, version: str, kind: str, shape: str, metadata: dict[str, Any]
) -> dict[str, Any]:
    return {
        "id": key,
        "name": name,
        "version": version,
        "type": kind,
        "foundBy": "kisa-secmatch",
        "locations": [],
        "licenses": [],
        "language": "",
        "cpes": [],
        "purl": "",
        "metadataType": shape,
        "metadata": metadata,
    }


@dataclass(frozen=True)
class Report:
    """Grype 결과에서 읽은 값."""

    matches: tuple[Match, ...]
    # 실행 중인 커널의 자료가 있는지 여부.
    kernel: bool
    ended: bool
    # 수정 버전이 나온 취약점만 있는 자료인지 여부. Oracle, Amazon, Fedora가 그렇다.
    fixed_only: bool
    built: str


def read_report(body: bytes, targets: Sequence[Target]) -> Report:
    """Grype의 JSON 결과를 읽는다.

    Raises:
        LinuxError: 형식이 예상과 다르거나, 이 배포판의 자료가 없을 때.
    """
    try:
        document = json.loads(body)
        matches = []
        probed = kernel = False
        fixed_only = True
        for item in document["matches"]:
            fixed_only = fixed_only and item["vulnerability"]["fix"]["state"] == "fixed"
            key = str(item["artifact"]["id"])
            if key == _PROBE_ID:
                probed = True
                continue
            if key == _KERNEL_ID:
                kernel = True
                continue
            index, colon, kind = key.partition(":")
            target, scope = targets[int(index)], _SCOPES[colon + kind]
            for cve in _cves(item):
                matches.append(
                    Match(
                        target,
                        cve,
                        _fixed(item),
                        str(item["vulnerability"]["fix"]["state"]),
                        _cvss(item),
                        str(item["vulnerability"].get("dataSource") or ""),
                        scope,
                    )
                )
        alerts = document.get("alertsByPackage") or []
        built = str(document["descriptor"]["db"]["status"]["built"])
    except (ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
        raise LinuxError(f"Grype 결과의 형식이 예상과 다릅니다: {error}") from error
    if not probed:
        raise LinuxError("Grype에 이 배포판 버전의 취약점 자료가 없습니다.")
    return Report(tuple(matches), kernel, bool(alerts), fixed_only, built)


def _cves(item: Mapping[str, Any]) -> list[str]:
    """배포판 공지 번호로 나온 결과는 연결된 CVE 번호로 바꾼다."""
    names = [item["vulnerability"]["id"]]
    names += [found["id"] for found in item.get("relatedVulnerabilities") or []]
    return list(dict.fromkeys(name for name in names if _CVE.fullmatch(name)))


def _fixed(item: Mapping[str, Any]) -> str:
    fix = item["vulnerability"]["fix"]
    if fix["state"] != "fixed" or not fix["versions"]:
        return ""
    for detail in item["matchDetails"]:
        if suggested := (detail.get("fix") or {}).get("suggestedVersion"):
            return str(suggested).removeprefix("0:")
    # rpm 명령은 epoch가 0이면 표시하지 않는다.
    return str(fix["versions"][0]).removeprefix("0:")


def _cvss(item: Mapping[str, Any]) -> float | None:
    records = [item["vulnerability"], *(item.get("relatedVulnerabilities") or [])]
    scores = [
        float(score["metrics"]["baseScore"])
        for record in records
        for score in record.get("cvss") or []
        if score["metrics"].get("baseScore") is not None
    ]
    return max(scores, default=None)


def to_findings(
    matches: Iterable[Match],
    notices: Mapping[str, Sequence[Notice]],
    exploited: set[str],
) -> list[Finding]:
    """KISA 공지에 나온 취약점만 골라 판정한다."""
    chosen: dict[tuple[str, str, str], Match] = {}
    # 설치된 모듈의 자료에 있는 취약점. 모듈에 자료가 계속 나오는지 확인하는 데 쓴다.
    listed: dict[tuple[str, str], set[str]] = {}
    for match in matches:
        if match.cve not in notices:
            continue
        key = (match.target.name, match.target.version, match.cve)
        if key not in chosen or _rank(match) < _rank(chosen[key]):
            chosen[key] = match
        if match.scope is not Scope.ANY:
            listed.setdefault(key[:2], set()).add(match.cve)
    findings = []
    for match in chosen.values():
        source = match.target.source
        if match.scope is Scope.STREAM and source is Source.DISTRO:
            continue  # 이미 고친 버전이다.
        if match.scope is Scope.ANY and source in (Source.DISTRO, Source.AHEAD):
            others = listed.get((match.target.name, match.target.version), set())
            if _is_covered(match.cve, others, notices):
                continue  # 이 모듈에는 영향이 없는 취약점이다.
        findings.append(_finding(match, notices, exploited))
    return findings


def _rank(match: Match) -> tuple[Scope, bool]:
    """같은 취약점이면 더 정확한 결과와 배포판 패키지를 먼저 쓴다."""
    return match.scope, match.target.source is Source.OTHER


def _is_covered(
    cve: str, listed: Iterable[str], notices: Mapping[str, Sequence[Notice]]
) -> bool:
    """설치된 모듈의 자료가 이 취약점이 나온 뒤에도 갱신됐는지 확인한다.

    지원이 끝난 모듈은 취약해도 자료에 나오지 않는다. 같은 때나 그 뒤에 나온 다른
    취약점이 이 모듈의 자료에 있으면 지원 중이므로, 빠진 것은 영향이 없다는 뜻이다.
    """

    def age(name: str) -> tuple[str, str]:
        return min(notice.published for notice in notices[name]), name[4:8]

    day, year = age(cve)
    # 공지 하나에 오래된 취약점이 함께 실리기도 하므로 취약점의 연도도 비교한다.
    return any(
        day <= other_day and year <= other_year
        for other_day, other_year in map(age, listed)
    )


def _finding(
    match: Match, notices: Mapping[str, Sequence[Notice]], exploited: set[str]
) -> Finding:
    affected = match.by_version and match.target.source in (
        Source.DISTRO,
        Source.LIKELY,
    )
    if affected:
        status = Status.AFFECTED
        waiting = (
            "배포판이 고치지 않기로 함"
            if match.state == "wont-fix"
            else "배포판의 수정 버전이 아직 없음"
        )
        reason = f"{match.fixed} 미만" if match.fixed else waiting
    else:
        status = Status.UNKNOWN
        reason = _unsure_reason(match)
    return Finding(
        product=match.target.name,
        installed=match.target.version,
        cve=match.cve,
        verdict=Verdict.AFFECTED if affected else Verdict.CHECK,
        reason=reason,
        evidence=(Evidence("배포판 자료", reason, match.url, Outcome(status, reason)),),
        notices=tuple(notices[match.cve]),
        exploited=match.cve in exploited,
        cvss=match.cvss,
        fix=match.fixed if affected else "",
        packaging=match.target.package.kind,
    )


def _unsure_reason(match: Match) -> str:
    source = match.target.source
    if source in (Source.DISTRO, Source.AHEAD) and match.scope is Scope.ANY:
        module = ":".join(match.target.package.module.split(":")[:2])
        return (
            f"배포판 자료에 {module or '설치된 버전'}의 내용이 없음. "
            "지원이 끝난 버전일 수 있음"
        )
    if source is Source.AHEAD:
        return "CentOS Stream은 RHEL과 버전 순서가 달라 수정 여부를 비교하지 못함"
    if source is Source.LIKELY:
        return "배포판 저장소에서 설치된 버전을 찾지 못해 확인하지 못함"
    if match.by_version and match.fixed and not match.target.package.origin:
        return f"받은 곳을 확인하지 못함. 배포판 패키지라면 {match.fixed} 이상이 필요함"
    return "배포판이 아닌 곳에서 받은 패키지라 버전을 비교하지 못함"


# 패키지 이름과 KISA 공지의 제품 이름이 다른 것.
_PRODUCT_WORDS = {
    "apache2": "apache http",
    "httpd": "apache http",
    "containerd.io": "containerd",
    "docker-ce": "docker",
    "gitlab": "gitlab",
    "google-chrome": "chrome",
    "kube": "kubernetes",
    "mongodb": "mongodb",
}


def notices_by_name(
    targets: Iterable[Target],
    notices: Iterable[Notice],
    matches: Iterable[Match],
    found: Iterable[Finding],
) -> list[Finding]:
    """Grype로 찾을 수 없는 패키지와 이름이 같은 제품의 공지를 알린다.

    외부 패키지는 배포판 자료에 이름이나 버전이 없을 수 있다. 배포판을 올린 뒤 남은
    ``php7.4``처럼 이 배포판에 없는 패키지도 자료가 없다.
    """
    notices = list(notices)
    known = {(item.product, item.installed, item.cve) for item in found}
    listed = {match.target.name for match in matches}
    results = []
    unlisted = {
        (item.name, item.version): item
        for item in targets
        if item.source is Source.OTHER or (_asks_any(item) and item.name not in listed)
    }
    for (name, version), target in unlisted.items():
        pattern = _product_pattern(name)
        where = (
            "배포판이 아닌 곳에서 받은 패키지와"
            if target.source is Source.OTHER
            else "배포판 자료에 없는 패키지와"
        )
        for notice in notices:
            rows = [row for row in notice.rows if pattern.search(row.product)]
            cves = {cve for row in rows for cve in row.cves or notice.cves}
            if not rows or (cves and all((name, version, c) in known for c in cves)):
                continue
            results.append(
                Finding(
                    product=name,
                    installed=version,
                    cve="",
                    verdict=Verdict.CHECK,
                    reason=f"{where} 이름이 같은 제품의 공지임. "
                    "공지의 버전과 직접 비교해야 함",
                    evidence=(),
                    notices=(notice,),
                    packaging=target.package.kind,
                )
            )
    return results


def _product_pattern(name: str) -> re.Pattern[str]:
    words = [word for key, word in _PRODUCT_WORDS.items() if name.startswith(key)]
    # "postgresql-17", "php8.3"에서 버전을 뺀다.
    word = words[0] if words else re.sub(r"[-.]?\d[\d.]*$", "", name) or name
    return re.compile(
        rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", re.IGNORECASE | re.ASCII
    )


def count_others(matches: Iterable[Match], known: Iterable[str]) -> tuple[int, int]:
    """KISA 공지에 없는 취약점의 수와 그중 수정 버전이 있는 수를 센다."""
    known = set(known)
    found: dict[tuple[str, str], bool] = {}
    for match in matches:
        distro = match.target.source in (Source.DISTRO, Source.LIKELY)
        if distro and match.by_version and match.cve not in known:
            key = (match.target.name, match.cve)
            found[key] = found.get(key, False) or bool(match.fixed)
    return len(found), sum(found.values())
