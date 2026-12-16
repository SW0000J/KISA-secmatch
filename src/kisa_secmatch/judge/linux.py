"""Linux 패키지를 Grype로 판정할 수 있게 바꾸고, 결과를 KISA 공지와 연결한다.

Grype는 자료에 없는 배포판이나 이름이 다른 패키지를 오류 없이 "취약점 0건"으로
돌려준다. 여기서는 그런 경우를 찾아 "확인 필요"로 바꾸는 것이 가장 중요하다.
"""

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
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
_ANY = ":any"

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


class LinuxError(Exception):
    """Grype의 결과를 해석하지 못했다."""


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
    # 버전과 관계없이 이 소프트웨어에 있는 취약점이면 거짓.
    by_version: bool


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
        key = target.name, target.version
        if target.source is not Source.DISTRO and key not in asked:
            # 배포판과 버전 체계가 다를 수 있다. 버전을 0으로 넣어 이 소프트웨어에
            # 알려진 취약점을 모두 찾고, 버전 비교 결과와 구분한다.
            items.append(_lowest(f"{index}{_ANY}", kind, target.name))
            asked.add(key)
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


def _item(key: str, target: Target) -> dict[str, Any]:
    package = target.package
    arch = package.architecture
    if package.kind == "deb":
        return _deb(key, package.name, target.name, target.version, arch)
    return _rpm(
        key, package.name, package.version, package.source, arch, package.module
    )


def _lowest(key: str, kind: str, name: str) -> dict[str, Any]:
    """이 원본 패키지에 알려진 취약점이 모두 나오도록 가장 낮은 버전으로 만든다."""
    if kind == "deb":
        return _deb(key, name, name, "0", "")
    # 모듈을 빈 문자열로 넘기면 "모듈이 아님"으로 보아 모듈의 취약점이 빠진다.
    return _rpm(key, name, "0:0-0", f"{name}-0-0.src.rpm", "", None)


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
        for item in document["matches"]:
            key = str(item["artifact"]["id"])
            if key == _PROBE_ID:
                probed = True
                continue
            if key == _KERNEL_ID:
                kernel = True
                continue
            target = targets[int(key.removesuffix(_ANY))]
            for cve in _cves(item):
                matches.append(
                    Match(
                        target,
                        cve,
                        _fixed(item),
                        str(item["vulnerability"]["fix"]["state"]),
                        _cvss(item),
                        str(item["vulnerability"].get("dataSource") or ""),
                        not key.endswith(_ANY),
                    )
                )
        alerts = document.get("alertsByPackage") or []
        built = str(document["descriptor"]["db"]["status"]["built"])
    except (ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
        raise LinuxError(f"Grype 결과의 형식이 예상과 다릅니다: {error}") from error
    if not probed:
        raise LinuxError("Grype에 이 배포판 버전의 취약점 자료가 없습니다.")
    return Report(tuple(matches), kernel, bool(alerts), built)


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
            return str(suggested)
    return str(fix["versions"][0])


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
    for match in matches:
        if match.cve not in notices:
            continue
        key = (match.target.name, match.target.version, match.cve)
        if key not in chosen or _rank(match) < _rank(chosen[key]):
            chosen[key] = match
    return [_finding(match, notices, exploited) for match in chosen.values()]


def _rank(match: Match) -> tuple[bool, bool]:
    """같은 취약점이면 버전을 비교한 결과와 배포판 패키지를 먼저 쓴다."""
    return not match.by_version, match.target.source is Source.OTHER


def _finding(
    match: Match, notices: Mapping[str, Sequence[Notice]], exploited: set[str]
) -> Finding:
    source = match.target.source
    affected = match.by_version and source is not Source.OTHER
    if affected:
        status = Status.AFFECTED
        waiting = (
            "고치지 않기로 함" if match.state == "wont-fix" else "아직 고치지 않음"
        )
        reason = f"{match.fixed} 미만" if match.fixed else f"배포판이 {waiting}"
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
    if match.target.source is not Source.OTHER:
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


def external_notices(
    targets: Iterable[Target], notices: Iterable[Notice], found: Iterable[Finding]
) -> list[Finding]:
    """외부에서 받은 패키지와 이름이 같은 제품의 공지를 알린다.

    외부 패키지는 배포판 자료에 이름이나 버전이 없어 Grype로 찾지 못할 수 있다.
    """
    notices = list(notices)
    known = {(item.product, item.installed, item.cve) for item in found}
    results = []
    outside = {
        (item.name, item.version): item
        for item in targets
        if item.source is Source.OTHER
    }
    for (name, version), target in outside.items():
        pattern = _product_pattern(name)
        for notice in notices:
            rows = [row for row in notice.rows if pattern.search(row.product)]
            cves = {cve for row in rows for cve in row.cves or notice.cves}
            if not rows or (cves and all((name, version, c) in known for c in cves)):
                continue
            reason = (
                "배포판이 아닌 곳에서 받은 패키지와 이름이 같은 제품의 공지임. "
                "공지의 버전과 직접 비교해야 함"
            )
            results.append(
                Finding(
                    product=name,
                    installed=version,
                    cve="",
                    verdict=Verdict.CHECK,
                    reason=reason,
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
        distro = match.target.source is not Source.OTHER
        if distro and match.by_version and match.cve not in known:
            key = (match.target.name, match.cve)
            found[key] = found.get(key, False) or bool(match.fixed)
    return len(found), sum(found.values())
