"""Linux 패키지를 Grype로 판정할 수 있게 바꾸고, 결과를 KISA 공지와 연결한다.

Grype는 자료에 없는 배포판이나 이름이 다른 패키지를 오류 없이 "취약점 0건"으로
돌려준다. 여기서는 그런 경우를 찾아 "확인 필요"로 바꾸는 것이 가장 중요하다.
"""

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from kisa_secmatch.inventory import LinuxInfo, Package
from kisa_secmatch.models import Evidence, Finding, Notice, Outcome, Status, Verdict

# 어느 배포판에나 있고 취약점이 계속 나온 패키지. 버전을 0으로 넣으면 반드시 취약으로
# 나와야 한다. 나오지 않으면 Grype에 이 배포판의 자료가 없는 것이다.
_PROBE = "openssl"
_PROBE_ID = "kisa-secmatch-probe"
_ANY = ":any"

_DEB_ORIGINS = {
    "ubuntu": {"Ubuntu", "UbuntuESM", "UbuntuESMApps"},
    "debian": {"Debian", "Debian-Security"},
}
_DEB_MAINTAINER = {
    "ubuntu": re.compile(r"@([\w.-]+\.)?(ubuntu\.com|debian\.org)>?$"),
    "debian": re.compile(r"@([\w.-]+\.)?debian\.org>?$"),
}
_RPM_VENDORS = {
    "rocky": {"Rocky", "Rocky Enterprise Software Foundation"},
    "almalinux": {"AlmaLinux"},
    "rhel": {"Red Hat, Inc."},
}
# 버전 체계가 달라 배포판의 수정 버전과 비교할 수 없는 저장소.
_OTHER_SUITE = re.compile(r"backports|proposed|experimental")
_KERNEL_DEB = re.compile(
    r"linux-(?:image|modules|modules-extra)(?:-unsigned)?-(\d.*)", re.ASCII
)
_KERNEL_RPM = re.compile(r"kernel(?:-rt|-64k)?(?:-core|-modules|-modules-core)?")
# 커널과 원본이 같지만 실행되는 커널이 아닌 머리글과 도구.
_KERNEL_TOOLS = re.compile(
    r"linux-(headers|tools|cloud-tools|libc-dev|doc|source|kbuild|buildinfo)\b.*"
)
_KERNEL_SOURCE_RPM = re.compile(r"kernel(-rt|-64k)?-\d.*")
_SOURCE_RPM = re.compile(r"(.+)-([^-]+-[^-]+)\.(?:no)?src\.rpm")
_ARCH = {"amd64", "arm64", "i386", "armhf", "ppc64el", "s390x", "riscv64"}
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


class LinuxError(Exception):
    """Grype의 결과를 해석하지 못했다."""


class Source(Enum):
    """패키지를 받은 곳."""

    DISTRO = "배포판"
    # 배포판 것으로 보이지만 저장소에서 이 버전을 찾지 못했다.
    LIKELY = "배포판으로 보임"
    OTHER = "외부"


@dataclass(frozen=True)
class Target:
    """Grype로 비교할 패키지 하나."""

    package: Package
    source: Source
    # 취약점 자료가 쓰는 원본 패키지의 이름과 버전. 화면에도 이 값을 쓴다.
    name: str
    version: str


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


@dataclass(frozen=True)
class Kernel:
    """실행 중인 커널과 설치된 커널."""

    running: str
    found: bool
    others: tuple[str, ...]


def select(
    system: LinuxInfo, packages: Iterable[Package]
) -> tuple[list[Target], Kernel]:
    """비교할 패키지를 고르고 받은 곳을 정한다.

    커널은 여러 개가 함께 설치되므로 실행 중인 것만 비교한다.
    """
    packages = list(packages)
    codename = _codename(system, packages)
    targets = []
    found = False
    others = set()
    for package in packages:
        release = _kernel_release(package)
        if release is not None:
            if release != system.kernel:
                others.add(release)
                continue
            found = True
        elif _is_kernel_tool(package):
            continue
        name, version = _source_name(package)
        source = _source(system, package, codename)
        targets.append(Target(package, source, name, version))
    return targets, Kernel(system.kernel, found, tuple(sorted(others)))


def _codename(system: LinuxInfo, packages: Iterable[Package]) -> str:
    """이 서버의 배포판 이름(noble, bookworm)을 저장소에서 가장 많은 것으로 정한다."""
    names = _DEB_ORIGINS.get(system.id, set())
    found = Counter(
        codename.split("-")[0]
        for package in packages
        for origin, _, codename in _origins(package)
        if origin in names
    )
    return found.most_common(1)[0][0] if found else ""


def _origins(package: Package) -> list[tuple[str, str, str]]:
    """``Ubuntu/noble-security/noble`` 형식의 저장소 이름을 나눈다."""
    parts = [item.split("/") for item in package.origin.split("|") if item]
    return [(item[0], item[1], item[2]) for item in parts if len(item) == 3]


def _source(system: LinuxInfo, package: Package, codename: str) -> Source:
    if package.kind == "rpm":
        known = package.vendor in _RPM_VENDORS.get(system.id, set())
        return Source.DISTRO if known else Source.OTHER
    names = _DEB_ORIGINS.get(system.id, set())
    for origin, suite, name in _origins(package):
        regular = not _OTHER_SUITE.search(f"{suite} {name}")
        if origin in names and regular and name.split("-")[0] == codename:
            return Source.DISTRO
    maintainer = _DEB_MAINTAINER.get(system.id)
    if not package.origin and maintainer and maintainer.search(package.vendor):
        # 더 새로운 버전이 나오면 저장소 목록에서 빠지므로, 업데이트가 밀린 패키지는
        # 저장소가 비어 있다. 이런 패키지를 빼면 정작 취약한 것을 놓친다.
        return Source.LIKELY
    return Source.OTHER


def _source_name(package: Package) -> tuple[str, str]:
    """취약점 자료가 쓰는 원본 패키지 이름과 버전을 구한다."""
    if package.kind == "rpm":
        # "perl-5.32.1-481.el9.src.rpm". 하위 패키지는 버전이 다를 수 있다.
        match = _SOURCE_RPM.fullmatch(package.source)
        if match:
            return match.group(1), match.group(2)
        return package.name, package.version
    name, version = package.source or package.name, package.source_version
    if name.startswith("linux-signed"):
        # Debian과 Ubuntu는 서명한 커널을 다른 원본 이름으로 배포한다. 취약점 자료에는
        # "linux"나 "linux-aws" 같은 원래 이름만 있다.
        flavor = name.removeprefix("linux-signed").removeprefix("-")
        name = f"linux-{flavor}" if flavor and flavor not in _ARCH else "linux"
        version = package.version
    return name, version or package.version


def _kernel_release(package: Package) -> str | None:
    """커널 본체 패키지면 ``uname -r``과 비교할 이름을 돌려준다."""
    if package.kind == "deb":
        match = _KERNEL_DEB.fullmatch(package.name)
        return match.group(1) if match else None
    if not _KERNEL_RPM.fullmatch(package.name):
        return None
    return f"{package.version.partition(':')[2]}.{package.architecture}"


def _is_kernel_tool(package: Package) -> bool:
    if package.kind == "deb":
        same_source = package.source.startswith("linux")
        return same_source and _KERNEL_TOOLS.fullmatch(package.name) is not None
    return _KERNEL_SOURCE_RPM.fullmatch(package.source) is not None


def to_sbom(system: LinuxInfo, targets: Sequence[Target]) -> bytes:
    """Grype가 읽는 Syft JSON 형식으로 바꾼다."""
    rpm = bool(targets) and targets[0].package.kind == "rpm"
    items = [
        _rpm(_PROBE_ID, _PROBE, "0:0-0", f"{_PROBE}-0-0.src.rpm", "", "")
        if rpm
        else _deb(_PROBE_ID, _PROBE, _PROBE, "0", "")
    ]
    for index, target in enumerate(targets):
        items.append(_item(str(index), target))
        if target.source is not Source.DISTRO:
            # 배포판과 버전 체계가 다를 수 있다. 버전을 0으로 넣어 이 소프트웨어에
            # 알려진 취약점을 모두 찾고, 버전 비교 결과와 구분한다.
            items.append(_item(f"{index}{_ANY}", target, lowest=True))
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
        "distro": {"id": system.id, "versionID": system.version},
        "descriptor": {"name": "kisa-secmatch", "version": "0"},
        "schema": {
            "version": "16.0.0",
            "url": "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.0.0.json",
        },
    }
    return json.dumps(document).encode()


def _item(key: str, target: Target, *, lowest: bool = False) -> dict[str, Any]:
    package = target.package
    if package.kind == "deb":
        version = "0" if lowest else target.version
        return _deb(key, package.name, target.name, version, package.architecture)
    version, source = package.version, package.source
    if lowest:
        version, source = "0:0-0", f"{target.name}-0-0.src.rpm"
    return _rpm(
        key, package.name, version, source, package.architecture, package.module
    )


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
    key: str, name: str, version: str, source: str, arch: str, module: str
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
        probed = False
        for item in document["matches"]:
            key = str(item["artifact"]["id"])
            if key == _PROBE_ID:
                probed = True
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
    return Report(tuple(matches), bool(alerts), built)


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
        reason = (
            "배포판이 아닌 곳에서 받은 패키지라 버전을 비교하지 못함"
            if source is Source.OTHER
            else "배포판 저장소에서 설치된 버전을 찾지 못해 확인하지 못함"
        )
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


def count_others(matches: Iterable[Match], known: Iterable[str]) -> tuple[int, int]:
    """KISA 공지에 없는 취약점의 수와 그중 수정 버전이 있는 수를 센다."""
    known = set(known)
    found: dict[tuple[str, str], bool] = {}
    for match in matches:
        if match.by_version and match.cve not in known:
            key = (match.target.name, match.cve)
            found[key] = found.get(key, False) or bool(match.fixed)
    return len(found), sum(found.values())
