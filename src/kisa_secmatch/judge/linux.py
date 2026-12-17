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
    UNCOMPARED,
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
# Grype가 배포판의 자료를 부르는 이름. 나머지는 Red Hat의 자료(rhel)를 쓴다.
_PROVIDERS = {"ubuntu": "ubuntu", "debian": "debian"}

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
# "패키지 순서"나 "패키지 순서:물어본 범위:번호"
_ITEM_ID = re.compile(r"\d{1,6}(?::[12]:\d{1,3})?", re.ASCII)
# java-11-openjdk, dotnet6.0, postgresql-13처럼 이름에 버전이 하나 든 패키지.
_NUMBERED = re.compile(r"(\D*)(\d{1,3})(?:\.(\d{1,3}))?(\D*)", re.ASCII)


class LinuxError(Exception):
    """Grype의 결과를 해석하지 못했다."""


class Scope(IntEnum):
    """취약점을 찾을 때 물어본 범위. 값이 작을수록 정확하다."""

    VERSION = 0
    # 같은 이름과 같은 모듈(php:8.2)의 모든 버전
    STREAM = 1
    # 다른 모듈(php:8.3)이나 번호만 다른 이름(java-17-openjdk)까지
    ANY = 2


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
    asked = set()
    for index, target in enumerate(targets):
        items.append(_item(str(index), target))
        module = target.package.module
        key = target.name, target.version, module, target.source
        if key in asked:
            continue
        asked.add(key)
        for number, (scope, name) in enumerate(_questions(target, kernel)):
            # 버전을 0으로 넣어 알려진 취약점을 모두 찾고, 버전 비교 결과와 구분한다.
            # 모듈을 빈 문자열로 넘기면 "모듈이 아님", None이면 "모든 모듈"이다.
            label = module if scope is Scope.STREAM else None
            # Grype는 ID가 같은 항목을 하나만 남긴다.
            items.append(_lowest(f"{index}:{scope}:{number}", kind, name, label))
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


def _questions(target: Target, kernel: Kernel) -> Iterable[tuple[Scope, str]]:
    """버전 비교만으로는 알 수 없어 더 물어볼 범위와 이름을 정한다."""
    if target.name == kernel.name:
        # 배포판 자료는 있어도 이 종류의 커널만 없을 수 있다.
        yield Scope.STREAM, target.name
    elif target.source in UNCOMPARED:
        yield Scope.ANY, target.name
        if target.source is Source.UNVERIFIED:
            for name in _siblings(target.name):
                yield Scope.ANY, name
    elif _is_asked(target):
        # 저장소에 있는 deb는 지원 중이다. rpm은 지원이 끝난 모듈일 수 있다.
        yield Scope.STREAM, target.name
        if target.package.kind == "rpm":
            yield Scope.ANY, target.name
        for name in _siblings(target.name):
            yield Scope.ANY, name


def _siblings(name: str) -> list[str]:
    """``java-11-openjdk``에서 ``java-17-openjdk``처럼 번호가 더 높은 이름을 만든다.

    지원이 끝난 버전은 자료에 새 취약점이 나오지 않으므로, 지원 중인 다음 버전의
    취약점을 찾아 본다. 없는 이름을 물으면 결과가 없을 뿐이다.
    """
    match = _NUMBERED.fullmatch(name)
    if not match:
        return []
    head, major, minor, tail = match.groups()
    top = int(major)
    if minor is None:
        return [f"{head}{top + step}{tail}" for step in range(1, 13)]
    numbers = [(top, int(minor) + step) for step in range(1, 9)]
    numbers += [(top + 1, low) for low in range(7)]
    numbers += [(top + step, 0) for step in range(2, 6)]
    return [f"{head}{high}.{low}{tail}" for high, low in numbers]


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
    ended: bool
    built: str

    def knows(self, name: str) -> bool:
        """이 이름의 취약점이 자료에 있는지 확인한다."""
        return any(
            match.target.name == name and match.scope is not Scope.ANY
            for match in self.matches
        )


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
            if not _ITEM_ID.fullmatch(key):
                raise ValueError(f"알 수 없는 항목 {key[:50]!r}")
            index, scope = [*map(int, key.split(":")), Scope.VERSION][:2]
            target = targets[index]
            for cve in _cves(item):
                matches.append(
                    Match(
                        target,
                        cve,
                        _fixed(item),
                        str(item["vulnerability"]["fix"]["state"]),
                        _cvss(item),
                        str(item["vulnerability"].get("dataSource") or ""),
                        Scope(scope),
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
    chosen: dict[tuple[_Key, str], Match] = {}
    # 설치된 이름과 모듈의 자료에 있는 취약점. 자료가 계속 나오는지 확인하는 데 쓴다.
    listed: dict[_Key, set[str]] = {}
    for match in matches:
        if match.cve not in notices:
            continue
        key = _key(match.target)
        best = chosen.get((key, match.cve))
        if best is None or match.scope < best.scope:
            chosen[key, match.cve] = match
        if match.scope is not Scope.ANY:
            listed.setdefault(key, set()).add(match.cve)
    findings = []
    for (key, cve), match in chosen.items():
        source = match.target.source
        if source is Source.DISTRO and match.scope is Scope.STREAM:
            continue  # 이미 고친 버전이다.
        if source not in UNCOMPARED and match.scope is Scope.ANY:
            if _is_covered(cve, listed.get(key, set()), notices):
                continue  # 설치된 모듈이나 버전에는 영향이 없는 취약점이다.
        findings.append(_finding(match, notices, exploited))
    return findings


_Key = tuple[str, str, str, bool]


def _key(target: Target) -> _Key:
    """한 번에 판정할 단위. 원본이 같은 하위 패키지는 하나로 묶는다.

    이름과 버전이 같아도 모듈이나 받은 곳이 다르면 따로 판정한다.
    """
    outside = target.source in UNCOMPARED
    return target.name, target.version, target.package.module, outside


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
    target = match.target
    if target.source is Source.UNVERIFIED:
        return "자료와 버전을 비교할 수 없는 패키지임. 배포판의 보안 공지를 확인해야 함"
    if target.source is Source.OTHER:
        if match.by_version and match.fixed and not target.package.origin:
            return (
                "받은 곳을 확인하지 못함. "
                f"배포판 패키지라면 {match.fixed} 이상이 필요함"
            )
        return "배포판이 아닌 곳에서 받은 패키지라 버전을 비교하지 못함"
    if match.scope is Scope.ANY:
        module = ":".join(target.package.module.split(":")[:2])
        return (
            f"배포판 자료에 {module or '설치된 버전'}의 내용이 없음. "
            "지원이 끝난 버전일 수 있음"
        )
    return "배포판 저장소에서 설치된 버전을 찾지 못해 확인하지 못함"


# 패키지 이름과 KISA 공지의 제품 이름이 다른 것.
_PRODUCT_NAMES = {
    "apache2": "apache http",
    "httpd": "apache http",
    **dict.fromkeys(
        ("kernel", "kernel-lt", "kernel-ml", "kernel-rt", "kernel-uek"), "linux kernel"
    ),
    "nodejs": "node.js",
}
# 앞부분만 같으면 되는 것.
_PRODUCT_PREFIXES = {
    "containerd.io": "containerd",
    "docker-ce": "docker",
    "gitlab": "gitlab",
    "google-chrome": "chrome",
    "java-1": "java se",
    "java-2": "java se",
    "kube": "kubernetes",
    "mariadb": "mariadb",
    "mongodb": "mongodb",
    "mysql-community": "mysql",
}
# 여러 버전을 함께 설치하려고 이름을 바꾼 패키지: php74-php, rh-php73-php
_COLLECTION = re.compile(r"(?:rh-)?([a-z]+)\d[\d.]*-(\1(?![a-z]).*)", re.ASCII)


def notices_by_name(
    targets: Iterable[Target],
    notices: Iterable[Notice],
    matches: Iterable[Match],
    found: Iterable[Finding],
) -> list[Finding]:
    """Grype로 찾을 수 없는 패키지와 이름이 같은 제품의 공지를 알린다.

    외부 패키지와 배포판을 올린 뒤 남은 패키지는 배포판 자료에 이름이나 버전이 없을 수
    있다.
    """
    notices = list(notices)
    known = {(item.product, item.installed, item.cve) for item in found}
    listed = {match.target.name for match in matches}
    results = []
    unlisted = {
        (item.name, item.version): item
        for item in targets
        if item.source in UNCOMPARED or (_is_asked(item) and item.name not in listed)
    }
    for (name, version), target in unlisted.items():
        where = (
            "배포판이 아닌 곳에서 받은 패키지"
            if target.source is Source.OTHER
            else "배포판 자료로 비교하지 못한 패키지"
        )
        for notice, cves in _same_product(name, notices):
            if cves and all((name, version, cve) in known for cve in cves):
                continue
            results.append(
                Finding(
                    product=name,
                    installed=version,
                    cve="",
                    verdict=Verdict.CHECK,
                    reason=f"{where}와 이름이 같은 제품의 공지임. "
                    "공지의 버전과 직접 비교해야 함",
                    evidence=(),
                    notices=(notice,),
                    packaging=target.package.kind,
                )
            )
    return results


@dataclass(frozen=True)
class Mention:
    """배포판 패키지와 이름이 같은 제품의 KISA 공지에 나온 취약점."""

    target: Target
    cve: str


def find_mentions(
    targets: Iterable[Target], kernel: Kernel, notices: Iterable[Notice]
) -> list[Mention]:
    """자료에 기록이 있는지 따로 확인할 취약점을 모은다."""
    notices = list(notices)
    chosen = {_key(item): item for item in targets if item.source not in UNCOMPARED}
    found = {}
    for target in chosen.values():
        name = "kernel" if target.name == kernel.name else target.name
        for _, cves in _same_product(name, notices):
            found.update(dict.fromkeys(Mention(target, cve) for cve in sorted(cves)))
    return list(found)


def read_records(body: bytes) -> dict[str, set[str]]:
    """취약점마다 기록이 있는 자료의 이름(rhel, debian)을 읽는다.

    Raises:
        LinuxError: 형식이 예상과 다를 때.
    """
    records: dict[str, set[str]] = {}
    try:
        for item in json.loads(body):
            records.setdefault(str(item["id"]), set()).add(str(item["provider"]))
    except (ValueError, KeyError, TypeError) as error:
        raise LinuxError(
            f"Grype 조회 결과의 형식이 예상과 다릅니다: {error}"
        ) from error
    return records


def missing_records(
    system: LinuxInfo,
    mentions: Iterable[Mention],
    records: Mapping[str, set[str]],
    notices: Mapping[str, Sequence[Notice]],
    exploited: set[str],
) -> list[Finding]:
    """배포판 자료에 기록이 없는 취약점을 "확인 필요"로 바꾼다.

    Grype는 자료에서 빠진 취약점을 영향이 없는 취약점과 똑같이 결과에서 뺀다.
    """
    provider = _PROVIDERS.get(system.id, "rhel")
    return [
        Finding(
            product=item.target.name,
            installed=item.target.version,
            cve=item.cve,
            verdict=Verdict.CHECK,
            reason="배포판 자료에 이 취약점의 기록이 없음. "
            "배포판의 보안 공지를 확인해야 함",
            evidence=(),
            notices=tuple(notices.get(item.cve, ())),
            exploited=item.cve in exploited,
            packaging=item.target.package.kind,
        )
        for item in mentions
        if provider not in records.get(item.cve, set())
    ]


def _is_asked(target: Target) -> bool:
    """버전을 0으로 넣어 알려진 취약점을 모두 물어본 패키지인지 확인한다."""
    return target.source is not Source.DISTRO or target.package.kind == "rpm"


def _same_product(
    name: str, notices: Iterable[Notice]
) -> Iterable[tuple[Notice, set[str]]]:
    """패키지와 이름이 같은 제품의 공지와 그 제품의 취약점을 찾는다."""
    pattern = _product_pattern(name)
    for notice in notices:
        rows = [row for row in notice.rows if pattern.search(row.product)]
        if rows:
            yield notice, {cve for row in rows for cve in row.cves or notice.cves}


def _product_pattern(name: str) -> re.Pattern[str]:
    name = name.lower()
    if match := _COLLECTION.fullmatch(name):
        name = match.group(2)
    # "postgresql-17", "php8.3"에서 버전을 뺀다.
    base = re.sub(r"[-.]?\d[\d.]*$", "", name) or name
    words = [_PRODUCT_NAMES[key] for key in (name, base) if key in _PRODUCT_NAMES]
    words += [word for key, word in _PRODUCT_PREFIXES.items() if name.startswith(key)]
    word = words[0] if words else base
    text = r"[-\s]".join(map(re.escape, word.split("-")))
    # 제품 이름의 앞 두 단어에서만 찾는다. 뒤까지 찾으면 file이 "Ninja Forms - File
    # Uploads"와, nodejs가 "MongoDB용 Node.js"와 연결된다.
    return re.compile(
        rf"^(?:\S+\s+)?\S*?(?<![a-z0-9]){text}(?![a-z0-9])(?! driver)",
        re.IGNORECASE | re.ASCII,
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
