"""Windows가 아닌 Microsoft 제품을 KISA 공지에 나온 취약점과 비교한다."""

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from kisa_secmatch.feeds.office import OfficeRelease
from kisa_secmatch.inventory import App, Component, Inventory, WindowsInfo
from kisa_secmatch.judge.windows import (
    MicrosoftResult,
    fix_update,
    is_affected,
    windows_release,
)
from kisa_secmatch.models import Outcome, Status
from kisa_secmatch.versions import parse_exact

OFFICE_NAME = "Microsoft 365 앱"
_PUBLISHER = "Microsoft Corporation"
# 설치된 4.x 버전은 릴리스 번호로 구분한다. 번호가 이 값 이상이면 그 버전이다.
_NET_RELEASES = (
    (533320, "4.8.1"),
    (528040, "4.8"),
    (461808, "4.7.2"),
    (461308, "4.7.1"),
    (460798, "4.7"),
    (394802, "4.6.2"),
)
# Office 업데이트 채널의 번호와 공식 페이지의 이름.
_OFFICE_CHANNELS = {
    "492350f6-3a01-4f97-b9c0-c7c6ddf67d60": "Current Channel",
    "55336b82-a18d-4dd6-b5f6-9e5095c314a6": "Monthly Enterprise Channel",
    "7ffbc6bf-bc32-4f92-8982-f9dd17fd3114": "Semi-Annual Enterprise Channel",
    "b8f9b850-328d-4355-9145-c59439a0c4cf": "Semi-Annual Enterprise Channel (Preview)",
}
_OFFICE_DOCUMENT = re.compile(r"Microsoft 365 Apps for Enterprise for \d\d-bit Systems")


@dataclass(frozen=True)
class _Product:
    """설치 목록의 버전을 그대로 비교할 수 있는 제품."""

    name: str
    # 설치 이름과 월간 자료의 제품 이름 (정규식, 전체 일치)
    installed: str
    document: str
    # 따로 수정 버전이 나오는 계열을 구분하는 자릿수
    branch: int


_PRODUCTS = (
    _Product(
        "Microsoft Edge",
        "Microsoft Edge",
        r"Microsoft Edge \(Chromium-based\)(?: Extended Stable)?",
        1,
    ),
    _Product(
        "Visual Studio Code",
        r"Microsoft Visual Studio Code(?: \(User\))?",
        "Visual Studio Code",
        2,
    ),
    _Product(
        "Windows Subsystem for Linux",
        "Windows Subsystem for Linux",
        r"Windows Subsystem for Linux \(WSL2\)",
        2,
    ),
    _Product("OneDrive", "Microsoft OneDrive", "OneDrive for Windows", 2),
)


@dataclass(frozen=True)
class MicrosoftApp:
    """설치된 Microsoft 제품 하나. 셋 가운데 하나로 비교 방법이 정해진다."""

    name: str
    version: str
    product: _Product | None = None
    net: tuple[Component, ...] = ()
    office: Component | None = None


def find_apps(inventory: Inventory) -> tuple[list[MicrosoftApp], set[App]]:
    """비교할 제품과, 그 제품으로 연결한 설치 항목을 돌려준다."""
    found: dict[tuple[str, str], MicrosoftApp] = {}
    used = set()
    office = next((c for c in inventory.components if c.kind == "office"), None)
    for app in inventory.apps:
        if app.publisher != _PUBLISHER:
            continue
        if office and app.version == office.version:
            # 언어 팩과 구성 요소도 Office와 같은 버전으로 따로 나온다.
            used.add(app)
            continue
        for product in _PRODUCTS:
            if re.fullmatch(product.installed, app.name.strip()):
                used.add(app)
                found[product.name, app.version] = MicrosoftApp(
                    product.name, app.version, product
                )
    apps = list(found.values())
    if office:
        apps.append(MicrosoftApp(OFFICE_NAME, office.version, office=office))
    net = tuple(c for c in inventory.components if c.kind in ("net4", "net35"))
    # 모든 Windows에 들어 있으므로 버전을 읽지 못했어도 비교 대상에 넣는다.
    version = ", ".join(item.version for item in net)
    apps.append(MicrosoftApp(".NET Framework", version, net=net))
    return apps, used


def judge_document(
    app: MicrosoftApp,
    system: WindowsInfo,
    updates: frozenset[str],
    document: Mapping[str, Any],
    cves: Collection[str],
) -> list[MicrosoftResult]:
    """월간 문서 하나에서 ``cves``에 있는 취약점만 비교한다."""
    if app.office:
        return []
    names = {
        item["ProductID"]: item["Value"]
        for item in document["ProductTree"]["FullProductName"]
        if _is_document_name(app, system, item["Value"])
    }
    results = []
    for item in document["Vulnerability"]:
        if item["CVE"] not in cves:
            continue
        fixes = [
            fix
            for fix in item.get("Remediations") or []
            if fix.get("FixedBuild") and names.keys() & set(fix["ProductID"])
        ]
        if fixes and app.product:
            builds = [str(fix["FixedBuild"]) for fix in fixes]
            outcome = compare_builds(app.version, builds, app.product.branch)
            results.append(MicrosoftResult(item["CVE"], outcome, ""))
        elif fixes:
            results.append(_judge_net(item["CVE"], app.net, updates, fixes))
        elif is_affected(item, set(names)):
            outcome = Outcome(Status.UNKNOWN, "수정 버전이 적혀 있지 않음")
            results.append(MicrosoftResult(item["CVE"], outcome, ""))
    return results


def compare_builds(installed: str, fixes: Iterable[str], branch: int) -> Outcome:
    """설치된 버전을 여러 계열의 수정 버전과 비교한다.

    Edge는 안정 버전 158과 연장 지원 버전 156에 수정이 따로 나온다. 같은 계열의 수정
    버전이 있으면 그 값과, 없으면 가장 높은 수정 버전과 비교한다.
    """
    version = parse_exact(installed)
    fixed = [parse_exact(text) for text in fixes]
    if version is None or not fixed:
        return Outcome(Status.UNKNOWN, "설치된 버전을 읽지 못함")
    known = [item for item in fixed if item is not None]
    if len(known) != len(fixed):
        return Outcome(Status.UNKNOWN, "자료의 수정 버전을 읽지 못함")
    same = [item for item in known if item.branch(branch) == version.branch(branch)]
    needed = max(same or known)
    if version >= needed:
        return Outcome(Status.NOT_AFFECTED, f"{needed} 이상", needed)
    return Outcome(Status.AFFECTED, f"{needed} 미만", needed)


def _is_document_name(app: MicrosoftApp, system: WindowsInfo, name: str) -> bool:
    if app.product:
        return re.fullmatch(app.product.document, name) is not None
    release = windows_release(system)
    match = re.fullmatch(r"Microsoft \.NET Framework (.{1,60}?) on (.{1,80})", name)
    if match is None or release is None:
        return False
    place = match.group(2).removesuffix(" (Server Core installation)")
    if place.casefold() != release.casefold():
        return False
    # "3.5 AND 4.6.2/4.7/4.7.1/4.7.2"처럼 여러 버전이 한 줄에 있다.
    listed = set(re.split(r" AND |/", match.group(1)))
    installed = {_net_version(item) for item in app.net}
    # 4.x의 버전을 읽지 못했으면 빼지 않고 확인하게 한다.
    unread = "" in installed or not any(item.kind == "net4" for item in app.net)
    return unread or bool(listed & installed)


def _net_version(item: Component) -> str:
    if item.kind == "net35":
        return "3.5"
    number = int(item.channel) if item.channel.isdecimal() else 0
    return next((name for start, name in _NET_RELEASES if number >= start), "")


def _judge_net(
    cve: str,
    net: tuple[Component, ...],
    updates: frozenset[str],
    fixes: list[Mapping[str, Any]],
) -> MicrosoftResult:
    """.NET Framework의 업데이트 번호나 파일 버전으로 판정한다.

    3.5와 4.x의 수정이 따로 나오면 둘 다 고쳐야 하므로 가장 나쁜 결과를 쓴다.
    """
    results = [
        MicrosoftResult(cve, _compare_net(net, updates, fix), fix_update(fix))
        for fix in fixes
    ]
    return max(results, key=lambda item: _SEVERITY.index(item.outcome.status))


def _compare_net(
    net: tuple[Component, ...], updates: frozenset[str], fix: Mapping[str, Any]
) -> Outcome:
    """수정 버전 ``2.0.50727.9192 AND 4.8.10011.0``을 설치된 것과 비교한다.

    한 업데이트가 3.5와 4.x를 함께 고치므로 설치된 것의 값만 본다.
    """
    number = fix_update(fix)
    if number and number in updates:
        return Outcome(Status.NOT_AFFECTED, f"업데이트 {number} 설치됨")
    installed = {item.kind: item for item in net}
    unknown = Outcome(Status.UNKNOWN, "설치된 .NET Framework의 버전을 읽지 못함")
    if "net4" not in installed or not all(map(_net_version, net)):
        return unknown
    outcomes = []
    for part in str(fix["FixedBuild"]).split(" AND "):
        kind = next((kind for start, kind in _NET_PARTS if part.startswith(start)), "")
        if kind in installed:
            outcomes.append(compare_builds(installed[kind].version, [part], 0))
    return max(outcomes, key=lambda item: _SEVERITY.index(item.status), default=unknown)


_NET_PARTS = (("4.", "net4"), ("2.0.", "net35"))
# 뒤로 갈수록 먼저 알려야 한다.
_SEVERITY = [Status.NO_DATA, Status.NOT_AFFECTED, Status.UNKNOWN, Status.AFFECTED]


def find_office_cves(document: Mapping[str, Any]) -> set[str]:
    """월간 문서에서 Microsoft 365 앱에 영향이 있는 취약점을 찾는다."""
    ids = {
        item["ProductID"]
        for item in document["ProductTree"]["FullProductName"]
        if _OFFICE_DOCUMENT.fullmatch(item["Value"])
    }
    return {item["CVE"] for item in document["Vulnerability"] if is_affected(item, ids)}


def judge_office(
    office: Component,
    system: WindowsInfo,
    releases: Iterable[OfficeRelease],
    affected: Collection[str],
    cves: Collection[str],
) -> list[MicrosoftResult] | None:
    """Office의 빌드를 공식 페이지의 채널별 수정 빌드와 비교한다.

    비교할 수 없는 종류나 채널이면 ``None``이다.

    Args:
        office: 설치된 Office.
        system: 설치된 Windows.
        releases: 공식 페이지의 보안 업데이트.
        affected: 월간 자료에서 Microsoft 365 앱에 영향이 있다고 한 취약점.
        cves: KISA 공지에 나온 취약점.
    """
    channel = _OFFICE_CHANNELS.get(office.channel.lower(), "")
    # 페이지에는 Windows Server의 빌드가 따로 있고, 영구 라이선스 제품은 채널이 다르다.
    if system.installation_type != "Client" or "O365" not in office.products:
        return None
    if not channel:
        return None
    found: dict[str, list[str]] = {cve: [] for cve in affected if cve in cves}
    for release in releases:
        builds = [
            f"16.0.{build}"
            for name, build in release.builds
            if name.split(" (receives ")[0] == channel
        ]
        for cve in release.cves:
            if cve in cves:
                found.setdefault(cve, []).extend(builds)
    results = []
    for cve, builds in sorted(found.items()):
        if not builds:
            reason = "Office 공식 페이지에서 이 취약점의 수정 빌드를 찾지 못함"
            outcome = Outcome(Status.UNKNOWN, reason)
        else:
            outcome = compare_builds(office.version, builds, 3)
        results.append(MicrosoftResult(cve, outcome, ""))
    return results
