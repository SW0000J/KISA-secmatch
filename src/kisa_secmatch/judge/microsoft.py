"""Windows가 아닌 Microsoft 제품을 KISA 공지에 나온 취약점과 비교한다.

제품마다 수정 버전을 적는 방식이 달라 비교하는 클래스를 나눈다. 모두 월간 문서를 새것부터
``add``로 받고, ``finish``에서 판정한다.
"""

import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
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
from kisa_secmatch.versions import Version, parse_exact

type Document = Mapping[str, Any]

_PUBLISHER = "Microsoft Corporation"
# 뒤로 갈수록 먼저 알려야 한다.
_SEVERITY = [Status.NO_DATA, Status.NOT_AFFECTED, Status.UNKNOWN, Status.AFFECTED]


@dataclass(frozen=True)
class _Product:
    """설치 목록의 버전을 그대로 비교할 수 있는 제품."""

    name: str
    # 설치 이름과 월간 자료의 제품 이름 (정규식, 전체 일치)
    installed: str
    document: str
    # 공지에서 이 제품을 가리키는 이름 (정규식, 부분 일치)
    keyword: str


_EDGE = _Product(
    "Microsoft Edge",
    "Microsoft Edge",
    r"Microsoft Edge \(Chromium-based\)(?: Extended Stable)?",
    # Edge는 Chromium을 쓰므로 Chrome 공지의 취약점이 대부분 해당한다.
    r"Microsoft Edge|\bChrome\b|\bChromium\b",
)
_PRODUCTS = (
    _EDGE,
    _Product(
        "Visual Studio Code",
        r"Microsoft Visual Studio Code(?: \(User\))?",
        "Visual Studio Code",
        r"Visual Studio Code|VS ?Code",
    ),
    _Product(
        "Windows Subsystem for Linux",
        "Windows Subsystem for Linux",
        r"Windows Subsystem for Linux \(WSL2\)",
        r"Subsystem for Linux|\bWSL2?\b",
    ),
    _Product("OneDrive", "Microsoft OneDrive", "OneDrive for Windows", "OneDrive"),
)
OFFICE_NAME = "Microsoft 365 앱"
_OFFICE_KEYWORD = (
    r"Microsoft (?:365|Office|Word|Excel|PowerPoint|Outlook|Access|OneNote|Visio)"
)
_NET_KEYWORD = r"\.NET Framework"


@dataclass(frozen=True)
class MicrosoftApp:
    """설치된 Microsoft 제품 하나.

    ``product``, ``component`` 가운데 있는 것으로 비교 방법이 정해진다. 둘 다 없으면
    .NET Framework의 버전을 수집하지 못한 것이다.
    """

    name: str
    version: str
    keyword: str
    product: _Product | None = None
    component: Component | None = None
    # .NET Framework 3.5를 비교할 때 함께 설치된 4.x의 버전 이름
    net4: str = ""

    @property
    def is_office(self) -> bool:
        """Office인지 확인한다."""
        return self.component is not None and self.component.kind == "office"


def find_apps(inventory: Inventory) -> tuple[list[MicrosoftApp], set[App]]:
    """비교할 제품과, 그 제품으로 연결한 설치 항목을 돌려준다."""
    found: dict[tuple[str, str], MicrosoftApp] = {}
    used = set()
    parts = {item.kind: item for item in inventory.components}
    office = parts.get("office")
    for app in inventory.apps:
        if app.publisher != _PUBLISHER:
            continue
        if office and office.version and app.version == office.version:
            # 언어 팩과 구성 요소도 Office와 같은 버전으로 따로 나온다.
            used.add(app)
            continue
        for product in _PRODUCTS:
            if re.fullmatch(product.installed, app.name.strip()):
                used.add(app)
                found[product.name, app.version] = MicrosoftApp(
                    product.name, app.version, product.keyword, product
                )
    apps = list(found.values())
    if office:
        apps.append(
            MicrosoftApp(OFFICE_NAME, office.version, _OFFICE_KEYWORD, component=office)
        )
    # 모든 Windows에 들어 있으므로 수집 결과에 없어도 비교 대상에 넣는다.
    net4 = parts.get("net4")
    name = _net_name(net4)
    title = f".NET Framework {name}".strip()
    version = net4.version if net4 else ""
    apps.append(MicrosoftApp(title, version, _NET_KEYWORD, component=net4))
    if net35 := parts.get("net35"):
        title = ".NET Framework 3.5"
        apps.append(
            MicrosoftApp(title, net35.version, _NET_KEYWORD, component=net35, net4=name)
        )
    return apps, used


class ProductJudge:
    """가장 높은 수정 버전과 비교한다."""

    def __init__(self, product: _Product, version: str, cves: Collection[str]) -> None:
        """``cves``에 있는 취약점만 비교한다."""
        self._product = product
        self._version = version
        self._cves = cves
        self._fixes: dict[str, list[str]] = {}

    def add(self, document: Document) -> None:
        """새 문서부터 차례로 부른다. 같은 취약점은 새 문서의 값을 쓴다."""
        ids = {
            item["ProductID"]
            for item in document["ProductTree"]["FullProductName"]
            if re.fullmatch(self._product.document, item["Value"])
        }
        found = {
            item["CVE"]: [str(fix["FixedBuild"]) for fix in _fixes(item, ids)]
            for item in document["Vulnerability"]
            if is_affected(item, ids) or _fixes(item, ids)
        }
        self._remember(found)
        for cve, builds in found.items():
            if cve in self._cves:
                self._fixes.setdefault(cve, builds)

    def _remember(self, found: Mapping[str, list[str]]) -> None:
        """KISA 공지에 없는 취약점의 값도 필요하면 남긴다."""

    def finish(self) -> tuple[list[MicrosoftResult], str]:
        """판정과, 안전하다고 할 수 없는 이유를 돌려준다."""
        results = [
            MicrosoftResult(cve, self._judge(cve, builds), "")
            for cve, builds in self._fixes.items()
        ]
        return results, ""

    def _judge(self, cve: str, builds: list[str]) -> Outcome:
        if not builds:
            return Outcome(Status.UNKNOWN, "수정 버전이 적혀 있지 않음")
        version, fixes = parse_exact(self._version), _parse_all(builds)
        if version is None or fixes is None:
            return Outcome(Status.UNKNOWN, "버전을 읽지 못함")
        return self._compare(cve, version, fixes)

    def _compare(self, cve: str, version: Version, fixes: list[Version]) -> Outcome:
        return _at_least(version, max(fixes))


class EdgeJudge(ProductJudge):
    """안정 버전과 연장 지원 버전을 구분해 비교한다.

    연장 지원 버전 156의 수정은 안정 버전이 158일 때도 나온다. 자료에는 어느 쪽의
    수정인지 적혀 있지 않고, 연장 지원 버전의 수정만 적힌 취약점도 있다.
    """

    def __init__(self, product: _Product, version: str, cves: Collection[str]) -> None:
        """``cves``에 있는 취약점만 비교한다."""
        super().__init__(product, version, cves)
        # 같은 취약점에 더 높은 계열의 수정이 함께 적힌 계열. 연장 지원 버전은 짝수
        # 계열에서만 나온다.
        self._extended: set[int] = set()
        self._newest: dict[int, Version] = {}
        # 취약점이 실린 문서에서 가장 높은 빌드
        self._top: dict[str, Version] = {}

    def _remember(self, found: Mapping[str, list[str]]) -> None:
        known = {cve: _parse_all(builds) or [] for cve, builds in found.items()}
        every = [version for fixes in known.values() for version in fixes]
        top = max(every, default=None)
        for version in every:
            major = _major(version)
            newest = self._newest.get(major, version)
            self._newest[major] = max(version, newest)
        for cve, fixes in known.items():
            majors = {_major(version) for version in fixes}
            lower = majors - {max(majors, default=0)}
            self._extended |= {major for major in lower if major % 2 == 0}
            if top is not None:
                self._top.setdefault(cve, top)

    def _compare(self, cve: str, version: Version, fixes: list[Version]) -> Outcome:
        major, top = _major(version), max(fixes)
        same = [item for item in fixes if _major(item) == major]
        if same:
            return _at_least(version, max(same))
        if major > _major(top):
            if _major(top) not in self._extended or version >= self._top[cve]:
                return Outcome(Status.NOT_AFFECTED, f"{top} 이상", top)
            reason = f"연장 지원 버전의 수정({top})만 있어 안정 버전은 확인하지 못함"
            return Outcome(Status.UNKNOWN, reason)
        # 새 연장 지원 계열이 나오면 이전 계열은 더 고치지 않는다.
        current = max(self._extended, default=0)
        if major == current and version >= self._newest[major]:
            reason = f"연장 지원 버전의 최신 빌드일 수 있음. 안정 버전은 {top} 이상"
            return Outcome(Status.UNKNOWN, reason)
        return Outcome(Status.AFFECTED, f"{top} 미만", top)


_NET_UNNAMED = (
    "다른 Windows에는 있지만 이 Windows의 항목이 자료에 없음. 지원이 끝났거나 "
    "자료의 Windows 이름이 다를 수 있음"
)


class NetJudge:
    """.NET Framework의 파일 버전을 이 Windows의 수정 버전과 비교한다.

    수정 버전은 ``2.0.50727.9192 AND 4.8.10011.0``처럼 3.5와 4.x의 값이 함께 적혀
    있고, 제품 이름에도 여러 버전이 함께 적혀 있다.
    """

    def __init__(
        self,
        app: MicrosoftApp,
        system: WindowsInfo,
        updates: frozenset[str],
        cves: Collection[str],
    ) -> None:
        """``cves``에 있는 취약점만 비교한다."""
        self._version = parse_exact(app.version)
        self._old = app.component is not None and app.component.kind == "net35"
        self._net4 = app.net4 if self._old else _net_name(app.component)
        self._place = _place(windows_release(system) or "")
        self._updates = updates
        self._cves = cves
        self._results: dict[str, MicrosoftResult] = {}
        # 이 컴퓨터의 항목이 자료에 있는지, 지금까지 본 문서에 수정이 나왔는지 여부
        self._listed = self._matched = self._supported = False

    def add(self, document: Document) -> None:
        """새 문서부터 차례로 부른다. 같은 취약점은 새 문서의 값을 쓴다."""
        ids, others = self._find_ids(document)
        self._matched = self._matched or bool(ids)
        self._supported = self._supported or any(
            _fixes(item, ids) for item in document["Vulnerability"]
        )
        for item in document["Vulnerability"]:
            cve = item["CVE"]
            if cve not in self._cves:
                continue
            if _fixes(item, ids):
                self._results.setdefault(cve, self._judge(cve, _fixes(item, ids)))
            elif is_affected(item, ids):
                outcome = Outcome(Status.UNKNOWN, "수정 버전이 적혀 있지 않음")
                self._results.setdefault(cve, MicrosoftResult(cve, outcome, ""))
            elif not self._supported and is_affected(item, others):
                # 같은 때나 그 뒤에 나온 수정이 하나도 없으면 영향이 없는 것이 아니라
                # 지원이 끝나 자료에 나오지 않는 것일 수 있다.
                reason = "다른 Windows에는 있지만 이 Windows의 수정이 자료에 없음"
                outcome = Outcome(Status.UNKNOWN, f"{reason}. 지원이 끝났을 수 있음")
                self._results.setdefault(cve, MicrosoftResult(cve, outcome, ""))

    def finish(self) -> tuple[list[MicrosoftResult], str]:
        """판정과, 안전하다고 할 수 없는 이유를 돌려준다."""
        if self._version is None or not (self._old or self._net4):
            return [], "설치된 .NET Framework의 버전을 읽지 못함"
        if self._listed and not self._matched:
            # 이 Windows의 항목이 하나도 없으면 모은 결과는 모두 "다른 Windows에는
            # 있지만"인 확인 필요다. 버리면 취약점 번호와 실제 악용 표시가 빠진다.
            # 이름에 버전이 없는 Windows처럼 자료의 이름과 맞지 않아도 이렇게 된다.
            outcome = Outcome(Status.UNKNOWN, _NET_UNNAMED)
            results = [
                replace(item, outcome=outcome) for item in self._results.values()
            ]
            return results, "자료에 이 Windows의 .NET Framework 항목이 없음"
        return list(self._results.values()), ""

    def _find_ids(self, document: Document) -> tuple[set[str], set[str]]:
        """이 컴퓨터의 제품 번호와, 같은 버전의 다른 Windows 번호를 찾는다.

        Windows Server 2022에는 "3.5 AND 4.8"과 "3.5 AND 4.8.1"이 따로 있다. 3.5만
        보고 고르면 설치하지 않은 4.8.1의 업데이트를 안내하게 된다.
        """
        own = "3.5" if self._old else self._net4
        exact, loose, others = set(), set(), set()
        for item in document["ProductTree"]["FullProductName"]:
            match = _NET_PRODUCT.fullmatch(item["Value"])
            if match is None:
                continue
            self._listed = True
            versions = set(re.split(r" AND |/", match.group("versions")))
            if own not in versions:
                continue
            if _place(match.group("place")) != self._place:
                others.add(item["ProductID"])
                continue
            loose.add(item["ProductID"])
            if not self._old or versions == {own} or self._net4 in versions:
                exact.add(item["ProductID"])
        # Server 2016의 4.8은 "4.8 on ..."으로 따로 나와 3.5와 함께 적힌 줄이 없다.
        return exact or loose, others

    def _judge(self, cve: str, fixes: list[Mapping[str, Any]]) -> MicrosoftResult:
        """3.5나 4.x의 값이 있는 수정을 모두 비교해 가장 나쁜 결과를 쓴다."""
        own = [(fix, parts) for fix in fixes if (parts := self._own_parts(fix))]
        if not own:
            outcome = Outcome(Status.UNKNOWN, "자료의 수정 버전을 읽지 못함")
            return MicrosoftResult(cve, outcome, "")
        results = [
            MicrosoftResult(cve, self._compare(fix, parts), fix_update(fix))
            for fix, parts in own
        ]
        return max(results, key=lambda item: _SEVERITY.index(item.outcome.status))

    def _own_parts(self, fix: Mapping[str, Any]) -> list[str]:
        start = "2.0." if self._old else "4."
        parts = re.split(r" AND | & ", str(fix["FixedBuild"]))
        return [part.strip() for part in parts if part.strip().startswith(start)]

    def _compare(self, fix: Mapping[str, Any], parts: list[str]) -> Outcome:
        fixes = _parse_all(parts)
        if fixes is None or self._version is None:
            return Outcome(Status.UNKNOWN, "자료의 수정 버전을 읽지 못함")
        outcome = _at_least(self._version, max(fixes))
        number = fix_update(fix)
        if outcome.status is Status.AFFECTED and number in self._updates:
            reason = f"업데이트 {number}가 설치됐지만 파일 버전이 {max(fixes)}보다 낮음"
            return Outcome(Status.UNKNOWN, reason)
        return outcome


# Office 업데이트 채널의 번호와 공식 페이지의 이름.
_OFFICE_CHANNELS = {
    "492350f6-3a01-4f97-b9c0-c7c6ddf67d60": "Current Channel",
    "55336b82-a18d-4dd6-b5f6-9e5095c314a6": "Monthly Enterprise Channel",
    "7ffbc6bf-bc32-4f92-8982-f9dd17fd3114": "Semi-Annual Enterprise Channel",
    "b8f9b850-328d-4355-9145-c59439a0c4cf": "Semi-Annual Enterprise Channel (Preview)",
}
_OFFICE_UNSUPPORTED = "이 Office의 종류나 업데이트 채널은 비교하지 못함"
_OFFICE_DOCUMENT = re.compile(r"Microsoft 365 Apps for Enterprise for \d\d-bit Systems")


class OfficeJudge:
    """Office의 빌드를 공식 페이지의 채널별 수정 빌드와 비교한다.

    월간 문서에는 수정 빌드 대신 페이지 주소만 있어, 어떤 취약점이 Office에 영향이
    있는지 확인하는 데만 쓴다.
    """

    def __init__(
        self,
        office: Component,
        system: WindowsInfo,
        releases: Sequence[OfficeRelease],
        cves: Collection[str],
    ) -> None:
        """``releases``는 공식 페이지의 보안 업데이트를 새것부터 나열한 것이다."""
        self._version = office.version
        self._build = office.version.removeprefix("16.0.")
        self._releases = [
            (
                [
                    (name.split(" (receives ")[0], build)
                    for name, build in release.builds
                ],
                release.cves,
            )
            for release in releases
        ]
        self._channels = self._find_channels(office, system)
        self._cves = cves
        self._affected: set[str] = set()

    def _find_channels(self, office: Component, system: WindowsInfo) -> set[str]:
        """비교할 채널을 정한다. 비교할 수 없으면 빈 집합이다."""
        # 페이지에는 Windows Server의 빌드가 따로 있고, 영구 라이선스 제품은 채널이
        # 다르다.
        if system.installation_type != "Client" or "O365" not in office.products:
            return set()
        channel = _OFFICE_CHANNELS.get(office.channel.lower(), "")
        # 채널을 바꾼 뒤 아직 업데이트하지 않았으면 이전 채널의 빌드가 설치돼 있다.
        # 빌드 번호는 채널마다 다르므로 페이지에 있는 빌드면 그 채널로 비교한다.
        found = {
            name
            for builds, _ in self._releases
            for name, build in builds
            if build == self._build
        }
        if channel and (channel in found or not found):
            return {channel}
        return found

    def add(self, document: Document) -> None:
        """월간 문서에서 Microsoft 365 앱에 영향이 있는 취약점을 모은다."""
        ids = {
            item["ProductID"]
            for item in document["ProductTree"]["FullProductName"]
            if _OFFICE_DOCUMENT.fullmatch(item["Value"])
        }
        self._affected.update(
            item["CVE"]
            for item in document["Vulnerability"]
            if item["CVE"] in self._cves and is_affected(item, ids)
        )

    def finish(self) -> tuple[list[MicrosoftResult], str]:
        """판정과, 안전하다고 할 수 없는 이유를 돌려준다."""
        if not self._channels:
            return [], _OFFICE_UNSUPPORTED
        found: dict[str, list[str]] = {cve: [] for cve in self._affected}
        for builds, cves in self._releases:
            own = [f"16.0.{build}" for name, build in builds if name in self._channels]
            for cve in cves:
                if cve in self._cves:
                    found.setdefault(cve, []).extend(own)
        if found and not any(found.values()):
            # 미리 보기처럼 더는 빌드가 나오지 않는 채널이다.
            return [], _OFFICE_UNSUPPORTED
        return [
            MicrosoftResult(cve, self._compare(builds), "")
            for cve, builds in sorted(found.items())
        ], ""

    def _compare(self, builds: list[str]) -> Outcome:
        version, fixes = parse_exact(self._version), _parse_all(builds)
        if not builds:
            reason = "Office 공식 페이지에서 이 취약점의 수정 빌드를 찾지 못함"
            return Outcome(Status.UNKNOWN, reason)
        if version is None or fixes is None:
            return Outcome(Status.UNKNOWN, "버전을 읽지 못함")
        # 월간 채널은 "20625"와 "20527" 계열에 수정이 따로 나온다.
        same = [item for item in fixes if item.branch(3) == version.branch(3)]
        return _at_least(version, max(same or fixes))


# 설치된 4.x 버전은 릴리스 번호로 구분한다. 번호가 이 값 이상이면 그 버전이다.
_NET_RELEASES = (
    (533320, "4.8.1"),
    (528040, "4.8"),
    (461808, "4.7.2"),
    (461308, "4.7.1"),
    (460798, "4.7"),
    (394802, "4.6.2"),
)
_NET_PRODUCT = re.compile(
    r"Microsoft \.NET Framework (?P<versions>.{1,60}?) on (?P<place>.{1,100})"
)
# 달마다 "Windows 11 version 24H2"와 "Windows 11 Version 24H2 for x64-based Systems"를
# 섞어 쓴다.
_PLACE_TAIL = re.compile(
    r" for (?:x64|arm64|32-bit|x86)(?:-based)? systems|\(server core installation\)"
)


def _net_name(component: Component | None) -> str:
    """릴리스 번호로 4.x의 버전 이름을 구한다. 알 수 없으면 빈 문자열이다."""
    if component is None or not component.channel.isdecimal():
        return ""
    number = int(component.channel)
    return next((name for start, name in _NET_RELEASES if number >= start), "")


def _place(name: str) -> str:
    return " ".join(_PLACE_TAIL.sub(" ", name.casefold()).split())


def _fixes(item: Mapping[str, Any], ids: set[str]) -> list[Mapping[str, Any]]:
    return [
        fix
        for fix in item.get("Remediations") or []
        if fix.get("FixedBuild") and ids & set(fix["ProductID"])
    ]


def _parse_all(texts: Iterable[str]) -> list[Version] | None:
    """모두 읽었을 때만 돌려준다. 하나를 빼고 비교하면 안전하다고 잘못 볼 수 있다."""
    versions = [parse_exact(text) for text in texts]
    known = [version for version in versions if version is not None]
    return known if len(known) == len(versions) else None


def _at_least(version: Version, fixed: Version) -> Outcome:
    if version >= fixed:
        return Outcome(Status.NOT_AFFECTED, f"{fixed} 이상", fixed)
    return Outcome(Status.AFFECTED, f"{fixed} 미만", fixed)


def _major(version: Version) -> int:
    return version.tokens[0][1]


type Judge = ProductJudge | NetJudge | OfficeJudge


def make_judge(
    app: MicrosoftApp,
    system: WindowsInfo,
    updates: frozenset[str],
    releases: Sequence[OfficeRelease],
    cves: Collection[str],
) -> Judge:
    """제품에 맞는 비교 방법을 고른다."""
    if app.product:
        kind = EdgeJudge if app.product is _EDGE else ProductJudge
        return kind(app.product, app.version, cves)
    if app.is_office and app.component:
        return OfficeJudge(app.component, system, releases, cves)
    return NetJudge(app, system, updates, cves)
