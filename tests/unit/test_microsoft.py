"""Windows가 아닌 Microsoft 제품의 판정 시험.

자료가 일부 빠지거나 버전을 읽지 못해도 취약한 제품이 안전한 것처럼 나오지 않는지
확인한다. 실제 사이트 대신 만든 응답을 쓴다.
"""

from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest

from kisa_secmatch.feeds.http import FeedError, Fetcher
from kisa_secmatch.feeds.office import parse_office_page
from kisa_secmatch.inventory import App, Component, Inventory, WindowsInfo
from kisa_secmatch.judge.microsoft import compare_builds, find_apps
from kisa_secmatch.models import Finding, Notice, Status, Verdict
from kisa_secmatch.scan_microsoft import MicrosoftScan
from kisa_secmatch.store import Store

PC = WindowsInfo("24H2", "26100.10251", "Client", "AMD64", "Windows 10 Pro")
OLD_PC = WindowsInfo("22H2", "19045.6000", "Client", "AMD64", "Windows 10 Pro")
SERVER = WindowsInfo(
    "21H2", "20348.5000", "Server", "AMD64", "Windows Server 2022 Standard"
)
CORE = WindowsInfo(
    "21H2", "20348.5000", "Server Core", "AMD64", "Windows Server 2022 Standard"
)
MICROSOFT = "Microsoft Corporation"
EDGE = "Microsoft Edge (Chromium-based)"
NET = "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version 24H2"
OFFICE = "Microsoft 365 Apps for Enterprise for 64-bit Systems"
CURRENT = "492350f6-3a01-4f97-b9c0-c7c6ddf67d60"
MONTHLY = "55336b82-a18d-4dd6-b5f6-9e5095c314a6"
HALF_YEAR = "7ffbc6bf-bc32-4f92-8982-f9dd17fd3114"
NET4 = Component("net4", "4.8.9300.0", "533325", "")
NET35 = Component("net35", "2.0.50727.9190", "", "")
CVE, OTHER = "CVE-2026-1000", "CVE-2026-2000"

type Fix = tuple[str, str, str | None]


def app(name: str, version: str, publisher: str = MICROSOFT) -> App:
    return App(name, version, publisher, "machine64", "")


def office(
    version: str, channel: str = CURRENT, products: str = "O365ProPlusRetail"
) -> Component:
    return Component("office", f"16.0.{version}", channel, products)


def document(*fixes: Fix) -> dict[str, Any]:
    """``(CVE, 제품 이름, 수정 버전)``으로 월간 문서를 만든다."""
    names = ["기타", *dict.fromkeys(name for _, name, _ in fixes)]
    items: dict[str, dict[str, Any]] = {}
    for cve, name, build in fixes:
        key = [str(names.index(name))]
        item = items.setdefault(
            cve, {"CVE": cve, "ProductStatuses": [], "Remediations": []}
        )
        item["ProductStatuses"].append({"ProductID": key, "Type": 3})
        if build:
            item["Remediations"].append(
                {
                    "SubType": "Security Update",
                    "FixedBuild": build,
                    "Description": {"Value": "5137282"},
                    "ProductID": key,
                }
            )
    filler = {"FixedBuild": "1.0", "ProductID": ["0"]}
    items["CVE-2000-0001"] = {
        "CVE": "CVE-2000-0001",
        "ProductStatuses": [{"ProductID": ["0"], "Type": 3}],
        "Remediations": [filler],
    }
    tree = [{"ProductID": str(i), "Value": name} for i, name in enumerate(names)]
    return {
        "ProductTree": {"FullProductName": tree},
        "Vulnerability": list(items.values()),
    }


PAGE = """
<h1>Release notes</h1><p>Version 2611 (Build 99999.99999) CVE-2026-9999</p>
<h2 id="december-8-2026">December 8, 2026</h2>
<p>Current Channel: Version 2611 (Build 20625.20206)<br>
Monthly Enterprise Channel: Version 2611 (Build 20625.20204)<br>
Monthly Enterprise Channel: Version 2610 (Build 20527.20278)<br>
Semi-Annual Enterprise Channel (receives Monthly Enterprise Channel builds): \
Version 2610 (Build 20527.20276)<br>
Office LTSC 2024 Volume Licensed: Version 2408 (Build 17932.21216)</p>
<h3>Excel</h3><ul><li><a href="https://example.org/CVE-2026-1000">CVE-2026-1000</a></li></ul>
<h2 id="november-10-2026">November 10, 2026</h2>
<p>Current Channel: Version 2610 (Build 20527.20196)</p>
<h3>Word</h3><ul><li><a href="https://example.org/">CVE-2026-2000</a></li></ul>
<h2>Feedback</h2><p>CVE-2026-9998</p>
"""


class Site:
    """시험용 응답. 값이 없는 달은 오류로 응답한다."""

    def __init__(self, **months: dict[str, Any] | None) -> None:
        self.months = {name.replace("_", "-"): item for name, item in months.items()}
        self.page: str | None = PAGE
        self.requests: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.requests.append(path.rsplit("/", 1)[1])
        if path.endswith("/updates"):
            if not self.months:
                return httpx.Response(503)
            return httpx.Response(200, json={"value": [{"ID": m} for m in self.months]})
        if request.url.host == "learn.microsoft.com":
            return httpx.Response(200, text=self.page) if self.page else _DOWN
        found = self.months[path.rsplit("/", 1)[1]]
        return httpx.Response(200, json=found) if found else _DOWN


_DOWN = httpx.Response(503)


@dataclass
class Judged:
    """제품의 이름과 버전별 판정, 화면에 보여 줄 경고."""

    groups: dict[str, list[Finding]]
    warnings: list[str]
    windows: list[Finding]

    def __getitem__(self, name: str) -> list[Finding]:
        """``name``으로 시작하는 제품의 판정을 돌려준다."""
        (found,) = [v for title, v in self.groups.items() if title.startswith(name)]
        return found


def judge(
    tmp_path: Path,
    site: Site,
    *items: App | Component,
    system: WindowsInfo = PC,
    updates: frozenset[str] = frozenset(),
    cves: tuple[str, ...] = (CVE, OTHER),
    doubt: str = "",
) -> "Judged":
    """Windows를 뺀 제품의 판정을 돌려준다."""
    apps = tuple(item for item in items if isinstance(item, App))
    components = tuple(item for item in items if isinstance(item, Component))
    inventory = Inventory(
        "PC", "2026-12-16T00:00:00Z", system, apps, (), updates, (), components
    )
    notice = Notice("1", "공지", "https://example.org", "2026-12-09", cves)
    warnings: list[str] = []
    store = Store(tmp_path / "feeds.db")
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        scan = MicrosoftScan(
            fetcher, warnings.append, dict.fromkeys(cves, [notice]), {CVE}
        )
        found, _ = find_apps(inventory)
        groups = scan.run(system, updates, found, date(2026, 9, 18), doubt=doubt)
    store.close()
    assert groups[-1][0].startswith("Windows ")
    return Judged(dict(groups[:-1]), warnings, groups[-1][1])


def brief(findings: list[Finding]) -> list[tuple[str, Verdict, str]]:
    return [(item.cve, item.verdict, item.fix) for item in findings]


# 설치 목록에서 제품 찾기


def test_find_apps_uses_exact_names() -> None:
    listed = (
        app("Microsoft Edge", "159.0.1.1"),
        app("Microsoft Visual Studio Code (User)", "1.151.0"),
        app("Windows Subsystem for Linux", "3.0.5.0"),
        app("Microsoft OneDrive", "26.218.1108.6"),
        app("비즈니스용 Microsoft 365 앱 - ko-kr", "16.0.20625.20232"),
        app("Office 16 Click-to-Run Localization Component", "16.0.20625.20232"),
    )
    others = (
        app("Microsoft Edge WebView2 런타임", "159.0.1.1"),
        app("Microsoft Edge Beta", "160.0.1.1"),
        app("Microsoft Edge", "1.0", "Someone"),
        app("Node.js", "16.0.20625.20232", "Node.js Foundation"),
    )
    parts = (office("20625.20232"), NET4)
    inventory = Inventory(
        "PC", "", PC, (*listed, *others), (), frozenset(), (), components=parts
    )
    found, used = find_apps(inventory)
    assert used == set(listed)
    assert {item.name for item in found} == {
        "Microsoft Edge",
        "Visual Studio Code",
        "Windows Subsystem for Linux",
        "OneDrive",
        "Microsoft 365 앱",
        ".NET Framework",
    }


# 버전 비교


@pytest.mark.parametrize(
    ("installed", "expected", "fixed"),
    [
        ("158.0.4370.61", Status.NOT_AFFECTED, "158.0.4370.61"),
        ("159.0.1.1", Status.NOT_AFFECTED, "158.0.4370.61"),
        ("158.0.4370.60", Status.AFFECTED, "158.0.4370.61"),
        # 연장 지원 버전은 같은 계열의 수정 버전과 비교한다.
        ("156.0.4314.140", Status.NOT_AFFECTED, "156.0.4314.140"),
        ("156.0.4314.139", Status.AFFECTED, "156.0.4314.140"),
        # 사이에 있는 157은 연장 지원 버전의 수정보다 높아도 취약하다.
        ("157.0.9999.9", Status.AFFECTED, "158.0.4370.61"),
        ("155.0.9999.9", Status.AFFECTED, "158.0.4370.61"),
        ("", Status.UNKNOWN, None),
        ("알 수 없음", Status.UNKNOWN, None),
    ],
)
def test_builds_are_compared_within_branch(
    installed: str, expected: Status, fixed: str | None
) -> None:
    fixes = ["156.0.4314.140", "158.0.4370.61"]
    for order in (fixes, fixes[::-1]):
        outcome = compare_builds(installed, order, 1)
        assert outcome.status is expected
        assert (str(outcome.fixed) if outcome.fixed else None) == fixed


@pytest.mark.parametrize("fixes", [[], ["https://aka.ms/x"], ["1.0", "latest"]])
def test_unreadable_fix_is_unknown(fixes: list[str]) -> None:
    assert compare_builds("2.0", fixes, 1).status is Status.UNKNOWN


# 월간 자료


@pytest.mark.parametrize(
    ("name", "document_name", "vulnerable", "patched", "fixed"),
    [
        ("Microsoft Edge", EDGE, "158.0.1.1", "158.0.1.2", "158.0.1.2"),
        (
            "Microsoft Visual Studio Code",
            "Visual Studio Code",
            "1.149.0",
            "1.149.1",
            "1.149.1",
        ),
        (
            "Windows Subsystem for Linux",
            "Windows Subsystem for Linux (WSL2)",
            "3.0.4.0",
            "3.0.5.0",
            "3.0.5",
        ),
        (
            "Microsoft OneDrive",
            "OneDrive for Windows",
            "26.189.0928.0006",
            "26.218.1108.0006",
            "26.189.0928.0007",
        ),
    ],
)
def test_product_is_compared_with_monthly_data(
    tmp_path: Path,
    name: str,
    document_name: str,
    vulnerable: str,
    patched: str,
    fixed: str,
) -> None:
    site = Site(**{"2026_Dec": document((CVE, document_name, fixed))})
    for version, verdict in (
        (vulnerable, Verdict.AFFECTED),
        (patched, Verdict.NOT_AFFECTED),
    ):
        groups = judge(tmp_path, site, app(name, version), NET4)
        (finding,) = next(v for k, v in groups.groups.items() if k.endswith(version))
        assert (finding.cve, finding.verdict) == (CVE, verdict)
        assert finding.notices and finding.exploited


def test_only_kisa_vulnerabilities_are_compared(tmp_path: Path) -> None:
    site = Site(**{"2026_Dec": document((CVE, EDGE, "159.0"), (OTHER, EDGE, "159.0"))})
    groups = judge(tmp_path, site, app("Microsoft Edge", "158.0"), cves=(OTHER,))
    assert [f.cve for f in groups["Microsoft Edge 158.0"]] == [OTHER]


def test_vulnerability_without_fix_needs_check(tmp_path: Path) -> None:
    site = Site(**{"2026_Dec": document((CVE, EDGE, None))})
    groups = judge(tmp_path, site, app("Microsoft Edge", "999.0"))
    assert brief(groups["Microsoft Edge 999.0"]) == [(CVE, Verdict.CHECK, "")]


def test_whole_notice_period_is_compared(tmp_path: Path) -> None:
    # WSL과 .NET Framework는 최근 두 달의 자료에 없는 경우가 많다.
    wsl = "Windows Subsystem for Linux (WSL2)"
    site = Site(
        **{
            "2026_Dec": document(),
            "2026_Nov": document(),
            "2026_Oct": document((CVE, wsl, "3.0.5")),
            "2026_Sep": document((OTHER, wsl, "3.0.4")),
            "2026_Aug": None,
        }
    )
    groups = judge(tmp_path, site, app("Windows Subsystem for Linux", "3.0.0"))
    found = groups["Windows Subsystem for Linux 3.0.0"]
    assert {item.cve for item in found} == {CVE, OTHER}
    assert "2026-Aug" not in site.requests
    assert not groups.warnings


@pytest.mark.parametrize("month", ["2026_Dec", "2026_Oct"])
def test_missing_month_is_not_safe(tmp_path: Path, month: str) -> None:
    names = ("2026_Dec", "2026_Nov", "2026_Oct", "2026_Sep")
    site = Site(**{n: None if n == month else document() for n in names})
    groups = judge(
        tmp_path, site, app("Microsoft Edge", "159.0"), NET4, office("20625.20206")
    )
    assert groups.warnings
    for title in (
        "Microsoft Edge 159.0",
        ".NET Framework 4.8.9300.0",
        "Microsoft 365 앱 16.0.20625.20206",
    ):
        assert Verdict.CHECK in {item.verdict for item in groups[title]}
    # Windows는 최근 두 달의 자료만 쓰므로 예전 자료가 없어도 판정할 수 있다.
    reasons = [item.reason for item in groups.windows]
    assert ("Microsoft 자료를 받지 못함" in reasons) is (month == "2026_Dec")


def test_newer_document_replaces_older_fix(tmp_path: Path) -> None:
    # 수정이 불완전하면 다음 달 문서에 같은 취약점의 새 수정 버전이 나온다.
    site = Site(
        **{
            "2026_Nov": document((CVE, EDGE, "157.0")),
            "2026_Dec": document((CVE, EDGE, "158.0")),
        }
    )
    groups = judge(tmp_path, site, app("Microsoft Edge", "157.5"))
    assert brief(groups["Microsoft Edge"]) == [(CVE, Verdict.AFFECTED, "158.0")]


def test_unavailable_list_is_not_safe(tmp_path: Path) -> None:
    groups = judge(tmp_path, Site(), app("Microsoft Edge", "159.0"), NET4)
    assert groups.warnings
    found = groups["Microsoft Edge 159.0"]
    assert [item.verdict for item in found] == [Verdict.CHECK]


def test_unread_notice_is_not_safe(tmp_path: Path) -> None:
    site = Site(**{"2026_Dec": document((CVE, EDGE, "158.0"))})
    edge = app("Microsoft Edge", "159.0")
    groups = judge(tmp_path, site, edge, NET4, doubt="공지를 읽지 못함")
    for title in ("Microsoft Edge 159.0", ".NET Framework 4.8.9300.0"):
        assert groups[title][-1].reason == "공지를 읽지 못함"


# .NET Framework


@pytest.mark.parametrize(
    ("parts", "expected"),
    [
        ([Component("net4", "4.8.9366.0", "533325", "")], Verdict.NOT_AFFECTED),
        ([NET4], Verdict.AFFECTED),
        # 4.x만 고쳐진 경우
        (
            [Component("net4", "4.8.9366.0", "533325", ""), NET35],
            Verdict.AFFECTED,
        ),
        (
            [
                Component("net4", "4.8.9366.0", "533325", ""),
                Component("net35", "2.0.50727.9192", "", ""),
            ],
            Verdict.NOT_AFFECTED,
        ),
        # 3.5만 고쳐진 경우
        ([NET4, Component("net35", "2.0.50727.9192", "", "")], Verdict.AFFECTED),
        # 버전을 읽지 못한 경우
        ([], Verdict.CHECK),
        ([Component("net4", "4.8.9999.0", "", "")], Verdict.CHECK),
        ([Component("net4", "4.8.9999.0", "1", "")], Verdict.CHECK),
        ([NET35], Verdict.CHECK),
    ],
)
def test_net_framework_compares_installed_parts(
    tmp_path: Path, parts: list[Component], expected: Verdict
) -> None:
    fixed = "2.0.50727.9192 AND 3.0.30729.9171 AND 4.8.9366.0"
    site = Site(**{"2026_Dec": document((CVE, NET, fixed))})
    groups = judge(tmp_path, site, *parts)
    assert [item.verdict for item in groups[".NET Framework"]] == [expected]


def test_net_framework_update_number_is_enough(tmp_path: Path) -> None:
    site = Site(**{"2026_Dec": document((CVE, NET, "4.8.9366.0"))})
    groups = judge(tmp_path, site, NET4, updates=frozenset({"KB5137282"}))
    (finding,) = groups[".NET Framework 4.8.9300.0"]
    assert finding.verdict is Verdict.NOT_AFFECTED
    (finding,) = judge(tmp_path, site, NET4)[".NET Framework 4.8.9300.0"]
    assert finding.fix == "4.8.9366.0 KB5137282"


@pytest.mark.parametrize(
    ("system", "release", "name", "expected"),
    [
        (PC, "533325", "4.8.1 on Windows 11 version 24H2", True),
        (PC, "533325", "3.5 AND 4.8.1 on Windows 11 version 25H2", False),
        (PC, "528449", "4.8.1 on Windows 11 version 24H2", False),
        (PC, "533325", "3.5 on Windows 11 version 24H2", False),
        (OLD_PC, "528372", "3.5 AND 4.8 on Windows 10 version 22H2", True),
        (SERVER, "528449", "3.5 AND 4.8 on Windows Server 2022", True),
        (
            SERVER,
            "461814",
            "3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2022",
            True,
        ),
        (SERVER, "461814", "3.5 AND 4.8 on Windows Server 2022", False),
        (
            CORE,
            "528449",
            "3.5 AND 4.8 on Windows Server 2022 (Server Core installation)",
            True,
        ),
        (SERVER, "528449", "3.5 AND 4.8 on Windows Server 2019", False),
    ],
)
def test_net_framework_uses_data_of_this_windows(
    tmp_path: Path, system: WindowsInfo, release: str, name: str, expected: bool
) -> None:
    site = Site(
        **{"2026_Dec": document((CVE, f"Microsoft .NET Framework {name}", "4.9.1.0"))}
    )
    part = Component("net4", "4.8.1.0", release, "")
    found = judge(tmp_path, site, part, system=system)[".NET Framework 4.8.1.0"]
    assert [item.verdict for item in found] == [Verdict.AFFECTED] * expected


def test_separate_fixes_for_both_parts_need_both(tmp_path: Path) -> None:
    place = "on Windows 11 version 24H2"
    fixes = (
        (CVE, f"Microsoft .NET Framework 4.8.1 {place}", "4.8.9300.0"),
        (CVE, f"Microsoft .NET Framework 3.5 {place}", "2.0.50727.9192"),
    )
    for order in (fixes, fixes[::-1]):
        site = Site(**{"2026_Dec": document(*order)})
        groups = judge(tmp_path / order[0][2], site, NET4, NET35)
        found = groups[".NET Framework"]
        assert [item.verdict for item in found] == [Verdict.AFFECTED]


# Office


@pytest.mark.parametrize(
    ("build", "channel", "expected", "fix"),
    [
        ("20625.20206", CURRENT, Verdict.NOT_AFFECTED, "20625.20206"),
        ("20712.10000", CURRENT, Verdict.NOT_AFFECTED, "20625.20206"),
        ("20625.20205", CURRENT, Verdict.AFFECTED, "20625.20206"),
        # 현재 채널에서는 이전 달의 최신 빌드도 취약하다.
        ("20527.20999", CURRENT, Verdict.AFFECTED, "20625.20206"),
        # 다른 채널의 번호와 비교하면 취약하다고 나온다.
        ("20625.20204", MONTHLY, Verdict.NOT_AFFECTED, "20625.20204"),
        ("20527.20278", MONTHLY, Verdict.NOT_AFFECTED, "20527.20278"),
        ("20527.20277", MONTHLY, Verdict.AFFECTED, "20527.20278"),
        ("20527.20276", HALF_YEAR, Verdict.NOT_AFFECTED, "20527.20276"),
        ("20527.20275", HALF_YEAR.upper(), Verdict.AFFECTED, "20527.20276"),
    ],
)
def test_office_uses_build_of_own_channel(
    tmp_path: Path, build: str, channel: str, expected: Verdict, fix: str
) -> None:
    site = Site(**{"2026_Dec": document((CVE, OFFICE, "https://aka.ms/x"))})
    groups = judge(tmp_path, site, office(build, channel), cves=(CVE,))
    (finding,) = groups[f"Microsoft 365 앱 16.0.{build}"]
    assert (finding.cve, finding.verdict) == (CVE, expected)
    assert str(finding.evidence[0].outcome.fixed) == f"16.0.{fix}"


@pytest.mark.parametrize(
    ("part", "system"),
    [
        (office("20625.20206", products="ProPlus2024Volume"), PC),
        (office("20625.20206", "5440fd1f-7ecb-4221-8110-145efaa6372f"), PC),
        (office("20625.20206", ""), PC),
        (office("20625.20206"), SERVER),
    ],
)
def test_other_office_is_one_check(
    tmp_path: Path, part: Component, system: WindowsInfo
) -> None:
    site = Site(**{"2026_Dec": document((CVE, OFFICE, "https://aka.ms/x"))})
    groups = judge(tmp_path, site, part, system=system)
    found = groups["Microsoft 365 앱 16.0.20625.20206"]
    assert [(f.cve, f.verdict) for f in found] == [("", Verdict.CHECK)]


def test_office_vulnerability_missing_from_page_needs_check(tmp_path: Path) -> None:
    missing = "CVE-2026-3000"
    site = Site(**{"2026_Dec": document((missing, OFFICE, "https://aka.ms/x"))})
    groups = judge(tmp_path, site, office("20712.1000"), cves=(CVE, missing))
    found = brief(groups["Microsoft 365 앱 16.0.20712.1000"])
    assert [item[:2] for item in found] == [
        (CVE, Verdict.NOT_AFFECTED),
        (missing, Verdict.CHECK),
    ]


def test_office_channel_missing_from_release_needs_check(tmp_path: Path) -> None:
    # 11월 항목에는 월간 엔터프라이즈 채널의 빌드가 없다.
    site = Site(**{"2026_Dec": document()})
    part = office("20625.20204", MONTHLY)
    groups = judge(tmp_path, site, part, cves=(OTHER,))
    found = groups["Microsoft 365 앱 16.0.20625.20204"]
    assert [item.verdict for item in found] == [Verdict.CHECK]


@pytest.mark.parametrize("page", [None, "<h2>공지</h2>", PAGE.replace("Version", "v")])
def test_unreadable_office_page_is_not_safe(tmp_path: Path, page: str | None) -> None:
    site = Site(**{"2026_Dec": document()})
    site.page = page
    groups = judge(tmp_path, site, office("20712.1000"))
    found = groups["Microsoft 365 앱 16.0.20712.1000"]
    assert [item.verdict for item in found] == [Verdict.CHECK]
    assert groups.warnings


def test_office_page_is_read_by_date() -> None:
    december, november = parse_office_page(PAGE.encode())
    assert december.date == "December 8, 2026"
    assert december.cves == {"CVE-2026-1000"}
    assert len(december.builds) == 5
    assert november.builds == [("Current Channel", "20527.20196")]
    assert november.cves == {"CVE-2026-2000"}


@pytest.mark.parametrize(
    "change",
    [("(Build", "(build"), ("CVE-2026-1000", "CVE"), ("December 8, 2026", "12월")],
)
def test_changed_office_page_is_error(change: tuple[str, str]) -> None:
    page = PAGE.replace(*change)
    if change[0].startswith("December"):
        page = page.replace("November 10, 2026", "11월")
    with pytest.raises(FeedError):
        parse_office_page(page.encode())


def test_recent_document_is_refreshed_more_often(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = ("2026_Dec", "2026_Nov", "2026_Oct")
    site = Site(**{name: document() for name in names})
    monkeypatch.setattr("time.time", lambda: 0.0)
    judge(tmp_path, site)
    site.requests.clear()
    monkeypatch.setattr("time.time", lambda: 24 * 3600.0)
    judge(tmp_path, site)
    assert sorted(name for name in site.requests if name != "updates") == [
        "2026-Dec",
        "2026-Nov",
    ]
