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
from kisa_secmatch.judge.microsoft import find_apps
from kisa_secmatch.models import Finding, Notice, NoticeRow, Verdict
from kisa_secmatch.scan_microsoft import MicrosoftScan
from kisa_secmatch.store import Store

PC = WindowsInfo("24H2", "26100.10251", "Client", "AMD64", "Windows 10 Pro")
OLD_PC = WindowsInfo("22H2", "19045.6000", "Client", "AMD64", "Windows 10 Pro")
SERVER = WindowsInfo(
    "21H2", "20348.5000", "Server", "AMD64", "Windows Server 2022 Standard"
)
UNNAMED = WindowsInfo("", "17763.5000", "Client", "AMD64", "Windows 10 Enterprise LTSC")
# 2026년 10월에 연장 지원이 끝났다.
ENDED_SERVER = WindowsInfo(
    "", "9600.23470", "Server", "AMD64", "Windows Server 2012 R2 Standard"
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
    notices: tuple[Notice, ...] = (),
    oldest: date = date(2026, 9, 18),
    doubt: str = "",
) -> "Judged":
    """Windows를 뺀 제품의 판정을 돌려준다."""
    apps = tuple(item for item in items if isinstance(item, App))
    components = tuple(item for item in items if isinstance(item, Component))
    inventory = Inventory(
        "PC", "2026-12-16T00:00:00Z", system, apps, (), updates, (), components
    )
    notices = notices or (notice("정기 보안 공지", *cves),)
    warnings: list[str] = []
    store = Store(tmp_path / "feeds.db")
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        scan = MicrosoftScan(fetcher, warnings.append, notices, {CVE})
        found, _ = find_apps(inventory)
        groups = scan.run(system, updates, found, oldest, doubt=doubt)
    store.close()
    assert groups[-1][0].startswith("Windows ")
    return Judged(dict(groups[:-1]), warnings, groups[-1][1])


def notice(title: str, *cves: str, **values: Any) -> Notice:
    return Notice(title, title, "https://example.org", "2026-12-09", cves, **values)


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
        ".NET Framework 4.8.1",
    }


# Edge. 자료에는 안정 버전과 연장 지원 버전의 수정이 구분 없이 적혀 있다.


def edge_site() -> Site:
    """158이 안정 버전, 156이 연장 지원 버전일 때의 문서를 만든다."""
    november = document(("CVE-2026-0011", EDGE, "156.0.4314.98"))
    december = document(
        (CVE, EDGE, "156.0.4314.127"),
        (CVE, EDGE, "158.0.4370.61"),
        (OTHER, EDGE, "156.0.4314.127"),
        ("CVE-2026-0012", EDGE, "156.0.4314.140"),
        ("CVE-2026-0012", EDGE, "159.0.4402.55"),
    )
    return Site(**{"2026_Dec": december, "2026_Nov": november})


@pytest.mark.parametrize(
    ("installed", "both", "extended_only"),
    [
        ("159.0.4402.55", Verdict.NOT_AFFECTED, Verdict.NOT_AFFECTED),
        ("159.0.4402.40", Verdict.NOT_AFFECTED, Verdict.CHECK),
        ("158.0.4370.61", Verdict.NOT_AFFECTED, Verdict.CHECK),
        ("158.0.4370.60", Verdict.AFFECTED, Verdict.CHECK),
        # 연장 지원 버전의 수정보다 높아도 안정 버전 157은 고쳐지지 않았다.
        ("157.0.9999.9", Verdict.AFFECTED, Verdict.CHECK),
        ("156.0.4314.127", Verdict.NOT_AFFECTED, Verdict.NOT_AFFECTED),
        ("156.0.4314.126", Verdict.AFFECTED, Verdict.AFFECTED),
        ("155.0.9999.9", Verdict.AFFECTED, Verdict.AFFECTED),
        ("", Verdict.CHECK, Verdict.CHECK),
        ("알 수 없음", Verdict.CHECK, Verdict.CHECK),
    ],
)
def test_edge_channels_are_not_mixed(
    tmp_path: Path, installed: str, both: Verdict, extended_only: Verdict
) -> None:
    groups = judge(tmp_path, edge_site(), app("Microsoft Edge", installed))
    found = {item.cve: item.verdict for item in groups["Microsoft Edge"]}
    assert found == {CVE: both, OTHER: extended_only}


@pytest.mark.parametrize(
    ("installed", "expected"),
    [
        # 연장 지원 버전의 최신 빌드. 안정 버전의 수정만 적힌 취약점은 알 수 없다.
        ("156.0.4314.140", Verdict.CHECK),
        ("156.0.4314.139", Verdict.AFFECTED),
        ("157.0.4341.99", Verdict.AFFECTED),
    ],
)
def test_newest_extended_edge_needs_check(
    tmp_path: Path, installed: str, expected: Verdict
) -> None:
    site = edge_site()
    site.months["2026-Nov"] = document((CVE, EDGE, "157.0.5000.1"))
    site.months["2026-Dec"] = document(
        ("CVE-2026-0012", EDGE, "156.0.4314.140"),
        ("CVE-2026-0012", EDGE, "159.0.4402.55"),
        ("CVE-2026-0013", EDGE, "156.0.4314.98"),
    )
    groups = judge(tmp_path, site, app("Microsoft Edge", installed), cves=(CVE,))
    assert [item.verdict for item in groups["Microsoft Edge"]] == [expected]


def test_replaced_extended_edge_is_affected(tmp_path: Path) -> None:
    # 156이 연장 지원 버전이 된 뒤 152와, 연장 지원 버전이 아닌 153의 마지막 빌드
    site = Site(
        **{
            "2026_Dec": document(
                (CVE, EDGE, "158.0.1.1"),
                (OTHER, EDGE, "156.0.1.9"),
                (OTHER, EDGE, "158.0.1.1"),
            ),
            "2026_Nov": document(
                ("CVE-2026-0011", EDGE, "152.0.1.9"),
                ("CVE-2026-0011", EDGE, "155.0.1.1"),
                ("CVE-2026-0012", EDGE, "153.0.1.9"),
                ("CVE-2026-0012", EDGE, "155.0.1.1"),
            ),
        }
    )
    for build, verdict in (
        ("152.0.1.9", Verdict.AFFECTED),
        ("153.0.1.9", Verdict.AFFECTED),
        ("156.0.1.9", Verdict.CHECK),
    ):
        groups = judge(tmp_path, site, app("Microsoft Edge", build), cves=(CVE,))
        assert [item.verdict for item in groups["Microsoft Edge"]] == [verdict]


def test_odd_edge_version_is_not_extended(tmp_path: Path) -> None:
    site = Site(
        **{
            "2026_Dec": document(
                (CVE, EDGE, "153.0.1.1"),
                (OTHER, EDGE, "153.0.1.1"),
                (OTHER, EDGE, "155.0.1.9"),
            )
        }
    )
    groups = judge(tmp_path, site, app("Microsoft Edge", "154.0.1.1"), cves=(CVE,))
    assert brief(groups["Microsoft Edge"])[0][1] is Verdict.NOT_AFFECTED


def test_old_stable_fix_is_enough_without_extended_release(tmp_path: Path) -> None:
    site = Site(
        **{
            "2026_Dec": document(("CVE-2026-0012", EDGE, "159.0.1.9")),
            "2026_Nov": document((CVE, EDGE, "157.0.1.1"), (OTHER, EDGE, "158.0.9.9")),
        }
    )
    groups = judge(tmp_path, site, app("Microsoft Edge", "158.0.1.1"), cves=(CVE,))
    assert brief(groups["Microsoft Edge"])[0][1] is Verdict.NOT_AFFECTED


@pytest.mark.parametrize("build", ["https://aka.ms/x", "latest"])
def test_unreadable_fix_needs_check(tmp_path: Path, build: str) -> None:
    site = Site(**{"2026_Dec": document((CVE, EDGE, "1.0"), (CVE, EDGE, build))})
    groups = judge(tmp_path, site, app("Microsoft Edge", "999.0"))
    assert [item.verdict for item in groups["Microsoft Edge"]] == [Verdict.CHECK]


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


def test_highest_of_several_fixes_is_needed(tmp_path: Path) -> None:
    code = "Visual Studio Code"
    for fixes in (("1.145.3", "1.149.1"), ("1.149.1", "1.145.3")):
        site = Site(**{"2026_Dec": document(*((CVE, code, fix) for fix in fixes))})
        groups = judge(
            tmp_path / fixes[0], site, app(f"Microsoft {code}", "1.146.0"), NET4
        )
        assert brief(groups[code]) == [(CVE, Verdict.AFFECTED, "1.149.1")]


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
    wsl_app = app("Windows Subsystem for Linux", "3.0.0")
    groups = judge(tmp_path, site, wsl_app, NET4)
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
        ".NET Framework 4.8.1 4.8.9300.0",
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
    for title in ("Microsoft Edge 159.0", ".NET Framework 4.8.1 4.8.9300.0"):
        assert groups[title][-1].reason == "공지를 읽지 못함"


# .NET Framework

PATCHED4 = Component("net4", "4.8.9366.0", "533325", "")
PATCHED35 = Component("net35", "2.0.50727.9192", "", "")
NET_FIX = "2.0.50727.9192 AND 3.0.30729.9171 AND 4.8.9366.0"


def net_verdicts(found: Judged) -> dict[str, list[Verdict]]:
    return {
        title.rsplit(" ", 1)[0]: [item.verdict for item in findings]
        for title, findings in found.groups.items()
    }


@pytest.mark.parametrize("separator", [" AND ", " & "])
@pytest.mark.parametrize(
    ("net4", "net35", "expected"),
    [
        (PATCHED4, PATCHED35, (Verdict.NOT_AFFECTED, Verdict.NOT_AFFECTED)),
        (NET4, PATCHED35, (Verdict.AFFECTED, Verdict.NOT_AFFECTED)),
        (PATCHED4, NET35, (Verdict.NOT_AFFECTED, Verdict.AFFECTED)),
    ],
)
def test_net_framework_parts_are_judged_separately(
    tmp_path: Path,
    separator: str,
    net4: Component,
    net35: Component,
    expected: tuple[Verdict, Verdict],
) -> None:
    fixed = NET_FIX.replace(" AND ", separator)
    site = Site(**{"2026_Dec": document((CVE, NET, fixed))})
    found = net_verdicts(judge(tmp_path, site, net4, net35))
    assert found == {
        ".NET Framework 4.8.1": [expected[0]],
        ".NET Framework 3.5": [expected[1]],
    }


@pytest.mark.parametrize(
    "parts",
    [
        [],
        [Component("net4", "", "", "")],
        [Component("net4", "4.8.9999.0", "", "")],
        [Component("net4", "4.8.9999.0", "1", "")],
        [PATCHED4, Component("net35", "", "", "")],
        [PATCHED35],
    ],
)
def test_unread_net_framework_is_not_safe(
    tmp_path: Path, parts: list[Component]
) -> None:
    # 관련된 취약점이 자료에 없어도 버전을 모른다고 알려야 한다.
    for fixes in ([], [(CVE, NET, NET_FIX)]):
        site = Site(**{"2026_Dec": document(*fixes)})
        groups = judge(tmp_path / str(len(fixes)), site, *parts).groups.values()
        reasons = [item.reason for found in groups for item in found]
        assert any("버전을 읽지 못함" in reason for reason in reasons)


def test_installed_update_with_old_files_needs_check(tmp_path: Path) -> None:
    # 업데이트를 설치한 뒤 3.5 기능을 켜면 파일은 예전 버전이다.
    site = Site(**{"2026_Dec": document((CVE, NET, NET_FIX))})
    groups = judge(tmp_path, site, PATCHED4, NET35, updates=frozenset({"KB5137282"}))
    assert [item.verdict for item in groups[".NET Framework 3.5"]] == [Verdict.CHECK]
    assert [item.verdict for item in groups[".NET Framework 4.8.1"]] == [
        Verdict.NOT_AFFECTED
    ]
    groups = judge(tmp_path, site, NET4)
    (finding,) = groups[".NET Framework 4.8.1"]
    assert finding.fix == "4.8.9366.0 KB5137282"


@pytest.mark.parametrize(
    ("system", "release", "name", "expected"),
    [
        (PC, "533325", "4.8.1 on Windows 11 version 24H2", "own"),
        # 달마다 이름을 다르게 적는다.
        (PC, "533325", "4.8.1 on Windows 11 Version 24H2 for x64-based Systems", "own"),
        (PC, "533325", "3.5 AND 4.8.1 on Windows 11 version 25H2", "other"),
        (PC, "528449", "4.8.1 on Windows 11 version 24H2", "none"),
        (PC, "533325", "3.5 on Windows 11 version 24H2", "none"),
        (OLD_PC, "528372", "3.5 AND 4.8 on Windows 10 version 22H2", "own"),
        (
            OLD_PC,
            "528372",
            "3.5 AND 4.8 on Windows 10 Version 22H2 for 32-bit Systems",
            "own",
        ),
        (SERVER, "528449", "3.5 AND 4.8 on Windows Server 2022", "own"),
        (
            SERVER,
            "461814",
            "3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2022",
            "own",
        ),
        (SERVER, "461814", "3.5 AND 4.8 on Windows Server 2022", "none"),
        (
            CORE,
            "528449",
            "3.5 AND 4.8 on Windows Server 2022 (Server Core installation)",
            "own",
        ),
        (SERVER, "528449", "3.5 AND 4.8 on Windows Server 2019", "other"),
        # 이름에 버전이 없는 Windows
        (UNNAMED, "528449", "3.5 AND 4.8 on Windows 10 version 1809", "other"),
    ],
)
def test_net_framework_uses_data_of_this_windows(
    tmp_path: Path, system: WindowsInfo, release: str, name: str, expected: str
) -> None:
    site = Site(
        **{"2026_Dec": document((CVE, f"Microsoft .NET Framework {name}", "4.9.1.0"))}
    )
    part = Component("net4", "4.8.1.0", release, "")
    (found,) = judge(tmp_path, site, part, system=system).groups.values()
    found_brief = [(item.cve, item.verdict) for item in found]
    if expected == "own":
        assert found_brief == [(CVE, Verdict.AFFECTED)]
        return
    # 같은 버전이 다른 Windows에만 있으면 그 취약점도 확인 필요로 남는다.
    cves = [CVE, ""] if expected == "other" else [""]
    assert found_brief == [(cve, Verdict.CHECK) for cve in cves]
    assert "항목이 없음" in found[-1].reason
    if expected == "other":
        assert "Windows 이름이 다를 수 있음" in found[0].reason
        assert found[0].notices and found[0].exploited


def test_net_framework_without_fix_needs_check(tmp_path: Path) -> None:
    site = Site(**{"2026_Dec": document((CVE, NET, None))})
    assert brief(judge(tmp_path, site, PATCHED4)[".NET"]) == [(CVE, Verdict.CHECK, "")]


def test_net_framework_35_can_have_own_update(tmp_path: Path) -> None:
    # Windows 11 26H1에는 3.5와 4.8.1의 업데이트가 따로 있다.
    place = "on Windows 11 version 24H2"
    fixes = (
        (CVE, f"Microsoft .NET Framework 4.8.1 {place}", "4.8.9366.0"),
        (CVE, f"Microsoft .NET Framework 3.5 {place}", "2.0.50727.9192"),
    )
    site = Site(**{"2026_Dec": document(*fixes)})
    found = net_verdicts(judge(tmp_path, site, PATCHED4, NET35))
    assert found[".NET Framework 4.8.1"] == [Verdict.NOT_AFFECTED]
    assert found[".NET Framework 3.5"] == [Verdict.AFFECTED]


def test_every_matching_update_is_needed(tmp_path: Path) -> None:
    place = "on Windows 11 version 24H2"
    fixes = (
        (CVE, f"Microsoft .NET Framework 4.8.1 {place}", "4.8.9300.0"),
        (CVE, f"Microsoft .NET Framework 4.8.1 {place} for x64-based Systems", "4.9"),
    )
    for order in (fixes, fixes[::-1]):
        site = Site(**{"2026_Dec": document(*order)})
        found = net_verdicts(judge(tmp_path / order[0][2], site, NET4))
        assert found == {".NET Framework 4.8.1": [Verdict.AFFECTED]}


def test_net_framework_35_ignores_other_combination(tmp_path: Path) -> None:
    # Server 2022에는 4.8과 4.8.1의 업데이트가 따로 있다.
    place = "on Windows Server 2022"
    fixes = (
        (CVE, f"Microsoft .NET Framework 3.5 AND 4.8 {place}", "2.0.1.1 AND 4.8.1.1"),
        (CVE, f"Microsoft .NET Framework 3.5 AND 4.8.1 {place}", "2.0.1.9 AND 4.8.9.9"),
    )
    parts = (
        Component("net4", "4.8.1.1", "528449", ""),
        Component("net35", "2.0.1.1", "", ""),
    )
    for order in (fixes, fixes[::-1]):
        site = Site(**{"2026_Dec": document(*order)})
        found = net_verdicts(judge(tmp_path / order[0][2], site, *parts, system=SERVER))
        assert found == {
            ".NET Framework 4.8": [Verdict.NOT_AFFECTED],
            ".NET Framework 3.5": [Verdict.NOT_AFFECTED],
        }


def test_ended_windows_is_not_safe(tmp_path: Path) -> None:
    # 지원이 끝난 Windows는 다른 Windows의 취약점에서 빠진다.
    other_place = NET.replace("24H2", "25H2")
    new, old = "CVE-2026-3000", CVE
    site = Site(
        **{
            "2026_Dec": document((new, other_place, "4.8.9999.0")),
            "2026_Nov": document(
                (old, NET, "4.8.9366.0"), (OTHER, other_place, "4.8.9366.0")
            ),
        }
    )
    groups = judge(tmp_path, site, PATCHED4, cves=(old, new, OTHER))
    found = {item.cve: item.verdict for item in groups[".NET Framework"]}
    # 11월에는 이 Windows의 수정이 있으므로, 그때 빠진 것은 영향이 없는 것이다.
    assert found == {old: Verdict.NOT_AFFECTED, new: Verdict.CHECK}


def test_ended_windows_without_own_lines_keeps_vulnerabilities(tmp_path: Path) -> None:
    # 지원이 끝난 다음 달부터는 이 Windows의 .NET Framework 항목이 문서에 하나도
    # 없다. 공지 기간을 줄이면 이 Windows가 나온 마지막 문서를 보지 않게 된다.
    other = "Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2016"
    months = {"2026_Dec": document((CVE, other, "4.8.4813.0")), "2026_Nov": document()}
    site = Site(**months)
    part = Component("net4", "4.8.4811.0", "528049", "")
    groups = judge(tmp_path, site, part, system=ENDED_SERVER, oldest=date(2026, 11, 21))
    found = groups[".NET Framework"]
    assert {item.verdict for item in found} == {Verdict.CHECK}
    (vulnerable,) = [item for item in found if item.cve == CVE]
    assert vulnerable.notices and vulnerable.exploited
    assert "지원이 끝났거나" in vulnerable.reason
    assert any("항목이 없음" in item.reason for item in found)


def test_other_net_framework_version_is_not_ended(tmp_path: Path) -> None:
    other = "Microsoft .NET Framework 3.5 AND 4.8 on Windows 10 version 22H2"
    site = Site(
        **{
            "2026_Dec": document((OTHER, other, "4.8.4813.0")),
            "2026_Nov": document((CVE, NET, "4.8.9366.0")),
        }
    )
    (finding,) = judge(tmp_path, site, PATCHED4)[".NET Framework"]
    assert finding.cve == CVE


@pytest.mark.parametrize(
    ("version", "expected"),
    [("2.0.50727.8990", Verdict.NOT_AFFECTED), ("2.0.50727.1", Verdict.AFFECTED)],
)
def test_net_framework_35_without_exact_line(
    tmp_path: Path, version: str, expected: Verdict
) -> None:
    # Server 2016의 4.8은 "4.8 on ..."으로 따로 나오고 3.5와 함께 적힌 줄이 없다.
    place = "on Windows Server 2022"
    fixes = (
        (
            CVE,
            f"Microsoft .NET Framework 3.5 AND 4.6.2/4.7 {place}",
            "2.0.50727.8990 AND 4.7.4152.0",
        ),
        (CVE, f"Microsoft .NET Framework 4.8 {place}", "4.8.4813.0"),
    )
    parts = (
        Component("net4", "4.8.4813.0", "528449", ""),
        Component("net35", version, "", ""),
    )
    site = Site(**{"2026_Dec": document(*fixes)})
    found = net_verdicts(judge(tmp_path, site, *parts, system=SERVER))
    assert found == {
        ".NET Framework 4.8": [Verdict.NOT_AFFECTED],
        ".NET Framework 3.5": [expected],
    }


def test_split_fixes_of_one_line_are_matched_by_part(tmp_path: Path) -> None:
    # 7월 문서는 한 제품의 수정을 3.5용과 4.8.1용 두 줄로 나눠 적었다.
    fixes = ((CVE, NET, "2.0.50727.9192"), (CVE, NET, "4.8.9366.0"))
    site = Site(**{"2026_Dec": document(*fixes)})
    found = net_verdicts(judge(tmp_path, site, PATCHED4, PATCHED35))
    assert found == {
        ".NET Framework 4.8.1": [Verdict.NOT_AFFECTED],
        ".NET Framework 3.5": [Verdict.NOT_AFFECTED],
    }
    site = Site(**{"2026_Dec": document((CVE, NET, "2.0.50727.9192"))})
    (finding,) = judge(tmp_path / "one", site, PATCHED4)[".NET Framework"]
    assert finding.verdict is Verdict.CHECK


def test_month_without_net_framework_is_not_a_problem(tmp_path: Path) -> None:
    site = Site(**{"2026_Dec": document(), "2026_Nov": document()})
    assert not judge(tmp_path, site, NET4)[".NET Framework"]


# 공지의 취약점을 월간 자료에서 찾지 못한 경우


def row(product: str, *cves: str) -> NoticeRow:
    return NoticeRow(cves, product, "159.0 미만", "159.0")


@pytest.mark.parametrize(
    ("listed", "expected"),
    [
        (notice("Microsoft 제품 권고", OTHER, rows=(row("Microsoft Edge", OTHER),)), 1),
        (notice("MS 제품 권고", OTHER, rows=(row("Edge"),)), 1),
        (notice("Microsoft Edge 업데이트 권고", OTHER), 1),
        (notice("MS 정기 업데이트 권고", OTHER, unread="MS Edge"), 1),
        (notice("Microsoft Edge 업데이트 권고"), 1),
        (notice("Microsoft 제품 권고", rows=(row("Edge (Chromium 기반)"),)), 1),
        (notice("Google 제품 권고", OTHER, rows=(row("Google Chrome"),)), 1),
        # 표의 줄에 취약점이 일부만 적힌 경우
        (
            notice("Microsoft 제품 권고", CVE, OTHER, rows=(row("Edge", CVE),)),
            1,
        ),
        # 자료에 있는 취약점
        (notice("Microsoft Edge 업데이트 권고", CVE), 0),
        (notice("Google 제품 권고", OTHER, rows=(row("ChromeOS Flex"),)), 0),
        # 다른 제품
        (notice("OpenSSH 권고", OTHER, rows=(row("Alpine Linux edge"),)), 0),
        (
            notice(
                "Microsoft 제품 권고",
                CVE,
                OTHER,
                rows=(row("Edge", CVE), row("Exchange", OTHER)),
            ),
            0,
        ),
        (notice("Cisco 제품 권고", OTHER, rows=(row("Edge Router", OTHER),)), 0),
        # 번호 없이 본문에서만 언급한 일반적인 안내
        (notice("보안 점검 권고", text="Microsoft Edge를 최신으로 유지"), 0),
    ],
)
def test_notice_missing_from_data_needs_check(
    tmp_path: Path, listed: Notice, expected: int
) -> None:
    site = Site(**{"2026_Dec": document((CVE, EDGE, "158.0"))})
    edge = app("Microsoft Edge", "159.0")
    groups = judge(tmp_path, site, edge, notices=(listed,))
    found = [item for item in groups["Microsoft Edge"] if item.verdict is Verdict.CHECK]
    assert len(found) == expected
    assert all(item.notices == (listed,) for item in found)


def test_missing_vulnerability_without_product_is_reported(tmp_path: Path) -> None:
    site = Site(**{"2026_Dec": document((CVE, EDGE, "158.0"))})
    monthly = notice("MS 12월 정기 보안 업데이트 권고", CVE, OTHER)
    warnings = judge(tmp_path, site, NET4, notices=(monthly,)).warnings
    assert [OTHER in text for text in warnings] == [True]
    partly = notice("MS 제품 권고", CVE, OTHER, rows=(row("Exchange", CVE),))
    warnings = judge(tmp_path, site, NET4, notices=(partly,)).warnings
    assert [OTHER in text for text in warnings] == [True]
    for other in (
        notice("다른 제품 보안 업데이트 권고", OTHER),
        notice("Microsoft 제품 권고", OTHER, rows=(row("Exchange"),)),
        # 표에 다른 Microsoft 제품이라고 적혀 있다.
        notice("Microsoft 제품 권고", OTHER, rows=(row("Exchange", OTHER),)),
    ):
        assert not judge(tmp_path, site, NET4, notices=(other,)).warnings


def test_missing_month_is_not_repeated_for_notice(tmp_path: Path) -> None:
    site = Site(**{"2026_Dec": document(), "2026_Nov": None})
    listed = notice("Microsoft Edge 업데이트 권고", OTHER)
    edge = app("Microsoft Edge", "159.0")
    (finding,) = judge(tmp_path, site, edge, notices=(listed,))["Microsoft Edge"]
    assert "받지 못해" in finding.reason


def test_list_with_only_early_document_is_not_safe(tmp_path: Path) -> None:
    site = Site(**{"Dec_2026": document()})
    groups = judge(tmp_path, site, app("Microsoft Edge", "159.0"))
    assert groups.warnings
    assert [item.verdict for item in groups["Microsoft Edge"]] == [Verdict.CHECK]


def test_early_document_is_used(tmp_path: Path) -> None:
    # 정기 업데이트보다 먼저 공개한 취약점은 "Dec-2026" 문서에만 있다.
    site = Site(
        **{
            "Dec_2026": document((CVE, EDGE, "159.0")),
            "2026_Dec": document(),
            "2026_Nov": document(),
        }
    )
    groups = judge(tmp_path, site, app("Microsoft Edge", "158.0"), cves=(CVE,))
    assert brief(groups["Microsoft Edge"])[0][1] is Verdict.AFFECTED
    assert site.requests[-3:] == ["2026-Dec", "Dec-2026", "2026-Nov"]
    # Windows가 없는 문서이므로 Windows의 결과에는 쓰지 않는다.
    assert not groups.warnings


def test_early_document_may_have_no_fix(tmp_path: Path) -> None:
    early = document((CVE, EDGE, None))
    early["Vulnerability"] = [
        item for item in early["Vulnerability"] if item["CVE"] == CVE
    ]
    site = Site(**{"Dec_2026": early, "2026_Nov": document()})
    groups = judge(tmp_path, site, app("Microsoft Edge", "159.0"), NET4)
    assert brief(groups["Microsoft Edge"]) == [(CVE, Verdict.CHECK, "")]
    assert not groups.warnings
    site = Site(**{"2026_Dec": early, "2026_Nov": document()})
    assert judge(tmp_path / "regular", site, NET4).warnings


def test_short_period_still_reads_two_months(tmp_path: Path) -> None:
    names = ("2026_Dec", "2026_Nov", "2026_Oct")
    site = Site(**{name: document() for name in names})
    judge(tmp_path, site, oldest=date(2026, 12, 10))
    assert site.requests[1:] == ["2026-Dec", "2026-Nov"]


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
    ("build", "channel", "expected"),
    [
        # 채널을 바꾼 뒤 아직 업데이트하지 않으면 이전 채널의 빌드가 남아 있다.
        ("20527.20278", CURRENT, Verdict.NOT_AFFECTED),
        ("20527.20196", MONTHLY, Verdict.AFFECTED),
        # 채널을 모르더라도 페이지에 있는 빌드면 그 채널로 비교한다.
        ("20625.20206", "", Verdict.NOT_AFFECTED),
        # 페이지에 없는 빌드는 설정된 채널로 비교한다.
        ("20527.20290", CURRENT, Verdict.AFFECTED),
    ],
)
def test_office_build_of_previous_channel(
    tmp_path: Path, build: str, channel: str, expected: Verdict
) -> None:
    site = Site(**{"2026_Dec": document()})
    groups = judge(tmp_path, site, office(build, channel), cves=(CVE,))
    assert [item.verdict for item in groups["Microsoft 365"]] == [expected]


def test_office_release_for_other_channel_is_not_the_end(tmp_path: Path) -> None:
    # 일부 채널에만 나온 긴급 업데이트가 맨 위에 있을 때
    urgent = """<h2>December 15, 2026</h2>
    <p>Monthly Enterprise Channel: Version 2611 (Build 20625.20300)</p>
    <a>CVE-2026-3000</a><h2>December 8, 2026</h2>"""
    site = Site(**{"2026_Dec": document()})
    site.page = PAGE.replace('<h2 id="december-8-2026">December 8, 2026</h2>', urgent)
    groups = judge(
        tmp_path, site, office("20527.20196"), cves=(CVE, OTHER, "CVE-2026-3000")
    )
    found = {item.cve: item.verdict for item in groups["Microsoft 365"]}
    assert found == {
        CVE: Verdict.AFFECTED,
        OTHER: Verdict.NOT_AFFECTED,
        "CVE-2026-3000": Verdict.CHECK,
    }


def test_office_build_in_two_channels_uses_own_channel(tmp_path: Path) -> None:
    # 예전 빌드는 두 채널에 함께 나오기도 한다. 다른 채널의 수정을 안내하지 않는다.
    both = """<p>Current Channel: Version 2609 (Build 20430.20999)<br>
    Semi-Annual Enterprise Channel: Version 2609 (Build 20430.20999)"""
    site = Site(**{"2026_Dec": document()})
    site.page = PAGE.replace(
        "<p>Current Channel: Version 2610 (Build 20527.20196)", both
    )
    groups = judge(tmp_path, site, office("20430.20999", HALF_YEAR), cves=(CVE,))
    assert brief(groups["Microsoft 365"]) == [
        (CVE, Verdict.AFFECTED, "16.0.20527.20276")
    ]


@pytest.mark.parametrize(
    ("part", "system"),
    [
        (office("20625.20210", products="ProPlus2024Volume"), PC),
        # 최근 항목에 빌드가 없는 미리 보기 채널
        (office("20625.20210", "b8f9b850-328d-4355-9145-c59439a0c4cf"), PC),
        (office("20625.20210", "5440fd1f-7ecb-4221-8110-145efaa6372f"), PC),
        (office("20625.20210", ""), PC),
        (office("20625.20210"), SERVER),
    ],
)
def test_other_office_is_one_check(
    tmp_path: Path, part: Component, system: WindowsInfo
) -> None:
    site = Site(**{"2026_Dec": document((CVE, OFFICE, "https://aka.ms/x"))})
    groups = judge(tmp_path, site, part, system=system)
    found = groups["Microsoft 365 앱 16.0.20625.20210"]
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
    assert "수정 빌드를 받지 못함" in found[0].reason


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
