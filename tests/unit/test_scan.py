"""전체 실행 시험.

자료가 비거나 깨지거나 형식이 바뀌어도 취약한 제품이 결과에서 조용히 빠지지 않는지
확인한다. 실제 사이트 대신 만든 응답을 쓴다.
"""

import json
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from kisa_secmatch.batch import Checked, Loaded, scan_all
from kisa_secmatch.feeds.http import FeedError, Fetcher
from kisa_secmatch.inventory import App, Component, Inventory, WindowsInfo
from kisa_secmatch.models import Verdict
from kisa_secmatch.report import render
from kisa_secmatch.scan import Result, Scanner, fetch_sources
from kisa_secmatch.store import Store

NODE = App("Node.js", "22.23.5", "Node.js Foundation", "machine64", "")
HANCOM = App("한컴오피스 2022 한글", "12.0.0.1", "Hancom", "machine32", "12.0.0.4204")
CHROME = App("Google Chrome", "100.0.1.1", "Google LLC", "machine32", "")
WINDOWS = "Windows 11 Version 24H2 for x64-based Systems"
CVE = "CVE-2026-1000"
# 설치된 Node.js보다 낮은 버전에서 해결된 취약점
OLD = ("CVE-2020-0001", "Node.js", "10.0.0 미만", "10.0.0")
SAFE = (CVE, "Node.js", "18.19.0 미만", "18.19.0")


def inventory(*apps: App, build: str = "26100.10251") -> Inventory:
    # 24H2의 Pro는 2026년 10월에 지원이 끝났다. 판정 시험에는 지원 중인 에디션을 쓴다.
    info = WindowsInfo("24H2", build, "Client", "AMD64", "Windows 10 Enterprise")
    net = Component("net4", "4.8.9366.0", "533325", "")
    return Inventory(
        "PC", "2026-12-16T00:00:00Z", info, apps, (), frozenset(), (), (net,)
    )


def table(*rows: tuple[str, str, str, str], fixed: str = "해결 버전") -> str:
    head = (
        f"<tr><th>취약점</th><th>제품명</th><th>영향받는 버전</th><th>{fixed}</th></tr>"
    )
    body = "".join(
        "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows
    )
    return f"<table>{head}{body}</table>"


def cve_record(
    cve: str, vendor: str, product: str, *versions: dict[str, Any], **extra: Any
) -> dict[str, Any]:
    item = {"vendor": vendor, "product": product, "versions": list(versions), **extra}
    return {
        "cveMetadata": {"cveId": cve},
        "containers": {"cna": {"affected": [item]}, "adp": None},
    }


def node_cve(cve: str, *versions: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return cve_record(cve, "nodejs", "node", *versions, **extra)


def msrc(*fixes: tuple[str, str | None]) -> dict[str, Any]:
    """``(CVE, 수정 빌드)`` 목록으로 월간 문서를 만든다."""
    products = [
        {"ProductID": "1", "Value": WINDOWS},
        {"ProductID": "2", "Value": "다른 제품"},
    ]
    filler = {"SubType": "Security Update", "FixedBuild": "1.0", "ProductID": ["2"]}
    items = []
    for cve, build in fixes:
        fix = {
            "SubType": "Security Update",
            "FixedBuild": f"10.0.{build}",
            "Description": {"Value": "5000001"},
            "ProductID": ["1"],
        }
        items.append(
            {
                "CVE": cve,
                "ProductStatuses": [{"ProductID": ["1"], "Type": 3}],
                "Remediations": [filler] if build is None else [fix],
            }
        )
    return {
        "ProductTree": {"FullProductName": products},
        "Vulnerability": items,
    }


class Site:
    """시험용 응답. 값을 바꿔 여러 상황을 만든다."""

    def __init__(self) -> None:
        self.notice = "<p>본문</p>"
        self.title = "시험 공지"
        self.detail_page: str | None = None
        self.knvd: list[tuple[str, str]] = [
            ("국내 제품 취약점", "https://example.org/1")
        ]
        self.cves: dict[str, Any] = {
            "CVE-2020-0001": node_cve(
                "CVE-2020-0001", {"version": "0", "lessThan": "10.0.0"}
            ),
            "CVE-2025-29867": cve_record(
                "CVE-2025-29867",
                "Hancom",
                "Hancom Office 2022",
                {"version": "0", "lessThan": "12.0.0.4426", "status": "affected"},
            ),
        }
        self.months: dict[str, Any] = {
            "2026-Dec": msrc(("CVE-2026-9001", "26100.10251")),
            "2026-Nov": msrc(("CVE-2026-9000", "26100.9000")),
        }
        self.cve_down = False
        self.requests: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requests.append(url)
        path = request.url.path
        if path.endswith("/list.do"):
            row = (
                f'<tr><td>1</td><td><a href="?nttId=7">{self.title}</a></td>'
                "<td>2026-12-10</td></tr>"
            )
            old = '<tr><td>0</td><td><a href="?nttId=6">글</a></td><td>2020-01-01</td></tr>'
            first = request.url.params["pageIndex"] == "1"
            return httpx.Response(200, text=f"<table>{row if first else old}</table>")
        if path.endswith("/view.do"):
            page = self.detail_page or (
                f'<input name="nttId" value="7"><div class="content_html">'
                f"{self.notice}</div></html>"
            )
            return httpx.Response(200, text=page)
        if path.endswith("/rss/security/info"):
            items = "".join(
                f"<item><title>{title}</title><link>{link}</link>"
                "<pubDate>Thu, 01 Oct 2026 04:50:48 GMT</pubDate></item>"
                for title, link in self.knvd
            )
            return httpx.Response(200, text=f"<rss><channel>{items}</channel></rss>")
        if path.endswith("vulnerabilities.json"):
            found = [{"cveID": f"CVE-2000-{n:04}"} for n in range(1000)]
            return httpx.Response(200, json={"vulnerabilities": found})
        if "/api/cve/" in path:
            if self.cve_down:
                return httpx.Response(503)
            record = self.cves.get(path.rsplit("/", 1)[1])
            return httpx.Response(200, json=record) if record else httpx.Response(404)
        if path.endswith("/updates"):
            return httpx.Response(200, json={"value": [{"ID": m} for m in self.months]})
        return httpx.Response(200, json=self.months[path.rsplit("/", 1)[1]])


@pytest.fixture
def site() -> Site:
    return Site()


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    found = Store(tmp_path / "feeds.db")
    yield found
    found.close()


def run(site: Site, store: Store, *apps: App, build: str = "26100.10251") -> Result:
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        scanner = Scanner(fetcher, lambda _: None)
        return scanner.run(
            inventory(*apps, build=build), today=date(2026, 12, 16), days=30
        )


def verdicts(result: Result, product: str) -> set[Verdict]:
    return {f.verdict for f in result.findings if f.product.startswith(product)}


def test_patched_products_have_no_findings(site: Site, store: Store) -> None:
    site.notice = table(OLD)
    result = run(site, store, NODE)
    assert not result.findings
    assert not result.coverage.errors
    assert [(item.name, item.count) for item in result.compared] == [
        ("Node.js 22.23.5", 1),
        (".NET Framework 4.8.1 4.8.9366.0", 0),
        ("Windows 26100.10251", 2),
    ]


# 1. KISA 공지는 안전하다고 하지만 CVE 원본으로 확인하지 못한 경우


def test_original_with_other_spelling_is_compared(site: Site, store: Store) -> None:
    # CVE-2024-3566의 원본은 제조사와 제품을 모두 "Node.js"로 적었다.
    site.notice = table(SAFE)
    entry = {"version": "0", "lessThanOrEqual": "22.23.9"}
    site.cves[CVE] = cve_record(CVE, "Node.js", "Node.js", entry)
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_original_with_similar_product_needs_check(site: Site, store: Store) -> None:
    site.notice = table(SAFE)
    site.cves[CVE] = cve_record(CVE, "OpenJS", "Node.js Runtime", {"version": "1.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


@pytest.mark.parametrize("name", ["n/a", "https://github.com/nodejs/node"])
def test_safe_without_original_is_counted(site: Site, store: Store, name: str) -> None:
    site.notice = table(SAFE)
    site.cves[CVE] = cve_record(CVE, "n/a", name, {"version": "n/a"})
    result = run(site, store, NODE)
    assert not result.findings
    assert result.coverage.unconfirmed == 1


def test_cve_server_failure_is_not_safe(site: Site, store: Store) -> None:
    site.notice = table(SAFE)
    site.cve_down = True
    result = run(site, store, NODE)
    assert verdicts(result, "Node.js") == {Verdict.CHECK}
    assert result.coverage.errors


def test_cve_server_failure_stops_requests(site: Site, store: Store) -> None:
    site.notice = table(*((f"CVE-2026-{n}", *SAFE[1:]) for n in range(1000, 1030)))
    site.cve_down = True
    result = run(site, store, NODE)
    assert sum("/api/cve/" in url for url in site.requests) == 9
    checks = [f for f in result.findings if f.product == "Node.js"]
    assert len(checks) == 30


def test_notice_start_only_needs_product_in_cve_record(
    site: Site, store: Store
) -> None:
    site.notice = table((CVE, "Node.js", "22.23.6 이상 22.24.0 미만", "22.24.0"))
    site.cves[CVE] = cve_record(CVE, "n/a", "n/a", {"version": "n/a"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


# 2. KISA 공지를 해석하지 못한 경우


def test_notice_table_is_compared(site: Site, store: Store) -> None:
    site.notice = table((CVE, "Node.js", "22.24.0 미만", "22.24.0"))
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"version": "24.0.0", "lessThan": "24.22.3"}, set()),
        ({"version": "0", "lessThan": "24.22.3"}, {Verdict.CHECK}),
        # 버전 하나만 적은 원본은 언제 생긴 취약점인지 알려 주지 않는다.
        ({"version": "24.22.0"}, {Verdict.CHECK}),
    ],
)
def test_branch_listed_only_for_other_cve_needs_agreement(
    site: Site, store: Store, entry: dict[str, Any], expected: set[Verdict]
) -> None:
    # CVE 원본도 24 계열부터라고 할 때만 "영향 없음"이다.
    site.notice = table(
        (CVE, "Node.js", "24.22.0 이상 24.22.3 미만", "24.22.3"),
        ("CVE-2020-0001", "Node.js", "22.23.5 미만", "22.23.5"),
    )
    site.cves[CVE] = node_cve(CVE, entry, defaultStatus="unaffected")
    assert verdicts(run(site, store, NODE), "Node.js") == expected


def test_error_page_is_reported_and_not_saved(site: Site, store: Store) -> None:
    site.title = "Node.js 제품 보안 업데이트 권고"
    site.detail_page = "<html>점검 중입니다</html>"
    broken = run(site, store, NODE)
    assert broken.coverage.errors
    assert verdicts(broken, "Node.js") == {Verdict.CHECK}

    site.detail_page = None
    site.notice = table((CVE, "Node.js", "22.24.0 미만", "22.24.0"))
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


@pytest.mark.parametrize("title", ["조치 방안", "패치 버전", "해결 방안"])
def test_other_fix_column_names(site: Site, store: Store, title: str) -> None:
    site.notice = table((CVE, "Node.js", "22.24.0 미만", "22.24.0"), fixed=title)
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


def test_product_name_with_note_is_compared(site: Site, store: Store) -> None:
    site.notice = table((CVE, "Node.js (Windows)", "22.24.0 미만", "22.24.0"))
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


@pytest.mark.parametrize("name", ["Node.js LTS", "NodeJS"])
def test_similar_product_name_needs_check(site: Site, store: Store, name: str) -> None:
    site.notice = table((CVE, name, "22.24.0 미만", "22.24.0"))
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_similar_name_beside_exact_name_needs_check(site: Site, store: Store) -> None:
    site.notice = table(
        ("CVE-2020-0001", "Node.js", "10.0.0 미만", "10.0.0"),
        (CVE, "Node.js 22 LTS", "22.24.0 미만", "22.24.0"),
    )
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_cve_only_in_text_is_compared(site: Site, store: Store) -> None:
    row = ("CVE-2020-0001 등 2건", "Node.js", "10.0.0 미만", "10.0.0")
    site.notice = f"<p>{CVE}</p>" + table(row)
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


def test_row_without_cve_uses_all_notice_cves(site: Site, store: Store) -> None:
    site.notice = table(
        (CVE, "다른 제품", "1.0 미만", "1.0"),
        ("위와 같음", "Node.js", "22.24.0 미만", "22.24.0"),
    )
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    found = [f for f in run(site, store, NODE).findings if f.product == "Node.js"]
    assert [(f.cve, f.verdict) for f in found] == [(CVE, Verdict.AFFECTED)]


def test_cve_of_other_product_in_text_is_ignored(site: Site, store: Store) -> None:
    row = ("CVE-2020-0001", "Node.js", "10.0.0 미만", "10.0.0")
    site.notice = f"<p>{CVE}</p>" + table(row)
    site.cves[CVE] = cve_record(CVE, "other", "other", {"version": "1.0"})
    assert not verdicts(run(site, store, NODE), "Node.js")


@pytest.mark.parametrize("affected", [[{"vendor": "n/a", "product": "n/a"}], [], None])
def test_cve_in_text_without_product_needs_check(
    site: Site, store: Store, affected: Any
) -> None:
    row = ("CVE-2020-0001", "Node.js", "10.0.0 미만", "10.0.0")
    site.notice = f"<p>{CVE}</p>" + table(row)
    site.cves[CVE] = cve_record(CVE, "", "")
    site.cves[CVE]["containers"]["cna"]["affected"] = affected
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_cve_in_text_without_vendor_needs_check(site: Site, store: Store) -> None:
    row = ("CVE-2020-0001", "Node.js", "10.0.0 미만", "10.0.0")
    site.notice = f"<p>{CVE}</p>" + table(row)
    site.cves[CVE] = cve_record(CVE, "n/a", "https://github.com/nodejs/node")
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_product_only_in_text_needs_check(site: Site, store: Store) -> None:
    row = (CVE, "다른 제품", "1.0 미만", "1.0")
    site.notice = "<p>o Node.js에서 발생하는 취약점</p>" + table(row)
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_text_about_compared_product_adds_nothing(site: Site, store: Store) -> None:
    row = ("CVE-2020-0001", "Node.js", "10.0.0 미만", "10.0.0")
    site.notice = "<p>o Node.js에서 발생하는 취약점</p>" + table(row)
    assert not verdicts(run(site, store, NODE), "Node.js")


def test_broken_markup_does_not_stop_run(site: Site, store: Store) -> None:
    # Python 버전에 따라 오류가 나기도 하고 주석으로 처리되기도 한다.
    site.notice = "<p><![알림] Node.js</p>"
    assert len(run(site, store, NODE).compared) == 3


def test_notice_safe_but_cve_record_affected_needs_check(
    site: Site, store: Store
) -> None:
    site.notice = table((CVE, "Node.js", "22.20.0 미만", "22.20.0"))
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_product_in_unknown_table_needs_check(site: Site, store: Store) -> None:
    site.notice = table((CVE, "Node.js", "22.24.0 미만", "22.24.0")).replace(
        "영향받는 버전", "대상"
    )
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_known_other_product_is_ignored(site: Site, store: Store) -> None:
    site.notice = table((CVE, "Node.js Driver", "22.24.0 미만", "22.24.0"))
    assert not verdicts(run(site, store, NODE), "Node.js")


def test_title_without_table_needs_check(site: Site, store: Store) -> None:
    site.title = "Node.js 제품 보안 업데이트 권고"
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


@pytest.mark.parametrize("name", ["Node.js", "Node.js (LTS)"])
def test_notice_without_cve_is_compared(site: Site, store: Store, name: str) -> None:
    site.notice = table(("원격 코드 실행", name, "22.24.0 미만", "22.24.0"))
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


# 3, 7. Microsoft 자료가 비거나 바뀐 경우


def test_old_windows_is_affected(site: Site, store: Store) -> None:
    result = run(site, store, NODE, build="26100.10100")
    assert verdicts(result, "Windows") == {Verdict.AFFECTED}


def test_empty_msrc_document_is_reported(site: Site, store: Store) -> None:
    site.months["2026-Dec"] = msrc()
    result = run(site, store, NODE, build="26100.10100")
    assert verdicts(result, "Windows") == {Verdict.CHECK}
    assert result.coverage.errors


def test_renamed_msrc_field_is_reported(site: Site, store: Store) -> None:
    text = json.dumps(site.months["2026-Dec"]).replace("FixedBuild", "Build")
    site.months["2026-Dec"] = json.loads(text)
    result = run(site, store, NODE, build="26100.10100")
    assert verdicts(result, "Windows") == {Verdict.CHECK}


def test_windows_vulnerability_without_build_needs_check(
    site: Site, store: Store
) -> None:
    site.months["2026-Dec"] = msrc(("CVE-2026-9002", None))
    result = run(site, store, NODE)
    assert verdicts(result, "Windows") == {Verdict.CHECK}


def hotpatch_month(cve: str, build: str) -> dict[str, Any]:
    """핫패치 수정만 적힌 취약점 하나로 월간 문서를 만든다."""
    document = msrc((cve, build))
    fix = document["Vulnerability"][0]["Remediations"][0]
    fix["SubType"] = "Security Hotpatch Update"
    return document


@pytest.mark.parametrize(
    ("build", "expected"),
    [
        # 12월 누적 업데이트를 설치했으면 11월의 수정이 들어 있다.
        ("26100.10251", set()),
        ("26100.10300", set()),
        # 핫패치 기준은 넘었지만 12월 누적 업데이트보다 낮다.
        ("26100.10000", {Verdict.CHECK}),
        ("26100.8000", {Verdict.AFFECTED}),
    ],
)
def test_hotpatch_fix_is_in_later_update(
    site: Site, store: Store, build: str, expected: set[Verdict]
) -> None:
    site.months["2026-Nov"] = hotpatch_month("CVE-2026-9000", "26100.9000")
    result = run(site, store, NODE, build=build)
    found = {f.verdict for f in result.findings if f.cve == "CVE-2026-9000"}
    assert found == expected


@pytest.mark.parametrize(
    ("extra", "build", "expected"),
    [
        # 12월 문서의 가장 높은 일반 업데이트 빌드와 비교한다.
        (("CVE-2026-9003", "26100.9500"), "26100.9600", {Verdict.CHECK}),
        # 핫패치와 다른 계열의 빌드는 일반 누적 업데이트가 아니다.
        (("CVE-2026-9003", "26200.99999"), "26100.10251", set()),
        (("CVE-2026-9003", "hotpatch:26100.10300"), "26100.10260", set()),
    ],
)
def test_later_update_is_newest_regular_build(
    site: Site, store: Store, extra: tuple[str, str], build: str, expected: set[Verdict]
) -> None:
    december = site.months["2026-Dec"]
    cve, fixed = extra
    added = msrc((cve, fixed.removeprefix("hotpatch:")))["Vulnerability"][0]
    if fixed.startswith("hotpatch:"):
        added["Remediations"][0]["SubType"] = "Security Hotpatch Update"
    december["Vulnerability"].append(added)
    site.months["2026-Nov"] = hotpatch_month("CVE-2026-9000", "26100.9000")
    result = run(site, store, NODE, build=build)
    found = {f.verdict for f in result.findings if f.cve == "CVE-2026-9000"}
    assert found == expected


def test_other_unknown_windows_result_is_kept(site: Site, store: Store) -> None:
    # 핫패치가 아닌 이유로 판정하지 못한 것은 누적 업데이트로 풀지 않는다.
    site.months["2026-Nov"] = msrc(("CVE-2026-9000", None))
    result = run(site, store, NODE, build="26100.10251")
    found = {f.verdict for f in result.findings if f.cve == "CVE-2026-9000"}
    assert found == {Verdict.CHECK}


def test_hotpatch_fix_is_not_settled_by_same_month(site: Site, store: Store) -> None:
    # 같은 달 문서의 일반 업데이트에 이 취약점이 없으면 들어 있다고 볼 수 없다.
    november = msrc(("CVE-2026-9001", "26100.9500"))
    november["Vulnerability"] += hotpatch_month("CVE-2026-9000", "26100.9000")[
        "Vulnerability"
    ]
    site.months = {"2026-Nov": november, "2026-Oct": msrc(("CVE-2026-8000", "26100.1"))}
    result = run(site, store, NODE, build="26100.9600")
    found = {f.verdict for f in result.findings if f.cve == "CVE-2026-9000"}
    assert found == {Verdict.CHECK}


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        # Microsoft 공지의 "Python"은 Windows에 들어 있는 같은 이름의 구성 요소다.
        ("MS 10월 보안 위협에 따른 정기 보안 업데이트 권고", set()),
        ("다른 제품 보안 업데이트 권고", {Verdict.CHECK}),
    ],
)
def test_name_in_microsoft_notice_is_microsoft_product(
    site: Site, store: Store, title: str, expected: set[Verdict]
) -> None:
    site.title = title
    site.notice = "<p>Python CVE-2026-9000 Python 권한 상승 취약성</p>"
    python = App(
        "Python 3.12.10 (64-bit)", "3.12.10150.0", "Python Software Foundation", "", ""
    )
    assert verdicts(run(site, store, python), "Python") == expected


def windows_month(own: int, others: int) -> dict[str, Any]:
    """이 Windows의 수정 ``own``건과 다른 Windows의 수정 ``others``건으로 문서를 만든다."""
    document = msrc(*((f"CVE-2026-{n:04}", "26100.10251") for n in range(own)))
    document["ProductTree"]["FullProductName"].append(
        {"ProductID": "3", "Value": "Windows Server 2025"}
    )
    fix = {"SubType": "Security Update", "FixedBuild": "10.0.1", "ProductID": ["3"]}
    for number in range(others):
        document["Vulnerability"].append(
            {
                "CVE": f"CVE-2026-5{number:03}",
                "ProductStatuses": [{"ProductID": ["3"], "Type": 3}],
                "Remediations": [fix],
            }
        )
    return document


@pytest.mark.parametrize(
    ("own", "others", "ended"),
    [
        (3, 20, True),
        (4, 20, False),
        (19, 20, False),
        (0, 0, False),
        # 수정이 너무 적은 달은 판단하지 않는다.
        (0, 19, False),
    ],
)
def test_ended_windows_is_reported(
    site: Site, store: Store, own: int, others: int, ended: bool
) -> None:
    # 지원이 끝나면 새 취약점이 자료에 나오지 않아 "영향 없음"만 남는다.
    site.months["2026-Dec"] = windows_month(own, others)
    result = run(site, store, NODE)
    reasons = [f.reason for f in result.findings if f.product.startswith("Windows")]
    assert any("지원이 끝났을 수 있음" in reason for reason in reasons) is ended


def test_notes_without_build_are_not_counted(site: Site, store: Store) -> None:
    # 안내 문서나 KB 번호만 있는 항목은 수정 건수에 넣지 않는다.
    december = windows_month(1, 20)
    for item in december["Vulnerability"][1:]:
        item["Remediations"] = [{"SubType": "Release Notes", "ProductID": ["3"]}]
    site.months["2026-Dec"] = december
    assert not run(site, store, NODE).findings


def test_windows_missing_from_newest_month_is_reported(
    site: Site, store: Store
) -> None:
    # Microsoft는 지원이 끝난 Windows를 다음 달 문서에서 뺀다.
    december = windows_month(0, 20)
    december["ProductTree"]["FullProductName"] = [
        item
        for item in december["ProductTree"]["FullProductName"]
        if item["Value"] != WINDOWS
    ]
    site.months["2026-Dec"] = december
    result = run(site, store, NODE)
    reasons = [f.reason for f in result.findings if f.product.startswith("Windows")]
    assert any("지원이 끝났을 수 있음" in reason for reason in reasons)


def test_windows_11_does_not_need_extended_support(site: Site, store: Store) -> None:
    result = run(site, store, NODE)
    assert verdicts(result, "Windows") == set()
    assert not any("연장 지원" in note for note in result.coverage.notes)


def test_windows_10_needs_extended_support(site: Site, store: Store) -> None:
    text = json.dumps(site.months).replace(
        WINDOWS, "Windows 10 Version 22H2 for x64-based Systems"
    )
    site.months = json.loads(text.replace("10.0.26100.", "10.0.19045."))
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        info = WindowsInfo("22H2", "19045.10251", "Client", "AMD64", "Windows 10 Pro")
        target = Inventory(
            "PC", "2026-12-16T00:00:00Z", info, (NODE,), (), frozenset(), ()
        )
        result = Scanner(fetcher, lambda _: None).run(
            target, today=date(2026, 12, 16), days=30
        )
    assert any("연장 지원" in note for note in result.coverage.notes)


def test_ended_edition_is_reported(site: Site, store: Store) -> None:
    # 같은 24H2라도 Enterprise가 지원 중이면 자료에 수정이 계속 나온다.
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        info = WindowsInfo("24H2", "26100.10251", "Client", "AMD64", "Windows 10 Pro")
        target = Inventory(
            "PC", "2026-12-16T00:00:00Z", info, (NODE,), (), frozenset(), ()
        )
        result = Scanner(fetcher, lambda _: None).run(
            target, today=date(2026, 12, 16), days=30
        )
    reasons = [f.reason for f in result.findings if f.product.startswith("Windows")]
    assert any("24개월" in reason for reason in reasons)


def test_long_term_windows_10_needs_no_extended_support(
    site: Site, store: Store
) -> None:
    text = json.dumps(site.months).replace(
        WINDOWS, "Windows 10 Version 1809 for x64-based Systems"
    )
    site.months = json.loads(text.replace("10.0.26100.", "10.0.17763."))
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        info = WindowsInfo(
            "1809", "17763.10251", "Client", "AMD64", "Windows 10 Enterprise LTSC 2019"
        )
        target = Inventory(
            "PC", "2026-12-16T00:00:00Z", info, (NODE,), (), frozenset(), ()
        )
        result = Scanner(fetcher, lambda _: None).run(
            target, today=date(2026, 12, 16), days=30
        )
    assert verdicts(result, "Windows") == set()
    assert not any("연장 지원" in note for note in result.coverage.notes)


def test_older_month_does_not_decide_support(site: Site, store: Store) -> None:
    site.months["2026-Dec"] = windows_month(19, 20)
    site.months["2026-Nov"] = windows_month(1, 20)
    assert not run(site, store, NODE).findings


def test_windows_10_is_compared(site: Site, store: Store) -> None:
    text = json.dumps(site.months).replace(
        WINDOWS, "Windows 10 Version 22H2 for x64-based Systems"
    )
    site.months = json.loads(text.replace("10.0.26100.", "10.0.19045."))
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        info = WindowsInfo("22H2", "19045.10100", "Client", "AMD64", "Windows 10 Pro")
        target = Inventory(
            "PC", "2026-12-16T00:00:00Z", info, (NODE,), (), frozenset(), ()
        )
        result = Scanner(fetcher, lambda _: None).run(
            target, today=date(2026, 12, 16), days=30
        )
    found = {f.verdict for f in result.findings if f.product.startswith("Windows")}
    assert found == {Verdict.AFFECTED}


def test_newer_windows_fix_replaces_older(site: Site, store: Store) -> None:
    site.months["2026-Nov"] = msrc(("CVE-2026-9001", "26100.9000"))
    result = run(site, store, NODE, build="26100.10000")
    assert verdicts(result, "Windows") == {Verdict.AFFECTED}


def test_early_document_is_not_used_for_windows(site: Site, store: Store) -> None:
    early = json.dumps(site.months["2026-Dec"]).replace(WINDOWS, "Azure")
    site.months["Dec-2026"] = json.loads(early)
    result = run(site, store, NODE)
    assert not result.findings
    assert not result.coverage.errors


def test_knvd_notice_is_used_for_microsoft_products(site: Site, store: Store) -> None:
    site.knvd = [("CVE-2026-7777 | Microsoft OneDrive 취약점", "https://example.org/1")]
    drive = App("Microsoft OneDrive", "1.0", "Microsoft Corporation", "", "")
    assert verdicts(run(site, store, drive), "OneDrive") == {Verdict.CHECK}


def test_windows_is_compared_beyond_kisa_notices(site: Site, store: Store) -> None:
    # 다른 제품의 결과와 달리 Windows는 KISA 공지에 없는 취약점도 비교한다.
    wsl = App("Windows Subsystem for Linux", "3.0", "Microsoft Corporation", "", "")
    result = run(site, store, wsl, build="26100.10100")
    assert verdicts(result, "Windows 11") == {Verdict.AFFECTED}
    flags = {item.name: item.windows for item in result.compared}
    assert flags["Windows 26100.10100"]
    assert not flags["Windows Subsystem for Linux 3.0"]
    assert not result.coverage.unmapped


def test_month_without_this_windows_keeps_other_month(site: Site, store: Store) -> None:
    text = json.dumps(site.months["2026-Dec"]).replace(WINDOWS, "Windows 12")
    site.months["2026-Dec"] = json.loads(text)
    result = run(site, store, NODE, build="26100.8000")
    assert verdicts(result, "Windows") == {Verdict.AFFECTED}
    assert result.coverage.errors


# 4. 비교할 자료가 없는 제품


def test_product_not_in_notices_is_listed_without_finding(
    site: Site, store: Store
) -> None:
    result = run(site, store, CHROME)
    assert not result.findings
    assert (result.compared[0].name, result.compared[0].count) == (
        "Google Chrome 100.0.1.1",
        0,
    )


@pytest.mark.parametrize("path", ["list.do", "view.do", "rss/security/info"])
def test_missing_notices_are_not_shown_as_no_match(
    site: Site, store: Store, path: str
) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(path):
            return httpx.Response(503)
        return site(request)

    with Fetcher(store, delay=0, transport=httpx.MockTransport(answer)) as fetcher:
        result = Scanner(fetcher, lambda _: None).run(
            inventory(CHROME, HANCOM), today=date(2026, 12, 16), days=30
        )
    assert verdicts(result, "Google Chrome") == {Verdict.CHECK}
    assert result.coverage.errors
    page = render(result, datetime.now(UTC))
    assert "KISA 공지에 없음" not in page
    assert "찾지 못함" not in page


def test_missing_notice_is_reported_beside_safe_result(
    site: Site, store: Store
) -> None:
    # 다른 취약점 하나가 안전하다고 해서 읽지 못한 공지까지 안전한 것은 아니다.
    site.detail_page = "점검 중"
    patched = App("한컴오피스 2022", "12.0.0.1", "Hancom", "machine32", "12.0.0.4426")
    assert verdicts(run(site, store, patched), "한컴오피스") == {Verdict.CHECK}


def test_known_cve_is_compared_without_list(site: Site, store: Store) -> None:
    assert verdicts(run(site, store, HANCOM), "한컴오피스") == {Verdict.AFFECTED}


def test_domestic_notice_is_kept_after_leaving_list(site: Site, store: Store) -> None:
    site.knvd = [(f"{CVE} | 런타임 취약점", "https://example.org/old")]
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}
    store.put("https://knvd.krcert.or.kr/rss/security/info", b"broken")
    site.knvd = [("새 글", "https://example.org/new")]
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}
    store.put("https://knvd.krcert.or.kr/rss/security/info", b"broken")
    site.knvd = []
    result = run(site, store, NODE)
    assert verdicts(result, "Node.js") == {Verdict.AFFECTED}
    assert result.coverage.errors


def test_domestic_notice_without_cve_needs_check(site: Site, store: Store) -> None:
    site.knvd = [("한글과컴퓨터 한컴오피스 취약점", "https://example.org/1")]
    assert Verdict.CHECK in verdicts(run(site, store, HANCOM), "한컴오피스")


def test_domestic_notice_with_other_cve_product_needs_check(
    site: Site, store: Store
) -> None:
    site.knvd = [(f"{CVE} | Node.js 취약점", "https://example.org/1")]
    site.cves[CVE] = cve_record(CVE, "other", "other", {"version": "1.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_domestic_notices_with_same_link_are_kept(site: Site, store: Store) -> None:
    link = "https://example.org/1"
    site.knvd = [(f"{CVE} | 취약점", link), ("CVE-2026-1001 | 취약점", link)]
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    site.cves["CVE-2026-1001"] = cve_record("CVE-2026-1001", "x", "x")
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


# 8, 9. 깨진 응답


@pytest.mark.parametrize(
    "record",
    [
        {"cveMetadata": {"cveId": CVE}, "containers": {"cna": {"affected": "x"}}},
        {"cveMetadata": {"cveId": "CVE-2026-9999"}, "containers": {"cna": {}}},
        {"containers": {}},
        [],
    ],
)
def test_broken_cve_record_is_not_safe(site: Site, store: Store, record: Any) -> None:
    site.notice = table(SAFE)
    site.cves[CVE] = record or [1]
    result = run(site, store, NODE)
    assert verdicts(result, "Node.js") == {Verdict.CHECK}
    assert result.coverage.errors


def test_cve_null_values_are_allowed(site: Site, store: Store) -> None:
    entry = {"version": "0", "lessThan": "22.24.0", "changes": None}
    site.notice = table((CVE, "Node.js", "22.24.0 미만", "22.24.0"))
    site.cves[CVE] = node_cve(CVE, entry)
    site.cves[CVE]["containers"]["cna"]["metrics"] = [{"cvssV3_1": {"baseScore": None}}]
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


@pytest.mark.parametrize("score", ["높음", 10**400])
def test_broken_score_is_reported(site: Site, store: Store, score: Any) -> None:
    site.notice = table(OLD)
    site.cves["CVE-2020-0001"]["containers"]["cna"]["metrics"] = [
        {"cvssV3_1": {"baseScore": score}}
    ]
    result = run(site, store, NODE)
    assert verdicts(result, "Node.js") == {Verdict.CHECK}
    assert result.coverage.errors


@pytest.mark.parametrize(
    ("key", "value"), [("ProductID", None), ("Description", "설명"), ("SubType", None)]
)
def test_odd_msrc_values_do_not_stop(
    site: Site, store: Store, key: str, value: Any
) -> None:
    site.months["2026-Dec"]["Vulnerability"][0]["Remediations"][0][key] = value
    result = run(site, store, NODE, build="26100.10100")
    assert Verdict.NOT_AFFECTED not in verdicts(result, "Windows")
    assert verdicts(result, "Windows")


def test_redirect_is_not_followed(store: Store) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "evil.example":
            return httpx.Response(200, text="evil")
        return httpx.Response(302, headers={"Location": "http://evil.example/"})

    with (
        Fetcher(store, delay=0, transport=httpx.MockTransport(answer)) as fetcher,
        pytest.raises(FeedError),
    ):
        fetcher.get("https://example.org/", max_age=60, parse=bytes.decode)


def scan_many(site: Site, store: Store, *targets: Inventory) -> list[Checked]:
    loaded = [
        Loaded(Path(f"folder{n}/x.tsv"), f"{n}.tsv", item)
        for n, item in enumerate(targets)
    ]
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        return scan_all(
            fetcher,
            loaded,
            judge=None,
            progress=site.requests.append,
            today=date(2026, 12, 16),
            days=30,
        )


def test_many_lists_share_notices(site: Site, store: Store) -> None:
    site.notice = table(OLD)
    second = replace(inventory(HANCOM), host="PC2", warnings=("수집 경고",))
    first, other = scan_many(site, store, inventory(NODE), second)
    assert sum("KISA 보안공지 수집" in text for text in site.requests) == 1
    assert sum(text.startswith("[") for text in site.requests) == 2
    assert "  판정: Node.js 22.23.5" in site.requests
    assert (first.source, other.source) == ("0.tsv", "1.tsv")
    assert first.result.compared[0].name == "Node.js 22.23.5"
    assert other.result.compared[0].name.startswith("한컴오피스")
    # 앞 서버의 기록이 뒤 서버의 결과에 섞이지 않는다.
    assert "수집 경고" not in first.result.coverage.errors
    assert "수집 경고" in other.result.coverage.errors


def test_source_failure_is_reported_for_every_list(site: Site, store: Store) -> None:
    site.notice = table(SAFE)
    site.cve_down = True
    results = [item.result for item in scan_many(site, store, *[inventory(NODE)] * 2)]
    # 받지 못한 원본을 서버마다 다시 시도하지 않는다.
    assert sum("/api/cve/" in text for text in site.requests) == 3
    for result in results:
        assert verdicts(result, "Node.js") == {Verdict.CHECK}
        assert any("원본을 받지 못했습니다" in e for e in result.coverage.errors)


def test_feed_failure_is_reported_for_every_list(site: Site, store: Store) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("vulnerabilities.json"):
            return httpx.Response(503)
        return site(request)

    loaded = [Loaded(Path(f"{n}.tsv"), f"{n}.tsv", inventory(NODE)) for n in range(2)]
    with Fetcher(store, delay=0, transport=httpx.MockTransport(answer)) as fetcher:
        checked = scan_all(
            fetcher,
            loaded,
            judge=None,
            progress=lambda _: None,
            today=date(2026, 12, 16),
            days=30,
        )
    for item in checked:
        errors = item.result.coverage.errors
        assert any("실제 악용 목록" in error for error in errors)
        # 모든 서버에 같은 오류라는 것을 알림에서 구분한다.
        assert item.result.coverage.shared == [
            error for error in errors if "실제 악용 목록" in error
        ]


def test_reused_scanner_starts_fresh(site: Site, store: Store) -> None:
    site.notice = table(OLD)
    first = replace(inventory(NODE), warnings=("첫 서버 경고",))
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        sources = fetch_sources(
            fetcher, lambda _: None, today=date(2026, 12, 16), days=30
        )
        scanner = Scanner(fetcher, lambda _: None)
        scanner.judge(first, sources)
        later = scanner.judge(inventory(NODE), sources)
    assert "첫 서버 경고" not in later.coverage.errors


def test_exploited_list_is_used_for_every_list(site: Site, store: Store) -> None:
    # 시험용 실제 악용 목록에는 CVE-2000-0000부터 CVE-2000-0999까지 있다.
    cve = "CVE-2000-0001"
    site.notice = table((cve, "Node.js", "23.0.0 미만", "23.0.0"))
    site.cves[cve] = node_cve(cve, {"version": "0", "lessThan": "23.0.0"})
    for item in scan_many(site, store, inventory(NODE), inventory(NODE)):
        found = [f for f in item.result.findings if f.product == "Node.js"]
        assert [(f.verdict, f.exploited) for f in found] == [(Verdict.AFFECTED, True)]
