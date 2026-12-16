"""전체 실행 시험.

자료가 비거나 깨지거나 형식이 바뀌어도 취약한 제품이 결과에서 조용히 빠지지 않는지
확인한다. 실제 사이트 대신 만든 응답을 쓴다.
"""

import io
import json
import zipfile
from collections.abc import Iterator
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest

from kisa_secmatch.feeds.http import FeedError, Fetcher
from kisa_secmatch.inventory import (
    App,
    Inventory,
    InventoryError,
    WindowsInfo,
    parse_inventory,
)
from kisa_secmatch.models import Verdict
from kisa_secmatch.scan import Result, Scanner
from kisa_secmatch.store import Store

NODE = App("Node.js", "22.23.5", "Node.js Foundation", "machine64", "")
HANCOM = App("한컴오피스 2022 한글", "12.0.0.1", "Hancom", "machine32", "12.0.0.4204")
CHROME = App("Google Chrome", "100.0.1.1", "Google LLC", "machine32", "")
WINDOWS = "Windows 11 Version 24H2 for x64-based Systems"
CVE = "CVE-2026-1000"


def inventory(*apps: App, build: str = "26100.10251") -> Inventory:
    info = WindowsInfo("24H2", build, "Client", "AMD64", "Windows 10 Pro")
    return Inventory("PC", "2026-12-16T00:00:00Z", info, apps, (), frozenset(), ())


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


def osv_zip(items: dict[str, list[dict[str, str]]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for cve, events in items.items():
            entry = {
                "aliases": [cve],
                "affected": [
                    {"package": {"name": "node"}, "ranges": [{"events": events}]}
                ],
            }
            name = f"BIT-node-{cve.removeprefix('CVE-')}.json"
            archive.writestr(name, json.dumps(entry))
    return buffer.getvalue()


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
        self.osv = osv_zip(
            {"CVE-2020-0001": [{"introduced": "0"}, {"fixed": "10.0.0"}]}
        )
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
        if path.endswith("all.zip"):
            return httpx.Response(200, content=self.osv)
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
    result = run(site, store, NODE)
    assert not result.findings
    assert not result.coverage.errors
    assert [(item.name, item.count) for item in result.compared] == [
        ("Node.js 22.23.5", 1),
        ("Windows 26100.10251", 2),
    ]


def test_linux_inventory_is_refused_until_supported(site: Site, store: Store) -> None:
    path = Path(__file__).resolve().parents[2] / "shared/examples/ubuntu.tsv"
    linux = parse_inventory(path.read_text(encoding="utf-8"))
    with Fetcher(store, delay=0, transport=httpx.MockTransport(site)) as fetcher:
        scanner = Scanner(fetcher, lambda _: None)
        with pytest.raises(InventoryError, match="Linux"):
            scanner.run(linux, today=date(2026, 12, 16), days=30)
    assert not site.requests


# 1. OSV가 끝 버전을 시작 버전으로 옮겨 적은 경우


def test_osv_start_version_is_checked_with_cve_record(site: Site, store: Store) -> None:
    site.osv = osv_zip({CVE: [{"introduced": "22.24.0"}, {"fixed": "22.25.0"}]})
    entry = {
        "version": "22.24.0",
        "lessThanOrEqual": "22.24.0",
        "status": "affected",
    }
    site.cves[CVE] = node_cve(CVE, entry)
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_original_with_other_spelling_is_compared(site: Site, store: Store) -> None:
    # CVE-2024-3566의 원본은 제조사와 제품을 모두 "Node.js"로 적었다.
    site.osv = osv_zip({CVE: [{"introduced": "0"}, {"fixed": "18.19.0"}]})
    entry = {"version": "0", "lessThanOrEqual": "22.23.9"}
    site.cves[CVE] = cve_record(CVE, "Node.js", "Node.js", entry)
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_original_with_similar_product_needs_check(site: Site, store: Store) -> None:
    site.osv = osv_zip({CVE: [{"introduced": "0"}, {"fixed": "18.19.0"}]})
    site.cves[CVE] = cve_record(CVE, "OpenJS", "Node.js Runtime", {"version": "1.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


@pytest.mark.parametrize("name", ["n/a", "https://github.com/nodejs/node"])
def test_safe_without_original_is_counted(site: Site, store: Store, name: str) -> None:
    site.osv = osv_zip({CVE: [{"introduced": "0"}, {"fixed": "18.19.0"}]})
    site.cves[CVE] = cve_record(CVE, "n/a", name, {"version": "n/a"})
    result = run(site, store, NODE)
    assert not result.findings
    assert result.coverage.unconfirmed == 1


def test_cve_server_failure_is_not_safe(site: Site, store: Store) -> None:
    site.osv = osv_zip({CVE: [{"introduced": "22.24.0"}, {"fixed": "22.25.0"}]})
    site.cve_down = True
    result = run(site, store, NODE)
    assert verdicts(result, "Node.js") == {Verdict.CHECK}
    assert result.coverage.errors


def test_cve_server_failure_stops_requests(site: Site, store: Store) -> None:
    events = [{"introduced": "30.0.0"}, {"fixed": "30.1.0"}]
    site.osv = osv_zip({f"CVE-2026-{n}": events for n in range(1000, 1030)})
    site.cve_down = True
    result = run(site, store, NODE)
    assert sum("/api/cve/" in url for url in site.requests) == 9
    checks = [f for f in result.findings if f.product == "Node.js"]
    assert len(checks) == 30


def test_osv_fix_lower_than_cve_record_needs_check(site: Site, store: Store) -> None:
    site.osv = osv_zip({CVE: [{"introduced": "0"}, {"fixed": "22.20.0"}]})
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_osv_start_only_needs_product_in_cve_record(site: Site, store: Store) -> None:
    site.osv = osv_zip({CVE: [{"introduced": "22.24.0"}, {"fixed": "22.25.0"}]})
    site.cves[CVE] = cve_record(CVE, "n/a", "n/a", {"version": "n/a"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.CHECK}


def test_osv_fix_is_used_when_cve_record_has_no_product(
    site: Site, store: Store
) -> None:
    site.osv = osv_zip({CVE: [{"introduced": "0"}, {"fixed": "22.20.0"}]})
    site.cves[CVE] = cve_record(CVE, "n/a", "n/a", {"version": "n/a"})
    assert not verdicts(run(site, store, NODE), "Node.js")


# 2. KISA 공지를 해석하지 못한 경우


def test_notice_table_is_compared(site: Site, store: Store) -> None:
    site.notice = table((CVE, "Node.js", "22.24.0 미만", "22.24.0"))
    site.cves[CVE] = node_cve(CVE, {"version": "0", "lessThan": "22.24.0"})
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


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
    assert len(run(site, store, NODE).compared) == 2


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


def test_month_without_this_windows_keeps_other_month(site: Site, store: Store) -> None:
    text = json.dumps(site.months["2026-Dec"]).replace(WINDOWS, "Windows 12")
    site.months["2026-Dec"] = json.loads(text)
    result = run(site, store, NODE, build="26100.8000")
    assert verdicts(result, "Windows") == {Verdict.AFFECTED}
    assert result.coverage.errors


# 4. 비교할 자료가 없는 제품


def test_product_without_data_needs_check(site: Site, store: Store) -> None:
    result = run(site, store, CHROME)
    assert verdicts(result, "Google Chrome") == {Verdict.CHECK}
    assert result.compared[0].count == 0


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


def damaged(body: bytes) -> bytes:
    """압축 목록은 정상이고 내용만 깨진 파일을 만든다."""
    return body[:60] + bytes(byte ^ 0xFF for byte in body[60:90]) + body[90:]


@pytest.mark.parametrize("broken_zip", [b"PK broken", None])
def test_broken_zip_is_reported_and_recovers(
    site: Site, store: Store, broken_zip: bytes | None
) -> None:
    good = site.osv
    site.osv = broken_zip or damaged(good)
    broken = run(site, store, NODE)
    assert broken.coverage.errors
    assert verdicts(broken, "Node.js") == {Verdict.CHECK}
    site.osv = good
    assert not run(site, store, NODE).findings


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
    site.osv = osv_zip({CVE: [{"introduced": "22.24.0"}, {"fixed": "22.25.0"}]})
    site.cves[CVE] = record or [1]
    result = run(site, store, NODE)
    assert verdicts(result, "Node.js") == {Verdict.CHECK}
    assert result.coverage.errors


def test_cve_null_values_are_allowed(site: Site, store: Store) -> None:
    entry = {"version": "0", "lessThan": "22.24.0", "changes": None}
    site.osv = osv_zip({CVE: [{"introduced": "0"}, {"fixed": "22.24.0"}]})
    site.cves[CVE] = node_cve(CVE, entry)
    site.cves[CVE]["containers"]["cna"]["metrics"] = [{"cvssV3_1": {"baseScore": None}}]
    assert verdicts(run(site, store, NODE), "Node.js") == {Verdict.AFFECTED}


@pytest.mark.parametrize("score", ["높음", 10**400])
def test_broken_score_is_reported(site: Site, store: Store, score: Any) -> None:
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
