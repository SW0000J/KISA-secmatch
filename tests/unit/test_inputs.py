"""수집 결과, 공지 해석, 결과 화면, 요청 처리 시험."""

import re
import sqlite3
import sys
import time
from datetime import UTC, date, datetime
from pathlib import Path

import httpx
import pytest

from kisa_secmatch.feeds.http import FeedError, Fetcher
from kisa_secmatch.feeds.kisa import (
    fetch_notices,
    parse_detail,
    parse_knvd,
    parse_list,
)
from kisa_secmatch.inventory import (
    InventoryError,
    LinuxInfo,
    WindowsInfo,
    collect,
    parse_inventory,
)
from kisa_secmatch.models import Coverage, Evidence, Finding, Outcome, Status, Verdict
from kisa_secmatch.report import Step, render, update_steps
from kisa_secmatch.scan import Result
from kisa_secmatch.store import Store

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = (ROOT / "shared/examples/windows.tsv").read_text(encoding="utf-8")


def test_example_inventory_is_readable() -> None:
    inventory = parse_inventory(EXAMPLE)
    assert inventory.host == "EXAMPLE-PC"
    assert inventory.system == WindowsInfo(
        "24H2", "26100.10251", "Client", "AMD64", "Windows 10 Pro"
    )
    assert [app.name for app in inventory.apps] == ["Node.js", "한컴오피스 2022 한글"]
    assert inventory.updates == {"KB5000001"}


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("#end\t10", "#end\t11"),
        ("#format\t1", "#format\t9"),
        ("app\twin\tNode.js\t", "app\twin\t"),
        ("kb\tKB5000001", "unknown\tvalue"),
        ("26100.10251", "latest"),
        ("2026-12-16T03:00:02Z", "어제"),
        ("2026-12-16T03:00:02Z", "2026-12-16T03:00:02"),
        # 개수가 맞지 않으면 일부가 빠진 파일이다.
        ("source\tregistry-machine64\t1", "source\tregistry-machine64\t2"),
        ("source\tregistry-machine64\t1", "source\tregistry-machine64\t많음"),
        ("source\tregistry-machine64\t1\t0\n", "kb\tKB5000002\n"),
        ("#format\t1", "#format\t1\n#format\t1"),
        ("#end\t10", "#end\t10\nkb\tKB5000002"),
    ],
)
def test_broken_inventory_is_rejected(old: str, new: str) -> None:
    assert old in EXAMPLE
    with pytest.raises(InventoryError):
        parse_inventory(EXAMPLE.replace(old, new))


def test_linux_inventory_is_readable() -> None:
    text = (ROOT / "shared/examples/ubuntu.tsv").read_text(encoding="utf-8")
    inventory = parse_inventory(text)
    assert inventory.system == LinuxInfo(
        "ubuntu", "24.04", "6.8.0-51-generic", "x86_64", "Ubuntu 24.04.1 LTS"
    )
    openssl, apache, nginx = inventory.packages
    assert (openssl.name, openssl.source) == ("libssl3t64", "openssl")
    assert openssl.origin == "Ubuntu/noble-security/noble"
    assert (apache.origin, apache.status) == ("", "hi")
    assert nginx.origin == "nginx/stable/noble"


def test_rpm_inventory_keeps_module() -> None:
    text = (ROOT / "shared/examples/rocky.tsv").read_text(encoding="utf-8")
    openssl, nodejs = parse_inventory(text).packages
    assert openssl.version == "1:3.2.2-6.el9_5"
    assert nodejs.module.startswith("nodejs:20:")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("os\tlinux", "os\tplan9"),
        ("os\tlinux\tubuntu", "os\tlinux\t"),
        ("pkg\tdeb\tnginx\t", "pkg\tdeb\t"),
        ("pkg\tdeb", "app\tdeb"),
        ("pkg\tdeb\tnginx", "pkg\trpm\tnginx"),
        ("pkg\tdeb\tnginx", "pkg\tdeb\t"),
        ("pkg\tdeb\tnginx\t1.27.3-1~noble", "pkg\tdeb\tnginx\t"),
        # 손상된 글자를 바꿔 읽은 버전으로는 비교할 수 없다.
        ("1.27.3-1~noble\tamd64", "1.27\ufffd3-1~noble\tamd64"),
        ("ubuntu\t24.04", "ubuntu\t"),
        ("source\tdpkg\t3", "source\tdpkg\t4"),
        ("source\tdpkg", "source\tother"),
        ("source\tapt-origin\t2", "source\tdpkg\t3"),
        # 숫자가 4,300자리를 넘으면 Python이 정수로 바꾸지 못한다.
        ("1.27.3-1~noble\tamd64", "9" * 5000 + "\tamd64"),
    ],
)
def test_broken_linux_inventory_is_rejected(old: str, new: str) -> None:
    text = (ROOT / "shared/examples/ubuntu.tsv").read_text(encoding="utf-8")
    assert old in text
    with pytest.raises(InventoryError):
        parse_inventory(text.replace(old, new))


def test_inventory_without_apps_is_rejected() -> None:
    lines = [line for line in EXAMPLE.splitlines() if not line.startswith("app")]
    text = "\n".join(lines).replace("#end\t10", "#end\t5")
    with pytest.raises(InventoryError):
        parse_inventory(text)


def test_failed_source_is_reported() -> None:
    text = EXAMPLE.replace("source\thotfix\t1\t0", "source\thotfix\t1\t1")
    assert parse_inventory(text).warnings


@pytest.mark.skipif(sys.platform != "win32", reason="Windows에서만 실행")
def test_collector_script_result_is_readable(tmp_path: Path) -> None:
    output = tmp_path / "결과.tsv"
    collect(ROOT / "collector/windows/kisa-sec-collect.ps1", output)
    inventory = parse_inventory(output.read_text(encoding="utf-8"))
    assert inventory.apps
    assert list(tmp_path.iterdir()) == [output]
    # 지원하는 모든 Windows에 .NET Framework 4.x가 들어 있다.
    (net,) = [item for item in inventory.components if item.kind == "net4"]
    assert re.fullmatch(r"4\.\d+\.\d+\.\d+", net.version)
    assert int(net.channel) >= 394802
    assert not inventory.warnings


LIST = """
<table><tr><th>번호</th><th>제목</th><th>작성일</th></tr>
<tr><td>10</td><td><a href="/view.do?nttId=73001&x=1">예시 제품 보안 업데이트 권고</a></td>
<td>2026-12-10</td></tr></table>
"""
DETAIL = """
<input name="nttId" value="7"><div class="content_html">
<p>CVE-2026-0001</p>
<table>
<tr><th>취약점</th><th>제품명</th><th>영향받는 버전</th><th>해결 버전</th></tr>
<tr><td>CVE-2026-0001</td><td>Node.js</td><td>1.0 이상<br>1.5 미만</td><td>1.5</td></tr>
</table>
</div>
"""


def test_parse_list_reads_number_title_day() -> None:
    expected = [("73001", "예시 제품 보안 업데이트 권고", "2026-12-10")]
    assert parse_list(LIST.encode()) == expected


def test_parse_list_ignores_day_in_title() -> None:
    page = LIST.replace("예시 제품", "2022.08.12 이전 제품")
    assert parse_list(page.encode())[0][2] == "2026-12-10"


def test_parse_list_without_day_is_error() -> None:
    with pytest.raises(FeedError):
        parse_list(LIST.replace("2026-12-10", "어제").encode())


def test_parse_list_without_posts_is_error() -> None:
    with pytest.raises(FeedError):
        parse_list("<html>점검 중</html>".encode())


def test_parse_detail_reads_table() -> None:
    detail = parse_detail(DETAIL.encode(), "7")
    assert detail.cves == ("CVE-2026-0001",)
    assert detail.rows[0].product == "Node.js"
    assert detail.rows[0].affected.split() == ["1.0", "이상", "1.5", "미만"]
    assert not detail.unread


def test_parse_detail_ignores_text_outside_body() -> None:
    page = DETAIL + "<p>이전 글: CVE-2026-9999 Python</p>"
    assert parse_detail(page.encode(), "7").cves == ("CVE-2026-0001",)


def test_parse_detail_keeps_unknown_table_as_unread() -> None:
    page = DETAIL.replace("영향받는 버전", "대상")
    detail = parse_detail(page.encode(), "7")
    assert not detail.rows
    assert "Node.js" in detail.unread


def test_parse_detail_rejects_table_outside_body() -> None:
    page = DETAIL.replace(
        '<div class="content_html">', '<div class="content_html"></div>'
    )
    with pytest.raises(FeedError):
        parse_detail(page.encode(), "7")


def test_parse_detail_rejects_cut_page() -> None:
    # 중간에 잘린 응답은 남은 표만으로도 정상처럼 보인다.
    page = DETAIL[: DETAIL.index("</table>")]
    with pytest.raises(FeedError):
        parse_detail(page.encode(), "7")


def test_parse_detail_keeps_text_outside_tables() -> None:
    page = DETAIL.replace(
        "<p>CVE-2026-0001</p>", "<p>o Python에서 발생하는 https://go.dev/</p>"
    )
    assert parse_detail(page.encode(), "7").text.split() == [
        "o",
        "Python에서",
        "발생하는",
    ]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("<table>", "<table><caption>Chrome</caption>"),
        ("</table>", "</table><table>Chrome"),
        ("<p>CVE-2026-0001</p>", "<p>(https://a.example/b)Chrome</p>"),
    ],
)
def test_parse_detail_keeps_text_near_tables(old: str, new: str) -> None:
    page = DETAIL.replace(old, new)
    assert "Chrome" in parse_detail(page.encode(), "7").text


def test_parse_detail_keeps_text_around_nested_table() -> None:
    page = DETAIL.replace("<table>", "<table><tr><td>Python <table>", 1).replace(
        "</table>", "</table> Chrome</td></tr></table>"
    )
    text = parse_detail(page.encode(), "7").text
    assert "Python" in text
    assert "Chrome" in text


def test_parse_detail_requires_body() -> None:
    with pytest.raises(FeedError):
        parse_detail(DETAIL.replace("content_html", "other").encode(), "7")


def test_parse_detail_rejects_changed_table() -> None:
    with pytest.raises(FeedError):
        parse_detail(DETAIL.replace("<td>1.5</td>", "").encode(), "7")


def test_parse_detail_rejects_other_notice() -> None:
    with pytest.raises(FeedError):
        parse_detail(DETAIL.encode(), "8")


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_parse_knvd_rejects_dtd(encoding: str) -> None:
    text = '<!DOCTYPE rss [<!ENTITY a "b">]><rss></rss>'
    with pytest.raises((FeedError, UnicodeDecodeError)):
        parse_knvd(text.encode(encoding))


def result(url: str, text: str) -> Result:
    outcome = Outcome(Status.AFFECTED, text)
    finding = Finding(
        "Node.js",
        "1.0",
        "CVE-2026-0001",
        Verdict.AFFECTED,
        text,
        (Evidence("KISA", text, url, outcome),),
    )
    coverage = Coverage(errors=[text], unmapped=[text])
    return Result(parse_inventory(EXAMPLE), [finding], coverage, [], 1, 1, 90)


def test_report_states_checked_period() -> None:
    page = render(result("https://example.org", "제품"), datetime.now(UTC))
    assert "최근 90일의 KISA 보안공지" in page
    assert "공지에 없는 취약점은 점검하지 않습니다" in page


@pytest.mark.parametrize("url", ["javascript:alert(1)", "http://[x"])
def test_report_escapes_external_text(url: str) -> None:
    page = render(result(url, "<script>x</script>"), datetime.now(UTC))
    assert "<script>" not in page
    assert "javascript:" not in page


def fetcher(store: Store, status: int, body: bytes) -> Fetcher:
    transport = httpx.MockTransport(lambda _: httpx.Response(status, content=body))
    return Fetcher(store, delay=0, transport=transport)


def good(body: bytes) -> bytes:
    if body != b"good":
        raise ValueError("bad")
    return body


@pytest.mark.parametrize(("status", "body"), [(500, b"good"), (200, b"bad")])
def test_fetch_rejects_wrong_response(tmp_path: Path, status: int, body: bytes) -> None:
    store = Store(tmp_path / "feeds.db")
    with fetcher(store, status, body) as source, pytest.raises(FeedError):
        source.get("https://example.org", max_age=60, parse=good)
    assert store.get("https://example.org") is None
    store.close()


def test_failed_address_is_not_tried_again_in_one_run(tmp_path: Path) -> None:
    calls: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(503)

    store = Store(tmp_path / "feeds.db")
    transport = httpx.MockTransport(answer)
    with Fetcher(store, delay=0, transport=transport) as source:
        messages = []
        for _ in range(2):
            with pytest.raises(FeedError) as caught:
                source.get("https://example.org/a", max_age=60, parse=good)
            messages.append(str(caught.value))
        with pytest.raises(FeedError):
            source.get("https://example.org/b", max_age=60, parse=good)
    assert calls.count("https://example.org/a") == 3
    assert calls.count("https://example.org/b") == 3
    assert messages[0] == messages[1] == "https://example.org/a: HTTP 503"
    # 다음 실행에서는 다시 시도한다.
    with fetcher(store, 200, b"good") as source:
        assert source.get("https://example.org/a", max_age=60, parse=good) == b"good"
    store.close()


def test_fetch_uses_saved_response(tmp_path: Path) -> None:
    store = Store(tmp_path / "feeds.db")
    with fetcher(store, 200, b"good") as source:
        source.get("https://example.org", max_age=60, parse=good)
    with fetcher(store, 500, b"") as source:
        saved = source.get("https://example.org", max_age=60, parse=good)
    assert saved == b"good"
    store.close()


def test_fetch_replaces_broken_saved_response(tmp_path: Path) -> None:
    store = Store(tmp_path / "feeds.db")
    store.put("https://example.org", b"bad")
    with fetcher(store, 200, b"good") as source:
        assert source.get("https://example.org", max_age=60, parse=good) == b"good"
    store.close()


def test_store_prunes_old_responses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = Store(tmp_path / "feeds.db")
    monkeypatch.setattr("time.time", lambda: 0.0)
    store.put("https://example.org/old", b"1")
    store.put("https://example.org/rss#saved", b"2")
    monkeypatch.setattr("time.time", lambda: 100.0)
    store.put("https://example.org/new", b"3")
    store.prune(50, keep="https://example.org/rss#")
    assert store.bodies("https://example.org/") == [b"3", b"2"]
    store.close()


def test_store_packs_responses(tmp_path: Path) -> None:
    path = tmp_path / "feeds.db"
    store = Store(path)
    body = b"same text " * 100_000
    store.put("https://example.org", body)
    assert store.get("https://example.org") == body
    store.close()
    assert path.stat().st_size < 100_000


def test_store_packs_old_responses(tmp_path: Path) -> None:
    # 압축하지 않고 저장하던 때의 파일도 읽고, 정리할 때 크기를 줄인다.
    path = tmp_path / "feeds.db"
    Store(path).close()
    body = b"same text " * 100_000
    with sqlite3.connect(path) as db:
        rows = [("https://example.org/rss#1", body, 0.0), ("x", b"", time.time())]
        db.executemany("INSERT INTO responses VALUES (?, ?, ?)", rows)
    db.close()
    store = Store(path)
    assert store.get("https://example.org/rss#1") == body
    for _ in range(2):
        store.prune(50, keep="https://example.org/rss#")
        assert store.bodies("https://example.org/") == [body]
        assert store.get("x") == b""
    store.close()
    assert path.stat().st_size < 100_000


def test_damaged_response_is_fetched_again(tmp_path: Path) -> None:
    store = Store(tmp_path / "feeds.db")
    with sqlite3.connect(tmp_path / "feeds.db") as db:
        row = ("https://example.org", b"\x00zlibdamaged", time.time())
        db.execute("INSERT INTO responses VALUES (?, ?, ?)", row)
    db.close()
    with fetcher(store, 200, b"good") as source:
        assert source.get("https://example.org", max_age=60, parse=good) == b"good"
    store.close()


def test_fetch_reports_parser_assertion(tmp_path: Path) -> None:
    def parse(body: bytes) -> bytes:
        raise AssertionError("html.parser")

    store = Store(tmp_path / "feeds.db")
    with fetcher(store, 200, b"good") as source, pytest.raises(FeedError):
        source.get("https://example.org", max_age=60, parse=parse)
    store.close()


def board_page(*posts: tuple[str, str]) -> str:
    rows = "".join(
        f'<tr><td>1</td><td><a href="?nttId={number}">글</a></td><td>{day}</td></tr>'
        for number, day in posts
    )
    return f"<table>{rows}</table></html>"


def test_notices_stop_after_period_despite_pinned_post(tmp_path: Path) -> None:
    pinned = ("900", "2026-12-14")
    pages = {
        "1": board_page(pinned, ("103", "2026-12-13"), ("102", "2026-12-01")),
        "2": board_page(pinned, ("101", "2026-08-01")),
    }
    requested: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        page = request.url.params.get("pageIndex")
        if page is None:
            number = request.url.params["nttId"]
            return httpx.Response(
                200, text=DETAIL.replace('value="7"', f'value="{number}"')
            )
        requested.append(page)
        return httpx.Response(200, text=pages[page])

    store = Store(tmp_path / "feeds.db")
    source = Fetcher(store, delay=0, transport=httpx.MockTransport(answer))
    warnings: list[str] = []
    with source:
        notices = fetch_notices(
            source, today=date(2026, 12, 16), days=30, warn=warnings.append
        )
    store.close()
    assert [notice.id for notice in notices] == ["900", "103", "102"]
    assert requested == ["1", "2"]
    assert not warnings


def test_notices_before_failed_page_are_kept(tmp_path: Path) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("pageIndex") == "2":
            return httpx.Response(503)
        number = request.url.params.get("nttId")
        page = DETAIL.replace('value="7"', f'value="{number}"')
        listed = board_page(("103", "2026-12-13"))
        return httpx.Response(200, text=page if number else listed)

    store = Store(tmp_path / "feeds.db")
    warnings: list[str] = []
    with Fetcher(store, delay=0, transport=httpx.MockTransport(answer)) as source:
        notices = fetch_notices(
            source, today=date(2026, 12, 16), days=30, warn=warnings.append
        )
    store.close()
    assert [notice.id for notice in notices] == ["103"]
    assert len(warnings) == 1


def test_busy_database_does_not_stop_run(tmp_path: Path) -> None:
    store = Store(tmp_path / "feeds.db")
    store.put("https://example.org/old", b"1")
    other = sqlite3.connect(tmp_path / "feeds.db")
    reader = other.execute("SELECT url FROM responses")
    reader.fetchone()
    store.put("https://example.org/new", b"2")
    other.execute("BEGIN")
    other.execute("SELECT count(*) FROM responses").fetchone()
    store.prune(-1, keep="x")
    other.close()
    store.prune(-1, keep="x")
    assert store.bodies("https://") == []
    store.close()


@pytest.mark.parametrize(
    "pages",
    [
        # 쪽 번호를 무시하고 항상 같은 쪽을 보내는 경우
        [("103", "2026-12-13"), ("102", "2026-12-01")],
        # 기간 안의 글이 하나도 없는 경우
        [("101", "2026-08-01")],
    ],
)
def test_short_notice_list_is_reported(
    tmp_path: Path, pages: list[tuple[str, str]]
) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        number = request.url.params.get("nttId")
        page = DETAIL.replace('value="7"', f'value="{number}"')
        return httpx.Response(200, text=page if number else board_page(*pages))

    store = Store(tmp_path / "feeds.db")
    warnings: list[str] = []
    transport = httpx.MockTransport(answer)
    with Fetcher(store, delay=0, transport=transport) as source:
        fetch_notices(source, today=date(2026, 12, 16), days=30, warn=warnings.append)
    store.close()
    assert len(warnings) == 1


def fix(version: str) -> Finding:
    return Finding("Python", "3.12.10", "CVE", Verdict.AFFECTED, "", (), fix=version)


def test_update_steps_separates_other_branch() -> None:
    found = update_steps("3.12.10", [fix("3.12.11"), fix("3.12.16"), fix("3.16.0")])
    assert found == [Step("같은 계열", "3.12.16", 2), Step("전체 해결", "3.16.0", 3)]


def test_update_steps_single_branch_has_one_step() -> None:
    assert update_steps("22.23.5", [fix("22.24.0")]) == [
        Step("전체 해결", "22.24.0", 1)
    ]


def test_update_steps_without_fix_is_empty() -> None:
    assert update_steps("17.0.20.1", [fix("")]) == []
