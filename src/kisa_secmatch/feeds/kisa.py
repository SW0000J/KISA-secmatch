"""보호나라 보안공지와 KNVD 국내 취약점 목록을 수집한다."""

import re
import xml.etree.ElementTree as ET  # noqa: S405 - DTD가 있는 응답은 읽지 않는다
from collections.abc import Callable
from datetime import date, timedelta
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

from kisa_secmatch.feeds.http import DAY, FeedError, Fetcher
from kisa_secmatch.models import Notice, NoticeRow

_BOARD = "https://www.boho.or.kr/kr/bbs"
_QUERY = "bbsId=B0000133&menuNo=205020"
_KNVD = "https://knvd.krcert.or.kr/rss/security/info"
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_MAX_PAGES = 60
_HEADERS = {"product": "제품", "affected": "영향", "fixed": "해결", "cve": "취약점"}


class _Tables(HTMLParser):
    """HTML의 표를 행과 칸의 목록으로 바꾼다."""

    def __init__(self) -> None:
        super().__init__()
        self.tables: list[list[list[str]]] = []
        self.links: list[list[str]] = []
        self._cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self.tables.append([])
        elif tag == "tr" and self.tables:
            self.tables[-1].append([])
            self.links.append([])
        elif tag in {"td", "th"} and self.tables and self.tables[-1]:
            self._cell = []
        elif tag == "br" and self._cell is not None:
            self._cell.append("\n")
        elif tag == "a" and self.links:
            self.links[-1].append(dict(attrs).get("href") or "")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"td", "th"} and self._cell is not None:
            text = re.sub(r"[^\S\n]+", " ", "".join(self._cell)).strip()
            self.tables[-1][-1].append(text)
            self._cell = None

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._cell.append(data)


def find_cves(text: str) -> tuple[str, ...]:
    """본문에 나온 CVE 번호를 순서대로 중복 없이 찾는다."""
    return tuple(dict.fromkeys(match.upper() for match in _CVE.findall(text)))


def parse_list(html: str) -> list[tuple[str, str, str]]:
    """게시판 목록에서 글 번호, 제목, 날짜를 읽는다."""
    parser = _Tables()
    parser.feed(html)
    rows = [row for table in parser.tables for row in table]
    found = []
    for row, links in zip(rows, parser.links, strict=True):
        number = re.search(r"nttId=(\d+)", " ".join(links))
        day = re.search(r"\d{4}-\d{2}-\d{2}", " ".join(row).replace(".", "-"))
        if number and day and len(row) > 1:
            found.append((number.group(1), row[1], day.group()))
    return found


def parse_detail(html: str) -> tuple[tuple[str, ...], tuple[NoticeRow, ...]]:
    """공지 본문에서 CVE 번호와 영향 버전 표를 읽는다."""
    parser = _Tables()
    parser.feed(html)
    rows: list[NoticeRow] = []
    for table in parser.tables:
        if not table:
            continue
        columns = {
            key: index
            for key, word in _HEADERS.items()
            for index, title in enumerate(table[0])
            if word in title.replace(" ", "")
        }
        if not {"product", "affected", "fixed"} <= columns.keys():
            continue
        for cells in table[1:]:
            if len(cells) != len(table[0]):
                raise FeedError("공지의 표 구조를 해석하지 못했습니다.")
            cve = cells[columns["cve"]] if "cve" in columns else ""
            rows.append(
                NoticeRow(
                    cves=find_cves(cve),
                    product=cells[columns["product"]],
                    affected=cells[columns["affected"]],
                    fixed=cells[columns["fixed"]],
                )
            )
    return find_cves(html), tuple(rows)


def fetch_notices(
    fetcher: Fetcher, *, today: date, days: int, warn: Callable[[str], None]
) -> list[Notice]:
    """최근 ``days``일의 보안공지를 수집한다."""
    oldest = (today - timedelta(days=days)).isoformat()
    notices: dict[str, Notice] = {}
    seen: set[str] = set()
    for page in range(1, _MAX_PAGES + 1):
        url = f"{_BOARD}/list.do?{_QUERY}&pageIndex={page}"
        body = fetcher.get(url, max_age=DAY / 24, check=lambda b: b"nttId=" in b)
        items = parse_list(body.decode("utf-8", "replace"))
        if not items:
            raise FeedError("보안공지 목록을 해석하지 못했습니다.")
        # 상단 고정 글은 모든 쪽에 반복되므로 처음 보는 글만 확인한다.
        fresh = [item for item in items if item[0] not in seen]
        seen.update(number for number, _, _ in items)
        recent = [item for item in fresh if item[2] >= oldest]
        for number, title, day in recent:
            notices[number] = _fetch_notice(fetcher, number, title, day, warn)
        if not recent:
            return list(notices.values())
    warn("보안공지 목록이 너무 길어 일부만 수집했습니다.")
    return list(notices.values())


def _fetch_notice(
    fetcher: Fetcher, number: str, title: str, day: str, warn: Callable[[str], None]
) -> Notice:
    url = f"{_BOARD}/view.do?{_QUERY}&nttId={number}"
    cves: tuple[str, ...] = ()
    rows: tuple[NoticeRow, ...] = ()
    try:
        body = fetcher.get(url, max_age=14 * DAY, check=lambda b: b"</html>" in b)
        cves, rows = parse_detail(body.decode("utf-8", "replace"))
    except FeedError as error:
        warn(f"공지를 읽지 못했습니다: {title} ({error})")
    return Notice(number, title, url, day, cves, rows)


def parse_knvd(xml: bytes) -> list[Notice]:
    """KNVD 국내 취약점 RSS를 읽는다."""
    if b"<!DOCTYPE" in xml or b"<!ENTITY" in xml:
        raise FeedError("KNVD 응답에 허용하지 않는 선언이 있습니다.")
    try:
        root = ET.fromstring(xml)  # noqa: S314 - 위에서 DTD를 거부했다
    except ET.ParseError as error:
        raise FeedError(f"KNVD 응답을 해석하지 못했습니다: {error}") from error
    notices = []
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        published = _day(item.findtext("pubDate") or "")
        notices.append(Notice(link, title, link, published, find_cves(title)))
    return notices


def _day(text: str) -> str:
    """RSS 날짜를 ``2026-12-16`` 형식으로 바꾼다."""
    try:
        return parsedate_to_datetime(text).date().isoformat()
    except ValueError:
        return text.strip()


def fetch_knvd(fetcher: Fetcher) -> list[Notice]:
    """한컴오피스, 알집 같은 국내 제품의 최근 취약점을 수집한다."""
    notices = parse_knvd(
        fetcher.get(_KNVD, max_age=DAY / 24, check=lambda b: b"<rss" in b[:500])
    )
    if not notices:
        raise FeedError("KNVD 목록이 비어 있습니다.")
    return notices
