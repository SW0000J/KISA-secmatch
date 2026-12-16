"""보호나라 보안공지와 KNVD 국내 취약점 목록을 수집한다."""

import json
import re
import xml.etree.ElementTree as ET  # noqa: S405 - DTD가 있는 응답은 읽지 않는다
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, timedelta
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

from kisa_secmatch.feeds.http import DAY, FeedError, Fetcher
from kisa_secmatch.models import Notice, NoticeRow

_BOARD = "https://www.boho.or.kr/kr/bbs"
_QUERY = "bbsId=B0000133&menuNo=205020"
_KNVD = "https://knvd.krcert.or.kr/rss/security/info"
KNVD_SAVED = f"{_KNVD}#"
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_DAY = re.compile(r"(\d{4})[-.](\d{2})[-.](\d{2})\.?")
# 주소에 바로 붙은 한글과 닫는 괄호 뒤의 글은 주소로 보지 않는다.
_LINK = re.compile(r"https?://[!-'*-~]+")
_MAX_PAGES = 60
_LINE_TAGS = {"br", "p", "div", "li"}
_BODY_CLASS = "content_html"


class _Tables(HTMLParser):
    """HTML의 표를 행과 칸의 목록으로 바꾸고, 공지 본문의 글자를 모은다."""

    def __init__(self) -> None:
        super().__init__()
        self.in_body: list[bool] = []
        self.body: list[str] = []
        self.outside: list[str] = []
        self.has_body = False
        self._depth = 0
        self.tables: list[list[list[str]]] = []
        self.links: list[list[str]] = []
        self._cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "div":
            classes = (dict(attrs).get("class") or "").split()
            if self._depth or _BODY_CLASS in classes:
                self._depth += 1
                self.has_body = True
        if tag == "table":
            if self._cell is not None:
                # 칸 안에 표가 또 있으면 그 칸의 글을 따로 남긴다.
                self.outside.append("".join(self._cell))
                self._cell = None
            self.tables.append([])
            self.in_body.append(self._depth > 0)
        elif tag == "tr" and self.tables:
            self.tables[-1].append([])
            self.links.append([])
        elif tag in {"td", "th"} and self.tables and self.tables[-1]:
            self._cell = []
        elif tag in _LINE_TAGS and self._cell is not None:
            self._cell.append("\n")
        elif tag == "a" and self.links:
            self.links[-1].append(dict(attrs).get("href") or "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "div" and self._depth:
            self._depth -= 1
        if tag in {"td", "th"} and self._cell is not None:
            lines = "".join(self._cell).split("\n")
            text = "\n".join(filter(None, (" ".join(line.split()) for line in lines)))
            self.tables[-1][-1].append(text)
            self._cell = None

    @property
    def complete(self) -> bool:
        """본문이 있고 끝까지 닫혔는지 확인한다. 중간에 잘린 응답은 닫히지 않는다."""
        return self.has_body and self._depth == 0

    def handle_data(self, data: str) -> None:
        if self._depth:
            self.body.append(data)
            if self._cell is None:
                self.outside.append(data)
        if self._cell is not None:
            # 원본 HTML의 줄바꿈은 화면에서 공백이다.
            self._cell.append(data.replace("\n", " "))


def find_cves(text: str) -> tuple[str, ...]:
    """본문에 나온 CVE 번호를 순서대로 중복 없이 찾는다."""
    return tuple(dict.fromkeys(match.upper() for match in _CVE.findall(text)))


def parse_list(body: bytes) -> list[tuple[str, str, str]]:
    """게시판 목록에서 글 번호, 제목, 날짜를 읽는다."""
    parser = _Tables()
    parser.feed(body.decode("utf-8"))
    rows = [row for table in parser.tables for row in table]
    found = []
    for row, links in zip(rows, parser.links, strict=True):
        number = re.search(r"nttId=(\d+)", " ".join(links))
        if number is None:
            continue
        # 제목에도 날짜가 있을 수 있어 칸 전체가 날짜인 것만 작성일로 본다.
        day = next((m for cell in row if (m := _DAY.fullmatch(cell))), None)
        if day is None or len(row) < 2:
            raise FeedError("보안공지 목록의 구조가 예상과 다릅니다.")
        found.append((number.group(1), row[1], "-".join(day.groups())))
    if not found:
        raise FeedError("보안공지 목록에 글이 없습니다.")
    return found


@dataclass(frozen=True)
class Detail:
    """공지 본문에서 읽은 값."""

    cves: tuple[str, ...] = ()
    rows: tuple[NoticeRow, ...] = ()
    unread: str = ""
    text: str = ""


def parse_detail(page: bytes, number: str) -> Detail:
    """공지 본문에서 CVE 번호와 영향 버전 표를 읽는다.

    본문 밖에는 이전 글과 다음 글의 제목이 있으므로 본문 안의 값만 쓴다.

    Raises:
        FeedError: 공지 본문이 아니거나 표의 구조가 예상과 다를 때.
    """
    html = page.decode("utf-8")
    parser = _Tables()
    parser.feed(html)
    if not parser.complete or f'value="{number}"' not in html:
        raise FeedError("공지 본문이 없거나 중간에 잘렸습니다.")
    rows: list[NoticeRow] = []
    unread: list[str] = []
    found = False
    for table, in_body in zip(parser.tables, parser.in_body, strict=True):
        columns = _columns(table[0]) if table else None
        if columns is None:
            if in_body:
                unread += [cell for cells in table for cell in cells]
            continue
        if not in_body:
            raise FeedError("본문 밖에 버전 표가 있습니다.")
        found = True
        product, affected, fixed, cve = columns
        for cells in table[1:]:
            if len(cells) != len(table[0]):
                raise FeedError("공지의 표 구조를 해석하지 못했습니다.")
            rows.append(
                NoticeRow(
                    cves=find_cves(cells[cve]) if cve is not None else (),
                    product=" ".join(cells[product].split()),
                    affected=cells[affected],
                    fixed=cells[fixed] if fixed is not None else "",
                )
            )
    text = " ".join(parser.body)
    if not found:
        return Detail(find_cves(text), unread=text)
    # 참고 링크의 git.kernel.org 같은 주소를 제품 이름으로 보지 않는다.
    outside = _LINK.sub(" ", " ".join(parser.outside))
    return Detail(find_cves(text), tuple(rows), "\n".join(unread), outside)


def _columns(header: list[str]) -> tuple[int, int, int | None, int | None] | None:
    """표 제목에서 제품, 영향 버전, 해결 버전, CVE 칸의 위치를 찾는다."""
    titles = ["".join(title.split()).casefold() for title in header]

    def find(*patterns: str) -> int | None:
        return next(
            (i for i, t in enumerate(titles) if all(re.search(p, t) for p in patterns)),
            None,
        )

    affected = find("영향|취약", "버전")
    product = find("제품|소프트웨어")
    if product is None or affected is None or product == affected:
        return None
    fixed = find("해결|조치|패치")
    return product, affected, fixed, find("^취약점|cve")


def fetch_notices(
    fetcher: Fetcher, *, today: date, days: int, warn: Callable[[str], None]
) -> list[Notice]:
    """최근 ``days``일의 보안공지를 수집한다."""
    oldest = (today - timedelta(days=days)).isoformat()
    notices: dict[str, Notice] = {}
    seen: set[str] = set()
    for page in range(1, _MAX_PAGES + 1):
        url = f"{_BOARD}/list.do?{_QUERY}&pageIndex={page}"
        try:
            items = fetcher.get(url, max_age=DAY / 24, parse=parse_list)
        except FeedError as error:
            # 앞쪽에서 받은 공지로 찾은 취약점까지 버리지 않는다.
            warn(f"보안공지 목록의 {page}쪽부터 받지 못했습니다: {error}")
            break
        # 상단 고정 글은 모든 쪽에 반복되므로 처음 보는 글만 확인한다.
        fresh = [item for item in items if item[0] not in seen]
        seen.update(number for number, _, _ in items)
        recent = [item for item in fresh if item[2] >= oldest]
        for number, title, day in recent:
            notices[number] = _fetch_notice(fetcher, number, title, day, warn)
        if not fresh:
            # 다음 쪽을 요청해도 같은 글만 오면 목록을 끝까지 읽지 못한 것이다.
            warn("보안공지 목록의 다음 쪽을 읽지 못해 일부만 수집했습니다.")
        if not recent:
            break
    else:
        warn("보안공지 목록이 너무 길어 일부만 수집했습니다.")
    if not notices:
        warn(f"최근 {days}일의 보안공지를 찾지 못했습니다.")
    return list(notices.values())


def _fetch_notice(
    fetcher: Fetcher, number: str, title: str, day: str, warn: Callable[[str], None]
) -> Notice:
    url = f"{_BOARD}/view.do?{_QUERY}&nttId={number}"
    detail = Detail()
    try:
        detail = fetcher.get(
            url, max_age=14 * DAY, parse=lambda body: parse_detail(body, number)
        )
    except FeedError as error:
        warn(f"공지를 읽지 못했습니다: {title} ({error})")
    return Notice(
        id=number,
        title=title,
        url=url,
        published=day,
        cves=detail.cves,
        rows=detail.rows,
        unread=detail.unread,
        text=detail.text,
    )


def parse_knvd(body: bytes) -> list[Notice]:
    """KNVD 국내 취약점 RSS를 읽는다."""
    # UTF-8로 먼저 읽어야 다른 인코딩으로 숨긴 선언을 놓치지 않는다.
    text = body.decode("utf-8")
    if "\0" in text or re.search(r"<!(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise FeedError("KNVD 응답에 허용하지 않는 선언이 있습니다.")
    try:
        root = ET.fromstring(text)  # noqa: S314 - 위에서 DTD를 거부했다
    except ET.ParseError as error:
        raise FeedError(f"KNVD 응답을 해석하지 못했습니다: {error}") from error
    notices = []
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        published = parsedate_to_datetime(item.findtext("pubDate") or "")
        day = published.date().isoformat()
        notices.append(_knvd_notice(title, link, day))
    if not notices:
        raise FeedError("KNVD 목록이 비어 있습니다.")
    return notices


def fetch_knvd(fetcher: Fetcher, warn: Callable[[str], None]) -> list[Notice]:
    """한컴오피스, 알집 같은 국내 제품의 취약점을 수집한다.

    RSS에는 최근 10건만 있어, 새 글에 밀려난 항목도 계속 비교하도록 쌓아 둔다. 새로
    받지 못해도 쌓아 둔 항목은 쓴다.
    """
    try:
        for notice in fetcher.get(_KNVD, max_age=DAY / 24, parse=parse_knvd):
            saved = [notice.title, notice.url, notice.published]
            fetcher.store.put(KNVD_SAVED + notice.id, json.dumps(saved).encode())
    except FeedError as error:
        warn(f"KNVD 자료를 받지 못했습니다: {error}")
    notices = []
    for body in fetcher.store.bodies(KNVD_SAVED):
        title, link, day = json.loads(body)
        notices.append(_knvd_notice(title, link, day))
    return notices


def _knvd_notice(title: str, link: str, day: str) -> Notice:
    return Notice(f"{link} {title}", title, link, day, find_cves(title))
