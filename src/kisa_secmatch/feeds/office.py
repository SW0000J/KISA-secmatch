"""Microsoft 365 앱의 채널별 보안 업데이트 빌드를 수집한다.

Microsoft의 월간 자료에는 Office의 수정 빌드 대신 이 페이지의 주소만 있다.
"""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from kisa_secmatch.feeds.http import DAY, FeedError, Fetcher

OFFICE_PAGE = (
    "https://learn.microsoft.com/en-us/officeupdates/microsoft365-apps-security-updates"
)
_DATE = re.compile(r"[A-Z][a-z]{2,8} \d{1,2}, 20\d\d", re.ASCII)
_BUILD = re.compile(
    r"(?P<channel>[^:]{1,120}): Version \d{4} \(Build (?P<build>\d{4,6}\.\d{4,6})\)",
    re.ASCII,
)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.ASCII)


@dataclass
class OfficeRelease:
    """하루에 나온 보안 업데이트."""

    date: str
    # (채널 이름, 빌드)
    builds: list[tuple[str, str]] = field(default_factory=list)
    cves: set[str] = field(default_factory=set)


class _Page(HTMLParser):
    """제목의 날짜마다 그 아래의 글을 모은다."""

    def __init__(self) -> None:
        super().__init__()
        self.sections: list[tuple[str, list[str]]] = []
        self._heading: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "h2":
            self._heading = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "h2" and self._heading is not None:
            self.sections.append((" ".join("".join(self._heading).split()), []))
            self._heading = None

    def handle_data(self, data: str) -> None:
        if self._heading is not None:
            self._heading.append(data)
        elif self.sections:
            self.sections[-1][1].append(data)


def fetch_office_releases(fetcher: Fetcher) -> list[OfficeRelease]:
    """보안 업데이트를 새것부터 돌려준다."""
    return fetcher.get(OFFICE_PAGE, max_age=DAY / 2, parse=parse_office_page)


def parse_office_page(body: bytes) -> list[OfficeRelease]:
    """페이지에서 날짜별 빌드와 취약점 번호를 읽는다.

    구조가 바뀌면 수정 빌드가 없는 것처럼 보이므로, 최근 항목에 빌드와 취약점이 모두
    있는지 확인한다.
    """
    page = _Page()
    page.feed(body.decode("utf-8"))
    page.close()
    releases = []
    for heading, texts in page.sections:
        if not _DATE.fullmatch(heading):
            continue
        release = OfficeRelease(heading)
        for text in texts:
            if match := _BUILD.fullmatch(" ".join(text.split())):
                release.builds.append((match["channel"], match["build"]))
            release.cves.update(_CVE.findall(text))
        releases.append(release)
    if not releases or not releases[0].builds or not releases[0].cves:
        raise FeedError("Office 보안 업데이트 페이지의 구조가 예상과 다릅니다.")
    return releases
