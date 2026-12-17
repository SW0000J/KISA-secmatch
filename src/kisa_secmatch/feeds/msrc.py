"""Microsoft 보안 업데이트 자료를 수집한다."""

import json
import re
from datetime import date
from typing import Any

from kisa_secmatch.feeds.http import DAY, FeedError, Fetcher

_API = "https://api.msrc.microsoft.com/cvrf/v3.0"
_MONTHLY = re.compile(r"(\d{4})-([A-Z][a-z]{2})")
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_ACCEPT = "application/json"


def fetch_month_names(fetcher: Fetcher) -> list[tuple[str, date]]:
    """월간 문서의 이름과 그달의 첫날을 새것부터 돌려준다."""
    return fetcher.get(
        f"{_API}/updates", max_age=DAY / 2, parse=_parse_months, accept=_ACCEPT
    )


def fetch_month(fetcher: Fetcher, name: str, *, recent: bool) -> dict[str, Any]:
    """월간 문서 하나를 받는다.

    한 달 분량이 30MB가 넘으므로 거의 바뀌지 않는 지난 문서는 일주일에 한 번만 받는다.
    """
    return fetcher.get(
        f"{_API}/cvrf/{name}",
        max_age=DAY / 2 if recent else 7 * DAY,
        parse=parse_document,
        accept=_ACCEPT,
    )


def _parse_months(body: bytes) -> list[tuple[str, date]]:
    months = []
    for item in json.loads(body)["value"]:
        match = _MONTHLY.fullmatch(item["ID"])
        if match and match.group(2) in _MONTHS:
            month = _MONTHS.index(match.group(2)) + 1
            months.append((item["ID"], date(int(match.group(1)), month, 1)))
    if not months:
        raise FeedError("Microsoft 월간 문서 목록이 비어 있습니다.")
    return sorted(months, key=lambda item: item[1], reverse=True)


def parse_document(body: bytes) -> dict[str, Any]:
    """월간 문서의 구조를 확인한다.

    필드 이름이 바뀌면 취약점이 하나도 없는 것처럼 보이므로, 판정에 쓰는 값이
    실제로 들어 있는지 확인한다.
    """
    data: dict[str, Any] = json.loads(body)
    products = data["ProductTree"]["FullProductName"]
    if not all(
        isinstance(item["ProductID"], str) and isinstance(item["Value"], str)
        for item in products
    ):
        raise FeedError("Microsoft 제품 목록의 구조가 예상과 다릅니다.")
    builds = 0
    for item in data["Vulnerability"]:
        if not isinstance(item["CVE"], str):
            raise FeedError("Microsoft 취약점 번호의 형식이 예상과 다릅니다.")
        for status in item["ProductStatuses"]:
            if not isinstance(status["ProductID"], list):
                raise FeedError("Microsoft 영향 제품의 구조가 예상과 다릅니다.")
        for fix in item.get("Remediations") or []:
            if fix.get("FixedBuild"):
                if not isinstance(fix["ProductID"], list):
                    raise FeedError("Microsoft 수정 제품의 구조가 예상과 다릅니다.")
                builds += 1
    if not builds:
        raise FeedError("Microsoft 자료에 수정 빌드가 없습니다.")
    return data
