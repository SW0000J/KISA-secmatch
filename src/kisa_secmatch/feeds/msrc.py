"""Microsoft 보안 업데이트 자료를 수집한다."""

import json
import re
from typing import Any

from kisa_secmatch.feeds.http import DAY, FeedError, Fetcher

_API = "https://api.msrc.microsoft.com/cvrf/v3.0"
_MONTHLY = re.compile(r"(\d{4})-([A-Z][a-z]{2})")
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def fetch_months(fetcher: Fetcher, count: int) -> list[dict[str, Any]]:
    """최근 월간 문서를 새것부터 받는다."""
    listing = _get(fetcher, f"{_API}/updates", "value")
    months = []
    for item in listing["value"]:
        match = _MONTHLY.fullmatch(item["ID"])
        if match and match.group(2) in _MONTHS:
            order = (int(match.group(1)), _MONTHS.index(match.group(2)))
            months.append((order, item["ID"]))
    if not months:
        raise FeedError("Microsoft 월간 문서 목록이 비어 있습니다.")
    months.sort(reverse=True)
    return [
        _get(fetcher, f"{_API}/cvrf/{name}", "Vulnerability")
        for _, name in months[:count]
    ]


def _get(fetcher: Fetcher, url: str, key: str) -> dict[str, Any]:
    def check(body: bytes) -> bool:
        try:
            return key in json.loads(body)
        except ValueError:
            return False

    body = fetcher.get(url, max_age=DAY / 2, check=check, accept="application/json")
    data: dict[str, Any] = json.loads(body)
    return data
