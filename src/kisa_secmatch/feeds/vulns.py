"""CVE 원본과 실제 악용 목록(KEV)을 수집한다."""

import json
import re
from typing import Any

from kisa_secmatch.feeds.http import DAY, FeedError, Fetcher
from kisa_secmatch.models import CveRecord

_CVE_API = "https://cveawg.mitre.org/api/cve/"
_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_MIN_KEV = 1000


def fetch_cve(fetcher: Fetcher, cve: str) -> CveRecord:
    """CVE 원본에서 영향 범위와 점수를 받는다."""
    if not _CVE.fullmatch(cve):
        raise FeedError(f"CVE 번호 형식이 아닙니다: {cve[:30]!r}")
    return fetcher.get(
        _CVE_API + cve,
        max_age=3 * DAY,
        parse=lambda body: parse_cve(body, cve),
        # 응답 헤더에 1분당 25,000회까지 허용한다고 적혀 있다.
        pace=0.1,
    )


def parse_cve(body: bytes, cve: str) -> CveRecord:
    """CVE 원본의 구조를 확인하고 필요한 값만 남긴다."""
    record = json.loads(body)
    if record["cveMetadata"]["cveId"] != cve:
        raise FeedError("요청한 CVE와 다른 자료입니다.")
    containers = record["containers"]
    cna = containers["cna"]
    affected = _dicts(cna.get("affected"))
    for item in affected:
        for entry in _dicts(item.get("versions")):
            _dicts(entry.get("changes"))
    scores = [
        float(value["baseScore"])
        for container in [cna, *_dicts(containers.get("adp"))]
        for metric in _dicts(container.get("metrics"))
        for key, value in metric.items()
        if key.startswith("cvssV") and value.get("baseScore") is not None
    ]
    return CveRecord(tuple(affected), max(scores, default=None))


def _dicts(value: Any) -> list[dict[str, Any]]:
    """없거나 ``null``이면 빈 목록, 구조가 다르면 오류로 처리한다."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise FeedError("목록이 있어야 할 자리에 다른 값이 있습니다.")
    return value


def fetch_kev(fetcher: Fetcher) -> set[str]:
    """CISA가 실제 악용을 확인한 CVE 번호를 받는다."""
    return fetcher.get(_KEV, max_age=DAY / 2, parse=_parse_kev)


def _parse_kev(body: bytes) -> set[str]:
    found = {str(item["cveID"]) for item in json.loads(body)["vulnerabilities"]}
    if len(found) < _MIN_KEV:
        raise FeedError("실제 악용 목록이 예상보다 너무 짧습니다.")
    return found
