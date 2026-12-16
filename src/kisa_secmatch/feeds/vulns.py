"""CVE 원본, 실제 악용 목록(KEV), OSV Bitnami 자료를 수집한다."""

import io
import json
import re
import zipfile
from collections.abc import Iterable
from typing import Any

from kisa_secmatch.feeds.http import DAY, FeedError, Fetcher
from kisa_secmatch.models import CveRecord

_CVE_API = "https://cveawg.mitre.org/api/cve/"
_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_BITNAMI = "https://osv-vulnerabilities.storage.googleapis.com/Bitnami/all.zip"
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_MAX_ENTRY = 5 * 1024 * 1024
_MAX_UNPACKED = 500 * 1024 * 1024
_MIN_KEV = 1000

type OsvData = dict[str, dict[str, list[dict[str, Any]]]]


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


def fetch_bitnami(fetcher: Fetcher, packages: Iterable[str]) -> OsvData:
    """패키지별로 CVE 번호와 영향 범위를 받는다.

    목록 전체를 내려받아 PC 안에서 고르므로 설치한 제품이 외부에 알려지지 않는다.

    Returns:
        ``{패키지: {CVE 번호: OSV affected 목록}}``
    """
    wanted = list(packages)
    return fetcher.get(
        _BITNAMI, max_age=DAY, parse=lambda body: parse_bitnami(body, wanted)
    )


def parse_bitnami(body: bytes, packages: Iterable[str]) -> OsvData:
    """OSV 압축 파일에서 필요한 패키지만 읽는다."""
    result: OsvData = {package: {} for package in packages}
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        entries = archive.infolist()
        if sum(entry.file_size for entry in entries) > _MAX_UNPACKED:
            raise FeedError("OSV 자료가 너무 큽니다.")
        for entry in entries:
            package = next(
                (p for p in result if entry.filename.startswith(f"BIT-{p}-")), None
            )
            if package is None:
                continue
            if entry.file_size > _MAX_ENTRY:
                raise FeedError(f"OSV 항목이 너무 큽니다: {entry.filename}")
            item = json.loads(archive.read(entry))
            if item.get("withdrawn"):
                continue
            affected = [
                found
                for found in _dicts(item.get("affected"))
                if found["package"]["name"] == package
            ]
            for found in affected:
                for span in _dicts(found.get("ranges")):
                    _dicts(span.get("events"))
            cves = [name for name in item.get("aliases") or [] if _CVE.fullmatch(name)]
            for cve in cves if affected else []:
                result[package].setdefault(cve, []).extend(affected)
    empty = [package for package, items in result.items() if not items]
    if empty:
        raise FeedError(f"OSV 자료에서 찾지 못한 패키지: {', '.join(empty)}")
    return result
