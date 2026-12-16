"""CVE 원본, 실제 악용 목록(KEV), OSV Bitnami 자료를 수집한다."""

import io
import json
import re
import zipfile
from collections.abc import Iterable
from typing import Any

from kisa_secmatch.feeds.http import DAY, FeedError, Fetcher

_CVE_API = "https://cveawg.mitre.org/api/cve/"
_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_BITNAMI = "https://osv-vulnerabilities.storage.googleapis.com/Bitnami/all.zip"
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_MAX_ENTRY = 5 * 1024 * 1024


def fetch_cve(fetcher: Fetcher, cve: str) -> dict[str, Any]:
    """CVE 원본에서 번호를 부여한 기관이 쓴 부분과 보충 자료를 받는다."""
    if not _CVE.fullmatch(cve):
        raise FeedError(f"CVE 번호 형식이 아닙니다: {cve[:30]!r}")
    body = fetcher.get(_CVE_API + cve, max_age=3 * DAY, check=_is_json)
    record = json.loads(body)
    try:
        containers = record["containers"]
        return {"cna": containers["cna"], "adp": containers.get("adp", [])}
    except (KeyError, TypeError) as error:
        raise FeedError(f"{cve} 원본의 구조가 예상과 다릅니다.") from error


def cvss_score(record: dict[str, Any]) -> float | None:
    """CVE 원본에 적힌 CVSS 점수 중 가장 높은 값을 찾는다."""
    scores = [
        float(value["baseScore"])
        for container in [record["cna"], *record["adp"]]
        for metric in container.get("metrics", [])
        for key, value in metric.items()
        if key.startswith("cvssV") and "baseScore" in value
    ]
    return max(scores, default=None)


def fetch_kev(fetcher: Fetcher) -> set[str]:
    """CISA가 실제 악용을 확인한 CVE 번호를 받는다."""
    data = json.loads(fetcher.get(_KEV, max_age=DAY / 2, check=_is_json))
    found = {str(item["cveID"]) for item in data.get("vulnerabilities", [])}
    if len(found) < 1000:
        raise FeedError("실제 악용 목록이 예상보다 너무 짧습니다.")
    return found


def fetch_bitnami(
    fetcher: Fetcher, packages: Iterable[str]
) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """패키지별로 CVE 번호와 영향 범위를 받는다.

    목록 전체를 내려받아 PC 안에서 고르므로 설치한 제품이 외부에 알려지지 않는다.

    Returns:
        ``{패키지: {CVE 번호: OSV affected 목록}}``
    """
    body = fetcher.get(_BITNAMI, max_age=DAY, check=lambda b: b[:2] == b"PK")
    result: dict[str, dict[str, list[dict[str, Any]]]] = {p: {} for p in packages}
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        for entry in archive.infolist():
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
                a for a in item.get("affected", []) if a["package"]["name"] == package
            ]
            cves = [name for name in item.get("aliases", []) if _CVE.fullmatch(name)]
            for cve in cves if affected else []:
                result[package].setdefault(cve, []).extend(affected)
    empty = [package for package, items in result.items() if not items]
    if empty:
        raise FeedError(f"OSV 자료에서 찾지 못한 패키지: {', '.join(empty)}")
    return result


def _is_json(body: bytes) -> bool:
    try:
        return isinstance(json.loads(body), dict)
    except ValueError:
        return False
