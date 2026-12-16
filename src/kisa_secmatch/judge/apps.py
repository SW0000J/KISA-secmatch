"""일반 프로그램의 취약점을 여러 자료로 판정한다."""

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from kisa_secmatch.judge.parsing import cve_ranges, kisa_ranges, osv_ranges
from kisa_secmatch.judge.ranges import Range, evaluate
from kisa_secmatch.models import Evidence, Notice, Outcome, Status, Verdict
from kisa_secmatch.products import Product
from kisa_secmatch.versions import Version

_CVE_PAGE = "https://www.cve.org/CVERecord?id="
_UNREADABLE = Outcome(Status.UNKNOWN, "영향 범위를 해석하지 못함")


def kisa_evidence(
    product: Product, version: Version, cve: str, notice: Notice
) -> Evidence | None:
    """KISA 공지의 표에 이 제품과 CVE가 있으면 비교한다."""
    rows = [
        row
        for row in notice.rows
        if product.matches_kisa(row.product)
        and (cve in row.cves or (not row.cves and cve in notice.cves))
    ]
    if not rows:
        return None
    ranges: list[Range] = []
    readable = True
    for row in rows:
        parsed = kisa_ranges(row.affected, row.fixed)
        if parsed is None:
            readable = False
        else:
            ranges.extend(parsed)
    outcome = evaluate(version, ranges) if ranges else _UNREADABLE
    # 읽지 못한 줄이 있으면 그 줄에 해당할 수 있으므로 "영향 없음"을 줄 수 없다.
    if not readable and outcome.status is not Status.AFFECTED:
        outcome = _UNREADABLE
    basis = " / ".join(dict.fromkeys(row.affected for row in rows))
    return Evidence("KISA", basis, notice.url, outcome)


def cve_evidence(
    product: Product, version: Version, cve: str, record: Mapping[str, Any]
) -> Evidence | None:
    """CVE 원본에 이 제품이 있으면 비교한다."""
    outcomes: list[Outcome] = []
    for item in record["cna"].get("affected", []):
        if not product.matches_cve(item.get("vendor", ""), item.get("product", "")):
            continue
        ranges = cve_ranges(item)
        outcome = evaluate(version, ranges) if ranges else _UNREADABLE
        # 기본값이 "영향"이면 범위 밖도 안전하다고 볼 수 없다.
        if (
            item.get("defaultStatus") == "affected"
            and outcome.status is Status.NOT_AFFECTED
        ):
            outcome = Outcome(Status.UNKNOWN, "범위 밖도 영향받을 수 있다고 적혀 있음")
        outcomes.append(outcome)
    if not outcomes:
        return None
    order = [Status.AFFECTED, Status.UNKNOWN, Status.NOT_AFFECTED]
    worst = min(outcomes, key=lambda item: order.index(item.status))
    return Evidence("CVE 원본", worst.reason, _CVE_PAGE + cve, worst)


def osv_evidence(
    version: Version, cve: str, affected: Iterable[Mapping[str, Any]]
) -> Evidence:
    """OSV Bitnami 자료와 비교한다."""
    ranges = osv_ranges(affected)
    outcome = evaluate(version, ranges, complete=True) if ranges else _UNREADABLE
    url = f"https://osv.dev/list?q={cve}&ecosystem=Bitnami"
    return Evidence("OSV", outcome.reason, url, outcome)


def combine(evidence: Sequence[Evidence]) -> tuple[Verdict, str]:
    """자료별 결과를 하나로 합친다.

    자료가 서로 다르면 사람이 확인하도록 한다. 확인한 자료가 없을 때도
    "영향 없음"을 주지 않는다.
    """
    statuses = {item.outcome.status for item in evidence}
    if {Status.AFFECTED, Status.NOT_AFFECTED} <= statuses:
        return Verdict.CHECK, "자료마다 결과가 다름"
    if Status.AFFECTED in statuses:
        return Verdict.AFFECTED, _reason(evidence, Status.AFFECTED)
    if Status.NOT_AFFECTED in statuses:
        return Verdict.NOT_AFFECTED, _reason(evidence, Status.NOT_AFFECTED)
    if not evidence:
        return Verdict.CHECK, "비교할 자료가 없음"
    return Verdict.CHECK, _reason(evidence, Status.UNKNOWN)


def best_fix(evidence: Iterable[Evidence]) -> str:
    """영향 있음으로 나온 자료에서 필요한 버전을 고른다."""
    fixes = [
        item.outcome.fixed
        for item in evidence
        if item.outcome.status is Status.AFFECTED and item.outcome.fixed is not None
    ]
    return str(max(fixes)) if fixes else ""


def _reason(evidence: Iterable[Evidence], status: Status) -> str:
    return next(e.outcome.reason for e in evidence if e.outcome.status is status)
