"""일반 프로그램의 취약점을 여러 자료로 판정한다."""

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from kisa_secmatch.judge.parsing import Parsed, cve_ranges, kisa_ranges, osv_ranges
from kisa_secmatch.judge.ranges import evaluate
from kisa_secmatch.models import CveRecord, Evidence, Notice, Outcome, Status, Verdict
from kisa_secmatch.products import Product
from kisa_secmatch.versions import Version

_CVE_PAGE = "https://www.cve.org/CVERecord?id="
_UNREADABLE = Outcome(Status.UNKNOWN, "영향 범위를 해석하지 못함")


def kisa_evidence(
    product: Product, version: Version, cve: str, notice: Notice
) -> Evidence | None:
    """KISA 공지의 표에 이 제품과 CVE가 있으면 비교한다.

    ``cve``가 빈 문자열이면 CVE 번호가 없는 줄만 비교한다.
    """
    rows = [
        row
        for row in notice.rows
        if product.matches_kisa(row.product) and (cve in row.cves or not row.cves)
    ]
    if not rows:
        return None
    merged = Parsed()
    for row in rows:
        parsed = kisa_ranges(row.affected, row.fixed)
        merged.ranges += parsed.ranges
        merged.readable = merged.readable and parsed.readable
    basis = " / ".join(dict.fromkeys(" ".join(row.affected.split()) for row in rows))
    return Evidence("KISA", basis, notice.url, _compare(version, merged))


def cve_evidence(
    product: Product, version: Version, cve: str, record: CveRecord
) -> Evidence | None:
    """CVE 원본에 이 제품이 있으면 비교한다."""
    outcomes: list[Outcome] = []
    for item in record.affected:
        vendor, name = str(item.get("vendor", "")), str(item.get("product", ""))
        if not product.matches_cve(vendor, name):
            continue
        outcome = _compare(version, cve_ranges(item))
        # 기본값이 "영향"이면 범위 밖도 안전하다고 볼 수 없다.
        if (
            item.get("defaultStatus") == "affected"
            and outcome.status is not Status.AFFECTED
        ):
            outcome = Outcome(Status.UNKNOWN, "범위 밖도 영향받을 수 있다고 적혀 있음")
        outcomes.append(outcome)
    if not outcomes:
        return None
    order = [Status.AFFECTED, Status.UNKNOWN, Status.NO_DATA, Status.NOT_AFFECTED]
    worst = min(outcomes, key=lambda item: order.index(item.status))
    return Evidence("CVE 원본", worst.reason, _CVE_PAGE + cve, worst)


def missing_cve_evidence(cve: str, reason: str) -> Evidence:
    """CVE 원본과 대조하지 못했다는 기록을 만든다."""
    outcome = Outcome(Status.UNKNOWN, reason)
    return Evidence("CVE 원본", reason, _CVE_PAGE + cve, outcome)


def osv_evidence(
    version: Version, cve: str, affected: Iterable[Mapping[str, Any]]
) -> Evidence:
    """OSV Bitnami 자료와 비교한다."""
    outcome = _compare(version, osv_ranges(affected), complete=True)
    url = f"https://osv.dev/list?q={cve}&ecosystem=Bitnami"
    return Evidence("OSV", outcome.reason, url, outcome)


def _compare(version: Version, parsed: Parsed, *, complete: bool = False) -> Outcome:
    """해석한 범위와 비교하되, 읽지 못한 부분이 있으면 안전하다고 하지 않는다."""
    if parsed.ranges:
        outcome = evaluate(version, parsed.ranges, complete=complete)
    else:
        outcome = Outcome(Status.NO_DATA, "이 버전에 관한 내용이 없음")
    if outcome.status is Status.AFFECTED:
        return outcome
    if not parsed.readable:
        return _UNREADABLE
    if any(item.contains(version) or item.unclear(version) for item in parsed.unsure):
        return Outcome(Status.UNKNOWN, "계열마다 수정 시점이 달라 확인이 필요함")
    return outcome


def combine(evidence: Sequence[Evidence]) -> tuple[Verdict, str]:
    """자료별 결과를 하나로 합친다.

    "영향 없음"은 확인한 자료가 있고, 다르게 말하거나 해석하지 못한 자료가 하나도
    없을 때만 준다.
    """
    statuses = {item.outcome.status for item in evidence}
    if {Status.AFFECTED, Status.NOT_AFFECTED} <= statuses:
        return Verdict.CHECK, "자료마다 결과가 다름"
    # 시작 버전만으로 안전하다고 본 경우에는 다른 자료도 같은 내용이어야 한다.
    safe = [e.outcome for e in evidence if e.outcome.status is Status.NOT_AFFECTED]
    silent = [e.outcome for e in evidence if e.outcome.status is Status.NO_DATA]
    if safe and all(item.before_start for item in safe):
        if any(not item.before_start for item in silent):
            return Verdict.CHECK, "취약점이 처음 생긴 버전을 확인하지 못함"
    for status, verdict in (
        (Status.AFFECTED, Verdict.AFFECTED),
        (Status.UNKNOWN, Verdict.CHECK),
        (Status.NOT_AFFECTED, Verdict.NOT_AFFECTED),
        (Status.NO_DATA, Verdict.CHECK),
    ):
        if status in statuses:
            return verdict, next(
                item.outcome.reason
                for item in evidence
                if item.outcome.status is status
            )
    return Verdict.CHECK, "비교할 자료가 없음"


def best_fix(evidence: Iterable[Evidence]) -> str:
    """영향 있음으로 나온 자료에서 필요한 버전을 고른다."""
    fixes = [
        item.outcome.fixed
        for item in evidence
        if item.outcome.status is Status.AFFECTED and item.outcome.fixed is not None
    ]
    return str(max(fixes)) if fixes else ""
