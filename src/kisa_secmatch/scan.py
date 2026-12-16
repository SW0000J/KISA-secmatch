"""자료를 모아 설치 목록 전체를 판정한다."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from typing import Any

from kisa_secmatch.feeds.http import FeedError, Fetcher
from kisa_secmatch.feeds.kisa import fetch_knvd, fetch_notices
from kisa_secmatch.feeds.msrc import fetch_months
from kisa_secmatch.feeds.vulns import cvss_score, fetch_bitnami, fetch_cve, fetch_kev
from kisa_secmatch.inventory import Inventory
from kisa_secmatch.judge.apps import (
    best_fix,
    combine,
    cve_evidence,
    kisa_evidence,
    osv_evidence,
)
from kisa_secmatch.judge.windows import judge_windows, msrc_product_name
from kisa_secmatch.models import Coverage, Evidence, Finding, Notice, Status, Verdict
from kisa_secmatch.products import Installed, load_products, match_apps
from kisa_secmatch.versions import Version

_MSRC_MONTHS = 2
_MSRC_PAGE = "https://msrc.microsoft.com/update-guide/vulnerability/"

type OsvData = dict[str, dict[str, list[dict[str, Any]]]]


@dataclass(frozen=True)
class Result:
    """한 번 실행한 결과."""

    inventory: Inventory
    findings: list[Finding]
    coverage: Coverage
    compared: list[str]
    notice_count: int


class Scanner:
    """자료 수집 실패를 기록하면서 판정을 계속한다."""

    def __init__(self, fetcher: Fetcher, progress: Callable[[str], None]) -> None:
        """``progress``에는 진행 상황 문구를 넘긴다."""
        self._fetcher = fetcher
        self._progress = progress
        self._coverage = Coverage()
        self._kev: set[str] = set()

    def run(self, inventory: Inventory, *, today: date, days: int) -> Result:
        """설치 목록을 최근 자료와 비교한다."""
        warn = self._coverage.errors.append
        self._coverage.errors.extend(inventory.warnings)
        installed, self._coverage.unmapped = match_apps(inventory, load_products())

        self._progress(f"KISA 보안공지 수집 (최근 {days}일, 처음에는 몇 분 걸림)")
        notices: list[Notice] = self._try(
            "KISA 보안공지",
            lambda: fetch_notices(self._fetcher, today=today, days=days, warn=warn),
            [],
        )
        self._progress("KNVD, 실제 악용 목록, OSV 자료 수집")
        domestic: list[Notice] = self._try(
            "KNVD", lambda: fetch_knvd(self._fetcher), []
        )
        self._kev = self._try("실제 악용 목록", lambda: fetch_kev(self._fetcher), set())
        packages = sorted({i.product.osv for i in installed if i.product.osv})
        osv: OsvData = {}
        if packages:
            osv = self._try("OSV", lambda: fetch_bitnami(self._fetcher, packages), osv)

        findings: list[Finding] = []
        for item in installed:
            self._progress(f"판정: {item.product.name} {item.version_text}")
            findings += self._judge_app(item, notices, domestic, osv)
        self._progress("판정: Windows (자료가 커서 시간이 걸림)")
        findings += self._judge_windows(inventory, notices)

        compared = [f"{i.product.name} {i.version_text}" for i in installed]
        compared.append(f"Windows {inventory.windows.build}")
        shown = [f for f in findings if f.verdict is not Verdict.NOT_AFFECTED]
        self._coverage.not_affected = len(findings) - len(shown)
        count = len(notices) + len(domestic)
        return Result(inventory, shown, self._coverage, compared, count)

    def _try[T](self, name: str, action: Callable[[], T], default: T) -> T:
        try:
            return action()
        except FeedError as error:
            self._coverage.errors.append(f"{name} 자료를 받지 못했습니다: {error}")
            return default

    def _judge_app(
        self,
        item: Installed,
        notices: list[Notice],
        domestic: list[Notice],
        osv: OsvData,
    ) -> list[Finding]:
        product, version = item.product, item.version
        if version is None:
            installed = item.version_text or "알 수 없음"
            return [_unreadable(product.name, installed, "설치 버전을 읽지 못함")]
        related: dict[str, list[Notice]] = {}
        for notice in notices:
            if any(product.matches_kisa(row.product) for row in notice.rows):
                for cve in notice.cves:
                    related.setdefault(cve, []).append(notice)
        osv_items = osv.get(product.osv, {})

        findings = []
        for cve in sorted({*related, *osv_items}):
            evidence = [
                found
                for notice in related.get(cve, [])
                if (found := kisa_evidence(product, version, cve, notice))
            ]
            if cve in osv_items:
                evidence.append(osv_evidence(version, cve, osv_items[cve]))
            # OSV만 있고 "영향 없음"이면 CVE 원본을 따로 요청하지 않는다.
            settled = cve not in related and all(
                e.outcome.status is Status.NOT_AFFECTED for e in evidence
            )
            record = None if settled else self._record(cve)
            if record and (found := cve_evidence(product, version, cve, record)):
                evidence.append(found)
            if evidence:
                linked = tuple(related.get(cve, []))
                findings.append(self._finding(item, cve, evidence, linked, record))
        for notice in domestic:
            findings += self._judge_domestic(item, version, notice)
        return findings

    def _judge_domestic(
        self, item: Installed, version: Version, notice: Notice
    ) -> list[Finding]:
        """KNVD 목록은 제품 이름이 문장 안에 있어 CVE 원본의 제품으로 연결한다."""
        findings = []
        for cve in notice.cves:
            record = self._record(cve)
            if record is None:
                continue
            found = cve_evidence(item.product, version, cve, record)
            if found:
                findings.append(self._finding(item, cve, [found], (notice,), record))
        return findings

    def _record(self, cve: str) -> dict[str, Any] | None:
        return self._try(f"{cve} 원본", lambda: fetch_cve(self._fetcher, cve), None)

    def _finding(
        self,
        item: Installed,
        cve: str,
        evidence: list[Evidence],
        notices: tuple[Notice, ...],
        record: dict[str, Any] | None,
    ) -> Finding:
        verdict, reason = combine(evidence)
        return Finding(
            product=item.product.name,
            installed=item.version_text,
            cve=cve,
            verdict=verdict,
            reason=reason,
            evidence=tuple(evidence),
            notices=notices,
            exploited=cve in self._kev,
            cvss=cvss_score(record) if record else None,
            fix=best_fix(evidence),
        )

    def _judge_windows(
        self, inventory: Inventory, notices: list[Notice]
    ) -> list[Finding]:
        info = inventory.windows
        name = msrc_product_name(info) or info.product_name
        documents: list[dict[str, Any]] = self._try(
            "Microsoft 보안 업데이트",
            lambda: fetch_months(self._fetcher, _MSRC_MONTHS),
            [],
        )
        if not documents:
            return [_unreadable(name, info.build, "Microsoft 자료를 받지 못함")]
        by_cve: dict[str, list[Notice]] = {}
        for notice in notices:
            for cve in notice.cves:
                by_cve.setdefault(cve, []).append(notice)

        findings: dict[str, Finding] = {}
        for document in documents:
            results = judge_windows(info, inventory.updates, document)
            if results is None:
                reason = "Microsoft 자료에 없는 Windows 버전. 지원이 끝났을 수 있음"
                return [_unreadable(name, info.build, reason)]
            for result in results:
                if result.cve in findings:
                    continue
                outcome = result.outcome
                page = _MSRC_PAGE + result.cve
                evidence = [Evidence("MSRC", outcome.reason, page, outcome)]
                verdict, reason = combine(evidence)
                findings[result.cve] = Finding(
                    product=name,
                    installed=info.build,
                    cve=result.cve,
                    verdict=verdict,
                    reason=reason,
                    evidence=tuple(evidence),
                    notices=tuple(by_cve.get(result.cve, [])),
                    exploited=result.cve in self._kev,
                    fix=" ".join(filter(None, [best_fix(evidence), result.update])),
                )
        return list(findings.values())


def _unreadable(product: str, installed: str, reason: str) -> Finding:
    return Finding(product, installed, "", Verdict.CHECK, reason, ())
