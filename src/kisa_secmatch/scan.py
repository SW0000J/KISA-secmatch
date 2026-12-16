"""자료를 모아 설치 목록 전체를 판정한다."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date
from typing import Any

from kisa_secmatch.feeds.http import FeedError, Fetcher, NotFoundError
from kisa_secmatch.feeds.kisa import fetch_knvd, fetch_notices
from kisa_secmatch.feeds.msrc import fetch_months
from kisa_secmatch.feeds.vulns import fetch_cve, fetch_kev
from kisa_secmatch.inventory import Inventory, InventoryError, WindowsInfo
from kisa_secmatch.judge.apps import (
    best_fix,
    combine,
    cve_evidence,
    kisa_evidence,
    missing_cve_evidence,
)
from kisa_secmatch.judge.windows import judge_windows, msrc_product_name
from kisa_secmatch.models import (
    Coverage,
    CveRecord,
    Evidence,
    Finding,
    Notice,
    Verdict,
)
from kisa_secmatch.products import Installed, Product, load_products, match_apps
from kisa_secmatch.versions import Version

_MSRC_MONTHS = 2
_MSRC_PAGE = "https://msrc.microsoft.com/update-guide/vulnerability/"
_MAX_FAILURES = 3
_ORIGINALS = {"CVE 원본", "MSRC"}
_NO_NAME = {"", "n/a", "unknown", "unspecified"}
_INCOMPLETE = "공지 일부를 읽지 못해 빠진 취약점이 있을 수 있음 (위의 경고 참고)"


@dataclass(frozen=True)
class Compared:
    """비교한 제품과 비교에 쓴 취약점 수."""

    name: str
    count: int
    # 비교하지 못한 공지나 확인할 항목이 있어 "찾지 못함"이라고 할 수 없다.
    unsure: bool = False
    windows: bool = False


@dataclass(frozen=True)
class Result:
    """한 번 실행한 결과."""

    inventory: Inventory
    findings: list[Finding]
    coverage: Coverage
    compared: list[Compared]
    notice_count: int
    domestic_count: int
    days: int


class Scanner:
    """자료 수집 실패를 기록하면서 판정을 계속한다."""

    def __init__(self, fetcher: Fetcher, progress: Callable[[str], None]) -> None:
        """``progress``에는 진행 상황 문구를 넘긴다."""
        self._fetcher = fetcher
        self._progress = progress
        self._coverage = Coverage()
        self._kev: set[str] = set()
        self._records: dict[str, CveRecord | str] = {}
        self._failures = 0

    def run(self, inventory: Inventory, *, today: date, days: int) -> Result:
        """KISA 공지에 나온 취약점을 설치 목록과 비교한다.

        Raises:
            InventoryError: 아직 판정할 수 없는 운영체제일 때.
        """
        system = inventory.system
        if not isinstance(system, WindowsInfo):
            # 비교하지 않은 패키지가 문제없는 것처럼 보이지 않게 여기서 멈춘다.
            raise InventoryError("Linux 수집 결과의 판정은 아직 지원하지 않습니다.")
        warn = self._coverage.errors.append
        self._coverage.errors.extend(inventory.warnings)
        installed, self._coverage.unmapped = match_apps(inventory, load_products())

        known = len(self._coverage.errors)
        self._progress(f"KISA 보안공지 수집 (최근 {days}일, 처음에는 몇 분 걸림)")
        notices: list[Notice] = self._try(
            "KISA 보안공지",
            lambda: fetch_notices(self._fetcher, today=today, days=days, warn=warn),
            [],
        )
        self._progress("KNVD, 실제 악용 목록 수집")
        domestic = fetch_knvd(self._fetcher, warn)
        incomplete = len(self._coverage.errors) > known
        self._kev = self._try("실제 악용 목록", lambda: fetch_kev(self._fetcher), set())

        groups: list[tuple[str, list[Finding]]] = []
        for item in installed:
            name = f"{item.product.name} {item.version_text}"
            self._progress(f"판정: {name}")
            found = self._judge_app(item, notices, domestic)
            if incomplete and all(f.verdict is Verdict.NOT_AFFECTED for f in found):
                # 읽지 못한 공지가 이 제품의 것일 수 있다.
                found.append(_check(item, _INCOMPLETE))
            groups.append((name, found))
        self._progress("판정: Windows (자료가 커서 시간이 걸림)")
        windows = self._judge_windows(system, inventory.updates, notices)
        groups.append((f"Windows {system.build}", windows))

        findings = [finding for _, members in groups for finding in members]
        shown = [f for f in findings if f.verdict is not Verdict.NOT_AFFECTED]
        safe = [f for f in findings if f.verdict is Verdict.NOT_AFFECTED]
        self._coverage.not_affected = len(safe)
        self._coverage.unconfirmed = sum(
            all(e.source not in _ORIGINALS for e in f.evidence) for f in safe
        )
        compared = [
            Compared(
                name,
                sum(bool(f.evidence) for f in members),
                unsure=any(f.verdict is Verdict.CHECK for f in members),
                windows=members is windows,
            )
            for name, members in groups
        ]
        counts = len(notices), len(domestic)
        return Result(inventory, shown, self._coverage, compared, *counts, days)

    def _try[T](self, name: str, action: Callable[[], T], default: T) -> T:
        try:
            return action()
        except FeedError as error:
            self._coverage.errors.append(f"{name} 자료를 받지 못했습니다: {error}")
            return default

    def _judge_app(
        self,
        item: Installed,
        notices: Iterable[Notice],
        domestic: Iterable[Notice],
    ) -> list[Finding]:
        product, version = item.product, item.version
        if version is None:
            return [_check(item, "설치 버전을 읽지 못함")]
        findings: list[Finding] = []
        related: dict[str, list[Notice]] = {}
        unnumbered: list[Notice] = []
        for notice in notices:
            cves, matched = _linked_cves(product, notice)
            for cve in cves:
                related.setdefault(cve, []).append(notice)
            if matched and not cves:
                unnumbered.append(notice)
            findings += [
                _check(item, reason, notice)
                for reason in _possible_mentions(product, notice, matched)
            ]

        for notice in unnumbered:
            # CVE 번호가 없는 공지도 버전 표가 있으면 공지마다 따로 비교한다.
            found = kisa_evidence(product, version, "", notice)
            if found:
                findings.append(self._finding(item, "", [found], (notice,), None))
        for cve, linked in sorted(related.items()):
            evidence = [
                found
                for notice in linked
                if (found := kisa_evidence(product, version, cve, notice))
            ]
            finding = self._judge_cve(item, version, cve, evidence, linked)
            if finding:
                findings.append(finding)
        findings += self._judge_domestic(item, version, domestic, set(related))
        return findings

    def _judge_cve(
        self,
        item: Installed,
        version: Version,
        cve: str,
        evidence: list[Evidence],
        notices: list[Notice],
    ) -> Finding | None:
        """CVE 하나를 원본과 대조해 판정한다.

        KISA 공지가 안전하다고 해도 원본을 확인한다. 이 제품과 관계없는 CVE로
        확인되면 ``None``을 돌려준다.
        """
        record = self._record(cve)
        if record is None:
            reason = str(self._records.get(cve, "원본을 조회하지 못함"))
            evidence.append(missing_cve_evidence(cve, reason))
        elif found := cve_evidence(item.product, version, cve, record):
            evidence.append(found)
        elif name := _similar_name(item.product, record, any_vendor=not evidence):
            reason = f"원본의 제품 이름 '{name[:80]}'이 이 제품인지 확인하지 못함"
            evidence.append(missing_cve_evidence(cve, reason))
        elif not evidence and _has_product_name(record):
            return None
        elif all(e.outcome.before_start for e in evidence):
            reason = "원본에서 이 제품을 찾지 못함"
            evidence.append(missing_cve_evidence(cve, reason))
        return self._finding(item, cve, evidence, tuple(notices), record)

    def _judge_domestic(
        self,
        item: Installed,
        version: Version,
        domestic: Iterable[Notice],
        done: set[str],
    ) -> list[Finding]:
        """KNVD 목록은 제품 이름이 문장 안에 있어 CVE 원본의 제품으로 연결한다."""
        findings = []
        linked: dict[str, list[Notice]] = {cve: [] for cve in item.product.cves}
        for notice in domestic:
            if not notice.cves and item.product.mentioned_in(notice.title):
                reason = "CVE 번호가 없는 공지의 제목에 제품 이름이 있음"
                findings.append(_check(item, reason, notice))
            for cve in notice.cves:
                linked.setdefault(cve, []).append(notice)
        for cve, notices in linked.items():
            if cve in done:
                continue
            known = cve in item.product.cves
            mentioned = any(item.product.mentioned_in(n.title) for n in notices)
            record = self._record(cve)
            if record is None:
                if known or mentioned:
                    findings.append(
                        _check(item, f"{cve} 원본을 조회하지 못함", *notices)
                    )
                continue
            found = cve_evidence(item.product, version, cve, record)
            if found:
                linked_notices = tuple(notices)
                findings.append(
                    self._finding(item, cve, [found], linked_notices, record)
                )
            elif known or mentioned:
                reason = f"{cve}가 이 제품에 해당하는지 확인하지 못함"
                findings.append(_check(item, reason, *notices))
        return findings

    def _record(self, cve: str) -> CveRecord | None:
        """CVE 원본을 받는다. 실패한 번호는 다시 요청하지 않는다."""
        saved = self._records.get(cve)
        if saved is not None:
            return saved if isinstance(saved, CveRecord) else None
        if self._failures >= _MAX_FAILURES:
            return None
        try:
            record = fetch_cve(self._fetcher, cve)
        except NotFoundError:
            self._records[cve] = "CVE 원본에 없는 번호"
            return None
        except FeedError as error:
            self._records[cve] = "원본을 조회하지 못함"
            self._failures += 1
            self._coverage.errors.append(f"{cve} 원본을 받지 못했습니다: {error}")
            if self._failures == _MAX_FAILURES:
                message = "CVE 원본 조회가 계속 실패해 중단했습니다."
                self._coverage.errors.append(message)
            return None
        self._failures = 0
        self._records[cve] = record
        return record

    def _finding(
        self,
        item: Installed,
        cve: str,
        evidence: list[Evidence],
        notices: tuple[Notice, ...],
        record: CveRecord | None,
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
            cvss=record.cvss if record else None,
            fix=best_fix(evidence),
        )

    def _judge_windows(
        self, info: WindowsInfo, updates: frozenset[str], notices: Iterable[Notice]
    ) -> list[Finding]:
        name = msrc_product_name(info) or info.product_name

        def check(reason: str) -> list[Finding]:
            return [Finding(name, info.build, "", Verdict.CHECK, reason, ())]

        documents: list[dict[str, Any]] = self._try(
            "Microsoft 보안 업데이트",
            lambda: fetch_months(self._fetcher, _MSRC_MONTHS),
            [],
        )
        if not documents:
            return check("Microsoft 자료를 받지 못함")
        by_cve: dict[str, list[Notice]] = {}
        for notice in notices:
            for cve in notice.cves:
                by_cve.setdefault(cve, []).append(notice)

        findings: dict[str, Finding] = {}
        known = missing = False
        for document in documents:
            results = judge_windows(info, updates, document)
            known = known or results is not None
            missing = missing or results is None
            for result in results or []:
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
        if not known:
            return check("Microsoft 자료에 없는 Windows 버전. 지원이 끝났을 수 있음")
        if missing:
            warning = (
                "Microsoft 월간 자료 일부에 이 Windows가 없어 나머지만 비교했습니다."
            )
            self._coverage.errors.append(warning)
        return list(findings.values()) or check("비교할 취약점 자료를 찾지 못함")


def _linked_cves(product: Product, notice: Notice) -> tuple[list[str], bool]:
    """공지에서 이 제품과 비교할 CVE와, 버전 표에 제품이 있는지를 돌려준다."""
    rows = [row for row in notice.rows if product.matches_kisa(row.product)]
    if not rows:
        return [], False
    cves = [cve for row in rows for cve in row.cves or notice.cves]
    # 표에는 "CVE-2026-1 등 2건"처럼 일부만 적히기도 한다. 어느 줄에도 없는 번호는
    # 어느 제품의 것인지 모르므로 CVE 원본으로 확인한다.
    listed = {cve for row in notice.rows for cve in row.cves}
    cves += [cve for cve in notice.cves if cve not in listed]
    return list(dict.fromkeys(cves)), True


def _similar_name(product: Product, record: CveRecord, *, any_vendor: bool) -> str:
    """대응표와 다르지만 이 제품일 수 있는 이름을 원본에서 찾는다.

    제조사가 없는 오래된 자료는 버전을 문장으로 적어 비교할 수 없다. 다른 자료로
    판정할 수 있으면 제외하고, 이름을 확인할 자료가 이것뿐이면 포함한다.
    """
    for item in record.affected:
        name = str(item.get("product") or "")
        vendor = str(item.get("vendor") or "").casefold()
        if (any_vendor or vendor not in _NO_NAME) and product.mentioned_in(name):
            return name
    return ""


def _has_product_name(record: CveRecord) -> bool:
    return any(
        str(item.get("product") or "").casefold() not in _NO_NAME
        for item in record.affected
    )


def _possible_mentions(product: Product, notice: Notice, matched: bool) -> list[str]:
    """정확히 연결하지 못했지만 이 제품일 수 있는 내용을 찾는다."""
    names = {
        row.product
        for row in notice.rows
        if not product.matches_kisa(row.product) and product.mentioned_in(row.product)
    }
    reasons = [
        f"공지의 제품 이름 '{name[:80]}'이 이 제품인지 확인하지 못함"
        for name in sorted(names)
    ]
    if product.mentioned_in(notice.unread):
        reasons.append("공지의 해석하지 못한 내용에 제품 이름이 있음")
    elif not matched and not names and product.mentioned_in(notice.title):
        reasons.append("공지 제목에 제품 이름이 있지만 버전 표에서 찾지 못함")
    elif not matched and not names and product.mentioned_in(notice.text):
        reasons.append("공지 본문에 제품 이름이 있지만 버전 표에서 찾지 못함")
    return reasons


def _check(item: Installed, reason: str, *notices: Notice) -> Finding:
    installed = item.version_text or "알 수 없음"
    return Finding(
        item.product.name, installed, "", Verdict.CHECK, reason, (), tuple(notices)
    )
