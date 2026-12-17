"""Windows와 Microsoft 제품을 Microsoft의 공식 자료와 비교한다."""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any

from kisa_secmatch.feeds.http import FeedError, Fetcher
from kisa_secmatch.feeds.msrc import fetch_month, fetch_month_names
from kisa_secmatch.feeds.office import OFFICE_PAGE, fetch_office_releases
from kisa_secmatch.inventory import Component, WindowsInfo
from kisa_secmatch.judge.apps import best_fix, combine
from kisa_secmatch.judge.microsoft import (
    OFFICE_NAME,
    MicrosoftApp,
    find_office_cves,
    judge_document,
    judge_office,
)
from kisa_secmatch.judge.windows import (
    MicrosoftResult,
    judge_windows,
    msrc_product_name,
)
from kisa_secmatch.models import Evidence, Finding, Notice, Verdict

# Windows 업데이트는 이전 수정을 모두 담고 있어 최근 두 달만 보면 된다.
_WINDOWS_MONTHS = 2
_MSRC_PAGE = "https://msrc.microsoft.com/update-guide/vulnerability/"
MSRC = "MSRC"
OFFICE = "Office 업데이트 페이지"


@dataclass
class _Progress:
    """제품 하나를 여러 달의 문서와 비교한 결과."""

    results: dict[str, MicrosoftResult] = field(default_factory=dict)
    # 받지 못한 문서와 이 제품이 없는 문서의 수
    failed: int = 0
    absent: int = 0

    def add(self, results: Iterable[MicrosoftResult] | None) -> None:
        """새 문서부터 차례로 부른다. 같은 취약점은 새 문서의 값을 쓴다."""
        if results is None:
            self.absent += 1
            return
        for result in results:
            self.results.setdefault(result.cve, result)


class MicrosoftScan:
    """월간 문서를 하나씩 받아 Windows와 설치된 제품을 비교한다."""

    def __init__(
        self,
        fetcher: Fetcher,
        warn: Callable[[str], None],
        related: Mapping[str, Sequence[Notice]],
        exploited: set[str],
    ) -> None:
        """비교를 준비한다.

        Args:
            fetcher: 외부 자료를 받는 수집기.
            warn: 받지 못한 자료를 알리는 함수.
            related: KISA 공지에 나온 취약점과 그 공지.
            exploited: 실제 악용이 확인된 취약점.
        """
        self._fetcher = fetcher
        self._warn = warn
        self._related = related
        self._exploited = exploited

    def run(
        self,
        system: WindowsInfo,
        updates: frozenset[str],
        apps: Sequence[MicrosoftApp],
        oldest: date,
        *,
        doubt: str = "",
    ) -> list[tuple[str, list[Finding]]]:
        """제품마다 이름과 판정을 돌려준다. Windows가 마지막이다.

        Windows는 자료의 모든 취약점을, 다른 제품은 KISA 공지에 나온 취약점만
        비교한다.

        Args:
            system: 설치된 Windows.
            updates: 설치된 업데이트의 번호.
            apps: 비교할 제품.
            oldest: 비교할 KISA 공지의 시작일.
            doubt: KISA 공지를 다 읽지 못했을 때, 안전하다고 할 수 없는 이유.
        """
        windows = _Progress()
        products = [_Progress() for _ in apps]
        office_cves: set[str] = set()
        for index, document in enumerate(self._documents(oldest)):
            recent = index < _WINDOWS_MONTHS
            if document is None:
                for progress in (*products, *([windows] if recent else [])):
                    progress.failed += 1
                continue
            if recent:
                windows.add(judge_windows(system, updates, document))
            for app, progress in zip(apps, products, strict=True):
                progress.add(
                    judge_document(app, system, updates, document, self._related)
                )
            office_cves |= find_office_cves(document)
        groups = []
        for app, progress in zip(apps, products, strict=True):
            if app.office:
                findings = self._judge_office(app.office, system, office_cves)
            else:
                findings = [
                    self._finding(app.name, app.version, result, MSRC)
                    for result in progress.results.values()
                ]
            if progress.failed:
                findings.append(_check(app.name, app.version, _FAILED))
            if doubt and all(f.verdict is Verdict.NOT_AFFECTED for f in findings):
                findings.append(_check(app.name, app.version, doubt))
            groups.append((f"{app.name} {app.version}".strip(), findings))
        groups.append(
            (f"Windows {system.build}", self._finish_windows(system, windows))
        )
        return groups

    def _documents(self, oldest: date) -> Iterable[dict[str, Any] | None]:
        """공지 기간의 월간 문서를 새것부터 하나씩 돌려준다.

        문서 하나가 30MB를 넘으므로 한꺼번에 들고 있지 않는다. 받지 못한 문서는
        ``None``이다.
        """
        try:
            names = fetch_month_names(self._fetcher)
        except FeedError as error:
            self._warn(f"Microsoft 월간 자료의 목록을 받지 못했습니다: {error}")
            yield None
            return
        for index, (name, start) in enumerate(names):
            # 공지 시작일이 든 달까지 본다. .NET Framework처럼 업데이트가 드문 제품은
            # 최근 두 달에 없는 경우가 많다.
            if index >= _WINDOWS_MONTHS and start < oldest - timedelta(days=31):
                return
            try:
                recent = index < _WINDOWS_MONTHS
                document = fetch_month(self._fetcher, name, recent=recent)
            except FeedError as error:
                self._warn(f"Microsoft {name} 자료를 받지 못했습니다: {error}")
                document = None
            yield document

    def _judge_office(
        self, office: Component, system: WindowsInfo, affected: set[str]
    ) -> list[Finding]:
        def check(reason: str) -> list[Finding]:
            return [_check(OFFICE_NAME, office.version, reason)]

        try:
            releases = fetch_office_releases(self._fetcher)
        except FeedError as error:
            self._warn(f"Office 업데이트 페이지를 읽지 못했습니다: {error}")
            return check("Office의 수정 빌드를 받지 못함")
        results = judge_office(office, system, releases, affected, self._related)
        if results is None:
            return check("이 Office의 종류나 업데이트 채널은 비교하지 못함")
        return [
            self._finding(OFFICE_NAME, office.version, result, OFFICE)
            for result in results
        ]

    def _finish_windows(self, info: WindowsInfo, progress: _Progress) -> list[Finding]:
        name = msrc_product_name(info) or info.product_name
        if progress.failed:
            return [_check(name, info.build, "Microsoft 자료를 받지 못함")]
        if progress.absent == _WINDOWS_MONTHS:
            reason = "Microsoft 자료에 없는 Windows 버전. 지원이 끝났을 수 있음"
            return [_check(name, info.build, reason)]
        if progress.absent:
            self._warn(
                "Microsoft 월간 자료 일부에 이 Windows가 없어 나머지만 비교했습니다."
            )
        found = [
            self._finding(name, info.build, result, MSRC)
            for result in progress.results.values()
        ]
        return found or [_check(name, info.build, "비교할 취약점 자료를 찾지 못함")]

    def _finding(
        self, product: str, installed: str, result: MicrosoftResult, source: str
    ) -> Finding:
        outcome = result.outcome
        page = OFFICE_PAGE if source == OFFICE else _MSRC_PAGE + result.cve
        evidence = [Evidence(source, outcome.reason, page, outcome)]
        verdict, reason = combine(evidence)
        return Finding(
            product=product,
            installed=installed,
            cve=result.cve,
            verdict=verdict,
            reason=reason,
            evidence=tuple(evidence),
            notices=tuple(self._related.get(result.cve, ())),
            exploited=result.cve in self._exploited,
            fix=" ".join(filter(None, [best_fix(evidence), result.update])),
        )


_FAILED = "Microsoft 자료 일부를 받지 못해 빠진 취약점이 있을 수 있음 (위의 경고 참고)"


def _check(product: str, installed: str, reason: str) -> Finding:
    return Finding(product, installed or "알 수 없음", "", Verdict.CHECK, reason, ())
