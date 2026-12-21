"""Windows와 Microsoft 제품을 Microsoft의 공식 자료와 비교한다."""

import re
from collections.abc import Callable, Iterable, Sequence
from datetime import date
from typing import Any

from kisa_secmatch.feeds.http import FeedError, Fetcher
from kisa_secmatch.feeds.msrc import Month, fetch_month, fetch_month_names
from kisa_secmatch.feeds.office import (
    OFFICE_PAGE,
    OfficeRelease,
    fetch_office_releases,
)
from kisa_secmatch.inventory import WindowsInfo
from kisa_secmatch.judge.apps import best_fix, combine
from kisa_secmatch.judge.microsoft import MicrosoftApp, make_judge
from kisa_secmatch.judge.windows import (
    MicrosoftResult,
    Support,
    count_fixes,
    judge_windows,
    msrc_product_name,
    newest_regular_build,
    servicing_ended,
)
from kisa_secmatch.models import Evidence, Finding, Notice, Outcome, Status, Verdict
from kisa_secmatch.versions import Version, parse

# Windows 업데이트는 이전 수정을 모두 담고 있어 최근 두 달만 보면 된다.
_WINDOWS_MONTHS = 2
_MSRC_PAGE = "https://msrc.microsoft.com/update-guide/vulnerability/"
MSRC = "MSRC"
OFFICE = "Office 업데이트 페이지"
_FAILED = "Microsoft 자료 일부를 받지 못해 빠진 취약점이 있을 수 있음 (위의 경고 참고)"


class MicrosoftScan:
    """월간 문서를 하나씩 받아 Windows와 설치된 제품을 비교한다."""

    def __init__(
        self,
        fetcher: Fetcher,
        warn: Callable[[str], None],
        notices: Sequence[Notice],
        exploited: set[str],
        note: Callable[[str], None] | None = None,
    ) -> None:
        """비교를 준비한다.

        Args:
            fetcher: 외부 자료를 받는 수집기.
            warn: 받지 못한 자료를 알리는 함수.
            notices: KISA 공지와 KNVD 공지.
            exploited: 실제 악용이 확인된 취약점.
            note: 결과를 읽을 때 알아야 할 것을 알리는 함수.
        """
        self._fetcher = fetcher
        self._warn = warn
        self._note = note or (lambda _: None)
        self._notices = notices
        self._exploited = exploited
        self._related: dict[str, list[Notice]] = {}
        for notice in notices:
            for cve in notice.cves:
                self._related.setdefault(cve, []).append(notice)

    def run(
        self,
        system: WindowsInfo,
        updates: frozenset[str],
        apps: Sequence[MicrosoftApp],
        oldest: date,
        *,
        doubt: str = "",
        today: date | None = None,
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
            today: 에디션의 지원 기간을 계산할 날짜.
        """
        releases = self._fetch_office(any(app.is_office for app in apps))
        judges = [
            make_judge(app, system, updates, releases or (), self._related)
            for app in apps
        ]
        windows = _WindowsProgress(system.build)
        located: set[str] = set()
        failed = False
        for recent, document in self._documents(oldest):
            if document is None:
                failed = True
                windows.failed = windows.failed or recent
                continue
            if recent:
                found = judge_windows(system, updates, document)
                windows.add(found, newest_regular_build(system, document))
                # 가장 최근 문서로만 판단한다. 지원이 끝난 Windows는 다음 달 문서에서
                # 빠지므로, 이 Windows가 나온 이전 문서를 쓰면 알아내지 못한다.
                if windows.support is None:
                    windows.support = count_fixes(system, document)
            for judge in judges:
                judge.add(document)
            located.update(item["CVE"] for item in document["Vulnerability"])

        groups = []
        for app, judge in zip(apps, judges, strict=True):
            results, reason = judge.finish()
            if app.is_office and releases is None:
                results, reason = [], "Office의 수정 빌드를 받지 못함"
            source = OFFICE if app.is_office else MSRC
            findings = [self._finding(app, result, source) for result in results]
            findings += [
                _check(app.name, app.version, text, *notices)
                for text, notices in self._unlocated(app, located, failed)
            ]
            for text in filter(None, (reason, _FAILED if failed else "")):
                findings.append(_check(app.name, app.version, text))
            if doubt and all(f.verdict is Verdict.NOT_AFFECTED for f in findings):
                findings.append(_check(app.name, app.version, doubt))
            groups.append((f"{app.name} {app.version}".strip(), findings))
        groups.append(
            (f"Windows {system.build}", self._finish_windows(system, windows, today))
        )
        self._warn_unlocated(located, failed)
        return groups

    def _fetch_office(self, needed: bool) -> list[OfficeRelease] | None:
        """Office 업데이트 페이지를 읽는다. 읽지 못했으면 ``None``이다."""
        if not needed:
            return []
        try:
            return fetch_office_releases(self._fetcher)
        except FeedError as error:
            self._warn(f"Office 업데이트 페이지를 읽지 못했습니다: {error}")
            return None

    def _documents(self, oldest: date) -> Iterable[tuple[bool, dict[str, Any] | None]]:
        """공지 기간의 월간 문서를 새것부터, 최근 두 달 것인지와 함께 돌려준다.

        문서 하나가 30MB를 넘으므로 한꺼번에 들고 있지 않는다. 받지 못한 문서는
        ``None``이다.
        """
        try:
            months = fetch_month_names(self._fetcher)
        except FeedError as error:
            self._warn(f"Microsoft 월간 자료의 목록을 받지 못했습니다: {error}")
            yield True, None
            return
        regular = [month.start for month in months if not month.early]
        recent_start = regular[:_WINDOWS_MONTHS][-1]
        # 공지 시작일이 든 달까지 본다. .NET Framework처럼 업데이트가 드문 제품은 최근
        # 두 달에 없는 경우가 많다.
        limit = min(recent_start, oldest.replace(day=1))
        for month in months:
            if month.start < limit:
                return
            recent = month.start >= recent_start
            yield recent and not month.early, self._fetch(month, recent)

    def _fetch(self, month: Month, recent: bool) -> dict[str, Any] | None:
        try:
            return fetch_month(self._fetcher, month, recent=recent)
        except FeedError as error:
            self._warn(f"Microsoft {month.name} 자료를 받지 못했습니다: {error}")
            return None

    def _unlocated(
        self, app: MicrosoftApp, located: set[str], failed: bool
    ) -> list[tuple[str, list[Notice]]]:
        """이 제품의 공지인데 월간 자료에서 찾지 못한 것을 모은다.

        월간 자료를 받지 못했으면 이미 알렸으므로 빼고, 번호가 없는 공지만 모은다.
        """
        missing, unnumbered = [], []
        for notice in self._notices:
            cves = _product_cves(app, notice)
            if cves is None:
                continue
            if not cves:
                unnumbered.append(notice)
            elif not failed and not cves <= located:
                missing.append(notice)
        reasons = (
            ("공지에 나온 취약점을 Microsoft 자료에서 찾지 못함", missing),
            ("취약점 번호가 없는 공지에 제품 이름이 있음", unnumbered),
        )
        return [(reason, notices) for reason, notices in reasons if notices]

    def _warn_unlocated(self, located: set[str], failed: bool) -> None:
        """제품 이름이 없는 Microsoft 공지에서 찾지 못한 취약점을 알린다."""
        missing = {
            cve
            for notice in self._notices
            if _is_microsoft(notice.title)
            for cve in _unassigned(notice)
            if cve not in located
        }
        if missing and not failed:
            names = ", ".join(sorted(missing)[:5]) + (" 등" if len(missing) > 5 else "")
            self._warn(
                f"Microsoft 공지의 취약점 {len(missing)}건을 Microsoft 자료에서 찾지 못해 "
                f"비교하지 못했습니다: {names}"
            )

    def _finish_windows(
        self, info: WindowsInfo, progress: "_WindowsProgress", today: date | None
    ) -> list[Finding]:
        name = msrc_product_name(info) or info.product_name
        app = MicrosoftApp(name, info.build, "")
        if progress.failed:
            return [_check(name, info.build, "Microsoft 자료를 받지 못함")]
        if not progress.found:
            reason = "Microsoft 자료에 없는 Windows 버전. 지원이 끝났을 수 있음"
            return [_check(name, info.build, reason)]
        if progress.absent:
            self._warn(
                "Microsoft 월간 자료 일부에 이 Windows가 없어 나머지만 비교했습니다."
            )
        windows_10 = info.installation_type == "Client" and name.startswith(
            "Windows 10 "
        )
        if windows_10 and not re.search(r"\bLTS[BC]\b", info.product_name):
            self._note(
                "Windows 10의 일반 버전은 연장 지원(ESU)을 받아야 안내한 업데이트를 "
                "설치할 수 있습니다. LTSC는 연장 지원 없이 받습니다."
            )
        found = [self._finding(app, item, MSRC) for item in progress.results.values()]
        support = progress.support
        if support and support.ended:
            # 지원이 끝나면 새 취약점이 자료에 나오지 않아 "영향 없음"만 남는다.
            found_text = f"수정이 {support.own}건뿐임" if support.own else "수정이 없음"
            reason = (
                f"최근 Microsoft 자료에 이 Windows의 {found_text}"
                f"(다른 Windows는 최대 {support.most}건). 지원이 끝났을 수 있음"
            )
            found.append(_check(name, info.build, reason))
        if today and (reason := servicing_ended(info, today)):
            found.append(_check(name, info.build, reason))
        return found or [_check(name, info.build, "비교할 취약점 자료를 찾지 못함")]

    def _finding(
        self, app: MicrosoftApp, result: MicrosoftResult, source: str
    ) -> Finding:
        outcome = result.outcome
        page = OFFICE_PAGE if source == OFFICE else _MSRC_PAGE + result.cve
        evidence = [Evidence(source, outcome.reason, page, outcome)]
        verdict, reason = combine(evidence)
        return Finding(
            product=app.name,
            installed=app.version,
            cve=result.cve,
            verdict=verdict,
            reason=reason,
            evidence=tuple(evidence),
            notices=tuple(self._related.get(result.cve, ())),
            exploited=result.cve in self._exploited,
            fix=" ".join(filter(None, [best_fix(evidence), result.update])),
        )


class _WindowsProgress:
    """Windows를 최근 문서와 비교한 결과."""

    def __init__(self, build: str) -> None:
        self.results: dict[str, MicrosoftResult] = {}
        self.failed = self.found = self.absent = False
        self._installed = parse(build)
        # 이 Windows가 나온 가장 최근 문서의 수정 건수
        self.support: Support | None = None
        # 가장 새로운 문서에 나온 일반 누적 업데이트의 가장 높은 빌드
        self._newer: Version | None = None

    def add(
        self, results: Iterable[MicrosoftResult] | None, regular: Version | None
    ) -> None:
        """새 문서부터 차례로 부른다. 같은 취약점은 새 문서의 값을 쓴다."""
        if results is None:
            self.absent = True
            return
        self.found = True
        for result in results:
            self.results.setdefault(result.cve, self._settle(result))
        if regular is not None and self._newer is None:
            self._newer = regular

    def _settle(self, result: MicrosoftResult) -> MicrosoftResult:
        """핫패치로만 고친 취약점은 그 뒤에 나온 누적 업데이트에 들어 있다.

        누적 업데이트는 이전 달의 수정을 모두 담는다. 더 새로운 문서의 가장 높은
        빌드 이상이면, 그 달 이후의 누적 업데이트를 설치한 것이다.
        """
        newer, installed = self._newer, self._installed
        if not result.hotpatch or newer is None or installed is None:
            return result
        if installed < newer:
            return result
        reason = f"그 뒤에 나온 누적 업데이트({newer}) 이상"
        return MicrosoftResult(
            result.cve, Outcome(Status.NOT_AFFECTED, reason, newer), result.update
        )


def _product_cves(app: MicrosoftApp, notice: Notice) -> set[str] | None:
    """공지에서 이 제품의 취약점을 찾는다. 이 제품의 공지가 아니면 ``None``이다."""

    def mentioned(text: str) -> bool:
        # "MS Edge"나, Microsoft 공지의 표에 이름만 적힌 "Edge"도 같은 제품이다.
        text = re.sub(r"\bMS\b", "Microsoft", text, flags=re.ASCII)
        return re.search(app.keyword, text, re.IGNORECASE | re.ASCII) is not None

    maker = "Microsoft " if _is_microsoft(notice.title) else ""
    rows = [
        row
        for row in notice.rows
        if mentioned(row.product) or mentioned(maker + row.product)
    ]
    if rows:
        found = {cve for row in rows for cve in row.cves or notice.cves}
        return found | _unassigned(notice)
    if mentioned(notice.title):
        return set(notice.cves)
    # 본문에만 있는 이름은 번호가 없으면 일반적인 안내일 수 있다.
    if notice.cves and mentioned(f"{notice.unread}\n{notice.text}"):
        return set(notice.cves)
    return None


def _unassigned(notice: Notice) -> set[str]:
    """표의 어느 줄에도 없어 어느 제품의 것인지 알 수 없는 취약점을 찾는다."""
    if any(not row.cves for row in notice.rows):
        return set()
    return set(notice.cves) - {cve for row in notice.rows for cve in row.cves}


def is_microsoft_notice(notice: Notice) -> bool:
    """Microsoft의 공지인지 확인한다. 이 공지의 제품 이름은 Microsoft의 제품이다."""
    return _is_microsoft(notice.title)


def _is_microsoft(title: str) -> bool:
    return re.search(r"Microsoft|\bMS\b", title, re.ASCII) is not None


def _check(product: str, installed: str, reason: str, *notices: Notice) -> Finding:
    installed = installed or "알 수 없음"
    return Finding(product, installed, "", Verdict.CHECK, reason, (), notices)
