"""알림 메일의 제목과 본문을 만든다.

제목에는 개수만 넣는다. 서버나 제품 이름은 수집 결과에서 온 글자라 헤더에 넣지 않는다.
본문은 일반 텍스트이고, 수집 결과에서 온 글자는 제어 문자와 방향을 바꾸는 글자를 지운다.
"""

import unicodedata
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from pathlib import Path

from kisa_secmatch.marker import MARKER
from kisa_secmatch.models import Finding, Verdict
from kisa_secmatch.notify.changes import (
    CHECK,
    EXPLOITED,
    UPDATE,
    WAITING,
    Changes,
    Current,
    HostView,
    Key,
)
from kisa_secmatch.notify.config import Settings
from kisa_secmatch.report import group, update_steps

_KST = timezone(timedelta(hours=9), "KST")
_TAG = "[KISA-secmatch]"
# 제어 문자, 방향을 바꾸는 글자, 줄 나눔, 짝 없는 서로게이트, 사용자 정의와 미할당 글자
_HIDDEN = {"Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"}
_PER_HOST = 30
_MAX_TEXT = 200
_MAX_PROBLEMS = 15
_NEW = " (새로)"
# 메일 헤더의 Message-ID에 컴퓨터 이름이 들어가지 않게 한다.
_DOMAIN = "kisa-secmatch.invalid"


def clean(text: str) -> str:
    """수집 결과에서 온 글자를 본문에 넣을 수 있게 다듬는다."""
    kept = "".join(
        " " if unicodedata.category(char) in _HIDDEN else char for char in text
    )
    kept = " ".join(kept.split())
    return kept if len(kept) <= _MAX_TEXT else kept[: _MAX_TEXT - 1] + "…"


def envelope(
    settings: Settings, recipient: str, subject: str, body: str, now: datetime
) -> EmailMessage:
    """받는 사람 한 명에게 보낼 메일을 만든다."""
    message = EmailMessage()
    message["Subject"] = f"{_TAG} {subject}"
    message["From"] = settings.sender
    message["To"] = recipient
    message["Date"] = format_datetime(now)
    message["Message-ID"] = make_msgid(domain=_DOMAIN)
    message["X-Kisa-Secmatch"] = MARKER
    message.set_content(body)
    return message


def subject(changes: Changes) -> str:
    """메일 제목. 가장 급한 변화를 적는다."""
    updates, exploited = changes.count(UPDATE), changes.count(EXPLOITED)
    if changes.first:
        return f"알림 시작: 업데이트가 필요한 취약점 {updates}건"
    if updates:
        extra = f" (실제 악용 {exploited}건)" if exploited else ""
        return f"새로 업데이트가 필요한 취약점 {updates}건{extra}"
    if exploited:
        return f"새로 실제 악용이 확인된 취약점 {exploited}건"
    if changes.renamed:
        # 업로드 키를 다른 컴퓨터에 옮겼을 수 있다.
        return "업로드한 컴퓨터의 이름이 바뀜"
    if changes.troubled and not changes.new_notes:
        return "점검에 빠진 자료가 있음"
    if changes.troubled:
        return "업로드에 확인할 것이 있음"
    if changes.moved:
        return "점검한 서버가 바뀜"
    others = changes.count(WAITING) + changes.count(CHECK)
    if others:
        return f"주간 확인: 새로 생긴 확인할 항목 {others}건"
    return "주간 확인: 새로 생긴 항목 없음"


def body(
    changes: Changes,
    current: Current,
    recipient: str,
    now: datetime,
    report: Path,
    *,
    damaged: bool = False,
) -> str:
    """메일 본문."""
    notices, domestic = current.notices
    lines = [
        f"KISA-secmatch 점검 결과 (판정 {_local(now)} 한국 시간)",
        f"최근 {current.days}일의 KISA 보안공지 {notices}건과 KNVD 공지 {domestic}건 "
        f"기준, 서버 {len(current.hosts)}대",
    ]
    if damaged:
        lines.append("이전 알림 기록을 읽지 못해 처음부터 다시 알립니다.")
    if changes.days_changed:
        before, after = changes.days_changed
        lines.append(
            f"공지 기간이 {before}일에서 {after}일로 바뀌어, 새로 생기거나 사라진 "
            "항목에 영향이 있습니다."
        )
    lines += _new_updates(changes, current)
    lines += _new_exploited(changes, current)
    lines += _new_others(changes)
    lines += _gone(changes)
    lines += _troubles(changes, current)
    lines += _uploads(changes, current)
    lines += _moves(changes, current)
    lines += _status(current)
    lines += [
        "",
        "-" * 40,
        f"결과 파일: {report}",
        "KISA(한국인터넷진흥원)와 관련 없는 비공식 도구입니다. 조치 전에 제조사 공지를 "
        "확인하세요.",
        f"알림을 그만 받으려면: kisa-secmatch notify remove {recipient}",
    ]
    return "\n".join(lines) + "\n"


def _new_updates(changes: Changes, current: Current) -> list[str]:
    title = (
        "알림 시작: 지금 업데이트가 필요한 취약점"
        if changes.first
        else "새로 업데이트가 필요한 취약점"
    )
    return _listed(title, changes, current, UPDATE)


def _new_exploited(changes: Changes, current: Current) -> list[str]:
    # 새 업데이트 필요로 이미 적은 것은 빼고, 판정과 관계없이 실제 악용이 새로 확인된 것
    only: dict[str, list[Key]] = {}
    for name, kinds in changes.new.items():
        shown = set(kinds.get(UPDATE, []))
        rest = [key for key in kinds.get(EXPLOITED, []) if key not in shown]
        if rest:
            only[name] = rest
    if not only:
        return []
    # 첫 메일에서는 모두 새것이라, 위 목록에 없는 것은 바로 업데이트할 수 없는 것이다.
    title = (
        "실제 악용이 확인됐지만 바로 업데이트할 수 없는 취약점 (수정 버전 없음, 확인 필요)"
        if changes.first
        else "새로 실제 악용이 확인된 취약점"
    )
    lines = ["", f"■ {title}"]
    for name, keys in only.items():
        lines += _host_lines(current.hosts[name], keys)
    return lines


def _listed(title: str, changes: Changes, current: Current, kind: str) -> list[str]:
    lines: list[str] = []
    for name, kinds in changes.new.items():
        keys = kinds.get(kind, [])
        if keys:
            lines += _host_lines(current.hosts[name], keys)
    return ["", f"■ {title}", *lines] if lines else []


def _host_lines(host: HostView, keys: list[Key]) -> list[str]:
    """제품마다 한 줄로 묶는다. Windows 하나에 취약점이 천 건 넘게 나올 수 있다."""
    wanted = set(keys)
    products: dict[tuple[str, str], dict[str, Finding]] = {}
    for found in host.findings:
        if (found.product, found.cve) in wanted:
            group_of = products.setdefault((found.product, found.installed), {})
            group_of.setdefault(found.cve, found)
    ordered = sorted(
        products.items(),
        key=lambda item: (
            -sum(f.exploited for f in item[1].values()),
            -len(item[1]),
            item[0],
        ),
    )
    lines = [f"[{clean(host.name)}] {clean(host.system)}"]
    for (product, installed), members in ordered[:_PER_HOST]:
        lines += _product_lines(product, installed, list(members.values()))
    if len(ordered) > _PER_HOST:
        lines.append(f"  … 외 {len(ordered) - _PER_HOST}개 제품 (결과 파일 참고)")
    return lines


def _product_lines(product: str, installed: str, found: list[Finding]) -> list[str]:
    found.sort(key=lambda item: (not item.exploited, -(item.cvss or 0.0), item.cve))
    parts = [f"{clean(product)} {clean(installed)}".strip()]
    steps = update_steps(installed, found)
    if steps:
        parts.append(f"{clean(steps[-1].version)} 이상")
    first = clean(found[0].cve) or "번호 없음"
    extra = f" ({first} 외 {len(found) - 1}건)" if len(found) > 1 else f" ({first})"
    parts.append(f"취약점 {len(found)}건{extra}")
    if exploited := sum(item.exploited for item in found):
        parts.append(f"실제 악용 {exploited}건")
    scores = [item.cvss for item in found if item.cvss is not None]
    if scores:
        parts.append(f"CVSS 최고 {max(scores)}")
    titles = list(
        dict.fromkeys(clean(notice.title) for item in found for notice in item.notices)
    )[:2]
    lines = ["  - " + " · ".join(parts)]
    if titles:
        lines.append("    KISA: " + " / ".join(titles))
    return lines


def _new_others(changes: Changes) -> list[str]:
    lines = []
    for name, kinds in changes.new.items():
        counts = [
            f"{label} {len(kinds[kind])}건"
            for kind, label in ((WAITING, "수정 버전 없음"), (CHECK, "확인 필요"))
            if kinds.get(kind)
        ]
        if counts:
            lines.append(f"  {clean(name)}: {', '.join(counts)}")
    title = "확인할 항목" if changes.first else "새로 생긴 확인할 항목"
    return ["", f"■ {title} (자세한 내용은 결과 파일)", *lines] if lines else []


def _gone(changes: Changes) -> list[str]:
    if not changes.gone:
        return []
    parts = [f"{clean(name)} {count}건" for name, count in changes.gone.items()]
    return [
        "",
        "■ 이번 결과에서 사라진 항목: " + ", ".join(parts),
        "  업데이트했거나 공지 기간이 지난 것입니다. 빠진 자료가 있는 서버는 세지 않습니다.",
    ]


def _troubles(changes: Changes, current: Current) -> list[str]:
    """지금 남아 있는 빠진 자료와 읽지 못한 수집 결과. 새로 생긴 것에 표시한다.

    새로 생긴 것만 적으면, 같은 문제가 이어질 때 두 번째 메일부터 정상처럼 보인다.
    """
    new_shared = set(changes.new_shared)
    lines = [
        f"  공통: {clean(text)}{_NEW if text in new_shared else ''}"
        for text in current.shared.values()
    ]
    # Microsoft 자료처럼 여러 서버에 같은 오류가 나면 한 줄로 묶는다.
    servers: dict[str, list[str]] = {}
    for name, host in current.hosts.items():
        for text in host.errors.values():
            servers.setdefault(text, []).append(name)
    fresh = {
        (name, text) for name, texts in changes.new_errors.items() for text in texts
    }
    for text, names in servers.items():
        mark = _NEW if any((name, text) in fresh for name in names) else ""
        listed = ", ".join(clean(name) for name in names)
        lines.append(f"  {clean(text)} (서버: {listed}){mark}")
    new_failed = set(changes.new_failed)
    lines += [
        f"  읽지 못한 수집 결과 {clean(name)}: {clean(reason)}"
        f"{_NEW if name in new_failed else ''}"
        for name, reason in current.failed.items()
    ]
    if len(lines) > _MAX_PROBLEMS:
        lines = [*lines[:_MAX_PROBLEMS], f"  … 외 {len(lines) - _MAX_PROBLEMS}건"]
    title = "■ 빠진 자료와 읽지 못한 수집 결과 (해당 서버의 결과는 완전하지 않음)"
    return ["", title, *lines] if lines else []


def _uploads(changes: Changes, current: Current) -> list[str]:
    """지금 남아 있는 업로드 문제. 새로 생긴 것에 표시한다."""
    fresh = {
        (name, text) for name, texts in changes.new_notes.items() for text in texts
    }
    lines = [
        f"  {clean(name)}: {clean(text)}{_NEW if (name, text) in fresh else ''}"
        for name, host in current.hosts.items()
        for text in host.notes.values()
    ]
    if len(lines) > _MAX_PROBLEMS:
        lines = [*lines[:_MAX_PROBLEMS], f"  … 외 {len(lines) - _MAX_PROBLEMS}건"]
    return ["", "■ 업로드 상황", *lines] if lines else []


def _moves(changes: Changes, current: Current) -> list[str]:
    """서버 변화와, 지금 남아 있는 서버 문제."""
    missing = set(changes.missing)
    new_stale = set(changes.new_stale)
    stale = [name for name, host in current.hosts.items() if host.stale]
    groups = (
        ("새로 점검한 서버", [clean(name) for name in changes.appeared]),
        (
            "이번에 점검하지 않은 서버 (수집 결과를 확인하세요)",
            [
                clean(name) + (_NEW if name in missing else "")
                for name in changes.absent
            ],
        ),
        (
            "30일 넘게 점검하지 않아 기록에서 지운 서버",
            [clean(name) for name in changes.forgotten],
        ),
        (
            "7일보다 오래된 수집 결과 (다시 수집하세요)",
            [clean(name) + (_NEW if name in new_stale else "") for name in stale],
        ),
        (
            "이름이 같은 서버 (오래된 파일을 지우세요)",
            [clean(name) for name in current.duplicates],
        ),
        (
            "컴퓨터 이름이 바뀐 서버 (업로드 키를 다른 컴퓨터에 옮겼는지 확인하세요)",
            [
                f"{clean(name)} ({clean(before)} → {clean(after)})"
                for name, before, after in changes.renamed
            ],
        ),
    )
    lines = [f"  {label}: {', '.join(names)}" for label, names in groups if names]
    return ["", "■ 서버 상황", *lines] if lines else []


def _status(current: Current) -> list[str]:
    lines = ["", "■ 서버별 현재 상황"]
    for name, host in current.hosts.items():
        affected = group(host.findings, Verdict.AFFECTED)
        ready = [item for item in affected if not item.waiting]
        check = group(host.findings, Verdict.CHECK)
        exploited = sum(finding.exploited for finding in host.findings)
        parts = [f"업데이트 필요 {len(ready)}개 제품"]
        if exploited:
            parts.insert(0, f"실제 악용 {exploited}건")
        if waiting := len(affected) - len(ready):
            parts.append(f"수정 버전 없음 {waiting}개 제품")
        parts.append(f"확인 필요 {len(check)}개 제품")
        if host.incomplete:
            parts.append("빠진 자료 있음")
        if host.stale:
            parts.append("수집 결과가 오래됨")
        lines.append(f"  {clean(name)}: {', '.join(parts)}")
    return lines


def failure_body(reason: str, now: datetime, recipient: str) -> str:
    """점검이 끝까지 돌지 못했을 때의 본문."""
    return "\n".join(
        [
            f"KISA-secmatch 점검이 실패했습니다 (판정 {_local(now)} 한국 시간).",
            "",
            f"이유: {clean(reason)}",
            "",
            "이번 점검의 결과는 없습니다. 고칠 때까지 같은 실패는 하루에 한 번 알립니다.",
            f"알림을 그만 받으려면: kisa-secmatch notify remove {recipient}",
            "",
        ]
    )


def _local(moment: datetime) -> str:
    return moment.astimezone(_KST).strftime("%Y-%m-%d %H:%M")
