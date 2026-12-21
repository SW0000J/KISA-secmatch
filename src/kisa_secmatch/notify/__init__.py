"""정기 점검에서 새로 생긴 취약점을 등록한 주소로 알린다.

받는 사람마다 마지막으로 메일을 보낸 때의 결과를 기준으로 비교하고, 보내는 데
성공한 사람의 기준만 바꾼다. 주소 하나가 계속 실패해도 다른 사람은 같은 메일을
매일 받지 않는다.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from kisa_secmatch.batch import Checked, Failed
from kisa_secmatch.notify.changes import (
    compare,
    current_view,
    error_kind,
    load_state,
    moment,
    remember,
    save_state,
)
from kisa_secmatch.notify.config import SMTP, NotifyError, Settings, load, read_password
from kisa_secmatch.notify.message import body, envelope, failure_body, subject
from kisa_secmatch.notify.outbox import FileSender, Sender
from kisa_secmatch.notify.smtp import SmtpSender

_KST = timezone(timedelta(hours=9), "KST")


@dataclass
class Outcome:
    """알림을 보낸 결과."""

    sent: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def ready(folder: Path) -> Settings:
    """알림을 보낼 수 있는지 점검 전에 확인한다.

    Raises:
        NotifyError: 설정이 없거나, 보낼 수 있는 받는 주소가 없을 때.
    """
    settings = load(folder)
    if not [item for item in settings.recipients if settings.allows(item)]:
        raise NotifyError(
            "알림을 받을 주소가 없습니다. kisa-secmatch notify add 주소 로 등록하세요."
        )
    if settings.method == SMTP:
        read_password(folder)
    return settings


def make_sender(folder: Path, settings: Settings, now: datetime) -> Sender:
    """설정에 따라 메일 서버로 보내거나 outbox에 저장한다."""
    if settings.method == SMTP and settings.server:
        return SmtpSender(settings.server, read_password(folder))
    return FileSender(folder, now)


def deliver(
    folder: Path,
    checked: Sequence[Checked],
    failed: Sequence[Failed],
    now: datetime,
    report: Path,
    sender: Sender,
) -> Outcome:
    """점검 결과를 받는 사람마다 비교해, 알릴 것이 있으면 보낸다."""
    settings = ready(folder)
    state = load_state(folder)
    current = current_view(checked, failed, now)
    outcome = Outcome()
    messages, plans = [], []
    for address in _allowed(settings, outcome):
        # 기록이 깨졌으면 load_state가 빈 기록을 돌려주므로 모두 처음부터 알린다.
        snapshot = state.recipients.get(address)
        changes = compare(snapshot, current, now)
        if not changes.should_send:
            outcome.skipped.append(address)
            continue
        text = body(changes, current, address, now, report, damaged=state.damaged)
        messages.append(envelope(settings, address, subject(changes), text, now))
        plans.append((address, snapshot))
    outcome.failed = sender.send(messages) if messages else {}
    for address, snapshot in plans:
        if address not in outcome.failed:
            state.recipients[address] = remember(snapshot, current, now)
            outcome.sent.append(address)
    # 지운 주소의 기록은 남기지 않는다. 다시 등록하면 처음부터 알린다.
    state.recipients = {
        address: snapshot
        for address, snapshot in state.recipients.items()
        if address in settings.recipients
    }
    state.failure = None
    save_state(folder, state)
    return outcome


def notify_failure(folder: Path, reason: str, now: datetime, sender: Sender) -> Outcome:
    """점검이 끝까지 돌지 못했음을 알린다. 같은 실패는 하루(한국 날짜) 한 번만 보낸다.

    매일 같은 시각에 돌면 실행 시각이 조금씩 달라져, 24시간으로 세면 이틀에 한 번만
    알리게 된다.
    """
    outcome = Outcome()
    try:
        settings = load(folder)
        state = load_state(folder)
    except NotifyError as error:
        outcome.warnings.append(str(error))
        return outcome
    kind = error_kind(reason)
    last = state.failure
    if last and last.get("kind") == kind:
        try:
            if _day(moment(str(last["sent_at"]))) == _day(now):
                return outcome
        except (KeyError, ValueError, TypeError):
            pass
    addresses = _allowed(settings, outcome)
    messages = [
        envelope(
            settings, address, "점검 실패", failure_body(reason, now, address), now
        )
        for address in addresses
    ]
    outcome.failed = sender.send(messages) if messages else {}
    outcome.sent = [item for item in addresses if item not in outcome.failed]
    if outcome.sent:
        state.failure = {"kind": kind, "sent_at": now.isoformat()}
        save_state(folder, state)
    return outcome


def send_notice(
    folder: Path,
    addresses: Sequence[str],
    title: str,
    text: str,
    now: datetime,
    sender: Sender,
) -> Outcome:
    """등록 확인이나 시험 메일을 보낸다. 알림 기록은 바꾸지 않는다."""
    settings = load(folder)
    outcome = Outcome()
    wanted = {item.casefold() for item in addresses}
    allowed = [
        item for item in _allowed(settings, outcome) if item.casefold() in wanted
    ]
    messages = [envelope(settings, address, title, text, now) for address in allowed]
    outcome.failed = sender.send(messages) if messages else {}
    outcome.sent = [item for item in allowed if item not in outcome.failed]
    return outcome


def _day(when: datetime) -> str:
    return when.astimezone(_KST).date().isoformat()


def _allowed(settings: Settings, outcome: Outcome) -> list[str]:
    """허용 도메인의 주소만 돌려준다. 설정 파일을 손으로 고친 경우를 막는다."""
    allowed = []
    for address in settings.recipients:
        if settings.allows(address):
            allowed.append(address)
        else:
            outcome.warnings.append(f"허용하지 않은 도메인이라 보내지 않음: {address}")
    return allowed
