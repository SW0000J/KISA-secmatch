"""점검 결과에서 알릴 것을 찾고, 받는 사람마다 마지막으로 알린 내용을 기록한다.

비교 기준은 받는 사람마다 "마지막으로 메일을 보낸 때의 결과"다. 메일을 보내지 않은
실행과 ``--notify`` 없이 직접 점검한 것은 기준을 바꾸지 않는다. 그래서 메일을 보낼
계기가 아닌 변화(새 확인 필요 등)도 다음 메일에 빠짐없이 들어간다.
"""

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from kisa_secmatch.batch import Checked, Failed, host_name, server_name
from kisa_secmatch.inventory import LinuxInfo, WindowsInfo
from kisa_secmatch.judge.windows import msrc_product_name
from kisa_secmatch.marker import MARKER
from kisa_secmatch.models import Finding, Verdict
from kisa_secmatch.notify.config import NotifyError, write_private

STATE = "notify-state.json"
_VERSION = 1
HEARTBEAT = timedelta(days=7)
FORGET = timedelta(days=30)
STALE = timedelta(days=7)
# 매일 같은 시각에 돌아도 실행 시각이 조금씩 달라진다.
SLACK = timedelta(hours=1)
# 빠진 자료가 이보다 오래 이어지면 사라진 항목을 더 붙잡아 두지 않는다. 지원이 끝난
# 배포판처럼 늘 경고가 있는 서버는 고친 항목이 기록에서 영영 지워지지 않게 된다.
CARRY = timedelta(days=14)
# 알림의 종류. 앞의 둘은 메일을 보내는 계기다.
UPDATE, EXPLOITED, WAITING, CHECK = "update", "exploited", "waiting", "check"
KINDS = (UPDATE, EXPLOITED, WAITING, CHECK)
# 오류 문구에서 매번 달라지는 부분. 지우고 남은 "종류"로 비교한다.
_NOISE = re.compile(r"https?://\S+|CVE-\d{4}-\d+|\d+")

Key = tuple[str, str]


def kind_of(text: str) -> str:
    """이유 문구에서 주소, CVE 번호, 숫자를 지운다."""
    return " ".join(_NOISE.sub("#", text).split())


def error_kind(text: str) -> str:
    """오류 문구의 종류. 콜론 뒤에는 공지 제목, 오류 출력, 임시 폴더 이름처럼 매번
    달라지는 내용이 붙으므로 앞부분만 쓴다."""
    return kind_of(text.split(":", 1)[0])


def moment(text: str) -> datetime:
    """기록의 시각을 읽는다. 시간대가 없으면 기록이 깨진 것이다."""
    found = datetime.fromisoformat(text)
    if found.tzinfo is None:
        raise ValueError("시간대가 없는 시각")
    return found


@dataclass(frozen=True)
class HostView:
    """이번 점검에서 서버 한 대의 알릴 거리."""

    name: str
    source: str
    system: str
    items: dict[str, frozenset[Key]]
    # 서버만의 오류 종류와 그 원문. 공통 자료의 오류는 따로 둔다.
    errors: dict[str, str]
    # 빠진 자료가 있음(공통 자료의 오류 포함). 사라진 항목을 해결로 보지 않는다.
    incomplete: bool
    stale: bool
    findings: tuple[Finding, ...]
    # 업로드에 알릴 것의 종류와 원문. 빠진 자료가 아니므로 incomplete와 관계없다.
    notes: dict[str, str] = field(default_factory=dict)
    # 수집 결과 안의 컴퓨터 이름. 관제 노드에 올라온 결과에서 바뀌면 알린다.
    computer: str = ""


@dataclass(frozen=True)
class Current:
    """이번 점검 전체의 알릴 거리."""

    hosts: dict[str, HostView]
    shared: dict[str, str]
    failed: dict[str, str]
    days: int
    notices: tuple[int, int]
    duplicates: tuple[str, ...]


def current_view(
    checked: Sequence[Checked], failed: Sequence[Failed], now: datetime
) -> Current:
    """점검 결과를 비교할 수 있는 모양으로 바꾼다."""
    names: dict[str, int] = {}
    for item in checked:
        name = server_name(item)
        names[name] = names.get(name, 0) + 1
    hosts: dict[str, HostView] = {}
    shared: dict[str, str] = {}
    for item in checked:
        result = item.result
        name = server_name(item)
        # 이름이 같은 서버가 있으면 한 서버의 새 취약점이 다른 서버의 기록에 가려진다.
        # 서버 이름은 수집 결과에서 오므로 "web (a.tsv)"처럼 다른 열쇠를 흉내 낼 수도
        # 있다. 겹치지 않을 때까지 늘린다.
        key = name if names[name] == 1 else f"{name} ({item.source})"
        number = 2
        while key in hosts:
            key = f"{name} ({item.source} {number})"
            number += 1
        common = set(result.coverage.shared)
        shared.update((error_kind(text), text) for text in result.coverage.shared)
        own = [text for text in result.coverage.errors if text not in common]
        collected = datetime.fromisoformat(result.inventory.collected_at)
        hosts[key] = HostView(
            name=key,
            source=item.source,
            system=_system(result.inventory.system),
            items=_items(result.findings),
            errors={error_kind(text): text for text in own},
            incomplete=bool(result.coverage.errors),
            stale=now - collected > STALE,
            findings=tuple(result.findings),
            notes={error_kind(text): text for text in item.notes},
            computer=host_name(result.inventory),
        )
    first = checked[0].result if checked else None
    return Current(
        hosts=hosts,
        shared=shared,
        failed={item.name: item.reason for item in failed},
        days=first.days if first else 0,
        notices=(first.notice_count, first.domestic_count) if first else (0, 0),
        duplicates=tuple(sorted(name for name, count in names.items() if count > 1)),
    )


def _system(system: WindowsInfo | LinuxInfo) -> str:
    if isinstance(system, LinuxInfo):
        return system.name or f"{system.id} {system.version}"
    return f"{msrc_product_name(system) or system.product_name} {system.build}"


def _items(findings: Iterable[Finding]) -> dict[str, frozenset[Key]]:
    found: dict[str, set[Key]] = {kind: set() for kind in KINDS}
    for finding in findings:
        if finding.verdict is Verdict.AFFECTED:
            # Linux 배포판이 아직 고치지 않은 것은 지금 업데이트할 수 없다.
            waiting = bool(finding.packaging) and not finding.fix
            found[WAITING if waiting else UPDATE].add((finding.product, finding.cve))
        elif finding.verdict is Verdict.CHECK:
            reason = finding.cve or kind_of(finding.reason)
            found[CHECK].add((finding.product, reason))
        if finding.exploited:
            found[EXPLOITED].add((finding.product, finding.cve))
    return {kind: frozenset(keys) for kind, keys in found.items()}


@dataclass
class Changes:
    """받는 사람 한 명의 마지막 메일과 이번 점검의 차이."""

    first: bool
    new: dict[str, dict[str, list[Key]]] = field(default_factory=dict)
    gone: dict[str, int] = field(default_factory=dict)
    appeared: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    forgotten: list[str] = field(default_factory=list)
    new_errors: dict[str, list[str]] = field(default_factory=dict)
    new_shared: list[str] = field(default_factory=list)
    new_stale: list[str] = field(default_factory=list)
    new_failed: list[str] = field(default_factory=list)
    new_notes: dict[str, list[str]] = field(default_factory=dict)
    # 서버 이름, 지난 컴퓨터 이름, 이번 컴퓨터 이름
    renamed: list[tuple[str, str, str]] = field(default_factory=list)
    # 이번에 점검하지 않은 서버 전체 (새로 빠진 서버 포함)
    absent: list[str] = field(default_factory=list)
    days_changed: tuple[int, int] | None = None
    heartbeat: bool = False

    def count(self, kind: str) -> int:
        """새로 생긴 항목 수."""
        return sum(len(kinds.get(kind, [])) for kinds in self.new.values())

    @property
    def important(self) -> bool:
        """새 업데이트 필요나 새 실제 악용이 있다."""
        return bool(self.count(UPDATE) or self.count(EXPLOITED))

    @property
    def troubled(self) -> bool:
        """새로 빠진 자료, 읽지 못한 파일, 업로드 문제가 있다."""
        return bool(
            self.new_errors or self.new_shared or self.new_failed or self.new_notes
        )

    @property
    def moved(self) -> bool:
        """점검한 서버나 컴퓨터 이름이 바뀌었거나 새로 오래된 수집 결과가 있다."""
        return bool(
            self.appeared
            or self.missing
            or self.forgotten
            or self.new_stale
            or self.renamed
        )

    @property
    def should_send(self) -> bool:
        """메일을 보낼 계기가 있다."""
        return (
            self.first
            or self.important
            or self.troubled
            or self.moved
            or self.heartbeat
        )


def compare(
    snapshot: dict[str, Any] | None, current: Current, now: datetime
) -> Changes:
    """마지막으로 알린 결과와 이번 점검을 비교한다."""
    if snapshot is None:
        new = {
            name: {kind: sorted(keys) for kind, keys in host.items.items() if keys}
            for name, host in current.hosts.items()
        }
        return Changes(first=True, new={k: v for k, v in new.items() if v})
    before: dict[str, Any] = snapshot["hosts"]
    changes = Changes(first=False)
    for name, host in current.hosts.items():
        record = before.get(name)
        if record is None:
            changes.appeared.append(name)
            old: dict[str, set[Key]] = {kind: set() for kind in KINDS}
        else:
            old = {kind: _keys(record["items"].get(kind, [])) for kind in KINDS}
            if not record["present"]:
                changes.appeared.append(name)
        added = {
            kind: sorted(host.items[kind] - old[kind])
            for kind in KINDS
            if host.items[kind] - old[kind]
        }
        if added:
            changes.new[name] = added
        if not _carrying(record, host, now):
            lost = (old[UPDATE] | old[WAITING]) - (
                host.items[UPDATE] | host.items[WAITING]
            )
            if lost:
                changes.gone[name] = len(lost)
        errors = sorted(set(host.errors) - set(record["errors"] if record else []))
        if errors:
            changes.new_errors[name] = [host.errors[kind] for kind in errors]
        notes = sorted(set(host.notes) - set(record.get("notes", []) if record else []))
        if notes:
            changes.new_notes[name] = [host.notes[kind] for kind in notes]
        if host.stale and not (record and record["stale"]):
            changes.new_stale.append(name)
        # 키를 다른 컴퓨터에 복사해 그 VM 이름으로 올리는 것을 잡는다.
        before_computer = record.get("computer", "") if record else ""
        if before_computer and host.computer and before_computer != host.computer:
            changes.renamed.append((name, before_computer, host.computer))
    for name, record in before.items():
        if name in current.hosts:
            continue
        if now - moment(record["last_seen"]) > FORGET:
            changes.forgotten.append(name)
            continue
        changes.absent.append(name)
        if record["present"]:
            changes.missing.append(name)
    changes.new_shared = [
        text for kind, text in current.shared.items() if kind not in snapshot["shared"]
    ]
    changes.new_failed = sorted(set(current.failed) - set(snapshot["failed"]))
    if snapshot["days"] != current.days:
        changes.days_changed = (snapshot["days"], current.days)
    changes.heartbeat = now - moment(snapshot["sent_at"]) >= HEARTBEAT - SLACK
    return changes


def _carrying(record: dict[str, Any] | None, host: HostView, now: datetime) -> bool:
    """빠진 자료 때문에 지난 기록을 붙잡아 두는 중인지 확인한다."""
    if not host.incomplete or record is None:
        return False
    since = record.get("incomplete_since")
    return since is None or now - moment(since) <= CARRY


def remember(
    snapshot: dict[str, Any] | None, current: Current, now: datetime
) -> dict[str, Any]:
    """메일을 보낸 뒤의 기준을 만든다.

    빠진 자료가 있는 서버는 사라진 항목을 지우지 않는다. 자료를 받지 못해 사라진 것을
    해결로 보면, 다음에 자료를 받았을 때 같은 항목을 다시 새것으로 알리게 된다.
    """
    before: dict[str, Any] = snapshot["hosts"] if snapshot else {}
    hosts: dict[str, Any] = {}
    for name, host in current.hosts.items():
        items = {kind: set(host.items[kind]) for kind in KINDS}
        record = before.get(name)
        if _carrying(record, host, now) and record:
            for kind in KINDS:
                items[kind] |= _keys(record["items"].get(kind, []))
        since = None
        if host.incomplete:
            since = (record or {}).get("incomplete_since") or now.isoformat()
        hosts[name] = {
            "items": {kind: sorted(keys) for kind, keys in items.items() if keys},
            "errors": sorted(host.errors),
            "notes": sorted(host.notes),
            "computer": host.computer,
            "stale": host.stale,
            "present": True,
            "last_seen": now.isoformat(),
            "incomplete_since": since,
        }
    for name, record in before.items():
        if name in hosts:
            continue
        if now - moment(record["last_seen"]) <= FORGET:
            hosts[name] = {**record, "present": False}
    return {
        "sent_at": now.isoformat(),
        "days": current.days,
        "shared": sorted(current.shared),
        "failed": sorted(current.failed),
        "hosts": hosts,
    }


def _keys(items: Iterable[Sequence[str]]) -> set[Key]:
    return {(str(item[0]), str(item[1])) for item in items}


@dataclass
class State:
    """알림 기록 파일의 내용."""

    recipients: dict[str, dict[str, Any]] = field(default_factory=dict)
    failure: dict[str, str] | None = None
    # 기록 파일이 깨져 처음부터 다시 알린다.
    damaged: bool = False


def load_state(folder: Path) -> State:
    """알림 기록을 읽는다. 없으면 빈 기록, 깨졌으면 ``damaged``인 빈 기록이다."""
    path = folder / STATE
    if path.is_symlink():
        raise NotifyError(f"링크 파일은 읽지 않습니다: {path.name}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return State()
    except (OSError, UnicodeDecodeError, ValueError):
        return State(damaged=True)
    try:
        if document["version"] != _VERSION:
            return State(damaged=True)
        recipients = dict(document["recipients"])
        for snapshot in recipients.values():
            _check_snapshot(snapshot)
        failure = document.get("failure")
        return State(recipients, dict(failure) if failure else None)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        return State(damaged=True)


def _check_snapshot(snapshot: dict[str, Any]) -> None:
    """기록의 형식을 확인한다. 다르면 예외가 난다."""
    moment(snapshot["sent_at"])
    int(snapshot["days"])
    list(snapshot["shared"])
    list(snapshot["failed"])
    for record in snapshot["hosts"].values():
        moment(record["last_seen"])
        if record.get("incomplete_since"):
            moment(record["incomplete_since"])
        bool(record["present"])
        bool(record["stale"])
        list(record["errors"])
        list(record.get("notes", []))
        str(record.get("computer", ""))
        for items in record["items"].values():
            _keys(items)


def save_state(folder: Path, state: State) -> None:
    """알림 기록을 쓴다."""
    document = {
        "_": f"{MARKER}: kisa-secmatch 알림 기록. 저장소에 올리지 마세요.",
        "version": _VERSION,
        "recipients": state.recipients,
        "failure": state.failure,
    }
    # 수집 결과의 짝 없는 서로게이트도 쓸 수 있게 이스케이프한다.
    body = json.dumps(document, ensure_ascii=True, indent=1, sort_keys=True)
    write_private(folder / STATE, body.encode())
