"""알림 설정, 비교, 메일 만들기, 보내기, 잠금 시험."""

import errno
import json
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from email.message import EmailMessage
from email.parser import BytesParser
from email.policy import default
from pathlib import Path
from typing import Any

import pytest

from kisa_secmatch import cli, lock, notify
from kisa_secmatch.batch import Checked, Failed
from kisa_secmatch.cli import main
from kisa_secmatch.inventory import parse_inventory
from kisa_secmatch.lock import BusyError, DataLock
from kisa_secmatch.models import Coverage, Finding, Verdict
from kisa_secmatch.notify import changes as notify_changes
from kisa_secmatch.notify import command, config, message, outbox
from kisa_secmatch.notify.outbox import FileSender
from kisa_secmatch.scan import Result

ROOT = Path(__file__).resolve().parents[2]


# 깃허브에 올라가지 않게 하는 장치


@pytest.mark.parametrize(
    "path",
    [
        "data/notify.toml",
        "notify.toml",
        "config/notify-prod.toml",
        "data/notify-state.json",
        "smtp.toml",
        "deploy/smtp-account.json",
        "mail.secret",
        "data/outbox/20261221-1.eml",
        "saved.eml",
        "data/notify.toml.tmp",
        "data/smtp.secret",
        "smtp.secret.txt",
        "deploy/smtp.properties",
        "smtp.yml",
        "data/.kisa-secmatch.lock",
        "data/vms.txt",
        "vms-lab.txt",
        "upload_key",
        "upload_key.pub",
        "known_hosts",
    ],
)
def test_notify_files_are_ignored(path: str) -> None:
    git = shutil.which("git")
    if git is None:
        pytest.skip("git이 없음")
    found = subprocess.run(  # noqa: S603 - 고정된 명령
        [git, "check-ignore", "--no-index", "-q", path], cwd=ROOT, check=False
    )
    assert found.returncode == 0


@pytest.mark.parametrize(
    "path",
    [
        "src/kisa_secmatch/notify/config.py",
        "src/kisa_secmatch/notify/outbox.py",
        "src/kisa_secmatch/notify/outbox/__init__.py",
        "src/kisa_secmatch/notify/smtp.py",
        "tests/unit/test_smtp.py",
        "src/kisa_secmatch/lock.py",
        "scripts/check_private.py",
        "tests/unit/test_notify.py",
        "shared/examples/notify.example.toml",
        "shared/examples/smtp.secret.example",
        "shared/examples/vms.example.txt",
        "collector/linux/kisa-sec-send.sh",
        "collector/windows/kisa-sec-send.ps1",
    ],
)
def test_source_files_are_not_ignored(path: str) -> None:
    git = shutil.which("git")
    if git is None:
        pytest.skip("git이 없음")
    found = subprocess.run(  # noqa: S603 - 고정된 명령
        [git, "check-ignore", "--no-index", "-q", path], cwd=ROOT, check=False
    )
    assert found.returncode == 1


# 동시 실행 막기


def test_second_run_on_same_folder_is_refused(tmp_path: Path) -> None:
    with DataLock(tmp_path):
        with pytest.raises(BusyError, match="같은 폴더"):
            DataLock(tmp_path).__enter__()
        # 다른 폴더는 쓸 수 있다.
        with DataLock(tmp_path / "other"):
            pass
    with DataLock(tmp_path):
        pass


# 설정과 주소


def setup_folder(folder: Path, *addresses: str) -> None:
    config.setup(folder, "alert@example.com", [])
    for address in addresses:
        config.add(folder, address)


def test_setup_writes_private_settings(tmp_path: Path) -> None:
    settings, outside = config.setup(tmp_path, "Alert@Example.COM", [])
    assert settings.sender == "Alert@example.com"
    assert settings.allowed_domains == ("example.com",)
    assert not outside
    text = (tmp_path / config.CONFIG).read_text(encoding="utf-8")
    assert text.startswith(f"# {config.MARKER}")
    assert config.load(tmp_path) == settings
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / config.CONFIG).stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "address",
    [
        "a%evil.org@example.com",
        "a@evil.org@example.com",
        "a!b@example.com",
        '"a"@example.com',
        "a b@example.com",
        "a@example.com\nBcc: x@evil.org",
        "a@-example.com",
        "a@example",
        "<a@example.com>",
        "a@example.com, b@example.com",
        "a" * 250 + "@example.com",
    ],
)
def test_unsafe_address_is_refused(tmp_path: Path, address: str) -> None:
    setup_folder(tmp_path)
    with pytest.raises(config.NotifyError, match="형식"):
        config.add(tmp_path, address)


def test_address_outside_company_is_refused(tmp_path: Path) -> None:
    setup_folder(tmp_path)
    for address in ("a@evil.org", "a@sub.example.com", "a@example.com.evil.org"):
        with pytest.raises(config.NotifyError, match="허용하지 않은"):
            config.add(tmp_path, address)
    config.setup(tmp_path, "alert@example.com", ["example.com", "sub.example.com"])
    config.add(tmp_path, "a@SUB.example.com")
    assert config.load(tmp_path).recipients == ("a@sub.example.com",)


def test_same_address_is_added_once_and_removed(tmp_path: Path) -> None:
    setup_folder(tmp_path, "Kim@example.com", "kim@EXAMPLE.com")
    assert config.load(tmp_path).recipients == ("Kim@example.com",)
    # 이미 있는 주소는 등록된 그대로 돌려준다.
    assert config.add(tmp_path, "KIM@example.com")[1] == "Kim@example.com"
    sender = Recorder()
    outcome = notify.send_notice(
        tmp_path, ["kim@EXAMPLE.COM"], "시험", "x", NOW, sender
    )
    assert outcome.sent == ["Kim@example.com"]
    config.remove(tmp_path, "kim@example.com")
    assert config.load(tmp_path).recipients == ()
    with pytest.raises(config.NotifyError, match="등록되지 않은"):
        config.remove(tmp_path, "kim@example.com")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (None, "notify setup"),
        ("[sender\n", "읽지 못했습니다"),
        (
            '[sender]\nmethod = "pop3"\nfrom = "a@example.com"\n'
            '[recipients]\nallowed_domains = ["example.com"]\naddresses = []\n',
            "지원하지",
        ),
        (
            '[sender]\nmethod = "smtp"\nfrom = "a@example.com"\n'
            '[recipients]\nallowed_domains = ["example.com"]\naddresses = []\n',
            "형식",
        ),
        (
            '[sender]\nmethod = "smtp"\nfrom = "a@example.com"\nhost = "mail.example.com"\n'
            'port = "587"\nsecurity = "starttls"\nuser = "a"\n'
            '[recipients]\nallowed_domains = ["example.com"]\naddresses = []\n',
            "포트",
        ),
        (
            '[sender]\nmethod = "smtp"\nfrom = "a@example.com"\nhost = "mail.example.com"\n'
            'port = 25\nsecurity = "none"\nuser = "a"\n'
            '[recipients]\nallowed_domains = ["example.com"]\naddresses = []\n',
            "암호화",
        ),
        ('[sender]\nmethod = "file"\n', "형식"),
        (
            '[sender]\nmethod = "file"\nfrom = "a@example.com"\n'
            "[recipients]\nallowed_domains = []\naddresses = []\n",
            "허용 도메인",
        ),
    ],
)
def test_broken_settings_are_reported(
    tmp_path: Path, text: str | None, message: str
) -> None:
    if text is not None:
        (tmp_path / config.CONFIG).write_text(text, encoding="utf-8")
        # umask가 002인 사용자도 권한 검사가 아닌 내용 검사에 걸리게 한다.
        (tmp_path / config.CONFIG).chmod(0o600)
    with pytest.raises(config.NotifyError, match=message):
        config.load(tmp_path)


# 점검 결과와 비교


NOW = datetime(2026, 12, 21, tzinfo=UTC)
WINDOWS = ROOT / "shared/examples/windows.tsv"


def finding(
    product: str,
    cve: str,
    verdict: Verdict = Verdict.AFFECTED,
    **values: Any,
) -> Finding:
    return Finding(product, "1.0", cve, verdict, "이유", (), **values)


def checked(
    host: str,
    *findings: Finding,
    source: str = "",
    errors: tuple[str, ...] = (),
    shared: tuple[str, ...] = (),
    collected: str = "2026-12-20T00:00:00Z",
    days: int = 90,
) -> Checked:
    base = parse_inventory(WINDOWS.read_text(encoding="utf-8"))
    inventory = replace(base, host=host, collected_at=collected)
    coverage = Coverage(errors=[*errors, *shared], shared=list(shared))
    result = Result(inventory, list(findings), coverage, [], 3, 2, days)
    return Checked(source or f"{host}.tsv", result)


class Recorder:
    """보낸 메일을 기록하고, 정한 주소는 실패로 돌려준다."""

    def __init__(self, failing: tuple[str, ...] = ()) -> None:
        self.messages: list[EmailMessage] = []
        self.failing = failing

    def send(self, messages: Sequence[EmailMessage]) -> dict[str, str]:
        self.messages += messages
        return {
            str(item["To"]): "거부됨" for item in messages if item["To"] in self.failing
        }

    def subjects(self) -> list[str]:
        found = [str(item["Subject"]) for item in self.messages]
        self.messages = []
        return found

    def bodies(self) -> list[str]:
        found = [str(item.get_content()) for item in self.messages]
        self.messages = []
        return found


def run(
    folder: Path,
    *hosts: Checked,
    sender: Recorder,
    when: datetime = NOW,
    failed: tuple[Failed, ...] = (),
) -> notify.Outcome:
    return notify.deliver(
        folder, list(hosts), list(failed), when, folder / "report.html", sender
    )


NODE = finding("Node.js", "CVE-2026-0001", fix="22.24.0")
JAVA = finding("Java", "CVE-2026-0002")


def test_first_run_sends_everything_then_only_changes(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), sender=sender)
    assert sender.subjects() == [
        "[KISA-secmatch] 알림 시작: 업데이트가 필요한 취약점 1건"
    ]
    outcome = run(tmp_path, checked("web", NODE), sender=sender)
    assert outcome.skipped == ["a@example.com"] and not sender.messages
    hot = replace(JAVA, exploited=True)
    run(tmp_path, checked("web", NODE, hot), sender=sender)
    (text,) = [str(m.get_content()) for m in sender.messages]
    assert sender.subjects() == [
        "[KISA-secmatch] 새로 업데이트가 필요한 취약점 1건 (실제 악용 1건)"
    ]
    assert "Java 1.0" in text and "CVE-2026-0002" in text and "실제 악용" in text
    assert "Node.js" not in text.split("■ 서버별 현재 상황")[0]


def test_first_mail_names_exploited_items_without_fix(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    waiting = finding("openssl", "CVE-2026-0004", packaging="deb", exploited=True)
    run(tmp_path, checked("web", NODE, waiting), sender=sender)
    (text,) = sender.bodies()
    assert "■ 실제 악용이 확인됐지만 바로 업데이트할 수 없는 취약점" in text
    assert "■ 새로 실제 악용" not in text


def test_exploited_mark_on_known_item_is_sent(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    check = finding("Office", "CVE-2026-0003", Verdict.CHECK)
    run(tmp_path, checked("web", check), sender=sender)
    sender.subjects()
    run(tmp_path, checked("web", replace(check, exploited=True)), sender=sender)
    (text,) = [str(item.get_content()) for item in sender.messages]
    assert sender.subjects() == ["[KISA-secmatch] 새로 실제 악용이 확인된 취약점 1건"]
    assert "■ 새로 실제 악용이 확인된 취약점\n[web]" in text
    assert "Office 1.0 · 취약점 1건 (CVE-2026-0003) · 실제 악용 1건" in text


def test_minor_changes_wait_for_weekly_mail(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), sender=sender)
    sender.subjects()
    check = finding("Office", "CVE-2026-0003", Verdict.CHECK)
    waiting = finding("openssl", "CVE-2026-0004", packaging="deb")
    run(
        tmp_path,
        checked("web", NODE, check, waiting),
        sender=sender,
        when=NOW + timedelta(days=1),
    )
    assert not sender.messages
    later = NOW + notify_changes.HEARTBEAT
    # 수집 결과가 오래돼서 보내는 것이 아니라 주간 확인으로 보내는지 본다.
    fresh = checked(
        "web", NODE, check, waiting, collected=(later - timedelta(hours=1)).isoformat()
    )
    run(tmp_path, fresh, sender=sender, when=later - timedelta(hours=2))
    assert not sender.messages
    run(tmp_path, fresh, sender=sender, when=later)
    (message,) = sender.messages
    assert "주간 확인: 새로 생긴 확인할 항목 2건" in str(message["Subject"])
    (text,) = sender.bodies()
    assert "수정 버전 없음 1건, 확인 필요 1건" in text
    run(tmp_path, fresh, sender=sender, when=later)
    assert not sender.messages


def test_waiting_that_becomes_fixable_is_sent(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    waiting = finding("openssl", "CVE-2026-0004", packaging="deb")
    run(tmp_path, checked("web", waiting), sender=sender)
    sender.subjects()
    fixed = replace(waiting, fix="3.0.13-0ubuntu3.10")
    run(tmp_path, checked("web", fixed), sender=sender)
    assert sender.subjects() == ["[KISA-secmatch] 새로 업데이트가 필요한 취약점 1건"]


def test_incomplete_server_keeps_known_items(tmp_path: Path) -> None:
    # 자료를 받지 못해 사라진 항목을 해결로 보면, 다음 날 같은 항목을 새것으로 알린다.
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(
        tmp_path,
        checked("web", NODE, JAVA, errors=("지원이 끝난 배포판",)),
        sender=sender,
    )
    sender.subjects()
    grype = "Grype가 실패했습니다: timeout 1200"
    broken = checked("web", errors=("지원이 끝난 배포판", grype))
    run(tmp_path, broken, sender=sender, when=NOW + timedelta(days=1))
    (message,) = sender.messages
    assert str(message["Subject"]) == "[KISA-secmatch] 점검에 빠진 자료가 있음"
    (text,) = sender.bodies()
    assert "Grype가 실패했습니다: timeout 1200 (서버: web) (새로)" in text
    assert "지원이 끝난 배포판 (서버: web)\n" in text
    assert "사라진 항목" not in text
    back = checked("web", NODE, JAVA, errors=("지원이 끝난 배포판",))
    run(tmp_path, back, sender=sender, when=NOW + timedelta(days=2))
    assert not sender.messages


def test_same_error_with_other_numbers_is_not_new(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    first = "CVE-2026-1111 원본을 받지 못했습니다: https://x/1: HTTP 503"
    run(tmp_path, checked("web", errors=(first,)), sender=sender)
    sender.subjects()
    other = "CVE-2026-2222 원본을 받지 못했습니다: https://x/2: HTTP 502"
    run(
        tmp_path,
        checked("web", errors=(other,)),
        sender=sender,
        when=NOW + timedelta(days=1),
    )
    assert not sender.messages


def test_shared_failure_is_sent_once_and_keeps_exploited_marks(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    hot = replace(NODE, exploited=True)
    run(tmp_path, checked("web", hot), checked("db", hot), sender=sender)
    sender.subjects()
    # 실제 악용 목록을 받지 못하면 모든 표시가 사라진다.
    kev = "실제 악용 목록 자료를 받지 못했습니다: https://x: ConnectError"
    hosts = (checked("web", NODE, shared=(kev,)), checked("db", NODE, shared=(kev,)))
    run(tmp_path, *hosts, sender=sender, when=NOW + timedelta(days=1))
    (text,) = sender.bodies()
    assert text.count("공통: 실제 악용 목록") == 1
    # 공통 오류를 서버 오류로 다시 적지 않는다.
    assert f"{kev} (서버:" not in text
    run(tmp_path, *hosts, sender=sender, when=NOW + timedelta(days=2))
    assert not sender.messages
    run(
        tmp_path,
        checked("web", hot),
        checked("db", hot),
        sender=sender,
        when=NOW + timedelta(days=3),
    )
    assert not sender.messages


def test_server_changes_are_sent(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), checked("db"), sender=sender)
    sender.subjects()
    run(tmp_path, checked("web", NODE), sender=sender, when=NOW + timedelta(days=1))
    (text,) = sender.bodies()
    assert "이번에 점검하지 않은 서버 (수집 결과를 확인하세요): db" in text
    assert "사라진 항목" not in text
    run(tmp_path, checked("web", NODE), sender=sender, when=NOW + timedelta(days=2))
    assert not sender.messages
    run(tmp_path, checked("web", NODE), sender=sender, when=NOW + timedelta(days=32))
    (text,) = sender.bodies()
    assert "기록에서 지운 서버: db" in text
    run(tmp_path, checked("web", NODE), sender=sender, when=NOW + timedelta(days=32))
    assert not sender.messages
    run(
        tmp_path,
        checked("web", NODE),
        checked("new"),
        sender=sender,
        when=NOW + timedelta(days=33),
    )
    (text,) = sender.bodies()
    assert "새로 점검한 서버: new" in text


def test_returning_server_is_sent(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), checked("db", JAVA), sender=sender)
    run(tmp_path, checked("web", NODE), sender=sender, when=NOW + timedelta(days=1))
    sender.messages = []
    back = (checked("web", NODE), checked("db", JAVA))
    run(tmp_path, *back, sender=sender, when=NOW + timedelta(days=2))
    (text,) = sender.bodies()
    assert "새로 점검한 서버: db" in text
    # 빠져 있던 동안의 기록을 지우지 않았으므로 Java는 새 항목이 아니다.
    assert "새로 업데이트가" not in text


def test_check_reason_with_other_numbers_is_not_new(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    ended = (
        "최근 Microsoft 자료에 이 Windows의 수정이 25건뿐임(다른 Windows는 최대 774건)"
    )

    def windows(reason: str) -> Finding:
        return Finding("Windows", "9600.1", "", Verdict.CHECK, reason, ())

    run(tmp_path, checked("web", windows(ended)), sender=sender)
    sender.messages = []
    later = NOW + notify_changes.HEARTBEAT
    other = ended.replace("25건", "26건").replace("774", "781")
    fresh = checked("web", windows(other), collected=later.isoformat())
    run(tmp_path, fresh, sender=sender, when=later)
    (message,) = sender.messages
    assert str(message["Subject"]) == "[KISA-secmatch] 주간 확인: 새로 생긴 항목 없음"
    assert "새로 생긴 확인할 항목" not in str(message.get_content())


def test_removed_recipient_starts_over_when_added_again(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), sender=sender)
    config.remove(tmp_path, "a@example.com")
    config.add(tmp_path, "b@example.com")
    run(tmp_path, checked("web", NODE), sender=sender)
    config.add(tmp_path, "a@example.com")
    sender.messages = []
    run(tmp_path, checked("web", NODE), sender=sender)
    assert [str(item["To"]) for item in sender.messages] == ["a@example.com"]
    assert "알림 시작" in str(sender.messages[0]["Subject"])


def test_marker_matches_commit_check() -> None:
    hooks = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    assert f"entry: {config.MARKER}\n" in hooks


def test_linked_settings_file_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.toml"
    target.write_text("x", encoding="utf-8")
    try:
        (tmp_path / config.CONFIG).symlink_to(target)
    except OSError:
        pytest.skip("링크를 만들 권한이 없음")
    with pytest.raises(config.NotifyError, match="링크"):
        config.setup(tmp_path, "alert@example.com", [])
    assert target.read_text(encoding="utf-8") == "x"


def test_servers_with_same_name_are_kept_apart(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(
        tmp_path,
        checked("vm", NODE, source="a.tsv"),
        checked("vm", source="b.tsv"),
        sender=sender,
    )
    sender.subjects()
    hosts = (checked("vm", NODE, source="a.tsv"), checked("vm", NODE, source="b.tsv"))
    run(tmp_path, *hosts, sender=sender, when=NOW + timedelta(days=1))
    (text,) = [str(m.get_content()) for m in sender.messages]
    assert sender.subjects() == ["[KISA-secmatch] 새로 업데이트가 필요한 취약점 1건"]
    assert "[vm (b.tsv)]" in text and "이름이 같은 서버" in text


def test_old_list_and_unread_file_are_sent_once(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), sender=sender)
    sender.subjects()
    old = checked("web", NODE, collected="2026-12-01T00:00:00Z")
    broken = (Failed(Path("db.tsv"), "db.tsv", "알 수 없는 행"),)
    run(tmp_path, old, sender=sender, failed=broken, when=NOW + timedelta(days=1))
    (text,) = sender.bodies()
    assert "7일보다 오래된 수집 결과 (다시 수집하세요): web" in text
    assert "읽지 못한 수집 결과 db.tsv: 알 수 없는 행" in text
    run(tmp_path, old, sender=sender, failed=broken, when=NOW + timedelta(days=2))
    assert not sender.messages


def test_failed_recipient_does_not_repeat_for_others(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com", "b@example.com")
    sender = Recorder(failing=("b@example.com",))
    outcome = run(tmp_path, checked("web", NODE), sender=sender)
    assert outcome.sent == ["a@example.com"] and "b@example.com" in outcome.failed
    sender.messages = []
    run(tmp_path, checked("web", NODE), sender=sender, when=NOW + timedelta(days=1))
    assert [str(item["To"]) for item in sender.messages] == ["b@example.com"]


def test_new_recipient_gets_current_state(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), sender=sender)
    config.add(tmp_path, "b@example.com")
    sender.messages = []
    run(tmp_path, checked("web", NODE), sender=sender)
    assert [str(item["To"]) for item in sender.messages] == ["b@example.com"]
    assert "알림 시작" in str(sender.messages[0]["Subject"])


def test_damaged_state_starts_over(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), sender=sender)
    (tmp_path / notify_changes.STATE).write_text("{broken", encoding="utf-8")
    sender.messages = []
    run(tmp_path, checked("web", NODE), sender=sender)
    (text,) = sender.bodies()
    assert "이전 알림 기록을 읽지 못해" in text
    run(tmp_path, checked("web", NODE), sender=sender)
    assert not sender.messages


def test_hand_added_outside_address_is_not_sent(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    path = tmp_path / config.CONFIG
    text = path.read_text(encoding="utf-8").replace(
        '["a@example.com"]', '["a@example.com", "x@evil.org"]'
    )
    path.write_text(text, encoding="utf-8")
    sender = Recorder()
    outcome = run(tmp_path, checked("web", NODE), sender=sender)
    assert [str(item["To"]) for item in sender.messages] == ["a@example.com"]
    assert any("x@evil.org" in warning for warning in outcome.warnings)


def test_mail_header_has_no_collected_text(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    evil = finding("App\u202e\nBcc: x@evil.org", "CVE-2026-0009", fix="2.0")
    run(tmp_path, checked("web\x1b]0;x\x07", evil), sender=sender)
    (message,) = sender.messages
    assert "web" not in str(message["Subject"]) and "App" not in str(message["Subject"])
    assert message["Bcc"] is None
    text = str(message.get_content())
    for char in ("\u202e", "\x1b", "\x07"):
        assert char not in text
    assert "Bcc: x@evil.org" not in text.splitlines()
    assert "kisa-secmatch.invalid" in str(message["Message-ID"])
    assert message["X-Kisa-Secmatch"] == config.MARKER


def test_days_change_is_noted(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), sender=sender)
    sender.subjects()
    run(tmp_path, checked("web", NODE, JAVA, days=30), sender=sender)
    (text,) = sender.bodies()
    assert "공지 기간이 90일에서 30일로 바뀌어" in text


def test_failure_is_sent_once_a_day(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    notify.notify_failure(tmp_path, "파일 3개를 읽지 못함", NOW, sender)
    assert sender.subjects() == ["[KISA-secmatch] 점검 실패"]
    notify.notify_failure(
        tmp_path, "파일 4개를 읽지 못함", NOW + timedelta(hours=2), sender
    )
    assert not sender.messages
    notify.notify_failure(tmp_path, "Grype가 실패", NOW + timedelta(hours=3), sender)
    assert sender.subjects() == ["[KISA-secmatch] 점검 실패"]
    notify.notify_failure(
        tmp_path, "Grype가 실패", NOW + timedelta(days=1, hours=3), sender
    )
    assert sender.subjects() == ["[KISA-secmatch] 점검 실패"]
    # 점검이 성공하면 실패 기록을 지워 다음 실패를 바로 알린다.
    run(
        tmp_path,
        checked("web", NODE),
        sender=sender,
        when=NOW + timedelta(days=1, hours=4),
    )
    sender.messages = []
    notify.notify_failure(
        tmp_path, "Grype가 실패", NOW + timedelta(days=1, hours=5), sender
    )
    assert sender.subjects() == ["[KISA-secmatch] 점검 실패"]


# 보낸 메일 파일


def test_outbox_files_are_mail_files(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com", "b@example.com")
    sender = FileSender(tmp_path, NOW)
    run(tmp_path, checked("web", NODE), sender=sender)  # type: ignore[arg-type]
    files = sorted((tmp_path / "outbox").glob("*.eml"))
    assert len(files) == 2
    raw = files[0].read_bytes()
    assert b"\r\r\n" not in raw and b"\r\n" in raw
    message = BytesParser(policy=default).parsebytes(raw)
    assert message["To"] in {"a@example.com", "b@example.com"}
    assert "Node.js" in str(message.get_body(("plain",)).get_content())  # type: ignore[union-attr]
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "outbox").stat().st_mode) == 0o700
        assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
    assert not list((tmp_path / "outbox").glob("*.tmp"))


def test_outbox_keeps_recent_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(outbox, "_KEEP", 3)
    setup_folder(tmp_path, "a@example.com")
    for day in range(5):
        when = NOW + timedelta(days=day)
        notify.send_notice(
            tmp_path, ["a@example.com"], "시험", "x", when, FileSender(tmp_path, when)
        )
    names = sorted(item.name for item in (tmp_path / "outbox").glob("*.eml"))
    assert len(names) == 3 and names[0].startswith("20261223")


def test_linked_outbox_is_refused(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    target = tmp_path / "elsewhere"
    target.mkdir()
    try:
        (tmp_path / "outbox").symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("링크를 만들 권한이 없음")
    failed = FileSender(tmp_path, NOW).send(
        [message.envelope(config.load(tmp_path), "a@example.com", "x", "y", NOW)]
    )
    assert "링크" in failed["a@example.com"]
    assert not list(target.iterdir())


# 명령줄


def test_main_help_points_to_notify(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "kisa-secmatch notify --help" in capsys.readouterr().out


def test_notify_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data = ["--data", str(tmp_path)]
    assert main(["notify", "list", *data]) == 5
    assert "notify setup" in capsys.readouterr().err
    assert main(["notify", "setup", "--from", "alert@example.com", *data]) == 0
    out = capsys.readouterr().out
    assert "notify schedule" in out
    assert main(["notify", "add", "a@example.com", *data]) == 0
    assert len(list((tmp_path / "outbox").glob("*.eml"))) == 1
    assert main(["notify", "add", "x@evil.org", *data]) == 5
    assert main(["notify", "test", *data]) == 0
    assert main(["notify", "list", *data]) == 0
    assert "a@example.com" in capsys.readouterr().out
    assert main(["notify", "remove", "a@example.com", *data]) == 0
    assert main(["notify", "test", *data]) == 5


def test_notify_without_recipient_stops_before_scan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    setup_folder(tmp_path)
    code = main(
        ["--inventory", str(WINDOWS), "--data", str(tmp_path), "--notify", "--no-open"]
    )
    assert code == 5
    assert "notify add" in capsys.readouterr().err
    assert not (tmp_path / "report.html").exists()


def test_busy_folder_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with DataLock(tmp_path):
        code = main(["--inventory", str(WINDOWS), "--data", str(tmp_path), "--no-open"])
        assert code == 6
        assert main(["notify", "list", "--data", str(tmp_path)]) == 6
    assert "같은 폴더" in capsys.readouterr().err


def test_failed_scan_is_notified(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    broken = tmp_path / "lists"
    broken.mkdir()
    for name in ("a.tsv", "b.tsv"):
        (broken / name).write_text("broken\n", encoding="utf-8")
    code = main(
        ["--inventory", str(broken), "--data", str(tmp_path), "--notify", "--no-open"]
    )
    assert code == 3
    (mail,) = (tmp_path / "outbox").glob("*.eml")
    parsed = BytesParser(policy=default).parsebytes(mail.read_bytes())
    assert parsed["Subject"] == "[KISA-secmatch] 점검 실패"


def test_scan_with_notify_sends_mail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup_folder(tmp_path, "a@example.com")

    def scan_all(fetcher: Any, loaded: Sequence[Any], **_: Any) -> list[Checked]:
        return [checked(item.inventory.host, NODE, source=item.name) for item in loaded]

    monkeypatch.setattr(cli, "scan_all", scan_all)
    arguments = [
        "--inventory",
        str(WINDOWS),
        "--data",
        str(tmp_path),
        "--notify",
        "--no-open",
    ]
    assert main(arguments) == 0
    assert len(list((tmp_path / "outbox").glob("*.eml"))) == 1
    assert main(arguments) == 0
    assert len(list((tmp_path / "outbox").glob("*.eml"))) == 1


def test_unexpected_error_is_notified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup_folder(tmp_path, "a@example.com")

    def broken(*_: Any, **__: Any) -> list[Checked]:
        raise RuntimeError("예상하지 못한 문제")

    monkeypatch.setattr(cli, "scan_all", broken)
    arguments = [
        "--inventory",
        str(WINDOWS),
        "--data",
        str(tmp_path),
        "--notify",
        "--no-open",
    ]
    with pytest.raises(RuntimeError):
        main(arguments)
    (mail,) = (tmp_path / "outbox").glob("*.eml")
    parsed = BytesParser(policy=default).parsebytes(mail.read_bytes())
    assert "RuntimeError" in str(parsed.get_body(("plain",)).get_content())  # type: ignore[union-attr]


def test_unsent_mail_gives_code_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup_folder(tmp_path, "a@example.com")

    def scan_all(fetcher: Any, loaded: Sequence[Any], **_: Any) -> list[Checked]:
        return [checked(item.inventory.host, NODE, source=item.name) for item in loaded]

    class Failing:
        def __init__(self, *_: Any) -> None:
            pass

        def send(self, messages: Sequence[EmailMessage]) -> dict[str, str]:
            return {str(item["To"]): "거부됨" for item in messages}

    monkeypatch.setattr(cli, "scan_all", scan_all)
    monkeypatch.setattr(cli, "make_sender", lambda *_: Failing())
    arguments = [
        "--inventory",
        str(WINDOWS),
        "--data",
        str(tmp_path),
        "--notify",
        "--no-open",
    ]
    assert main(arguments) == 5
    assert not (tmp_path / notify_changes.STATE).exists() or "a@example.com" not in (
        tmp_path / notify_changes.STATE
    ).read_text(encoding="utf-8")


# 구현 검토에서 찾은 경우


def test_lasting_problems_stay_in_every_mail(tmp_path: Path) -> None:
    # 새로 생긴 문제만 적으면, 같은 문제가 이어질 때 두 번째 메일부터 정상처럼 보인다.
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    kev = "실제 악용 목록 자료를 받지 못했습니다: https://x: ConnectError"
    broken = (Failed(Path("db.tsv"), "db.tsv", "알 수 없는 행"),)
    run(
        tmp_path,
        checked("web", NODE, shared=(kev,)),
        checked("old"),
        failed=broken,
        sender=sender,
    )
    (first,) = sender.bodies()
    assert "공통: 실제 악용 목록" in first and "읽지 못한 수집 결과 db.tsv" in first
    later = NOW + notify_changes.HEARTBEAT
    host = checked("web", NODE, shared=(kev,), collected=later.isoformat())
    run(tmp_path, host, failed=broken, sender=sender, when=later)
    (weekly,) = sender.bodies()
    # 첫 메일에도 있던 문제라 새로 생긴 표시가 없다.
    assert f"공통: {kev}\n" in weekly
    assert "읽지 못한 수집 결과 db.tsv: 알 수 없는 행" in weekly
    assert "이번에 점검하지 않은 서버 (수집 결과를 확인하세요): old" in weekly


def test_server_name_cannot_take_over_another(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    hosts = (
        checked("web", NODE, source="a.tsv"),
        checked("web", source="b.tsv"),
        checked("web (a.tsv)", source="c.tsv"),
    )
    view = notify_changes.current_view(list(hosts), [], NOW)
    assert len(view.hosts) == len(hosts)
    run(tmp_path, *hosts, sender=sender)
    (text,) = sender.bodies()
    assert "Node.js" in text.split("■ 서버별")[0]


def test_same_kind_of_error_with_other_details_is_not_new(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    first = "공지를 읽지 못했습니다: Oracle 권고 (HTTP 503)"
    run(tmp_path, checked("web", errors=(first,)), sender=sender)
    sender.messages = []
    other = "공지를 읽지 못했습니다: Apache 권고 (ConnectError)"
    run(
        tmp_path,
        checked("web", errors=(other,)),
        sender=sender,
        when=NOW + timedelta(days=1),
    )
    assert not sender.messages


def test_failure_is_sent_again_next_day_even_if_earlier(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    kst = timezone(timedelta(hours=9))
    today = datetime(2026, 12, 21, 9, 5, tzinfo=kst)
    notify.notify_failure(tmp_path, "Grype가 실패", today, sender)
    tomorrow = datetime(2026, 12, 22, 9, 1, tzinfo=kst)
    notify.notify_failure(tmp_path, "Grype가 실패", tomorrow, sender)
    assert len(sender.subjects()) == 2


def test_weekly_mail_allows_small_delay(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), sender=sender)
    sender.messages = []
    early = NOW + notify_changes.HEARTBEAT - timedelta(seconds=4)
    run(
        tmp_path,
        checked("web", NODE, collected=early.isoformat()),
        sender=sender,
        when=early,
    )
    assert len(sender.messages) == 1


@pytest.mark.parametrize(
    "change",
    [
        lambda snapshot: snapshot["hosts"]["web"]["items"].update(update=[["x"]]),
        lambda snapshot: snapshot.update(sent_at="2026-12-21T00:00:00"),
        lambda snapshot: snapshot["hosts"]["web"].update(last_seen=7),
    ],
)
def test_odd_state_is_treated_as_damaged(tmp_path: Path, change: Any) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    run(tmp_path, checked("web", NODE), sender=sender)
    path = tmp_path / notify_changes.STATE
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document["recipients"]["a@example.com"])
    path.write_text(json.dumps(document), encoding="utf-8")
    sender.messages = []
    run(tmp_path, checked("web", NODE), sender=sender)
    (text,) = sender.bodies()
    assert "이전 알림 기록을 읽지 못해" in text
    notify.notify_failure(tmp_path, "실패", NOW, sender)


def test_odd_characters_do_not_break_mail(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = FileSender(tmp_path, NOW)
    odd = finding("App\ud800\ue000", "CVE-2026-0009", fix="2.0")
    outcome = run(tmp_path, checked("web\ud800", odd), sender=sender)  # type: ignore[arg-type]
    assert outcome.sent == ["a@example.com"]


def test_long_incomplete_server_stops_keeping_items(tmp_path: Path) -> None:
    setup_folder(tmp_path, "a@example.com")
    sender = Recorder()
    note = ("지원이 끝난 배포판",)
    run(tmp_path, checked("web", NODE, JAVA, errors=note), sender=sender)
    for day in (8, 16):
        when = NOW + timedelta(days=day)
        run(
            tmp_path,
            checked("web", NODE, errors=note, collected=when.isoformat()),
            sender=sender,
            when=when,
        )
    texts = sender.bodies()
    assert "사라진 항목" not in texts[1]
    assert "■ 이번 결과에서 사라진 항목: web 1건" in texts[2]


def test_case_variant_add_still_sends_confirmation(tmp_path: Path) -> None:
    data = ["--data", str(tmp_path)]
    assert main(["notify", "setup", "--from", "alert@example.com", *data]) == 0
    assert main(["notify", "add", "Kim@example.com", *data]) == 0
    assert main(["notify", "add", "kim@EXAMPLE.com", *data]) == 0
    assert len(list((tmp_path / "outbox").glob("*.eml"))) == 2


def test_outbox_keeps_other_mail_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(outbox, "_KEEP", 1)
    setup_folder(tmp_path, "a@example.com", "b@example.com")
    (tmp_path / "outbox").mkdir()
    (tmp_path / "outbox" / "mine.eml").write_text("x", encoding="utf-8")
    notify.send_notice(
        tmp_path,
        ["a@example.com", "b@example.com"],
        "시험",
        "x",
        NOW,
        FileSender(tmp_path, NOW),
    )
    names = sorted(item.name for item in (tmp_path / "outbox").iterdir())
    assert "mine.eml" in names and len(names) == 3


def test_unsupported_lock_warns_and_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(_: int) -> None:
        raise OSError(errno.ENOLCK, "No locks available")

    monkeypatch.setattr(lock, "_lock", refuse)
    with DataLock(tmp_path) as held:
        assert "막지 못합니다" in held.warning


def test_busy_lock_reports_start_time(tmp_path: Path) -> None:
    with DataLock(tmp_path):
        with pytest.raises(BusyError) as caught:
            DataLock(tmp_path).__enter__()
    since = caught.value.since
    assert since is not None and datetime.now(UTC) - since < timedelta(minutes=5)


def test_stuck_run_is_notified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    setup_folder(tmp_path, "a@example.com")

    class Stuck:
        def __init__(self, _: Path) -> None:
            pass

        def __enter__(self) -> None:
            raise BusyError("사용 중", datetime.now(UTC) - timedelta(hours=7))

        def __exit__(self, *_: Any) -> None:
            pass

    monkeypatch.setattr(cli, "DataLock", Stuck)
    arguments = [
        "--inventory",
        str(WINDOWS),
        "--data",
        str(tmp_path),
        "--notify",
        "--no-open",
    ]
    assert main(arguments) == 6
    (mail,) = (tmp_path / "outbox").glob("*.eml")
    text = mail.read_bytes().decode("utf-8", "replace")
    assert (
        "점검 실패"
        in BytesParser(policy=default).parsebytes(mail.read_bytes())["Subject"]
    )
    assert text


def test_broken_failure_mail_keeps_original_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup_folder(tmp_path, "a@example.com")

    def broken(*_: Any) -> None:
        raise OSError("디스크가 가득 참")

    monkeypatch.setattr(cli, "notify_failure", broken)
    lists = tmp_path / "lists"
    lists.mkdir()
    for name in ("a.tsv", "b.tsv"):
        (lists / name).write_text("broken\n", encoding="utf-8")
    assert (
        main(
            [
                "--inventory",
                str(lists),
                "--data",
                str(tmp_path),
                "--notify",
                "--no-open",
            ]
        )
        == 3
    )


def test_others_cannot_change_settings(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("Linux에서만 확인함")
    setup_folder(tmp_path, "a@example.com")
    (tmp_path / config.CONFIG).chmod(0o666)
    with pytest.raises(config.NotifyError, match="다른 사용자"):
        config.load(tmp_path)


def test_schedule_uses_absolute_paths(tmp_path: Path) -> None:
    lines = "\n".join(command.schedule_lines(tmp_path))
    assert str(tmp_path) in lines and "--notify" in lines
    if os.name == "nt":
        assert "Register-ScheduledTask" in lines and "schtasks" not in lines
        assert "-StartWhenAvailable" in lines and "-Settings $settings" in lines
    else:
        assert "systemctl --user enable --now kisa-secmatch.timer" in lines
        # cron은 이 컴퓨터의 시간대로 한국 시각 09:00을 적는다(UTC면 0 0).
        nine = command.local_nine()
        cron = f"{nine.minute} {nine.hour} * * * "
        assert any(line.startswith(cron) for line in lines.splitlines())


# push 검사


def git(folder: Path, *arguments: str) -> str:
    found = subprocess.run(  # noqa: S603 - 고정된 명령
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments],  # noqa: S607
        cwd=folder,
        check=True,
        capture_output=True,
        text=True,
    )
    return found.stdout.strip()


def test_push_check_finds_file_removed_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if shutil.which("git") is None:
        pytest.skip("git이 없음")
    sys.path.insert(0, str(ROOT / "scripts"))
    import check_private  # noqa: PLC0415

    git(tmp_path, "init", "-q")
    (tmp_path / "a.txt").write_text("x", encoding="utf-8")
    git(tmp_path, "add", "a.txt")
    git(tmp_path, "commit", "-q", "-m", "a")
    start = git(tmp_path, "rev-parse", "HEAD")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "Notify.toml").write_text("x", encoding="utf-8")
    git(tmp_path, "add", "-f", "Notify.toml")
    git(tmp_path, "commit", "-q", "-m", "b")
    git(tmp_path, "rm", "-q", "Notify.toml")
    git(tmp_path, "commit", "-q", "-m", "c")
    (tmp_path / "renamed.txt").write_text(f"# {config.MARKER}\n", encoding="utf-8")
    git(tmp_path, "add", "renamed.txt")
    git(tmp_path, "commit", "-q", "-m", "d")
    end = git(tmp_path, "rev-parse", "HEAD")
    monkeypatch.setenv("PRE_COMMIT_FROM_REF", start)
    monkeypatch.setenv("PRE_COMMIT_TO_REF", end)
    found = [
        item
        for commit in check_private.commits(start, end)
        for item in check_private.problems(commit)
    ]
    assert len(found) == 2
    assert check_private.main() == 1
    monkeypatch.setenv("PRE_COMMIT_FROM_REF", end)
    assert check_private.main() == 0


def test_push_check_allows_only_clean_examples(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if shutil.which("git") is None:
        pytest.skip("git이 없음")
    sys.path.insert(0, str(ROOT / "scripts"))
    import check_private  # noqa: PLC0415

    git(tmp_path, "init", "-q")
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "shared" / "examples"
    folder.mkdir(parents=True)
    for name in ("notify.example.toml", "smtp.secret.example", "vms.example.txt"):
        shutil.copy(ROOT / "shared" / "examples" / name, folder / name)
    git(tmp_path, "add", "-f", "shared")
    git(tmp_path, "commit", "-q", "-m", "a")
    clean = git(tmp_path, "rev-parse", "HEAD")
    assert check_private.problems(clean) == []
    (folder / "smtp.secret.example").write_text("Real-pass-1\n", encoding="utf-8")
    git(tmp_path, "add", "-f", "shared")
    git(tmp_path, "commit", "-q", "-m", "b")
    leaked = git(tmp_path, "rev-parse", "HEAD")
    (problem,) = check_private.problems(leaked)
    assert "smtp.secret.example" in problem and "CHANGE-ME" in problem
    listed = folder / "vms.example.txt"
    listed.write_text(
        listed.read_text(encoding="utf-8").replace("192.0.2.11", "10.20.30.40"),
        encoding="utf-8",
    )
    git(tmp_path, "add", "-f", "shared")
    git(tmp_path, "commit", "-q", "-m", "c")
    (problem,) = check_private.problems(git(tmp_path, "rev-parse", "HEAD"))
    assert "vms.example.txt" in problem and "문서용" in problem
