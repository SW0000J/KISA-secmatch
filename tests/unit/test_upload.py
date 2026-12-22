"""VM이 관제 노드에 올린 결과를 읽고, 업로드 계정 스크립트를 만드는 부분의 시험."""

import base64
import os
import shutil
import struct
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kisa_secmatch import cli
from kisa_secmatch.batch import Checked, Failed, Loaded
from kisa_secmatch.cli import main
from kisa_secmatch.inventory import parse_inventory
from kisa_secmatch.models import Coverage
from kisa_secmatch.notify import changes as notify_changes
from kisa_secmatch.notify import config, deliver
from kisa_secmatch.scan import Result
from kisa_secmatch.upload import (
    FILE,
    MAX_SIZE,
    Machine,
    Upload,
    UploadError,
    check_address,
    check_key,
    check_name,
    find_uploads,
    linux,
    load,
    notes,
    parse_list,
    windows,
)

ROOT = Path(__file__).resolve().parents[2]
UBUNTU = ROOT / "shared/examples/ubuntu.tsv"
WINDOWS = ROOT / "shared/examples/windows.tsv"
NOW = datetime(2026, 12, 22, tzinfo=UTC)
# Windows에서 받은 저장소는 예시 파일이 CRLF일 수 있다. VM은 LF로 보낸다.
BODY = UBUNTU.read_text(encoding="utf-8").encode()


def make_key(seed: int, kind: str = "ssh-ed25519", size: int = 32) -> str:
    """ed25519 공개키 모양의 값을 만든다."""
    name = kind.encode()
    blob = struct.pack(">I", len(name)) + name + struct.pack(">I", size)
    blob += bytes([seed]) * size
    return f"ssh-ed25519 {base64.b64encode(blob).decode()}"


KEY = make_key(1)


# 이름, 주소, 공개키 검사


@pytest.mark.parametrize("name", ["web01", "a", "db-1", "abcdefghijklmno"])
def test_good_vm_names(name: str) -> None:
    assert check_name(name) == name


@pytest.mark.parametrize(
    "name", ["Web01", "1web", "web_01", "abcdefghijklmnop", "", "read", "upload", "a b"]
)
def test_bad_vm_names_are_refused(name: str) -> None:
    with pytest.raises(UploadError):
        check_name(name)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("10.1.2.3", "10.1.2.3"),
        ("10.1.2.0/24", "10.1.2.0/24"),
        ("2001:DB8::1", "2001:db8::1"),
        ("10.1.0.0/16", "10.1.0.0/16"),
        ("10.1.2.3/32", "10.1.2.3"),
    ],
)
def test_addresses_are_normalized(text: str, expected: str) -> None:
    assert check_address(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "web01",
        "0.0.0.0",  # noqa: S104
        "0.0.0.0/0",
        "0.0.0.0/1",
        "10.0.0.0/8",
        "2001:db8::/32",
        "10.1.2.3/24",
        '10.1.2.3" x',
        "::",
        # scope id에는 아무 글자나 올 수 있어 from=""과 스크립트에 끼어든다.
        "fe80::1%,*",
        "fe80::2%'$(calc)'",
        "fe80::1%eth0",
    ],
)
def test_bad_addresses_are_refused(text: str) -> None:
    with pytest.raises(UploadError):
        check_address(text)


def test_key_comment_is_dropped() -> None:
    assert check_key(f'{KEY} "quoted" comment') == KEY


@pytest.mark.parametrize(
    "text",
    [
        f"restrict {KEY}",
        KEY.replace("ssh-ed25519", "ssh-rsa"),
        make_key(1, kind="ssh-rsa"),
        make_key(1, size=31),
        "ssh-ed25519 not*base64",
        "ssh-ed25519",
    ],
)
def test_bad_keys_are_refused(text: str) -> None:
    with pytest.raises(UploadError):
        check_key(text)


def test_list_skips_comments_and_reads_lines() -> None:
    text = f"# VM 목록\n\nweb01 10.1.2.3 {KEY} kisa-secmatch web01\ndb01 10.1.2.4 {make_key(2)}\n"
    assert parse_list(text) == [
        Machine("web01", "10.1.2.3", KEY),
        Machine("db01", "10.1.2.4", make_key(2)),
    ]


def test_example_list_is_valid() -> None:
    example = ROOT / "shared/examples/vms.example.txt"
    names = [
        machine.name for machine in parse_list(example.read_text(encoding="utf-8"))
    ]
    assert names == ["web01", "db01", "lab01"]


def test_list_with_any_problem_registers_nothing() -> None:
    text = "\n".join(
        [
            f"web01 10.1.2.3 {KEY}",
            f"web01 10.1.2.5 {make_key(3)}",
            f"db01 10.1.2.4 {KEY}",
            f"bad_name 10.1.2.6 {make_key(4)}",
            f"nat01 - {make_key(5)}",
            "short 10.1.2.7",
        ]
    )
    with pytest.raises(UploadError) as error:
        parse_list(text)
    message = str(error.value)
    assert "이름이 겹칩니다: web01" in message
    assert "공개키가 겹칩니다" in message
    assert "4번째 줄" in message and "5번째 줄" in message and "6번째 줄" in message


# 관제 노드 스크립트


MACHINES = [
    Machine("web01", "10.1.2.3", KEY),
    Machine("lab", "10.9.0.0/16", make_key(2)),
]


def test_linux_scripts_quote_values_and_check_sshd() -> None:
    added = linux.add_script(MACHINES)
    assert f"add web01 10.1.2.3 '{KEY}' 10.1.2.3" in added
    # 대역이면 sshd 설정을 확인할 주소 하나를 쓴다.
    assert "add lab 10.9.0.0/16 " in added and " 10.9.0.1\n" in added
    assert "chrootdirectory $BASE/%u" in added
    server = linux.server_script("it's")
    assert "OPERATOR='it'\"'\"'s'" in server
    assert "ForceCommand internal-sftp -d /in -u 0027 -p " + linux.REQUESTS in server
    assert "sshd -t" in server.replace('"$SSHD"', "sshd")
    removed = linux.remove_script(["web01"])
    assert "remove web01" in removed and "$BASE/removed" in removed


def test_linux_key_is_written_after_sshd_check_and_others_are_kept() -> None:
    added = linux.add_script(MACHINES)
    # 확인에 실패하면 공개키가 없어 로그인할 수 없다.
    assert added.index('effective=$("$SSHD" -T -C') < added.index('mv -f "$temporary"')
    assert 'ours "$user"' in added and "grep -q '^kisa-secmatch upload '" in added
    assert 'ours "$user"' in linux.remove_script(["web01"])


def test_generated_scripts_carry_private_marker() -> None:
    scripts = [linux.server_script("checker"), linux.add_script(MACHINES)]
    for script in [*scripts, *windows_scripts()]:
        assert config.MARKER in script


def test_linux_scripts_parse_in_sh(tmp_path: Path) -> None:
    sh = shutil.which("sh")
    if sh is None or sys.platform == "win32":
        pytest.skip("Linux에서만 확인함")
    for number, script in enumerate(
        [
            linux.server_script("checker"),
            linux.add_script(MACHINES),
            linux.remove_script(["web01"]),
        ]
    ):
        path = tmp_path / f"{number}.sh"
        path.write_text(script, encoding="utf-8")
        assert subprocess.run([sh, "-n", str(path)], check=False).returncode == 0  # noqa: S603


def windows_scripts() -> list[str]:
    return [
        windows.server_script("PC\\kim"),
        windows.add_script(MACHINES, "PC\\kim"),
        windows.remove_script(["web01"]),
    ]


def test_windows_scripts_are_ascii_and_use_sids() -> None:
    for script in windows_scripts():
        script.encode("ascii")
    added = windows_scripts()[1]
    assert f"Add-Machine 'web01' '10.1.2.3' '{KEY}'" in added
    assert "$OperatorSid = Get-Sid 'PC\\kim'" in added
    assert "S-1-5-32-544" in added and "Administrators:" not in added
    assert "Assert-Ours $account" in added
    assert "Invoke-Program $Sshd" in windows_scripts()[0]
    assert windows._quote("it's") == "'it''s'"
    assert "ChrootDirectory C:/ProgramData/kisa-upload/%u" in windows_scripts()[0]


def test_windows_scripts_parse_in_powershell(tmp_path: Path) -> None:
    powershell = shutil.which("powershell")
    if powershell is None:
        pytest.skip("Windows에서만 확인함")
    for number, script in enumerate(windows_scripts()):
        path = tmp_path / f"{number}.ps1"
        path.write_text(script, encoding="utf-8-sig")
        check = (
            "$errors = $null; [void][Management.Automation.Language.Parser]::ParseFile("
            f"'{path}', [ref]$null, [ref]$errors); if ($errors) {{ $errors; exit 1 }}"
        )
        result = subprocess.run(  # noqa: S603
            [powershell, "-NoProfile", "-NonInteractive", "-Command", check],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr


# 명령


def test_add_command_prints_script(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    listed = tmp_path / "vms.txt"
    listed.write_text("\ufeff" + f"web01 10.1.2.3 {KEY}\n", encoding="utf-8")
    code = main(["upload", "add", "--for", "linux", "--list", str(listed)])
    assert code == 0
    assert f"add web01 10.1.2.3 '{KEY}' 10.1.2.3" in capsys.readouterr().out


def test_add_command_saves_windows_script_with_bom(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "add.ps1"
    arguments = ["upload", "add", "web01", "--key", KEY, "--from", "10.1.2.3"]
    arguments += ["--for", "windows", "--operator", "PC\\kim", "-o", str(out)]
    assert main(arguments) == 0
    data = out.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf") and b"\r\n" in data
    assert "ExecutionPolicy Bypass" in capsys.readouterr().err


def test_other_system_needs_operator(capsys: pytest.CaptureFixture[str]) -> None:
    other = "linux" if sys.platform == "win32" else "windows"
    assert main(["upload", "server", "--for", other]) == 1
    assert "--operator" in capsys.readouterr().err


def test_bad_list_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    listed = tmp_path / "vms.txt"
    listed.write_text(f"web01 10.1.2.3 restrict,command=x {KEY}\n", encoding="utf-8")
    assert main(["upload", "add", "--for", "linux", "--list", str(listed)]) == 1
    assert "1번째 줄" in capsys.readouterr().err


def test_hostkey_prints_setup_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_file = tmp_path / "host.pub"
    key_file.write_text(f"{KEY} root@control\n", encoding="ascii")
    arguments = ["upload", "hostkey", "--host", "10.0.0.5", "--port", "2222"]
    assert main([*arguments, "--key-file", str(key_file)]) == 0
    out = capsys.readouterr().out
    assert f"sh kisa-sec-send.sh --setup 10.0.0.5 --port 2222 --host-key '{KEY}'" in out
    assert f"-Setup -Server 10.0.0.5 -Port 2222 -HostKey '{KEY}'" in out
    assert "root@control" not in out


def test_hostkey_refuses_name_and_network(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_file = tmp_path / "host.pub"
    key_file.write_text(KEY, encoding="ascii")
    for host in ("control.example", "10.0.0.0/24"):
        code = main(["upload", "hostkey", "--host", host, "--key-file", str(key_file)])
        assert code == 1
    assert "IP" in capsys.readouterr().err


# 올라온 결과 읽기


def upload(
    base: Path, name: str, body: bytes | None, *, age: timedelta = timedelta()
) -> Path:
    inbox = base / f"kisa-{name}" / "in"
    inbox.mkdir(parents=True)
    path = inbox / FILE
    if body is not None:
        path.write_bytes(body)
        when = (NOW - age).timestamp()
        os.utime(path, (when, when))
    return path


def age_folder(base: Path, name: str, age: timedelta) -> None:
    when = (NOW - age).timestamp()
    os.utime(base / f"kisa-{name}", (when, when))


def test_uploads_are_read_with_vm_names(tmp_path: Path) -> None:
    body = BODY
    upload(tmp_path, "web01", body)
    upload(tmp_path, "old01", body, age=timedelta(days=4))
    junk = upload(tmp_path, "junk01", body)
    (junk.parent / "evil.sh").write_text("x", encoding="utf-8")
    (junk.parent / f"{FILE}.part").write_text("half", encoding="utf-8")
    upload(tmp_path, "none01", None)
    age_folder(tmp_path, "none01", timedelta(days=2))
    upload(tmp_path, "new01", None)
    age_folder(tmp_path, "new01", timedelta(hours=1))
    upload(tmp_path, "big01", b"x" * (MAX_SIZE + 1))
    upload(tmp_path, "bad01", b"not an inventory\n")
    # 이름 규칙에 맞지 않거나 kisa-로 시작하지 않는 폴더는 보지 않는다.
    for other in ("kisa-Bad", "kisa-read", "removed", "notes"):
        (tmp_path / other / "in").mkdir(parents=True)
    loaded, failed, pending = load(tmp_path, NOW)

    assert [item.server for item in loaded] == ["junk01", "old01", "web01"]
    web = loaded[2]
    assert web.name == "kisa-web01/in" and web.notes == ()
    assert web.inventory.host == "example-ubuntu"
    old = loaded[1].notes
    assert len(old) == 1 and old[0].startswith("3일 넘게 새 결과가 올라오지 않음")
    junk_notes = loaded[0].notes
    assert len(junk_notes) == 1 and "예상하지 않은 파일 1개" in junk_notes[0]
    reasons = {item.name: item.reason for item in failed}
    assert reasons["none01"] == "결과가 올라오지 않음"
    assert "너무 큼" in reasons["big01"]
    assert reasons["bad01"].startswith("형식 오류")
    assert set(reasons) == {"none01", "big01", "bad01"}
    assert [item.name for item in pending] == ["new01"]


def test_odd_file_names_do_not_stop_the_check() -> None:
    # Linux는 UTF-8이 아닌 이름을 짝 없는 서로게이트로 돌려준다.
    odd = ("bad\udcffname\u202e.sh",)
    found = Upload("web01", Path("x"), "ok", "", NOW, 1, "", odd)
    (note,) = notes(found, NOW)
    note.encode("utf-8")
    assert "bad\ufffdname?.sh" in note


def test_missing_upload_folder_is_error(tmp_path: Path) -> None:
    with pytest.raises(UploadError, match="업로드 폴더"):
        find_uploads(tmp_path / "missing", NOW)


def test_linked_upload_is_not_read(tmp_path: Path) -> None:
    secret = tmp_path / "secret.tsv"
    secret.write_bytes(BODY)
    inbox = tmp_path / "base" / "kisa-web01" / "in"
    inbox.mkdir(parents=True)
    try:
        (inbox / FILE).symlink_to(secret)
    except OSError:
        pytest.skip("링크를 만들 권한이 없음")
    (found,) = find_uploads(tmp_path / "base", NOW)
    assert found.status == "broken" and found.text == ""


def test_unreadable_upload_is_reported(tmp_path: Path) -> None:
    if sys.platform == "win32" or os.geteuid() == 0:
        pytest.skip("Linux 일반 계정에서만 확인함")
    path = upload(tmp_path, "web01", BODY)
    path.parent.chmod(0o300)
    try:
        (found,) = find_uploads(tmp_path, NOW)
    finally:
        path.parent.chmod(0o700)
    assert found.status == "denied" and "kisa-read" in found.reason


def test_scan_reads_uploads_with_inventory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    base = tmp_path / "uploads"
    upload(base, "web01", BODY, age=timedelta(days=5))
    upload(base, "none01", None)
    age_folder(base, "none01", timedelta(days=2))

    def scan_all(fetcher: Any, loaded: Sequence[Loaded], **_: Any) -> list[Checked]:
        return [
            Checked(item.name, result(item.inventory.host), item.server, item.notes)
            for item in loaded
        ]

    monkeypatch.setattr(cli, "_prepare_grype", lambda *_, **__: FakeSession())
    monkeypatch.setattr(cli, "scan_all", scan_all)
    data = tmp_path / "data"
    arguments = ["--uploads", str(base), "--inventory", str(WINDOWS)]
    code = main([*arguments, "--data", str(data), "--no-open"])
    page = (data / "report.html").read_text(encoding="utf-8")
    assert code == 3
    assert ">web01</a>" in page and "컴퓨터 이름 example-ubuntu" in page
    assert "none01: 결과가 올라오지 않음" in page
    assert "3일 넘게 새 결과가 올라오지 않음" in page


class FakeSession:
    def close(self) -> bool:
        return True


def result(host: str) -> Result:
    base = parse_inventory(WINDOWS.read_text(encoding="utf-8"))
    inventory = replace(base, host=host, collected_at="2026-12-21T00:00:00Z")
    return Result(inventory, [], Coverage(), [], 3, 2, 90)


def test_upload_list_shows_each_vm(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    upload(tmp_path, "web01", BODY)
    upload(tmp_path, "none01", None)
    age_folder(tmp_path, "none01", timedelta(days=30))
    code = main(["upload", "list", "--uploads", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 3
    assert "web01" in out and "example-ubuntu" in out
    assert "none01" in out and "결과가 올라오지 않음" in out


# 알림


def test_upload_notes_and_renamed_computer_are_sent(tmp_path: Path) -> None:
    def item(computer: str, *notes: str) -> Checked:
        return Checked("kisa-web01/in", result(computer), "web01", notes)

    first = notify_changes.current_view([item("pc-a")], [], NOW)
    snapshot = notify_changes.remember(None, first, NOW)
    later = NOW + timedelta(days=1)
    stale = "3일 넘게 새 결과가 올라오지 않음: 마지막 업로드 2026-12-18 08:00"
    second = notify_changes.current_view([item("pc-b", stale)], [], later)
    changes = notify_changes.compare(snapshot, second, later)
    assert changes.renamed == [("web01", "pc-a", "pc-b")]
    assert changes.new_notes == {"web01": [stale]}
    assert changes.should_send
    # 날짜만 바뀐 같은 알림은 새것이 아니다.
    snapshot = notify_changes.remember(snapshot, second, later)
    again = stale.replace("18", "17")
    third = notify_changes.current_view([item("pc-b", again)], [], later)
    assert notify_changes.compare(snapshot, third, later).new_notes == {}


def test_mail_shows_upload_problems_and_renamed_computer(tmp_path: Path) -> None:
    def item(computer: str, *notes: str) -> Checked:
        return Checked("kisa-web01/in", result(computer), "web01", notes)

    setup = ["notify", "setup", "--from", "alert@example.com", "--data", str(tmp_path)]
    assert main(setup) == 0
    config.add(tmp_path, "kim@example.com")
    sender = Recorder()
    extra = "업로드 폴더에 예상하지 않은 파일 1개: evil.sh"
    deliver(tmp_path, [item("pc-a")], [], NOW, tmp_path / "r.html", sender)
    sender.messages.clear()
    later = NOW + timedelta(days=1)
    deliver(tmp_path, [item("pc-b", extra)], [], later, tmp_path / "r.html", sender)
    (message,) = sender.messages
    text = str(message.get_content())
    assert (
        "■ 업로드 상황\n  web01: 업로드 폴더에 예상하지 않은 파일 1개: evil.sh (새로)"
        in text
    )
    assert (
        "컴퓨터 이름이 바뀐 서버 (업로드 키를 다른 컴퓨터에 옮겼는지 확인하세요): web01 (pc-a → pc-b)"
        in text
    )
    assert str(message["Subject"]) == "[KISA-secmatch] 업로드한 컴퓨터의 이름이 바뀜"
    # 메일 제목에는 VM이 정한 글자를 넣지 않는다.
    assert "evil" not in str(message["Subject"]) and "pc-" not in str(
        message["Subject"]
    )


class Recorder:
    def __init__(self) -> None:
        self.messages: list[Any] = []

    def send(self, messages: Sequence[Any]) -> dict[str, str]:
        self.messages += messages
        return {}


def test_old_state_without_upload_fields_still_loads(tmp_path: Path) -> None:
    view = notify_changes.current_view(
        [Checked("a.tsv", result("web"))], [Failed(Path("x"), "x", "y")], NOW
    )
    snapshot = notify_changes.remember(None, view, NOW)
    for record in snapshot["hosts"].values():
        del record["notes"], record["computer"]
    state = notify_changes.State({"a@example.com": snapshot})
    notify_changes.save_state(tmp_path, state)
    loaded = notify_changes.load_state(tmp_path)
    assert not loaded.damaged
    changes = notify_changes.compare(loaded.recipients["a@example.com"], view, NOW)
    assert changes.renamed == [] and changes.new_notes == {}
