"""관제 노드가 Windows든 Linux든 돌아가는지 보는 시험."""

import os
import re
import shlex
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from kisa_secmatch import grype, inventory, runlog
from kisa_secmatch.cli import main
from kisa_secmatch.inventory import InventoryError, collect, local_collector
from kisa_secmatch.lock import DataLock
from kisa_secmatch.notify import command

ROOT = Path(__file__).resolve().parents[2]
WINDOWS = ROOT / "shared/examples/windows.tsv"
CRON = re.compile(r"\d+ \d+ \* \* \* ")


# 이 컴퓨터 수집


@pytest.mark.parametrize(
    ("system", "expected"),
    [
        ("win32", "collector/windows/kisa-sec-collect.ps1"),
        ("linux", "collector/linux/kisa-sec-collect.sh"),
    ],
)
def test_collector_follows_operating_system(
    monkeypatch: pytest.MonkeyPatch, system: str, expected: str
) -> None:
    monkeypatch.setattr(inventory.sys, "platform", system)
    assert local_collector(ROOT) == ROOT / expected
    assert (ROOT / expected).is_file()


def test_unsupported_system_asks_for_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(inventory.sys, "platform", "darwin")
    with pytest.raises(InventoryError, match="--inventory"):
        local_collector(ROOT)


def test_shell_collector_runs_with_sh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[list[str]] = []

    class Done:
        returncode = 0
        stderr = b""

    def run(command: list[str], **_: object) -> Done:
        seen.append(command)
        return Done()

    monkeypatch.setattr(inventory.subprocess, "run", run)
    script = ROOT / "collector/linux/kisa-sec-collect.sh"
    collect(script, tmp_path / "out.tsv")
    assert seen == [["/bin/sh", str(script), str(tmp_path / "out.tsv")]]


def test_collector_failure_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Failed:
        returncode = 3
        stderr = "dpkg-query 실패\nCollection failed.".encode()

    monkeypatch.setattr(inventory.subprocess, "run", lambda *_, **__: Failed())
    with pytest.raises(InventoryError, match="(?s)코드 3.*Collection failed"):
        collect(ROOT / "collector/linux/kisa-sec-collect.sh", tmp_path / "out.tsv")


# Grype 배포 파일


@pytest.mark.parametrize(
    ("system", "machine", "expected"),
    [
        ("win32", "AMD64", "win32"),
        ("linux", "x86_64", "linux"),
        ("linux", "aarch64", "linux-arm64"),
        ("linux", "arm64", "linux-arm64"),
        ("linux", "riscv64", "linux-riscv64"),
        ("win32", "ARM64", "win32"),
    ],
)
def test_grype_build_follows_cpu(system: str, machine: str, expected: str) -> None:
    assert grype.platform_key(system, machine) == expected


def test_arm64_build_is_pinned() -> None:
    build = grype._BUILDS["linux-arm64"]
    assert build.archive.endswith("_linux_arm64.tar.gz")
    assert len(build.archive_sha256) == len(build.program_sha256) == 64


def test_unsupported_cpu_is_explained(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(grype.platform, "machine", lambda: "riscv64")
    with pytest.raises(grype.GrypeError, match="riscv64"):
        grype.Grype(tmp_path)


# 실행 기록


def test_run_log_keeps_output_and_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(RuntimeError), runlog.run_log(tmp_path, ["--notify"]) as log:
        print("화면에도 나옴")
        print("오류 출력", file=sys.stderr)
        log.note("기록에만")
        raise RuntimeError("예상하지 못한 문제")
    out = capsys.readouterr()
    assert "화면에도 나옴" in out.out and "기록에만" not in out.out
    (path,) = (tmp_path / runlog.LOGS).glob("*.log")
    text = path.read_text(encoding="utf-8")
    for expected in (
        "kisa-secmatch --notify",
        "화면에도 나옴",
        "오류 출력",
        "기록에만",
    ):
        assert expected in text
    assert "RuntimeError: 예상하지 못한 문제" in text
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0


def test_old_logs_are_removed(tmp_path: Path) -> None:
    logs = tmp_path / runlog.LOGS
    logs.mkdir()
    old, other = logs / "2026-01-01.log", logs / "notes.log"
    for item in (old, other):
        item.write_text("x", encoding="utf-8")
        stamp = (datetime.now(UTC) - runlog.KEEP - timedelta(days=1)).timestamp()
        os.utime(item, (stamp, stamp))
    with runlog.run_log(tmp_path, []):
        pass
    assert not old.exists() and other.exists()


def test_unwritable_log_does_not_stop_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / runlog.LOGS).write_text("폴더 자리에 파일", encoding="utf-8")
    with runlog.run_log(tmp_path, []) as log:
        print("계속 돎")
        log.note("버려짐")
    out = capsys.readouterr()
    assert "계속 돎" in out.out and "실행 기록을 남기지 못함" in out.err


def test_scan_writes_run_log(tmp_path: Path) -> None:
    code = main(["--inventory", str(tmp_path / "missing.tsv"), "--data", str(tmp_path)])
    assert code == 3
    (path,) = (tmp_path / runlog.LOGS).glob("*.log")
    text = path.read_text(encoding="utf-8")
    assert "missing.tsv" in text and "종료 코드 3" in text


def test_log_reaches_disk_at_once(tmp_path: Path) -> None:
    # 멈추거나 강제로 끝나도 그때까지의 출력은 남아야 한다.
    with runlog.run_log(tmp_path, []) as log:
        print("진행 중")
        assert "진행 중" in log.path.read_text(encoding="utf-8")


def test_log_write_failure_does_not_stop_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    class Full:
        def write(self, _: str) -> int:
            raise OSError(28, "No space left on device")

        def flush(self) -> None:
            raise OSError(28, "No space left on device")

        def close(self) -> None:
            raise OSError(28, "No space left on device")

    def full(_: Path) -> Full:
        return Full()

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(runlog, "_open", full)
        with runlog.run_log(tmp_path, []):
            print("하나")
            print("둘")
    out = capsys.readouterr()
    assert "하나" in out.out and "둘" in out.out
    assert out.err.count("실행 기록을 더 남기지 못함") == 1


def test_log_header_carries_private_marker(tmp_path: Path) -> None:
    from kisa_secmatch.notify.config import MARKER

    with runlog.run_log(tmp_path, []) as log:
        pass
    assert MARKER in log.path.read_text(encoding="utf-8")


posix = pytest.mark.skipif(os.name != "posix", reason="Linux에서만 확인함")


@posix
def test_linked_log_folder_is_not_used(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    old = elsewhere / "2020-01-01.log"
    old.write_text("x", encoding="utf-8")
    os.utime(old, (0, 0))
    data = tmp_path / "data"
    data.mkdir()
    (data / runlog.LOGS).symlink_to(elsewhere)
    with runlog.run_log(data, []):
        print("x")
    assert old.exists()
    assert [item.name for item in elsewhere.iterdir()] == [old.name]


@posix
def test_linked_or_pipe_log_file_is_not_used(tmp_path: Path) -> None:
    logs = tmp_path / runlog.LOGS
    logs.mkdir(mode=0o700)
    today = datetime.now(runlog._KST).date().isoformat()
    target = tmp_path / "target"
    target.write_text("", encoding="utf-8")
    (logs / f"{today}.log").symlink_to(target)
    with runlog.run_log(tmp_path, []):
        print("비밀")
    assert target.read_text(encoding="utf-8") == ""
    (logs / f"{today}.log").unlink()
    os.mkfifo(logs / f"{today}.log")
    with runlog.run_log(tmp_path, []):  # 멈추지 않아야 한다.
        print("x")


@posix
def test_shared_log_folder_is_made_private(tmp_path: Path) -> None:
    logs = tmp_path / runlog.LOGS
    logs.mkdir()
    logs.chmod(0o777)
    with runlog.run_log(tmp_path, []) as log:
        pass
    assert logs.stat().st_mode & 0o777 == 0o700
    assert log.path.stat().st_mode & 0o777 == 0o600


@posix
def test_new_data_and_report_are_private(tmp_path: Path) -> None:
    data = tmp_path / "data"
    main(["--inventory", str(WINDOWS), "--data", str(data), "--no-open"])
    assert data.stat().st_mode & 0o777 == 0o700
    assert (data / "report.html").stat().st_mode & 0o777 == 0o600


def test_busy_run_is_logged(tmp_path: Path) -> None:
    with DataLock(tmp_path):
        code = main(["--inventory", str(WINDOWS), "--data", str(tmp_path)])
    assert code == 6
    (path,) = (tmp_path / runlog.LOGS).glob("*.log")
    text = path.read_text(encoding="utf-8")
    assert "다른 점검이 같은 폴더를 쓰고 있습니다" in text and "종료 코드 6" in text


# 정기 실행 안내


def test_linux_schedule_catches_up_missed_runs(tmp_path: Path) -> None:
    lines = "\n".join(command.schedule_lines(tmp_path, "/srv/50%/servers", "linux"))
    assert "Persistent=true" in lines
    # 클라우드 이미지는 시간대가 UTC라 시간대를 적지 않으면 한국 시각 18:00에 돈다.
    assert "OnCalendar=*-*-* 09:00:00 Asia/Seoul" in lines or not (
        command.korean_zone_known()
    )
    assert "systemctl --user enable --now kisa-secmatch.timer" in lines
    assert "loginctl enable-linger" in lines
    # systemd는 %를 %%로, cron은 \\%로 적어야 한다.
    service = next(line for line in lines.splitlines() if line.startswith("ExecStart="))
    assert "/srv/50%%/servers" in service
    cron = next(line for line in lines.splitlines() if CRON.match(line))
    assert "/srv/50\\%/servers" in cron


def test_windows_schedule_catches_up_missed_runs(tmp_path: Path) -> None:
    lines = "\n".join(command.schedule_lines(tmp_path, "C:\\kisa\\servers", "win32"))
    assert "-StartWhenAvailable" in lines and "Register-ScheduledTask" in lines
    assert "$trigger.StartBoundary = '2026-01-01T00:00:00Z'" in lines


@pytest.mark.parametrize(
    ("zone", "expected"),
    [(UTC, "0 0 * * * "), (timezone(timedelta(hours=9)), "0 9 * * * ")],
)
def test_cron_runs_at_nine_korean_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, zone: timezone, expected: str
) -> None:
    monkeypatch.setattr(
        command,
        "local_nine",
        lambda: datetime(2026, 12, 22, 0, tzinfo=UTC).astimezone(zone),
    )
    lines = command.schedule_lines(tmp_path, "/srv/servers", "linux")
    assert any(line.startswith(expected) for line in lines)


def test_timer_without_zone_data_uses_local_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 시간대 자료가 없으면 systemd가 Asia/Seoul을 읽지 못해 타이머가 돌지 않는다.
    monkeypatch.setattr(command, "korean_zone_known", lambda: False)
    monkeypatch.setattr(
        command, "local_nine", lambda: datetime(2026, 12, 22, 0, tzinfo=UTC)
    )
    lines = "\n".join(command.schedule_lines(tmp_path, "/srv/servers", "linux"))
    assert "OnCalendar=*-*-* 00:00:00\n" in lines and "Asia/Seoul\n" not in lines
    assert "tzdata" in lines
    assert "systemctl --user list-timers kisa-secmatch.timer" in lines


def test_schedule_can_check_uploads(tmp_path: Path) -> None:
    lines = "\n".join(command.schedule_lines(tmp_path, "", "linux", "/srv/kisa-upload"))
    assert "--uploads /srv/kisa-upload" in lines and "--inventory" not in lines


def test_schedule_command_does_not_touch_data(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = tmp_path / "not-yet"
    servers = tmp_path / "servers"
    arguments = ["notify", "schedule", "--for", "linux", "--inventory", str(servers)]
    assert main([*arguments, "--data", str(data)]) == 0
    assert not data.exists()
    assert str(servers.resolve()) in capsys.readouterr().out


def test_unusable_data_folder_is_explained(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    data = blocker / "data"
    assert main(["--inventory", str(WINDOWS), "--data", str(data)]) == 1
    assert main(["notify", "list", "--data", str(data)]) == 1
    error = capsys.readouterr().err
    assert error.count("data 폴더를 쓸 수 없습니다") == 2
    assert "Traceback" not in error


STRANGE = '/srv/a b/it\'s "q" $(id) `id` 50% \\x'


def test_cron_line_keeps_paths_as_given(tmp_path: Path) -> None:
    lines = command.schedule_lines(tmp_path, STRANGE, "linux")
    cron = next(line for line in lines if CRON.match(line))
    # cron은 \%의 \를 지우고 셸에 넘긴다.
    words = shlex.split(CRON.sub("", cron).replace("\\%", "%"))
    assert words[words.index("--inventory") + 1] == STRANGE


def test_systemd_line_escapes_special_characters() -> None:
    assert command._systemd_word('a"b$c\\d%e f') == '"a\\"b$$c\\\\d%%e f"'


def test_windows_line_keeps_paths_as_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(command.shutil, "which", lambda _: "C:\\it's\\uv.exe")
    lines = "\n".join(command.schedule_lines(tmp_path, "D:\\", "win32"))
    assert "-Execute 'C:\\it''s\\uv.exe'" in lines
    argument = lines.split("-Argument '", 1)[1].split("'\n", 1)[0]
    # "D:\\"로 적으면 Windows는 \\"를 따옴표 글자로 읽어 뒤의 인자까지 붙인다.
    assert "--inventory D:\\ " in argument


def test_newline_in_path_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = "x\ny"
    with pytest.raises(ValueError, match="줄바꿈"):
        command.schedule_lines(tmp_path, folder, "linux")
    code = main(["notify", "schedule", "--inventory", str(tmp_path / folder)])
    assert code == 1 and "줄바꿈" in capsys.readouterr().err


def test_setup_points_to_schedule_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = ["--data", str(tmp_path)]
    assert main(["notify", "setup", "--from", "alert@example.com", *data]) == 0
    out = capsys.readouterr().out
    # 앞에 공백을 붙여 보여 주면 붙여 넣었을 때 EOF 줄이 끝을 알리지 못한다.
    assert "notify schedule" in out
    assert "EOF" not in out and "Register-ScheduledTask" not in out
