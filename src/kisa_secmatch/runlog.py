"""실행할 때마다 화면 출력을 data/logs에 남긴다.

작업 스케줄러, systemd 타이머, cron으로 돌면 화면 출력이 남지 않는다. 메일 서버에
보내지 못했을 때처럼 메일로 알릴 수 없는 문제는 이 기록으로만 알 수 있다.
기록을 남기지 못해도 점검은 계속한다.
"""

import io
import os
import re
import stat
import sys
import traceback
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import TextIO

from kisa_secmatch import __version__
from kisa_secmatch.marker import MARKER

LOGS = "logs"
KEEP = timedelta(days=30)
_KST = timezone(timedelta(hours=9), "KST")
_NAME = re.compile(r"\d{4}-\d{2}-\d{2}\.log")


class RunLog:
    """기록 파일. 쓰다가 실패하면 화면에 한 번 알리고 그 뒤로는 쓰지 않는다."""

    def __init__(self, path: Path, file: TextIO | None, screen: TextIO) -> None:
        """``path``의 ``file``에 쓴다. ``file``이 없으면 아무것도 남기지 않는다."""
        self.path = path
        self._file = file
        self._screen = screen

    def note(self, text: str) -> None:
        """기록에만 한 줄 남긴다."""
        self.write(f"{text}\n")

    def write(self, text: str) -> None:
        """기록에 쓴다. 멈추거나 강제로 끝나도 남도록 바로 디스크로 보낸다."""
        if self._file is None:
            return
        try:
            self._file.write(text)
            self._file.flush()
        except OSError as error:
            # 디스크가 가득 차거나 네트워크 드라이브가 끊겨도 점검은 계속한다.
            self._file = None
            self._screen.write(
                f"주의: 실행 기록을 더 남기지 못함: {self.path} ({error.strerror})\n"
            )


class _Tee(io.TextIOBase):
    """화면과 기록 파일에 함께 쓴다."""

    def __init__(self, screen: TextIO, log: RunLog) -> None:
        self._screen = screen
        self._log = log

    def write(self, text: str) -> int:
        self._screen.write(text)
        self._log.write(text)
        return len(text)

    def flush(self) -> None:
        self._screen.flush()


@contextmanager
def run_log(folder: Path, arguments: Sequence[str]) -> Iterator[RunLog]:
    """``with`` 안의 화면 출력을 오늘 날짜의 기록 파일에도 쓴다.

    예상하지 못한 오류는 상세 내용을 기록에 남긴 뒤 그대로 다시 낸다.
    """
    now = datetime.now(UTC)
    logs = folder / LOGS
    path = logs / f"{now.astimezone(_KST).date().isoformat()}.log"
    screen, errors = sys.stdout, sys.stderr
    file: TextIO | None = None
    try:
        _make_folder(logs)
        _prune(logs, now)
        file = _open(path)
    except OSError as error:
        reason = error.strerror or str(error)
        print(f"주의: 실행 기록을 남기지 못함: {path} ({reason})", file=sys.stderr)
    log = RunLog(path, file, errors)
    # 실수로 저장소에 넣어도 pre-commit의 표식 검사가 막는다.
    stamp = now.astimezone(_KST).isoformat(timespec="seconds")
    log.write(
        f"\n=== {stamp} kisa-secmatch {__version__} {' '.join(arguments)} ({MARKER})\n"
    )
    sys.stdout = _Tee(screen, log)
    sys.stderr = _Tee(errors, log)
    try:
        yield log
    except BaseException:
        log.write(traceback.format_exc())
        raise
    finally:
        sys.stdout, sys.stderr = screen, errors
        if file is not None:
            try:
                file.close()
            except OSError:
                pass  # 쓰지 못한 것은 이미 화면에 알렸다.


def _make_folder(logs: Path) -> None:
    """기록 폴더를 본인만 쓰게 만든다. 여럿이 쓰는 컴퓨터에서 남이 만든 폴더는 쓰지 않는다."""
    logs.mkdir(mode=0o700, parents=True, exist_ok=True)
    if sys.platform == "win32":
        return  # Windows는 data 폴더의 권한을 따른다.
    found = logs.lstat()
    if not stat.S_ISDIR(found.st_mode) or found.st_uid != os.getuid():
        raise OSError(f"본인이 만든 폴더가 아님: {logs}")
    if found.st_mode & 0o077:
        logs.chmod(0o700)


def _open(path: Path) -> TextIO:
    """기록 파일을 덧붙여 쓰도록 연다. 링크나 남이 만든 파일은 쓰지 않는다."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if sys.platform != "win32":
        # 링크를 따라가지 않고, 파일 자리에 파이프를 두어도 멈추지 않는다.
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(path, flags, 0o600)
    try:
        if sys.platform != "win32":
            found = os.fstat(descriptor)
            if not stat.S_ISREG(found.st_mode) or found.st_uid != os.getuid():
                raise OSError(f"본인이 만든 파일이 아님: {path}")
            os.fchmod(descriptor, 0o600)
        return os.fdopen(descriptor, "a", encoding="utf-8")
    except BaseException:
        os.close(descriptor)
        raise


def _prune(logs: Path, now: datetime) -> None:
    """오래된 기록을 지운다. 이 도구가 만든 이름의 일반 파일만 지운다."""
    for item in logs.iterdir():
        if not _NAME.fullmatch(item.name):
            continue
        try:
            found = item.lstat()
            changed = datetime.fromtimestamp(found.st_mtime, UTC)
            if stat.S_ISREG(found.st_mode) and now - changed > KEEP:
                item.unlink()
        except OSError:
            pass  # 지우지 못해도 점검은 계속한다.
