"""같은 data 폴더를 두 실행이 함께 쓰지 못하게 한다.

정기 실행과 직접 실행이 겹치면, 나중에 시작한 실행이 먼저 시작한 실행의 Grype 자료를
지우거나 알림 기록을 덮어쓸 수 있다. 운영체제의 파일 잠금을 쓰므로 프로세스가 강제로
끝나도 잠금이 풀린다.
"""

import errno
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Self

_NAME = ".kisa-secmatch.lock"
# 다른 실행이 잠갔을 때 나는 오류. 이 밖의 오류는 잠금을 쓸 수 없는 폴더다.
_BUSY = {errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES, errno.EDEADLK}
# 시작 시각을 적는 위치. Windows의 잠금은 잠근 바이트를 다른 프로세스가 읽지 못하게
# 하므로, 잠그는 첫 바이트와 떨어진 곳에 적는다.
_SINCE_AT = 64
_SINCE_SIZE = 64


class BusyError(Exception):
    """다른 실행이 같은 data 폴더를 쓰고 있다."""

    def __init__(self, message: str, since: datetime | None) -> None:
        """``since``는 그 실행이 시작한 시각이다. 모르면 None이다."""
        super().__init__(message)
        self.since = since


class FolderError(Exception):
    """data 폴더를 만들거나 쓸 수 없다."""


def make_folder(folder: Path) -> None:
    """data 폴더를 만든다. 서버별 취약점이 들어가므로 새로 만들 때는 본인만 쓰게 한다.

    이미 있는 폴더의 권한은 바꾸지 않는다. 일부러 함께 쓰게 한 폴더일 수 있다.
    """
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise FolderError(f"data 폴더를 쓸 수 없습니다: {folder} ({reason})") from error


class DataLock:
    """``with`` 문 안에서 data 폴더를 잠근다."""

    def __init__(self, folder: Path) -> None:
        """``folder``를 잠글 준비를 한다."""
        self._path = folder / _NAME
        self._file: int | None = None
        self._locked = False
        # 잠그지 못한 채 계속할 때의 이유
        self.warning = ""

    def __enter__(self) -> Self:
        """잠근다. 이미 잠겨 있으면 기다리지 않고 ``BusyError``를 낸다.

        네트워크 드라이브처럼 잠금을 쓸 수 없는 폴더는 잠그지 않고 계속하되
        ``warning``에 이유를 남긴다. 멈추면 정기 실행이 조용히 서 버린다.
        """
        make_folder(self._path.parent)
        try:
            file = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise FolderError(
                f"data 폴더를 쓸 수 없습니다: {self._path.parent} ({reason})"
            ) from error
        try:
            _lock(file)
        except OSError as error:
            if error.errno in _BUSY:
                since = _read_since(file)
                os.close(file)
                raise BusyError(
                    f"다른 점검이 같은 폴더를 쓰고 있습니다: {self._path.parent}", since
                ) from error
            self.warning = f"이 폴더에서는 동시 실행을 막지 못합니다: {error}"
            self._file = file
            return self
        self._file, self._locked = file, True
        _write_since(file, datetime.now(UTC))
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        """잠금을 푼다. 잠금 파일은 남겨 둔다(지우면 다른 실행과 엇갈릴 수 있음)."""
        if self._file is None:
            return
        if self._locked:
            _unlock(self._file)
        os.close(self._file)
        self._file, self._locked = None, False


def _write_since(file: int, now: datetime) -> None:
    text = now.isoformat().encode().ljust(_SINCE_SIZE)
    try:
        os.lseek(file, _SINCE_AT, os.SEEK_SET)
        os.write(file, text)
    except OSError:
        pass  # 시작 시각은 오래 멈춘 실행을 알리는 데만 쓴다.


def _read_since(file: int) -> datetime | None:
    try:
        os.lseek(file, _SINCE_AT, os.SEEK_SET)
        found = datetime.fromisoformat(os.read(file, _SINCE_SIZE).decode().strip())
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return found if found.tzinfo else None


if sys.platform == "win32":
    import msvcrt

    def _lock(file: int) -> None:
        os.lseek(file, 0, os.SEEK_SET)
        msvcrt.locking(file, msvcrt.LK_NBLCK, 1)

    def _unlock(file: int) -> None:
        os.lseek(file, 0, os.SEEK_SET)
        msvcrt.locking(file, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _lock(file: int) -> None:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(file: int) -> None:
        fcntl.flock(file, fcntl.LOCK_UN)
