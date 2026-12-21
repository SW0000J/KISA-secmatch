"""알림 메일을 보낸다.

보내는 메일 서버를 정하기 전까지는 data/outbox에 .eml 파일로 저장한다. .eml은 메일
프로그램으로 열 수 있다. SMTP를 붙일 때는 같은 ``Sender`` 형태로 만들어, 메일 여러
개를 한 번의 연결로 보내고 주소별 결과를 돌려주게 한다.
"""

import os
import re
from collections.abc import Sequence
from datetime import datetime
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path
from typing import Protocol

from kisa_secmatch.notify.config import NotifyError, is_link, write_private

OUTBOX = "outbox"
_KEEP = 200
# 이 도구가 만든 메일 파일의 이름. 다른 .eml은 지우지 않는다.
_OURS = re.compile(r"\d{8}-\d{6}-\d{6}-\d{3}\.eml")


class Sender(Protocol):
    """메일을 보내는 방법."""

    def send(self, messages: Sequence[EmailMessage]) -> dict[str, str]:
        """메일을 보내고, 보내지 못한 받는 주소와 이유를 돌려준다."""
        ...


class FileSender:
    """보낼 메일을 outbox 폴더에 저장한다."""

    def __init__(self, folder: Path, now: datetime) -> None:
        """``folder``(data 폴더) 안의 outbox에 저장한다."""
        self._outbox = folder / OUTBOX
        self._stamp = now.strftime("%Y%m%d-%H%M%S-%f")

    def send(self, messages: Sequence[EmailMessage]) -> dict[str, str]:
        """메일마다 파일 하나를 만든다."""
        try:
            self._prepare()
        except (OSError, NotifyError) as error:
            reason = f"보낼 메일 폴더를 만들지 못함: {error}"
            return {str(message["To"]): reason for message in messages}
        failed = {}
        written = set()
        for number, message in enumerate(messages, 1):
            path = self._outbox / f"{self._stamp}-{number:03}.eml"
            try:
                # 문자열로 쓰면 Windows에서 줄 끝이 바뀐다.
                write_private(path, message.as_bytes(policy=SMTP))
                written.add(path.name)
            except (OSError, NotifyError) as error:
                failed[str(message["To"])] = f"메일 파일을 쓰지 못함: {error}"
        self._prune(written)
        return failed

    def _prepare(self) -> None:
        if is_link(self._outbox):
            raise NotifyError("outbox가 링크라 쓰지 않습니다.")
        self._outbox.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            self._outbox.chmod(0o700)

    def _prune(self, written: set[str]) -> None:
        """이 도구가 만든 .eml을 최근 것만 남긴다. 방금 쓴 메일은 지우지 않는다."""
        files = sorted(
            item
            for item in self._outbox.iterdir()
            if _OURS.fullmatch(item.name) and item.name not in written
        )
        keep = max(0, _KEEP - len(written))
        for old in files[: max(0, len(files) - keep)]:
            try:
                old.unlink(missing_ok=True)
            except OSError:
                pass  # 지우지 못해도 메일은 보냈다.
