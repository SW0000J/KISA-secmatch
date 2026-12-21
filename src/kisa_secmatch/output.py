"""터미널에 출력한다."""

import re
import sys

# 수집 결과의 글자로 터미널의 제목이나 화면을 바꾸지 못하게 한다.
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def say(text: str, *, error: bool = False) -> None:
    """제어 문자를 지우고 출력한다. 줄바꿈은 남긴다."""
    print(_CONTROL.sub("?", text), file=sys.stderr if error else sys.stdout)
