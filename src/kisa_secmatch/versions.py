"""제품마다 형식이 다른 버전 문자열을 비교한다."""

import re
from dataclasses import dataclass
from functools import total_ordering
from itertools import zip_longest

_VERSION = re.compile(r"(?<![\w.])v?(\d[0-9a-z]*(?:[._+\-][0-9a-z]+)*)", re.IGNORECASE)
_TOKEN = re.compile(r"\d+|[a-z]+")
_PRE_RELEASE = {"alpha", "beta", "rc", "dev", "pre", "preview"}

_MAX_LENGTH = 100

type Token = tuple[int, int, int, str]
_END: Token = (0, 0, 0, "")


@total_ordering
@dataclass(frozen=True, eq=False)
class Version:
    """비교할 수 있는 버전.

    ``1.1.1w``처럼 뒤에 붙은 문자는 나중 버전으로, ``rc1``이나 ``3.14.0a1``의
    ``a``처럼 숫자가 뒤따르는 문자는 정식 배포 전 버전으로 본다.
    """

    text: str
    tokens: tuple[Token, ...]

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._compare(other) == 0

    def __lt__(self, other: "Version") -> bool:
        return self._compare(other) < 0

    def __hash__(self) -> int:
        tokens = self.tokens
        while tokens and tokens[-1] == _END:
            tokens = tokens[:-1]
        return hash(tokens)

    def __str__(self) -> str:
        return self.text

    def _compare(self, other: "Version") -> int:
        for left, right in zip_longest(self.tokens, other.tokens, fillvalue=_END):
            if left != right:
                return -1 if left < right else 1
        return 0

    def extends(self, other: "Version") -> bool:
        """``other`` 뒤에 자리가 더 붙은 버전인지 확인한다."""
        size = len(other.tokens)
        return self != other and self.tokens[:size] == other.tokens

    def branch(self, depth: int) -> tuple[Token, ...]:
        """앞에서부터 ``depth``개 값을 버전 계열로 돌려준다."""
        padded = self.tokens + (_END,) * max(0, depth - len(self.tokens))
        return padded[:depth]


def parse(text: str) -> Version | None:
    """문자열에서 처음 나오는 버전을 읽는다. 없으면 ``None``이다."""
    match = _VERSION.search(text.strip()[:_MAX_LENGTH])
    return _build(match.group(1)) if match else None


def parse_exact(text: str) -> Version | None:
    """전체가 버전 하나일 때만 읽는다.

    ``143.0.7499.40/41``처럼 다른 내용이 붙은 값을 일부만 읽으면 범위를 잘못
    해석하므로 ``None``을 돌려준다.
    """
    text = text.strip()
    match = _VERSION.fullmatch(text) if len(text) <= _MAX_LENGTH else None
    return _build(match.group(1)) if match else None


def _build(raw: str) -> Version:
    words = _TOKEN.findall(raw.lower())
    tokens: list[Token] = []
    for index, word in enumerate(words):
        if word.isdigit():
            tokens.append((0, int(word), 0, ""))
            continue
        before_number = index + 1 < len(words) and words[index + 1].isdigit()
        is_pre = word in _PRE_RELEASE or (word in {"a", "b"} and before_number)
        # 문자는 길이를 먼저 비교한다. OpenSSL은 1.1.1z 다음이 1.1.1za다.
        tokens.append((-1, 0, 0, word) if is_pre else (0, 0, len(word), word))
    return Version(raw, tuple(tokens))
