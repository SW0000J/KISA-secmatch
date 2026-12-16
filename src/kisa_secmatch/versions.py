"""제품마다 형식이 다른 버전 문자열을 비교한다."""

import re
from dataclasses import dataclass
from functools import total_ordering
from itertools import zip_longest

_VERSION = re.compile(r"(?<![\w.])v?(\d[0-9a-z]*(?:[._+\-][0-9a-z]+)*)", re.IGNORECASE)
_TOKEN = re.compile(r"\d+|[a-z]+")
_PRE_RELEASE = {"alpha", "beta", "rc", "dev", "pre", "preview"}
# "22.x"나 "22x"는 버전 하나가 아니라 계열이다. OpenSSL의 "1.1.1x"는 버전이다.
_FAMILY = re.compile(r"(?:^v?\d+|[._+\-])x+(?![0-9a-z])", re.IGNORECASE)
# "1.27.0-0"은 1.27.0의 모든 시험판보다 앞선 버전이다(SemVer).
_FIRST_PRE = re.compile(r"\d+\.\d+\.\d+-0")
_MAX_LENGTH = 100

type Token = tuple[int, int, int, str]
_END: Token = (0, 0, 0, "")
_LOWEST: Token = (-2, 0, 0, "")


@total_ordering
@dataclass(frozen=True, eq=False)
class Version:
    """비교할 수 있는 버전.

    ``1.1.1w``처럼 뒤에 붙은 문자는 나중 버전으로, ``rc1``이나 ``3.14.0a1``의
    ``a``, Tomcat ``11.0.0-M25``의 ``M``처럼 숫자가 뒤따르는 문자는 정식 배포 전
    버전으로 본다.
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

    def comparable(self, other: "Version") -> bool:
        """어느 쪽이 나중인지 알 수 있는지 확인한다.

        ``15.1``과 ``15SU5``처럼 처음 달라지는 자리가 숫자와 문자면 알 수 없다.
        """
        for left, right in zip(self.tokens, other.tokens, strict=False):
            if left != right:
                letters = [token[0] == 0 and token[3] != "" for token in (left, right)]
                return letters[0] == letters[1]
        return True

    def deeper_than(self, depth: int) -> bool:
        """``depth``번째 자리 뒤에 0이 아닌 값이 있는지 확인한다."""
        return any(token != _END for token in self.tokens[depth:])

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

    ``143.0.7499.40/41``처럼 다른 내용이 붙은 값을 일부만 읽거나, ``22.x``나
    ``3.0-3.5.4``를 버전 하나로 읽으면 크기를 잘못 비교하므로 ``None``을 돌려준다.
    """
    text = text.strip()
    match = _VERSION.fullmatch(text) if len(text) <= _MAX_LENGTH else None
    if match is None or _FAMILY.search(text) or _may_be_range(text):
        return None
    return _build(match.group(1))


def _may_be_range(text: str) -> bool:
    """``22.0.0-22.23.9``처럼 기호로 이은 범위일 수 있는지 확인한다.

    ``16.0.4-302``는 버전이지만 ``13.1-64.43``은 범위와 모양이 같아 구분하지 못한다.
    """
    left, *rest = re.split(r"[-_+]", text, maxsplit=1)
    right = rest[0].lower().removeprefix("v") if rest else ""
    return right[:1].isdigit() and ("." in right or left.count(".") < 2)


def _build(raw: str) -> Version:
    words = _TOKEN.findall(raw.lower())
    first_pre = _FIRST_PRE.fullmatch(raw) is not None
    tokens: list[Token] = []
    for index, word in enumerate(words):
        if word.isdigit():
            tokens.append((0, int(word), 0, ""))
            continue
        before_number = index + 1 < len(words) and words[index + 1].isdigit()
        is_pre = word in _PRE_RELEASE or (word in {"a", "b", "m"} and before_number)
        # 문자는 길이를 먼저 비교한다. OpenSSL은 1.1.1z 다음이 1.1.1za다.
        if is_pre:
            _drop_zeros(tokens)
        tokens.append((-1, 0, 0, word) if is_pre else (0, 0, len(word), word))
    if first_pre:
        tokens.pop()
        _drop_zeros(tokens)
        tokens.append(_LOWEST)
    return Version(raw, tuple(tokens))


def _drop_zeros(tokens: list[Token]) -> None:
    """``1.27rc1``과 ``1.27.0-rc.1``이 같아지도록 시험판 표시 앞의 0을 뺀다."""
    while len(tokens) > 1 and tokens[-1] == _END:
        tokens.pop()
