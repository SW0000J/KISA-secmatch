"""dpkg와 rpm의 규칙으로 패키지 버전의 순서를 정한다.

Grype가 판정을 맡으므로, 여기서는 여러 수정 버전 가운데 가장 높은 것을 고르는 데만
쓴다.
"""

import re
from functools import cmp_to_key
from itertools import zip_longest

_DEB_PART = re.compile(r"(\D*)(\d*)")
_RPM_PART = re.compile(r"\d+|[a-zA-Z]+|~|\^")


def highest(kind: str, versions: list[str]) -> str:
    """가장 높은 버전을 돌려준다. ``kind``는 ``deb``나 ``rpm``이다."""
    compare = compare_deb if kind == "deb" else compare_rpm
    return max(versions, key=cmp_to_key(compare))


def compare_deb(left: str, right: str) -> int:
    """Debian 정책 5.6.12의 순서로 비교한다. 같으면 0이다."""
    for one, other in zip(_split_deb(left), _split_deb(right), strict=True):
        if result := _compare_deb_part(one, other):
            return result
    return 0


def _split_deb(text: str) -> tuple[str, str, str]:
    epoch, colon, rest = text.partition(":")
    if not colon:
        epoch, rest = "0", text
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return epoch, upstream, revision


def _compare_deb_part(left: str, right: str) -> int:
    pairs = zip_longest(
        _DEB_PART.findall(left), _DEB_PART.findall(right), fillvalue=("", "")
    )
    for (text, number), (other_text, other_number) in pairs:
        keys = [[_deb_order(c) for c in part] + [0] for part in (text, other_text)]
        if keys[0] != keys[1]:
            return -1 if keys[0] < keys[1] else 1
        numbers = int(number or 0), int(other_number or 0)
        if numbers[0] != numbers[1]:
            return -1 if numbers[0] < numbers[1] else 1
    return 0


def _deb_order(character: str) -> int:
    # "~"는 끝보다도 앞이고, 글자는 기호보다 앞이다.
    if character == "~":
        return -1
    return ord(character) if character.isalpha() else ord(character) + 256


def compare_rpm(left: str, right: str) -> int:
    """``epoch:version-release``를 rpm의 순서로 비교한다. 같으면 0이다."""
    for one, other in zip(_split_rpm(left), _split_rpm(right), strict=True):
        if result := _compare_rpm_part(one, other):
            return result
    return 0


def _split_rpm(text: str) -> tuple[str, str, str]:
    epoch, colon, rest = text.partition(":")
    if not colon:
        epoch, rest = "0", text
    version, _, release = rest.partition("-")
    return epoch, version, release


def _compare_rpm_part(left: str, right: str) -> int:
    pairs = zip_longest(_RPM_PART.findall(left), _RPM_PART.findall(right))
    for one, other in pairs:
        if one == other:
            continue
        for mark in ("~", "^"):
            # "~"가 있으면 없는 쪽보다 앞이다. "^"는 끝보다는 뒤, 다른 값보다는 앞이다.
            if mark in (one, other):
                missing = other if one == mark else one
                later = mark == "^" and missing is None
                return (1 if later else -1) * (1 if one == mark else -1)
        if one is None or other is None:
            return -1 if one is None else 1
        if one.isdigit() != other.isdigit():
            return 1 if one.isdigit() else -1
        if one.isdigit():
            if int(one) != int(other):
                return -1 if int(one) < int(other) else 1
        else:
            return -1 if one < other else 1
    return 0
