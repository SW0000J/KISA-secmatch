"""KISA 표, CVE 원본, OSV 자료의 영향 범위를 ``Range``로 바꾼다.

읽지 못한 부분은 버리지 않고 ``Parsed.readable``에 남긴다. 호출하는 쪽은 이 값이
거짓이면 "영향 없음"을 줄 수 없다.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from kisa_secmatch.judge.ranges import Range
from kisa_secmatch.versions import Version, parse_exact

_NO_LOW = {"", "0", "*", "n/a", "unspecified", "unknown"}
_ALL_VERSIONS = {"모든버전", "전체버전", "전버전", "allversions"}
_BOUND = re.compile(
    r"([^\s~,]{1,60})\s{0,3}(?:버전\s{0,3})?(이상|초과|이하|미만|이전)(?:\s?버전)?"
)
_OPERATOR = re.compile(r"(>=|<=|>|<|=)\s{0,3}([^\s,]{1,60})")
_WILDCARD = re.compile(
    r"v?(\d{1,9}(?:\.\d{1,9}){0,5})(?:\.(?:x{1,3}|\*)){1,3}", re.IGNORECASE
)
_MAX_CELL = 2000


@dataclass
class Parsed:
    """해석한 범위와 해석하지 못한 부분."""

    ranges: list[Range] = field(default_factory=list)
    unsure: list[Range] = field(default_factory=list)
    readable: bool = True

    def add(self, item: Range | None) -> None:
        """범위를 더한다. ``None``이거나 잘못된 범위면 읽지 못한 것으로 기록한다."""
        if item is None or not item.valid:
            self.readable = False
        else:
            self.ranges.append(item)


def kisa_ranges(affected: str, fixed: str) -> Parsed:
    """KISA 표의 "영향받는 버전"과 "해결 버전" 칸을 해석한다."""
    parsed = Parsed()
    if not affected.strip() or len(affected) > _MAX_CELL:
        parsed.add(None)
        return parsed
    fixed_version = _single_version(fixed)
    if _is_all(affected):
        parsed.add(Range(fixed=fixed_version))
        return parsed
    # 칸 안의 줄마다 다른 계열이 적히므로 공백을 정리하기 전에 나눈다.
    for part in re.split(r"[,\n]", affected):
        if part.strip():
            parsed.add(_kisa_part(part.strip(), fixed_version))
    return parsed


def _is_all(text: str) -> bool:
    return "".join(text.split()).casefold() in _ALL_VERSIONS


def _single_version(text: str) -> Version | None:
    words = text.replace("이상", " ").split()
    return parse_exact(words[0]) if len(words) == 1 else None


def _kisa_part(text: str, fixed: Version | None) -> Range | None:
    # "A ~ B"는 "A 이상 B 이하"로, "A 이상 ~ B 미만"은 물결표만 빼고 읽는다.
    text = re.sub(r"(이상|초과)\s{0,3}~", r"\1 ", text)
    text = re.sub(r"([^\s~,]{1,60})\s{0,3}~\s{0,3}", r"\1 이상 ", text)
    bounds = _BOUND.findall(text)
    rest = _BOUND.sub(" ", text).split()
    if not bounds:
        return _only_version(text, fixed)
    lows = [value for value, word in bounds if word == "이상"]
    highs = [(value, word) for value, word in bounds if word not in {"이상", "초과"}]
    if len(rest) == 1 and lows and not highs:
        highs = [(rest.pop(), "이하")]
        bounds += highs
    if rest or len(lows) > 1 or len(highs) > 1:
        return None
    if len(lows) + len(highs) != len(bounds):
        return None
    low = _start(lows[0]) if lows else None
    if lows and low is None:
        return None
    if not highs:
        return Range(low=low, fixed=fixed)
    value, word = highs[0]
    # "이전"은 그 버전을 포함하는지 분명하지 않아 포함하는 것으로 본다.
    if word == "미만":
        high = _start(value)
        return None if high is None else Range(low=low, high=high, fixed=fixed)
    return _up_to(low, value, fixed)


def _only_version(text: str, fixed: Version | None) -> Range | None:
    text = text.strip()
    if _WILDCARD.fullmatch(text):
        return _up_to(_start(text), text, fixed)
    version = parse_exact(text)
    if version is None:
        return None
    return Range(version, version, inclusive=True, exact=True, fixed=fixed)


def _start(text: str) -> Version | None:
    """``22.x``는 22로, 나머지는 적힌 그대로 읽는다."""
    wildcard = _WILDCARD.fullmatch(text)
    return parse_exact(wildcard.group(1) if wildcard else text)


def _up_to(low: Version | None, text: str, fixed: Version | None) -> Range | None:
    """``text``까지 포함하는 범위를 만든다. ``22.x``는 22 계열 전체다."""
    wildcard = _WILDCARD.fullmatch(text)
    if wildcard is None:
        high = parse_exact(text)
        if high is None:
            return None
        return Range(low=low, high=high, inclusive=True, fixed=fixed)
    branch = parse_exact(wildcard.group(1))
    if branch is not None and fixed is not None and fixed.extends(branch):
        return Range(low=low, high=fixed, fixed=fixed, branch=branch)
    numbers = [int(number) for number in wildcard.group(1).split(".")]
    numbers[-1] += 1
    after = parse_exact(".".join(map(str, numbers)))
    return Range(low=low, high=after, branch=branch)


def cve_ranges(affected: Mapping[str, Any]) -> Parsed:
    """CVE 원본의 ``affected`` 항목 하나를 해석한다."""
    parsed = Parsed()
    for entry in affected.get("versions") or []:
        status = entry.get("status", "affected")
        changes = entry.get("changes") or []
        if status == "unaffected":
            if any(change.get("status") == "affected" for change in changes):
                parsed.add(None)
            continue
        item = _cve_entry(entry)
        # 브랜치별 수정 시점이 따로 있으면 범위 안의 어느 버전이 안전한지 모른다.
        split = any(change.get("at") != entry.get("lessThan") for change in changes)
        if item is not None and item.valid and (split or status != "affected"):
            parsed.unsure.append(item)
        else:
            parsed.add(item)
    if not parsed.ranges and not parsed.unsure:
        parsed.readable = False
    return parsed


def _cve_entry(entry: Mapping[str, Any]) -> Range | None:
    start = str(entry.get("version", "")).strip()
    below = entry.get("lessThan")
    up_to = entry.get("lessThanOrEqual")
    if below is None and up_to is None:
        if _is_all(start):
            return Range()
        if _OPERATOR.search(start):
            return _operator_range(start)
        return _only_version(start, None)

    no_low = start.lower() in _NO_LOW
    low = None if no_low else _start(start)
    if low is None and not no_low:
        return None
    limit = str(below if below is not None else up_to).strip()
    if limit == "*":
        return Range(low=low)
    if below is None or _WILDCARD.fullmatch(limit):
        item = _up_to(low, limit, None)
    else:
        high = parse_exact(limit)
        item = None if high is None else Range(low=low, high=high)
    # Chrome과 Node.js는 시작과 끝에 같은 값을 적는다. 그 값까지 모두 영향이라는 뜻이다.
    if item is not None and item.low is not None and item.low == item.high:
        return Range(high=item.high, inclusive=item.inclusive)
    return item


def _operator_range(text: str) -> Range | None:
    found = _OPERATOR.findall(text)
    rest = _OPERATOR.sub("", text).replace(",", " ").split()
    if len(rest) == 1 and [operator for operator, _ in found] == [">="]:
        # ">= 2.19.0, 2.19.4"처럼 끝 버전의 기호가 빠진 자료가 있다. 같은 계열이면
        # 그 버전까지 영향받는 것으로 본다.
        start, end = parse_exact(found[0][1]), parse_exact(rest[0])
        if start is not None and end is not None and start.branch(2) == end.branch(2):
            found.append(("<=", rest.pop()))
    if rest:
        return None
    if len(found) == 1 and found[0][0] == "=":
        return _only_version(found[0][1], None)
    lows = [value for operator, value in found if operator == ">="]
    highs = [(value, op == "<=") for op, value in found if op in {"<", "<="}]
    if len(lows) > 1 or len(highs) > 1 or len(lows) + len(highs) != len(found):
        return None
    low = _start(lows[0]) if lows else None
    if lows and low is None:
        return None
    if not highs:
        return Range(low=low)
    value, inclusive = highs[0]
    if inclusive or _WILDCARD.fullmatch(value):
        return _up_to(low, value, None)
    high = parse_exact(value)
    return None if high is None else Range(low=low, high=high)


def osv_ranges(affected: Iterable[Mapping[str, Any]]) -> Parsed:
    """OSV 자료의 ``affected`` 목록을 해석한다."""
    parsed = Parsed()
    for item in affected:
        if item.get("versions"):
            # 지금은 쓰이지 않는 형식이다. 쓰이기 시작하면 놓치지 않고 알린다.
            parsed.add(None)
        spans = item.get("ranges") or []
        if not spans or not all(span.get("events") for span in spans):
            parsed.add(None)
        for span in spans:
            _osv_events(span.get("events") or [], parsed)
    return parsed


def _osv_events(events: Sequence[Mapping[str, Any]], parsed: Parsed) -> None:
    low: Version | None = None
    opened = False
    for event in events:
        if "introduced" in event:
            text = str(event["introduced"])
            start = None if text == "0" else parse_exact(text)
            if start is None and text != "0":
                parsed.add(None)
                return
            # 끝이 없이 시작이 또 나오면 더 낮은 시작부터 영향받는 것으로 보고, 그
            # 밖의 버전은 안전하다고 하지 않는다.
            parsed.readable = parsed.readable and not opened
            if not opened or start is None or (low is not None and start < low):
                low = start
            opened = True
            continue
        last = "last_affected" in event
        high = parse_exact(str(event.get("last_affected" if last else "fixed", "")))
        if high is None or not opened:
            parsed.add(None)
            return
        parsed.add(Range(low=low, high=high, inclusive=last))
        opened = False
    if opened:
        parsed.add(Range(low=low))
