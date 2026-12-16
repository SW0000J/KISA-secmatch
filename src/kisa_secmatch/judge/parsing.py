"""KISA 표, CVE 원본, OSV 자료의 영향 범위를 ``Range``로 바꾼다.

해석하지 못하면 빈 목록이나 추측한 값 대신 ``None``을 돌려준다.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from kisa_secmatch.judge.ranges import Range
from kisa_secmatch.versions import Version, parse

_NO_LOW = {"", "0", "*", "n/a", "unspecified", "unknown"}
_BOUND = re.compile(r"(\S+)\s*(이상|초과|이하|미만|이전)")
_OPERATOR = re.compile(r"(>=|<=|>|<|=)\s*([^\s,]+)")


def kisa_ranges(affected: str, fixed: str) -> list[Range] | None:
    """KISA 표의 "영향받는 버전"과 "해결 버전" 칸을 해석한다."""
    text = re.sub(r"\s+", " ", affected).strip()
    if not text or re.search(r"\b(and|및)\b|및", text, re.IGNORECASE):
        return None
    if text.replace(" ", "") in {"모든버전", "전체버전", "전버전"}:
        return [Range()]
    fixed_version = _single_version(fixed)
    ranges: list[Range] = []
    for part in re.split(r",|\n|/", text):
        item = _kisa_part(part.strip(), fixed_version)
        if item is None:
            return None
        ranges.append(item)
    return ranges


def _single_version(text: str) -> Version | None:
    words = text.replace("이상", " ").split()
    return parse(words[0]) if len(words) == 1 else None


def _kisa_part(text: str, fixed: Version | None) -> Range | None:
    low = high = None
    inclusive = False
    for value, word in _BOUND.findall(text.replace("~", " ")):
        version = parse(value)
        if version is None:
            return None
        if word == "이상":
            low = version
        elif word == "초과":
            return None
        else:
            high = version
            inclusive = word == "이하"
    if high is not None:
        return Range(low=low, high=high, inclusive=inclusive, fixed=fixed)
    if low is not None:
        return Range(low=low, fixed=fixed)
    version = parse(text)
    if version is None or len(text.split()) != 1:
        return None
    return Range(low=version, high=version, inclusive=True, exact=True, fixed=fixed)


def cve_ranges(affected: Mapping[str, Any]) -> list[Range] | None:
    """CVE 원본의 ``affected`` 항목 하나를 해석한다."""
    ranges: list[Range] = []
    for entry in affected.get("versions", []):
        if entry.get("status", "affected") != "affected":
            continue
        item = _cve_entry(entry)
        if item is None:
            return None
        ranges.append(item)
    return ranges or None


def _cve_entry(entry: Mapping[str, Any]) -> Range | None:
    start = str(entry.get("version", "")).strip()
    below = entry.get("lessThan")
    up_to = entry.get("lessThanOrEqual")
    # 브랜치별 수정 시점이 따로 있으면 범위 하나로 나타낼 수 없다.
    if any(change.get("at") != below for change in entry.get("changes", [])):
        return None
    if below is None and up_to is None:
        if _OPERATOR.search(start):
            return _operator_range(start)
        version = parse(start)
        if version is None:
            return None
        return Range(low=version, high=version, inclusive=True, exact=True)

    low = None if start.lower() in _NO_LOW else parse(start)
    if low is None and start.lower() not in _NO_LOW:
        return None
    limit = str(below if below is not None else up_to)
    if limit == "*":
        return Range(low=low)
    high = parse(limit)
    if high is None:
        return None
    # Chrome과 Node.js는 시작과 끝에 같은 값을 적는다. 그 값까지 모두 영향이라는 뜻이다.
    if low == high:
        low = None
    return Range(low=low, high=high, inclusive=below is None)


def _operator_range(text: str) -> Range | None:
    low = high = None
    inclusive = False
    for operator, value in _OPERATOR.findall(text):
        version = parse(value)
        if version is None or operator in {">", "="}:
            return None
        if operator == ">=":
            low = version
        else:
            high = version
            inclusive = operator == "<="
    return Range(low=low, high=high, inclusive=inclusive)


def osv_ranges(affected: Iterable[Mapping[str, Any]]) -> list[Range] | None:
    """OSV 자료의 ``affected`` 목록을 해석한다."""
    ranges: list[Range] = []
    for item in affected:
        for span in item.get("ranges", []):
            parsed = _osv_events(span.get("events", []))
            if parsed is None:
                return None
            ranges.extend(parsed)
    return ranges or None


def _osv_events(events: Sequence[Mapping[str, str]]) -> list[Range] | None:
    ranges: list[Range] = []
    low: Version | None = None
    opened = False
    for event in events:
        if "introduced" in event:
            opened = True
            low = None if event["introduced"] == "0" else parse(event["introduced"])
            if low is None and event["introduced"] != "0":
                return None
            continue
        value = event.get("fixed") or event.get("last_affected")
        high = parse(value) if value else None
        if high is None or not opened:
            return None
        ranges.append(Range(low=low, high=high, inclusive="last_affected" in event))
        opened = False
    if opened:
        ranges.append(Range(low=low))
    return ranges
