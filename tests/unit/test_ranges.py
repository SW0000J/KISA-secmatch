"""버전 비교와 범위 판정 시험.

값은 실제 공지와 CVE 원본에서 문제가 됐던 경우를 바탕으로 만들었다.
"""

import pytest

from kisa_secmatch.judge.parsing import cve_ranges, kisa_ranges, osv_ranges
from kisa_secmatch.judge.ranges import Range, evaluate
from kisa_secmatch.models import Status
from kisa_secmatch.versions import Version, parse

AFFECTED = Status.AFFECTED
SAFE = Status.NOT_AFFECTED
UNKNOWN = Status.UNKNOWN


def v(text: str) -> Version:
    version = parse(text)
    assert version is not None
    return version


def kisa(*rows: tuple[str, str]) -> list[Range]:
    ranges: list[Range] = []
    for affected, fixed in rows:
        parsed = kisa_ranges(affected, fixed)
        assert parsed is not None
        ranges += parsed
    return ranges


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("22.23.5", "22.24.0"),
        ("1.1.1k", "1.1.1w"),
        ("1.1.1w", "1.1.1za"),
        ("9.7p1", "9.8p1"),
        ("1.8.0_401", "1.8.0_442"),
        ("8u401", "8u511"),
        ("3.14.0a1", "3.14.0b3"),
        ("3.14.0rc1", "3.14.0"),
        ("26100.10187", "26100.10251"),
    ],
)
def test_version_order(older: str, newer: str) -> None:
    assert v(older) < v(newer)


def test_version_trailing_zero_is_equal() -> None:
    assert v("1.24") == v("1.24.0")
    assert hash(v("1.24")) == hash(v("1.24.0"))


def test_parse_without_version_returns_none() -> None:
    assert parse("핫픽스 적용") is None


NODE = [
    ("22.24.0 미만", "22.24.0 이상"),
    ("23.0.0 이상 24.24.0 미만", "24.24.0 이상"),
    ("25.0.0 이상 26.15.0 미만", "26.15.0 이상"),
]
# 하한 없이 브랜치마다 상한만 적은 공지
OPEN_NODE = [
    ("22.23.4 미만", "22.23.4 이상"),
    ("24.22.1 미만", "24.22.1 이상"),
    ("26.12.1 미만", "26.12.1 이상"),
]
OPENSSL = [
    ("3.0.0 이상 3.0.19 미만", "3.0.19"),
    ("3.5.0 이상 3.5.5 미만", "3.5.5"),
]


@pytest.mark.parametrize(
    ("installed", "rows", "expected"),
    [
        ("22.23.5", NODE, AFFECTED),
        ("22.24.0", NODE, SAFE),
        # 22.24.0보다 크지만 24 계열의 수정 버전보다 낮다.
        ("24.23.0", NODE, AFFECTED),
        ("24.24.0", NODE, SAFE),
        ("26.15.1", NODE, SAFE),
        # 패치한 22.23.5가 "24.22.1 미만"에 걸리면 안 된다.
        ("22.23.5", OPEN_NODE, SAFE),
        ("22.23.3", OPEN_NODE, AFFECTED),
        ("24.22.0", OPEN_NODE, AFFECTED),
        # 자료에 없는 계열은 안전하다고 하지 않는다.
        ("3.3.2", OPENSSL, UNKNOWN),
        ("1.1.1w", OPENSSL, UNKNOWN),
        ("3.0.18", OPENSSL, AFFECTED),
        ("3.5.5", OPENSSL, SAFE),
        ("17.0.20.1", [("17.0.21 이하", "Oracle 보안 패치 적용")], AFFECTED),
        ("17.0.22", [("17.0.21 이하", "Oracle 보안 패치 적용")], SAFE),
        # "이하"와 해결 버전 사이의 값은 어느 쪽인지 알 수 없다.
        ("2026.2.2", [("2026.2.1 이하", "2026.4")], UNKNOWN),
        ("2026.4", [("2026.2.1 이하", "2026.4")], SAFE),
        ("5.0", [("모든 버전", "패치 예정")], AFFECTED),
        ("10.3.26", [("10.3.26", "10.3.27")], AFFECTED),
        ("10.3.20", [("10.3.26", "10.3.27")], UNKNOWN),
    ],
)
def test_kisa_table(
    installed: str, rows: list[tuple[str, str]], expected: Status
) -> None:
    assert evaluate(v(installed), kisa(*rows)).status is expected


@pytest.mark.parametrize(
    "text", ["", "핫픽스 미적용", "2.0.50727.9077 및 4.8.4813.0 미만", "구버전 이하"]
)
def test_kisa_unreadable_returns_none(text: str) -> None:
    assert kisa_ranges(text, "") is None


def test_cve_listed_version_only_is_unknown_for_others() -> None:
    ranges = cve_ranges({"versions": [{"version": "17.0.21", "status": "affected"}]})
    assert ranges is not None
    assert evaluate(v("17.0.21"), ranges).status is AFFECTED
    assert evaluate(v("17.0.20.1"), ranges).status is UNKNOWN


def test_cve_same_start_and_end_means_everything_below() -> None:
    entry = {"version": "157.0.1", "lessThan": "157.0.1", "status": "affected"}
    ranges = cve_ranges({"versions": [entry]})
    assert ranges is not None
    assert evaluate(v("156.0.9"), ranges).status is AFFECTED
    assert evaluate(v("157.0.1"), ranges).status is SAFE


def test_cve_change_at_end_is_readable() -> None:
    entry = {
        "version": "0",
        "lessThan": "12.0.0.4426",
        "status": "affected",
        "changes": [{"at": "12.0.0.4426", "status": "unaffected"}],
    }
    ranges = cve_ranges({"versions": [entry]})
    assert ranges is not None
    assert evaluate(v("12.0.0.4204"), ranges).status is AFFECTED
    assert evaluate(v("12.0.0.4426"), ranges).status is SAFE


def test_cve_change_in_middle_is_unreadable() -> None:
    entry = {
        "version": "10.2.0",
        "lessThan": "10.2.18-h16",
        "status": "affected",
        "changes": [{"at": "10.2.7-h42", "status": "unaffected"}],
    }
    assert cve_ranges({"versions": [entry]}) is None


def test_cve_text_range_is_readable() -> None:
    entry = {"version": ">= 2.28.0, < 2.28.6", "status": "affected"}
    ranges = cve_ranges({"versions": [entry]})
    assert ranges is not None
    assert evaluate(v("2.28.5"), ranges).status is AFFECTED
    assert evaluate(v("2.28.6"), ranges).status is SAFE


OSV = [
    {
        "ranges": [
            {
                "events": [
                    {"introduced": "0"},
                    {"fixed": "3.11.13"},
                    {"introduced": "3.12.0"},
                    {"fixed": "3.12.11"},
                ]
            }
        ]
    }
]


@pytest.mark.parametrize(
    ("installed", "expected"),
    [("3.12.10", AFFECTED), ("3.12.11", SAFE), ("3.10.2", AFFECTED)],
)
def test_osv_events(installed: str, expected: Status) -> None:
    ranges = osv_ranges(OSV)
    assert ranges is not None
    assert evaluate(v(installed), ranges, complete=True).status is expected


def test_osv_before_introduced_is_safe_only_when_complete() -> None:
    ranges = osv_ranges(
        [{"ranges": [{"events": [{"introduced": "3.13.0"}, {"fixed": "3.13.4"}]}]}]
    )
    assert ranges is not None
    assert evaluate(v("3.12.10"), ranges, complete=True).status is SAFE
    assert evaluate(v("3.12.10"), ranges).status is UNKNOWN


def test_range_without_fix_is_affected() -> None:
    ranges = osv_ranges([{"ranges": [{"events": [{"introduced": "1.0"}]}]}])
    assert ranges is not None
    outcome = evaluate(v("9.0"), ranges)
    assert outcome.status is AFFECTED
    assert outcome.fixed is None
