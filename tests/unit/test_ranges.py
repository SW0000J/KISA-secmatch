"""버전 비교와 범위 판정 시험.

값은 실제 공지와 CVE 원본에서 문제가 됐던 경우를 바탕으로 만들었다.
"""

import time

import pytest

from kisa_secmatch.judge.parsing import cve_ranges, kisa_ranges, osv_ranges
from kisa_secmatch.judge.ranges import Range, evaluate
from kisa_secmatch.models import Status
from kisa_secmatch.versions import Version, parse, parse_exact

AFFECTED = Status.AFFECTED
SAFE = Status.NOT_AFFECTED
UNKNOWN = Status.UNKNOWN
NO_DATA = Status.NO_DATA


def v(text: str) -> Version:
    version = parse(text)
    assert version is not None
    return version


def kisa(*rows: tuple[str, str]) -> list[Range]:
    ranges: list[Range] = []
    for affected, fixed in rows:
        parsed = kisa_ranges(affected, fixed)
        assert parsed.readable
        ranges += parsed.ranges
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
        ("1.27rc1", "1.27.0-rc.2"),
        ("1.27.0-rc.2", "1.27rc3"),
        ("1.27.0-0", "1.27.0-alpha1"),
        ("1.26.9", "1.27.0-0"),
        ("11.0.0-M25", "11.0.0"),
        ("11.0.0-M9", "11.0.0-M25"),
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
        ("3.3.2", OPENSSL, NO_DATA),
        ("1.1.1w", OPENSSL, NO_DATA),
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
        # 같은 주 버전의 줄이 둘이면 어느 계열인지 알 수 없다.
        ("22.23.5", [("22.23.4 미만", ""), ("22.24.0 미만", "")], UNKNOWN),
        ("22.24.0", [("22.23.4 미만", ""), ("22.24.0 미만", "")], SAFE),
        ("22.24.0", [("모든 버전", ""), ("22.24.0 미만", "")], AFFECTED),
        # "12.0 이하"가 12.0.0.4204를 포함하는지 알 수 없다.
        ("12.0.0.4204", [("12.0 이하", "")], UNKNOWN),
        ("22.23.5", [("22.x 이하", "")], AFFECTED),
        ("23.0.0", [("22.x 이하", "")], SAFE),
        ("22.1.0", [("22.x 미만", "")], SAFE),
        ("22.23.5", [("22.0.0 ~ 22.23.9", "")], AFFECTED),
        ("22.24.0", [("22.0.0 ~ 22.23.9", "")], SAFE),
        ("22.23.5", [("22.0.0 ~ 22.24.0 미만", "")], AFFECTED),
        ("22.23.5", [("22.0.0 이상 ~ 22.24.0 미만", "")], AFFECTED),
        # 범위 밖이어도 같은 주 버전의 다른 버전이 영향받으면 알 수 없다.
        ("22.23.5", [("18.20.0 미만, 22.23.6", "")], UNKNOWN),
        ("22.23.7", [("18.20.0 미만, 22.23.6", "")], SAFE),
        ("22.23.5", [("22.0.0 이상", "22.24.0")], AFFECTED),
        ("22.24.0", [("22.0.0 이상", "22.24.0")], SAFE),
        ("22.24.0", [("모든 버전", "22.24.0")], SAFE),
        ("24.1.0", [("모든 버전", "22.24.0")], UNKNOWN),
        # 다른 주 버전의 세부 표기가 계열 구분에 영향을 주면 안 된다.
        (
            "17.0.22",
            [("8u511 이하\n8u511-perf 이하\n17.0.21 이하\n21.0.13 이하", "")],
            SAFE,
        ),
        (
            "17.0.21",
            [("8u511 이하\n8u511-perf 이하\n17.0.21 이하\n21.0.13 이하", "")],
            AFFECTED,
        ),
        # 한 칸에 여러 줄로 적힌 계열
        (
            "24.23.0",
            [("24.0.0 이상 24.24.0 미만\n22.0.0 이상 22.24.0 미만", "")],
            AFFECTED,
        ),
        (
            "22.23.5",
            [("24.0.0 이상 24.24.0 미만\n22.0.0 이상 22.24.0 미만", "")],
            AFFECTED,
        ),
    ],
)
def test_kisa_table(
    installed: str, rows: list[tuple[str, str]], expected: Status
) -> None:
    assert evaluate(v(installed), kisa(*rows)).status is expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "핫픽스 미적용",
        "2.0.50727.9077 및 4.8.4813.0 미만",
        "구버전 이하",
        "143.0.7499.40/41 미만",
        "14.1-73.64 FIPS 미만",
        "1.0 이상 2.0 미만 3.0 이상 4.0 미만",
        "1.0 초과 2.0 미만",
        "22.0.0 22.23.9",
        "22.0.0-22.23.9",
        "22.0.0 - 22.23.9",
        "가" * 3000,
    ],
)
def test_kisa_unreadable_is_recorded(text: str) -> None:
    assert not kisa_ranges(text, "").readable


def test_kisa_long_cell_is_fast() -> None:
    start = time.perf_counter()
    kisa_ranges("1" * 1999, "")
    kisa_ranges("a " * 999, "")
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize(
    "text",
    [
        "40/41",
        "1.2 beta",
        "",
        "1" * 5000,
        # 계열이나 범위를 버전 하나로 읽으면 크기 비교가 틀린다.
        "22.x",
        "22.x.x",
        "22x",
        "22.0.0-22.23.9",
        "3.0-3.5.4",
        "22.0.0-24.1.0",
        "8-11",
        "8.0-11",
        "22.0.0_22.23.9",
        "22.0.0+22.23.9",
        "22.0.0-v22.23.9",
    ],
)
def test_parse_exact_rejects_extra_text(text: str) -> None:
    assert parse_exact(text) is None


@pytest.mark.parametrize(
    "text",
    ["16.0.4-302", "1.1.1x", "8u511-perf", "1.27.0-0", "1.8.0_442", "17.0.21+9"],
)
def test_parse_exact_keeps_real_versions(text: str) -> None:
    assert parse_exact(text) is not None


# 공지 72193처럼 계열마다 한 줄씩 적고 해결 버전을 따로 적은 표.
BRANCHES = [("15.5 이하", "15.5.5-014"), ("16.0", "16.0.4-302"), ("16.5", "16.5.0-780")]


@pytest.mark.parametrize(
    ("rows", "installed", "expected"),
    [
        (BRANCHES, "16.5", AFFECTED),
        (BRANCHES, "16.5.0-700", UNKNOWN),
        (BRANCHES, "16.5.0-780", SAFE),
        (BRANCHES, "16.0.1", UNKNOWN),
        (BRANCHES, "15.5.5-010", UNKNOWN),
        ([("18.20.0 미만", ""), ("22.24.0", "22.24.5")], "22.24.3", UNKNOWN),
        ([("18.20.0 미만", ""), ("22.24.0", "22.24.5")], "22.24.5", SAFE),
        ([("18.20.0 미만", ""), ("24.1.0", "")], "22.5.0", NO_DATA),
        ([("8.0", "")], "8.0.3", UNKNOWN),
        ([("8.0", "")], "8.0", AFFECTED),
        ([("8.0", "")], "8.1", NO_DATA),
        # 버전 하나의 해결 버전은 같은 계열(앞 두 자리)에만 근거가 된다.
        ([("22.3.0", "22.3.1"), ("24.2.0 미만", "")], "22.9.0", AFFECTED),
        ([("22.3.0", "22.3.1"), ("24.2.0 미만", "")], "22.3.2", SAFE),
        ([("22.3.x", "22.3.1"), ("24.2.0 미만", "")], "22.9.0", AFFECTED),
        ([("10.3.26", "10.3.27"), ("11.3.12", "11.3.13")], "10.5.0", NO_DATA),
        (BRANCHES, "16.0.4-302", SAFE),
        # "10 미만"은 10.0 계열을 고쳤다는 근거가 아니다.
        ([("8.3.1 이상 10 미만", ""), ("10.3", "")], "10.0.1", UNKNOWN),
        ([("8.3.1 이상 10.0.1 미만", ""), ("10.3", "")], "10.0.1", SAFE),
        # 자기 계열에 더 높은 취약 버전이 있거나, 자기 계열의 시작 전이면 알 수 없다.
        ([("22.23.0", ""), ("22.23.6", "")], "22.23.5", UNKNOWN),
        ([("2.43.3 이상 2.43.6 미만", ""), ("2.45.0", "")], "2.43.1", UNKNOWN),
        # "22.x"의 끝인 23은 23 계열을 나누는 기준이 아니다.
        (
            [("22.x 이하", ""), ("23.0.0 이상 23.5.0 미만", ""), ("24.2.0 미만", "")],
            "23.7.0",
            SAFE,
        ),
        # 15.1과 15SU5는 어느 쪽이 나중인지 알 수 없다.
        ([("15", "15SU5 이상")], "15.1", UNKNOWN),
        ([("2.4x 이하", "")], "2.4.5", UNKNOWN),
        ([("1.1.1k 이하", "")], "1.1.1w", SAFE),
        ([("8.0", "")], "9.0", NO_DATA),
        # Java SE 공지는 영향받는 버전과 해결 버전을 하나씩만 적는다.
        (
            [("17.0.21.0.3", "17.0.21.1"), ("21.0.13.0.3", "21.0.13.1")],
            "17.0.22",
            SAFE,
        ),
        (
            [("17.0.21.0.3", "17.0.21.1"), ("21.0.13.0.3", "21.0.13.1")],
            "17.0.20.1",
            UNKNOWN,
        ),
        (
            [("17.0.21.0.3", "17.0.21.1"), ("21.0.13.0.3", "21.0.13.1")],
            "11.0.29",
            NO_DATA,
        ),
    ],
)
def test_kisa_single_versions(
    rows: list[tuple[str, str]], installed: str, expected: Status
) -> None:
    assert evaluate(v(installed), kisa(*rows)).status is expected


@pytest.mark.parametrize(
    ("affected", "fixed", "installed", "expected"),
    [
        ("22.x.x 이하", "", "22.5.0", AFFECTED),
        ("22.xx 이하", "", "22.5.0", AFFECTED),
        ("20.0.0 이상 22.x.x 이하", "", "22.5.0", AFFECTED),
        ("9.0.x.x", "", "9.0.1.5", AFFECTED),
        ("9.0.x.x", "9.0.2.0300 이상", "9.0.1.5", AFFECTED),
        ("9.0.x.x", "9.0.2.0300 이상", "9.0.2.0300", SAFE),
        ("20.x, 22.x", "22.24.0", "20.5.0", AFFECTED),
        ("20.x, 22.x", "22.24.0", "22.24.0", SAFE),
        ("10.x 이하, 9.3 이하", "10.2", "10.0.3", AFFECTED),
        # 같은 계열에 더 낮은 수정 버전이 함께 있어도 계열 전체가 영향이라는 뜻이다.
        ("22.3.0 미만, 22.x 이하", "", "22.5.0", AFFECTED),
    ],
)
def test_kisa_wildcard(
    affected: str, fixed: str, installed: str, expected: Status
) -> None:
    assert evaluate(v(installed), kisa((affected, fixed))).status is expected


def test_next_branch_is_not_called_a_fix() -> None:
    outcome = evaluate(v("23.1"), kisa(("22.x 이하", "")))
    assert outcome.status is SAFE
    assert "수정됨" not in outcome.reason


@pytest.mark.parametrize(
    ("text", "installed", "expected"),
    [
        ("<= 22.x", "22.5.0", AFFECTED),
        ("<= 22.*", "22.5.0", AFFECTED),
        (">= 20.0.0, <= 22.x", "22.5.0", AFFECTED),
        (">= 20.x, < 22.0.0", "20.0.0", AFFECTED),
        # CVE-2020-5260에는 끝 버전 앞의 기호가 빠져 있다.
        (">= 2.19.0, 2.19.4", "2.19.4", AFFECTED),
        (">= 2.19.0, 2.19.4", "2.19.5", SAFE),
    ],
)
def test_cve_text_range(text: str, installed: str, expected: Status) -> None:
    parsed = cve_ranges({"versions": [{"version": text, "status": "affected"}]})
    assert parsed.readable
    assert evaluate(v(installed), parsed.ranges).status is expected


@pytest.mark.parametrize(
    "entry",
    [
        {"version": "0"},
        {"version": "0", "lessThan": "0"},
        {"version": "3.5", "lessThan": "3.2"},
        {"version": "0", "lessThanOrEqual": "22.0.0-22.23.9"},
        {"version": "<= 22.0.0-22.23.9"},
        {"version": "= 3.0-3.5.4"},
        # 앞 두 자리가 다르면 빠진 기호가 무엇인지 알 수 없다.
        {"version": ">= 2.19.0, 2.30.1"},
        {"version": "3.5", "lessThan": "3.2", "status": "unknown"},
        {
            "version": "0",
            "lessThan": "9.0",
            "status": "unaffected",
            "changes": [{"at": "4.0", "status": "affected"}],
        },
    ],
)
def test_cve_unclear_entry_is_unreadable(entry: dict[str, object]) -> None:
    other = {"version": "1.0", "lessThan": "2.0", "status": "affected"}
    parsed = cve_ranges({"versions": [other, {"status": "affected", **entry}]})
    assert not parsed.readable


def test_cve_listed_version_only_is_unknown_for_others() -> None:
    parsed = cve_ranges({"versions": [{"version": "17.0.21", "status": "affected"}]})
    assert parsed.readable
    ranges = parsed.ranges
    assert evaluate(v("17.0.21"), ranges).status is AFFECTED
    assert evaluate(v("17.0.20.1"), ranges).status is UNKNOWN


def test_cve_same_start_and_end_means_everything_below() -> None:
    entry = {"version": "157.0.1", "lessThan": "157.0.1", "status": "affected"}
    parsed = cve_ranges({"versions": [entry]})
    assert parsed.readable
    ranges = parsed.ranges
    assert evaluate(v("156.0.9"), ranges).status is AFFECTED
    assert evaluate(v("157.0.1"), ranges).status is SAFE


def test_cve_change_at_end_is_readable() -> None:
    entry = {
        "version": "0",
        "lessThan": "12.0.0.4426",
        "status": "affected",
        "changes": [{"at": "12.0.0.4426", "status": "unaffected"}],
    }
    parsed = cve_ranges({"versions": [entry]})
    assert parsed.readable
    ranges = parsed.ranges
    assert evaluate(v("12.0.0.4204"), ranges).status is AFFECTED
    assert evaluate(v("12.0.0.4426"), ranges).status is SAFE


def test_cve_change_in_middle_is_unsure() -> None:
    entry = {
        "version": "10.2.0",
        "lessThan": "10.2.18-h16",
        "status": "affected",
        "changes": [{"at": "10.2.7-h42", "status": "unaffected"}],
    }
    parsed = cve_ranges({"versions": [entry]})
    assert not parsed.ranges
    assert parsed.unsure[0].contains(v("10.2.9"))


def test_cve_text_lists_single_versions() -> None:
    entries = [
        {"version": text, "status": "affected"}
        for text in ("= 2.45.0", ">= 2.43.0, < 2.43.4", "< 2.39.4")
    ]
    parsed = cve_ranges({"versions": entries})
    assert parsed.readable
    results = {
        "2.45.0": AFFECTED,
        "2.43.1": AFFECTED,
        # 2.43 계열의 줄이 따로 있으므로 2.45.0은 다른 계열의 이야기다.
        "2.43.5": SAFE,
        "2.44.0": UNKNOWN,
        "2.46.0": SAFE,
    }
    for text, expected in results.items():
        assert evaluate(v(text), parsed.ranges).status is expected


@pytest.mark.parametrize("value", [None, []])
def test_empty_lists_are_unreadable(value: object) -> None:
    assert not cve_ranges({"versions": value}).readable
    assert not osv_ranges([{"ranges": value}]).readable
    assert not osv_ranges([{"ranges": [{"events": value}]}]).readable


def test_cve_unknown_status_is_unsure() -> None:
    entry = {"version": "24.0.0", "lessThan": "24.5.0", "status": "unknown"}
    assert cve_ranges({"versions": [entry]}).unsure


def test_cve_wildcard_end_covers_whole_branch() -> None:
    entries = [
        {"version": "22.0", "lessThan": "22.*", "status": "affected"},
        {"version": "24.0", "lessThan": "24.24.0", "status": "affected"},
    ]
    ranges = cve_ranges({"versions": entries}).ranges
    outcome = evaluate(v("22.5.0"), ranges)
    assert outcome.status is AFFECTED
    assert outcome.fixed is None
    assert evaluate(v("24.24.0"), ranges).status is SAFE
    assert evaluate(v("25.0.0"), ranges).status is SAFE


def test_cve_text_range_is_readable() -> None:
    entry = {"version": ">= 2.28.0, < 2.28.6", "status": "affected"}
    parsed = cve_ranges({"versions": [entry]})
    assert parsed.readable
    ranges = parsed.ranges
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
    parsed = osv_ranges(OSV)
    assert parsed.readable
    ranges = parsed.ranges
    assert evaluate(v(installed), ranges, complete=True).status is expected


def test_listed_versions_of_other_branches_are_ignored() -> None:
    # CVE-2026-113408 원본은 계열마다 마지막 취약 버전만 하나씩 적었다.
    entries = [{"version": text} for text in ("2.50.1", "2.51.2", "2.56.0")]
    ranges = cve_ranges({"versions": entries}).ranges
    assert evaluate(v("2.50.2"), ranges).status is NO_DATA
    assert evaluate(v("2.50.0"), ranges).status is UNKNOWN
    assert evaluate(v("2.53.0"), ranges).status is UNKNOWN


def test_cve_all_versions_is_affected() -> None:
    parsed = cve_ranges({"versions": [{"version": "All versions"}]})
    assert parsed.readable
    assert evaluate(v("1.26.11"), parsed.ranges).status is AFFECTED


@pytest.mark.parametrize("affected", [{"ranges": [{"events": []}]}, {}])
def test_osv_empty_part_is_unreadable(affected: dict[str, object]) -> None:
    assert not osv_ranges([*OSV, affected]).readable


@pytest.mark.parametrize("starts", [("0", "3.12.0"), ("3.12.0", "0")])
def test_osv_repeated_start_keeps_lowest(starts: tuple[str, str]) -> None:
    events = [*({"introduced": start} for start in starts), {"fixed": "3.12.11"}]
    ranges = osv_ranges([{"ranges": [{"events": events}]}]).ranges
    assert evaluate(v("3.10.2"), ranges, complete=True).status is AFFECTED


def test_osv_unsorted_start_is_unreadable() -> None:
    # 3.12.0부터의 구간이 어디서 끝나는지 알 수 없다.
    events = [{"introduced": "3.12.0"}, {"introduced": "0"}, {"fixed": "3.11.5"}]
    assert not osv_ranges([{"ranges": [{"events": events}]}]).readable


def test_osv_version_list_is_unreadable() -> None:
    assert not osv_ranges([{**OSV[0], "versions": ["9.9"]}]).readable


def test_osv_before_introduced_is_safe_only_when_complete() -> None:
    parsed = osv_ranges(
        [{"ranges": [{"events": [{"introduced": "3.13.0"}, {"fixed": "3.13.4"}]}]}]
    )
    assert parsed.readable
    ranges = parsed.ranges
    assert evaluate(v("3.12.10"), ranges, complete=True).status is SAFE
    assert evaluate(v("3.12.10"), ranges).status is NO_DATA


def test_range_without_fix_is_affected() -> None:
    parsed = osv_ranges([{"ranges": [{"events": [{"introduced": "1.0"}]}]}])
    assert parsed.readable
    ranges = parsed.ranges
    outcome = evaluate(v("9.0"), ranges)
    assert outcome.status is AFFECTED
    assert outcome.fixed is None
