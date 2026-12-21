"""제품 연결, 자료 합치기, Windows 판정 시험."""

from datetime import date
from typing import Any

import pytest

from kisa_secmatch.inventory import App, WindowsInfo
from kisa_secmatch.judge.apps import combine, cve_evidence, kisa_evidence
from kisa_secmatch.judge.windows import (
    judge_windows,
    msrc_product_name,
    servicing_ended,
)
from kisa_secmatch.models import (
    CveRecord,
    Evidence,
    Notice,
    NoticeRow,
    Outcome,
    Status,
    Verdict,
)
from kisa_secmatch.products import Product, load_products
from kisa_secmatch.versions import Version, parse


def v(text: str) -> Version:
    version = parse(text)
    assert version is not None
    return version


def product(name: str) -> Product:
    return next(item for item in load_products() if item.name == name)


def evidence(*statuses: Status) -> list[Evidence]:
    return [Evidence("자료", "", "", Outcome(status, "이유")) for status in statuses]


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ([Status.AFFECTED], Verdict.AFFECTED),
        ([Status.AFFECTED, Status.UNKNOWN], Verdict.AFFECTED),
        ([Status.AFFECTED, Status.NO_DATA], Verdict.AFFECTED),
        ([Status.AFFECTED, Status.NOT_AFFECTED], Verdict.CHECK),
        ([Status.NOT_AFFECTED, Status.UNKNOWN], Verdict.CHECK),
        ([Status.NOT_AFFECTED, Status.NO_DATA], Verdict.NOT_AFFECTED),
        ([Status.NO_DATA], Verdict.CHECK),
        ([Status.NOT_AFFECTED, Status.NOT_AFFECTED], Verdict.NOT_AFFECTED),
        ([Status.UNKNOWN], Verdict.CHECK),
        ([], Verdict.CHECK),
    ],
)
def test_combine(statuses: list[Status], expected: Verdict) -> None:
    assert combine(evidence(*statuses))[0] is expected


@pytest.mark.parametrize(
    ("silent_before_start", "expected"),
    [(True, Verdict.NOT_AFFECTED), (False, Verdict.CHECK)],
)
def test_combine_start_version_needs_agreement(
    silent_before_start: bool, expected: Verdict
) -> None:
    items = [
        Evidence("KISA", "", "", Outcome(Status.NOT_AFFECTED, "", before_start=True)),
        Evidence(
            "CVE",
            "",
            "",
            Outcome(Status.NO_DATA, "", before_start=silent_before_start),
        ),
    ]
    assert combine(items)[0] is expected


@pytest.mark.parametrize(
    ("name", "publisher", "version", "file_version", "expected"),
    [
        ("Node.js", "Node.js Foundation", "22.23.5", "", ("Node.js", "22.23.5")),
        (
            "Python 3.12.10 (64-bit)",
            "Python Software Foundation",
            "3.12.10150.0",
            "",
            ("Python", "3.12.10"),
        ),
        (
            "한컴오피스 2022 한글",
            "Hancom",
            "12.0.0.1",
            "12.0.0.4204",
            ("한컴오피스 2022", "12.0.0.4204"),
        ),
        ("Git", "The Git Development Community", "2.56.1", "", ("Git", "2.56.1")),
    ],
)
def test_product_version(
    name: str,
    publisher: str,
    version: str,
    file_version: str,
    expected: tuple[str, str],
) -> None:
    app = App(name, version, publisher, "machine64", file_version)
    found = [
        (p.name, p.version_text(app)) for p in load_products() if p.matches_app(app)
    ]
    assert found == [expected]


@pytest.mark.parametrize(
    "name", ["Node.js Tools", "Python 3.12.10 Test Suite (64-bit)", "GitHub CLI"]
)
def test_similar_name_is_not_matched(name: str) -> None:
    app = App(name, "1.0", "Python Software Foundation", "machine64", "")
    assert not [p for p in load_products() if p.matches_app(app)]


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("Google Chrome", "o Chrome에서 발생하는 취약점"),
        ("Python", "o Python에서 발생하는 취약점"),
        ("Java SE (Oracle JDK)", "Oracle Java SE의 취약점"),
        ("Java SE (Oracle JDK)", "JDK를 사용하는 경우"),
        ("Go", "Go의 표준 라이브러리"),
        ("한컴오피스 2022", "한글 2022 취약점"),
        ("한컴오피스 2022", "한컴\xa0오피스 취약점"),
    ],
)
def test_name_before_korean_particle_is_found(name: str, text: str) -> None:
    assert product(name).mentioned_in(text)


@pytest.mark.parametrize(
    ("name", "vendor", "cve_product"),
    [
        ("Node.js", "nodejs", "node"),
        ("Node.js", "Node.js", "Node.js"),
        ("Go", "Go standard library", "net/http"),
        ("Go", "Golang", "Go"),
    ],
)
def test_original_product_names(name: str, vendor: str, cve_product: str) -> None:
    assert product(name).matches_cve(vendor, cve_product)


@pytest.mark.parametrize(
    ("name", "text"),
    [("Go", "Google Cloud"), ("Git", "GitLab의 취약점"), ("Python", "MicroPython의")],
)
def test_longer_name_is_not_found(name: str, text: str) -> None:
    assert not product(name).mentioned_in(text)


def notice(*rows: NoticeRow) -> Notice:
    cves = tuple(cve for row in rows for cve in row.cves)
    return Notice("1", "시험 공지", "https://example.org", "2026-01-01", cves, rows)


def test_kisa_other_product_is_ignored() -> None:
    row = NoticeRow(("CVE-2026-0001",), "GraalVM for JDK", "17.0.21 이하", "")
    java = product("Java SE (Oracle JDK)")
    assert kisa_evidence(java, v("17.0.20"), "CVE-2026-0001", notice(row)) is None


def test_kisa_unreadable_row_prevents_safe() -> None:
    rows = [
        NoticeRow(("CVE-2026-0001",), "Node.js", "22.24.0 미만", "22.24.0"),
        NoticeRow(("CVE-2026-0001",), "Node.js", "일부 버전", ""),
    ]
    found = kisa_evidence(
        product("Node.js"), v("22.24.0"), "CVE-2026-0001", notice(*rows)
    )
    assert found is not None
    assert found.outcome.status is Status.UNKNOWN


OTHER = NoticeRow(("CVE-2026-0002",), "Node.js", "22.23.5 미만", "22.23.5")


@pytest.mark.parametrize(
    ("installed", "others", "expected"),
    [
        # 22 계열을 살펴본 공지에서 이 취약점에는 24 계열만 적었다.
        ("22.23.5", (OTHER,), Status.NOT_AFFECTED),
        # 20 계열은 공지 어디에도 없어 살펴봤는지 알 수 없다.
        ("20.1.0", (OTHER,), Status.NO_DATA),
        ("22.23.5", (), Status.NO_DATA),
        ("24.22.1", (OTHER,), Status.AFFECTED),
    ],
)
def test_kisa_branch_listed_only_for_other_cve(
    installed: str, others: tuple[NoticeRow, ...], expected: Status
) -> None:
    row = NoticeRow(
        ("CVE-2026-0001",), "Node.js", "24.22.0 이상 24.22.3 미만", "24.22.3"
    )
    found = kisa_evidence(
        product("Node.js"), v(installed), "CVE-2026-0001", notice(row, *others)
    )
    assert found is not None
    assert found.outcome.status is expected


def test_kisa_own_branch_is_not_taken_as_other_cve() -> None:
    # 이 취약점의 줄에도 22 계열이 있으면 "다른 취약점에만 적혀 있음"이 아니다.
    rows = [
        NoticeRow(("CVE-2026-0001",), "Node.js", "22.3.0", ""),
        NoticeRow(("CVE-2026-0001",), "Node.js", "24.0.0 이상 24.5.0 미만", "24.5.0"),
        NoticeRow(("CVE-2026-0002",), "Node.js", "22.9.0 미만", "22.9.0"),
    ]
    found = kisa_evidence(
        product("Node.js"), v("22.5.0"), "CVE-2026-0001", notice(*rows)
    )
    assert found is not None
    assert found.outcome.status is not Status.NOT_AFFECTED


def test_kisa_second_number_branch_needs_own_row() -> None:
    # Python은 둘째 자리가 계열이다. 3.9는 공지 어디에도 없다.
    rows = [
        NoticeRow(("CVE-2026-0001",), "Python", "3.13.0 이상 3.13.5 미만", "3.13.5"),
        NoticeRow(("CVE-2026-0002",), "Python", "3.14.0 이상 3.14.2 미만", "3.14.2"),
    ]
    found = kisa_evidence(product("Python"), v("3.9.5"), "CVE-2026-0001", notice(*rows))
    assert found is not None
    assert found.outcome.status is Status.NO_DATA


@pytest.mark.parametrize(
    ("default", "expected"), [("unaffected", True), ("unknown", False), (None, False)]
)
def test_cve_default_status_decides_unlisted_branch(
    default: str | None, expected: bool
) -> None:
    entry = {"version": "24.0.0", "lessThan": "24.22.3", "status": "affected"}
    item: dict[str, Any] = {"vendor": "nodejs", "product": "node", "versions": [entry]}
    if default:
        item["defaultStatus"] = default
    record = CveRecord((item,))
    found = cve_evidence(product("Node.js"), v("22.5.0"), "CVE-2026-0001", record)
    assert found is not None
    assert found.outcome.before_start is expected


def test_cve_item_order_does_not_change_result() -> None:
    later = {"version": "24.0.0", "lessThan": "24.5.0"}
    early = {"version": "20.0.0", "lessThan": "20.9.0"}
    items = [
        {
            "vendor": "nodejs",
            "product": "node",
            "defaultStatus": "unaffected",
            "versions": versions,
        }
        for versions in ([later], [early, later])
    ]
    for order in (items, items[::-1]):
        found = cve_evidence(
            product("Node.js"), v("22.5.0"), "CVE-2026-0001", CveRecord(tuple(order))
        )
        assert found is not None
        assert not found.outcome.before_start


def test_kisa_single_version_of_other_branch_is_not_safe() -> None:
    row = NoticeRow(("CVE-2026-0001",), "Node.js", "24.22.0", "24.22.3")
    found = kisa_evidence(
        product("Node.js"), v("22.23.5"), "CVE-2026-0001", notice(row, OTHER)
    )
    assert found is not None
    assert found.outcome.status is Status.NO_DATA


def test_kisa_row_without_cve_uses_notice_cves() -> None:
    rows = (NoticeRow((), "Node.js", "22.24.0 미만", "22.24.0"),)
    found = kisa_evidence(
        product("Node.js"),
        v("22.23.5"),
        "CVE-2026-0001",
        Notice("1", "", "", "", ("CVE-2026-0001",), rows),
    )
    assert found is not None
    assert found.outcome.status is Status.AFFECTED


def node_item(**values: Any) -> dict[str, Any]:
    entry = {"version": "22.0.0", "status": "affected", **values}
    return {"vendor": "nodejs", "product": "node", "versions": [entry]}


def test_cve_worst_item_is_used() -> None:
    items = (node_item(lessThan="22.1.0"), node_item(lessThan="22.24.0"))
    for order in (items, items[::-1]):
        found = cve_evidence(
            product("Node.js"), v("22.23.5"), "CVE-2026-0001", CveRecord(order)
        )
        assert found is not None
        assert found.outcome.status is Status.AFFECTED


def test_cve_split_branch_is_not_safe() -> None:
    changes = [{"at": "22.10.0", "status": "unaffected"}]
    record = CveRecord((node_item(lessThan="22.24.0", changes=changes),))
    found = cve_evidence(product("Node.js"), v("22.23.5"), "CVE-2026-0001", record)
    assert found is not None
    assert found.outcome.status is Status.UNKNOWN


def test_cve_unsure_end_is_not_passed() -> None:
    item = {
        "vendor": "nodejs",
        "product": "node",
        "versions": [
            {"version": "1.0", "lessThan": "2.0", "status": "affected"},
            {"version": "0", "lessThanOrEqual": "12.0", "status": "unknown"},
        ],
    }
    found = cve_evidence(
        product("Node.js"), v("12.0.0.4204"), "CVE-2026-0001", CveRecord((item,))
    )
    assert found is not None
    assert found.outcome.status is Status.UNKNOWN


def test_cve_default_affected_covers_unlisted_version() -> None:
    item = {**node_item(), "defaultStatus": "affected"}
    record = CveRecord((item,))
    found = cve_evidence(product("Node.js"), v("22.23.5"), "CVE-2026-0001", record)
    assert found is not None
    assert found.outcome.status is Status.UNKNOWN


def test_cve_default_affected_prevents_safe() -> None:
    item = {
        "vendor": "nodejs",
        "product": "node",
        "defaultStatus": "affected",
        "versions": [{"version": "0", "lessThan": "22.24.0", "status": "affected"}],
    }
    record = CveRecord((item,))
    found = cve_evidence(product("Node.js"), v("22.24.0"), "CVE-2026-0001", record)
    assert found is not None
    assert found.outcome.status is Status.UNKNOWN


def windows(build: str, kind: str = "Client", name: str = "Windows 10 Pro") -> Any:
    return WindowsInfo("24H2", build, kind, "AMD64", name)


def msrc(*fixes: tuple[str, str, str]) -> dict[str, Any]:
    return {
        "ProductTree": {
            "FullProductName": [
                {
                    "ProductID": "1",
                    "Value": "Windows 11 Version 24H2 for x64-based Systems",
                }
            ]
        },
        "Vulnerability": [
            {
                "CVE": "CVE-2026-0001",
                "ProductStatuses": [{"ProductID": ["1"], "Type": 3}],
                "Remediations": [
                    {
                        "SubType": kind,
                        "FixedBuild": build,
                        "Description": {"Value": kb},
                        "ProductID": ["1"],
                    }
                    for kind, build, kb in fixes
                ],
            }
        ],
    }


DOCUMENT = msrc(
    ("Security Update", "10.0.26100.10251", "5000001"),
    ("Security Hotpatch Update", "10.0.26100.10187", "5000002"),
)


@pytest.mark.parametrize(
    ("build", "updates", "expected"),
    [
        ("26100.10251", set(), Status.NOT_AFFECTED),
        ("26100.10100", set(), Status.AFFECTED),
        # 일반 업데이트만 설치한 PC도 핫패치 기준은 넘을 수 있다.
        ("26100.10248", set(), Status.UNKNOWN),
        ("26100.10187", {"KB5000002"}, Status.NOT_AFFECTED),
        ("22621.9999", set(), Status.UNKNOWN),
    ],
)
def test_windows_build(build: str, updates: set[str], expected: Status) -> None:
    results = judge_windows(windows(build), frozenset(updates), DOCUMENT)
    assert results is not None
    assert results[0].outcome.status is expected


def test_windows_servicing_stack_build_is_not_a_fix() -> None:
    document = msrc(
        ("Servicing Stack Update", "10.0.26100.10100", "5000003"),
        ("Security Update", "10.0.26100.10251", "5000001"),
    )
    results = judge_windows(windows("26100.10200"), frozenset(), document)
    assert results is not None
    assert results[0].outcome.status is Status.AFFECTED


@pytest.mark.parametrize(
    ("updates", "expected"),
    [({"KB5000003"}, Status.NOT_AFFECTED), (set(), Status.UNKNOWN)],
)
def test_windows_servicing_stack_only_uses_update_number(
    updates: set[str], expected: Status
) -> None:
    document = msrc(("Servicing Stack Update", "10.0.26100.10100", "5000003"))
    results = judge_windows(windows("26100.10200"), frozenset(updates), document)
    assert results is not None
    assert results[0].outcome.status is expected
    assert "KB5000003" in results[0].outcome.reason


def test_windows_not_in_document_is_none() -> None:
    info = WindowsInfo("22H2", "22621.1", "Client", "AMD64", "Windows 10 Pro")
    assert judge_windows(info, frozenset(), DOCUMENT) is None


@pytest.mark.parametrize(
    ("info", "expected"),
    [
        (windows("26100.1"), "Windows 11 Version 24H2 for x64-based Systems"),
        (
            windows("26100.1", "Server", "Windows Server 2025 Standard"),
            "Windows Server 2025",
        ),
        (
            windows("20348.1", "Server Core", "Windows Server 2022 Datacenter"),
            "Windows Server 2022 (Server Core installation)",
        ),
        # Windows 10은 연장 지원 고객을 위해 자료에 남아 있다.
        (
            WindowsInfo("22H2", "19045.1", "Client", "AMD64", "Windows 10 Pro"),
            "Windows 10 Version 22H2 for x64-based Systems",
        ),
        (
            WindowsInfo("22H2", "19045.1", "Client", "x86", "Windows 10 Pro"),
            "Windows 10 Version 22H2 for 32-bit Systems",
        ),
        (
            WindowsInfo("1809", "17763.1", "Client", "ARM64", "Windows 10 IoT"),
            "Windows 10 Version 1809 for ARM64-based Systems",
        ),
        (WindowsInfo("", "17763.1", "Client", "AMD64", "Windows 10 LTSC"), None),
        (WindowsInfo("22H2", "19045.1", "Client", "IA64", "Windows 10 Pro"), None),
    ],
)
def test_msrc_product_name(info: WindowsInfo, expected: str | None) -> None:
    assert msrc_product_name(info) == expected


DAY = date(2026, 12, 21)


@pytest.mark.parametrize(
    ("version", "build", "kind", "edition", "today", "ended"),
    [
        # Home과 Pro는 24개월, Enterprise와 Education은 36개월
        ("24H2", "26100.1", "Client", "Windows 10 Pro", DAY, True),
        ("24H2", "26100.1", "Client", "Windows 10 Home", date(2026, 11, 30), False),
        ("24H2", "26100.1", "Client", "Windows 10 Home", date(2026, 12, 1), True),
        ("24H2", "26100.1", "Client", "Windows 10 Pro Education", DAY, True),
        ("24H2", "26100.1", "Client", "Windows 10 Pro for Workstations", DAY, True),
        ("24H2", "26100.1", "Client", "Windows 10 Enterprise", DAY, False),
        ("24H2", "26100.1", "Client", "Windows 10 Education", DAY, False),
        ("24H2", "26100.1", "Client", "Windows 10 Enterprise", date(2027, 12, 1), True),
        ("23H2", "22631.1", "Client", "Windows 10 Pro", date(2025, 12, 1), True),
        ("25H2", "26200.1", "Client", "Windows 10 Pro", DAY, False),
        # 장기 지원 버전과 하반기가 아닌 버전은 이 정책을 따르지 않는다.
        ("24H2", "26100.1", "Client", "Windows 10 Enterprise LTSC 2024", DAY, False),
        ("26H1", "28000.1", "Client", "Windows 10 Pro", date(2030, 1, 1), False),
        ("24H2", "26100.1", "Server", "Windows Server 2025 Standard", DAY, False),
        # Windows 10의 일반 에디션은 22H2만 연장 지원을 받는다.
        ("21H2", "19044.1", "Client", "Windows 10 Enterprise", DAY, True),
        ("21H2", "19044.1", "Client", "Windows 10 Enterprise LTSC 2021", DAY, False),
        ("1607", "14393.1", "Client", "Windows 10 Enterprise 2016 LTSB", DAY, False),
        ("22H2", "19045.1", "Client", "Windows 10 Home", DAY, False),
        ("", "17763.1", "Client", "Windows 10 Enterprise", DAY, False),
    ],
)
def test_servicing_ended(
    version: str, build: str, kind: str, edition: str, today: date, ended: bool
) -> None:
    info = WindowsInfo(version, build, kind, "AMD64", edition)
    assert bool(servicing_ended(info, today)) is ended
