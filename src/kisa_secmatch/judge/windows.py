"""Windows 누적 업데이트의 빌드 번호를 MSRC 자료와 비교한다."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from typing import Any

from kisa_secmatch.inventory import WindowsInfo
from kisa_secmatch.models import Outcome, Status
from kisa_secmatch.versions import Version, parse

# MSRC 제품 이름의 끝부분. Windows 11에는 32비트가 없다.
_ARCHITECTURES = {
    "AMD64": "x64-based Systems",
    "ARM64": "ARM64-based Systems",
    "x86": "32-bit Systems",
}
_FIRST_WINDOWS_11 = 22000
_KNOWN_AFFECTED = 3
# 같은 달 자료에서 다른 Windows에 견줘 수정이 이 비율보다 적으면 지원이 끝난 것이다.
# 2024년 10월부터 2026년 12월 사이의 문서 8개에서 지원 중인 버전은 39% 이상, 지원이
# 끝난 다음 달의 버전은 5.3% 이하였다. 지원이 끝난 뒤에도 이미 고친 취약점이 늦게
# 공개되면 수정으로 남는다.
_SUPPORTED_SHARE = 0.2
# 수정이 이보다 적은 달은 비율로 판단하기에 건수가 너무 적다.
_ENOUGH_FIXES = 20
_WINDOWS_PRODUCT = re.compile(r"Windows (?:10|11|Server) .{1,80}", re.IGNORECASE)
# Microsoft의 서비스 정책. 하반기에 나오는 버전은 Home, Pro, Pro Education, Pro for
# Workstations, SE가 24개월, Enterprise, Education, IoT Enterprise가 36개월 지원된다.
# https://learn.microsoft.com/lifecycle/faq/windows
_LONG_EDITION = re.compile(r"\b(?:Enterprise|Education)\b")
_SHORT_EDITION = re.compile(r"\bPro Education\b|\bSE\b")
_LONG_TERM = re.compile(r"\bLTS[BC]\b")
_SECOND_HALF = re.compile(r"(\d\d)H2")

type Fix = Mapping[str, Any]


@dataclass(frozen=True)
class MicrosoftResult:
    """CVE 하나와 설치된 Windows나 Microsoft 제품을 비교한 결과."""

    cve: str
    outcome: Outcome
    update: str
    # 핫패치의 수정 빌드는 넘었지만 핫패치 설치를 확인하지 못함
    hotpatch: bool = False


def msrc_product_name(info: WindowsInfo) -> str | None:
    """수집한 값으로 MSRC의 제품 이름을 만든다.

    레지스트리의 ProductName은 Windows 11에서도 "Windows 10"으로 나오므로
    클라이언트는 빌드 번호로 구분한다.
    """
    if info.installation_type == "Client":
        old = int(info.build.split(".")[0]) < _FIRST_WINDOWS_11
        arch = _ARCHITECTURES.get(info.architecture)
        if arch is None or not info.display_version:
            return None
        return f"Windows {10 if old else 11} Version {info.display_version} for {arch}"
    words = info.product_name.split()
    if words[:2] != ["Windows", "Server"] or len(words) < 3:
        return None
    name = " ".join(words[:4] if words[3:4] == ["R2"] else words[:3])
    core = info.installation_type == "Server Core"
    return f"{name} (Server Core installation)" if core else name


def windows_release(info: WindowsInfo) -> str | None:
    """.NET Framework 자료의 제품 이름에 쓰는 Windows 이름을 만든다."""
    if info.installation_type == "Client":
        old = int(info.build.split(".")[0]) < _FIRST_WINDOWS_11
        return f"Windows {10 if old else 11} version {info.display_version}"
    name = msrc_product_name(info)
    return name.removesuffix(" (Server Core installation)") if name else None


def servicing_ended(info: WindowsInfo, today: date) -> str:
    """에디션의 지원 기간이 끝났으면 이유를 돌려준다. 아니면 빈 문자열이다.

    같은 버전이라도 Enterprise가 지원 중이면 자료에 수정이 계속 나오므로, 수정
    건수로는 Home과 Pro의 지원 종료를 알 수 없다.
    """
    if info.installation_type != "Client" or _LONG_TERM.search(info.product_name):
        return ""
    if int(info.build.split(".")[0]) < _FIRST_WINDOWS_11:
        if info.display_version in ("22H2", ""):
            return ""
        # Windows 10은 22H2가 마지막 버전이고, 일반 에디션은 22H2만 연장 지원을 받는다.
        version = info.display_version
        return f"LTSC가 아닌 Windows 10은 22H2만 지원됨. {version}는 지원이 끝남"
    match = _SECOND_HALF.fullmatch(info.display_version)
    if match is None:
        return ""
    long = _LONG_EDITION.search(info.product_name) and not _SHORT_EDITION.search(
        info.product_name
    )
    # 10월이나 11월에 끝나므로 그달이 지난 뒤에 알린다.
    last = date(2000 + int(match.group(1)) + (3 if long else 2), 11, 30)
    if today <= last:
        return ""
    months = 36 if long else 24
    return (
        f"이 에디션의 {info.display_version}는 지원 기간({months}개월)이 "
        f"{last.year}년에 끝남. 새 버전으로 업데이트해야 함"
    )


@dataclass(frozen=True)
class Support:
    """같은 달 자료에서 이 Windows와 다른 Windows의 수정 건수."""

    own: int
    most: int

    @property
    def ended(self) -> bool:
        """다른 Windows에 견줘 수정이 거의 없어 지원이 끝난 것으로 보이는지 확인한다."""
        return self.most >= _ENOUGH_FIXES and self.own < self.most * _SUPPORTED_SHARE


def count_fixes(info: WindowsInfo, document: Mapping[str, Any]) -> Support | None:
    """이 Windows와 수정이 가장 많은 Windows의 수정 건수를 센다.

    지원이 끝난 Windows는 자료에서 바로 빠지거나, 이미 고친 취약점이 늦게 공개된 것만
    남는다. 지원 종료일을 따로 적어 두지 않고 수정 건수로 알아본다. 문서에 Windows가
    하나도 없으면 ``None``이다.
    """
    name = msrc_product_name(info)
    windows = {
        item["ProductID"]: item["Value"].casefold()
        for item in document["ProductTree"]["FullProductName"]
        if _WINDOWS_PRODUCT.fullmatch(item["Value"])
    }
    if name is None or not windows:
        return None
    counts = dict.fromkeys(windows.values(), 0)
    for item in document["Vulnerability"]:
        fixed = {
            windows[product]
            for fix in item.get("Remediations") or []
            if fix.get("FixedBuild")
            for product in fix["ProductID"]
            if product in windows
        }
        for product in fixed:
            counts[product] += 1
    return Support(counts.get(name.casefold(), 0), max(counts.values()))


def judge_windows(
    info: WindowsInfo, updates: frozenset[str], document: Mapping[str, Any]
) -> list[MicrosoftResult] | None:
    """월간 문서 하나와 비교한다. 이 Windows가 문서에 없으면 ``None``이다."""
    name = msrc_product_name(info)
    ids = {
        item["ProductID"]
        for item in document["ProductTree"]["FullProductName"]
        if name is not None and item["Value"].casefold() == name.casefold()
    }
    if not ids:
        return None
    results = []
    for item in document["Vulnerability"]:
        fixes = [
            fix
            for fix in item.get("Remediations") or []
            if fix.get("FixedBuild") and ids & set(fix["ProductID"])
        ]
        builds = [fix for fix in fixes if not _is_servicing_stack(fix)]
        if builds:
            results.append(_judge(item["CVE"], info.build, updates, builds))
        elif fixes:
            results.append(_judge_servicing_stack(item["CVE"], updates, fixes))
        elif is_affected(item, ids):
            # 패치가 아직 없거나 자료에 빌드가 빠진 취약점을 조용히 버리지 않는다.
            outcome = Outcome(Status.UNKNOWN, "수정 빌드가 적혀 있지 않음")
            results.append(MicrosoftResult(item["CVE"], outcome, ""))
    return results


def newest_regular_build(
    info: WindowsInfo, document: Mapping[str, Any]
) -> Version | None:
    """이 Windows의 일반 누적 업데이트 가운데 문서에 나온 가장 높은 빌드를 구한다."""
    name = msrc_product_name(info)
    ids = {
        item["ProductID"]
        for item in document["ProductTree"]["FullProductName"]
        if name is not None and item["Value"].casefold() == name.casefold()
    }
    family = info.build.split(".")[0]
    builds = [
        version
        for item in document["Vulnerability"]
        for fix in item.get("Remediations") or []
        if fix.get("FixedBuild")
        and ids & set(fix["ProductID"])
        and not _is_hotpatch(fix)
        and not _is_servicing_stack(fix)
        and _build(fix).split(".")[0] == family
        and (version := parse(_build(fix))) is not None
    ]
    return max(builds, default=None)


def _judge(
    cve: str, build: str, updates: frozenset[str], fixes: list[Fix]
) -> MicrosoftResult:
    """일반 업데이트와 핫패치의 수정 빌드를 나눠 비교한다.

    핫패치의 수정 빌드가 더 낮다. 그 사이의 빌드는 일반 업데이트만 설치했다면
    취약하므로, 핫패치 설치를 확인하지 못하면 판정하지 않는다.
    """
    regular = [fix for fix in fixes if not _is_hotpatch(fix)]
    hotpatch = [fix for fix in fixes if _is_hotpatch(fix)]
    main = (regular or hotpatch)[0]
    update = fix_update(main)

    def result(
        status: Status, reason: str, fixed: Version | None, hotpatch: bool = False
    ) -> MicrosoftResult:
        return MicrosoftResult(cve, Outcome(status, reason, fixed), update, hotpatch)

    installed = parse(build)
    family = build.split(".")[0]
    if installed is None or any(_build(f).split(".")[0] != family for f in fixes):
        return result(Status.UNKNOWN, "빌드 계열이 자료와 다름", None)
    for fix in regular:
        fixed = parse(_build(fix))
        if fixed is not None and installed >= fixed:
            return result(Status.NOT_AFFECTED, f"{fixed} 이상", fixed)
    for fix in hotpatch:
        fixed = parse(_build(fix))
        if fixed is None or installed < fixed:
            continue
        if fix_update(fix) in updates:
            reason = f"핫패치 {fix_update(fix)} 설치됨"
            return result(Status.NOT_AFFECTED, reason, fixed)
        reason = "핫패치 기준은 넘었지만 설치 여부를 확인하지 못함"
        return result(Status.UNKNOWN, reason, None, hotpatch=True)
    fixed = parse(_build(main))
    return result(Status.AFFECTED, f"{fixed} 미만", fixed)


def _judge_servicing_stack(
    cve: str, updates: frozenset[str], fixes: list[Fix]
) -> MicrosoftResult:
    """서비스 스택 업데이트로만 고치는 취약점을 설치된 업데이트 번호로 판정한다.

    서비스 스택의 버전은 Windows의 빌드 번호와 따로 올라가 비교할 수 없다.
    """
    numbers = [number for fix in fixes if (number := fix_update(fix))]
    found = next((number for number in numbers if number in updates), None)
    if found:
        outcome = Outcome(Status.NOT_AFFECTED, f"서비스 스택 업데이트 {found} 설치됨")
        return MicrosoftResult(cve, outcome, found)
    names = ", ".join(numbers) or "번호 없음"
    reason = f"서비스 스택 업데이트({names}) 설치 여부를 확인하지 못함"
    return MicrosoftResult(cve, Outcome(Status.UNKNOWN, reason), names)


def is_affected(item: Mapping[str, Any], ids: set[str]) -> bool:
    """자료에 이 제품이 취약하다고 적혀 있는지 확인한다."""
    return any(
        status.get("Type") == _KNOWN_AFFECTED and ids & set(status["ProductID"])
        for status in item["ProductStatuses"]
    )


def _is_servicing_stack(fix: Fix) -> bool:
    """업데이트 설치 프로그램만 고치는 항목은 Windows의 수정 빌드가 아니다."""
    return "servicing stack" in str(fix.get("SubType", "")).casefold()


def _is_hotpatch(fix: Fix) -> bool:
    return "hotpatch" in str(fix.get("SubType", "")).casefold()


def _build(fix: Fix) -> str:
    """``10.0.26100.10251``에서 ``26100.10251``만 남긴다."""
    parts = str(fix["FixedBuild"]).split(".")
    return ".".join(parts[2:] if len(parts) == 4 else parts)


def fix_update(fix: Fix) -> str:
    """수정 업데이트의 번호(KB)를 읽는다."""
    description = fix.get("Description")
    value = str(description.get("Value", "")) if isinstance(description, dict) else ""
    return f"KB{value}" if value.isdigit() else ""
