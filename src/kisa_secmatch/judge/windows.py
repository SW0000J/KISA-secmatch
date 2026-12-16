"""Windows 누적 업데이트의 빌드 번호를 MSRC 자료와 비교한다."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from kisa_secmatch.inventory import WindowsInfo
from kisa_secmatch.models import Outcome, Status
from kisa_secmatch.versions import Version, parse

_ARCHITECTURES = {"AMD64": "x64", "ARM64": "ARM64"}
_FIRST_WINDOWS_11 = 22000
_KNOWN_AFFECTED = 3

type Fix = Mapping[str, Any]


@dataclass(frozen=True)
class WindowsResult:
    """CVE 하나와 설치된 Windows를 비교한 결과."""

    cve: str
    outcome: Outcome
    update: str


def msrc_product_name(info: WindowsInfo) -> str | None:
    """수집한 값으로 MSRC의 제품 이름을 만든다.

    레지스트리의 ProductName은 Windows 11에서도 "Windows 10"으로 나오므로
    클라이언트는 빌드 번호로 구분한다.
    """
    if info.installation_type == "Client":
        build = int(info.build.split(".")[0])
        arch = _ARCHITECTURES.get(info.architecture)
        if build < _FIRST_WINDOWS_11 or arch is None:
            return None
        return f"Windows 11 Version {info.display_version} for {arch}-based Systems"
    words = info.product_name.split()
    if words[:2] != ["Windows", "Server"] or len(words) < 3:
        return None
    name = " ".join(words[:4] if words[3:4] == ["R2"] else words[:3])
    core = info.installation_type == "Server Core"
    return f"{name} (Server Core installation)" if core else name


def judge_windows(
    info: WindowsInfo, updates: frozenset[str], document: Mapping[str, Any]
) -> list[WindowsResult] | None:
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
        elif _is_affected(item, ids):
            # 패치가 아직 없거나 자료에 빌드가 빠진 취약점을 조용히 버리지 않는다.
            outcome = Outcome(Status.UNKNOWN, "수정 빌드가 적혀 있지 않음")
            results.append(WindowsResult(item["CVE"], outcome, ""))
    return results


def _judge(
    cve: str, build: str, updates: frozenset[str], fixes: list[Fix]
) -> WindowsResult:
    """일반 업데이트와 핫패치의 수정 빌드를 나눠 비교한다.

    핫패치의 수정 빌드가 더 낮다. 그 사이의 빌드는 일반 업데이트만 설치했다면
    취약하므로, 핫패치 설치를 확인하지 못하면 판정하지 않는다.
    """
    regular = [fix for fix in fixes if not _is_hotpatch(fix)]
    hotpatch = [fix for fix in fixes if _is_hotpatch(fix)]
    main = (regular or hotpatch)[0]
    update = _kb(main)

    def result(status: Status, reason: str, fixed: Version | None) -> WindowsResult:
        return WindowsResult(cve, Outcome(status, reason, fixed), update)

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
        if _kb(fix) in updates:
            reason = f"핫패치 {_kb(fix)} 설치됨"
            return result(Status.NOT_AFFECTED, reason, fixed)
        reason = "핫패치 기준은 넘었지만 설치 여부를 확인하지 못함"
        return result(Status.UNKNOWN, reason, None)
    fixed = parse(_build(main))
    return result(Status.AFFECTED, f"{fixed} 미만", fixed)


def _judge_servicing_stack(
    cve: str, updates: frozenset[str], fixes: list[Fix]
) -> WindowsResult:
    """서비스 스택 업데이트로만 고치는 취약점을 설치된 업데이트 번호로 판정한다.

    서비스 스택의 버전은 Windows의 빌드 번호와 따로 올라가 비교할 수 없다.
    """
    numbers = [number for fix in fixes if (number := _kb(fix))]
    found = next((number for number in numbers if number in updates), None)
    if found:
        outcome = Outcome(Status.NOT_AFFECTED, f"서비스 스택 업데이트 {found} 설치됨")
        return WindowsResult(cve, outcome, found)
    names = ", ".join(numbers) or "번호 없음"
    reason = f"서비스 스택 업데이트({names}) 설치 여부를 확인하지 못함"
    return WindowsResult(cve, Outcome(Status.UNKNOWN, reason), names)


def _is_affected(item: Mapping[str, Any], ids: set[str]) -> bool:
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


def _kb(fix: Fix) -> str:
    description = fix.get("Description")
    value = str(description.get("Value", "")) if isinstance(description, dict) else ""
    return f"KB{value}" if value.isdigit() else ""
