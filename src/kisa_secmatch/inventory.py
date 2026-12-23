"""수집 결과 파일을 만들고 읽는다. 형식은 shared/INVENTORY-FORMAT.md에 있다."""

import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

FORMAT_VERSION = "1"
_COLUMNS = {"os": 7, "app": 7, "comp": 5, "pkg": 11, "kb": 2, "source": 4}
_REGISTRY = ("registry-machine64", "registry-machine32", "registry-user")
_TIMEOUT = 180
# 실제 값은 200자를 넘지 않는다. 지나치게 긴 값은 버전 비교를 멈추게 할 수 있다.
_MAX_VALUE = 2000


class InventoryError(Exception):
    """수집에 실패했거나 결과를 믿을 수 없다."""


@dataclass(frozen=True)
class App:
    """설치된 프로그램."""

    name: str
    version: str
    publisher: str
    scope: str
    file_version: str


@dataclass(frozen=True)
class Component:
    """설치 목록에 버전이 나오지 않는 Windows 구성 요소.

    ``kind``는 ``office``, ``net4``, ``net35``다. ``channel``은 Office의 업데이트 채널
    번호나 .NET Framework의 릴리스 번호다.
    """

    kind: str
    version: str
    channel: str
    products: str


@dataclass(frozen=True)
class Package:
    """Linux 패키지. 값의 뜻은 shared/INVENTORY-FORMAT.md에 있다."""

    kind: str
    name: str
    version: str
    architecture: str
    source: str
    source_version: str
    module: str
    vendor: str
    origin: str
    status: str


@dataclass(frozen=True)
class WindowsInfo:
    """Windows 판정에 쓰는 값."""

    display_version: str
    build: str
    installation_type: str
    architecture: str
    product_name: str


@dataclass(frozen=True)
class LinuxInfo:
    """Linux 판정에 쓰는 값."""

    id: str
    version: str
    kernel: str
    architecture: str
    name: str


@dataclass(frozen=True)
class Inventory:
    """컴퓨터 한 대의 수집 결과.

    Windows는 ``apps``, ``updates``, ``components``를, Linux는 ``packages``를 쓴다.
    """

    host: str
    collected_at: str
    system: WindowsInfo | LinuxInfo
    apps: tuple[App, ...]
    packages: tuple[Package, ...]
    updates: frozenset[str]
    warnings: tuple[str, ...]
    components: tuple[Component, ...] = ()
    # 수집 스크립트의 버전("0.1.0"). 없거나 형식이 다르면 빈 문자열이다. VM이 쓰는 값이다.
    collector: str = ""


# 운영체제마다 이 컴퓨터를 수집하는 스크립트. 저장소 최상위 기준이다.
COLLECTORS = {
    "win32": "collector/windows/kisa-sec-collect.ps1",
    "linux": "collector/linux/kisa-sec-collect.sh",
}
_POWERSHELL = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
# Path로 두면 Windows에서 시험할 때 \bin\sh로 바뀐다.
_SHELL = "/bin/sh"


def local_collector(root: Path) -> Path:
    """이 컴퓨터의 운영체제에 맞는 수집 스크립트.

    Raises:
        InventoryError: 직접 수집할 수 없는 운영체제일 때.
    """
    for prefix, script in COLLECTORS.items():
        if sys.platform.startswith(prefix):
            return root / script
    raise InventoryError(
        f"이 운영체제({sys.platform})에서는 직접 수집할 수 없습니다. 다른 컴퓨터에서 "
        "만든 수집 결과를 --inventory로 주세요."
    )


def collect(script: Path, out_file: Path) -> None:
    """수집 스크립트를 실행한다. Windows는 PowerShell, Linux는 sh로 실행한다."""
    if not script.is_file():
        raise InventoryError(f"수집 스크립트가 없습니다: {script}")
    if script.suffix == ".ps1":
        command = [str(_POWERSHELL), "-NoProfile", "-NonInteractive"]
        command += ["-ExecutionPolicy", "Bypass"]
        command += ["-File", str(script), "-OutFile", str(out_file)]
    else:
        # 실행 권한이 없어도 되도록 sh에 넘긴다.
        command = [_SHELL, str(script), str(out_file)]
    try:
        result = subprocess.run(  # noqa: S603 - 고정된 실행 파일과 내부 경로만 사용
            command, capture_output=True, timeout=_TIMEOUT, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InventoryError(f"수집 스크립트를 실행하지 못했습니다: {error}") from error
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()[-500:]
        raise InventoryError(f"수집 실패 (코드 {result.returncode}): {message}")


def parse_inventory(text: str) -> Inventory:
    """수집 결과를 검사하고 읽는다.

    Raises:
        InventoryError: 형식이 다르거나, 중간에 잘렸거나, 프로그램이 하나도 없을 때.
    """
    header: dict[str, list[str]] = {}
    rows: list[list[str]] = []
    for line in text.split("\n"):
        if not line:
            continue
        values = line.split("\t")
        if max(map(len, values)) > _MAX_VALUE:
            raise InventoryError("지나치게 긴 값이 있습니다.")
        if "#end" in header or values[0] in header:
            raise InventoryError("끝난 뒤에 행이 더 있거나 머리글이 두 번 나옵니다.")
        if line.startswith("#"):
            header[values[0]] = values[1:]
        elif len(values) != _COLUMNS.get(values[0], -1):
            raise InventoryError(f"알 수 없는 행입니다: {values[0][:20]!r}")
        else:
            rows.append(values)

    if header.get("#format") != [FORMAT_VERSION]:
        raise InventoryError("지원하지 않는 형식 버전입니다.")
    if header.get("#end") != [str(len(rows))]:
        raise InventoryError("행 수가 맞지 않습니다. 파일이 중간에 잘렸을 수 있습니다.")
    systems = [row for row in rows if row[0] == "os"]
    apps = tuple(App(*row[2:]) for row in rows if row[0] == "app")
    packages = tuple(Package(*row[1:]) for row in rows if row[0] == "pkg")
    if len(systems) != 1 or len(header.get("#host", [])) != 2:
        raise InventoryError("운영체제나 컴퓨터 이름이 없습니다.")
    system = _read_system(systems[0])
    sources = [row for row in rows if row[0] == "source"]
    if isinstance(system, WindowsInfo):
        _check_count(sources, _REGISTRY, len(apps))
    else:
        _check_packages(sources, packages)
    warnings = tuple(
        f"{row[1]}에서 {row[3]}건을 읽지 못했습니다."
        for row in sources
        if row[3] != "0"
    )
    host, collected_at = header["#host"]
    try:
        if datetime.fromisoformat(collected_at).tzinfo is None:
            raise InventoryError("수집 시각에 시간대가 없습니다.")
    except ValueError as error:
        raise InventoryError("수집 시각의 형식이 다릅니다.") from error
    return Inventory(
        host=host,
        collected_at=collected_at,
        system=system,
        apps=apps,
        packages=packages,
        updates=frozenset(row[1] for row in rows if row[0] == "kb"),
        warnings=warnings,
        components=tuple(Component(*row[1:]) for row in rows if row[0] == "comp"),
        collector=_collector(header.get("#collector", [])),
    )


def _collector(values: list[str]) -> str:
    if len(values) == 1 and re.fullmatch(
        r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", values[0]
    ):
        return values[0]
    return ""


def _read_system(row: list[str]) -> WindowsInfo | LinuxInfo:
    if row[1] == "windows":
        windows = WindowsInfo(*row[2:])
        if not re.fullmatch(r"\d{1,6}\.\d{1,6}", windows.build):
            raise InventoryError("Windows 빌드 번호의 형식이 다릅니다.")
        return windows
    if row[1] == "linux":
        linux = LinuxInfo(*row[2:])
        if not linux.id or not linux.version:
            raise InventoryError("Linux 배포판의 이름이나 버전이 없습니다.")
        return linux
    raise InventoryError("알 수 없는 운영체제입니다.")


def _check_count(sources: list[list[str]], names: tuple[str, ...], count: int) -> None:
    """수집기가 적은 건수와 실제 행의 수를 비교해 빠진 행을 찾는다."""
    found = [row for row in sources if row[1] in names]
    if len({row[1] for row in found}) != len(found):
        raise InventoryError("같은 곳을 두 번 읽은 결과입니다.")
    if not all(re.fullmatch(r"[0-9]{1,9}", row[2]) for row in found):
        raise InventoryError("수집한 건수의 형식이 다릅니다.")
    if count == 0 or sum(int(row[2]) for row in found) != count:
        raise InventoryError("프로그램 목록이 없거나 일부가 빠졌습니다.")


def _check_packages(sources: list[list[str]], packages: tuple[Package, ...]) -> None:
    kinds = {package.kind for package in packages}
    for package in packages:
        if not package.name or not package.version:
            raise InventoryError("이름이나 버전이 없는 패키지가 있습니다.")
        if "\ufffd" in package.name + package.version:
            raise InventoryError("이름이나 버전이 손상된 패키지가 있습니다.")
    if kinds not in ({"deb"}, {"rpm"}):
        raise InventoryError("패키지 종류가 없거나 섞여 있습니다.")
    _check_count(sources, ("dpkg",) if kinds == {"deb"} else ("rpm",), len(packages))
