"""여러 대의 설치 목록을 한 번에 점검한다."""

import re
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from kisa_secmatch.feeds.http import Fetcher
from kisa_secmatch.inventory import Inventory, InventoryError, parse_inventory
from kisa_secmatch.scan import PackageJudge, Result, Scanner, fetch_sources

_SUFFIX = ".tsv"
_PATTERN = re.compile(r"[*?[]")
_NO_NAME = "(이름 없음)"


@dataclass(frozen=True)
class Loaded:
    """읽은 설치 목록과 그 파일."""

    path: Path
    # 결과에 보여 줄 이름. 파일 이름이 겹치면 위 폴더 이름을 붙인다.
    name: str
    inventory: Inventory
    # 관제 노드에 올라온 결과면 관제 노드가 정한 VM 이름. 수집 결과의 컴퓨터 이름보다
    # 먼저 쓴다.
    server: str = ""
    # 결과는 읽었지만 알려야 할 것(오래 올라오지 않음 등)
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Failed:
    """읽지 못한 파일과 그 이유."""

    path: Path
    name: str
    reason: str


@dataclass(frozen=True)
class Checked:
    """한 대의 판정 결과와 그 설치 목록 파일의 이름."""

    source: str
    result: Result
    server: str = ""
    notes: tuple[str, ...] = ()


def host_name(inventory: Inventory) -> str:
    """결과에 보여 줄 컴퓨터 이름. 비어 있으면 링크를 누를 수 없어 대신 적는다."""
    return inventory.host or _NO_NAME


def server_name(item: Checked) -> str:
    """결과에 보여 줄 서버 이름. 관제 노드가 정한 VM 이름이 있으면 그것을 쓴다."""
    return item.server or host_name(item.result.inventory)


def find_files(paths: Iterable[Path]) -> list[Path]:
    """폴더와 *.tsv 같은 이름 패턴을 파일로 바꾼다. 같은 파일은 한 번만 넣는다.

    폴더와 패턴으로 찾을 때는 링크를 따라가지 않는다. 남이 건넨 폴더의 링크가
    폴더 밖의 파일을 가리키면 그 내용 일부가 오류 문구로 결과에 남을 수 있다.

    Raises:
        InventoryError: 폴더에 .tsv 파일이 없거나 패턴에 맞는 파일이 없을 때.
    """
    found: dict[Path, Path] = {}
    for path in paths:
        if path.is_dir():
            files = [item for item in path.iterdir() if item.suffix.lower() == _SUFFIX]
            files = _regular(files)
            if not files:
                raise InventoryError(f"폴더에 수집 결과(.tsv)가 없습니다: {path}")
        elif not path.exists() and _PATTERN.search(path.name):
            # PowerShell과 cmd는 *.tsv를 파일 이름으로 바꿔 주지 않는다.
            files = _regular(path.parent.glob(path.name))
            if not files:
                raise InventoryError(f"이름이 맞는 파일이 없습니다: {path.name}")
        else:
            files = [path]
        for item in files:
            found.setdefault(item.resolve(), item.absolute())
    return list(found.values())


def _regular(paths: Iterable[Path]) -> list[Path]:
    return sorted(item for item in paths if item.is_file() and not item.is_symlink())


def read_inventory(path: Path) -> Inventory:
    """수집 결과 파일을 읽는다.

    Raises:
        InventoryError: 파일을 읽지 못했거나 형식이 다를 때.
    """
    try:
        # 게시자 이름에 잘못된 글자가 하나 있어도 나머지는 비교해야 한다.
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        # 오류 문구의 전체 경로에는 사용자 이름이 들어 있어 결과에 넣지 않는다.
        reason = error.strerror or type(error).__name__
        raise InventoryError(f"수집 결과를 읽지 못했습니다: {reason}") from error
    return parse_inventory(text)


def load(paths: Sequence[Path]) -> tuple[list[Loaded], list[Failed]]:
    """파일을 모두 읽는다. 읽지 못한 파일이 있어도 나머지는 점검한다."""
    loaded: list[Loaded] = []
    failed: list[Failed] = []
    for path, name in zip(paths, short_names(paths), strict=True):
        try:
            loaded.append(Loaded(path, name, read_inventory(path)))
        except InventoryError as error:
            failed.append(Failed(path, name, str(error)))
    return loaded, failed


def short_names(paths: Sequence[Path]) -> list[str]:
    """파일 이름이 겹치면 겹치지 않을 때까지 위 폴더 이름을 붙인다."""
    depths = [1] * len(paths)
    while True:
        names = [
            "/".join(path.parts[-depth:])
            for path, depth in zip(paths, depths, strict=True)
        ]
        counts = Counter(names)
        longer = False
        for number, name in enumerate(names):
            if counts[name] > 1 and depths[number] < len(paths[number].parts):
                depths[number] += 1
                longer = True
        if not longer:
            return names


def scan_all(
    fetcher: Fetcher,
    loaded: Sequence[Loaded],
    *,
    judge: PackageJudge | None,
    progress: Callable[[str], None],
    today: date,
    days: int,
) -> list[Checked]:
    """공지 자료를 한 번만 받아 설치 목록을 차례로 판정한다.

    Args:
        fetcher: 외부 자료를 받는 수집기.
        loaded: 판정할 설치 목록.
        judge: Linux 패키지를 판정하는 함수. Linux 설치 목록이 없으면 None.
        progress: 진행 상황 문구를 받는 함수.
        today: 공지 기간의 마지막 날.
        days: 비교할 KISA 공지 기간.
    """
    sources = fetch_sources(fetcher, progress, today=today, days=days)
    many = len(loaded) > 1

    def indented(text: str) -> None:
        progress(f"  {text}" if many else text)

    checked = []
    for number, item in enumerate(loaded, 1):
        if many:
            name = item.server or host_name(item.inventory)
            progress(f"[{number}/{len(loaded)}] {name} ({item.name})")
        scanner = Scanner(fetcher, indented, judge)
        result = scanner.judge(item.inventory, sources)
        checked.append(Checked(item.name, result, item.server, item.notes))
    return checked
