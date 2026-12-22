"""ARCHITECTURE.md가 실제 코드와 맞는지 확인한다.

파일을 더하거나 import를 바꾸고 문서를 고치지 않으면 여기서 실패한다. 문서의 층 표와
의존 목록을 읽어 실제 import와 비교한다.
"""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src" / "kisa_secmatch"
DOCUMENT = ROOT / "ARCHITECTURE.md"
PACKAGE = "kisa_secmatch"
# 바깥과 통신하는 표준·외부 라이브러리와, 그것을 가져와도 되는 모듈.
NETWORK = {
    "httpx": {"feeds.http", "grype"},
    "urllib.request": {"grype"},
    "smtplib": {"notify.smtp"},
    "ssl": {"notify.smtp"},
    "socket": set(),
    "http.client": set(),
    "ftplib": set(),
}
# 다른 프로그램을 실행해도 되는 모듈.
PROGRAMS = {"grype", "inventory", "notify.command"}


def module_name(path: Path) -> str:
    parts = list(path.relative_to(SOURCE).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) or PACKAGE


def modules() -> dict[str, Path]:
    return {module_name(path): path for path in sorted(SOURCE.rglob("*.py"))}


def imports(path: Path) -> list[tuple[str, list[str]]]:
    """(모듈, 가져온 이름들) 목록. 함수 안의 import도 포함한다."""
    found = []
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(alias.name, []) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path}: 상대 import는 쓰지 않는다"
            found.append((node.module or "", [alias.name for alias in node.names]))
    return found


def dependencies() -> dict[str, set[str]]:
    """모듈마다 이 꾸러미 안에서 가져오는 모듈."""
    known = modules()
    result: dict[str, set[str]] = {}
    for name, path in known.items():
        uses = set()
        for module, names in imports(path):
            if module != PACKAGE and not module.startswith(PACKAGE + "."):
                continue
            base = module[len(PACKAGE) + 1 :]
            for item in names or [""]:
                inner = f"{base}.{item}".strip(".")
                uses.add(inner if inner in known else base or PACKAGE)
        uses.discard(name)
        result[name] = uses
    return result


def documented_layers() -> dict[str, int]:
    """문서의 층 표에서 읽은 모듈별 단. 표의 줄은 ``| 7 | 명령 | `cli`, ... |`` 꼴이다."""
    ranks = {}
    for line in DOCUMENT.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"\| (\d) \| [^|]+ \| (.+) \|", line)
        if match:
            for name in re.findall(r"`([^`]+)`", match[2]):
                assert name not in ranks, f"{name}이 층 표에 두 번 나옴"
                ranks[name] = int(match[1])
    return ranks


def documented_dependencies() -> dict[str, set[str]]:
    """문서의 ``a --> b, c`` 목록."""
    text = DOCUMENT.read_text(encoding="utf-8")
    block = text.split("<!-- 의존 목록 시작 -->")[1].split("<!-- 의존 목록 끝 -->")[0]
    result = {}
    for line in block.splitlines():
        if " --> " in line:
            name, _, uses = line.partition(" --> ")
            result[name.strip()] = {use.strip() for use in uses.split(",")} - {"(없음)"}
    return result


def test_every_module_is_in_the_layer_table() -> None:
    assert set(documented_layers()) == set(modules())


def test_modules_import_only_the_same_or_lower_layers() -> None:
    ranks = documented_layers()
    upward = [
        f"{name}({ranks[name]}) --> {use}({ranks[use]})"
        for name, uses in dependencies().items()
        for use in sorted(uses)
        if ranks[use] > ranks[name]
    ]
    assert upward == []


def test_base_layer_imports_only_the_base_layer() -> None:
    ranks = documented_layers()
    for name, uses in dependencies().items():
        if ranks[name] == 0:
            assert all(ranks[use] == 0 for use in uses), name


def test_no_import_cycles() -> None:
    graph = dependencies()
    done: set[str] = set()

    def visit(name: str, path: tuple[str, ...]) -> None:
        assert name not in path, " --> ".join([*path, name])
        if name in done:
            return
        for use in graph[name]:
            visit(use, (*path, name))
        done.add(name)

    for name in graph:
        visit(name, ())


def test_dependency_list_matches_the_imports() -> None:
    assert documented_dependencies() == dependencies()


def test_network_libraries_stay_in_their_modules() -> None:
    for name, path in modules().items():
        for module, names in imports(path):
            for library, allowed in NETWORK.items():
                full = {module, *(f"{module}.{item}" for item in names)}
                if library in full or module.startswith(library + "."):
                    assert name in allowed, f"{name}이 {library}를 가져옴"


def test_only_some_modules_run_programs() -> None:
    runs = {
        name
        for name, path in modules().items()
        if any(module == "subprocess" for module, _ in imports(path))
    }
    assert runs == PROGRAMS


def test_documented_files_exist() -> None:
    """문서가 가리키는 저장소 안의 파일이 실제로 있다."""
    text = DOCUMENT.read_text(encoding="utf-8")
    for target in re.findall(r"\]\((?!https?://|#)([^)#]+)", text):
        assert (ROOT / target).exists(), target
