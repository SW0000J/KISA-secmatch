"""문서에 넣는 그림(guide/images/*.svg)이 스크립트, 코드와 맞는지 확인한다.

그림을 손으로 고치거나, 구조를 바꾸고 그림을 다시 만들지 않으면 여기서 실패한다.
"""

import importlib.util
import re
import sys
import xml.etree.ElementTree as ET  # noqa: S405 - 이 저장소가 만든 파일만 읽는다
from pathlib import Path
from types import ModuleType

import pytest

from kisa_secmatch import cli

ROOT = Path(__file__).resolve().parents[2]
IMAGES = ROOT / "guide" / "images"
DOCUMENTS = [
    ROOT / "README.md",
    ROOT / "ARCHITECTURE.md",
    *sorted((ROOT / "guide").glob("*.md")),
]
SVG = "{http://www.w3.org/2000/svg}"
# 그림에 적는 결과 이름과, 그 이름이 실제로 나오는 곳.
RESULTS = {
    "업데이트 필요": "src/kisa_secmatch/templates/_parts.html",
    "수정 버전이 아직 없음": "src/kisa_secmatch/templates/_parts.html",
    "확인 필요": "src/kisa_secmatch/templates/_parts.html",
    "비교하지 못한 프로그램": "guide/results.md",
}
# 그림에 적는 설치 경로와, 그 경로를 정하는 파일.
PATHS = {
    ".local/share/kisa-secmatch": "collector/linux/kisa-sec-send.sh",
    "kisa-secmatch\\send": "collector/windows/kisa-sec-send.ps1",
    "/srv/kisa-upload": "src/kisa_secmatch/upload/__init__.py",
    "report.html": "src/kisa_secmatch/cli.py",
    "kisa-sec-inventory.tsv": "src/kisa_secmatch/upload/__init__.py",
}


def generator() -> ModuleType:
    """scripts/make_figures.py를 불러온다(꾸러미가 아니라서 경로로 읽는다)."""
    spec = importlib.util.spec_from_file_location(
        "make_figures", ROOT / "scripts" / "make_figures.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    # dataclass가 자기 모듈을 찾을 수 있게 등록한다.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def figures() -> dict[str, str]:
    return {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(IMAGES.glob("*.svg"))
    }


def words(text: str) -> list[str]:
    """그림에 적힌 글."""
    root = ET.fromstring(text)  # noqa: S314 - 이 저장소가 만든 파일
    return [node.text or "" for node in root.iter(f"{SVG}text")]


def test_saved_figures_match_the_script() -> None:
    """손으로 고쳤거나 다시 만들지 않은 그림을 잡는다."""
    assert figures() == generator().render()


@pytest.mark.parametrize("name", sorted(figures()))
def test_figure_is_safe_and_described(name: str) -> None:
    root = ET.fromstring(figures()[name])  # noqa: S314 - 이 저장소가 만든 파일
    assert root.tag == f"{SVG}svg"
    assert (root.findtext(f"{SVG}title") or "").strip()
    assert len((root.findtext(f"{SVG}desc") or "").strip()) > 30
    tags = {node.tag.removeprefix(SVG) for node in root.iter()}
    # 바깥 자료를 부르거나 실행되는 것을 넣지 않는다.
    assert not tags & {"script", "image", "foreignObject", "a", "use", "iframe"}
    text = figures()[name]
    assert "http://" not in text.replace("http://www.w3.org/2000/svg", "")
    assert "https://" not in text
    assert "prefers-color-scheme: dark" in text


def test_names_in_figures_exist() -> None:
    """그림에 적은 파일과 폴더가 저장소에 있다."""
    found = set()
    for text in figures().values():
        for line in words(text):
            found |= set(
                re.findall(r"[\w./-]+\.(?:py|sh|ps1)\b|[\w-]+(?:/[\w-]+)*/", line)
            )
    places = {
        "kisa-sec-send.sh": "collector/linux",
        "kisa-sec-collect.sh": "collector/linux",
        "kisa-sec-send.ps1": "collector/windows",
        "kisa-sec-collect.ps1": "collector/windows",
        "scan.py": "src/kisa_secmatch",
        "scan_microsoft.py": "src/kisa_secmatch",
        "judge/apps.py": "src/kisa_secmatch",
        "judge/linux.py": "src/kisa_secmatch",
        "notify/": "src/kisa_secmatch",
        "collector/linux/": "",
        "collector/windows/": "",
        "src/kisa_secmatch/": "",
        "guide/": "",
        "shared/": "",
        "tests/": "",
    }
    # 저장소 밖의 경로(설치되는 곳)와 실행할 때 생기는 폴더는 아래 시험이 본다.
    # 찾는 식이 앞의 ~/. 과 / 를 떼므로 뗀 모양으로 적는다.
    outside = {"data/", "logs/", "local/share/kisa-secmatch/", "srv/kisa-upload/"}
    assert found - outside <= set(places), found - outside - set(places)
    for name in found - outside:
        assert (ROOT / places[name] / name).exists(), name


def test_options_in_figures_exist() -> None:
    options = set()
    for text in figures().values():
        for line in words(text):
            options |= set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", line))
    assert {"--uploads", "--inventory", "--notify", "--setup"} <= options
    known = {
        option for action in cli._parser()._actions for option in action.option_strings
    }
    send = (ROOT / "collector/linux/kisa-sec-send.sh").read_text(encoding="utf-8")
    for option in options:
        assert option in known or f"{option} " in send or f"{option})" in send, option


def test_results_and_paths_in_figures_exist() -> None:
    everything = "\n".join("\n".join(words(text)) for text in figures().values())
    for name, source in {**RESULTS, **PATHS}.items():
        assert name in everything, f"그림에 없음: {name}"
        assert name in (ROOT / source).read_text(encoding="utf-8"), f"{source}: {name}"


def test_feeds_in_the_overview_match_the_code() -> None:
    """바깥에서 받는 자료를 더하면 그림도 고친다."""
    feeds = {path.stem for path in (ROOT / "src/kisa_secmatch/feeds").glob("*.py")} - {
        "__init__",
        "http",
    }
    # 자료 모듈마다 그림의 "취약점 자료" 상자에 적는 이름.
    shown = {
        "kisa": "KISA 공지",
        "vulns": "CVE",
        "msrc": "Microsoft",
        "office": "Microsoft",
    }
    assert feeds == set(shown)
    overview = " ".join(words(figures()["overview.svg"]))
    # 실제 악용 목록(KEV)은 vulns가 함께 받는다.
    for name in [*shown.values(), "KNVD", "Grype", "실제 악용 목록"]:
        assert name in overview, name


def test_numbers_in_figures_match_the_code() -> None:
    """그림에 적은 주기, 시각, 포트, 기간이 코드의 값과 같다."""
    everything = " ".join(" ".join(words(text)) for text in figures().values())
    send = (ROOT / "collector/linux/kisa-sec-send.sh").read_text(encoding="utf-8")
    assert "10분마다" in everything and "*/10 * * * *" in send
    assert "08:00" in everything and "START_HOUR=8\n" in send
    assert "22번 포트" in everything and "port=22\n" in send
    assert "09:00" in everything
    days = next(
        action.default for action in cli._parser()._actions if action.dest == "days"
    )
    assert f"최근 {days}일" in everything


def test_scan_calls_the_three_paths_in_the_figure() -> None:
    """판정 그림의 세 경로를 scan.py가 실제로 가져다 쓴다."""
    scan = (ROOT / "src/kisa_secmatch/scan.py").read_text(encoding="utf-8")
    for module in ("scan_microsoft", "judge.apps", "judge.linux"):
        assert f"from kisa_secmatch.{module} import" in scan, module


def test_documents_show_existing_figures_with_descriptions() -> None:
    used = set()
    for path in DOCUMENTS:
        for tag in re.findall(r"<img [^>]+>", path.read_text(encoding="utf-8")):
            source = re.search(r'src="([^"]+)"', tag)
            alt = re.search(r'alt="([^"]+)"', tag)
            assert source and alt and len(alt[1]) > 20, f"{path.name}: {tag[:60]}"
            target = path.parent / source[1]
            assert target.exists(), f"{path.name}: {source[1]}"
            used.add(target.name)
    # 만든 그림은 모두 어딘가에 쓴다.
    assert used == set(figures())
