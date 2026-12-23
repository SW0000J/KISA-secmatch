"""버전이 한 값으로 맞고, VM의 수집 스크립트 버전이 관제 노드에 보이는지 확인한다."""

import re
import tomllib
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

import kisa_secmatch
from kisa_secmatch import upload as uploads
from kisa_secmatch.batch import Checked
from kisa_secmatch.cli import main
from kisa_secmatch.inventory import parse_inventory
from kisa_secmatch.models import Coverage
from kisa_secmatch.report import render, render_many
from kisa_secmatch.scan import Result
from kisa_secmatch.upload import FILE, load, outdated

ROOT = Path(__file__).resolve().parents[2]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
    "project"
]["version"]
UBUNTU = (ROOT / "shared/examples/ubuntu.tsv").read_text(encoding="utf-8")
# 버전을 적어 둔 곳과, 그 줄을 찾는 식. cz bump의 version_files와 같은 목록이다.
PLACES = {
    "collector/linux/kisa-sec-collect.sh": r"^COLLECTOR_VERSION=(\S+)$",
    "collector/linux/kisa-sec-send.sh": r"^VERSION=(\S+)$",
    "collector/windows/kisa-sec-collect.ps1": r"^\$CollectorVersion = '([^']+)'",
    "collector/windows/kisa-sec-send.ps1": r"^\$Version = '([^']+)'",
    "src/kisa_secmatch/__init__.py": r'^__version__ = "([^"]+)"',
    "shared/examples/rocky.tsv": r"^#collector\t(\S+)$",
    "shared/examples/ubuntu.tsv": r"^#collector\t(\S+)$",
    "shared/examples/windows.tsv": r"^#collector\t(\S+)$",
}


def test_package_version_matches_pyproject() -> None:
    assert kisa_secmatch.__version__ == VERSION
    assert re.fullmatch(r"\d+\.\d+\.\d+", VERSION)


@pytest.mark.parametrize("place", PLACES)
def test_version_is_the_same_everywhere(place: str) -> None:
    text = (ROOT / place).read_text(encoding="utf-8")
    found = re.findall(PLACES[place], text, flags=re.MULTILINE)
    assert found == [VERSION], place


def test_bump_updates_every_place() -> None:
    """cz bump가 고치는 파일 목록에 버전을 적어 둔 곳이 모두 있다."""
    settings = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    files = {
        item.split(":")[0] for item in settings["tool"]["commitizen"]["version_files"]
    }
    assert files == set(PLACES)


def test_lock_file_and_examples_have_the_version() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    own = [item for item in lock["package"] if item["name"] == "kisa-secmatch"]
    assert [item["version"] for item in own] == [VERSION]
    for example in sorted((ROOT / "shared/examples").glob("*.tsv")):
        text = example.read_text(encoding="utf-8")
        assert f"#collector\t{VERSION}\n" in text, example.name


def test_changelog_starts_with_this_version() -> None:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    released = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", text, flags=re.MULTILINE)
    assert released[0] == VERSION
    # 버전마다 운영자가 할 일을 적는다.
    first = text.split(f"## [{VERSION}]")[1].split("\n## [")[0]
    assert "### 업데이트할 때" in first


def test_windows_scripts_are_ascii() -> None:
    """Windows PowerShell 5.1은 BOM 없는 UTF-8 스크립트를 잘못 읽는다."""
    for script in sorted((ROOT / "collector/windows").glob("*.ps1")):
        assert script.read_bytes().isascii(), script.name


def test_shell_scripts_have_unix_line_endings() -> None:
    """Windows에서 cz bump를 돌리면 작업 폴더의 .sh가 CRLF가 된다. 그대로 VM에
    복사하면 sh가 읽지 못한다."""
    for script in sorted((ROOT / "collector/linux").glob("*.sh")):
        assert b"\r" not in script.read_bytes(), script.name


def test_minimum_collector_is_documented() -> None:
    """받는 가장 낮은 수집 스크립트 버전은 지금 버전 이하이고, 변경 기록과 같다."""
    minimum = uploads.MIN_COLLECTOR
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", minimum)
    assert not outdated(VERSION)
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    first = text.split(f"## [{VERSION}]")[1].split("\n## [")[0]
    assert f"가장 낮은 수집 스크립트 버전: {minimum}" in first


def test_run_log_header_has_the_tool_version(tmp_path: Path) -> None:
    from kisa_secmatch.runlog import run_log

    with run_log(tmp_path, ["--no-open"]):
        pass
    text = next((tmp_path / "logs").glob("*.log")).read_text(encoding="utf-8")
    assert f" kisa-secmatch {VERSION} --no-open " in text


def test_version_option(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["--version"])
    assert stopped.value.code == 0
    assert capsys.readouterr().out.strip() == f"kisa-secmatch {VERSION}"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("#collector\t0.1.0", "0.1.0"),
        ("#collector\t12.3.45", "12.3.45"),
        # 없거나 형식이 다르면 모르는 것으로 둔다. 결과는 그대로 읽는다.
        ("", ""),
        ("#collector\tlatest", ""),
        ("#collector\t1.0", ""),
        ("#collector\t0.1.0\textra", ""),
        ("#collector\t<b>1.0.0</b>", ""),
        # 유니코드의 다른 숫자는 받지 않는다. VM이 정한 글자가 화면에 나가지 않게 한다.
        ("#collector\t٠.١.٠", ""),
        ("#collector\t０.１.０", ""),
    ],
)
def test_collector_version_is_read(line: str, expected: str) -> None:
    text = UBUNTU.replace(f"#collector\t{VERSION}\n", f"{line}\n" if line else "")
    assert parse_inventory(text).collector == expected


@pytest.mark.parametrize(
    ("collector", "minimum", "expected"),
    [
        ("0.1.0", "0.1.0", False),
        ("0.2.0", "0.1.0", False),
        ("0.1.9", "0.2.0", True),
        # 글자로 비교하면 0.10.0이 0.9.0보다 작다.
        ("0.10.0", "0.9.0", False),
        ("0.9.0", "0.10.0", True),
        # 버전을 모르는 결과는 오래됐다고 하지 않는다.
        ("", "9.0.0", False),
    ],
)
def test_outdated_collector(
    monkeypatch: pytest.MonkeyPatch, collector: str, minimum: str, expected: bool
) -> None:
    monkeypatch.setattr(uploads, "MIN_COLLECTOR", minimum)
    assert outdated(collector) is expected


def put(base: Path, name: str, text: str) -> None:
    inbox = base / f"kisa-{name}" / "in"
    inbox.mkdir(parents=True)
    (inbox / FILE).write_text(text, encoding="utf-8", newline="\n")


def test_upload_list_shows_script_version(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "web01", UBUNTU)
    put(tmp_path, "old01", UBUNTU.replace(f"#collector\t{VERSION}\n", ""))
    assert main(["upload", "list", "--uploads", str(tmp_path)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "스크립트" in lines[0]
    web = next(line for line in lines if line.startswith("web01"))
    old = next(line for line in lines if line.startswith("old01"))
    assert "정상" in web and f" {VERSION} " in web
    # 버전이 없는 결과도 정상이다. 버전 자리에 -를 적는다.
    assert "정상" in old and " - " in old


def test_outdated_script_is_a_warning_once_the_minimum_is_raised(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    put(tmp_path, "web01", UBUNTU)
    monkeypatch.setattr(uploads, "MIN_COLLECTOR", "9.0.0")
    assert main(["upload", "list", "--uploads", str(tmp_path)]) == 3
    out = capsys.readouterr().out
    assert "주의" in out and f"수집 스크립트가 오래됨: {VERSION}" in out
    # 점검에서도 그 VM의 알릴 것으로 넘어간다(메일의 업로드 상황).
    loaded, failed, pending = load(tmp_path, datetime.now(UTC))
    assert failed == [] and pending == []
    assert [note.split(":")[0] for note in loaded[0].notes] == [
        "수집 스크립트가 오래됨"
    ]


def test_report_shows_script_version() -> None:
    base = parse_inventory(UBUNTU)

    def checked(name: str, collector: str) -> Checked:
        inventory = replace(base, host=name, collector=collector)
        result = Result(inventory, [], Coverage(), [], 3, 2, 90)
        return Checked(f"{name}.tsv", result)

    page = render_many(
        [checked("web01", VERSION), checked("web02", "")], [], datetime.now(UTC)
    )
    assert f"수집 스크립트 {VERSION}" in page
    assert "수집 스크립트 버전 모름" in page
    # 한 대만 점검한 화면에도 나온다.
    single = render(checked("web01", VERSION).result, datetime.now(UTC))
    assert f"수집 스크립트 {VERSION}" in single
