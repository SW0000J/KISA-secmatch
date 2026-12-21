"""여러 대의 설치 목록을 한 번에 점검하는 부분의 시험."""

from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from kisa_secmatch import cli
from kisa_secmatch.batch import (
    Checked,
    Failed,
    Loaded,
    find_files,
    load,
    short_names,
)
from kisa_secmatch.cli import main
from kisa_secmatch.inventory import InventoryError, parse_inventory
from kisa_secmatch.models import Coverage, Finding, Verdict
from kisa_secmatch.report import render_many
from kisa_secmatch.scan import Result

ROOT = Path(__file__).resolve().parents[2]
WINDOWS = ROOT / "shared/examples/windows.tsv"
UBUNTU = ROOT / "shared/examples/ubuntu.tsv"
NOW = datetime(2026, 12, 21, tzinfo=UTC)


def test_folder_is_replaced_by_its_lists(tmp_path: Path) -> None:
    for name in ("b.tsv", "a.TSV", "note.txt"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    (tmp_path / "inner.tsv").mkdir()
    # 같은 파일을 다른 경로로 주어도 한 번만 넣는다.
    again = tmp_path / "inner.tsv" / ".." / "b.tsv"
    found = find_files([tmp_path, again, tmp_path / ".." / tmp_path.name])
    assert [path.name for path in found] == ["a.TSV", "b.tsv"]


def test_name_pattern_is_replaced_by_files(tmp_path: Path) -> None:
    # PowerShell은 *.tsv를 파일 이름으로 바꾸지 않고 그대로 넘긴다.
    for name in ("b.tsv", "a.tsv", "c.txt", "x[1].tsv"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    found = find_files([tmp_path / "*.tsv"])
    assert [path.name for path in found] == ["a.tsv", "b.tsv", "x[1].tsv"]
    assert [path.name for path in find_files([tmp_path / "?.tsv"])] == [
        "a.tsv",
        "b.tsv",
    ]
    assert [path.name for path in find_files([tmp_path / "[b].tsv"])] == ["b.tsv"]
    # 있는 파일은 이름에 [ ]가 있어도 그 파일 하나다.
    assert [path.name for path in find_files([tmp_path / "x[1].tsv"])] == ["x[1].tsv"]
    with pytest.raises(InventoryError, match=r"\*\.csv"):
        find_files([tmp_path / "*.csv"])


def test_empty_folder_is_error(tmp_path: Path) -> None:
    with pytest.raises(InventoryError, match=r"\.tsv"):
        find_files([tmp_path])


def test_unreadable_list_does_not_stop_others(tmp_path: Path) -> None:
    broken = tmp_path / "broken.tsv"
    broken.write_text("not an inventory\n", encoding="utf-8")
    loaded, failed = load([WINDOWS, broken, tmp_path / "missing.tsv"])
    assert [item.path for item in loaded] == [WINDOWS]
    assert [item.path.name for item in failed] == ["broken.tsv", "missing.tsv"]
    assert all(item.reason for item in failed)


def test_no_readable_list_is_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("a.tsv", "b.tsv"):
        (tmp_path / name).write_text("broken\n", encoding="utf-8")
    data = tmp_path / "data"
    code = main(["--inventory", str(tmp_path), "--data", str(data), "--no-open"])
    assert code == 3
    error = capsys.readouterr().err
    assert "a.tsv" in error and "b.tsv" in error
    assert not (data / "report.html").exists()


def test_linux_list_among_many_needs_grype(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = [str(WINDOWS), str(UBUNTU)]
    code = main(["--inventory", *files, "--data", str(tmp_path), "--no-open"])
    assert code == 4
    assert "--install-grype" in capsys.readouterr().err
    assert not (tmp_path / "grype").exists()


def finding(product: str, verdict: Verdict, *, exploited: bool = False) -> Finding:
    return Finding(
        product, "1.0", "CVE-2026-0001", verdict, "이유", (), exploited=exploited
    )


def checked(
    source: str,
    host: str,
    *findings: Finding,
    collected: str = "2026-12-20T00:00:00Z",
    errors: tuple[str, ...] = (),
) -> Checked:
    base = parse_inventory(WINDOWS.read_text(encoding="utf-8"))
    inventory = replace(base, host=host, collected_at=collected)
    coverage = Coverage(errors=list(errors))
    return Checked(source, Result(inventory, list(findings), coverage, [], 3, 2, 90))


def summary(page: str) -> str:
    return page[: page.index("<section")]


def test_summary_lists_every_server() -> None:
    first = checked(
        "a.tsv",
        "web-01",
        finding("Node.js", Verdict.AFFECTED, exploited=True),
        finding("Git", Verdict.CHECK),
    )
    second = checked("b.tsv", "db-01", errors=("자료를 받지 못함",))
    page = render_many([first, second], [], NOW)
    top = summary(page)
    assert "2대 중 1대에 업데이트가 필요합니다" in top
    assert '<a href="#host-1">web-01</a>' in top
    assert '<a href="#host-2">db-01</a>' in top
    assert '<b class="hot">1건</b>' in top
    assert "빠진 자료 있음" in top
    assert "같은 이름의 서버" not in top and "7일보다 오래됨" not in top
    assert "결과가 완전하지 않은 서버가 1대 있습니다" in top
    assert '<li><a href="#host-2">db-01</a></li>' in top
    assert "최근 90일의 KISA 보안공지 3건과 KNVD 공지 2건" in top
    assert '<section id="host-1">' in page and '<section id="host-2">' in page
    # 서버마다 한 대짜리 결과와 같은 내용을 보여 준다.
    assert page.count("<h3>업데이트 필요</h3>") == 2
    assert "<h4>Node.js</h4>" in page


def test_update_needed_on_several_servers_is_grouped() -> None:
    node = finding("Node.js", Verdict.AFFECTED)
    hosts = [
        checked("a.tsv", "web-01", node),
        checked("b.tsv", "web-02", node, finding("Git", Verdict.AFFECTED)),
        checked("c.tsv", "web-03", node),
        checked("d.tsv", "db-01", finding("Go", Verdict.AFFECTED)),
    ]
    top = summary(render_many(hosts, [], NOW))
    assert "결과가 완전하지 않은" not in top
    assert "여러 서버에 필요한 업데이트" in top
    assert "3대: " in top
    # 한 대에만 필요한 제품은 서버별 결과에서 본다.
    assert "Git</td>" not in top and "Go</td>" not in top


def test_exploited_update_comes_first() -> None:
    hot = finding("openssl", Verdict.AFFECTED, exploited=True)
    node = finding("Node.js", Verdict.AFFECTED)
    hosts = [
        checked("a.tsv", "a", node, hot),
        checked("b.tsv", "b", node, hot),
        checked("c.tsv", "c", node),
    ]
    top = summary(render_many(hosts, [], NOW))
    assert top.index("<td>openssl") < top.index("<td>Node.js")


def test_servers_with_same_name_are_told_apart() -> None:
    hosts = [
        checked("old.tsv", "web", finding("Node.js", Verdict.AFFECTED)),
        checked("new.tsv", "web", finding("Node.js", Verdict.AFFECTED)),
    ]
    top = summary(render_many(hosts, [], NOW))
    assert "같은 이름의 서버가 여러 번 나옵니다" in top
    assert "web: old.tsv, new.tsv" in top
    assert "web (old.tsv)</a>" in top and "web (new.tsv)</a>" in top


def test_old_list_is_reported() -> None:
    hosts = [
        checked("old.tsv", "old", collected="2026-12-13T23:00:00Z"),
        checked("new.tsv", "new", collected="2026-12-14T01:00:00Z"),
    ]
    top = summary(render_many(hosts, [], NOW))
    assert top.count("7일보다 오래됨") == 1
    assert "다시 수집하세요" in top


def test_unread_files_are_reported() -> None:
    hosts = [checked("a.tsv", "web"), checked("b.tsv", "db")]
    failed = [Failed(Path("broken.tsv"), "broken.tsv", "알 수 없는 행입니다")]
    top = summary(render_many(hosts, failed, NOW))
    assert "broken.tsv: 알 수 없는 행입니다" in top


def test_summary_escapes_collected_text() -> None:
    hosts = [
        checked("<i>a</i>.tsv", "<script>x</script>"),
        checked("b.tsv", "db", finding("<u>제품</u>", Verdict.AFFECTED)),
    ]
    failed = [Failed(Path("c.tsv"), "<svg>.tsv", "<img src=x>")]
    page = render_many(hosts, failed, NOW)
    for text in ("<script>", "<i>", "<u>", "<img", "<svg"):
        assert text not in page


def test_exploited_vulnerability_to_check_is_counted() -> None:
    hosts = [
        checked("a.tsv", "web", finding("openssl", Verdict.CHECK, exploited=True)),
        checked("b.tsv", "db"),
    ]
    top = summary(render_many(hosts, [], NOW))
    assert '<b class="hot">1건</b>' in top


def test_versions_on_one_server_count_as_one() -> None:
    old = finding("Java", Verdict.AFFECTED)
    new = replace(old, installed="17.0")
    alone = [checked("a.tsv", "dev", old, new), checked("b.tsv", "db")]
    assert "여러 서버에 필요한 업데이트" not in summary(render_many(alone, [], NOW))
    both = [checked("a.tsv", "dev", old, new), checked("b.tsv", "web", old)]
    top = summary(render_many(both, [], NOW))
    assert "2대: " in top
    assert "dev</a> 1.0, 17.0" in top


def test_same_file_names_get_folder_names(tmp_path: Path) -> None:
    paths = [tmp_path / "a/x.tsv", tmp_path / "b/x.tsv", tmp_path / "b/y.tsv"]
    assert short_names(paths) == ["a/x.tsv", "b/x.tsv", "y.tsv"]


def test_link_in_folder_is_skipped(tmp_path: Path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("token", encoding="utf-8")
    folder = tmp_path / "lists"
    folder.mkdir()
    (folder / "real.tsv").write_text("x", encoding="utf-8")
    try:
        (folder / "link.tsv").symlink_to(secret)
    except OSError:
        pytest.skip("링크를 만들 권한이 없음")
    assert [path.name for path in find_files([folder])] == ["real.tsv"]


def test_read_failure_has_no_full_path(tmp_path: Path) -> None:
    _, failed = load([tmp_path / "missing.tsv", WINDOWS])
    assert "missing.tsv" not in failed[0].reason
    assert tmp_path.name not in failed[0].reason
    assert failed[0].name == "missing.tsv"


def test_control_characters_are_not_printed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 서버 이름은 수집 결과에서 그대로 온다.
    cli._say("PC\x1b]0;title\x07\x1b[2J\x9b\n다음 줄")
    assert capsys.readouterr().out == "PC?]0;title??[2J?\n다음 줄\n"


class FakeSession:
    def __init__(self, uses: int) -> None:
        self.uses = uses
        self.closed = False

    def close(self) -> bool:
        self.closed = True
        return True


def fake_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *files: Path
) -> tuple[int, list[FakeSession], str]:
    """자료를 받지 않고 명령을 끝까지 실행한다."""
    sessions: list[FakeSession] = []

    def prepare(data: Path, *, install: bool, uses: int) -> FakeSession:
        sessions.append(FakeSession(uses))
        return sessions[-1]

    def scan_all(fetcher: Any, loaded: Sequence[Loaded], **_: Any) -> list[Checked]:
        return [checked(item.name, item.inventory.host) for item in loaded]

    monkeypatch.setattr(cli, "_prepare_grype", prepare)
    monkeypatch.setattr(cli, "scan_all", scan_all)
    data = tmp_path / "data"
    names = [str(path) for path in files]
    code = main(["--inventory", *names, "--data", str(data), "--no-open"])
    return code, sessions, (data / "report.html").read_text(encoding="utf-8")


def test_unread_file_gives_report_and_code_3(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    broken = tmp_path / "broken.tsv"
    broken.write_text("broken\n", encoding="utf-8")
    code, sessions, page = fake_run(monkeypatch, tmp_path, WINDOWS, broken, WINDOWS)
    assert code == 3
    assert not sessions
    assert "broken.tsv: " in page
    assert "windows.tsv" in page


def test_database_is_kept_for_every_linux_list(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    copy = tmp_path / "copy.tsv"
    copy.write_bytes(UBUNTU.read_bytes())
    code, sessions, _ = fake_run(monkeypatch, tmp_path, WINDOWS, UBUNTU, copy)
    assert code == 0
    assert [(item.uses, item.closed) for item in sessions] == [(2, True)]


def test_single_unreadable_file_is_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing.tsv"
    code = main(["--inventory", str(missing), "--data", str(tmp_path), "--no-open"])
    assert code == 3
    error = capsys.readouterr().err
    assert "missing.tsv: " in error
    assert str(tmp_path) not in error


def test_server_without_name_can_be_opened() -> None:
    page = render_many([checked("a.tsv", ""), checked("b.tsv", "db")], [], NOW)
    assert '<a href="#host-1">(이름 없음)</a>' in page
    assert "<h2>(이름 없음): " in page
