"""Grype를 받고 실행하는 부분의 시험. 실제 프로그램은 실행하지 않는다."""

import hashlib
import io
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest

from kisa_secmatch import grype as module
from kisa_secmatch.cli import main
from kisa_secmatch.grype import Build, Grype, GrypeError

ROOT = Path(__file__).resolve().parents[2]
PROGRAM = b"program"


def packed(kind: str) -> bytes:
    buffer = io.BytesIO()
    if kind == "zip":
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("README.md", "x")
            archive.writestr("grype.exe", PROGRAM)
    else:
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            info = tarfile.TarInfo("grype.exe")
            info.size = len(PROGRAM)
            archive.addfile(info, io.BytesIO(PROGRAM))
    return buffer.getvalue()


def use_build(
    monkeypatch: pytest.MonkeyPatch, body: bytes, kind: str = "zip", **values: str
) -> None:
    fields = {
        "archive": f"grype.{kind}",
        "archive_sha256": hashlib.sha256(body).hexdigest(),
        "program": "grype.exe",
        "program_sha256": hashlib.sha256(PROGRAM).hexdigest(),
        **values,
    }
    monkeypatch.setattr(module, "_BUILDS", {sys.platform: Build(**fields)})


def serve(body: bytes) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "github.com":
            target = {"Location": "https://files.example.org/x"}
            return httpx.Response(302, headers=target)
        return httpx.Response(200, content=body)

    return httpx.MockTransport(answer)


class Runs:
    """실행한 명령을 기록하고 정해진 결과를 돌려준다."""

    def __init__(self, code: int = 0) -> None:
        self.code = code
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(
        self, command: list[str], **options: Any
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append((command, options))
        return subprocess.CompletedProcess(command, self.code, b"{}", b"failed")


@pytest.mark.parametrize("kind", ["zip", "tar.gz"])
def test_install_keeps_only_verified_program(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    body = packed(kind)
    use_build(monkeypatch, body, kind)
    grype = Grype(tmp_path)
    assert not grype.installed
    grype.install(serve(body))
    assert grype.installed
    files = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert [path.read_bytes() for path in files] == [PROGRAM]


def test_changed_archive_is_not_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_build(monkeypatch, packed("zip"))
    grype = Grype(tmp_path)
    with pytest.raises(GrypeError, match="SHA-256"):
        grype.install(serve(packed("zip") + b"x"))
    assert not grype.installed


def test_changed_program_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = packed("zip")
    use_build(monkeypatch, body)
    runs = Runs()
    monkeypatch.setattr(subprocess, "run", runs)
    grype = Grype(tmp_path)
    grype.install(serve(body))
    grype.scan(b"{}")
    next(tmp_path.rglob("grype.exe")).write_bytes(b"changed")
    with pytest.raises(GrypeError, match="SHA-256"):
        grype.scan(b"{}")
    assert len(runs.calls) == 1


def test_user_settings_are_not_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # GRYPE_ONLY_FIXED 같은 설정은 취약점을 숨긴다.
    monkeypatch.setenv("GRYPE_ONLY_FIXED", "true")
    monkeypatch.setenv("XDG_CONFIG_HOME", "/settings")
    monkeypatch.setenv("https_proxy", "http://proxy.example:3128")
    body = packed("zip")
    use_build(monkeypatch, body)
    runs = Runs()
    monkeypatch.setattr(subprocess, "run", runs)
    grype = Grype(tmp_path)
    grype.install(serve(body))
    grype.update()
    grype.scan(b"{}")
    for _, options in runs.calls:
        assert not {"GRYPE_ONLY_FIXED", "PATH"} & set(options["env"])
        for name in ("HOME", "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "TMPDIR"):
            assert options["env"][name] == options["cwd"]
        assert options["env"]["GRYPE_CHECK_FOR_APP_UPDATE"] == "false"
        upper = {name.upper(): text for name, text in options["env"].items()}
        assert upper["HTTPS_PROXY"] == "http://proxy.example:3128"
    assert [command[1] for command, _ in runs.calls][0] == "db"


def test_program_is_run_from_verified_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 확인한 뒤에 원래 파일이 바뀌어도 확인한 복사본을 실행한다.
    body = packed("zip")
    use_build(monkeypatch, body)
    runs = Runs()
    monkeypatch.setattr(subprocess, "run", runs)
    grype = Grype(tmp_path)
    grype.install(serve(body))
    grype.scan(b"{}")
    command, options = runs.calls[0]
    assert Path(command[0]).parent == Path(options["cwd"])


def test_leftover_database_is_removed_at_start(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "grype/db").mkdir(parents=True)
    (tmp_path / "grype/db/vulnerability.db").write_bytes(b"x")
    missing = str(tmp_path / "missing.tsv")
    main(["--inventory", missing, "--data", str(tmp_path), "--no-open"])
    assert not (tmp_path / "grype/db").exists()


def test_failed_run_is_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    body = packed("zip")
    use_build(monkeypatch, body)
    monkeypatch.setattr(subprocess, "run", Runs(code=1))
    grype = Grype(tmp_path)
    grype.install(serve(body))
    with pytest.raises(GrypeError, match="failed"):
        grype.update()


def test_database_is_removed(tmp_path: Path) -> None:
    (tmp_path / "db/6").mkdir(parents=True)
    (tmp_path / "db/6/vulnerability.db").write_bytes(b"x")
    assert Grype(tmp_path).remove_database()
    assert not (tmp_path / "db").exists()
    assert Grype(tmp_path).remove_database()


def test_relative_folder_is_made_absolute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 빈 폴더에서 실행하므로 상대 경로를 넘기면 자료가 임시 폴더에 풀린다.
    monkeypatch.chdir(tmp_path)
    body = packed("zip")
    use_build(monkeypatch, body)
    runs = Runs()
    monkeypatch.setattr(subprocess, "run", runs)
    grype = Grype(Path("data"))
    grype.install(serve(body))
    grype.update()
    command, options = runs.calls[0]
    assert Path(command[0]).is_absolute()
    assert Path(options["env"]["GRYPE_DB_CACHE_DIR"]) == tmp_path / "data/db"


def test_small_disk_is_reported_before_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "_NEEDED_SPACE", 2**60)
    runs = Runs()
    monkeypatch.setattr(subprocess, "run", runs)
    with pytest.raises(GrypeError, match="공간"):
        Grype(tmp_path).update()
    assert not runs.calls


def test_program_is_not_downloaded_without_option(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    example = str(ROOT / "shared/examples/ubuntu.tsv")
    code = main(["--inventory", example, "--data", str(tmp_path), "--no-open"])
    assert code == 4
    assert "--install-grype" in capsys.readouterr().err
    assert not (tmp_path / "grype").exists()
