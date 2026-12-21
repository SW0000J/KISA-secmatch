"""정해 둔 버전의 Grype를 받아 확인하고 실행한다.

Grype는 외부 실행 파일이다. 공개된 SHA-256과 다르면 실행하지 않고, 프로그램을
스스로 업데이트하게 두지 않는다.
"""

import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.request import getproxies

import httpx

VERSION = "0.122.1"
_RELEASE = f"https://github.com/anchore/grype/releases/download/v{VERSION}/"
_MAX_ARCHIVE = 100 * 1024 * 1024
_UPDATE_TIMEOUT = 30 * 60
_SCAN_TIMEOUT = 10 * 60
_NEEDED_SPACE = 5 * 1024**3
# Windows의 명령줄은 32,767자까지다.
_SEARCH_SIZE = 1000


# 사내망에서 자료를 받는 데 필요한 값.
_KEPT = {"SYSTEMROOT", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE"}
# 설정 파일과 임시 파일을 찾는 곳. 모두 빈 임시 폴더로 바꾼다.
_HOMES = (
    *("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR"),
    *("XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_CACHE_HOME", "XDG_DATA_HOME"),
)


class GrypeError(Exception):
    """Grype를 준비하거나 실행하지 못했다."""


@dataclass(frozen=True)
class Build:
    """운영체제별 배포 파일.

    ``archive_sha256``은 Grype가 공개한 checksums.txt의 값이고, ``program_sha256``은
    그 파일을 확인한 뒤 꺼낸 프로그램의 값이다.
    """

    archive: str
    archive_sha256: str
    program: str
    program_sha256: str


_BUILDS = {
    "win32": Build(
        archive=f"grype_{VERSION}_windows_amd64.zip",
        archive_sha256="24e19d6378782d2da343b80c632e342bcdd3bd1bf44e415a0ff81cf85ce1043a",
        program="grype.exe",
        program_sha256="663d5d39c88013ef043a159f7ccc3bf6a17a1bb1346edfc2272e2b7e241daf27",
    ),
    "linux": Build(
        archive=f"grype_{VERSION}_linux_amd64.tar.gz",
        archive_sha256="f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538",
        program="grype",
        program_sha256="322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b",
    ),
    # ARM 서버나 VM을 관제 노드로 쓸 때
    "linux-arm64": Build(
        archive=f"grype_{VERSION}_linux_arm64.tar.gz",
        archive_sha256="819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da",
        program="grype",
        program_sha256="bd313717cfe7fa6807fed57942b661b02aa1709c77faaf3079a9b217b3a3d98c",
    ),
}
_X86_64 = {"x86_64", "amd64"}
_ARM64 = {"aarch64", "arm64"}


def platform_key(system: str = sys.platform, machine: str = "") -> str:
    """배포 파일을 고르는 이름. x86-64는 운영체제 이름, 다른 CPU는 그 뒤에 붙인다."""
    cpu = (machine or platform.machine()).lower()
    if cpu in _X86_64:
        return system
    if cpu in _ARM64:
        # Windows ARM은 x86-64 프로그램을 에뮬레이션으로 돌린다.
        return system if system == "win32" else f"{system}-arm64"
    return f"{system}-{cpu}"


class Grype:
    """Grype 프로그램과 취약점 자료를 관리한다."""

    def __init__(self, folder: Path) -> None:
        """``folder``에 프로그램과 자료를 둔다."""
        key = platform_key()
        build = _BUILDS.get(key)
        if build is None:
            raise GrypeError(f"Grype를 실행할 수 없는 운영체제와 CPU입니다: {key}")
        self._build = build
        # 빈 폴더에서 실행하므로 상대 경로를 넘기면 다른 곳을 가리킨다.
        folder = folder.resolve()
        self._program = folder / VERSION / build.program
        self._database = folder / "db"

    @property
    def installed(self) -> bool:
        """프로그램이 있는지 확인한다."""
        return self._program.is_file()

    def install(self, transport: httpx.BaseTransport | None = None) -> None:
        """공식 배포 파일을 받아 확인한 뒤 프로그램만 꺼낸다."""
        body = _download(_RELEASE + self._build.archive, transport)
        if hashlib.sha256(body).hexdigest() != self._build.archive_sha256:
            raise GrypeError("받은 Grype 파일이 공개된 SHA-256과 다릅니다.")
        program = _extract(body, self._build)
        self._program.parent.mkdir(parents=True, exist_ok=True)
        self._program.write_bytes(program)
        self._program.chmod(0o700)

    def update(self) -> None:
        """취약점 자료를 최신으로 받는다."""
        self._program.parent.mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(self._program.parent).free
        if free < _NEEDED_SPACE:
            raise GrypeError(
                f"취약점 자료를 풀 공간이 부족합니다. {_NEEDED_SPACE // 1024**3}GB가 "
                f"필요하지만 {free / 1024**3:.1f}GB 남았습니다."
            )
        self._run(["db", "update"], timeout=_UPDATE_TIMEOUT)

    def scan(self, sbom: bytes) -> bytes:
        """패키지 목록을 판정해 JSON으로 돌려준다."""
        with tempfile.TemporaryDirectory(prefix="kisa-secmatch-") as folder:
            path = Path(folder) / "packages.json"
            path.write_bytes(sbom)
            return self._run([f"sbom:{path}", "-o", "json"], timeout=_SCAN_TIMEOUT)

    def search(self, cves: Sequence[str]) -> bytes:
        """취약점마다 어느 배포판의 자료에 기록이 있는지 JSON으로 돌려준다.

        ``scan``은 영향이 없다고 기록된 취약점과 기록이 없는 취약점을 구분하지 않는다.
        """
        found: list[Any] = []
        for start in range(0, len(cves), _SEARCH_SIZE):
            chosen = cves[start : start + _SEARCH_SIZE]
            arguments = ["db", "search", "vuln", *chosen, "-o", "json", "--limit", "0"]
            body = self._run(arguments, timeout=_SCAN_TIMEOUT)
            try:
                # 하나도 없으면 null이 나온다.
                found += json.loads(body) or []
            except (ValueError, TypeError) as error:
                raise GrypeError(f"Grype의 조회 결과를 읽지 못함: {error}") from error
        return json.dumps(found).encode()

    def remove_database(self) -> bool:
        """압축을 풀면 3GB가 넘는 취약점 자료를 지운다.

        지우지 못해도 판정 결과는 쓸 수 있으므로 예외 대신 성공 여부를 돌려준다.
        """
        shutil.rmtree(self._database, ignore_errors=True)
        return not self._database.exists()

    def _run(self, arguments: list[str], *, timeout: int) -> bytes:
        # 실행한 사람의 설정 파일과 환경 변수에는 취약점을 숨기는 규칙이 있을 수 있다.
        # 빈 폴더에서 필요한 값만 넘겨 실행한다.
        with tempfile.TemporaryDirectory(prefix="kisa-secmatch-") as home:
            program = self._verified_copy(Path(home))
            try:
                result = subprocess.run(  # noqa: S603 - 해시를 확인한 파일과 정해진 인자
                    [str(program), *arguments],
                    capture_output=True,
                    cwd=home,
                    env=self._environment(home),
                    timeout=timeout,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                raise GrypeError(f"Grype를 실행하지 못했습니다: {error}") from error
        if result.returncode != 0:
            message = result.stderr.decode("utf-8", "replace").strip()[-300:]
            raise GrypeError(f"Grype가 실패했습니다: {message}")
        return result.stdout

    def _environment(self, home: str) -> dict[str, str]:
        kept = {
            name: text for name, text in os.environ.items() if name.upper() in _KEPT
        }
        # Go 프로그램은 Windows 설정에만 적힌 프록시를 읽지 못한다.
        proxies = {
            f"{kind.upper()}_PROXY": address
            for kind, address in getproxies().items()
            if kind in {"http", "https"}
        }
        return {
            **proxies,
            **kept,
            **dict.fromkeys(_HOMES, home),
            "GRYPE_DB_CACHE_DIR": str(self._database),
            # 자료는 update()에서만 받는다. 판정 중에 바뀌지 않게 한다.
            "GRYPE_DB_AUTO_UPDATE": "false",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        }

    def _verified_copy(self, folder: Path) -> Path:
        """본인만 쓸 수 있는 폴더에 복사한 뒤 그 복사본의 해시를 확인한다.

        원래 자리에서 확인하면 확인과 실행 사이에 다른 파일로 바뀔 수 있다.
        """
        copy = folder / self._program.name
        try:
            shutil.copy2(self._program, copy)
            with copy.open("rb") as file:
                found = hashlib.file_digest(file, "sha256").hexdigest()
        except OSError as error:
            raise GrypeError(f"Grype 프로그램을 읽지 못했습니다: {error}") from error
        if found != self._build.program_sha256:
            raise GrypeError(
                "Grype 프로그램의 SHA-256이 다릅니다. --install-grype로 다시 설치하세요: "
                f"{found}"
            )
        return copy


class Session:
    """여러 설치 목록을 판정하는 동안 취약점 자료를 한 번만 받는다.

    자료는 처음 판정할 때 받고, ``uses``번 판정하면 바로 지운다. 판정하지 못한
    설치 목록이 있어도 ``close``에서 지운다.
    """

    def __init__(
        self, grype: Grype, progress: Callable[[str], None], *, uses: int
    ) -> None:
        """``grype``로 판정하고 진행 상황 문구를 ``progress``로 보낸다."""
        self._grype = grype
        self._progress = progress
        self._left = uses
        self._ready = False
        self._failure = ""

    def __call__(self, packages: bytes, cves: Sequence[str]) -> tuple[bytes, bytes]:
        """패키지 목록을 판정하고, 취약점마다 자료에 기록이 있는지 조회한다."""
        self._left -= 1
        try:
            if self._failure:
                # 받지 못한 자료를 서버마다 다시 받으려 하지 않는다.
                raise GrypeError(self._failure)
            if not self._ready:
                self._progress("취약점 자료 받기 (약 220MB, 점검이 끝나면 지움)")
                try:
                    self._grype.update()
                except GrypeError as error:
                    self._failure = str(error)
                    raise
                self._ready = True
            return self._grype.scan(packages), self._grype.search(cves)
        finally:
            if self._left <= 0:
                # 3GB가 넘는 자료를 Windows 판정이 끝날 때까지 두지 않는다.
                self._grype.remove_database()

    def close(self) -> bool:
        """받은 자료를 지운다. 지우지 못하면 False를 돌려준다."""
        return self._grype.remove_database()


def remove_leftover(folder: Path) -> None:
    """점검이 강제로 끝나 남은 취약점 자료를 지운다."""
    shutil.rmtree(folder / "db", ignore_errors=True)


def _download(url: str, transport: httpx.BaseTransport | None) -> bytes:
    # GitHub는 실제 파일이 있는 다른 주소로 안내한다. 내용은 해시로 확인한다.
    try:
        with (
            httpx.Client(
                follow_redirects=True, timeout=60, transport=transport
            ) as client,
            client.stream("GET", url) as response,
        ):
            response.raise_for_status()
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > _MAX_ARCHIVE:
                    raise GrypeError("받은 Grype 파일이 너무 큽니다.")
            return bytes(body)
    except httpx.HTTPError as error:
        raise GrypeError(f"Grype를 받지 못했습니다: {type(error).__name__}") from error


def _extract(body: bytes, build: Build) -> bytes:
    """압축 파일에서 프로그램 하나만 읽는다. 다른 경로에는 쓰지 않는다."""
    if build.archive.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            return archive.read(build.program)
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as packed:
        file = packed.extractfile(build.program)
        if file is None:
            raise GrypeError("Grype 배포 파일에 프로그램이 없습니다.")
        return file.read()
