"""VM이 관제 노드에 SFTP로 올린 수집 결과를 읽는다.

VM마다 관제 노드에 업로드 전용 계정(kisa-이름)이 있고, 그 계정은 자기 폴더의 in/에만
파일을 쓸 수 있다. 서버 이름은 관제 노드가 정한 계정 폴더 이름에서 가져온다. 수집 결과
안의 컴퓨터 이름은 VM이 써 넣는 값이라 믿지 않고 함께 보여 주기만 한다.

업로드 계정은 파일 시각을 바꿀 수 없으므로(SFTP setstat 금지) 파일 시각을 업로드
시각으로 믿는다.
"""

import base64
import ipaddress
import os
import re
import stat
import struct
import sys
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

from kisa_secmatch.batch import Failed, Loaded
from kisa_secmatch.inventory import Inventory, InventoryError, parse_inventory

PREFIX = "kisa-"
INBOX = "in"
FILE = "kisa-sec-inventory.tsv"
PART = f"{FILE}.part"
LINUX_BASE = "/srv/kisa-upload"
WINDOWS_BASE = r"C:\ProgramData\kisa-upload"
# 수집 결과는 보통 수십 KB다. 업로드 계정이 큰 파일로 점검을 멈추게 하지 못하게 한다.
MAX_SIZE = 10 * 1024 * 1024
# 이보다 오래 새 파일이 오지 않으면 알린다. VM은 매일 보낸다.
STALE = timedelta(days=3)
# 이보다 오래된 수집 스크립트의 결과는 틀리거나 빠진 것이 있어 알린다. 옛 스크립트의
# 결과가 틀리는 수집 버그를 고친 릴리스에서만 올리고, CHANGELOG.md에 적는다. 버전이
# 다르기만 하면 알리지 않는다(릴리스마다 모든 VM을 다시 설치하라고 하지 않으려고).
MIN_COLLECTOR = "0.1.0"
# 등록한 뒤 첫 업로드를 기다리는 시간. 지나도 없으면 알린다.
GRACE = timedelta(days=1)
# Windows 로컬 계정 이름이 20자까지라 kisa-를 붙여도 들어가게 한다.
_NAME = re.compile(r"[a-z][a-z0-9-]{0,14}")
# 관제 노드의 그룹 이름(kisa-read, kisa-upload)과 겹친다.
RESERVED = frozenset({"read", "upload"})
KEY_TYPE = "ssh-ed25519"
HOST_KEY_TYPES = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
)
_ED25519_SIZE = 32
_MAX_KEY = 1000
# 이보다 넓은 대역은 받지 않는다. 키가 새면 그 대역 어디서나 쓸 수 있게 된다.
_WIDEST = {4: 16, 6: 48}
# 파일 이름에서 지우는 글자: 제어, 방향 바꿈, 짝 없는 서로게이트, 사용자 정의, 미할당
_HIDDEN = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}
_KST = timezone(timedelta(hours=9), "KST")


class UploadError(Exception):
    """등록 목록이 잘못됐거나 업로드 폴더를 읽을 수 없다."""


def check_name(text: str) -> str:
    """VM 이름을 검사한다."""
    if not _NAME.fullmatch(text) or text in RESERVED:
        raise UploadError(
            f"VM 이름이 규칙에 맞지 않습니다: {text[:30]!r} (영문 소문자로 시작하는 "
            "1~15자의 소문자, 숫자, -. read와 upload는 쓸 수 없음)"
        )
    return text


def check_address(text: str) -> str:
    """VM의 주소(IP 하나 또는 대역)를 검사해 표준 모양으로 돌려준다.

    주소는 공개키 파일의 from=""과 관리자가 실행할 스크립트에 들어간다. IPv6의 %
    뒤(scope id)에는 아무 글자나 올 수 있어 따옴표나 *를 넣을 수 있으므로 받지 않는다.
    """
    if not re.fullmatch(r"[0-9A-Fa-f:./]{2,49}", text):
        raise UploadError(f"IP 주소가 아닙니다: {text[:50]!r}")
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=True)
        else:
            network = ipaddress.ip_network(text)
    except ValueError as error:
        raise UploadError(f"IP 주소가 아닙니다: {text[:50]!r}") from error
    if network.network_address.is_unspecified:
        raise UploadError(f"쓸 수 없는 주소입니다: {text}")
    if network.prefixlen < _WIDEST[network.version]:
        raise UploadError(
            f"대역이 너무 넓습니다: {text} (IPv4는 /{_WIDEST[4]}, IPv6는 "
            f"/{_WIDEST[6]}까지)"
        )
    if network.num_addresses == 1:
        return str(network.network_address)
    return str(network)


def probe_address(address: str) -> str:
    """주소 제한이 대역일 때 sshd 설정을 확인하는 데 쓸 주소 하나."""
    if "/" not in address:
        return address
    network = ipaddress.ip_network(address)
    return str(next(network.hosts(), network.network_address))


def check_key(text: str, types: tuple[str, ...] = (KEY_TYPE,)) -> str:
    """공개키 한 줄을 검사해 "종류 값"만 돌려준다. 뒤의 설명은 버린다.

    값을 풀어 그 안의 종류가 앞의 종류와 같은지까지 확인한다. 옵션을 앞에 붙이거나
    따옴표, 줄바꿈을 넣어 공개키 파일의 다른 칸을 바꾸지 못하게 한다.
    """
    words = text.split()
    if len(words) < 2 or words[0] not in types or len(words[1]) > _MAX_KEY:
        raise UploadError(f"공개키가 아닙니다 ({' 또는 '.join(types)}만 받음)")
    try:
        blob = base64.b64decode(words[1], validate=True)
        size = struct.unpack(">I", blob[:4])[0]
        kind = blob[4 : 4 + size].decode("ascii")
    except (ValueError, struct.error, UnicodeDecodeError) as error:
        raise UploadError("공개키 값을 읽지 못했습니다") from error
    if kind != words[0]:
        raise UploadError("공개키의 종류와 값이 맞지 않습니다")
    if kind == KEY_TYPE:
        rest = blob[4 + size :]
        if rest[:4] != struct.pack(">I", _ED25519_SIZE) or len(rest) != 4 + 32:
            raise UploadError("ed25519 공개키의 길이가 맞지 않습니다")
    return f"{kind} {base64.b64encode(blob).decode('ascii')}"


@dataclass(frozen=True)
class Machine:
    """관제 노드에 등록할 VM 하나."""

    name: str
    address: str
    key: str

    @property
    def account(self) -> str:
        """관제 노드의 업로드 계정 이름."""
        return PREFIX + self.name


def parse_list(text: str) -> list[Machine]:
    """등록 목록을 읽는다. 한 줄에 "이름 주소 공개키종류 공개키값"이다.

    VM에서 kisa-sec-send --setup이 출력한 줄을 그대로 모은 것이다. 빈 줄과 #으로
    시작하는 줄은 건너뛴다. 하나라도 틀리면 아무것도 등록하지 않는다.
    """
    machines: list[Machine] = []
    problems: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        try:
            if len(words) < 4:
                raise UploadError("이름, 주소, 공개키가 모두 있어야 합니다")
            if words[1] == "-":
                raise UploadError(
                    "주소가 -입니다. VM이 관제 노드에 접속할 때 쓰는 IP를 적으세요"
                )
            machine = Machine(
                check_name(words[0]),
                check_address(words[1]),
                check_key(" ".join(words[2:4])),
            )
        except UploadError as error:
            problems.append(f"{number}번째 줄: {error}")
            continue
        machines.append(machine)
    problems += _duplicates(machines)
    if problems:
        raise UploadError("등록 목록에 문제가 있습니다\n" + "\n".join(problems))
    if not machines:
        raise UploadError("등록 목록에 VM이 없습니다")
    return machines


def _duplicates(machines: list[Machine]) -> list[str]:
    problems = []
    names: set[str] = set()
    keys: set[str] = set()
    for machine in machines:
        if machine.name in names:
            problems.append(f"이름이 겹칩니다: {machine.name}")
        # 키가 같으면 키를 넣은 이미지로 VM을 복제한 것이다. VM끼리 나뉘지 않는다.
        if machine.key in keys:
            problems.append(f"공개키가 겹칩니다: {machine.name} ({machine.key[:30]}…)")
        names.add(machine.name)
        keys.add(machine.key)
    return problems


def default_base() -> Path:
    """이 운영체제의 업로드 폴더."""
    return Path(WINDOWS_BASE if sys.platform == "win32" else LINUX_BASE)


OK, MISSING, PENDING, DENIED, BROKEN = "ok", "missing", "pending", "denied", "broken"


@dataclass(frozen=True)
class Upload:
    """VM 하나의 업로드 상태."""

    name: str
    path: Path
    status: str
    reason: str = ""
    uploaded: datetime | None = None
    size: int | None = None
    text: str = ""
    # in/에 있는 예상하지 않은 파일. 이름은 VM이 정한 글자다.
    extra: tuple[str, ...] = ()


def find_uploads(base: Path, now: datetime) -> list[Upload]:
    """업로드 폴더 아래 계정 폴더(kisa-이름)마다 상태를 읽는다.

    계정 폴더가 있으면 "있어야 할 서버"로 본다. 처음 설정이 틀려 한 번도 올라오지
    않은 VM이 조용히 빠지지 않게 한다.

    Raises:
        UploadError: 업로드 폴더가 없거나 읽을 수 없을 때.
    """
    try:
        entries = sorted(os.scandir(base), key=lambda entry: entry.name)
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise UploadError(
            f"업로드 폴더를 읽지 못했습니다: {base} ({reason})"
        ) from error
    found = []
    for entry in entries:
        name = entry.name.removeprefix(PREFIX)
        if not entry.name.startswith(PREFIX) or not _NAME.fullmatch(name):
            continue
        if name in RESERVED or entry.is_symlink() or not entry.is_dir():
            continue
        found.append(_read_one(Path(entry.path), name, now))
    return found


def _read_one(folder: Path, name: str, now: datetime) -> Upload:
    inbox = folder / INBOX
    path = inbox / FILE
    try:
        names = sorted(os.listdir(inbox))
    except PermissionError:
        return Upload(name, path, DENIED, _DENIED)
    except OSError as error:
        reason = error.strerror or type(error).__name__
        return Upload(name, path, BROKEN, f"업로드 폴더를 읽지 못함 ({reason})")
    extra = tuple(item for item in names if item not in (FILE, PART))
    if FILE not in names:
        registered = datetime.fromtimestamp(folder.stat().st_mtime, UTC)
        if now - registered < GRACE:
            reason = "등록한 지 하루가 지나지 않아 아직 결과가 없음"
            return Upload(name, path, PENDING, reason, extra=extra)
        return Upload(name, path, MISSING, "결과가 올라오지 않음", extra=extra)
    return _read_file(name, path, extra)


_DENIED = (
    "읽을 권한이 없음. 점검 계정을 kisa-read 그룹에 넣은 뒤 다시 로그인하세요"
    if sys.platform != "win32"
    else "읽을 권한이 없음. upload add를 점검할 계정으로 다시 만들어 실행하세요"
)


def _read_file(name: str, path: Path, extra: tuple[str, ...]) -> Upload:
    """파일을 한 번 열고, 연 파일로 종류와 크기를 확인한다.

    확인한 뒤 읽기 전에 VM이 다른 파일로 바꿔치지 못하게 한다.
    """
    if path.is_symlink():
        return Upload(name, path, BROKEN, "링크 파일이라 읽지 않음", extra=extra)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    # 링크를 따라가지 않고, 파일 자리에 파이프를 두어도 멈추지 않는다.
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except PermissionError:
        return Upload(name, path, DENIED, _DENIED, extra=extra)
    except OSError as error:
        reason = error.strerror or type(error).__name__
        return Upload(name, path, BROKEN, f"파일을 열지 못함 ({reason})", extra=extra)
    with os.fdopen(descriptor, "rb") as file:
        found = os.fstat(file.fileno())
        uploaded = datetime.fromtimestamp(found.st_mtime, UTC)
        if not stat.S_ISREG(found.st_mode):
            return Upload(name, path, BROKEN, "일반 파일이 아님", extra=extra)
        data = file.read(MAX_SIZE + 1)
    if len(data) > MAX_SIZE:
        reason = f"파일이 너무 큼 ({MAX_SIZE // 1024 // 1024}MB 넘음)"
        return Upload(name, path, BROKEN, reason, uploaded, len(data), extra=extra)
    # 게시자 이름에 잘못된 글자가 하나 있어도 나머지는 비교해야 한다.
    text = data.decode("utf-8", errors="replace")
    return Upload(name, path, OK, "", uploaded, len(data), text, extra)


def safe_name(text: str, limit: int = 40) -> str:
    """VM이 정한 파일 이름을 보여 줄 수 있게 바꾼다.

    Linux는 UTF-8이 아닌 파일 이름을 짝 없는 서로게이트로 돌려주어, 그대로 결과
    화면에 쓰면 점검 전체가 멈춘다.
    """
    text = text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    kept = "".join(
        "?" if unicodedata.category(char) in _HIDDEN else char for char in text
    )
    return kept if len(kept) <= limit else kept[: limit - 1] + "…"


def local_time(moment: datetime) -> str:
    """한국 시각으로 보여 준다."""
    return moment.astimezone(_KST).strftime("%Y-%m-%d %H:%M")


def outdated(collector: str) -> bool:
    """수집 스크립트가 이 관제 노드가 받는 가장 낮은 버전보다 오래됐는지.

    버전을 모르는 결과(직접 만든 파일 등)는 오래됐다고 보지 않는다.
    """
    if not collector:
        return False
    return _numbers(collector) < _numbers(MIN_COLLECTOR)


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def notes(upload: Upload, now: datetime, collector: str = "") -> tuple[str, ...]:
    """결과는 읽었지만 알려야 할 것. 첫 콜론 앞이 알림의 종류다(숫자는 무시)."""
    found = []
    if outdated(collector):
        found.append(
            f"수집 스크립트가 오래됨: {collector} (이 관제 노드는 {MIN_COLLECTOR} "
            "이상을 권함). VM의 스크립트를 새 버전으로 바꾸세요"
        )
    if upload.uploaded and now - upload.uploaded > STALE:
        found.append(
            f"{STALE.days}일 넘게 새 결과가 올라오지 않음: 마지막 업로드 "
            f"{local_time(upload.uploaded)}"
        )
    if upload.extra:
        names = ", ".join(safe_name(item) for item in upload.extra[:3])
        found.append(f"업로드 폴더에 예상하지 않은 파일 {len(upload.extra)}개: {names}")
    return tuple(found)


def load(base: Path, now: datetime) -> tuple[list[Loaded], list[Failed], list[Failed]]:
    """업로드된 결과를 읽는다. 읽은 것, 읽지 못한 것, 아직 기다리는 것을 돌려준다.

    Raises:
        UploadError: 업로드 폴더를 읽을 수 없을 때.
    """
    loaded: list[Loaded] = []
    failed: list[Failed] = []
    pending: list[Failed] = []
    for upload in find_uploads(base, now):
        source = f"{PREFIX}{upload.name}/{INBOX}"
        if upload.status == PENDING:
            pending.append(Failed(upload.path, upload.name, upload.reason))
            continue
        if upload.status != OK:
            failed.append(Failed(upload.path, upload.name, upload.reason))
            continue
        try:
            inventory: Inventory = parse_inventory(upload.text)
        except InventoryError as error:
            failed.append(Failed(upload.path, upload.name, f"형식 오류: {error}"))
            continue
        loaded.append(
            Loaded(
                upload.path,
                source,
                inventory,
                server=upload.name,
                notes=notes(upload, now, inventory.collector),
            )
        )
    return loaded, failed, pending
