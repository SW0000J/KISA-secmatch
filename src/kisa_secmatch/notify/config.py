"""알림 설정을 읽고 쓰며 받는 주소를 검사한다.

설정은 data 폴더의 notify.toml에 둔다. 저장소에는 올라가지 않는다(.gitignore,
pre-commit). 비밀번호를 적는 칸은 없다.
"""

import json
import os
import re
import sys
import time
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path

CONFIG = "notify.toml"
# 비밀번호는 설정 파일에 두지 않고 이 환경 변수나 이 파일에서만 읽는다.
LOGIN_ENV = "KISA_SECMATCH_SMTP_PASSWORD"
LOGIN_FILE = "smtp.secret"
FILE, SMTP = "file", "smtp"
METHODS = (FILE, SMTP)
SECURITIES = {"ssl": 465, "starttls": 587}
_MAX_PORT = 65535
_MAX_PASSWORD = 1024
# shared/examples/smtp.secret.example의 첫 줄
_PLACEHOLDER = "CHANGE-ME"
# 설정 파일에 넣으면 안 되는 이름
_SECRET_KEYS = {"password", "pass", "passwd", "pwd", "secret", "token"}
# 이 도구가 만든 알림 파일의 표식. pre-commit이 이 글자가 든 파일을 막는다. 소스에
# 그대로 적으면 소스도 막히므로 나눠 적는다.
MARKER = "kisa-secmatch" + "-private"
_MAX_ADDRESS = 254
_REPLACE_ATTEMPTS = 5
# 오래된 메일 서버는 이름 부분의 %, !, @를 다른 서버로 넘기는 표시로 읽어, 허용
# 도메인 검사를 우회할 수 있다. 흔히 쓰는 글자만 받는다.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_ADDRESS = re.compile(
    rf"(?P<local>[A-Za-z0-9._+-]+)@(?P<domain>{_LABEL}(?:\.{_LABEL})+)"
)
_DOMAIN = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
_IP = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


class NotifyError(Exception):
    """알림 설정이 없거나 잘못됐거나, 알림을 보내지 못했다."""


@dataclass(frozen=True)
class Server:
    """보내는 메일 서버. 비밀번호는 여기 두지 않는다."""

    host: str
    port: int
    # "ssl"은 처음부터 암호화(보통 465), "starttls"는 연결한 뒤 암호화(보통 587)
    security: str
    user: str
    # 사내 인증 기관의 인증서 파일. 비어 있으면 운영체제가 믿는 인증서만 쓴다.
    cafile: str = ""


@dataclass(frozen=True)
class Settings:
    """알림 설정."""

    method: str
    sender: str
    allowed_domains: tuple[str, ...]
    recipients: tuple[str, ...]
    server: Server | None = None

    def allows(self, address: str) -> bool:
        """받는 주소가 허용한 도메인인지 확인한다. 하위 도메인은 따로 허용해야 한다."""
        return address.rsplit("@", 1)[1] in self.allowed_domains


def check_address(text: str) -> str:
    """주소 하나를 검사하고 도메인을 소문자로 바꿔 돌려준다.

    Raises:
        NotifyError: 이름@도메인 형식 하나가 아닐 때.
    """
    match = _ADDRESS.fullmatch(text)
    if match is None or len(text) > _MAX_ADDRESS:
        raise NotifyError(f"메일 주소 형식이 아닙니다: {text[:80]!r}")
    return f"{match['local']}@{match['domain'].lower()}"


def check_domain(text: str) -> str:
    """허용할 도메인을 검사하고 소문자로 돌려준다."""
    domain = text.strip().lower()
    if not _DOMAIN.fullmatch(domain) or len(domain) > _MAX_ADDRESS:
        raise NotifyError(f"도메인 형식이 아닙니다: {text[:80]!r}")
    return domain


def check_server(
    host: str, port: int | None, security: str, user: str, cafile: str = ""
) -> Server:
    """보내는 메일 서버 설정을 검사한다."""
    name = host.strip().lower()
    if not _DOMAIN.fullmatch(name) and not _IP.fullmatch(name):
        raise NotifyError(f"메일 서버 주소 형식이 아닙니다: {host[:80]!r}")
    if security not in SECURITIES:
        raise NotifyError(f"암호화 방식은 ssl이나 starttls입니다: {security[:20]!r}")
    port = SECURITIES[security] if port is None else port
    if not 0 < port <= _MAX_PORT:
        raise NotifyError(f"포트 번호가 잘못됐습니다: {port}")
    # SMTP 로그인은 ASCII만 보낼 수 있다. 다른 글자면 보내다가 멈춘다.
    if not user or len(user) > _MAX_ADDRESS or not _plain(user) or " " in user:
        raise NotifyError(f"로그인 계정은 영문, 숫자, 기호만 씁니다: {user[:80]!r}")
    if cafile:
        path = Path(cafile)
        if not path.is_absolute() or not path.is_file() or is_link(path):
            raise NotifyError(f"인증서 파일을 절대 경로로 주세요: {cafile[:200]!r}")
    return Server(name, port, security, user, cafile)


def _plain(text: str) -> bool:
    return text.isascii() and text.isprintable()


def read_password(folder: Path) -> str:
    """SMTP 비밀번호를 환경 변수나 data 폴더의 smtp.secret에서 읽는다.

    Raises:
        NotifyError: 둘 다 없거나, 다른 사용자가 읽을 수 있는 파일일 때.
    """
    found = os.environ.get(LOGIN_ENV, "")
    path = folder / LOGIN_FILE
    if not found:
        found = _password_file(path)
    if not found:
        hint = ""
        if path.with_name(f"{LOGIN_FILE}.txt").exists():
            # 메모장은 이름 뒤에 .txt를 붙여 저장한다.
            hint = f" {LOGIN_FILE}.txt가 있습니다. 이름을 {LOGIN_FILE}로 바꾸세요."
        raise NotifyError(
            f"SMTP 비밀번호가 없습니다. 환경 변수 {LOGIN_ENV}나 {path} 파일에 "
            f"직접 넣으세요.{hint}"
        )
    if found == _PLACEHOLDER:
        raise NotifyError(
            f"SMTP 비밀번호가 예시 값({_PLACEHOLDER}) 그대로입니다. {path}의 첫 줄을 "
            "실제 비밀번호로 바꾸세요."
        )
    # 오류 문구에 비밀번호 글자가 나오지 않게 값은 적지 않는다.
    if len(found) > _MAX_PASSWORD or not _plain(found):
        raise NotifyError(
            "SMTP 비밀번호에 쓸 수 없는 글자가 있습니다. 메일 서버 로그인은 영문, 숫자, "
            "기호만 보낼 수 있습니다."
        )
    return found


def _password_file(path: Path) -> str:
    """비밀번호 파일의 첫 줄. 없으면 빈 문자열이다."""
    if is_link(path):
        raise NotifyError(f"링크 파일은 읽지 않습니다: {path}")
    _check_owner(path, private=True)
    try:
        with path.open("rb") as file:
            raw = file.read(_MAX_PASSWORD * 4)
    except FileNotFoundError:
        return ""
    except OSError as error:
        raise NotifyError(
            f"SMTP 비밀번호 파일을 읽지 못했습니다: {type(error).__name__}"
        ) from error
    try:
        # PowerShell 5.1과 예전 메모장은 UTF-8 파일 앞에 BOM을 붙인다.
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise NotifyError(
            "SMTP 비밀번호 파일을 UTF-8로 읽지 못했습니다. 메모장에서 UTF-8로 다시 "
            "저장하세요."
        ) from None
    lines = text.splitlines()
    return lines[0] if lines else ""


def load(folder: Path) -> Settings:
    """설정을 읽는다.

    Raises:
        NotifyError: 설정이 없거나 형식이 다를 때.
    """
    path = folder / CONFIG
    _check_owner(path)
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise NotifyError(
            "알림 설정이 없습니다. kisa-secmatch notify setup --from 보내는주소 로 "
            "먼저 만드세요."
        ) from error
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise NotifyError(f"알림 설정을 읽지 못했습니다: {error}") from error
    try:
        sender, recipients = document["sender"], document["recipients"]
        method = str(sender["method"])
        if method not in METHODS:
            raise NotifyError(f"지원하지 않는 보내기 방식입니다: {method[:40]!r}")
        if leaked := _SECRET_KEYS & {str(key).lower() for key in sender}:
            raise NotifyError(
                f"설정 파일에 비밀번호({', '.join(sorted(leaked))})를 넣지 마세요. 지우고 "
                f"같은 폴더의 {LOGIN_FILE} 파일에 넣으세요."
            )
        server = None
        if method == SMTP:
            port = sender["port"]
            if not isinstance(port, int) or isinstance(port, bool):
                raise NotifyError(f"포트 번호가 잘못됐습니다: {port!r}")
            server = check_server(
                str(sender["host"]),
                port,
                str(sender["security"]),
                str(sender["user"]),
                str(sender.get("cafile", "")),
            )
        settings = Settings(
            method,
            check_address(str(sender["from"])),
            tuple(check_domain(str(item)) for item in recipients["allowed_domains"]),
            tuple(check_address(str(item)) for item in recipients["addresses"]),
            server,
        )
    except (KeyError, TypeError) as error:
        raise NotifyError(f"알림 설정의 형식이 다릅니다: {error}") from error
    if not settings.allowed_domains:
        raise NotifyError("알림 설정에 허용 도메인이 없습니다.")
    return settings


def save(folder: Path, settings: Settings) -> None:
    """설정을 쓴다. 중간에 끊겨도 반쪽 파일이 남지 않게 다른 이름으로 쓴 뒤 바꾼다."""
    lines = [
        f"# {MARKER}: kisa-secmatch 알림 설정. 저장소에 올리지 마세요.",
        "# 비밀번호는 여기 쓰지 않습니다. 환경 변수 KISA_SECMATCH_SMTP_PASSWORD나",
        "# 같은 폴더의 smtp.secret 파일에 넣습니다.",
        "[sender]",
        f"method = {_string(settings.method)}  # file: outbox에 .eml로 저장, smtp: 메일 서버로 보냄",
        f"from = {_string(settings.sender)}",
    ]
    if settings.server:
        server = settings.server
        lines += [
            f"host = {_string(server.host)}",
            f"port = {server.port}",
            f"security = {_string(server.security)}  # ssl 또는 starttls",
            f"user = {_string(server.user)}",
        ]
        if server.cafile:
            lines.append(f"cafile = {_string(server.cafile)}")
    lines += [
        "",
        "[recipients]",
        f"allowed_domains = {_strings(settings.allowed_domains)}",
        f"addresses = {_strings(settings.recipients)}",
        "",
    ]
    write_private(folder / CONFIG, "\n".join(lines).encode())


def setup(
    folder: Path, sender: str, allow: list[str], server: Server | None = None
) -> tuple[Settings, list[str]]:
    """보내는 주소, 허용 도메인, 메일 서버를 정한다. 받는 주소는 그대로 둔다.

    ``server``가 없으면 메일 서버로 보내지 않고 outbox에 .eml로 저장한다.

    Returns:
        새 설정과, 허용 도메인에서 벗어나 보내지 않게 될 받는 주소.
    """
    address = check_address(sender)
    domains = tuple(dict.fromkeys([check_domain(item) for item in allow])) or (
        address.rsplit("@", 1)[1],
    )
    try:
        recipients = load(folder).recipients
    except NotifyError:
        recipients = ()
    settings = Settings(SMTP if server else FILE, address, domains, recipients, server)
    save(folder, settings)
    return settings, [item for item in recipients if not settings.allows(item)]


def add(folder: Path, address: str) -> tuple[Settings, str]:
    """받는 주소를 등록한다. 이미 있으면 그대로 둔다.

    Raises:
        NotifyError: 형식이 다르거나 허용하지 않은 도메인일 때.
    """
    settings = load(folder)
    found = check_address(address)
    if not settings.allows(found):
        domains = ", ".join(settings.allowed_domains)
        raise NotifyError(
            f"허용하지 않은 도메인입니다: {found}. 허용 도메인: {domains}. "
            "회사 밖 주소로 취약점 정보가 나가지 않게 막습니다."
        )
    for item in settings.recipients:
        if item.casefold() == found.casefold():
            return settings, item
    settings = replace(settings, recipients=(*settings.recipients, found))
    save(folder, settings)
    return settings, found


def remove(folder: Path, address: str) -> Settings:
    """받는 주소를 지운다.

    Raises:
        NotifyError: 등록되지 않은 주소일 때.
    """
    settings = load(folder)
    kept = tuple(
        item for item in settings.recipients if item.casefold() != address.casefold()
    )
    if kept == settings.recipients:
        raise NotifyError(f"등록되지 않은 주소입니다: {address[:80]!r}")
    settings = replace(settings, recipients=kept)
    save(folder, settings)
    return settings


def write_private(path: Path, body: bytes) -> None:
    """본인만 읽을 수 있게 쓴다. 다른 이름으로 쓴 뒤 바꿔 반쪽 파일이 남지 않는다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if is_link(path):
        raise NotifyError(f"링크 파일에는 쓰지 않습니다: {path.name}")
    # 임시 파일도 .gitignore의 *.tmp에 걸리는 이름으로 짓는다.
    temporary = path.with_name(f"{path.name}.tmp")
    temporary.unlink(missing_ok=True)
    file = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(file, "wb") as stream:
        stream.write(body)
    _replace(temporary, path)


def is_link(path: Path) -> bool:
    """링크나 Windows의 junction인지 확인한다."""
    return path.is_symlink() or path.is_junction()


def _check_owner(path: Path, *, private: bool = False) -> None:
    """다른 사용자가 고칠 수 있는 설정, 읽을 수 있는 비밀번호는 읽지 않는다(Linux).

    허용 도메인을 바꾸면 취약점 정보를 회사 밖으로 보내게 할 수 있다. Windows는 폴더
    권한을 따르므로 data 폴더를 본인 사용자 폴더 안에 두어야 한다.
    """
    if sys.platform == "win32":
        return
    if not path.exists():
        return
    found = path.stat()
    blocked = 0o077 if private else 0o022
    if found.st_uid != os.getuid() or found.st_mode & blocked:
        what = "읽을 수 있는 비밀번호" if private else "고칠 수 있는 설정"
        raise NotifyError(
            f"다른 사용자가 {what}이라 읽지 않습니다: {path} (chmod 600으로 고치세요)"
        )


def _replace(source: Path, target: Path) -> None:
    """이름을 바꾼다. Windows에서 백신이 잠깐 파일을 잡고 있으면 다시 시도한다."""
    for attempt in range(_REPLACE_ATTEMPTS):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == _REPLACE_ATTEMPTS - 1:
                raise
            time.sleep(0.2 * (attempt + 1))


def _string(text: str) -> str:
    # JSON 문자열의 이스케이프는 TOML 기본 문자열에서도 유효하다.
    return json.dumps(text, ensure_ascii=False)


def _strings(items: tuple[str, ...]) -> str:
    return "[" + ", ".join(_string(item) for item in items) + "]"
