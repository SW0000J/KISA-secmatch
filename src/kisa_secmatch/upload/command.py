"""``kisa-secmatch upload`` 명령: VM이 관제 노드에 결과를 올리게 하는 설정을 돕는다.

관제 노드에서 실행할 스크립트와 VM에서 실행할 명령을 보여 주기만 한다. 시스템은
사람이 확인한 뒤 직접 바꾼다.
"""

import argparse
import getpass
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

from kisa_secmatch.inventory import InventoryError, parse_inventory
from kisa_secmatch.output import say
from kisa_secmatch.upload import (
    HOST_KEY_TYPES,
    OK,
    PENDING,
    Machine,
    UploadError,
    check_address,
    check_key,
    check_name,
    default_base,
    find_uploads,
    linux,
    local_time,
    notes,
    parse_list,
    windows,
)

_EXIT_PROBLEM = 3
_PROJECT = Path(__file__).resolve().parents[3]
# Linux 계정 이름과 Windows의 "도메인\계정". 스크립트에 넣으므로 따옴표 등은 받지 않는다.
_LINUX_USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")
_WINDOWS_USER = re.compile(r"[A-Za-z0-9._ -]{1,64}\\[A-Za-z0-9._ $-]{1,64}")
_HOST_KEYS = {
    "linux": Path("/etc/ssh"),
    "windows": Path(r"C:\ProgramData\ssh"),
}


def upload_main(argv: list[str]) -> int:
    """``upload`` 명령의 시작점."""
    args = _parser().parse_args(argv)
    try:
        return int(args.handler(args))
    except UploadError as error:
        say(f"오류: {error}", error=True)
        return 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kisa-secmatch upload",
        description=(
            "VM이 매일 수집 결과를 관제 노드에 SFTP로 올리게 합니다. 관제 노드와 VM에서 "
            "실행할 명령을 보여 주기만 하고, 시스템은 바꾸지 않습니다."
        ),
        epilog=(
            "순서: 1) upload server로 관제 노드 준비  2) upload hostkey가 보여 주는 명령을 "
            "VM마다 실행  3) VM이 출력한 줄을 목록 파일에 모아 upload add --list  "
            "4) 점검: kisa-secmatch --uploads 폴더"
        ),
    )
    target = argparse.ArgumentParser(add_help=False)
    target.add_argument(
        "--for",
        dest="system",
        choices=["linux", "windows"],
        default="windows" if sys.platform == "win32" else "linux",
        help="관제 노드의 운영체제 (기본: 이 컴퓨터)",
    )
    output = argparse.ArgumentParser(add_help=False)
    output.add_argument(
        "-o",
        "--output",
        type=Path,
        metavar="파일",
        help="스크립트를 화면 대신 이 파일에 저장 (Windows용은 BOM 있는 UTF-8)",
    )
    commands = parser.add_subparsers(required=True, metavar="명령")

    server = commands.add_parser(
        "server",
        parents=[target, output],
        help="관제 노드 준비 스크립트 (처음 한 번, 관리자 권한으로 실행)",
    )
    server.add_argument(
        "--operator",
        help="점검을 돌릴 계정. 올라온 파일을 읽게 함 (기본: 지금 계정)",
    )
    server.set_defaults(handler=_server)

    hostkey = commands.add_parser(
        "hostkey",
        parents=[target],
        help="VM마다 실행할 준비 명령 (관제 노드의 호스트 키가 들어 있음)",
    )
    hostkey.add_argument(
        "--host", required=True, help="VM이 접속할 이 관제 노드의 IP 주소"
    )
    hostkey.add_argument("--port", type=int, default=22, help="SSH 포트 (기본 22)")
    hostkey.add_argument(
        "--key-file",
        type=Path,
        metavar="파일",
        help="호스트 공개키 파일 (기본: ssh_host_ed25519_key.pub)",
    )
    hostkey.set_defaults(handler=_hostkey)

    added = commands.add_parser(
        "add",
        parents=[target, output],
        help="업로드 계정 등록 스크립트 (관리자 권한으로 실행)",
    )
    added.add_argument(
        "--list",
        type=Path,
        metavar="파일",
        help="VM이 출력한 줄(이름 주소 공개키)을 모은 파일. 한 줄에 VM 하나",
    )
    added.add_argument("name", nargs="?", help="VM 하나만 등록할 때의 이름")
    added.add_argument("--key", help="VM 하나만 등록할 때의 공개키")
    added.add_argument(
        "--from", dest="address", help="VM 하나만 등록할 때의 IP 주소 (또는 대역)"
    )
    added.add_argument(
        "--operator",
        help="점검을 돌릴 계정 (Windows용에서만 씀. 기본: 지금 계정)",
    )
    added.set_defaults(handler=_add)

    removed = commands.add_parser(
        "remove",
        parents=[target, output],
        help="업로드 계정 삭제 스크립트. 올라온 파일은 removed 폴더로 옮김",
    )
    removed.add_argument("names", nargs="+", metavar="이름")
    removed.set_defaults(handler=_remove)

    listed = commands.add_parser(
        "list", help="VM마다 마지막 업로드 시각, 크기, 컴퓨터 이름, 문제를 보여 줌"
    )
    listed.add_argument(
        "--uploads",
        type=Path,
        metavar="폴더",
        help=f"업로드 폴더 (기본: {default_base()})",
    )
    listed.set_defaults(handler=_list)
    return parser


def _operator(args: argparse.Namespace) -> str:
    """점검을 돌릴 계정. 다른 운영체제용 스크립트를 만들 때는 직접 받아야 한다."""
    given: str | None = args.operator
    current = "windows" if sys.platform == "win32" else "linux"
    if given is None and args.system != current:
        raise UploadError(
            "다른 운영체제용 스크립트에는 점검을 돌릴 계정을 --operator로 주세요"
        )
    if args.system == "windows":
        if given is None:
            given = f"{os.environ.get('USERDOMAIN', '')}\\{getpass.getuser()}"
        if not _WINDOWS_USER.fullmatch(given):
            raise UploadError(
                f"Windows 계정은 '컴퓨터또는도메인\\계정' 모양이어야 합니다: {given!r}"
            )
        return given
    if given is None:
        given = getpass.getuser()
    if not _LINUX_USER.fullmatch(given):
        raise UploadError(f"Linux 계정 이름이 아닙니다: {given!r}")
    return given


def _emit(args: argparse.Namespace, script: str) -> int:
    if args.output is None:
        # Windows 콘솔과 리디렉션에서 깨지지 않게 줄바꿈만 바꿔 그대로 출력한다.
        sys.stdout.write(script)
        return 0
    path: Path = args.output
    encoding = "utf-8-sig" if args.system == "windows" else "utf-8"
    newline = "\r\n" if args.system == "windows" else "\n"
    path.write_text(script, encoding=encoding, newline=newline)
    say(f"저장함: {path.resolve()}", error=True)
    if args.system == "windows":
        say(
            "관리자 PowerShell에서 실행: powershell -NoProfile -ExecutionPolicy Bypass "
            f'-File "{path.resolve()}"',
            error=True,
        )
    else:
        say(f"내용을 확인한 뒤 실행: sudo sh {path.resolve()}", error=True)
    return 0


def _server(args: argparse.Namespace) -> int:
    operator = _operator(args)
    if args.system == "windows":
        return _emit(args, windows.server_script(operator))
    if operator == "root":
        say(
            "주의: root로 점검하지 마세요. 점검할 계정으로 다시 실행하거나 "
            "--operator를 주세요.",
            error=True,
        )
    return _emit(args, linux.server_script(operator))


def _hostkey(args: argparse.Namespace) -> int:
    host = check_address(args.host)
    if "/" in host:
        raise UploadError("--host에는 대역이 아닌 IP 주소 하나를 주세요")
    if not 1 <= args.port <= 65535:
        raise UploadError("포트는 1~65535입니다")
    path = args.key_file or _HOST_KEYS[args.system] / "ssh_host_ed25519_key.pub"
    try:
        text = Path(path).read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as error:
        raise UploadError(
            f"호스트 공개키를 읽지 못했습니다: {path}. 관제 노드 준비(upload server)를 "
            "먼저 하거나 --key-file로 주세요."
        ) from error
    key = check_key(text, HOST_KEY_TYPES)
    port = "" if args.port == 22 else f" --port {args.port}"
    ps_port = "" if args.port == 22 else f" -Port {args.port}"
    linux_dir = _PROJECT / "collector" / "linux"
    windows_dir = _PROJECT / "collector" / "windows"
    lines = [
        "# VM마다 아래 명령을 실행하세요. 모든 VM에서 같습니다.",
        "# 키와 설정을 만들고 10분마다 도는 예약 실행을 등록한 뒤, 관제 노드에 등록할 "
        "줄을 출력합니다.",
        "# 출력된 줄을 이 관제 노드의 목록 파일(예: data/vms.txt)에 모아 "
        "kisa-secmatch upload add --list data/vms.txt 를 실행하세요.",
        "",
        "# Linux VM: 스크립트 두 개를 VM의 한 폴더에 복사한 뒤, 보낼 계정(root 아님)으로 "
        "실행",
        f"#   {linux_dir / 'kisa-sec-collect.sh'}",
        f"#   {linux_dir / 'kisa-sec-send.sh'}",
        f"sh kisa-sec-send.sh --setup {host}{port} --host-key '{key}'",
        "",
        "# Windows PC: 스크립트 두 개를 한 폴더에 복사한 뒤, 그 폴더에서 PowerShell로 실행",
        f"#   {windows_dir / 'kisa-sec-collect.ps1'}",
        f"#   {windows_dir / 'kisa-sec-send.ps1'}",
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\kisa-sec-send.ps1 "
        f"-Setup -Server {host}{ps_port} -HostKey '{key}'",
    ]
    for line in lines:
        say(line)
    return 0


def _add(args: argparse.Namespace) -> int:
    if args.list is not None:
        if args.name or args.key or args.address:
            raise UploadError("--list와 이름·--key·--from은 함께 쓸 수 없습니다")
        try:
            text = args.list.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as error:
            raise UploadError(f"목록 파일을 읽지 못했습니다: {args.list}") from error
        machines = parse_list(text)
    elif args.name and args.key and args.address:
        machines = [
            Machine(
                check_name(args.name), check_address(args.address), check_key(args.key)
            )
        ]
    else:
        raise UploadError("--list 파일이나, 이름과 --key, --from을 함께 주세요")
    if args.system == "windows":
        return _emit(args, windows.add_script(machines, _operator(args)))
    return _emit(args, linux.add_script(machines))


def _remove(args: argparse.Namespace) -> int:
    names = [check_name(name) for name in args.names]
    if args.system == "windows":
        return _emit(args, windows.remove_script(names))
    return _emit(args, linux.remove_script(names))


def _list(args: argparse.Namespace) -> int:
    base: Path = args.uploads or default_base()
    now = datetime.now(UTC)
    uploads = find_uploads(base, now)
    if not uploads:
        say(f"등록된 VM이 없습니다: {base}")
        return 0
    problems = 0
    say(
        f"{'이름':<16}{'상태':<8}{'마지막 업로드':<18}{'크기':>9}  {'스크립트':<10}"
        "컴퓨터 이름 / 문제"
    )
    for upload in uploads:
        when = local_time(upload.uploaded) if upload.uploaded else "-"
        size = f"{upload.size:,}" if upload.size is not None else "-"
        detail = upload.reason
        collector = ""
        state = (
            "정상"
            if upload.status == OK
            else "대기"
            if upload.status == PENDING
            else "문제"
        )
        if upload.status == OK:
            try:
                inventory = parse_inventory(upload.text)
                detail = inventory.host or "(이름 없음)"
                collector = inventory.collector
            except InventoryError as error:
                state, detail = "문제", f"형식 오류: {error}"
        extra = list(notes(upload, now, collector)) if upload.status == OK else []
        if extra:
            state = "주의"
        if state in ("문제", "주의"):
            problems += 1
        version = collector or "-"
        say(f"{upload.name:<16}{state:<8}{when:<18}{size:>9}  {version:<10}{detail}")
        for note in extra:
            say(f"{'':<16}{'':<8}{'':<18}{'':>9}  {'':<10}{note}")
    return _EXIT_PROBLEM if problems else 0
