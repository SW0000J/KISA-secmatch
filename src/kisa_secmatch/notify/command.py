"""``kisa-secmatch notify`` 명령: 알림 설정과 받는 주소를 관리한다."""

import argparse
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from kisa_secmatch.lock import BusyError, DataLock
from kisa_secmatch.notify import Outcome, make_sender, send_notice
from kisa_secmatch.notify.config import (
    CONFIG,
    LOGIN_ENV,
    LOGIN_FILE,
    SECURITIES,
    SMTP,
    NotifyError,
    add,
    check_server,
    load,
    read_password,
    remove,
    setup,
)
from kisa_secmatch.notify.outbox import OUTBOX
from kisa_secmatch.notify.smtp import probe
from kisa_secmatch.output import say

EXIT_NOTIFY = 5
_EXIT_BUSY = 6
_PROJECT = Path(__file__).resolve().parents[3]


def notify_main(argv: list[str]) -> int:
    """``notify`` 명령의 시작점."""
    args = _parser().parse_args(argv)
    data: Path = args.data.resolve()
    try:
        with DataLock(data) as lock:
            if lock.warning:
                say(f"주의: {lock.warning}", error=True)
            return int(args.handler(args, data))
    except BusyError as error:
        say(f"오류: {error}", error=True)
        return _EXIT_BUSY
    except NotifyError as error:
        say(f"오류: {error}", error=True)
        return EXIT_NOTIFY


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kisa-secmatch notify",
        description=(
            "새로 생긴 취약점을 알릴 주소를 관리합니다. 메일 서버를 정하지 않으면 "
            f"data/{OUTBOX} 폴더에 .eml 파일로 저장합니다."
        ),
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--data", type=Path, default=Path("data"), help="결과와 자료를 둘 폴더"
    )
    commands = parser.add_subparsers(required=True, metavar="명령")
    made = commands.add_parser(
        "setup",
        parents=[common],
        help="보내는 주소, 받을 수 있는 도메인, 메일 서버를 정함",
    )
    made.add_argument("--from", dest="sender", required=True, help="보내는 주소")
    made.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="도메인",
        help="받는 주소로 허용할 도메인. 여러 번 줄 수 있음 (기본: 보내는 주소의 도메인)",
    )
    made.add_argument(
        "--smtp", metavar="서버", help="보내는 메일 서버. 없으면 outbox에 .eml로 저장"
    )
    made.add_argument(
        "--port", type=int, help="메일 서버 포트 (기본: ssl 465, starttls 587)"
    )
    made.add_argument(
        "--security",
        choices=sorted(SECURITIES),
        default="starttls",
        help="암호화 방식 (기본: starttls)",
    )
    made.add_argument("--user", help="메일 서버 로그인 계정 (기본: 보내는 주소)")
    made.add_argument(
        "--cafile",
        metavar="파일",
        help="사내 인증 기관의 인증서 파일 (절대 경로). 서버 인증서 검증은 끄지 않음",
    )
    made.add_argument(
        "--no-smtp",
        action="store_true",
        help="메일 서버 설정을 지우고 outbox에 .eml로 저장",
    )
    made.set_defaults(handler=_setup)
    probed = commands.add_parser(
        "probe",
        parents=[common],
        help="메일 서버에 연결해 암호화와 로그인 방식을 확인 (메일은 보내지 않음)",
    )
    probed.add_argument(
        "--login", action="store_true", help="비밀번호로 로그인까지 해 봄"
    )
    probed.set_defaults(handler=_probe)
    added = commands.add_parser(
        "add", parents=[common], help="받는 주소를 등록하고 확인 메일을 보냄"
    )
    added.add_argument("address", help="받는 주소")
    added.set_defaults(handler=_add)
    removed = commands.add_parser("remove", parents=[common], help="받는 주소를 지움")
    removed.add_argument("address", help="받는 주소")
    removed.set_defaults(handler=_remove)
    listed = commands.add_parser("list", parents=[common], help="설정을 보여 줌")
    listed.set_defaults(handler=_list)
    tested = commands.add_parser(
        "test", parents=[common], help="등록한 모든 주소로 시험 메일을 보냄"
    )
    tested.set_defaults(handler=_test)
    return parser


def _setup(args: argparse.Namespace, data: Path) -> int:
    server = None
    if args.smtp:
        server = check_server(
            args.smtp,
            args.port,
            args.security,
            args.user or args.sender,
            args.cafile or "",
        )
    elif not args.no_smtp:
        # 허용 도메인만 바꾸려고 다시 실행해도 메일 서버 설정이 사라지지 않게 한다.
        try:
            server = load(data).server
        except NotifyError:
            server = None
    settings, outside = setup(data, args.sender, args.allow, server)
    say(f"설정을 저장함: {data / CONFIG} (저장소에는 올라가지 않음)")
    say(f"보내는 주소: {settings.sender}")
    if settings.server:
        found = settings.server
        say(
            f"메일 서버: {found.host}:{found.port} ({found.security}), 계정 {found.user}"
        )
        say(
            f"비밀번호는 환경 변수 {LOGIN_ENV}나 {data / LOGIN_FILE} 파일에 "
            "직접 넣으세요. 설정 파일에는 쓰지 않습니다."
        )
    else:
        say(f"메일 서버를 정하지 않아 {data / OUTBOX}에 .eml로 저장합니다.")
    say(f"허용 도메인: {', '.join(settings.allowed_domains)}")
    for address in outside:
        say(f"주의: 허용 도메인이 아니라 보내지 않게 된 주소: {address}", error=True)
    say("")
    say("정기 실행 명령 (<수집 결과 폴더>를 바꿔 쓰세요. 경로는 모두 절대 경로입니다)")
    for line in schedule_lines(data):
        say(f"  {line}")
    return 0


def schedule_lines(data: Path) -> list[str]:
    """작업 스케줄러와 cron은 현재 폴더가 달라 절대 경로로 적는다."""
    uv = shutil.which("uv") or "uv"
    arguments = (
        f'run --project "{_PROJECT}" kisa-secmatch '
        f'--inventory "<수집 결과 폴더>" --data "{data}" --notify --no-open'
    )
    if sys.platform == "win32":
        # schtasks /TR는 261자까지라 이 명령이 들어가지 않는다.
        quoted = arguments.replace("'", "''")
        return [
            "Windows PowerShell (매일 09:00):",
            f"$action = New-ScheduledTaskAction -Execute '{uv}' -Argument '{quoted}'",
            "$trigger = New-ScheduledTaskTrigger -Daily -At 9am",
            # PC가 꺼져 있어 놓친 실행은 켜졌을 때 돌린다.
            "$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable",
            'Register-ScheduledTask -TaskName "kisa-secmatch" -Action $action '
            "-Trigger $trigger -Settings $settings",
        ]
    return ["Linux cron (crontab -e, 매일 09:00):", f'0 9 * * * "{uv}" {arguments}']


def _add(args: argparse.Namespace, data: Path) -> int:
    _, address = add(data, args.address)
    say(f"등록함: {address}")
    now = datetime.now(UTC)
    text = (
        "이 주소가 KISA-secmatch 알림을 받도록 등록됐습니다.\n"
        "정기 점검에서 새로 업데이트가 필요한 취약점이 생기면 알립니다.\n"
        f"알림을 그만 받으려면: kisa-secmatch notify remove {address}\n"
    )
    settings = load(data)
    sender = make_sender(data, settings, now)
    outcome = send_notice(data, [address], "알림 받는 주소로 등록됨", text, now, sender)
    return _report(outcome, data, settings.method)


def _remove(args: argparse.Namespace, data: Path) -> int:
    remove(data, args.address)
    say(f"지움: {args.address}")
    return 0


def _probe(args: argparse.Namespace, data: Path) -> int:
    settings = load(data)
    server = settings.server
    if server is None:
        raise NotifyError(
            "메일 서버가 설정되지 않았습니다. notify setup --smtp 서버 로 정하세요."
        )
    password = read_password(data) if args.login else None
    found = probe(server, password, settings.sender)
    say(f"연결함: {server.host}:{server.port} ({server.security})")
    say(f"암호화: {found.tls or '알 수 없음'}, 서버 인증서: {found.certificate or '-'}")
    say(f"로그인 방식: {', '.join(found.logins) or '알리지 않음'}")
    if not found.logins:
        say("주의: 서버가 로그인 방식을 알리지 않았습니다. 보내지 못할 수 있습니다.")
    if args.login:
        say(f"로그인 성공: {server.user}")
        say(f"보내는 주소를 받음: {settings.sender}")
    return 0


def _list(args: argparse.Namespace, data: Path) -> int:
    settings = load(data)
    say(f"설정 파일: {data / CONFIG}")
    if settings.server:
        found = settings.server
        say(
            f"보내는 방식: 메일 서버 {found.host}:{found.port} "
            f"({found.security}), 계정 {found.user}"
        )
    else:
        say(f"보내는 방식: 파일 ({data / OUTBOX}에 .eml로 저장)")
    say(f"보내는 주소: {settings.sender}")
    say(f"허용 도메인: {', '.join(settings.allowed_domains)}")
    say(f"받는 주소 {len(settings.recipients)}개")
    for address in settings.recipients:
        mark = "" if settings.allows(address) else " (허용 도메인이 아니라 보내지 않음)"
        say(f"  {address}{mark}")
    return 0


def _test(args: argparse.Namespace, data: Path) -> int:
    settings = load(data)
    now = datetime.now(UTC)
    text = "KISA-secmatch 알림 시험 메일입니다. 이 메일이 보이면 알림을 받을 수 있습니다.\n"
    sender = make_sender(data, settings, now)
    outcome = send_notice(data, settings.recipients, "시험 메일", text, now, sender)
    if not outcome.sent and not outcome.failed:
        raise NotifyError("보낼 수 있는 받는 주소가 없습니다.")
    return _report(outcome, data, settings.method)


def _report(outcome: Outcome, data: Path, method: str) -> int:
    for warning in outcome.warnings:
        say(f"주의: {warning}", error=True)
    if outcome.sent and method == SMTP:
        say(f"메일을 보냄: {', '.join(outcome.sent)}")
    elif outcome.sent:
        say(f"메일을 저장함: {', '.join(outcome.sent)} ({data / OUTBOX})")
    for address, problem in outcome.failed.items():
        say(f"오류: {address}에 보내지 못함: {problem}", error=True)
    return EXIT_NOTIFY if outcome.failed else 0
