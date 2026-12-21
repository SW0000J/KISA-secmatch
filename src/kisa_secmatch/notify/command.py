"""``kisa-secmatch notify`` 명령: 알림 설정과 받는 주소를 관리한다."""

import argparse
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from kisa_secmatch.lock import BusyError, DataLock
from kisa_secmatch.notify import Outcome, send_notice
from kisa_secmatch.notify.config import CONFIG, NotifyError, add, load, remove, setup
from kisa_secmatch.notify.outbox import OUTBOX, FileSender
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
            "새로 생긴 취약점을 알릴 주소를 관리합니다. 지금은 메일 서버로 보내지 않고 "
            f"data/{OUTBOX} 폴더에 .eml 파일로 저장합니다."
        ),
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--data", type=Path, default=Path("data"), help="결과와 자료를 둘 폴더"
    )
    commands = parser.add_subparsers(required=True, metavar="명령")
    made = commands.add_parser(
        "setup", parents=[common], help="보내는 주소와 받을 수 있는 도메인을 정함"
    )
    made.add_argument("--from", dest="sender", required=True, help="보내는 주소")
    made.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="도메인",
        help="받는 주소로 허용할 도메인. 여러 번 줄 수 있음 (기본: 보내는 주소의 도메인)",
    )
    made.set_defaults(handler=_setup)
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
    settings, outside = setup(data, args.sender, args.allow)
    say(f"설정을 저장함: {data / CONFIG} (저장소에는 올라가지 않음)")
    say(f"보내는 주소: {settings.sender}")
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
            'Register-ScheduledTask -TaskName "kisa-secmatch" -Action $action '
            "-Trigger $trigger",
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
    outcome = send_notice(
        data, [address], "알림 받는 주소로 등록됨", text, now, FileSender(data, now)
    )
    return _report(outcome, data)


def _remove(args: argparse.Namespace, data: Path) -> int:
    remove(data, args.address)
    say(f"지움: {args.address}")
    return 0


def _list(args: argparse.Namespace, data: Path) -> int:
    settings = load(data)
    say(f"설정 파일: {data / CONFIG}")
    say(f"보내는 방식: {settings.method} ({data / OUTBOX}에 .eml로 저장)")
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
    outcome = send_notice(
        data, settings.recipients, "시험 메일", text, now, FileSender(data, now)
    )
    if not outcome.sent and not outcome.failed:
        raise NotifyError("보낼 수 있는 받는 주소가 없습니다.")
    return _report(outcome, data)


def _report(outcome: Outcome, data: Path) -> int:
    for warning in outcome.warnings:
        say(f"주의: {warning}", error=True)
    if outcome.sent:
        say(f"메일을 저장함: {', '.join(outcome.sent)} ({data / OUTBOX})")
    for address, problem in outcome.failed.items():
        say(f"오류: {address}에 보내지 못함: {problem}", error=True)
    return EXIT_NOTIFY if outcome.failed else 0
