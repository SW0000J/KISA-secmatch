"""명령줄에서 실행하는 부분."""

import argparse
import io
import sys
import webbrowser
from datetime import UTC, datetime, timedelta
from pathlib import Path

from kisa_secmatch import __version__
from kisa_secmatch.batch import (
    Checked,
    Failed,
    Loaded,
    find_files,
    load,
    read_inventory,
    scan_all,
    server_name,
)
from kisa_secmatch.feeds.http import DAY, Fetcher
from kisa_secmatch.feeds.kisa import KNVD_SAVED
from kisa_secmatch.grype import VERSION, Grype, GrypeError, Session, remove_leftover
from kisa_secmatch.inventory import (
    InventoryError,
    LinuxInfo,
    collect,
    local_collector,
)
from kisa_secmatch.lock import BusyError, DataLock, FolderError, make_folder
from kisa_secmatch.models import Verdict
from kisa_secmatch.notify import deliver, make_sender, notify_failure, ready
from kisa_secmatch.notify.command import EXIT_NOTIFY, notify_main
from kisa_secmatch.notify.config import SMTP, NotifyError, write_private
from kisa_secmatch.notify.config import load as load_settings
from kisa_secmatch.notify.outbox import OUTBOX
from kisa_secmatch.output import say as _say
from kisa_secmatch.report import group, render, render_many
from kisa_secmatch.runlog import run_log
from kisa_secmatch.scan import Result
from kisa_secmatch.store import Store
from kisa_secmatch.upload import UploadError
from kisa_secmatch.upload import load as load_uploads
from kisa_secmatch.upload.command import upload_main

_EXIT_INVENTORY = 3
_EXIT_GRYPE = 4
_EXIT_BUSY = 6
_EXIT_OTHER = 1
# 다른 실행이 이보다 오래 잠그고 있으면 멈춘 것으로 보고 알린다.
_STUCK = timedelta(hours=6)


def main(argv: list[str] | None = None) -> int:
    """``kisa-secmatch`` 명령의 시작점."""
    for stream in (sys.stdout, sys.stderr):
        # 한국어 Windows의 기본 출력 형식은 UTF-8이 아니다.
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["notify"]:
        return notify_main(argv[1:])
    if argv[:1] == ["upload"]:
        return upload_main(argv[1:])
    args = _parser().parse_args(argv)
    data: Path = args.data.resolve()
    try:
        make_folder(data)
    except FolderError as error:
        _say(f"오류: {error}", error=True)
        return _EXIT_OTHER
    # 다른 점검과 겹쳐 멈춘 것도 기록에 남도록 잠그기 전에 기록을 연다.
    with run_log(data, argv) as log:
        code = _locked(args, data)
        log.note(f"종료 코드 {code}")
        return code


def _locked(args: argparse.Namespace, data: Path) -> int:
    try:
        # 정기 실행과 직접 실행이 겹치면 Grype 자료나 알림 기록을 서로 지울 수 있다.
        with DataLock(data) as lock:
            if lock.warning:
                _say(f"주의: {lock.warning}", error=True)
            return _run(args, data)
    except FolderError as error:
        _say(f"오류: {error}", error=True)
        return _EXIT_OTHER
    except BusyError as error:
        _say(f"오류: {error}", error=True)
        since = error.since
        if args.notify and since and datetime.now(UTC) - since > _STUCK:
            # 멈춘 실행이 잠금을 쥐고 있으면 정기 실행이 조용히 서 버린다.
            hours = int((datetime.now(UTC) - since).total_seconds() // 3600)
            _failure(data, f"다른 점검이 {hours}시간째 끝나지 않음: {data}")
        return _EXIT_BUSY


def _run(args: argparse.Namespace, data: Path) -> int:
    if args.notify:
        try:
            # 점검에 몇 분이 걸리므로 알림을 보낼 수 없으면 먼저 멈춘다.
            ready(data)
        except NotifyError as error:
            _say(f"오류: {error}", error=True)
            return EXIT_NOTIFY
    try:
        return _scan(args, data)
    except (InventoryError, UploadError) as error:
        code, reason = _EXIT_INVENTORY, str(error)
    except GrypeError as error:
        code, reason = _EXIT_GRYPE, str(error)
    except Exception as error:
        # 정기 실행이 조용히 멈추면 안전하다고 오해한다. 알린 뒤 그대로 끝낸다.
        if args.notify:
            _failure(data, f"예상하지 못한 오류: {type(error).__name__}: {error}")
        raise
    _say(f"오류: {reason}", error=True)
    if args.notify:
        _failure(data, reason)
    return code


def _failure(data: Path, reason: str) -> None:
    now = datetime.now(UTC)
    try:
        sender = make_sender(data, load_settings(data), now)
        outcome = notify_failure(data, reason, now, sender)
    except Exception as error:  # noqa: BLE001 - 원래 오류를 가리지 않는다.
        _say(
            f"주의: 실패 알림을 보내지 못함: {type(error).__name__}: {error}",
            error=True,
        )
        return
    for warning in outcome.warnings:
        _say(f"주의: {warning}", error=True)
    if outcome.sent:
        _say(f"실패 알림을 보냄: {', '.join(outcome.sent)}", error=True)
    for address, problem in outcome.failed.items():
        _say(f"주의: {address}에 실패 알림을 보내지 못함: {problem}", error=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kisa-secmatch",
        description="KISA 보안공지에 나온 취약점이 이 PC에 있는지 확인합니다.",
        epilog=(
            "알림 메일 설정: kisa-secmatch notify --help / "
            "VM이 결과를 올리게 하는 설정: kisa-secmatch upload --help"
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"kisa-secmatch {__version__}"
    )
    parser.add_argument(
        "--inventory",
        type=Path,
        nargs="+",
        metavar="경로",
        help=(
            "이 PC 대신 이 수집 결과 파일을 점검 (Linux 서버의 결과도 가능). 파일을 "
            "여러 개 주거나, 폴더나 *.tsv 같은 패턴을 주면 모두 점검해 한 화면에 모음"
        ),
    )
    parser.add_argument(
        "--uploads",
        type=Path,
        metavar="폴더",
        help=(
            "VM이 관제 노드에 올린 결과를 모두 점검 (예: /srv/kisa-upload). 등록했는데 "
            "결과가 없거나 오래된 VM도 알림. --inventory와 함께 쓸 수 있음"
        ),
    )
    parser.add_argument(
        "--install-grype",
        action="store_true",
        help="Linux 판정에 쓰는 외부 프로그램 Grype를 받아 확인하고 설치 (32MB)",
    )
    parser.add_argument(
        "--days", type=int, default=90, help="비교할 KISA 공지 기간 (기본 90일)"
    )
    parser.add_argument(
        "--data", type=Path, default=Path("data"), help="결과와 자료를 둘 폴더"
    )
    parser.add_argument("--no-open", action="store_true", help="결과를 열지 않음")
    parser.add_argument(
        "--notify",
        action="store_true",
        help=(
            "지난 알림 이후 새로 생긴 취약점을 등록한 주소로 알림. 받는 주소는 "
            "kisa-secmatch notify 명령으로 관리"
        ),
    )
    return parser


def _scan(args: argparse.Namespace, data: Path) -> int:
    data.mkdir(parents=True, exist_ok=True)
    remove_leftover(data / "grype")
    now = datetime.now(UTC)
    if args.inventory is None and args.uploads is None:
        source = data / "kisa-sec-inventory.tsv"
        print("설치 목록 수집")
        collect(local_collector(Path(__file__).resolve().parents[2]), source)
        paths = [source]
    else:
        paths = find_files(args.inventory) if args.inventory else []
    # 올라온 결과는 VM 이름과 업로드 상황을 보여 주므로 한 대여도 여러 대 화면을 쓴다.
    single = len(paths) == 1 and args.uploads is None
    failed: list[Failed] = []
    pending: list[Failed] = []
    if single:
        try:
            inventory = read_inventory(paths[0])
        except InventoryError as error:
            # 어느 파일인지 알려 준다. 전체 경로는 오류 문구에 넣지 않는다.
            raise InventoryError(f"{paths[0].name}: {error}") from error
        loaded = [Loaded(paths[0], paths[0].name, inventory)]
    else:
        loaded, failed = load(paths)
        if args.uploads is not None:
            uploaded, broken, pending = load_uploads(args.uploads, now)
            loaded += uploaded
            failed += broken
        for item in failed:
            _say(f"주의: {item.name}: {item.reason}", error=True)
        if not loaded:
            raise InventoryError("읽을 수 있는 수집 결과가 없습니다.")
    linux = sum(isinstance(item.inventory.system, LinuxInfo) for item in loaded)
    session = (
        _prepare_grype(data, install=args.install_grype, uses=linux) if linux else None
    )

    try:
        store = Store(data / "feeds.db")
        try:
            # 가장 오래 쓰는 자료(공지 본문)도 14일마다 다시 받으므로 30일이면 충분하다.
            store.prune(30 * DAY, keep=KNVD_SAVED)
            with Fetcher(store) as fetcher:
                checked = scan_all(
                    fetcher,
                    loaded,
                    judge=session,
                    progress=_say,
                    today=now.date(),
                    days=args.days,
                )
        finally:
            store.close()
    finally:
        if session is not None and not session.close():
            print(f"주의: 취약점 자료를 지우지 못했습니다: {data / 'grype' / 'db'}")

    output = data / "report.html"
    # 서버별 취약점이 있으므로 본인만 읽게 쓴다(Linux).
    if single:
        write_private(output, render(checked[0].result, now).encode())
        _summary(checked[0].result)
    else:
        write_private(output, render_many(checked, failed, now, pending).encode())
        _summary_many(checked, failed, pending)
    print(f"결과: {output}")
    notified = _notify(data, checked, failed, now, output) if args.notify else True
    if not args.no_open:
        webbrowser.open(output.as_uri())
    if not notified:
        return EXIT_NOTIFY
    # 결과는 만들었지만 점검하지 못한 서버가 있다는 것을 알린다.
    return _EXIT_INVENTORY if failed else 0


def _notify(
    data: Path,
    checked: list[Checked],
    failed: list[Failed],
    now: datetime,
    output: Path,
) -> bool:
    """알림을 보낸다. 모든 받는 사람에게 보냈으면 True다."""
    try:
        settings = ready(data)
        sender = make_sender(data, settings, now)
        outcome = deliver(data, checked, failed, now, output, sender)
    except (NotifyError, OSError) as error:
        _say(f"오류: 알림을 보내지 못함: {error}", error=True)
        return False
    for warning in outcome.warnings:
        _say(f"주의: {warning}", error=True)
    if outcome.sent:
        if settings.method == SMTP:
            _say(f"알림을 보냄: {', '.join(outcome.sent)}")
        else:
            # 메일 서버를 정하지 않았으면 실제로 보내지 않았다.
            outbox = data / OUTBOX
            _say(
                f"알림 메일을 저장함 (보내지 않음): {', '.join(outcome.sent)} ({outbox})"
            )
    if outcome.skipped:
        _say(f"새로 알릴 것이 없음: {', '.join(outcome.skipped)}")
    for address, problem in outcome.failed.items():
        _say(
            f"주의: {address}에 보내지 못함. 다음 실행에 다시 보냄: {problem}",
            error=True,
        )
    return not outcome.failed


def _prepare_grype(data: Path, *, install: bool, uses: int) -> Session:
    """Grype로 판정할 준비를 한다. 동의 없이 외부 프로그램을 받지 않는다."""
    grype = Grype(data / "grype")
    if install:
        print(f"Grype {VERSION} 설치")
        grype.install()
    elif not grype.installed:
        raise GrypeError(
            "Linux 결과를 점검하려면 외부 프로그램 Grype가 필요합니다. "
            "--install-grype를 붙여 다시 실행하면 공식 배포 파일을 받습니다."
        )
    return Session(grype, _say, uses=uses)


def _summary(result: Result) -> None:
    affected = group(result.findings, Verdict.AFFECTED)
    _say("\n업데이트 필요")
    for item in affected:
        if item.waiting:
            continue
        _say(f"  {item.product} {item.installed}: 취약점 {len(item.findings)}건")
        for step in item.steps:
            _say(f"    {step.label}: {step.version} 이상 ({step.solved}건 해결)")
        if not item.steps:
            _say("    자료에 수정 버전이 없음. 제조사의 최신 버전 확인")
    if waiting := [item for item in affected if item.waiting]:
        _say("수정 버전이 아직 없음")
        for item in waiting:
            _say(f"  {item.product} {item.installed} ({len(item.findings)}건)")
    _say("확인 필요")
    for item in group(result.findings, Verdict.CHECK):
        _say(f"  {item.product} {item.installed} ({len(item.findings)}건)")
    _say(f"비교하지 못한 프로그램 {len(result.coverage.unmapped)}개")
    for note in result.coverage.notes:
        _say(f"참고: {note}")
    for error in result.coverage.errors:
        _say(f"주의: {error}")


def _summary_many(
    checked: list[Checked], failed: list[Failed], pending: list[Failed]
) -> None:
    _say("\n서버별 결과")
    for item in checked:
        result = item.result
        affected = group(result.findings, Verdict.AFFECTED)
        ready = [entry for entry in affected if not entry.waiting]
        check = group(result.findings, Verdict.CHECK)
        exploited = sum(entry.exploited for entry in [*affected, *check])
        line = f"  {server_name(item)} ({item.source}): "
        if exploited:
            line += f"실제 악용 {exploited}건, "
        line += f"업데이트 필요 {len(ready)}개"
        if waiting := len(affected) - len(ready):
            line += f", 수정 버전 없음 {waiting}개"
        line += f", 확인 필요 {len(check)}개"
        if result.coverage.errors:
            line += ", 빠진 자료 있음"
        _say(line)
    for item in checked:
        for note in item.notes:
            _say(f"  주의: {server_name(item)}: {note}")
    if failed:
        _say(f"읽지 못한 수집 결과 {len(failed)}개")
        for entry in failed:
            _say(f"  {entry.name}: {entry.reason}")
    if pending:
        names = ", ".join(entry.name for entry in pending)
        _say(f"아직 결과가 없는 서버 (등록한 지 하루 이내): {names}")
