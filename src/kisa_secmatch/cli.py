"""명령줄에서 실행하는 부분."""

import argparse
import io
import re
import sys
import webbrowser
from datetime import UTC, datetime
from pathlib import Path

from kisa_secmatch.batch import (
    Checked,
    Failed,
    Loaded,
    find_files,
    host_name,
    load,
    read_inventory,
    scan_all,
)
from kisa_secmatch.feeds.http import DAY, Fetcher
from kisa_secmatch.feeds.kisa import KNVD_SAVED
from kisa_secmatch.grype import VERSION, Grype, GrypeError, Session, remove_leftover
from kisa_secmatch.inventory import InventoryError, LinuxInfo, collect
from kisa_secmatch.models import Verdict
from kisa_secmatch.report import group, render, render_many
from kisa_secmatch.scan import Result
from kisa_secmatch.store import Store

_SCRIPT = "collector/windows/kisa-sec-collect.ps1"
_EXIT_INVENTORY = 3
_EXIT_GRYPE = 4
# 수집 결과의 글자로 터미널의 제목이나 화면을 바꾸지 못하게 한다.
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def main(argv: list[str] | None = None) -> int:
    """``kisa-secmatch`` 명령의 시작점."""
    for stream in (sys.stdout, sys.stderr):
        # 한국어 Windows의 기본 출력 형식은 UTF-8이 아니다.
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")
    args = _parser().parse_args(argv)
    try:
        return _scan(args)
    except InventoryError as error:
        _say(f"오류: {error}", error=True)
        return _EXIT_INVENTORY
    except GrypeError as error:
        _say(f"오류: {error}", error=True)
        return _EXIT_GRYPE


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kisa-secmatch",
        description="KISA 보안공지에 나온 취약점이 이 PC에 있는지 확인합니다.",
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
    return parser


def _scan(args: argparse.Namespace) -> int:
    data: Path = args.data.resolve()
    data.mkdir(parents=True, exist_ok=True)
    remove_leftover(data / "grype")
    if args.inventory is None:
        source = data / "kisa-sec-inventory.tsv"
        print("설치 목록 수집")
        collect(Path(__file__).resolve().parents[2] / _SCRIPT, source)
        paths = [source]
    else:
        paths = find_files(args.inventory)
    single = len(paths) == 1
    failed: list[Failed] = []
    if single:
        try:
            inventory = read_inventory(paths[0])
        except InventoryError as error:
            # 어느 파일인지 알려 준다. 전체 경로는 오류 문구에 넣지 않는다.
            raise InventoryError(f"{paths[0].name}: {error}") from error
        loaded = [Loaded(paths[0], paths[0].name, inventory)]
    else:
        loaded, failed = load(paths)
        for item in failed:
            _say(f"주의: {item.name}: {item.reason}", error=True)
        if not loaded:
            raise InventoryError("읽을 수 있는 수집 결과가 없습니다.")
    linux = sum(isinstance(item.inventory.system, LinuxInfo) for item in loaded)
    session = (
        _prepare_grype(data, install=args.install_grype, uses=linux) if linux else None
    )

    now = datetime.now(UTC)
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
    if single:
        output.write_text(render(checked[0].result, now), encoding="utf-8")
        _summary(checked[0].result)
    else:
        output.write_text(render_many(checked, failed, now), encoding="utf-8")
        _summary_many(checked, failed)
    print(f"결과: {output}")
    if not args.no_open:
        webbrowser.open(output.as_uri())
    # 결과는 만들었지만 점검하지 못한 서버가 있다는 것을 알린다.
    return _EXIT_INVENTORY if failed else 0


def _say(text: str, *, error: bool = False) -> None:
    print(_CONTROL.sub("?", text), file=sys.stderr if error else sys.stdout)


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


def _summary_many(checked: list[Checked], failed: list[Failed]) -> None:
    _say("\n서버별 결과")
    for item in checked:
        result = item.result
        affected = group(result.findings, Verdict.AFFECTED)
        ready = [entry for entry in affected if not entry.waiting]
        check = group(result.findings, Verdict.CHECK)
        exploited = sum(entry.exploited for entry in [*affected, *check])
        line = f"  {host_name(result.inventory)} ({item.source}): "
        if exploited:
            line += f"실제 악용 {exploited}건, "
        line += f"업데이트 필요 {len(ready)}개"
        if waiting := len(affected) - len(ready):
            line += f", 수정 버전 없음 {waiting}개"
        line += f", 확인 필요 {len(check)}개"
        if result.coverage.errors:
            line += ", 빠진 자료 있음"
        _say(line)
    if failed:
        _say(f"읽지 못한 파일 {len(failed)}개")
        for entry in failed:
            _say(f"  {entry.name}: {entry.reason}")
