"""명령줄에서 실행하는 부분."""

import argparse
import io
import sys
import webbrowser
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from kisa_secmatch.feeds.http import DAY, Fetcher
from kisa_secmatch.feeds.kisa import KNVD_SAVED
from kisa_secmatch.grype import VERSION, Grype, GrypeError, remove_leftover
from kisa_secmatch.inventory import (
    InventoryError,
    LinuxInfo,
    collect,
    parse_inventory,
)
from kisa_secmatch.models import Verdict
from kisa_secmatch.report import group, render
from kisa_secmatch.scan import Result, Scanner
from kisa_secmatch.store import Store

_SCRIPT = "collector/windows/kisa-sec-collect.ps1"
_EXIT_INVENTORY = 3
_EXIT_GRYPE = 4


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
        print(f"오류: {error}", file=sys.stderr)
        return _EXIT_INVENTORY
    except GrypeError as error:
        print(f"오류: {error}", file=sys.stderr)
        return _EXIT_GRYPE


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kisa-secmatch",
        description="KISA 보안공지에 나온 취약점이 이 PC에 있는지 확인합니다.",
    )
    parser.add_argument(
        "--inventory",
        type=Path,
        help="이 PC 대신 이 수집 결과 파일을 점검 (Linux 서버의 결과도 가능)",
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
    source: Path | None = args.inventory
    if source is None:
        source = data / "kisa-sec-inventory.tsv"
        print("설치 목록 수집")
        collect(Path(__file__).resolve().parents[2] / _SCRIPT, source)
    try:
        # 게시자 이름에 잘못된 글자가 하나 있어도 나머지는 비교해야 한다.
        text = source.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        raise InventoryError(f"수집 결과를 읽지 못했습니다: {error}") from error
    inventory = parse_inventory(text)
    linux = isinstance(inventory.system, LinuxInfo)
    judge = _prepare_grype(data, install=args.install_grype) if linux else None

    now = datetime.now(UTC)
    store = Store(data / "feeds.db")
    try:
        # 가장 오래 쓰는 자료(공지 본문)도 14일마다 다시 받으므로 30일이면 충분하다.
        store.prune(30 * DAY, keep=KNVD_SAVED)
        with Fetcher(store) as fetcher:
            scanner = Scanner(fetcher, print, judge)
            result = scanner.run(inventory, today=now.date(), days=args.days)
    finally:
        store.close()

    output = data / "report.html"
    output.write_text(render(result, now), encoding="utf-8")
    _summary(result)
    print(f"결과: {output}")
    if not args.no_open:
        webbrowser.open(output.as_uri())
    return 0


def _prepare_grype(data: Path, *, install: bool) -> Callable[[bytes], bytes]:
    """Grype로 판정하는 함수를 만든다. 동의 없이 외부 프로그램을 받지 않는다."""
    grype = Grype(data / "grype")
    if install:
        print(f"Grype {VERSION} 설치")
        grype.install()
    elif not grype.installed:
        raise GrypeError(
            "Linux 결과를 점검하려면 외부 프로그램 Grype가 필요합니다. "
            "--install-grype를 붙여 다시 실행하면 공식 배포 파일을 받습니다."
        )

    def judge(packages: bytes) -> bytes:
        print("취약점 자료 받기 (약 220MB, 점검이 끝나면 지움)")
        try:
            grype.update()
            return grype.scan(packages)
        finally:
            if not grype.remove_database():
                print(f"주의: 취약점 자료를 지우지 못했습니다: {data / 'grype' / 'db'}")

    return judge


def _summary(result: Result) -> None:
    affected = group(result.findings, Verdict.AFFECTED)
    print("\n업데이트 필요")
    for item in affected:
        if item.waiting:
            continue
        print(f"  {item.product} {item.installed}: 취약점 {len(item.findings)}건")
        for step in item.steps:
            print(f"    {step.label}: {step.version} 이상 ({step.solved}건 해결)")
        if not item.steps:
            print("    자료에 수정 버전이 없음. 제조사의 최신 버전 확인")
    if waiting := [item for item in affected if item.waiting]:
        print("수정 버전이 아직 없음")
        for item in waiting:
            print(f"  {item.product} {item.installed} ({len(item.findings)}건)")
    print("확인 필요")
    for item in group(result.findings, Verdict.CHECK):
        print(f"  {item.product} {item.installed} ({len(item.findings)}건)")
    print(f"비교하지 못한 프로그램 {len(result.coverage.unmapped)}개")
    if absent := result.coverage.absent:
        print(
            f"배포판 자료에 없어 판정하지 못한 취약점 {len(absent)}건 (결과 화면 참고)"
        )
    for note in result.coverage.notes:
        print(f"참고: {note}")
    for error in result.coverage.errors:
        print(f"주의: {error}")
