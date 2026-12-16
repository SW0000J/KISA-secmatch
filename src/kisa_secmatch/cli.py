"""명령줄에서 실행하는 부분."""

import argparse
import io
import sys
import webbrowser
from datetime import UTC, datetime
from pathlib import Path

from kisa_secmatch.feeds.http import DAY, Fetcher
from kisa_secmatch.feeds.kisa import KNVD_SAVED
from kisa_secmatch.inventory import InventoryError, collect, parse_inventory
from kisa_secmatch.models import Verdict
from kisa_secmatch.report import group, render
from kisa_secmatch.scan import Result, Scanner
from kisa_secmatch.store import Store

_SCRIPT = "collector/windows/kisa-sec-collect.ps1"
_EXIT_INVENTORY = 3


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


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kisa-secmatch",
        description="KISA 보안공지에 나온 취약점이 이 PC에 있는지 확인합니다.",
    )
    parser.add_argument(
        "--inventory", type=Path, help="새로 수집하지 않고 이 수집 결과 파일을 사용"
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

    now = datetime.now(UTC)
    store = Store(data / "feeds.db")
    try:
        # 가장 오래 쓰는 자료(공지 본문)도 14일마다 다시 받으므로 30일이면 충분하다.
        store.prune(30 * DAY, keep=KNVD_SAVED)
        with Fetcher(store) as fetcher:
            scanner = Scanner(fetcher, print)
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


def _summary(result: Result) -> None:
    print("\n업데이트 필요")
    for item in group(result.findings, Verdict.AFFECTED):
        print(f"  {item.product} {item.installed}: 취약점 {len(item.findings)}건")
        for step in item.steps:
            print(f"    {step.label}: {step.version} 이상 ({step.solved}건 해결)")
        if not item.steps:
            print("    자료에 수정 버전이 없음. 제조사의 최신 버전 확인")
    print("확인 필요")
    for item in group(result.findings, Verdict.CHECK):
        print(f"  {item.product} {item.installed} ({len(item.findings)}건)")
    print(f"비교하지 못한 프로그램 {len(result.coverage.unmapped)}개")
    for error in result.coverage.errors:
        print(f"주의: {error}")
