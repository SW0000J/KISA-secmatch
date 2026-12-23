"""README와 guide의 명령, 링크, 출력 문구가 실제 코드와 맞는지 확인한다.

옵션 이름을 바꾸거나 파일을 옮기고 문서를 고치지 않으면 여기서 실패한다.
"""

import re
import shlex
from pathlib import Path

import pytest

from kisa_secmatch import cli
from kisa_secmatch.notify import command as notify_command
from kisa_secmatch.upload import command as upload_command

ROOT = Path(__file__).resolve().parents[2]
DOCUMENTS = [
    ROOT / "README.md",
    ROOT / "ARCHITECTURE.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "CHANGELOG.md",
    *sorted((ROOT / "guide").glob("*.md")),
]
SEND_SH = (ROOT / "collector/linux/kisa-sec-send.sh").read_text(encoding="utf-8")
SEND_PS1 = (ROOT / "collector/windows/kisa-sec-send.ps1").read_text(encoding="utf-8")
# 점검표가 "이렇게 나온다"고 적은 문구와, 그 문구를 내는 파일.
OUTPUTS = {
    "The control node is ready.": "src/kisa_secmatch/upload/linux.py",
    "Registered ": "src/kisa_secmatch/upload/linux.py",
    "Setup done.": "collector/linux/kisa-sec-send.sh",
    "Sent to ": "collector/linux/kisa-sec-send.sh",
    "Schedule: systemd user timer": "collector/linux/kisa-sec-send.sh",
    "Schedule: cron": "collector/linux/kisa-sec-send.sh",
    "종료 코드 ": "src/kisa_secmatch/cli.py",
    '"정상"': "src/kisa_secmatch/upload/command.py",
    '"대기"': "src/kisa_secmatch/upload/command.py",
    '"문제"': "src/kisa_secmatch/upload/command.py",
    '"주의"': "src/kisa_secmatch/upload/command.py",
    "# kisa-secmatch begin": "src/kisa_secmatch/upload/linux.py",
    "00-kisa-upload.conf": "src/kisa_secmatch/upload/linux.py",
    "kisa-secmatch.timer": "src/kisa_secmatch/notify/command.py",
    "/etc/ssh/kisa-upload": "src/kisa_secmatch/upload/linux.py",
    "지원이 끝난 배포판": "src/kisa_secmatch/scan.py",
}


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def tool_commands() -> list[tuple[str, str]]:
    """문서에 적힌 ``uv run kisa-secmatch ...`` 명령. (문서 이름, 인자들)"""
    found = []
    for path in DOCUMENTS:
        for match in re.finditer(r"uv run kisa-secmatch([^`\n]*)", text_of(path)):
            # 뒤에 붙인 설명과, 표 안에서 쓰는 \| 를 정리한다.
            arguments = match[1].split("  #")[0].replace("\\|", "|").strip()
            if "..." in arguments or "|" in arguments:
                continue
            found.append((path.name, arguments))
    return found


def test_documents_have_tool_commands() -> None:
    assert len(tool_commands()) >= 20


@pytest.mark.parametrize(("document", "arguments"), tool_commands())
def test_documented_tool_command_is_accepted(document: str, arguments: str) -> None:
    """문서의 명령을 실제 인자 해석기가 받아들인다. 실행하지는 않는다."""
    words = shlex.split(arguments, posix=True)
    if words[:1] == ["notify"]:
        parser, words = notify_command._parser(), words[1:]
    elif words[:1] == ["upload"]:
        parser, words = upload_command._parser(), words[1:]
    else:
        parser = cli._parser()
    try:
        parser.parse_args(words)
    except SystemExit as error:
        # --version처럼 출력하고 0으로 끝나는 옵션은 받아들인 것이다.
        if error.code != 0 or words != ["--version"]:
            pytest.fail(f"{document}: kisa-secmatch {arguments} (종료 {error.code})")


def script_options(pattern: str, option: str) -> set[str]:
    found = set()
    for path in DOCUMENTS:
        for line in text_of(path).splitlines():
            if re.search(pattern, line):
                found |= set(re.findall(option, line))
    return found


def test_documented_send_script_options_exist() -> None:
    linux = script_options(r"kisa-sec-send\.sh|`--\w", r"(?<![\w-])--[a-z][a-z-]+")
    # 도구의 옵션이 아니라 보내는 스크립트의 옵션만 본다.
    sender = {"--setup", "--now", "--status", "--uninstall", "--host-key", "--schedule"}
    assert sender <= linux
    for option in sender | {"--name", "--port", "--new-key"}:
        assert f"{option})" in SEND_SH or f"{option} " in SEND_SH, option
    windows = {"-Setup", "-Now", "-Status", "-Uninstall", "-Schedule", "-Name"}
    documented = script_options(r"`-[A-Z]\w+", r"(?<![\w-])-[A-Z][A-Za-z]+")
    assert {"-Now", "-Status", "-Uninstall", "-Schedule", "-Name"} <= documented
    for option in windows:
        assert f"${option[1:]}" in SEND_PS1, option


def test_documented_outputs_exist() -> None:
    deploy = text_of(ROOT / "guide/deploy.md")
    for words, source in OUTPUTS.items():
        assert words.strip('"') in deploy, f"점검표에 없음: {words}"
        assert words in text_of(ROOT / source), f"{source}에 없음: {words}"


def anchors(path: Path) -> set[str]:
    """GitHub가 제목에 붙이는 앵커."""
    found = set()
    fenced = False
    for line in text_of(path).splitlines():
        if line.startswith("```"):
            fenced = not fenced
        match = re.match(r"#{1,6} (.+)", line)
        if match and not fenced:
            name = re.sub(r"[^\w\- ]", "", match[1].lower()).replace(" ", "-")
            found.add(name)
    return found


def test_update_guide_matches_the_scripts() -> None:
    """업데이트 안내가 말하는 버전 표시와 옵션이 실제로 있다."""
    guide = text_of(ROOT / "guide/update.md")
    assert "`Version:` 줄" in guide and "--new-key" in guide
    assert 'say "Version: $VERSION"' in SEND_SH
    assert 'Write-Output "Version: $Version"' in SEND_PS1
    assert "--new-key)" in SEND_SH and "$NewKey" in SEND_PS1
    assert '"스크립트"' in guide
    assert "스크립트" in text_of(ROOT / "src/kisa_secmatch/upload/command.py")


def table_rows(text: str, heading: str) -> list[list[str]]:
    """그 글 뒤에 나오는 첫 표의 행(머리줄과 구분선 제외)."""
    section = text.split(heading, 1)[1]
    rows = []
    for line in section.splitlines()[1:]:
        if line.startswith("|"):
            rows.append([cell.strip() for cell in line.strip("|").split("|")])
        elif rows:
            break
    return [
        row for row in rows if row[0] != "OS" and not re.fullmatch(r"[-: ]+", row[0])
    ]


def versions(cell: str) -> set[str]:
    """ "Rocky 8, 9, 10"을 {"Rocky 8", "Rocky 9", "Rocky 10"}으로 푼다."""
    found = set()
    name = ""
    for part in re.split(r",\s*", cell):
        match = re.fullmatch(r"(.*?)\s*([0-9][0-9.]*)", part.strip())
        if not match:
            found.add(part.strip())
            continue
        # 이름 없이 숫자만 있으면 앞의 이름을 이어 쓴다.
        name = match[1] or name
        found.add(f"{name} {match[2]}")
    return found


def test_readme_os_summary_matches_the_full_table() -> None:
    """README의 요약 표가 guide/os.md의 전체 표보다 더 많이 약속하지 않는다."""
    full = {}
    for row in table_rows(text_of(ROOT / "guide/os.md"), "| 판정 | 설치 버전을"):
        for name in versions(row[0]):
            full[name] = row
    summary = table_rows(text_of(ROOT / "README.md"), "## 지원 OS")
    assert len(summary) >= 6
    for system, sender, control in summary:
        for name in versions(system):
            assert name in full, f"전체 표에 없음: {name}"
            _, collect, send, schedule, node, _ = full[name]
            if sender.startswith("✅") and "수집과 보내기" not in sender:
                assert collect.startswith("✅") and send.startswith("✅"), name
                assert schedule.startswith("✅"), name
            if "cron" in sender:
                assert "cron" in schedule, name
            number = name.rsplit(" ", 1)[1]
            if control.startswith("✅") and (control == "✅" or number in control):
                marked = node.startswith("✅") and (node == "✅" or number in node)
                assert marked, f"관제 노드: {name}"


def test_links_between_documents_work() -> None:
    for path in DOCUMENTS:
        for target in re.findall(r"\]\(([^)\s]+)\)", text_of(path)):
            if re.match(r"[a-z]+://", target):
                continue
            file, _, fragment = target.partition("#")
            found = (path.parent / file) if file else path
            assert found.exists(), f"{path.name}: {target}"
            if fragment and found.suffix == ".md":
                assert fragment in anchors(found), f"{path.name}: {target}"


def test_guides_use_only_documentation_addresses() -> None:
    """공개 문서에는 문서용 주소만 적는다."""
    allowed = re.compile(r"192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.0\.0\.1")
    for path in DOCUMENTS:
        for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text_of(path)):
            assert allowed.match(address), f"{path.name}: {address}"
