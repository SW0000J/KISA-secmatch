"""push할 커밋마다 알림 설정, 알림 기록, 보낸 메일이 들어 있는지 검사한다.

pre-commit의 push 검사는 마지막 상태의 파일만 본다. 한 커밋에 넣었다가 다음 커밋에서
지우면 마지막 상태에는 없지만 공개 저장소의 이력에는 남는다. 그래서 커밋을 하나씩
본다. pre-commit이 PRE_COMMIT_FROM_REF와 PRE_COMMIT_TO_REF를 넘겨준다.
"""

import os
import re
import subprocess
import sys

# .pre-commit-config.yaml의 no-notify-secrets와 같은 이름
NAME = re.compile(
    r"(?i)(^|/)(notify[^/]*\.toml|notify-state[^/]*\.json"
    r"|smtp[^/]*\.(toml|json|txt|properties|ya?ml|ini|cfg)|[^/]*\.secret(\.[^/]*)?"
    r"|[^/]*\.eml|[^/]*\.tmp|\.kisa-secmatch\.lock)$"
)
# 이 도구가 만든 알림 파일의 표식. 이 파일에 그대로 적으면 이 파일이 걸린다.
MARKER = ("kisa-secmatch" + "-private").encode()
# 표식을 검사 규칙으로 적어 둔 파일
ALLOWED = {".pre-commit-config.yaml"}
_ZERO = set("0")


def _git(*arguments: str) -> bytes:
    command = ["git", *arguments]
    # git은 PATH에서 찾는다. 인자는 이 파일에서 정한 것과 커밋 번호뿐이다.
    return subprocess.run(command, check=True, capture_output=True).stdout  # noqa: S603


def commits(source: str, target: str) -> list[str]:
    """push할 커밋. 원격에 없는 새 브랜치면 원격 어디에도 없는 커밋 전부다."""
    if source and set(source) != _ZERO:
        listed = _git("rev-list", f"{source}..{target}")
    else:
        listed = _git("rev-list", target, "--not", "--remotes")
    return listed.decode().split()


def problems(commit: str) -> list[str]:
    """커밋에서 새로 넣거나 바꾼 파일 가운데 올리면 안 되는 것."""
    names = _git(
        "diff-tree",
        "--no-commit-id",
        "--name-only",
        "-r",
        "--root",
        "-z",
        "--diff-filter=AM",
        commit,
    )
    found = []
    for name in filter(None, names.decode("utf-8", "replace").split("\0")):
        if NAME.search(name):
            found.append(f"{commit[:9]} {name}: 이름")
        elif name not in ALLOWED and MARKER in _git("show", f"{commit}:{name}"):
            found.append(f"{commit[:9]} {name}: 내용에 알림 파일 표식")
    return found


def main() -> int:
    """문제가 있으면 1을 돌려준다."""
    target = os.environ.get("PRE_COMMIT_TO_REF", "")
    if not target:
        return 0
    source = os.environ.get("PRE_COMMIT_FROM_REF", "")
    found = [item for commit in commits(source, target) for item in problems(commit)]
    for item in found:
        print(f"올리면 안 되는 파일: {item}", file=sys.stderr)
    if found:
        print(
            "알림 설정, 알림 기록, 보낸 메일이 커밋에 들어 있습니다. 지운 뒤에도 이력에 "
            "남으므로 그 커밋을 고친 뒤 push하세요.",
            file=sys.stderr,
        )
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
