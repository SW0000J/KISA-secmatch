"""push할 커밋마다 알림 설정, 알림 기록, 보낸 메일이 들어 있는지 검사한다.

pre-commit의 push 검사는 마지막 상태의 파일만 본다. 한 커밋에 넣었다가 다음 커밋에서
지우면 마지막 상태에는 없지만 공개 저장소의 이력에는 남는다. 그래서 커밋을 하나씩
본다. pre-commit이 PRE_COMMIT_FROM_REF와 PRE_COMMIT_TO_REF를 넘겨준다.
"""

import ipaddress
import os
import re
import subprocess
import sys
import tomllib

# .pre-commit-config.yaml의 no-notify-secrets와 같은 이름
NAME = re.compile(
    r"(?i)(^|/)(notify[^/]*\.toml|notify-state[^/]*\.json"
    r"|smtp[^/]*\.(toml|json|txt|properties|ya?ml|ini|cfg)|[^/]*\.secret(\.[^/]*)?"
    r"|[^/]*\.eml|[^/]*\.tmp|\.kisa-secmatch\.lock|upload_key(\.[^/]*)?"
    r"|vms[^/]*\.txt|known_hosts)$"
)
# 이 도구가 만든 알림 파일의 표식. 이 파일에 그대로 적으면 이 파일이 걸린다.
MARKER = ("kisa-secmatch" + "-private").encode()
# 표식을 검사 규칙으로 적어 둔 파일
ALLOWED = {".pre-commit-config.yaml"}
# 올려도 되는 예시 파일. 이름 규칙에 걸리지만 예시 값만 들어 있으면 허용한다.
EXAMPLE_SETTINGS = "shared/examples/notify.example.toml"
EXAMPLE_LOGIN = "shared/examples/smtp.secret.example"
EXAMPLE_LIST = "shared/examples/vms.example.txt"
EXAMPLES = {EXAMPLE_SETTINGS, EXAMPLE_LOGIN, EXAMPLE_LIST}
# 문서에 쓰라고 정해 둔 주소(RFC 5737, RFC 3849)
_EXAMPLE_NETWORKS = [
    ipaddress.ip_network(text)
    for text in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]
PLACEHOLDER = "CHANGE-ME"
_EXAMPLE_DOMAIN = re.compile(r"(?i)(^|[.@])example\.com$")
_SECRET_KEYS = {"password", "pass", "passwd", "pwd", "secret", "token"}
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
        if name in EXAMPLES:
            problem = example_problem(name, _git("show", f"{commit}:{name}"))
            if problem:
                found.append(f"{commit[:9]} {name}: {problem}")
        elif NAME.search(name):
            found.append(f"{commit[:9]} {name}: 이름")
        elif name not in ALLOWED and MARKER in _git("show", f"{commit}:{name}"):
            found.append(f"{commit[:9]} {name}: 내용에 알림 파일 표식")
    return found


def example_problem(name: str, body: bytes) -> str:
    """예시 파일에 예시 값이 아닌 것이 들어 있으면 이유를 돌려준다."""
    if MARKER in body:
        return "도구가 만든 실제 설정을 예시로 올리려 함"
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return "UTF-8이 아님"
    if name == EXAMPLE_LIST:
        return _list_problem(text)
    if name == EXAMPLE_LOGIN:
        first, *rest = text.splitlines() or [""]
        if first != PLACEHOLDER or any(
            line.strip() and not line.startswith("#") for line in rest
        ):
            return f"비밀번호 예시의 첫 줄은 {PLACEHOLDER}, 나머지는 # 설명이어야 함"
        return ""
    try:
        document = tomllib.loads(text)
        sender, recipients = document["sender"], document["recipients"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        return "설정 예시를 읽지 못함"
    if _SECRET_KEYS & {str(key).lower() for key in sender}:
        return "설정 예시에 비밀번호 칸이 있음"
    values = [
        str(sender.get("host", "")),
        str(sender.get("from", "")),
        str(sender.get("user", "")),
        *map(str, recipients.get("addresses", [])),
        *map(str, recipients.get("allowed_domains", [])),
    ]
    real = [value for value in values if value and not _EXAMPLE_DOMAIN.search(value)]
    if real or "cafile" in sender:
        return "설정 예시에 example.com이 아닌 값이 있음"
    return ""


def _list_problem(text: str) -> str:
    """VM 목록 예시의 주소가 모두 문서용 주소인지 본다."""
    for line in text.splitlines():
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        try:
            network = ipaddress.ip_network(
                words[1] if len(words) > 1 else "", strict=False
            )
        except ValueError:
            return "VM 목록 예시를 읽지 못함"
        if not any(
            network.subnet_of(example)
            for example in _EXAMPLE_NETWORKS
            if network.version == example.version
        ):
            return "VM 목록 예시에 문서용(192.0.2.0/24 등)이 아닌 주소가 있음"
    return ""


def check_examples(paths: list[str]) -> int:
    """커밋할 때 예시 파일의 내용을 검사한다."""
    found = []
    for path in paths:
        name = path.replace("\\", "/")
        with open(path, "rb") as file:
            problem = example_problem(name, file.read())
        if problem:
            found.append(f"{name}: {problem}")
    for item in found:
        print(f"예시 파일에 실제 값이 들어 있을 수 있음: {item}", file=sys.stderr)
    return 1 if found else 0


def main() -> int:
    """문제가 있으면 1을 돌려준다."""
    if sys.argv[1:2] == ["--examples"]:
        return check_examples(sys.argv[2:])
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
