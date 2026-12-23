"""VM에서 관제 노드로 수집 결과를 올리는 과정을 컨테이너로 끝까지 확인한다.

관제 노드는 도구가 만든 스크립트를 그대로 실행해 준비하고, VM 컨테이너는 보내는
스크립트로 올린다. 이미지를 만들 때 패키지를 받으므로 ``KISA_SEC_UPLOAD=1``일 때만
실행한다. 실행할 때는 바깥과 통하지 않는 Docker 네트워크를 쓴다.
"""

import os
import subprocess
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pytest
from test_linux_collector import DEB, OTHER_RPM, RPM

from kisa_secmatch.inventory import LinuxInfo
from kisa_secmatch.upload import HOST_KEY_TYPES, Machine, check_key, parse_list
from kisa_secmatch.upload import linux as scripts
from kisa_secmatch.upload import load as load_uploads

pytestmark = pytest.mark.skipif(
    os.environ.get("KISA_SEC_UPLOAD") != "1", reason="KISA_SEC_UPLOAD=1일 때만 실행"
)

SCRIPTS = Path(__file__).resolve().parents[2] / "collector/linux"
SEND = "sh /home/sender/.local/share/kisa-secmatch/kisa-sec-send.sh"
STATE = "/home/sender/.local/state/kisa-secmatch"
APT = (
    "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "
    "--no-install-recommends {} >/dev/null && rm -rf /var/lib/apt/lists/*"
)
# Debian 11은 지원이 끝나 보안 업데이트 파일이 archive.debian.org로 옮겨 갔다(원래
# 주소에는 목록만 남음). 이미지의 라이브러리가 보안 업데이트 판이라 그대로 쓴다.
APT11 = (
    "sed -i 's|http://deb.debian.org/debian-security|http://archive.debian.org/debian-security|' "
    "/etc/apt/sources.list && " + APT
)
# 느린 미러에 걸리면 이미지 만들기가 15분을 넘긴다. 초당 100KB가 안 되는 미러는 15초
# 만에 포기하고 다른 미러로 넘어간다.
DNF = (
    "dnf install -y -q --setopt=minrate=100k --setopt=timeout=15 --setopt=retries=10 "
    "{} >/dev/null && dnf clean all >/dev/null"
)
# CentOS 7은 지원이 끝나 저장소가 vault.centos.org로 옮겨 갔다. 패키지 서명은 그대로
# 확인한다.
YUM7 = (
    "sed -i -e 's|^mirrorlist=|#mirrorlist=|' "
    "-e 's|^#baseurl=http://mirror.centos.org|baseurl=https://vault.centos.org|' "
    "/etc/yum.repos.d/CentOS-*.repo && yum install -y -q {} >/dev/null "
    "&& yum clean all >/dev/null"
)
# 관제 노드: Include가 있는 Ubuntu와 Debian, 없는 Rocky 8
CONTROLS = {
    "ubuntu": (DEB["ubuntu 24.04"], APT.format("openssh-server openssh-client")),
    "debian": (DEB["debian 13"], APT.format("openssh-server openssh-client procps")),
    "rocky8": (
        RPM["rocky 8"],
        DNF.format("openssh-server openssh-clients procps-ng shadow-utils"),
    ),
}
# VM: d13에는 ip 명령을 넣지 않아 다른 방법으로 주소를 찾는지 본다.
VMS = {
    "u2204": (DEB["ubuntu 22.04"], APT.format("openssh-client iproute2")),
    "u2404": (DEB["ubuntu 24.04"], APT.format("openssh-client iproute2")),
    "d12": (DEB["debian 12"], APT.format("openssh-client iproute2 cron")),
    "d13": (DEB["debian 13"], APT.format("openssh-client")),
    "r8": (RPM["rocky 8"], DNF.format("openssh-clients iproute")),
    "r9": (RPM["rocky 9"], DNF.format("openssh-clients iproute")),
    "u2004": (DEB["ubuntu 20.04"], APT.format("openssh-client iproute2")),
    "d11": (DEB["debian 11"], APT11.format("openssh-client iproute2")),
    "r10": (RPM["rocky 10"], DNF.format("openssh-clients iproute")),
    "a9": (OTHER_RPM["almalinux 9"], DNF.format("openssh-clients iproute")),
    "o9": (OTHER_RPM["ol 9"], DNF.format("openssh-clients iproute")),
    "s9": (OTHER_RPM["centos 9"], DNF.format("openssh-clients iproute")),
    # OpenSSH 7.4. crontab은 cron 시험에 쓴다.
    "c7": (OTHER_RPM["centos 7"], YUM7.format("openssh-clients iproute cronie")),
}


def docker(
    *args: str, input: str | None = None, check: bool = True
) -> subprocess.CompletedProcess[str]:
    # Windows에서 글자로 넘기면 줄바꿈이 CRLF로 바뀌어 sh가 읽지 못한다.
    raw = subprocess.run(  # noqa: S603 - 이 파일에 적힌 값만 사용
        ["docker", *args],  # noqa: S607
        input=input.encode() if input is not None else None,
        capture_output=True,
        timeout=900,
        check=False,
    )
    result = subprocess.CompletedProcess(
        raw.args,
        raw.returncode,
        raw.stdout.decode("utf-8", "replace"),
        raw.stderr.decode("utf-8", "replace"),
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"docker {args[:3]} 실패: {result.stdout}\n{result.stderr}"
        )
    return result


@dataclass
class Lab:
    """시험 중에 만든 것. 끝나면 모두 지운다."""

    suffix: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    containers: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    lines: dict[str, str] = field(default_factory=dict)
    control_ip: dict[str, str] = field(default_factory=dict)
    host_key: dict[str, str] = field(default_factory=dict)

    @property
    def network(self) -> str:
        return f"kisa-e2e-{self.suffix}"

    def name(self, role: str) -> str:
        return f"kisa-e2e-{role}-{self.suffix}"

    def build(self, role: str, image: str, install: str, extra: str = "") -> str:
        tag = f"kisa-e2e-{role}:{self.suffix}"
        dockerfile = f"FROM {image}\nRUN {install}{extra}\n"
        docker("build", "-q", "-t", tag, "-", input=dockerfile)
        self.images.append(tag)
        return tag

    def start(self, role: str, tag: str, *command: str) -> str:
        container = self.name(role)
        docker(
            "run", "-d", "--name", container, "--hostname", role,
            "--network", self.network,
            "--volume", f"{SCRIPTS}:/kisa:ro",
            tag, *command,
        )  # fmt: skip
        self.containers.append(container)
        return container

    def ip(self, container: str) -> str:
        template = (
            f'{{{{(index .NetworkSettings.Networks "{self.network}").IPAddress}}}}'
        )
        return docker("inspect", "-f", template, container).stdout.strip()


def root(container: str, script: str, check: bool = True) -> str:
    result = docker("exec", "-i", container, "sh", "-s", input=script, check=False)
    if check:
        assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def sender(
    container: str, command: str, now: int | None = None
) -> subprocess.CompletedProcess[str]:
    env = ["-e", "HOME=/home/sender"]
    if now is not None:
        env += ["-e", f"KISA_SECMATCH_TEST_NOW={now}"]
    return docker(
        "exec", "-u", "sender", *env, container, "sh", "-c", command, check=False
    )


def control_image(lab: Lab, role: str) -> str:
    image, install = CONTROLS[role]
    extra = (
        " && mkdir -p /run/sshd && ssh-keygen -A"
        # KISA 기준으로 점검한 서버처럼 비밀번호 사용 기간을 둔다.
        " && sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' /etc/login.defs"
        " && useradd -m -s /bin/sh checker"
        # Rocky 이미지에는 부팅 중이라 로그인을 막는 파일이 남아 있다. 실제 서버는
        # 부팅이 끝나면 systemd가 지운다.
        " && rm -f /run/nologin /var/run/nologin"
    )
    return lab.build(f"control-{role}", image, install, extra)


def prepare_control(lab: Lab, role: str) -> str:
    container = lab.start(role, control_image(lab, role), "/usr/sbin/sshd", "-D", "-e")
    out = root(container, scripts.server_script("checker"))
    assert "The control node is ready." in out
    text = root(container, "cat /etc/ssh/ssh_host_ed25519_key.pub")
    lab.host_key[role] = check_key(text, HOST_KEY_TYPES)
    lab.control_ip[role] = lab.ip(container)
    return container


def setup_vm(lab: Lab, name: str, role: str, *options: str) -> str:
    result = sender(
        lab.name(name),
        f"sh /kisa/kisa-sec-send.sh --setup {lab.control_ip[role]} "
        f"--host-key '{lab.host_key[role]}' --schedule none {' '.join(options)}",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    line = next(line for line in result.stdout.splitlines() if " ssh-ed25519 " in line)
    return line


@pytest.fixture(scope="module")
def lab() -> Iterator[Lab]:
    found = Lab()
    try:
        docker("network", "create", "--internal", found.network)
        control = prepare_control(found, "ubuntu")
        extra = " && useradd -m -s /bin/sh sender"
        # 이미지를 만드는 시간이 대부분이라 동시에 만든다.
        with ThreadPoolExecutor(4) as pool:
            tags = dict(
                zip(
                    VMS,
                    pool.map(
                        lambda item: found.build(item[0], *item[1], extra),
                        VMS.items(),
                    ),
                    strict=True,
                )
            )
        for name, tag in tags.items():
            found.start(name, tag, "sleep", "infinity")
        for name in VMS:
            # d12는 컴퓨터 이름 대신 --name으로 정한다.
            options = ("--name", "debian12") if name == "d12" else ()
            found.lines[name] = setup_vm(found, name, "ubuntu", *options)
        machines = parse_list("\n".join(found.lines.values()))
        out = root(control, scripts.add_script(machines))
        assert out.count("Registered ") == len(VMS)
        yield found
    finally:
        for container in found.containers:
            docker("rm", "-f", container, check=False)
        docker("network", "rm", found.network, check=False)
        for image in found.images:
            docker("image", "rm", "-f", image, check=False)


def test_registration_lines_use_vm_names_and_addresses(lab: Lab) -> None:
    names = {name: line.split()[0] for name, line in lab.lines.items()}
    assert names == {name: name for name in VMS} | {"d12": "debian12"}
    for name, line in lab.lines.items():
        assert line.split()[1] == lab.ip(lab.name(name)), name


def test_every_vm_uploads_and_checker_reads(lab: Lab, tmp_path: Path) -> None:
    control = lab.name("ubuntu")
    for name in VMS:
        result = sender(lab.name(name), f"{SEND} --now")
        assert result.returncode == 0, name + result.stdout + result.stderr
    accounts = [line.split()[0] for line in lab.lines.values()]
    for account in accounts:
        path = f"/srv/kisa-upload/kisa-{account}/in/kisa-sec-inventory.tsv"
        found = root(control, f"stat -c '%U:%G %a' {path}").strip()
        assert found == f"kisa-{account}:kisa-read 640"
        # 점검 계정은 읽고, 다른 VM 계정은 읽지 못한다.
        assert (
            docker("exec", "-u", "checker", control, "head", "-c", "7", path).stdout
            == "#format"
        )
        other = docker(
            "exec", "-u", "kisa-u2204", control, "head", "-c", "1", path, check=False
        )
        assert other.returncode != 0 or account == "u2204"
    docker("cp", f"{control}:/srv/kisa-upload", str(tmp_path))
    loaded, failed, pending = load_uploads(tmp_path / "kisa-upload", datetime.now(UTC))
    assert failed == [] and pending == []
    systems = {item.server: item.inventory.system for item in loaded}
    assert set(systems) == set(accounts)
    assert all(isinstance(system, LinuxInfo) for system in systems.values())
    assert {system.id for system in systems.values() if isinstance(system, LinuxInfo)} == {
        "ubuntu", "debian", "rocky", "almalinux", "ol", "centos"
    }  # fmt: skip


def sftp(lab: Lab, name: str, commands: str) -> subprocess.CompletedProcess[str]:
    """VM의 키와 설정으로 sftp 명령을 직접 보낸다."""
    script = f"""
config=$HOME/.config/kisa-secmatch
work=$(mktemp -d)
cat >"$work/ssh_config" <<EOF
Host kisa-control
  HostName {lab.control_ip["ubuntu"]}
  User kisa-{name}
  IdentityFile $config/upload_key
  IdentitiesOnly yes
  BatchMode yes
  UserKnownHostsFile $config/known_hosts
  HostKeyAlias kisa-control
  StrictHostKeyChecking yes
EOF
printf '%s\\n' 'hello' >"$work/small"
touch -d 2000-01-01 "$work/small"
cd "$work"
cat >batch <<'EOF'
{commands}
EOF
LC_ALL=C sftp -F ssh_config -b batch kisa-control
"""
    return sender(lab.name(name), script)


@pytest.mark.parametrize(
    "command",
    [
        "ls",
        "get kisa-sec-inventory.tsv",
        "rm kisa-sec-inventory.tsv",
        "mkdir x",
        "ln -s /etc/passwd link",
        "chmod 777 kisa-sec-inventory.tsv",
        "put small /x",
        "put small ../x",
        "put small /../kisa-u2204/in/x",
        "rename kisa-sec-inventory.tsv ../moved",
    ],
)
def test_upload_account_cannot_do_more(lab: Lab, command: str) -> None:
    result = sftp(lab, "u2404", command)
    # ls처럼 실패해도 sftp가 0으로 끝나는 명령이 있어 서버의 거부 문구도 본다.
    denied = "Permission denied" in result.stderr or "Failure" in result.stderr
    assert result.returncode != 0 or denied, result.stdout + result.stderr
    listing = root(
        lab.name("ubuntu"),
        "ls -A /srv/kisa-upload/kisa-u2404 /srv/kisa-upload/kisa-u2404/in /srv/kisa-upload/kisa-u2204/in",
    )
    assert (
        "x" not in listing.split() and "link" not in listing and "moved" not in listing
    )


def test_time_cannot_be_changed(lab: Lab) -> None:
    path = "/srv/kisa-upload/kisa-u2404/in/kisa-sec-inventory.tsv"
    before = root(lab.name("ubuntu"), f"stat -c %Y {path}")
    # put -p는 시각을 바꾸려다 거부돼도 sftp가 0으로 끝난다. 파일 시각으로 확인한다.
    sftp(lab, "u2404", "put -p small kisa-sec-inventory.tsv.part")
    assert root(lab.name("ubuntu"), f"stat -c %Y {path}") == before
    part = int(root(lab.name("ubuntu"), f"stat -c %Y {path}.part"))
    # 보낸 파일의 시각은 2000-01-01이다.
    assert part > kst("2020-01-01 00:00")


def test_no_shell_forwarding_or_password(lab: Lab) -> None:
    base = (
        "ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes "
        "-i $HOME/.config/kisa-secmatch/upload_key "
        "-o UserKnownHostsFile=$HOME/.config/kisa-secmatch/known_hosts "
        f"-o HostKeyAlias=kisa-control kisa-u2404@{lab.control_ip['ubuntu']}"
    )
    shell = sender(lab.name("u2404"), f"{base} echo shell-ran")
    assert "shell-ran" not in shell.stdout
    forward = sender(lab.name("u2404"), f"{base} -W 127.0.0.1:22 </dev/null")
    assert forward.returncode != 0
    password = sender(
        lab.name("u2404"),
        f"{base.replace('-o IdentitiesOnly=yes', '-o PreferredAuthentications=password')} true",
    )
    assert "Permission denied (publickey)" in password.stderr


def test_key_works_only_from_registered_address(lab: Lab) -> None:
    control = lab.name("ubuntu")
    key = sender(lab.name("u2404"), "cat $HOME/.config/kisa-secmatch/upload_key").stdout
    script = f"""
umask 077
cat >/tmp/stolen <<'EOF'
{key.strip()}
EOF
printf 'put /etc/hostname x\\n' >/tmp/batch
LC_ALL=C sftp -b /tmp/batch -i /tmp/stolen -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null kisa-u2404@127.0.0.1 2>&1
echo "exit $?"
rm -f /tmp/stolen /tmp/batch
"""
    out = root(control, script, check=False)
    assert "Permission denied" in out and "exit 0" not in out


def test_password_never_expires(lab: Lab) -> None:
    out = root(lab.name("ubuntu"), "LC_ALL=C chage -l kisa-u2404")
    values = {
        key.strip(): value.strip()
        for key, _, value in (line.partition(":") for line in out.splitlines())
    }
    assert values["Password expires"] == "never"
    assert values["Account expires"] == "never"
    assert values["Password inactive"] == "never"


def kst(text: str) -> int:
    """한국 시각 "2030-01-01 08:01"을 epoch로 바꾼다."""
    moment = datetime.strptime(f"{text} +0900", "%Y-%m-%d %H:%M %z")
    return int(moment.timestamp())


def attempts(lab: Lab, name: str) -> int:
    return int(root(lab.name(name), f"wc -l <{STATE}/send.log").strip())


# 실패 종류는 ssh의 오류 문구로 가른다. 오래된 OpenSSH(CentOS 7의 7.4)로도 본다.
@pytest.mark.parametrize("name", ["u2404", "c7"])
def test_schedule_sends_once_a_day_and_retries(lab: Lab, name: str) -> None:
    vm, control = lab.name(name), lab.name("ubuntu")
    root(vm, f"rm -f {STATE}/last_sent {STATE}/next_try")
    count = attempts(lab, name)
    # 08:00 전에는 보내지 않는다.
    assert sender(vm, SEND, kst("2030-01-01 07:50")).returncode == 0
    assert attempts(lab, name) == count
    assert sender(vm, SEND, kst("2030-01-01 08:01")).returncode == 0
    assert root(vm, f"cat {STATE}/last_sent").strip() == "2030-01-01"
    # 그날은 다시 보내지 않는다.
    assert sender(vm, SEND, kst("2030-01-01 08:11")).returncode == 0
    assert attempts(lab, name) == count + 1

    # 연결하지 못하면 10분 뒤 다시 보낸다.
    conf = "/home/sender/.config/kisa-secmatch/send.conf"
    root(vm, f"sed -i 's/^port=.*/port=2/' {conf}")
    failed = sender(vm, SEND, kst("2030-01-02 08:01"))
    assert failed.returncode == 4, failed.stderr
    assert root(vm, f"tail -n 1 {STATE}/send.log").startswith(
        "2030-01-02T08:01:00+09:00 failed (4): "
    )
    assert sender(vm, SEND, kst("2030-01-02 08:06")).returncode == 0
    assert attempts(lab, name) == count + 2
    root(vm, f"sed -i 's/^port=.*/port=22/' {conf}")
    assert sender(vm, SEND, kst("2030-01-02 08:11")).returncode == 0
    assert root(vm, f"cat {STATE}/last_sent").strip() == "2030-01-02"

    # 등록이 빠지면(인증 실패) 1시간 뒤 다시 보내고, 고치면 저절로 올라간다.
    keys = "/etc/ssh/kisa-upload"
    root(control, f"mv {keys}/kisa-{name} /root/kisa-{name}.key")
    refused = sender(vm, SEND, kst("2030-01-03 08:01"))
    assert refused.returncode == 5 and "not registered" in refused.stderr
    assert sender(vm, SEND, kst("2030-01-03 08:31")).returncode == 0
    assert attempts(lab, name) == count + 4
    root(control, f"mv /root/kisa-{name}.key {keys}/kisa-{name}")
    assert sender(vm, SEND, kst("2030-01-03 09:01")).returncode == 0
    assert root(vm, f"cat {STATE}/last_sent").strip() == "2030-01-03"


@pytest.mark.parametrize("name", ["r9", "c7"])
def test_wrong_host_key_is_refused(lab: Lab, name: str) -> None:
    vm = lab.name(name)
    known = "/home/sender/.config/kisa-secmatch/known_hosts"
    script = f"""
cp {known} /tmp/known.bak
ssh-keygen -q -t ed25519 -N '' -f /tmp/other
printf 'kisa-control %s\\n' "$(cut -d ' ' -f 1,2 /tmp/other.pub)" >{known}
chown sender {known}
"""
    root(vm, script)
    result = sender(vm, f"{SEND} --now")
    root(vm, f"cp /tmp/known.bak {known} && chown sender {known}")
    assert result.returncode == 5 and "host key does not match" in result.stderr


def test_status_and_cron_install_and_uninstall(lab: Lab) -> None:
    vm = lab.name("d12")
    status = sender(vm, f"{SEND} --status")
    assert status.returncode == 0 and "debian12" in status.stdout
    # 보내는 스크립트의 버전은 수집 스크립트, pyproject.toml과 같다.
    version = next(
        line for line in status.stdout.splitlines() if line.startswith("Version: ")
    )
    collected = root(
        vm,
        "sh /kisa/kisa-sec-collect.sh /tmp/v.tsv >/dev/null"
        " && grep -m1 '^#collector' /tmp/v.tsv",
    )
    assert collected.split()[1] == version.split()[1]
    setup = sender(
        vm,
        f"sh /kisa/kisa-sec-send.sh --setup {lab.control_ip['ubuntu']} "
        f"--host-key '{lab.host_key['ubuntu']}' --name debian12",
    )
    # systemd가 없는 컨테이너에서는 cron을 고른다.
    assert setup.returncode == 0, setup.stderr
    assert "Schedule: cron" in setup.stdout
    cron = sender(vm, "crontab -l").stdout
    assert cron.count("# kisa-sec-send") == 1 and "*/10 * * * *" in cron
    # 키는 다시 만들지 않는다.
    assert lab.lines["d12"].split()[3] in setup.stdout
    removed = sender(vm, f"{SEND} --uninstall")
    assert removed.returncode == 0
    assert "kisa-sec-send" not in sender(vm, "crontab -l 2>/dev/null || true").stdout
    assert (
        root(vm, "ls -A /home/sender/.config /home/sender/.local/share 2>&1").count(
            "kisa-secmatch"
        )
        == 0
    )


# 실제 systemctl은 그대로 두고 버전만 알린다. 사용자 세션의 systemd와 linger는 되는
# 것처럼 해서, 버전 규칙 때문에 cron을 고르는지 본다.
FAKE_SYSTEMD = r"""
mv /usr/bin/systemctl /usr/bin/systemctl.real
cat >/usr/bin/systemctl <<'EOF'
#!/bin/sh
case "$*" in
  "--user show-environment") exit 0 ;;
  --user*) echo "unexpected: systemctl $*" >&2; exit 1 ;;
esac
exec /usr/bin/systemctl.real "$@"
EOF
mv /usr/bin/loginctl /usr/bin/loginctl.real
printf '#!/bin/sh\necho Linger=yes\n' >/usr/bin/loginctl
chmod 755 /usr/bin/systemctl /usr/bin/loginctl
"""
REAL_SYSTEMD = """
mv -f /usr/bin/systemctl.real /usr/bin/systemctl
mv -f /usr/bin/loginctl.real /usr/bin/loginctl
"""


def test_old_systemd_uses_cron(lab: Lab) -> None:
    """CentOS 7(systemd 219)은 타이머 대신 cron을 쓰고, 타이머를 고르면 거부한다."""
    vm = lab.name("c7")
    setup = (
        f"sh /kisa/kisa-sec-send.sh --setup {lab.control_ip['ubuntu']} "
        f"--host-key '{lab.host_key['ubuntu']}'"
    )
    root(vm, FAKE_SYSTEMD)
    try:
        assert sender(vm, "systemctl --version").stdout.splitlines()[0] == "systemd 219"
        chosen = sender(vm, setup)
        assert chosen.returncode == 0, chosen.stderr
        assert "Schedule: cron" in chosen.stdout
        assert sender(vm, "crontab -l").stdout.count("# kisa-sec-send") == 1
        refused = sender(vm, f"{setup} --schedule systemd")
        assert refused.returncode == 2
        assert "systemd 219 is too old for the timer" in refused.stderr
        units = "/home/sender/.config/systemd"
        assert root(vm, f"test -e {units} && echo left || echo none").strip() == "none"
        # 직접 돌리겠다고 하면 앞서 넣은 cron 줄을 지운다.
        none = sender(vm, f"{setup} --schedule none")
        assert none.returncode == 0 and "Schedule: none" in none.stdout
        assert "kisa-sec-send" not in sender(vm, "crontab -l 2>&1").stdout
    finally:
        root(vm, REAL_SYSTEMD)


def test_other_kisa_account_is_not_taken_over(lab: Lab) -> None:
    control = lab.name("ubuntu")
    root(
        control,
        "useradd -m -s /bin/sh kisa-admin && echo kisa-admin:Secret-1 | chpasswd",
    )
    before = root(control, "getent shadow kisa-admin")
    key = " ".join(lab.lines["u2404"].split()[2:4])
    for script in (
        scripts.add_script(parse_list(f"admin 10.9.9.9 {key}")),
        scripts.remove_script(["admin"]),
    ):
        result = docker("exec", "-i", control, "sh", "-s", input=script, check=False)
        assert result.returncode != 0 and "not made by kisa-secmatch" in result.stderr
    assert root(control, "getent shadow kisa-admin") == before
    found = root(control, "ls /etc/ssh/kisa-upload")
    assert "kisa-admin" not in found


def test_remove_script_archives_folder(lab: Lab) -> None:
    control = lab.name("ubuntu")
    root(control, scripts.remove_script(["u2204"]))
    assert "kisa-u2204" not in root(control, "getent passwd || true")
    listing = root(
        control, "ls /srv/kisa-upload /srv/kisa-upload/removed /etc/ssh/kisa-upload"
    )
    assert "kisa-u2204\n" not in listing and "kisa-u2204-" in listing
    refused = sender(lab.name("u2204"), f"{SEND} --now")
    assert refused.returncode == 5


@pytest.mark.parametrize("role", ["rocky8", "debian"])
def test_other_control_nodes(lab: Lab, role: str) -> None:
    container = prepare_control(lab, role)
    if role == "rocky8":
        # Include가 없어 sshd_config 끝에 붙인다.
        config = root(container, "cat /etc/ssh/sshd_config")
        assert "# kisa-secmatch begin" in config and "Match Group kisa-upload" in config
    else:
        root(container, "test -f /etc/ssh/sshd_config.d/00-kisa-upload.conf")
    # 다시 실행해도 같은 결과다.
    root(container, scripts.server_script("checker"))
    assert (
        root(
            container,
            "grep -c 'Match Group kisa-upload' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk -F: '{s+=$2} END {print s}'",
        ).strip()
        == "1"
    )
    line = setup_vm(lab, "r8", role)
    out = root(container, scripts.add_script(parse_list(line)))
    assert "Registered r8" in out
    result = sender(lab.name("r8"), f"{SEND} --now")
    assert result.returncode == 0, (
        result.stderr + docker("logs", container).stderr[-3000:]
    )
    path = "/srv/kisa-upload/kisa-r8/in/kisa-sec-inventory.tsv"
    assert (
        root(container, f"stat -c '%U:%G %a' {path}").strip() == "kisa-r8:kisa-read 640"
    )


def host(*command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - 이 파일에 적힌 값만 사용
        list(command), capture_output=True, text=True, timeout=600, check=False
    )


@pytest.mark.skipif(
    os.environ.get("KISA_SEC_SYSTEMD") != "1",
    reason="이 컴퓨터의 예약 실행을 바꾸므로 GitHub Actions에서만 실행",
)
def test_systemd_timer_on_this_computer() -> None:
    """이 컴퓨터(GitHub Actions의 Ubuntu)에서 systemd 사용자 타이머로 보낸다."""
    found = Lab()
    home = Path.home()
    systemctl = ("systemctl", "--user")
    try:
        tag = control_image(found, "ubuntu")
        container = found.name("published")
        docker("run", "-d", "--name", container, "-p", "127.0.0.1:2222:22", tag,
               "/usr/sbin/sshd", "-D", "-e")  # fmt: skip
        found.containers.append(container)
        root(container, scripts.server_script("checker"))
        key = check_key(
            root(container, "cat /etc/ssh/ssh_host_ed25519_key.pub"), HOST_KEY_TYPES
        )
        setup = host("sh", str(SCRIPTS / "kisa-sec-send.sh"), "--setup", "127.0.0.1",
                     "--port", "2222", "--host-key", key, "--name", "runner")  # fmt: skip
        assert setup.returncode == 0, setup.stdout + setup.stderr
        assert "Schedule: systemd user timer" in setup.stdout
        line = next(
            item for item in setup.stdout.splitlines() if item.startswith("runner ")
        )
        # 게시한 포트로 들어온 접속은 Docker 브리지의 게이트웨이 주소로 보인다.
        template = "{{(index .IPAM.Config 0).Gateway}}"
        gateway = docker("network", "inspect", "bridge", "-f", template).stdout.strip()
        kind, value = line.split()[2:4]
        root(
            container,
            scripts.add_script([Machine("runner", gateway, f"{kind} {value}")]),
        )
        assert (
            host(*systemctl, "is-enabled", "kisa-sec-send.timer").stdout.strip()
            == "enabled"
        )
        assert "kisa-sec-send.timer" in host(*systemctl, "list-timers", "--all").stdout
        # 타이머가 부르는 서비스를 바로 돌린다. 한국 시각 08:01로 정해 보내게 한다.
        host(
            *systemctl,
            "set-environment",
            f"KISA_SECMATCH_TEST_NOW={kst('2030-01-01 08:01')}",
        )
        try:
            started = host(*systemctl, "start", "kisa-sec-send.service")
        finally:
            host(*systemctl, "unset-environment", "KISA_SECMATCH_TEST_NOW")
        assert started.returncode == 0, started.stderr
        state = home / ".local/state/kisa-secmatch"
        assert (state / "last_sent").read_text(encoding="utf-8").strip() == "2030-01-01"
        path = "/srv/kisa-upload/kisa-runner/in/kisa-sec-inventory.tsv"
        assert root(container, f"stat -c '%U %a' {path}").strip() == "kisa-runner 640"
        installed = home / ".local/share/kisa-secmatch/kisa-sec-send.sh"
        assert host("sh", str(installed), "--uninstall").returncode == 0
        assert host(*systemctl, "is-enabled", "kisa-sec-send.timer").returncode != 0
        assert not state.exists()
    finally:
        for name in found.containers:
            docker("rm", "-f", name, check=False)
        for image in found.images:
            docker("image", "rm", "-f", image, check=False)
