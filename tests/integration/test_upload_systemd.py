"""systemd가 실제로 도는 컨테이너에서 예약 실행이 스스로 도는지 확인한다.

VM은 일반 계정으로 SSH 로그인해 설정하고, 로그아웃한 뒤에도 systemd 사용자 타이머와
cron이 보내는 스크립트를 불러 결과를 올리는지 본다. CentOS 7의 systemd 219는 cgroup
v2를 몰라 컨테이너에서 PID 1로 뜨지 못하므로, sshd와 crond만 띄워 cron 경로를 본다.
관제 노드는 systemd로 sshd에 새 설정을 읽히는 경로와, notify schedule이 안내하는
09:00 타이머·cron이 경로를 그대로 넘기는지 본다. 10분마다 도는 타이머를 기다리지
않도록, 실제 설정으로 다음 실행 시각을 확인한 뒤 시험에서만 짧은 간격을 덧붙여 실제로
불리는 것을 본다.

이미지를 만들 때 패키지를 받고 컨테이너를 --privileged로 띄우므로 ``KISA_SEC_UPLOAD=1``
일 때만 실행한다. 배포판이 많아 ``KISA_SEC_SYSTEMD_GROUP``으로 묶음 하나만 돌릴 수 있다
(GitHub Actions는 묶음마다 따로 돌린다).
"""

import os
import shlex
import time
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath

import pytest
from test_linux_collector import DEB, OTHER_RPM, RPM
from test_upload_flow import APT, APT11, DNF, YUM7, docker, kst, root

from kisa_secmatch.notify import command
from kisa_secmatch.upload import HOST_KEY_TYPES, check_key, parse_list
from kisa_secmatch.upload import linux as scripts

pytestmark = pytest.mark.skipif(
    os.environ.get("KISA_SEC_UPLOAD") != "1", reason="KISA_SEC_UPLOAD=1일 때만 실행"
)

SCRIPTS = Path(__file__).resolve().parents[2] / "collector/linux"
SOURCE = Path(__file__).resolve().parents[2] / "src"
_DEB = "systemd systemd-sysv dbus libpam-systemd openssh-server openssh-client cron iproute2 procps"
_RPM = "systemd openssh-server openssh-clients polkit cronie procps-ng iproute shadow-utils"
# Rocky 8, AlmaLinux 9 이미지는 컨테이너용으로 logind를 막아 두어 linger를 켤 수 없다.
# 실제 서버처럼 다시 켠다(막혀 있지 않으면 바뀌는 것이 없다).
_ENABLE = " && systemctl enable sshd crond && systemctl unmask systemd-logind"
# 실제 서버처럼 systemd, sshd, cron, polkit이 돈다.
IMAGES = {
    "rocky8": (RPM["rocky 8"], DNF.format(_RPM) + _ENABLE),
    "rocky9": (RPM["rocky 9"], DNF.format(_RPM) + _ENABLE),
    "rocky10": (RPM["rocky 10"], DNF.format(_RPM) + _ENABLE),
    "alma9": (OTHER_RPM["almalinux 9"], DNF.format(_RPM) + _ENABLE),
    "oracle9": (OTHER_RPM["ol 9"], DNF.format(_RPM) + _ENABLE),
    "stream9": (OTHER_RPM["centos 9"], DNF.format(_RPM) + _ENABLE),
    "ubuntu2004": (DEB["ubuntu 20.04"], APT.format(_DEB + " policykit-1")),
    "ubuntu2204": (DEB["ubuntu 22.04"], APT.format(_DEB + " policykit-1")),
    # 관제 노드로도 쓴다. 점검 계정이 실제 도구로 읽는지 보려고 Python 의존성을 넣는다.
    "ubuntu2404": (
        DEB["ubuntu 24.04"],
        APT.format(_DEB + " polkitd python3-httpx python3-jinja2"),
    ),
    "debian11": (DEB["debian 11"], APT11.format(_DEB + " policykit-1")),
    "debian12": (DEB["debian 12"], APT.format(_DEB + " polkitd")),
    "debian13": (DEB["debian 13"], APT.format(_DEB + " polkitd")),
    "centos7": (
        OTHER_RPM["centos 7"],
        YUM7.format("openssh-server openssh-clients cronie procps-ng iproute"),
    ),
}
# systemd 없이 sshd와 crond만 띄운다.
CRON_ONLY = {"centos7"}
CONTROL = "ubuntu2404"
GROUPS = {
    "debian": [
        "ubuntu2004", "ubuntu2204", "ubuntu2404", "debian11", "debian12", "debian13"
    ],
    "rocky": ["rocky8", "rocky9", "rocky10"],
    "other": ["alma9", "oracle9", "stream9", "centos7"],
}  # fmt: skip
_GROUP = os.environ.get("KISA_SEC_SYSTEMD_GROUP", "")
VMS = GROUPS[_GROUP] if _GROUP else [vm for group in GROUPS.values() for vm in group]
STATE = "/home/sender/.local/state/kisa-secmatch"
SEND = "/home/sender/.local/share/kisa-secmatch/kisa-sec-send.sh"
UNITS = "/home/sender/.config/systemd/user"
FAKE_UV = "/usr/local/bin/uv"
# 시험에서만 덧붙이는 설정: 15초마다 돌게 한다.
FAST = (
    "[Timer]\nOnCalendar=\nOnCalendar=*:*:0/15\nRandomizedDelaySec=0\nAccuracySec=1s\n"
)


@dataclass
class Lab:
    """시험 중에 만든 것. 끝나면 모두 지운다."""

    suffix: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    containers: dict[str, str] = field(default_factory=dict)
    images: list[str] = field(default_factory=list)

    @property
    def network(self) -> str:
        return f"kisa-sd-{self.suffix}"

    def build(self, role: str) -> str:
        image, install = IMAGES[role]
        tag = f"kisa-sd-{role}:{self.suffix}"
        extra = (
            " && useradd -m -s /bin/sh sender && useradd -m -s /bin/sh checker"
            " && mkdir -p /run/sshd && ssh-keygen -A"
        )
        if role in CRON_ONLY:
            start = '["/bin/sh", "-c", "mkdir -p /run/sshd && /usr/sbin/sshd && exec /usr/sbin/crond -n"]'
        else:
            start = '["/sbin/init"]'
        dockerfile = f"FROM {image}\nRUN {install}{extra}\nCMD {start}\n"
        docker("build", "-q", "-t", tag, "-", input=dockerfile)
        self.images.append(tag)
        return tag

    def start(self, role: str, tag: str) -> str:
        name = f"kisa-sd-{role}-{self.suffix}"
        # systemd를 PID 1로 띄운다. CentOS 7도 같은 설정으로 띄워 로그인 기록(pam_loginuid)을
        # 쓸 수 있게 한다.
        docker(
            "run", "-d", "--name", name, "--hostname", role,
            "--network", self.network, "--privileged", "--cgroupns=host",
            "--volume", "/sys/fs/cgroup:/sys/fs/cgroup:rw",
            "--tmpfs", "/run", "--tmpfs", "/run/lock",
            "--volume", f"{SCRIPTS}:/kisa:ro",
            "--volume", f"{SOURCE}:/src:ro",
            tag,
        )  # fmt: skip
        self.containers[role] = name
        return name

    def ip(self, role: str) -> str:
        template = (
            f'{{{{(index .NetworkSettings.Networks "{self.network}").IPAddress}}}}'
        )
        return docker("inspect", "-f", template, self.containers[role]).stdout.strip()


def boot(lab: Lab, role: str) -> None:
    """systemd가 다 뜨고, root가 일반 계정으로 SSH 로그인할 수 있게 한다."""
    container = lab.containers[role]
    if role in CRON_ONLY:
        check = "pgrep -x sshd >/dev/null && pgrep -x crond >/dev/null && echo running"
    else:
        check = "systemctl is-system-running"
    # 장치를 기다리는 유닛은 90초 뒤에 포기하므로 그보다 길게 기다린다.
    deadline = time.monotonic() + 180
    while True:
        state = docker("exec", container, "sh", "-c", check, check=False).stdout.strip()
        if state in ("running", "degraded"):
            break
        if time.monotonic() > deadline:
            jobs = docker("exec", container, "systemctl", "list-jobs", check=False)
            raise AssertionError(f"{role}: 뜨지 않음: {state}\n{jobs.stdout}")
        time.sleep(1)
    start = "" if role in CRON_ONLY else (
        "systemctl start ssh.socket 2>/dev/null || systemctl start ssh 2>/dev/null"
        " || systemctl start sshd"
    )  # fmt: skip
    root(
        container,
        f"""
[ -f /root/login ] || ssh-keygen -q -t ed25519 -N '' -f /root/login
for user in sender checker; do
  install -d -o "$user" -g "$user" -m 700 "/home/$user/.ssh"
  install -o "$user" -g "$user" -m 600 /root/login.pub "/home/$user/.ssh/authorized_keys"
done
{start}
""",
    )


def login(container: str, user: str, script: str) -> tuple[int, str]:
    """실제 서버처럼 SSH로 로그인한 세션에서 실행한다. 끝나면 로그아웃한다."""
    ssh = "ssh -i /root/login -o StrictHostKeyChecking=no -o BatchMode=yes -o LogLevel=ERROR"
    result = docker(
        "exec", "-i", container, "sh", "-c", f"{ssh} {user}@127.0.0.1 sh -s",
        input=script, check=False,
    )  # fmt: skip
    return result.returncode, result.stdout + result.stderr


def as_user(container: str, user: str, command_line: str) -> str:
    """로그인하지 않은 채 그 사용자의 systemd에 묻는다(로그아웃한 뒤의 상태)."""
    script = (
        f'uid=$(id -u {user}); runuser -u {user} -- env XDG_RUNTIME_DIR="/run/user/$uid" '
        f"{command_line}"
    )
    return root(container, script, check=False)


def wait_for(check: Callable[[], bool], seconds: int = 120) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(3)
    raise AssertionError("기다려도 일어나지 않음")


@pytest.fixture(scope="module")
def lab() -> Iterator[Lab]:
    found = Lab()
    roles = [CONTROL, *[vm for vm in VMS if vm != CONTROL]]
    try:
        docker("network", "create", "--internal", found.network)
        # 이미지를 만드는 시간이 대부분이라 동시에 만든다.
        with ThreadPoolExecutor(4) as pool:
            tags = dict(zip(roles, pool.map(found.build, roles), strict=True))
        for role in roles:
            found.start(role, tags[role])
            boot(found, role)
        yield found
    finally:
        for name in found.containers.values():
            docker("rm", "-f", name, check=False)
        docker("network", "rm", found.network, check=False)
        for image in found.images:
            docker("image", "rm", "-f", image, check=False)


def prepare_control(lab: Lab, role: str) -> str:
    """도구가 만든 스크립트로 관제 노드를 준비한다. systemctl로 sshd에 읽힌다."""
    out = root(lab.containers[role], scripts.server_script("checker"))
    assert "The control node is ready." in out
    assert "Reload sshd yourself" not in out
    text = root(lab.containers[role], "cat /etc/ssh/ssh_host_ed25519_key.pub")
    return check_key(text, HOST_KEY_TYPES)


def test_timers_and_cron_send_by_themselves(lab: Lab) -> None:
    control = CONTROL
    host_key = prepare_control(lab, control)
    address = lab.ip(control)
    lines = {}
    chosen = {}
    for vm in VMS:
        code, out = login(
            lab.containers[vm],
            "sender",
            f"sh /kisa/kisa-sec-send.sh --setup {address} --host-key '{host_key}'\n",
        )
        assert code == 0, f"{vm}: {out}"
        # 일반 계정이 SSH 세션에서 스스로 linger를 켜고 systemd 타이머를 쓴다(기본
        # polkit 설정). systemd가 없는 CentOS 7은 cron을 쓴다. 바꿔 넣는 cron 경로는
        # 아래에서 모두 따로 본다.
        if vm in CRON_ONLY:
            assert "Schedule: cron" in out, f"{vm}: {out}"
            chosen[vm] = "cron"
        else:
            assert "Schedule: systemd user timer" in out, f"{vm}: {out}"
            chosen[vm] = "systemd"
        lines[vm] = next(line for line in out.splitlines() if line.startswith(f"{vm} "))
    print("고른 예약 방식:", chosen)
    added = root(
        lab.containers[control],
        scripts.add_script(parse_list("\n".join(lines.values()))),
    )
    assert added.count("Registered ") == len(VMS)

    # 로그아웃한 뒤의 상태: 타이머가 살아 있고 다음 실행이 10분(+무작위 2분) 안이다.
    for vm in VMS:
        container = lab.containers[vm]
        if chosen[vm] != "systemd":
            continue
        assert (
            root(container, "loginctl show-user sender -p Linger --value").strip()
            == "yes"
        )
        enabled = as_user(
            container, "sender", "systemctl --user is-enabled kisa-sec-send.timer"
        )
        assert enabled.strip() == "enabled", vm
        seconds = as_user(
            container,
            "sender",
            "sh -c 'n=$(systemctl --user show kisa-sec-send.timer -p NextElapseUSecRealtime --value);"
            ' echo $(( $(date -d "$n" +%s) - $(date +%s) ))\'',
        )
        assert 0 < int(seconds.strip()) <= 12 * 60, f"{vm}: {seconds}"

    # 타이머가 스스로 서비스를 불러 보낸다. 한국 시각 08:01로 정해 보내게 한다.
    day1 = kst("2030-03-01 08:01")
    for vm in VMS:
        container = lab.containers[vm]
        if chosen[vm] == "systemd":
            root(
                container,
                f"install -d -o sender -g sender {UNITS}/kisa-sec-send.timer.d && "
                f"printf '{FAST}' >{UNITS}/kisa-sec-send.timer.d/zz-test.conf && "
                f"chown sender {UNITS}/kisa-sec-send.timer.d/zz-test.conf",
            )
            as_user(
                container,
                "sender",
                f"systemctl --user set-environment KISA_SECMATCH_TEST_NOW={day1}",
            )
            as_user(container, "sender", "systemctl --user daemon-reload")
            as_user(container, "sender", "systemctl --user restart kisa-sec-send.timer")
        else:
            fast_cron(container, day1)
    for vm in VMS:
        container = lab.containers[vm]
        wait_for(
            lambda c=container: (
                root(c, f"cat {STATE}/last_sent 2>/dev/null", check=False).strip()
                == "2030-03-01"
            ),
            150,
        )
    # 그 뒤로도 계속 불리지만 그날은 다시 보내지 않는다.
    time.sleep(35)
    for vm in VMS:
        container = lab.containers[vm]
        log = root(container, f"cat {STATE}/send.log")
        assert log.count("2030-03-01T08:01:00+09:00 sent") == 1, f"{vm}: {log}"
        path = f"/srv/kisa-upload/kisa-{vm}/in/kisa-sec-inventory.tsv"
        owner = root(lab.containers[control], f"stat -c '%U %a' {path}").strip()
        assert owner == f"kisa-{vm} 640", vm

    # 점검 계정은 다시 로그인하면 kisa-read 그룹으로 실제 도구가 올라온 결과를 읽는다.
    code, out = login(
        lab.containers[control],
        "checker",
        "PYTHONPATH=/src python3 -m kisa_secmatch upload list --uploads /srv/kisa-upload\n",
    )
    assert code == 0, out
    for vm in VMS:
        assert f"{vm} " in out and "정상" in out, out

    # 재부팅해도 로그인하지 않은 채 타이머와 cron이 이어져 보낸다(관제 노드도 함께
    # 재부팅).
    rebooted = [control, *[vm for vm in VMS if vm != control]]
    addresses = {role: lab.ip(role) for role in rebooted}
    for role in rebooted:
        docker("restart", lab.containers[role])
    for role in rebooted:
        boot(lab, role)
        assert lab.ip(role) == addresses[role], (
            f"{role}: 재부팅 뒤 주소가 바뀌어 시험할 수 없음"
        )
    for vm in VMS:
        if chosen[vm] != "systemd":
            continue
        active = as_user(
            lab.containers[vm],
            "sender",
            "systemctl --user is-active kisa-sec-send.timer",
        )
        assert active.strip() == "active", f"{vm}: {active}"
    day3 = kst("2030-03-05 08:01")
    for vm in VMS:
        if chosen[vm] == "systemd":
            as_user(
                lab.containers[vm],
                "sender",
                f"systemctl --user set-environment KISA_SECMATCH_TEST_NOW={day3}",
            )
        else:
            fast_cron(lab.containers[vm], day3)
    for vm in VMS:
        container = lab.containers[vm]
        wait_for(
            lambda c=container: (
                root(c, f"cat {STATE}/last_sent 2>/dev/null", check=False).strip()
                == "2030-03-05"
            ),
            150,
        )

    # cron으로 바꿔도 스스로 보낸다. systemd 타이머는 꺼진다.
    day2 = kst("2030-03-02 08:01")
    for vm in VMS:
        container = lab.containers[vm]
        code, out = login(
            container,
            "sender",
            f"sh {SEND} --setup {address} --host-key '{host_key}' --schedule cron\n",
        )
        assert code == 0 and "Schedule: cron" in out, f"{vm}: {out}"
        enabled = as_user(
            container, "sender", "systemctl --user is-enabled kisa-sec-send.timer 2>&1"
        )
        assert enabled.strip() != "enabled", vm
        fast_cron(container, day2)
    for vm in VMS:
        container = lab.containers[vm]
        wait_for(
            lambda c=container: (
                root(c, f"cat {STATE}/last_sent 2>/dev/null", check=False).strip()
                == "2030-03-02"
            ),
            150,
        )

    # 지우면 예약 실행이 모두 사라진다.
    for vm in VMS:
        container = lab.containers[vm]
        code, out = login(container, "sender", f"sh {SEND} --uninstall\n")
        assert code == 0, f"{vm}: {out}"
        assert "kisa-sec-send" not in root(
            container, "crontab -u sender -l 2>/dev/null || true"
        )
        timers = as_user(container, "sender", "systemctl --user list-timers --all 2>&1")
        assert "kisa-sec-send" not in timers, vm
        assert (
            root(container, f"test -e {STATE} && echo left || echo gone").strip()
            == "gone"
        )


def fast_cron(container: str, now: int) -> None:
    """cron 줄을 1분마다로 바꾸고 시험 시각을 정한다. cron이 실제로 부르는지 본다."""
    root(
        container,
        f"""
crontab -u sender -l | grep -F '# kisa-sec-send' | sed 's|^\\*/10 |* |' >/tmp/line
test -s /tmp/line
{{ echo KISA_SECMATCH_TEST_NOW={now}; cat /tmp/line; }} | crontab -u sender -
""",
    )


def need(lab: Lab, *roles: str) -> None:
    """관제 노드 시험은 Rocky 묶음에서만 돈다."""
    missing = [role for role in dict.fromkeys(roles) if role not in lab.containers]
    if missing:
        pytest.skip(f"이 묶음에 없음: {', '.join(missing)}")


def test_control_node_on_rocky_reloads_sshd(lab: Lab) -> None:
    """Rocky 관제 노드도 systemctl로 sshd에 새 설정을 읽힌다."""
    need(lab, "rocky9", "rocky8")
    control = "rocky9"
    host_key = prepare_control(lab, control)
    vm = "rocky8"
    code, out = login(
        lab.containers[vm],
        "sender",
        f"sh /kisa/kisa-sec-send.sh --setup {lab.ip(control)} --host-key '{host_key}' --schedule none\n",
    )
    assert code == 0, out
    line = next(item for item in out.splitlines() if item.startswith(f"{vm} "))
    root(lab.containers[control], scripts.add_script(parse_list(line)))
    code, out = login(lab.containers[vm], "sender", f"sh {SEND} --now\n")
    assert code == 0 and "Sent to" in out, out


@pytest.mark.parametrize("role", ["rocky9", "ubuntu2404"])
def test_control_node_check_timer_and_cron(
    lab: Lab, role: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """notify schedule이 안내하는 09:00 점검을 그대로 등록해, 실제 systemd와 cron이
    정한 시각에 돌고 경로(공백, %)를 그대로 넘기는지 본다. uv 대신 받은 인자를 적는
    가짜 프로그램을 둔다."""
    need(lab, "rocky9", role)
    container = lab.containers[role]
    root(
        container,
        f"""cat >{FAKE_UV} <<'EOF'
#!/bin/sh
printf '%s\\n' "$@" >/tmp/uv-args
EOF
chmod 755 {FAKE_UV}
""",
    )
    zone = root(
        container, "test -e /usr/share/zoneinfo/Asia/Seoul && echo yes || echo no"
    ).strip()
    monkeypatch.setattr(command, "korean_zone_known", lambda: zone == "yes")
    monkeypatch.setattr(command.shutil, "which", lambda _: FAKE_UV)
    # 컨테이너의 시간대는 UTC다.
    monkeypatch.setattr(
        command,
        "local_nine",
        lambda: datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0),
    )
    data = PurePosixPath("/home/checker/kisa data/50%")
    lines = command.schedule_lines(data, "", "linux", "/srv/kisa-upload")  # type: ignore[arg-type]
    start = next(
        i for i, line in enumerate(lines) if line.startswith("Linux systemd 타이머")
    )
    end = lines.index("", start)
    code, out = login(container, "checker", "\n".join(lines[start + 1 : end]) + "\n")
    assert code == 0, out
    expected = [
        "run", "--project", str(command._PROJECT), "kisa-secmatch",
        "--uploads", "/srv/kisa-upload", "--data", str(data), "--notify", "--no-open",
    ]  # fmt: skip

    # 다음 실행은 한국 시각 09:00(UTC 00:00)이다.
    nine = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    if nine <= datetime.now(UTC):
        nine += timedelta(days=1)
    elapse = as_user(
        container,
        "checker",
        "sh -c 'date -d \"$(systemctl --user show kisa-secmatch.timer -p NextElapseUSecRealtime --value)\" +%s'",
    )
    assert int(elapse.strip()) == int(nine.timestamp()), f"{role}: {elapse}"

    # 타이머가 서비스를 불러 인자를 그대로 넘긴다.
    timer_dir = "/home/checker/.config/systemd/user/kisa-secmatch.timer.d"
    root(
        container,
        f"install -d -o checker -g checker {timer_dir} && printf '{FAST}' >{timer_dir}/zz.conf && chown checker {timer_dir}/zz.conf && rm -f /tmp/uv-args",
    )
    as_user(container, "checker", "systemctl --user daemon-reload")
    as_user(container, "checker", "systemctl --user restart kisa-secmatch.timer")
    wait_for(
        lambda: (
            root(container, "test -s /tmp/uv-args && echo yes || echo no").strip()
            == "yes"
        ),
        90,
    )
    assert root(container, "cat /tmp/uv-args").splitlines() == expected
    as_user(container, "checker", "systemctl --user disable --now kisa-secmatch.timer")

    # cron 줄도 1분마다로만 바꿔 넣으면 같은 인자가 넘어간다(% 처리 포함).
    cron = next(line for line in lines if line[:1].isdigit() and " * * * " in line)
    fast = "* * " + cron.split(" ", 2)[2]
    root(container, "rm -f /tmp/uv-args")
    root(container, f"printf '%s\\n' {shlex.quote(fast)} | crontab -u checker -")
    wait_for(
        lambda: (
            root(container, "test -s /tmp/uv-args && echo yes || echo no").strip()
            == "yes"
        ),
        90,
    )
    assert root(container, "cat /tmp/uv-args").splitlines() == expected
    root(container, "crontab -u checker -r")
