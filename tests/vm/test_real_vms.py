"""실제 커널과 systemd가 도는 가상 머신에서 컨테이너로 볼 수 없는 것을 확인한다.

- Rocky 9 관제 노드: SELinux가 켜진(enforcing) 채 업로드가 되는지.
- CentOS 7 보내는 쪽: 실제 systemd 219에서 예약 실행(cron)이 스스로 도는지.

배포판의 공식 클라우드 이미지를 QEMU(KVM)로 띄운다. 이미지를 받고 KVM이 필요하므로
``KISA_SEC_VM=1``일 때만 실행한다(GitHub Actions의 Linux 머신). 이미지는
``KISA_SEC_VM_IMAGES`` 폴더에 두고, 해시가 맞는 것만 쓴다.

VM은 QEMU의 사용자 모드 네트워크를 쓴다. 이 머신의 포트를 VM의 22번으로 넘기고, VM은
이 머신을 10.0.2.2로 본다. 그래서 관제 노드가 보는 보내는 쪽 주소는 모두 10.0.2.2다
(NAT 뒤의 VM과 같다).
"""

import hashlib
import os
import shlex
import subprocess
import time
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import pytest

from kisa_secmatch.upload import HOST_KEY_TYPES, check_key, parse_list
from kisa_secmatch.upload import linux as scripts

pytestmark = pytest.mark.skipif(
    os.environ.get("KISA_SEC_VM") != "1", reason="KISA_SEC_VM=1일 때만 실행"
)

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR = ROOT / "collector/linux"
# 배포판이 공식으로 내는 클라우드 이미지. 날짜가 붙은 파일과 SHA-256으로 고정한다.
IMAGES = {
    # Rocky는 새 빌드가 나오면 예전 파일을 vault로 옮긴다. 둘째 주소는 그때 쓴다.
    "rocky9": (
        (
            "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/"
            "Rocky-9-GenericCloud-Base-9.9-20261112.0.x86_64.qcow2",
            "https://dl.rockylinux.org/vault/rocky/9.9/images/x86_64/"
            "Rocky-9-GenericCloud-Base-9.9-20261112.0.x86_64.qcow2",
        ),
        "4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e",
    ),
    "centos7": (
        (
            "https://cloud.centos.org/centos/7/images/"
            "CentOS-7-x86_64-GenericCloud-2211.qcow2c",
        ),
        "8540fcfb73b41d2322644b7c4301b52cb1753c6daf9539866214d725870db673",
    ),
}
# 띄울 VM과 그 이미지. rocky9fs는 업로드 폴더를 별도 파일시스템에 둔 관제 노드다.
MACHINES = {"rocky9": "rocky9", "rocky9fs": "rocky9", "centos7": "centos7"}
PORTS = {"rocky9": 2201, "centos7": 2202, "rocky9fs": 2203}
# 새로 만든 파일시스템을 업로드 폴더에 마운트한다(설명서가 권하는 구성). 재부팅 뒤에도
# 마운트되게 fstab에 적는다.
SEPARATE_FILESYSTEM = """
truncate -s 300M /var/kisa-upload.img
mkfs.xfs -q /var/kisa-upload.img
mkdir -p /srv/kisa-upload
echo '/var/kisa-upload.img /srv/kisa-upload xfs loop 0 0' >>/etc/fstab
mount /srv/kisa-upload
findmnt -n -o FSTYPE /srv/kisa-upload
"""
# VM이 이 머신을 보는 주소이자, 관제 노드가 보는 보내는 쪽의 주소.
GATEWAY = "10.0.2.2"
SEND = "sh ~/.local/share/kisa-secmatch/kisa-sec-send.sh"
STATE = "/home/sender/.local/state/kisa-secmatch"
USER_DATA = """#cloud-config
users:
  - name: admin
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    ssh_authorized_keys:
      - {key}
  - name: sender
    lock_passwd: true
    ssh_authorized_keys:
      - {key}
  - name: checker
    lock_passwd: true
    ssh_authorized_keys:
      - {key}
ssh_pwauth: false
"""


def run(
    *command: str, input: str | None = None, check: bool = True, timeout: int = 600
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(  # noqa: S603 - 이 파일에 적힌 값만 사용
        list(command),
        input=input,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and result.returncode != 0:
        raise AssertionError(f"{command[:4]}: {result.stdout}\n{result.stderr}")
    return result


def image(name: str, folder: Path) -> Path:
    """이미지를 받고 해시를 확인한다. 이미 있고 해시가 맞으면 다시 받지 않는다."""
    urls, expected = IMAGES[name]
    path = folder / urls[0].rsplit("/", 1)[1]
    partial = path.with_suffix(".part")
    problems = []
    # 주소마다 두 번까지 받아 본다.
    for url in [url for url in urls for _ in range(2)]:
        if path.exists():
            break
        try:
            with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - 고정한 https 주소
                with partial.open("wb") as file:
                    while chunk := response.read(1 << 20):
                        file.write(chunk)
            partial.replace(path)
        except OSError as error:
            problems.append(f"{url}: {error}")
    assert path.exists(), f"{name}: 이미지를 받지 못함: {problems}"
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(1 << 20):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        path.unlink()
        raise AssertionError(f"{name}: 이미지의 해시가 다릅니다. 지웠습니다.")
    return path


@dataclass
class Machine:
    """띄운 VM 하나."""

    name: str
    port: int
    key: Path
    folder: Path

    def ssh(
        self, user: str, script: str, *, check: bool = True, timeout: int = 300
    ) -> subprocess.CompletedProcess[str]:
        """그 계정으로 SSH 로그인해 스크립트를 실행한다. 끝나면 로그아웃한다."""
        return run(
            "ssh", "-p", str(self.port), "-i", str(self.key),
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10",
            f"{user}@127.0.0.1", "sh -s",
            input=script, check=check, timeout=timeout,
        )  # fmt: skip

    def root(self, script: str, *, check: bool = True) -> str:
        result = self.ssh(
            "admin", f"sudo sh -s <<'KISA_EOF'\n{script}\nKISA_EOF\n", check=False
        )
        if check:
            assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout

    def copy(self, user: str, *files: Path) -> None:
        run(
            "scp", "-P", str(self.port), "-i", str(self.key),
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", *map(str, files), f"{user}@127.0.0.1:",
        )  # fmt: skip

    def wait(self, seconds: int = 420) -> float:
        """SSH 로그인이 될 때까지 기다린다. 걸린 시간을 돌려준다."""
        started = time.monotonic()
        while time.monotonic() - started < seconds:
            try:
                if self.ssh("admin", "true", check=False, timeout=20).returncode == 0:
                    return time.monotonic() - started
            except subprocess.TimeoutExpired:
                # 포트는 열렸지만 sshd가 아직 뜨지 않았다.
                pass
            time.sleep(5)
        console = (self.folder / "console.log").read_text(errors="replace")[-3000:]
        raise AssertionError(f"{self.name}: 뜨지 않음\n{console}")

    def boot_id(self) -> str:
        return self.ssh("admin", "cat /proc/sys/kernel/random/boot_id").stdout.strip()

    def reboot(self) -> None:
        """재부팅하고, 정말 새로 부팅했는지 부팅 번호로 확인한다."""
        before = self.boot_id()
        try:
            self.ssh("admin", "sudo systemctl reboot", check=False, timeout=30)
        except subprocess.TimeoutExpired:
            pass
        deadline = time.monotonic() + 420
        while time.monotonic() < deadline:
            time.sleep(5)
            try:
                result = self.ssh(
                    "admin",
                    "cat /proc/sys/kernel/random/boot_id",
                    check=False,
                    timeout=20,
                )
            except subprocess.TimeoutExpired:
                continue
            if result.returncode == 0 and result.stdout.strip() not in ("", before):
                return
        raise AssertionError(f"{self.name}: 재부팅 뒤 뜨지 않음")


def start(name: str, base: Path, work: Path, key: Path) -> Machine:
    folder = work / name
    folder.mkdir()
    disk = folder / "disk.qcow2"
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(base), str(disk))  # fmt: skip
    public = key.with_suffix(".pub").read_text().strip()
    (folder / "user-data").write_text(USER_DATA.format(key=public))
    (folder / "meta-data").write_text(f"instance-id: {name}\nlocal-hostname: {name}\n")
    seed = folder / "seed.iso"
    run("cloud-localds", str(seed), str(folder / "user-data"), str(folder / "meta-data"))  # fmt: skip
    port = PORTS[name]
    run(
        "qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", "2048", "-smp", "2",
        "-display", "none", "-serial", f"file:{folder / 'console.log'}",
        "-drive", f"file={disk},if=virtio",
        "-drive", f"file={seed},if=virtio,format=raw",
        "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device", "virtio-net-pci,netdev=n0",
        "-daemonize", "-pidfile", str(folder / "pid"),
    )  # fmt: skip
    return Machine(name, port, key, folder)


def stop(machine: Machine) -> None:
    pid = machine.folder / "pid"
    if pid.exists():
        run("kill", pid.read_text().strip(), check=False)


@pytest.fixture(scope="module")
def machines(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Machine]]:
    work = tmp_path_factory.mktemp("vm")
    images = Path(os.environ.get("KISA_SEC_VM_IMAGES", work / "images"))
    images.mkdir(parents=True, exist_ok=True)
    key = work / "login"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
    found: dict[str, Machine] = {}
    try:
        for name, base in MACHINES.items():
            found[name] = start(name, image(base, images), work, key)
        for name, machine in found.items():
            print(f"{name}: {machine.wait():.0f}초 만에 뜸")
        yield found
    finally:
        for machine in found.values():
            stop(machine)


def kst(text: str) -> int:
    """한국 시각 "2030-01-01 08:01"을 epoch로 바꾼다."""
    return int(datetime.strptime(f"{text} +0900", "%Y-%m-%d %H:%M %z").timestamp())


def wait_for(check: Callable[[], bool], seconds: int = 180) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(5)
    raise AssertionError("기다려도 일어나지 않음")


def denials(control: Machine) -> str:
    """SELinux가 거부한 기록. 없으면 빈 문자열이다."""
    # 재부팅 전의 기록도 보도록 기록 파일을 직접 읽는다.
    return control.root(
        "grep -h 'denied' /var/log/audit/audit.log* 2>/dev/null || true"
    ).strip()


_READY: set[str] = set()


def prepare(found: Machine) -> Machine:
    """SELinux가 켜진 Rocky 9를 도구가 만든 스크립트로 관제 노드로 만든다."""
    if found.name in _READY:
        return found
    assert found.root("getenforce").strip() == "Enforcing"
    if found.name == "rocky9fs":
        assert found.root(SEPARATE_FILESYSTEM).strip() == "xfs"
        print("마운트 직후:", found.root("ls -Zd /srv/kisa-upload").strip())
    # 거부 기록이 없다는 결과를 믿으려면 감사 기록이 실제로 남고 있어야 한다.
    assert found.root("systemctl is-active auditd").strip() == "active"
    assert found.root("test -s /var/log/audit/audit.log && echo yes").strip() == "yes"
    out = found.root(scripts.server_script("checker"))
    assert "The control node is ready." in out
    assert "Reload sshd yourself" not in out
    found.root("sshd -t")
    _READY.add(found.name)
    return found


@pytest.fixture(scope="module")
def control(machines: dict[str, Machine]) -> Machine:
    return prepare(machines["rocky9"])


def host_key(control: Machine) -> str:
    text = control.root("cat /etc/ssh/ssh_host_ed25519_key.pub")
    return check_key(text, HOST_KEY_TYPES)


def register(control: Machine, line: str) -> None:
    """VM이 출력한 줄을 등록한다. 주소는 관제 노드가 보는 주소로 바꾼다."""
    name, _, key = line.split(" ", 2)
    out = control.root(scripts.add_script(parse_list(f"{name} {GATEWAY} {key}")))
    assert f"Registered {name} " in out, out


@pytest.mark.parametrize("name", ["rocky9", "rocky9fs"])
def test_upload_works_with_selinux_enforcing(
    machines: dict[str, Machine], name: str, tmp_path: Path
) -> None:
    """이 머신(Ubuntu)이 SELinux가 켜진 Rocky 9 관제 노드에 올린다.

    업로드 폴더가 루트 파일시스템에 있는 경우와, 새로 만든 파일시스템을 마운트한
    경우를 모두 본다.
    """
    control = prepare(machines[name])
    home = tmp_path / "home"
    home.mkdir()
    environment = {**os.environ, "HOME": str(home)}

    def send(*arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - 이 파일에 적힌 값만 사용
            ["sh", str(COLLECTOR / "kisa-sec-send.sh"), *arguments],  # noqa: S607
            capture_output=True, text=True, timeout=300, check=False, env=environment,
        )  # fmt: skip

    setup = send(
        "--setup", "127.0.0.1", "--port", str(control.port),
        "--host-key", host_key(control), "--name", "runner", "--schedule", "none",
    )  # fmt: skip
    assert setup.returncode == 0, setup.stdout + setup.stderr
    line = next(
        item for item in setup.stdout.splitlines() if item.startswith("runner ")
    )
    # 등록하기 전에는 거부된다.
    assert send("--now").returncode == 5
    register(control, line)
    sent = send("--now")
    assert sent.returncode == 0 and "Sent to" in sent.stdout, sent.stdout + sent.stderr

    path = "/srv/kisa-upload/kisa-runner/in/kisa-sec-inventory.tsv"
    assert (
        control.root(f"stat -c '%U:%G %a' {path}").strip()
        == "kisa-runner:kisa-read 640"
    )
    # 점검 계정은 새로 로그인하면 읽는다.
    read = control.ssh("checker", f"head -c 7 {path}")
    assert read.stdout == "#format", read.stderr
    # 재부팅한 뒤에도 올라간다(파일의 SELinux 문맥이 그대로인지).
    control.reboot()
    assert control.root("getenforce").strip() == "Enforcing"
    again = send("--now")
    assert again.returncode == 0, again.stdout + again.stderr
    found = denials(control)
    print("SELinux 거부 기록:", found or "없음")
    assert found == ""
    # sshd가 SELinux의 제한을 받는 채로 돌았는지와, 올라온 파일의 문맥을 남긴다.
    domain = control.root("ps -eZ | grep -w sshd | head -n 1")
    print("sshd:", domain.strip())
    assert ":sshd_t:" in domain
    print(
        control.root(f"ls -Zd /srv/kisa-upload /srv/kisa-upload/kisa-runner/in {path}")
    )
    print(control.root("ls -Z /etc/ssh/kisa-upload"))
    relabel = control.root("restorecon -Rnv /srv/kisa-upload /etc/ssh/kisa-upload")
    print("restorecon이 바꿀 것:", relabel.strip() or "없음")
    if name == "rocky9":
        # 루트 파일시스템에서는 이미 기본 문맥이라, 관리자가 restorecon을 해도 같다.
        assert relabel.strip() == ""
    else:
        # 새 파일시스템은 문맥이 없다(unlabeled_t). 그대로도 올라가지만, 설명서가
        # 권하는 대로 기본 문맥을 붙인 뒤에도 올라가는지 본다.
        assert control.root("findmnt -n -o FSTYPE /srv/kisa-upload").strip() == "xfs"
        assert "unlabeled_t" in relabel
        control.root("restorecon -R /srv/kisa-upload")
        assert control.root("restorecon -Rnv /srv/kisa-upload").strip() == ""
        labeled = send("--now")
        assert labeled.returncode == 0, labeled.stdout + labeled.stderr
        assert denials(control) == ""

    # 가둠과 SFTP 전용이 SELinux 아래에서도 그대로인지 몇 가지 본다.
    listing = control.root("ls -A /srv/kisa-upload/kisa-runner/in")
    assert listing.split() == ["kisa-sec-inventory.tsv"]
    config = control.root(
        "sshd -T -C user=kisa-runner,addr=10.0.2.2,host=x | grep -iE '^(chrootdirectory|forcecommand|permittty|disableforwarding) '"
    )
    assert "chrootdirectory /srv/kisa-upload/%u" in config.lower()
    assert "forcecommand internal-sftp" in config.lower()
    assert "permittty no" in config.lower()
    # DisableForwarding이 켜지면 AllowTcpForwarding 값과 관계없이 모든 전달을 막는다.
    assert "disableforwarding yes" in config.lower()


def test_centos7_real_systemd_sends_by_cron(
    control: Machine, machines: dict[str, Machine]
) -> None:
    """실제 systemd 219가 도는 CentOS 7이 cron으로 스스로 보낸다."""
    vm = machines["centos7"]
    assert (
        vm.ssh("sender", "systemctl --version | head -n 1").stdout.strip()
        == "systemd 219"
    )
    vm.copy("sender", COLLECTOR / "kisa-sec-send.sh", COLLECTOR / "kisa-sec-collect.sh")
    key = shlex.quote(host_key(control))
    base = (
        f"sh kisa-sec-send.sh --setup {GATEWAY} --port {control.port} --host-key {key}"
    )
    # 실행 과정을 남겨(sh -x), cron을 고른 이유가 버전 규칙인지 본다. 버전 규칙이
    # 없어도 linger를 켜지 못하면 cron이 되기 때문이다.
    setup = vm.ssh(
        "sender",
        base.replace("sh kisa-sec-send.sh", "sh -x kisa-sec-send.sh"),
        check=False,
    )
    assert setup.returncode == 0, setup.stdout + setup.stderr
    assert "Schedule: cron" in setup.stdout, setup.stdout
    assert "219 -ge 229" in setup.stderr, setup.stderr[-3000:]
    assert "enable-linger" not in setup.stderr
    print(
        "CentOS 7의 사용자 systemd와 linger:",
        vm.ssh(
            "sender",
            'systemctl --user show-environment >/dev/null 2>&1; echo "rc=$?"; '
            "loginctl show-user sender --property=Linger 2>&1",
            check=False,
        ).stdout.split(),
    )
    refused = vm.ssh("sender", f"{base} --schedule systemd", check=False)
    assert refused.returncode == 2
    assert "systemd 219 is too old for the timer" in refused.stderr
    line = next(
        item for item in setup.stdout.splitlines() if item.startswith("centos7 ")
    )
    register(control, line)

    def fast_cron(now: int) -> None:
        vm.root(
            "crontab -u sender -l | grep -F '# kisa-sec-send' | sed 's|^\\*/10 |* |' >/tmp/line\n"
            "test -s /tmp/line\n"
            f"{{ echo KISA_SECMATCH_TEST_NOW={now}; cat /tmp/line; }} | crontab -u sender -"
        )

    def sent_on(day: str) -> bool:
        return vm.root(f"cat {STATE}/last_sent 2>/dev/null || true").strip() == day

    # 로그아웃한 상태에서 cron이 부른다.
    fast_cron(kst("2030-03-01 08:01"))
    wait_for(lambda: sent_on("2030-03-01"))
    path = "/srv/kisa-upload/kisa-centos7/in/kisa-sec-inventory.tsv"
    assert control.root(f"stat -c '%U %a' {path}").strip() == "kisa-centos7 640"
    # 재부팅해도 로그인하지 않은 채 이어진다.
    vm.reboot()
    fast_cron(kst("2030-03-05 08:01"))
    wait_for(lambda: sent_on("2030-03-05"))
    removed = vm.ssh("sender", f"{SEND} --uninstall", check=False)
    assert removed.returncode == 0, removed.stderr
    assert "kisa-sec-send" not in vm.root("crontab -u sender -l 2>/dev/null || true")
    found = denials(control)
    print("SELinux 거부 기록:", found or "없음")
    assert found == ""
