"""실제 Linux 배포판에서 수집 스크립트를 실행하는 시험.

Docker가 필요하므로 ``KISA_SEC_DOCKER=1``일 때만 실행한다. 컨테이너는 네트워크 없이
실행한다.
"""

import os
import subprocess
from pathlib import Path

import pytest

from kisa_secmatch.inventory import Inventory, LinuxInfo, parse_inventory

pytestmark = pytest.mark.skipif(
    os.environ.get("KISA_SEC_DOCKER") != "1", reason="KISA_SEC_DOCKER=1일 때만 실행"
)

SCRIPTS = Path(__file__).resolve().parents[2] / "collector/linux"
# 이미지가 바뀌어 결과가 달라지지 않게 내용의 해시로 고정한다.
DEB = {
    "ubuntu 20.04": "ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214",
    "ubuntu 22.04": "ubuntu:22.04@sha256:a0b716734eb8e9685ff19798fd8a66c14d38b58ecc58a297e15adf5e10af012d",
    "ubuntu 24.04": "ubuntu:24.04@sha256:71ce974fca8456629225ce15108a7d8907a5a24da3afc1d45936d043dbf0d8eb",
    "debian 11": "debian:11@sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9",
    "debian 12": "debian:12@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75",
    "debian 13": "debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2",
}
RPM = {
    "rocky 8": "rockylinux/rockylinux:8@sha256:e8a49c5403b687db05d4d67333fa45808fbe74f36e683cec7abb1f7d0f2338c6",
    "rocky 9": "rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4",
    "rocky 10": "rockylinux/rockylinux:10@sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8",
}
# 만든 곳의 이름을 코드에 적어 두지 않은 배포판.
OTHER_RPM = {
    "almalinux 8": "almalinux:8@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342",
    "almalinux 9": "almalinux:9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047",
    "ol 9": "oraclelinux:9@sha256:0b039116701ac3103adcbb51a7489da51ed9f3e8f4ae4c66f65e9c6a3aa6994d",
    "amzn 2023": "amazonlinux:2023@sha256:12e746b09180b77a55e59eff415133b76363a3353088c934bba86094cf96d8fb",
    # CentOS 7은 지원이 끝나 기본 저장소가 없다. 수집에는 저장소가 필요 없다.
    "centos 7": "centos:7@sha256:be65f488b7764ad3638f236b7b515b3678369a5124c47b8d32916d6487418ea4",
    # CentOS Stream 9
    "centos 9": "quay.io/centos/centos:stream9@sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9",
}
COLLECT = "sh /collector/kisa-sec-collect.sh /tmp/result.tsv && cat /tmp/result.tsv"
# 설치 파일과 저장소를 직접 만들어 외부 저장소의 패키지를 설치한다.
CHANGE_PACKAGES = r"""
set -e
mkdir -p /build/DEBIAN /repo
printf 'Package: demo\nVersion: 9.9\nArchitecture: all\nMaintainer: Demo <demo@example.org>\nDescription: demo\n' >/build/DEBIAN/control
dpkg-deb --build /build /repo/demo.deb
cd /repo
{
  dpkg-deb -f demo.deb
  printf 'Filename: ./demo.deb\nSize: %s\nSHA256: %s\n' \
    "$(wc -c <demo.deb)" "$(sha256sum demo.deb | cut -d ' ' -f 1)"
} >Packages
printf 'Origin: Example\nDate: %s\nSHA256:\n %s %s Packages\n' \
  "$(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S UTC')" \
  "$(sha256sum Packages | cut -d ' ' -f 1)" "$(wc -c <Packages)" >Release
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
echo 'deb [trusted=yes] file:/repo ./' >/etc/apt/sources.list.d/demo.list
# 공식 이미지는 apt 캐시를 꺼 둔다. 일반 서버처럼 켜서 수집이 캐시를 남기는지 본다.
rm -f /etc/apt/apt.conf.d/docker-*
apt-get update
apt-get install -y demo
apt-mark hold bash
rm -f /var/cache/apt/*.bin
"""


def run(image: str, command: str, *options: str) -> str:
    args = ["docker", "run", "--rm", "--network", "none"]
    args += ["--volume", f"{SCRIPTS}:/collector:ro", *options, image]
    result = subprocess.run(  # noqa: S603 - 이 파일에 적힌 값만 사용
        [*args, "sh", "-c", command],
        capture_output=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    return result.stdout.decode("utf-8")


def collect_as_user(image: str) -> Inventory:
    """읽기 전용 파일 시스템에서 일반 계정으로 수집한다."""
    limits = ("--read-only", "--tmpfs", "/tmp", "--user", "65534")  # noqa: S108
    return parse_inventory(run(image, COLLECT, *limits))


@pytest.mark.parametrize("name", DEB)
def test_deb_packages_match_dpkg(name: str) -> None:
    inventory = collect_as_user(DEB[name])
    query = r"dpkg-query -W -f '${Package} ${Version} ${source:Package}\n'"
    expected = set(run(DEB[name], query).splitlines())
    assert {f"{p.name} {p.version} {p.source}" for p in inventory.packages} == expected
    assert isinstance(inventory.system, LinuxInfo)
    assert f"{inventory.system.id} {inventory.system.version}" == name
    assert {p.status for p in inventory.packages} == {"ii"}
    assert all(p.source_version and p.vendor for p in inventory.packages)
    assert inventory.warnings == ()


@pytest.mark.parametrize("name", [*RPM, *OTHER_RPM])
def test_rpm_packages_match_rpm(name: str) -> None:
    image = (RPM | OTHER_RPM)[name]
    inventory = collect_as_user(image)
    query = r"rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{SOURCERPM}\n'"
    lines = run(image, query).splitlines()
    expected = {line for line in lines if not line.startswith("gpg-pubkey ")}
    found = {
        f"{p.name} {p.version.partition(':')[2]} {p.source}" for p in inventory.packages
    }
    assert found == expected
    assert isinstance(inventory.system, LinuxInfo)
    version = inventory.system.version.partition(".")[0]
    assert f"{inventory.system.id} {version}" == name
    assert inventory.warnings == ()
    if name in RPM:
        # Rocky 8과 9 이후는 같은 곳에서 만들었지만 적는 이름이 다르다.
        vendor = "Rocky" if version == "8" else "Rocky Enterprise Software Foundation"
        assert {p.vendor for p in inventory.packages} == {vendor}


@pytest.mark.parametrize("name", DEB)
def test_held_and_external_packages_are_kept(name: str) -> None:
    no_cache = "! ls /var/cache/apt/*.bin >&2"
    command = f"({CHANGE_PACKAGES}) >&2 && {COLLECT} && {no_cache}"
    packages = {p.name: p for p in parse_inventory(run(DEB[name], command)).packages}
    assert packages["bash"].status == "hi"
    assert packages["demo"].origin == "Example//"
    assert packages["demo"].vendor == "Demo <demo@example.org>"
    assert packages["dpkg"].origin == ""


def replace(name: str, *lines: str, status: int = 0) -> str:
    """패키지 명령을 정해진 내용만 출력하는 명령으로 바꾼다."""
    body = "\n".join(lines)
    return f"""
    cat >"$(command -v {name})" <<'SCRIPT'
#!/bin/sh
[ "$1" != --querytags ] || exit 0
{body}
exit {status}
SCRIPT
    """


@pytest.mark.parametrize(
    ("image", "fake"),
    [
        (DEB["debian 12"], replace("dpkg-query")),
        (DEB["debian 12"], replace("dpkg-query", status=2)),
        (RPM["rocky 9"], replace("rpm")),
        (RPM["rocky 9"], replace("rpm", status=1)),
        # rpm은 목록을 읽다가 멈춰도 종료 코드 0으로 끝난다.
        (
            RPM["rocky 9"],
            replace(
                "rpm",
                r"printf 'a\t\ta\t0:1-1\tnoarch\ta.src.rpm\t\t\tX\n'",
                "echo 'error: database disk image is malformed' >&2",
            ),
        ),
    ],
)
def test_failed_collection_keeps_previous_result(image: str, fake: str) -> None:
    command = f"""{fake}
    mkdir /out && echo previous >/out/result.tsv
    sh /collector/kisa-sec-collect.sh /out/result.tsv
    echo "$?"
    cat /out/result.tsv
    ls /out
    """
    assert run(image, command).split() == ["3", "previous", "result.tsv"]


# 배포판마다 awk가 다르다. Debian과 Ubuntu는 mawk, Rocky는 gawk를 쓴다.
@pytest.mark.parametrize("name", DEB)
def test_odd_deb_values_are_counted(name: str) -> None:
    fake = replace(
        "dpkg-query",
        r"printf 'ok\tii \tok\t1\tall\tok\t1\t\tA\tB\001C\n'",
        r"printf 'two\tii \ttwo\t1\tall\ttwo\t1\t\tA\n -c /tmp/x\n'",
        r"printf 'empty\tiHR\tempty\t\tall\tempty\t\t\tA\n'",
        r"printf 'gone\trc \tgone\t1\tall\tgone\t1\t\tA\n'",
        r"printf 'none\tun \tnone\t\t\tnone\t\t\t\n'",
    )
    inventory = parse_inventory(run(DEB[name], f"{fake}\n{COLLECT}"))
    assert [(p.name, p.vendor) for p in inventory.packages] == [
        ("ok", "A BC"),
        ("two", "A"),
    ]
    assert "dpkg에서 2건을 읽지 못했습니다." in inventory.warnings


@pytest.mark.parametrize("image", [DEB["ubuntu 24.04"], RPM["rocky 9"]])
def test_device_file_is_not_replaced(image: str) -> None:
    command = """
    sh /collector/kisa-sec-collect.sh /dev/null; echo "$?"
    mkfifo /pipe; sh /collector/kisa-sec-collect.sh /pipe; echo "$?"
    [ -c /dev/null ] && [ -p /pipe ] && echo kept
    """
    assert run(image, command).split() == ["2", "2", "kept"]


@pytest.mark.parametrize("image", [DEB["debian 13"], RPM["rocky 9"]])
def test_unsuitable_system_or_folder_is_refused(image: str) -> None:
    shared = replace("mktemp", "mkdir /shared; chmod 777 /shared; echo /shared")
    command = f"""
    collect() {{ sh /collector/kisa-sec-collect.sh /tmp/result.tsv; echo "$?"; }}
    cp "$(command -v mktemp)" /real-mktemp {shared}
    collect
    cp /real-mktemp "$(command -v mktemp)"
    sed -i /^VERSION_ID=/d /etc/os-release
    collect
    ls /tmp/result.tsv* 2>/dev/null || echo none
    """
    assert run(image, command).split() == ["2", "2", "none"]


@pytest.mark.parametrize("image", [DEB["ubuntu 24.04"], RPM["rocky 9"]])
def test_swapped_folder_does_not_overwrite_other_files(image: str) -> None:
    # 결과 폴더의 주인이 수집 도중 임시 폴더를 링크가 든 폴더로 바꾸는 상황이다.
    command = """
    mkdir /out /trap && echo important >/victim
    for name in rows packages result stderr origins all; do
      ln -s /victim "/trap/$name"
    done
    cp "$(command -v uname)" /real-uname
    cat >"$(command -v uname)" <<'SCRIPT'
#!/bin/sh
for folder in /out/result.tsv.*; do
  [ -L "$folder" ] || { mv "$folder" /moved && ln -s /trap "$folder"; }
done
exec /real-uname "$@"
SCRIPT
    sh /collector/kisa-sec-collect.sh /out/result.tsv; echo "$?"
    cat /victim
    head -n 1 /out/result.tsv
    """
    expected = ["0", "important", "#format", "1"]
    assert run(image, command).split() == expected
