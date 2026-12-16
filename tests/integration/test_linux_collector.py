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
    "ubuntu 22.04": "ubuntu:22.04@sha256:a0b716734eb8e9685ff19798fd8a66c14d38b58ecc58a297e15adf5e10af012d",
    "ubuntu 24.04": "ubuntu:24.04@sha256:71ce974fca8456629225ce15108a7d8907a5a24da3afc1d45936d043dbf0d8eb",
    "debian 12": "debian:12@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75",
    "debian 13": "debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2",
}
RPM = {
    "rocky 8": "rockylinux/rockylinux:8@sha256:e8a49c5403b687db05d4d67333fa45808fbe74f36e683cec7abb1f7d0f2338c6",
    "rocky 9": "rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4",
    "rocky 10": "rockylinux/rockylinux:10@sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8",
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
apt-get update
apt-get install -y demo
apt-mark hold bash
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


@pytest.mark.parametrize("name", RPM)
def test_rpm_packages_match_rpm(name: str) -> None:
    inventory = collect_as_user(RPM[name])
    query = r"rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{SOURCERPM}\n'"
    lines = run(RPM[name], query).splitlines()
    expected = {line for line in lines if not line.startswith("gpg-pubkey ")}
    found = {
        f"{p.name} {p.version.partition(':')[2]} {p.source}" for p in inventory.packages
    }
    assert found == expected
    assert isinstance(inventory.system, LinuxInfo)
    version = inventory.system.version.partition(".")[0]
    assert f"{inventory.system.id} {version}" == name
    # Rocky 8과 9 이후는 같은 곳에서 만들었지만 적는 이름이 다르다.
    vendor = "Rocky" if version == "8" else "Rocky Enterprise Software Foundation"
    assert {p.vendor for p in inventory.packages} == {vendor}
    assert inventory.warnings == ()


@pytest.mark.parametrize("name", DEB)
def test_held_and_external_packages_are_kept(name: str) -> None:
    command = f"({CHANGE_PACKAGES}) >&2 && {COLLECT}"
    packages = {p.name: p for p in parse_inventory(run(DEB[name], command)).packages}
    assert packages["bash"].status == "hi"
    assert packages["demo"].origin == "Example"
    assert packages["demo"].vendor == "Demo <demo@example.org>"
    assert packages["dpkg"].origin == ""


@pytest.mark.parametrize("status", [0, 2])
@pytest.mark.parametrize("image", [DEB["debian 12"], RPM["rocky 9"]])
def test_failed_collection_keeps_previous_result(image: str, status: int) -> None:
    command = f"""
    printf '#!/bin/sh\nexit {status}\n' >/empty
    chmod +x /empty
    cp /empty "$(command -v dpkg-query || command -v rpm)"
    mkdir /out && echo previous >/out/result.tsv
    sh /collector/kisa-sec-collect.sh /out/result.tsv
    echo "$?"
    cat /out/result.tsv
    ls /out
    """
    assert run(image, command).split() == ["3", "previous", "result.tsv"]
