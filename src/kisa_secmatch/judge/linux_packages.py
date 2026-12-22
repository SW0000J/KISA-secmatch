"""Linux 패키지 가운데 비교할 것을 고르고, 받은 곳과 원본 이름을 정한다."""

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date
from enum import Enum

from kisa_secmatch.inventory import LinuxInfo, Package

_DEB_ORIGINS = {
    "ubuntu": {"Ubuntu", "UbuntuESM", "UbuntuESMApps"},
    "debian": {"Debian", "Debian-Security"},
}
# Debian의 여러 팀은 debian.net의 메일링 리스트를 담당자로 적는다.
_DEB_MAINTAINER = {
    "ubuntu": re.compile(r"@([\w.-]+\.)?(ubuntu\.com|debian\.(org|net))>?$"),
    "debian": re.compile(r"@([\w.-]+\.)?debian\.(org|net)>?$"),
}
# 취약점 자료의 수정 버전과 비교해도 되는 배포판. Red Hat의 자료에는 아직 고치지 않은
# 취약점도 있고, 이 배포판들은 RHEL과 같은 버전을 쓴다. Oracle, Amazon, Fedora의 자료에는
# 고친 취약점만 있고 여러 커널 계열이 한 이름을 쓴다. CentOS Stream은 RHEL보다 앞선
# 버전을 쓴다. 공식 자료와 대조해 보지 않은 배포판은 여기에 넣지 않는다.
_RPM_COMPARABLE = {"rocky", "almalinux", "rhel"}
# 무료 보안 업데이트가 끝난 날. Grype의 자료에 지원 종료 정보가 없는 배포판만 적는다
# (Ubuntu와 Debian은 Grype가 알려 준다). CentOS Linux 8과 Stream 8은 이름이 같아 더
# 늦은 Stream 8의 날짜를 쓴다. Stream 9의 날짜는 Red Hat이 밝힌 예정일이다.
_SUPPORT_ENDED = {
    ("centos", "6"): date(2020, 11, 30),
    ("centos", "7"): date(2024, 6, 30),
    ("centos", "8"): date(2024, 5, 31),
    ("centos", "9"): date(2027, 5, 31),
}
# AlmaLinux는 모듈의 빌드 번호를 따로 붙여 Red Hat의 수정 버전과 순서가 다르다.
_OWN_MODULES = {"almalinux"}
# 배포판만 만드는 기본 패키지. 외부 저장소가 바꾸지 않으므로, 이 패키지를 만든 곳을 이
# 배포판의 공식 제공자로 본다. 배포판마다 이름을 적어 두지 않아도 된다.
_RPM_BASE = {"basesystem", "filesystem", "glibc", "setup"}
# 기본 패키지만으로 알 수 없는 이름. Rocky 9에는 두 이름이 섞여 있다.
_RPM_VENDORS = {"rocky": {"Rocky", "Rocky Enterprise Software Foundation"}}
# 버전 체계가 달라 배포판의 수정 버전과 비교할 수 없는 저장소.
_OTHER_SUITE = re.compile(r"backports|proposed|experimental")
# 메타 패키지 linux-image-6.12-amd64와 구분하려고 버전 세 자리까지 확인한다.
_KERNEL_DEB = re.compile(
    r"linux-(?:image|modules|modules-extra)(?:-unsigned)?-(\d+\.\d+\.\d+.*)", re.ASCII
)
# Oracle은 kernel-uek, Amazon은 kernel6.12라는 이름도 쓴다.
_KERNEL_RPM = re.compile(
    r"kernel(?:\d+\.\d+)?(?:-(rt|64k|uek))?(?:-core|-modules|-modules-core)?", re.ASCII
)
_KERNEL_META = ("linux-meta", "linux-latest")
_SOURCE_RPM = re.compile(r"(.+)-([^-]+-[^-]+)\.(?:no)?src\.rpm")
_SIGNED_ARCH = re.compile(r"-(amd64|arm64|i386|armhf|ppc64el|s390x|riscv64|loong64)$")


class Source(Enum):
    """패키지를 받은 곳."""

    DISTRO = "배포판"
    # 배포판 것으로 보이지만 저장소에서 이 버전을 찾지 못했다.
    LIKELY = "배포판으로 보임"
    # 배포판 것이지만, 자료의 수정 버전과 비교할 수 없다.
    UNVERIFIED = "비교할 수 없는 배포판 패키지"
    OTHER = "외부"


# 자료의 수정 버전과 비교하지 않는 패키지.
UNCOMPARED = (Source.OTHER, Source.UNVERIFIED)


@dataclass(frozen=True)
class Target:
    """Grype로 비교할 패키지 하나."""

    package: Package
    source: Source
    # 취약점 자료가 쓰는 원본 패키지의 이름과 버전. 화면에도 이 값을 쓴다.
    name: str
    version: str


@dataclass(frozen=True)
class Kernel:
    """실행 중인 커널과 함께 설치된 커널."""

    running: str
    # 실행 중인 커널의 원본 패키지 이름. 패키지를 찾지 못했으면 빈 문자열이다.
    name: str
    others: tuple[str, ...]


def select(
    system: LinuxInfo, packages: Iterable[Package]
) -> tuple[list[Target], Kernel]:
    """비교할 패키지를 고르고 받은 곳을 정한다.

    커널은 여러 개가 함께 설치되므로 실행 중인 것만 비교한다. 원본이 커널과 같은
    머리글과 도구는 실행되는 커널이 아니므로 뺀다.
    """
    packages = list(packages)
    codename = _codename(system, packages)
    vendors = _rpm_vendors(system, packages)
    releases = {id(package): _kernel_release(package) for package in packages}
    sources = {"linux", "kernel"} | {
        _source_name(package)[0] for package in packages if releases[id(package)]
    }
    targets = []
    running = ""
    others = set()
    for package in packages:
        name, version = _source_name(package)
        release = releases[id(package)]
        if release is not None:
            if not _is_running(package, release, system.kernel):
                others.add(release)
                continue
            running = name
        elif name in sources or name.startswith(_KERNEL_META):
            continue
        if package.kind == "rpm":
            source = _rpm_source(system, package, vendors)
        else:
            source = _deb_source(system, package, codename)
        targets.append(Target(package, source, name, version))
    return targets, Kernel(system.kernel, running, tuple(sorted(others)))


def support_ended(system: LinuxInfo, today: date) -> date | None:
    """이 배포판의 무료 보안 업데이트가 끝났으면 끝난 날을 돌려준다.

    Grype가 지원 종료를 알려 주지 않는 배포판만 안다. 모르는 배포판과 아직 지원 중인
    배포판은 None이다.
    """
    ended = _SUPPORT_ENDED.get((system.id, system.version.partition(".")[0]))
    return ended if ended is not None and ended < today else None


def uses_extended_support(packages: Iterable[Package]) -> bool:
    """Ubuntu Pro의 추가 보안 업데이트(ESM)를 쓰는지 확인한다."""
    return any(
        origin.startswith("UbuntuESM")
        for package in packages
        for origin, _, _ in _origins(package)
    )


def _codename(system: LinuxInfo, packages: Iterable[Package]) -> str:
    """이 서버의 배포판 이름(noble, bookworm)을 저장소에서 가장 많은 것으로 정한다."""
    names = _DEB_ORIGINS.get(system.id, set())
    found = Counter(
        codename.split("-")[0]
        for package in packages
        for origin, _, codename in _origins(package)
        if origin in names
    )
    return found.most_common(1)[0][0] if found else ""


def _origins(package: Package) -> list[tuple[str, str, str]]:
    """``Ubuntu/noble-security/noble`` 형식의 저장소 이름을 나눈다."""
    parts = [item.split("/") for item in package.origin.split("|") if item]
    return [(item[0], item[1], item[2]) for item in parts if len(item) == 3]


def _rpm_vendors(system: LinuxInfo, packages: Iterable[Package]) -> set[str]:
    """이 배포판의 패키지를 만드는 곳의 이름을 구한다."""
    found = {package.vendor for package in packages if package.name in _RPM_BASE}
    return (found | _RPM_VENDORS.get(system.id, set())) - {""}


def _rpm_source(system: LinuxInfo, package: Package, vendors: set[str]) -> Source:
    if package.vendor not in vendors:
        return Source.OTHER
    own = bool(package.module) and system.id in _OWN_MODULES
    comparable = system.id in _RPM_COMPARABLE and not own
    return Source.DISTRO if comparable else Source.UNVERIFIED


def _deb_source(system: LinuxInfo, package: Package, codename: str) -> Source:
    names = _DEB_ORIGINS.get(system.id, set())
    for origin, suite, name in _origins(package):
        regular = not _OTHER_SUITE.search(f"{suite} {name}")
        if origin in names and regular and name.split("-")[0] == codename:
            return Source.DISTRO
    maintainer = _DEB_MAINTAINER.get(system.id)
    if not package.origin and maintainer and maintainer.search(package.vendor):
        # 더 새로운 버전이 나오면 저장소 목록에서 빠지므로, 업데이트가 밀린 패키지는
        # 저장소가 비어 있다. 이런 패키지를 빼면 정작 취약한 것을 놓친다.
        return Source.LIKELY
    return Source.OTHER


def _source_name(package: Package) -> tuple[str, str]:
    """취약점 자료가 쓰는 원본 패키지 이름과 버전을 구한다."""
    if package.kind == "rpm":
        # "perl-5.32.1-481.el9.src.rpm". 하위 패키지는 버전이 다를 수 있다.
        match = _SOURCE_RPM.fullmatch(package.source)
        if match:
            return match.group(1), match.group(2)
        return package.name, package.version
    name, version = package.source or package.name, package.source_version
    if name.startswith("linux-signed"):
        # Debian과 Ubuntu는 서명한 커널을 다른 원본 이름으로 배포한다. 취약점 자료에는
        # "linux", "linux-6.12", "linux-aws" 같은 원래 이름만 있다.
        name = _SIGNED_ARCH.sub("", name).replace("linux-signed", "linux", 1)
        version = package.version
    return name, version or package.version


def _kernel_release(package: Package) -> str | None:
    """커널 본체 패키지면 ``uname -r``과 비교할 이름을 돌려준다."""
    if package.kind == "deb":
        match = _KERNEL_DEB.fullmatch(package.name)
        return match.group(1) if match else None
    if not _KERNEL_RPM.fullmatch(package.name):
        return None
    return f"{package.version.partition(':')[2]}.{package.architecture}"


def _is_running(package: Package, release: str, running: str) -> bool:
    if package.kind == "deb":
        return release == running
    # RHEL 9 계열은 실시간 커널을 "5.14.0-503.el9.x86_64+rt"로 표시한다.
    base, _, flavor = running.partition("+")
    match = _KERNEL_RPM.fullmatch(package.name)
    own = match.group(1) if match else ""
    return release == base and (not flavor or flavor == own)
