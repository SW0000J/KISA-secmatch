"""실제 Grype와 배포판 컨테이너로 판정을 확인하는 시험.

취약점 자료를 220MB쯤 받으므로 ``KISA_SEC_DOCKER=1``일 때만 실행한다. 자료는 매일
바뀌므로 개수를 정확히 비교하지 않는다.
"""

import os
from collections.abc import Iterator

import pytest
from test_linux_collector import DEB, RPM, collect_as_user

from kisa_secmatch.grype import Grype
from kisa_secmatch.inventory import LinuxInfo, Package
from kisa_secmatch.judge.linux import LinuxError, Report, read_report, to_sbom
from kisa_secmatch.judge.linux_packages import Source, select
from kisa_secmatch.judge.package_versions import compare_deb, compare_rpm

pytestmark = pytest.mark.skipif(
    os.environ.get("KISA_SEC_DOCKER") != "1", reason="KISA_SEC_DOCKER=1일 때만 실행"
)

DEBIAN = LinuxInfo("debian", "12", "6.1.0-28-amd64", "x86_64", "Debian 12")


@pytest.fixture(scope="module")
def grype(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Grype]:
    found = Grype(tmp_path_factory.mktemp("grype"))
    found.install()
    found.update()
    yield found
    found.remove_database()


def judge(grype: Grype, system: LinuxInfo, *packages: Package) -> Report:
    targets, kernel = select(system, packages)
    return read_report(grype.scan(to_sbom(system, targets, kernel)), targets)


def deb(name: str, version: str, source: str, origin: str) -> Package:
    vendor = "Debian <a@lists.debian.org>"
    return Package(
        "deb", name, version, "amd64", source, version, "", vendor, origin, "ii"
    )


@pytest.mark.parametrize("name", [*DEB, *RPM])
def test_real_package_list_has_data(grype: Grype, name: str) -> None:
    inventory = collect_as_user((DEB | RPM)[name])
    assert isinstance(inventory.system, LinuxInfo)
    matches = judge(grype, inventory.system, *inventory.packages).matches
    compare = compare_deb if name in DEB else compare_rpm
    for match in matches:
        if match.by_version and match.fixed:
            assert compare(match.target.version, match.fixed) < 0
    if name in RPM:
        targets, _ = select(inventory.system, inventory.packages)
        assert {target.source for target in targets} == {Source.DISTRO}


@pytest.mark.parametrize(
    ("release", "version", "source"),
    [
        ("6.1.0-28-amd64", "6.1.119-1", "linux-signed-amd64"),
        # Debian 12의 보안 저장소에 있는 새 계열 커널
        ("6.12.30+deb12-amd64", "6.12.30-1~deb12u1", "linux-signed-6.12-amd64"),
    ],
)
def test_signed_kernel_is_found(
    grype: Grype, release: str, version: str, source: str
) -> None:
    system = LinuxInfo("debian", "12", release, "x86_64", "Debian 12")
    origin = "Debian/stable-security/bookworm-security"
    kernel = deb(f"linux-image-{release}", version, source, origin)
    report = judge(grype, system, kernel)
    assert report.kernel
    assert sum(match.by_version for match in report.matches) > 100


def test_unknown_kernel_kind_is_reported(grype: Grype) -> None:
    release = "6.1.0-9-custom"
    system = LinuxInfo("debian", "12", release, "x86_64", "Debian 12")
    kernel = deb(f"linux-image-{release}", "6.1.0-9", "linux-signed-custom", "")
    assert not judge(grype, system, kernel).kernel


def test_external_module_packages_are_found(grype: Grype) -> None:
    # Rocky 8은 nginx와 php를 모듈로 배포한다.
    system = LinuxInfo("rocky", "8.10", "", "x86_64", "Rocky 8")
    values = ("x86_64", "nginx-1.28.0-1.el8.ngx.src.rpm", "", "", "nginx", "", "")
    nginx = Package("rpm", "nginx", "1:1.28.0-1.el8.ngx", *values)
    assert len(judge(grype, system, nginx).matches) > 20


def test_external_package_is_found_without_version(grype: Grype) -> None:
    nginx = deb("nginx", "1.27.3-1~bookworm", "nginx", "nginx/stable/bookworm")
    matches = judge(grype, DEBIAN, nginx).matches
    assert matches
    assert {match.target.source for match in matches} == {Source.OTHER}


def test_unknown_distribution_is_error(grype: Grype) -> None:
    system = LinuxInfo("debian", "99", "", "", "Debian 99")
    with pytest.raises(LinuxError):
        judge(grype, system, deb("bash", "1", "bash", ""))
