"""실제 Grype와 배포판 컨테이너로 판정을 확인하는 시험.

취약점 자료를 220MB쯤 받으므로 ``KISA_SEC_DOCKER=1``일 때만 실행한다. 자료는 매일
바뀌므로 개수를 정확히 비교하지 않는다.
"""

import os
from collections.abc import Iterator

import pytest
from test_linux_collector import DEB, OTHER_RPM, RPM, collect_as_user

from kisa_secmatch.grype import Grype
from kisa_secmatch.inventory import LinuxInfo, Package
from kisa_secmatch.judge.linux import (
    LinuxError,
    Report,
    Scope,
    read_records,
    read_report,
    to_findings,
    to_sbom,
)
from kisa_secmatch.judge.linux_packages import Source, select
from kisa_secmatch.judge.package_versions import compare_deb, compare_rpm
from kisa_secmatch.models import Notice, Verdict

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


@pytest.mark.parametrize("name", [*DEB, *RPM, *OTHER_RPM])
def test_real_package_list_has_data(grype: Grype, name: str) -> None:
    inventory = collect_as_user((DEB | RPM | OTHER_RPM)[name])
    assert isinstance(inventory.system, LinuxInfo)
    matches = judge(grype, inventory.system, *inventory.packages).matches
    compare = compare_deb if name in DEB else compare_rpm
    for match in matches:
        if match.by_version and match.fixed:
            assert compare(match.target.version, match.fixed) < 0
    if name not in DEB:
        targets, _ = select(inventory.system, inventory.packages)
        compared = inventory.system.id in ("rocky", "almalinux")
        expected = Source.DISTRO if compared else Source.UNVERIFIED
        assert {target.source for target in targets} == {expected}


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
    assert report.knows("linux" if "6.1." in release else "linux-6.12")
    assert sum(match.by_version for match in report.matches) > 100


def test_unknown_kernel_kind_is_reported(grype: Grype) -> None:
    release = "6.1.0-9-custom"
    system = LinuxInfo("debian", "12", release, "x86_64", "Debian 12")
    kernel = deb(f"linux-image-{release}", "6.1.0-9", "linux-signed-custom", "")
    assert not judge(grype, system, kernel).knows("linux-custom")


def test_external_module_packages_are_found(grype: Grype) -> None:
    # Rocky 8은 nginx와 php를 모듈로 배포한다.
    system = LinuxInfo("rocky", "8.10", "", "x86_64", "Rocky 8")
    values = ("x86_64", "nginx-1.28.0-1.el8.ngx.src.rpm", "", "", "nginx", "", "")
    nginx = Package("rpm", "nginx", "1:1.28.0-1.el8.ngx", *values)
    assert len(judge(grype, system, nginx).matches) > 20


@pytest.mark.parametrize(
    ("version", "label"),
    [
        # 지원이 끝나 Red Hat이 더는 자료를 내지 않는 버전
        ("8", "php:8.0:8080020231019203806:cc342424"),
        ("8", "postgresql:13:8090020240226072209:b46abd14"),
        # Rocky 9의 기본 nodejs는 모듈이 아니다.
        ("9", "nodejs"),
        ("9", "java-11-openjdk"),
    ],
)
def test_ended_version_needs_check(grype: Grype, version: str, label: str) -> None:
    system = LinuxInfo("rocky", version, "", "x86_64", "Rocky")
    name, module = label.split(":")[0], label if ":" in label else ""
    release = f"99-1.el{version}"
    values = ("x86_64", f"{name}-{release}.src.rpm", "", module, "Rocky", "", "")
    package = Package("rpm", name, f"0:{release}", *values)
    matches = judge(grype, system, package).matches
    cves = {match.cve for match in matches if match.scope is Scope.ANY}
    newest = max(cves, key=lambda cve: tuple(map(int, cve.split("-")[1:])))
    known = {newest: [Notice("1", "", "", "2026-12-01", (newest,))]}
    found = to_findings(matches, known, set())
    assert [finding.verdict for finding in found] == [Verdict.CHECK]


def test_external_package_is_found_without_version(grype: Grype) -> None:
    nginx = deb("nginx", "1.27.3-1~bookworm", "nginx", "nginx/stable/bookworm")
    matches = judge(grype, DEBIAN, nginx).matches
    assert matches
    assert {match.target.source for match in matches} == {Source.OTHER}


def test_record_is_found_for_each_distribution(grype: Grype) -> None:
    # 뒤의 번호는 쓰이지 않는다.
    records = read_records(grype.search(["CVE-2022-3602", "CVE-2099-99999"]))
    assert {"rhel", "debian", "ubuntu"} <= records["CVE-2022-3602"]
    assert set(records) == {"CVE-2022-3602"}


def test_unknown_distribution_is_error(grype: Grype) -> None:
    system = LinuxInfo("debian", "99", "", "", "Debian 99")
    with pytest.raises(LinuxError):
        judge(grype, system, deb("bash", "1", "bash", ""))
