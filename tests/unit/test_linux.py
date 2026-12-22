"""Linux 패키지 판정 시험.

Grype가 오류 없이 "0건"을 돌려주는 경우에 취약한 패키지가 안전한 것처럼 보이지
않는지 확인한다. Grype 대신 만든 결과를 쓴다.
"""

import json
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from kisa_secmatch.feeds.http import Fetcher
from kisa_secmatch.grype import GrypeError
from kisa_secmatch.inventory import Inventory, LinuxInfo, Package, parse_inventory
from kisa_secmatch.judge.linux import (
    LinuxError,
    Mention,
    missing_records,
    read_records,
    read_report,
    to_findings,
    to_sbom,
)
from kisa_secmatch.judge.linux_packages import Source, Target, select, support_ended
from kisa_secmatch.judge.package_versions import compare_deb, compare_rpm, highest
from kisa_secmatch.models import Finding, Notice, Verdict
from kisa_secmatch.report import Step, group, render
from kisa_secmatch.scan import PackageJudge, Result, Scanner
from kisa_secmatch.store import Store

ROOT = Path(__file__).resolve().parents[2]
UBUNTU = LinuxInfo("ubuntu", "24.04", "6.8.0-51-generic", "x86_64", "Ubuntu 24.04 LTS")
DEBIAN = LinuxInfo("debian", "12", "6.1.0-28-amd64", "x86_64", "Debian 12")
ROCKY = LinuxInfo("rocky", "9.5", "5.14.0-503.14.1.el9_5.x86_64", "x86_64", "Rocky 9.5")
ALMA = LinuxInfo("almalinux", "8.10", "", "x86_64", "AlmaLinux 8.10")
ORACLE = LinuxInfo("ol", "9.5", "", "x86_64", "Oracle Linux Server 9.5")
CENTOS = LinuxInfo("centos", "9", "", "x86_64", "")
STREAM = LinuxInfo("centos", "9", "", "x86_64", "CentOS Stream 9")
TEAM = "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>"
NOBLE = "Ubuntu/noble-security/noble"
CVE = "CVE-2026-2000"


def deb(name: str, version: str = "1.0-1ubuntu1", **values: str) -> Package:
    fields = {
        "architecture": "amd64",
        "source": name,
        "source_version": version,
        "module": "",
        "vendor": TEAM,
        "origin": NOBLE,
        "status": "ii",
        **values,
    }
    return Package("deb", name, version, **fields)


def rpm(name: str, version: str, source: str, **values: str) -> Package:
    fields = {
        "architecture": "x86_64",
        "source": source,
        "source_version": "",
        "module": "",
        "vendor": "Rocky Enterprise Software Foundation",
        "origin": "",
        "status": "",
        **values,
    }
    return Package("rpm", name, version, **fields)


KERNEL = deb("linux-modules-6.8.0-51-generic", "6.8.0-51.52", source="linux")


# 패키지를 받은 곳


@pytest.mark.parametrize(
    ("origin", "vendor", "expected"),
    [
        (NOBLE, TEAM, Source.DISTRO),
        ("Ubuntu/noble/noble", "Someone <a@example.org>", Source.DISTRO),
        ("UbuntuESMApps/noble-apps-security/noble", TEAM, Source.DISTRO),
        (f"Example/stable/noble|{NOBLE}", TEAM, Source.DISTRO),
        # 버전 체계가 달라 배포판의 수정 버전과 비교할 수 없다.
        ("Ubuntu/noble-backports/noble", TEAM, Source.OTHER),
        ("Ubuntu/noble-proposed/noble", TEAM, Source.OTHER),
        ("Ubuntu/plucky/plucky", TEAM, Source.OTHER),
        ("nginx/stable/noble", "NGINX <nginx-packaging@f5.com>", Source.OTHER),
        # PPA는 Debian 담당자의 이름을 그대로 쓰기도 한다.
        ("LP-PPA-example/noble/noble", "A <doko@debian.org>", Source.OTHER),
        ("unlabeled//", TEAM, Source.OTHER),
        ("Ubuntu, rebuilt by Example/noble/noble", TEAM, Source.OTHER),
        # 저장소에서 빠진 오래된 버전
        ("", TEAM, Source.LIKELY),
        ("", "A <a@debian.org>", Source.LIKELY),
        # Debian의 여러 팀은 debian.net의 메일링 리스트를 쓴다.
        ("", "A <pkg-nginx@alioth-lists.debian.net>", Source.LIKELY),
        ("", "A <a@example.org>", Source.OTHER),
        ("", "A <a@evilubuntu.com>", Source.OTHER),
    ],
)
def test_deb_source(origin: str, vendor: str, expected: Source) -> None:
    base = [deb(f"base{number}") for number in range(3)]
    targets, _ = select(UBUNTU, [*base, deb("demo", origin=origin, vendor=vendor)])
    assert targets[-1].source is expected


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        ("Debian/stable-security/bookworm-security", Source.DISTRO),
        ("Debian/stable/bookworm", Source.DISTRO),
        ("Debian Backports/stable-backports/bookworm-backports", Source.OTHER),
        ("Debian/testing/trixie", Source.OTHER),
    ],
)
def test_debian_source(origin: str, expected: Source) -> None:
    base = [deb(f"base{n}", origin="Debian/stable/bookworm") for n in range(3)]
    targets, _ = select(DEBIAN, [*base, deb("demo", origin=origin)])
    assert targets[-1].source is expected


@pytest.mark.parametrize(
    ("system", "base", "vendor", "expected"),
    [
        (ROCKY, ["Rocky"], "Rocky", Source.DISTRO),
        # Rocky 9에는 두 이름이 섞여 있다.
        (
            ROCKY,
            ["Rocky Enterprise Software Foundation"],
            "Rocky",
            Source.DISTRO,
        ),
        (ROCKY, ["Rocky"], "Fedora Project", Source.OTHER),
        (ROCKY, ["Rocky"], "", Source.OTHER),
        (ROCKY, [""], "", Source.OTHER),
        # 이름을 따로 적어 두지 않은 배포판
        (ORACLE, ["Oracle America"], "Oracle America", Source.UNVERIFIED),
        (ORACLE, ["Oracle America"], "Fedora Project", Source.OTHER),
        # AlmaLinux 8은 기본 패키지를 만든 곳이 둘이다.
        (ALMA, ["AlmaLinux", "CloudLinux"], "AlmaLinux", Source.DISTRO),
        (ALMA, ["AlmaLinux", "CloudLinux"], "CloudLinux", Source.DISTRO),
        (ALMA, ["AlmaLinux", "CloudLinux"], "CentOS", Source.OTHER),
        (ALMA, [], "AlmaLinux", Source.OTHER),
        # 이름이 비어 있어 Stream인지 알 수 없어도 비교하지 않는다.
        (CENTOS, ["CentOS"], "CentOS", Source.UNVERIFIED),
        (STREAM, ["CentOS"], "CentOS", Source.UNVERIFIED),
        (STREAM, ["CentOS"], "Fedora Project", Source.OTHER),
    ],
)
def test_rpm_source(
    system: LinuxInfo, base: list[str], vendor: str, expected: Source
) -> None:
    names = ("glibc", "basesystem")
    packages = [
        rpm(name, "0:1-1.el9", f"{name}-1-1.el9.src.rpm", vendor=maker)
        for name, maker in zip(names, base, strict=False)
    ]
    source = "httpd-2.4.57-5.el9.src.rpm"
    packages.append(rpm("httpd", "0:2.4.57-5.el9", source, vendor=vendor))
    targets, _ = select(system, packages)
    assert (targets[-1].name, targets[-1].source) == ("httpd", expected)


# 커널


@pytest.mark.parametrize(
    ("system", "package", "expected"),
    [
        (
            DEBIAN,
            deb(
                "linux-image-6.1.0-28-amd64",
                "6.1.119-1",
                source="linux-signed-amd64",
                source_version="6.1.119+1",
            ),
            ("linux", "6.1.119-1"),
        ),
        (
            UBUNTU,
            deb(
                "linux-image-6.8.0-51-generic",
                "6.8.0-51.52~22.04.1",
                source="linux-signed-hwe-6.8",
            ),
            ("linux-hwe-6.8", "6.8.0-51.52~22.04.1"),
        ),
        (
            LinuxInfo("debian", "12", "6.12.30+deb12-amd64", "", ""),
            deb(
                "linux-image-6.12.30+deb12-amd64",
                "6.12.30-1~deb12u1",
                source="linux-signed-6.12-amd64",
            ),
            ("linux-6.12", "6.12.30-1~deb12u1"),
        ),
        (
            LinuxInfo("ol", "9.5", "5.15.0-300.163.18.el9uek.x86_64", "", ""),
            rpm(
                "kernel-uek-core",
                "0:5.15.0-300.163.18.el9uek",
                "kernel-uek-5.15.0-300.163.18.el9uek.src.rpm",
            ),
            ("kernel-uek", "5.15.0-300.163.18.el9uek"),
        ),
        (
            LinuxInfo("amzn", "2023", "6.12.25-32.101.amzn2023.x86_64", "", ""),
            rpm(
                "kernel6.12",
                "0:6.12.25-32.101.amzn2023",
                "kernel6.12-6.12.25-32.101.amzn2023.src.rpm",
            ),
            ("kernel6.12", "6.12.25-32.101.amzn2023"),
        ),
        (
            LinuxInfo("rocky", "9.5", "5.14.0-503.el9.x86_64+rt", "", ""),
            rpm("kernel-rt-core", "0:5.14.0-503.el9", "kernel-5.14.0-503.el9.src.rpm"),
            ("kernel", "5.14.0-503.el9"),
        ),
        (UBUNTU, KERNEL, ("linux", "6.8.0-51.52")),
        (
            ROCKY,
            rpm(
                "kernel-core",
                "0:5.14.0-503.14.1.el9_5",
                "kernel-5.14.0-503.14.1.el9_5.src.rpm",
            ),
            ("kernel", "5.14.0-503.14.1.el9_5"),
        ),
    ],
)
def test_running_kernel_uses_original_name(
    system: LinuxInfo, package: Package, expected: tuple[str, str]
) -> None:
    targets, kernel = select(system, [package])
    assert [(item.name, item.version) for item in targets] == [expected]
    assert kernel.name == expected[0]


def test_other_kernels_and_tools_are_not_compared() -> None:
    azure = LinuxInfo("ubuntu", "24.04", "6.8.0-1077-azure", "", "")
    body = deb("linux-modules-6.8.0-1077-azure", "6.8.0-1077.83", source="linux-azure")
    packages = [
        body,
        deb("linux-modules-6.8.0-1061-azure", "6.8.0-1061.67", source="linux-azure"),
        deb("linux-azure-tools-6.8.0-1061", "6.8.0-1061.67", source="linux-azure"),
        deb("linux-azure", "6.8.0-1077.83", source="linux-meta-azure"),
        deb("linux-libc-dev", "6.8.0-90.91", source="linux"),
        deb("bpftool", "7.1.0", source="linux"),
        deb("linux-firmware", "2024", source="linux-firmware"),
        deb("linux-base", "4.5", source="linux-base"),
    ]
    targets, kernel = select(azure, packages)
    names = [item.package.name for item in targets]
    assert names == [body.name, "linux-firmware", "linux-base"]
    assert kernel.others == ("6.8.0-1061-azure",)


def test_running_kernel_flavor_is_selected() -> None:
    # RHEL 9 계열은 일반 커널과 실시간 커널의 버전이 같다.
    system = LinuxInfo("rocky", "9.5", "5.14.0-503.el9.x86_64+rt", "", "")
    source = "kernel-5.14.0-503.el9.src.rpm"
    names = ("kernel-core", "kernel-rt-core")
    packages = [rpm(name, "0:5.14.0-503.el9", source) for name in names]
    targets, _ = select(system, packages)
    assert [item.package.name for item in targets] == ["kernel-rt-core"]


def test_kernel_meta_package_is_not_another_kernel() -> None:
    system = LinuxInfo("debian", "12", "6.12.30+deb12-amd64", "", "")
    source = "linux-signed-6.12-amd64"
    packages = [
        deb("linux-image-6.12.30+deb12-amd64", "6.12.30-1~deb12u1", source=source),
        deb("linux-image-6.12-amd64", "6.12.30-1~deb12u1", source=source),
    ]
    targets, kernel = select(system, packages)
    assert len(targets) == 1
    assert kernel.others == ()


def test_missing_kernel_package_is_reported() -> None:
    _, kernel = select(UBUNTU, [deb("bash")])
    assert not kernel.name


# Grype 결과


class FakeGrype:
    """넘겨받은 목록에서 ``affected``에 있는 패키지를 취약하다고 돌려준다."""

    def __init__(self, **affected: Any) -> None:
        # {원본 이름: (CVE, 수정 버전 또는 ""), 이보다 낮은 버전만 취약}
        self.affected = affected
        self.probe = True
        self.kernel = True
        self.change: Callable[[dict[str, Any]], Any] = lambda document: document
        self.alerts: list[Any] = []
        self.packages: list[dict[str, Any]] = []
        # 취약점의 기록이 있는 자료와 조회한 취약점
        self.records = {"ubuntu", "debian", "rhel"}
        self.asked: list[str] = []

    def __call__(self, body: bytes, cves: Sequence[str]) -> tuple[bytes, bytes]:
        self.asked = list(cves)
        records = [{"id": cve, "provider": p} for cve in cves for p in self.records]
        self.packages = json.loads(body)["artifacts"]
        matches = []
        for item in self.packages:
            metadata = item["metadata"]
            source = metadata.get("source") or metadata["sourceRpm"].rsplit("-", 2)[0]
            compare = compare_deb if item["type"] == "deb" else compare_rpm
            probe = item["id"] == "kisa-secmatch-probe"
            kernel = source in ("linux", "kernel") and ":" in item["id"]
            if (probe and self.probe) or (kernel and self.kernel):
                matches.append(match(item["id"], "CVE-2000-0001", "1"))
            if probe:
                continue
            cve, fixed = self.affected.get(source, ("", ""))
            if cve and (not fixed or compare(item["version"], fixed) < 0):
                matches.append(match(item["id"], cve, fixed))
        document = {
            "matches": matches,
            "alertsByPackage": self.alerts,
            "descriptor": {"db": {"status": {"built": "2026-12-16T00:00:00Z"}}},
        }
        result = json.dumps(self.change(document)).encode()
        return result, json.dumps(records).encode()


def match(key: str, cve: str, fixed: str, related: str = "") -> dict[str, Any]:
    fix = {"versions": [fixed] if fixed else [], "state": "fixed" if fixed else "x"}
    return {
        "artifact": {"id": key},
        "vulnerability": {
            "id": cve,
            "dataSource": f"https://example.org/{cve}",
            "fix": fix,
            "cvss": [],
        },
        "relatedVulnerabilities": [
            {"id": related or cve, "cvss": [{"metrics": {"baseScore": 7.5}}]}
        ],
        "matchDetails": [{"fix": {"suggestedVersion": fixed}} if fixed else {}],
    }


def site(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path.endswith("/list.do"):
        first = request.url.params["pageIndex"] == "1"
        number, day = ("7", "2026-12-10") if first else ("6", "2020-01-01")
        row = f'<td>1</td><td><a href="?nttId={number}">공지</a></td><td>{day}</td>'
        return httpx.Response(200, text=f"<table><tr>{row}</tr></table>")
    if path.endswith("/view.do"):
        body = f'<div class="content_html"><p>{CVE}</p></div>'
        return httpx.Response(200, text=f'<input name="nttId" value="7">{body}')
    if path.endswith("/rss/security/info"):
        item = (
            "<item><title>글</title><link>https://example.org/1</link>"
            "<pubDate>Thu, 01 Oct 2026 04:50:48 GMT</pubDate></item>"
        )
        return httpx.Response(200, text=f"<rss><channel>{item}</channel></rss>")
    found = [{"cveID": f"CVE-2000-{n:04}"} for n in range(1000)]
    return httpx.Response(200, json={"vulnerabilities": found})


def scan(
    tmp_path: Path,
    grype: PackageJudge | None,
    *packages: Package,
    system: LinuxInfo = UBUNTU,
    answer: Callable[[httpx.Request], httpx.Response] = site,
) -> Result:
    inventory = Inventory(
        "server", "2026-12-16T00:00:00Z", system, (), packages, frozenset(), ()
    )
    store = Store(tmp_path / "feeds.db")
    transport = httpx.MockTransport(answer)
    with Fetcher(store, delay=0, transport=transport) as fetcher:
        scanner = Scanner(fetcher, lambda _: None, grype)
        result = scanner.run(inventory, today=date(2026, 12, 16), days=30)
    store.close()
    return result


def verdicts(result: Result) -> list[tuple[str, Verdict, str]]:
    return [(f.product, f.verdict, f.fix) for f in result.findings]


def test_affected_package_shows_fix(tmp_path: Path) -> None:
    grype = FakeGrype(openssl=(CVE, "3.0.13-0ubuntu3.10"))
    old = deb("libssl3t64", "3.0.13-0ubuntu3.4", source="openssl")
    tool = deb("openssl", "3.0.13-0ubuntu3.4")
    result = scan(tmp_path, grype, old, tool, KERNEL)
    assert verdicts(result) == [("openssl", Verdict.AFFECTED, "3.0.13-0ubuntu3.10")]
    finding = result.findings[0]
    assert finding.notices and finding.cvss == 7.5
    page = render(result, datetime.now(UTC))
    assert "3.0.13-0ubuntu3.10 이상" in page
    assert "apt upgrade" not in page


def test_patched_package_has_no_finding(tmp_path: Path) -> None:
    grype = FakeGrype(openssl=(CVE, "3.0.13-0ubuntu3.10"))
    package = deb("libssl3t64", "3.0.13-0ubuntu3.10", source="openssl")
    result = scan(tmp_path, grype, package, KERNEL)
    assert not result.findings
    assert not result.coverage.errors


def test_rpm_subpackages_are_shown_as_source(tmp_path: Path) -> None:
    # perl-Errno의 버전은 1.30이지만 취약점 자료는 원본 perl 5.32.1로 비교한다.
    source = "perl-5.32.1-480.el9.src.rpm"
    packages = [
        rpm("perl-Errno", "0:1.30-480.el9", source),
        rpm("perl-libs", "4:5.32.1-480.el9", source),
        rpm(
            "kernel-core",
            "0:5.14.0-503.14.1.el9_5",
            "kernel-5.14.0-503.14.1.el9_5.src.rpm",
        ),
    ]
    grype = FakeGrype(perl=(CVE, "4:5.32.1-481.el9"))
    result = scan(tmp_path, grype, *packages, system=ROCKY)
    assert [(f.product, f.installed) for f in result.findings] == [
        ("perl", "5.32.1-480.el9")
    ]
    sent = {item["name"]: item["metadata"] for item in grype.packages}
    assert sent["perl-Errno"]["sourceRpm"] == source
    assert sent["perl-Errno"]["version"] == "1.30"


def test_declined_fix_is_explained(tmp_path: Path) -> None:
    def change(document: dict[str, Any]) -> dict[str, Any]:
        item = match("0", CVE, "")
        item["vulnerability"]["fix"]["state"] = "wont-fix"
        document["matches"].append(item)
        return document

    grype = FakeGrype()
    grype.change = change
    result = scan(tmp_path, grype, deb("bash"), KERNEL)
    assert result.findings[0].reason == "배포판이 고치지 않기로 함"


def test_unfixed_package_is_affected(tmp_path: Path) -> None:
    result = scan(tmp_path, FakeGrype(bash=(CVE, "")), deb("bash"), KERNEL)
    assert verdicts(result) == [("bash", Verdict.AFFECTED, "")]
    page = render(result, datetime.now(UTC))
    assert "0개 제품에 업데이트가 필요합니다" in page
    assert "수정 버전이 아직 없음" in page


@pytest.mark.parametrize("version", ["1.27.3-1~noble", "0.9-1~noble"])
def test_external_package_needs_check(tmp_path: Path, version: str) -> None:
    # 외부 저장소의 nginx는 버전이 더 높아 Grype가 0건으로 돌려준다.
    grype = FakeGrype(nginx=(CVE, "1.24.0-2ubuntu7.5"))
    nginx = deb("nginx", version, origin="nginx/stable/noble", vendor="N <n@f5.com>")
    result = scan(tmp_path, grype, nginx, KERNEL)
    assert verdicts(result) == [("nginx", Verdict.CHECK, "")]
    assert result.coverage.unmapped == [f"nginx {version}"]


@pytest.mark.parametrize(
    ("version", "expected"),
    [("1.0-1ubuntu1", Verdict.AFFECTED), ("1.0-1ubuntu9", Verdict.CHECK)],
)
def test_version_missing_from_repository(
    tmp_path: Path, version: str, expected: Verdict
) -> None:
    grype = FakeGrype(bash=(CVE, "1.0-1ubuntu5"))
    result = scan(tmp_path, grype, deb("bash", version, origin=""), KERNEL)
    assert [finding.verdict for finding in result.findings] == [expected]


def test_other_vulnerabilities_are_only_counted(tmp_path: Path) -> None:
    grype = FakeGrype(bash=("CVE-2026-3000", "2.0"), curl=("CVE-2026-3001", ""))
    result = scan(tmp_path, grype, deb("bash"), deb("curl"), KERNEL)
    assert not result.findings
    assert (result.coverage.other, result.coverage.other_fixable) == (2, 1)


def test_distribution_without_data_is_not_safe(tmp_path: Path) -> None:
    grype = FakeGrype()
    grype.probe = False
    result = scan(tmp_path, grype, deb("bash"), KERNEL)
    assert [finding.verdict for finding in result.findings] == [Verdict.CHECK]
    assert result.coverage.errors


@pytest.mark.parametrize(
    "change",
    [
        lambda document: {**document, "matches": None},
        lambda document: {**document, "descriptor": {}},
        lambda document: {"matches": [{"artifact": {"id": "99"}}]},
        lambda document: [],
    ],
)
def test_changed_result_format_is_not_safe(
    tmp_path: Path, change: Callable[[dict[str, Any]], Any]
) -> None:
    grype = FakeGrype()
    grype.change = change
    result = scan(tmp_path, grype, deb("bash"), KERNEL)
    assert [finding.verdict for finding in result.findings] == [Verdict.CHECK]
    assert result.coverage.errors


def test_failed_grype_is_not_safe(tmp_path: Path) -> None:
    def fail(body: bytes, cves: Sequence[str]) -> tuple[bytes, bytes]:
        raise GrypeError("실패")

    for grype in (fail, None):
        result = scan(tmp_path, grype, deb("bash"), KERNEL)
        assert [finding.verdict for finding in result.findings] == [Verdict.CHECK]


def test_missing_notices_are_not_safe(tmp_path: Path) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        down = request.url.path.endswith("/list.do")
        return httpx.Response(503) if down else site(request)

    grype = FakeGrype(bash=(CVE, "2.0"))
    result = scan(tmp_path, grype, deb("bash"), KERNEL, answer=answer)
    assert [finding.verdict for finding in result.findings] == [Verdict.CHECK]


def test_unknown_running_kernel_needs_check(tmp_path: Path) -> None:
    result = scan(tmp_path, FakeGrype(), deb("bash"))
    assert "패키지를 찾지 못함" in result.findings[0].reason


def test_kernel_without_data_needs_check(tmp_path: Path) -> None:
    # 배포판 자료는 있지만 FIPS 커널처럼 이 종류의 커널만 없는 경우
    grype = FakeGrype()
    grype.kernel = False
    result = scan(tmp_path, grype, deb("bash"), KERNEL)
    assert [f.verdict for f in result.findings] == [Verdict.CHECK]
    assert "자료가 없음" in result.findings[0].reason


@pytest.mark.parametrize(
    ("name", "product", "expected"),
    [
        ("postgresql-17", "PostgreSQL", True),
        ("nginx", "NGINX Open Source", True),
        ("apache2", "Apache HTTP Server", True),
        ("php8.3", "PHP 8.3", True),
        ("docker-ce", "Docker Engine", True),
        ("nodejs", "Node.js", True),
        ("nodejs20", "Node.js", True),
        ("php74-php", "PHP", True),
        ("rh-php73-php", "PHP 8.2", True),
        ("rh-postgresql13-postgresql", "PostgreSQL", True),
        ("httpd24-httpd", "Apache HTTP Server", True),
        ("nginx-plus", "NGINX Plus", True),
        ("kernel-lt", "Linux Kernel", True),
        ("java-17-amazon-corretto", "Java SE", True),
        ("mysql-community", "MySQL Server", True),
        ("MariaDB-server", "MariaDB", True),
        # 빌드에 쓰는 파일이며 커널이나 Java가 아니다.
        ("kernel-srpm-macros", "Linux Kernel", False),
        ("java-atk-wrapper", "Java SE", False),
        ("nodejs", "Node.js Driver", False),
        ("nodejs-packaging", "Node.js", False),
        ("python3-redis", "Redis", False),
        ("file", "Ninja Forms - File Uploads", False),
        ("nginx", "다른 제품", False),
        ("git", "GitLab CE/EE", False),
    ],
)
def test_external_package_is_linked_to_notice_by_name(
    tmp_path: Path, name: str, product: str, expected: bool
) -> None:
    package = deb(name, "8.0-1~pgdg", origin="Other/stable/noble", vendor="A <a@b.c>")
    answer = notice_site(product)
    result = scan(tmp_path, FakeGrype(), package, KERNEL, answer=answer)
    assert [f.verdict for f in result.findings] == [Verdict.CHECK] * expected
    assert "버전을 비교하지 못함" in render(result, datetime.now(UTC))


def notice_site(product: str) -> Callable[[httpx.Request], httpx.Response]:
    def answer(request: httpx.Request) -> httpx.Response:
        if not request.url.path.endswith("/view.do"):
            return site(request)
        names = ("취약점", "제품명", "영향받는 버전", "해결 버전")
        head = "".join(f"<th>{name}</th>" for name in names)
        row = f"<td>{CVE}</td><td>{product}</td><td>9.0 미만</td><td>9.0</td>"
        rows = f"<table><tr>{head}</tr><tr>{row}</tr></table>"
        body = f'<div class="content_html">{rows}</div>'
        return httpx.Response(200, text=f'<input name="nttId" value="7">{body}')

    return answer


def test_external_package_found_by_grype_is_not_repeated(tmp_path: Path) -> None:
    grype = FakeGrype(nginx=(CVE, "9.0"))
    nginx = deb("nginx", "8.0", origin="nginx/stable/noble", vendor="N <n@f5.com>")
    result = scan(tmp_path, grype, nginx, KERNEL, answer=notice_site("nginx"))
    assert [(f.product, f.cve) for f in result.findings] == [("nginx", CVE)]


def test_external_package_with_other_data_is_linked_to_notice(tmp_path: Path) -> None:
    # 자료에 이 이름의 예전 취약점만 있으면 새 공지를 놓치지 않게 한다.
    grype = FakeGrype(nginx=("CVE-2020-0001", "9.0"))
    nginx = deb("nginx", "8.0", origin="nginx/stable/noble", vendor="N <n@f5.com>")
    result = scan(tmp_path, grype, nginx, KERNEL, answer=notice_site("nginx"))
    assert verdicts(result) == [("nginx", Verdict.CHECK, "")]


def test_external_copy_of_same_version_is_judged_separately(tmp_path: Path) -> None:
    # 배포판의 패키지가 안전해도 버전이 같은 외부 패키지는 확인해야 한다.
    source = "nodejs-22.1-1.el9.src.rpm"
    packages = [rpm("nodejs", "0:22.1-1.el9", source, vendor=v) for v in ("Rocky", "")]
    grype = FakeGrype(nodejs=(CVE, "22.1-1.el9"))
    result = scan(tmp_path, grype, *packages, system=ROCKY)
    found = [item for item in verdicts(result) if item[0] == "nodejs"]
    assert found == [("nodejs", Verdict.CHECK, "")]


def test_compared_version_is_used_before_lowest(tmp_path: Path) -> None:
    def change(document: dict[str, Any]) -> dict[str, Any]:
        document["matches"].reverse()
        return document

    grype = FakeGrype(bash=(CVE, "2.0"))
    grype.change = change
    result = scan(tmp_path, grype, deb("bash", origin=""), KERNEL)
    assert [f.verdict for f in result.findings] == [Verdict.AFFECTED]


def test_version_of_unfinished_fix_is_not_shown(tmp_path: Path) -> None:
    def change(document: dict[str, Any]) -> dict[str, Any]:
        item = match("0", CVE, "2.0")
        item["vulnerability"]["fix"]["state"] = "not-fixed"
        document["matches"].append(item)
        return document

    grype = FakeGrype()
    grype.change = change
    result = scan(tmp_path, grype, deb("bash"), KERNEL)
    assert verdicts(result) == [("bash", Verdict.AFFECTED, "")]


def test_partly_fixed_package_is_labeled() -> None:
    fixed, waiting = (
        Finding("a", "1.0", CVE, Verdict.AFFECTED, "", (), fix=fix, packaging="deb")
        for fix in ("1.1", "")
    )
    assert group([fixed, waiting], Verdict.AFFECTED)[0].steps == [
        Step("일부 해결", "1.1", 1)
    ]


def test_unknown_maintainer_shows_possible_fix(tmp_path: Path) -> None:
    # dnsmasq처럼 담당자가 개인 주소인 배포판 패키지
    grype = FakeGrype(dnsmasq=(CVE, "2.90-2ubuntu0.1"))
    package = deb("dnsmasq", "2.90-2build2", origin="", vendor="S <s@example.org>")
    result = scan(tmp_path, grype, package, KERNEL)
    assert [f.verdict for f in result.findings] == [Verdict.CHECK]
    assert "2.90-2ubuntu0.1 이상" in result.findings[0].reason


def test_external_packages_are_not_counted_as_upgradable(tmp_path: Path) -> None:
    grype = FakeGrype(nginx=("CVE-2026-3000", "2.0"))
    nginx = deb("nginx", "1.0", origin="nginx/stable/noble", vendor="N <n@f5.com>")
    assert scan(tmp_path, grype, nginx, KERNEL).coverage.other == 0


@pytest.mark.parametrize(
    ("origin", "expected"),
    [("UbuntuESM/jammy-infra-security/noble", True), (NOBLE, False)],
)
def test_extended_support_is_passed(
    tmp_path: Path, origin: str, expected: bool
) -> None:
    sent: list[dict[str, Any]] = []

    def grype(body: bytes, cves: Sequence[str]) -> tuple[bytes, bytes]:
        sent.append(json.loads(body)["distro"])
        return FakeGrype()(body, cves)

    scan(tmp_path, grype, deb("bash", origin=origin), KERNEL)
    assert sent[0]["extendedSupport"] is expected


def test_ended_distribution_is_reported(tmp_path: Path) -> None:
    grype = FakeGrype()
    grype.alerts = [{"alerts": [{"type": "distro-eol"}]}]
    assert scan(tmp_path, grype, deb("bash"), KERNEL).coverage.errors


CENTOS7 = LinuxInfo("centos", "7", "", "x86_64", "CentOS Linux 7 (Core)")


@pytest.mark.parametrize(
    ("system", "today", "expected"),
    [
        (CENTOS7, date(2024, 6, 30), None),
        (CENTOS7, date(2024, 7, 1), date(2024, 6, 30)),
        (
            LinuxInfo("centos", "7.9", "", "x86_64", ""),
            date(2026, 1, 1),
            date(2024, 6, 30),
        ),
        (
            LinuxInfo("centos", "8", "", "x86_64", ""),
            date(2026, 1, 1),
            date(2024, 5, 31),
        ),
        # CentOS Stream 9는 2027-05-31까지다.
        (STREAM, date(2026, 12, 16), None),
        (STREAM, date(2027, 6, 1), date(2027, 5, 31)),
        # Grype가 알려 주는 배포판과 모르는 배포판은 여기서 판단하지 않는다.
        (UBUNTU, date(2040, 1, 1), None),
        (ROCKY, date(2040, 1, 1), None),
        (LinuxInfo("rhel", "7", "", "x86_64", ""), date(2026, 1, 1), None),
    ],
)
def test_support_end_of_distributions_grype_does_not_report(
    system: LinuxInfo, today: date, expected: date | None
) -> None:
    assert support_ended(system, today) == expected


def test_ended_centos_is_reported_without_grype_alert(tmp_path: Path) -> None:
    """Grype는 CentOS의 지원 종료를 알려 주지 않는다."""
    package = rpm("bash", "0:4.2.46-35.el7_9", "bash-4.2.46-35.el7_9.src.rpm")
    errors = scan(tmp_path, FakeGrype(), package, system=CENTOS7).coverage.errors
    assert [error for error in errors if "지원이 끝난 배포판" in error] == [
        "지원이 끝난 배포판입니다(2024-06-30에 무료 보안 업데이트 종료). 새 취약점의 "
        "수정이 나오지 않으므로 지원 중인 버전으로 옮기세요."
    ]
    # 지원 중인 CentOS Stream 9에는 나오지 않는다.
    stream = scan(tmp_path, FakeGrype(), package, system=STREAM).coverage.errors
    assert not any("지원이 끝난 배포판" in error for error in stream)


def test_ended_centos_is_reported_once_and_when_grype_fails(tmp_path: Path) -> None:
    package = rpm("bash", "0:4.2.46-35.el7_9", "bash-4.2.46-35.el7_9.src.rpm")
    grype = FakeGrype()
    grype.alerts = [{"alerts": [{"type": "distro-eol"}]}]
    errors = scan(tmp_path, grype, package, system=CENTOS7).coverage.errors
    assert sum("지원이 끝난 배포판" in error for error in errors) == 1
    failed = scan(tmp_path, None, package, system=CENTOS7).coverage.errors
    assert sum("지원이 끝난 배포판" in error for error in failed) == 1


def test_server_without_package_lists_is_reported(tmp_path: Path) -> None:
    packages = [deb("bash", origin=""), KERNEL_WITHOUT_ORIGIN]
    result = scan(tmp_path, FakeGrype(), *packages)
    assert any("apt update" in error for error in result.coverage.errors)


KERNEL_WITHOUT_ORIGIN = deb(KERNEL.name, KERNEL.version, source="linux", origin="")


def test_advisory_number_uses_related_cve(tmp_path: Path) -> None:
    def change(document: dict[str, Any]) -> dict[str, Any]:
        document["matches"].append(match("0", "ELSA-2026-1", "2.0", related=CVE))
        return document

    grype = FakeGrype()
    grype.change = change
    result = scan(tmp_path, grype, deb("bash"), KERNEL)
    assert [finding.cve for finding in result.findings] == [CVE]


def test_module_and_epoch_are_passed() -> None:
    text = (ROOT / "shared/examples/rocky.tsv").read_text(encoding="utf-8")
    inventory = parse_inventory(text)
    targets, kernel = select(ROCKY, inventory.packages)
    body = json.loads(to_sbom(ROCKY, targets, kernel))
    sent = {item["id"]: item["metadata"] for item in body["artifacts"]}
    openssl, nodejs = sent["0"], sent["1"]
    assert openssl["epoch"] == 1
    assert openssl["sourceRpm"] == "openssl-3.2.2-6.el9_5.src.rpm"
    assert nodejs["modularityLabel"].startswith("nodejs:20:")
    # 빈 문자열은 "모듈이 아님", None은 "모든 모듈"이라는 뜻이다.
    assert sent["kisa-secmatch-probe"]["modularityLabel"] is None
    assert sent["0:1:0"]["modularityLabel"] == ""
    assert sent["1:1:0"]["modularityLabel"] == nodejs["modularityLabel"]
    assert sent["1:2:1"]["modularityLabel"] is None


# 지원이 끝난 모듈. Red Hat 자료에는 지원 중인 모듈만 있다.

OLD, NEW, NEWER = "CVE-2024-0001", "CVE-2026-0001", "CVE-2026-0002"


def notice(day: str, *cves: str) -> Notice:
    return Notice(day, "공지", "https://example.org", day, cves)


def judge_module(
    label: str, data: dict[str, dict[str, str]], *notices: Notice, **values: Any
) -> list[tuple[str, Verdict]]:
    """``data``는 {모듈: {CVE: 수정 버전}}이다. 자료처럼 다른 모듈은 무시한다."""
    version = "8.0.30-1.el8"
    package = rpm("php-fpm", f"0:{version}", f"php-{version}.src.rpm", module=label)
    system = values.get("system", ROCKY)
    base = rpm("glibc", "0:1-1", "glibc-1-1.src.rpm", vendor=package.vendor)
    extra = [values["extra"]] if "extra" in values else []
    targets, kernel = select(system, [base, *extra, package])
    matches = [match("kisa-secmatch-probe", "CVE-2000-0001", "1")]
    for item in json.loads(to_sbom(system, targets, kernel))["artifacts"]:
        metadata = item["metadata"]
        if not metadata["sourceRpm"].startswith("php-"):
            continue
        asked = metadata["modularityLabel"]
        for module, fixes in data.items():
            if asked is not None and ":".join(asked.split(":")[:2]) != module:
                continue
            for cve, fixed in fixes.items():
                if not fixed or compare_rpm(item["version"], fixed) < 0:
                    matches.append(match(item["id"], cve, fixed))
    status = {"db": {"status": {"built": ""}}}
    body = json.dumps({"matches": matches, "descriptor": status}).encode()
    known: dict[str, list[Notice]] = {}
    for item in notices:
        for cve in item.cves:
            known.setdefault(cve, []).append(item)
    found = to_findings(read_report(body, targets).matches, known, set())
    return sorted((finding.cve, finding.verdict) for finding in found)


@pytest.mark.parametrize("label", ["php:8.0:8080:abc", ""])
def test_module_without_data_needs_check(label: str) -> None:
    data = {"php:8.2": {NEW: "8.2.30-1.el8"}}
    found = judge_module(label, data, notice("2026-11-01", NEW))
    assert found == [(NEW, Verdict.CHECK)]


def test_supported_module_is_compared_by_version() -> None:
    data = {
        "php:8.0": {NEW: "8.0.30-2.el8", NEWER: "8.0.30-1.el8"},
        "php:8.2": {NEW: "8.2.30-1.el8", NEWER: "8.2.30-1.el8"},
    }
    found = judge_module("php:8.0:1:a", data, notice("2026-11-01", NEW, NEWER))
    assert found == [(NEW, Verdict.AFFECTED)]


@pytest.mark.parametrize(
    ("listed", "days", "expected"),
    [
        # 같은 공지나 더 새 공지의 취약점이 자료에 있으면 지원 중이다.
        (NEWER, ("2026-11-01", "2026-11-01"), False),
        (NEWER, ("2026-11-01", "2026-12-01"), False),
        # 자료가 끊긴 뒤에 나온 취약점
        (NEWER, ("2026-12-01", "2026-11-01"), True),
        # 새 공지에 오래된 취약점이 함께 실린 경우
        (OLD, ("2026-11-01", "2026-11-01"), True),
    ],
)
def test_module_support_is_judged_by_recent_data(
    listed: str, days: tuple[str, str], expected: bool
) -> None:
    data = {
        "php:8.0": {listed: "8.0.30-1.el8"},
        "php:8.2": {listed: "8.2.30-1.el8", NEW: "8.2.30-1.el8"},
    }
    notices = notice(days[0], NEW), notice(days[1], listed)
    found = judge_module("php:8.0:1:a", data, *notices)
    assert found == [(NEW, Verdict.CHECK)] * expected


def test_first_notice_decides_age() -> None:
    # 예전 취약점을 새 공지에서 다시 언급해도 자료가 새로 나온 것은 아니다.
    data = {
        "php:8.0": {NEWER: "8.0.30-1.el8"},
        "php:8.2": {NEW: "8.2.30-1.el8"},
    }
    days = notice("2026-10-01", NEWER), notice("2026-11-01", NEW, NEWER)
    assert judge_module("php:8.0:1:a", data, *days) == [(NEW, Verdict.CHECK)]


def test_same_version_of_other_module_is_judged_separately() -> None:
    # 기본 php와 php:8.1 모듈의 버전이 우연히 같아도 한쪽의 결과로 덮지 않는다.
    data = {"": {NEW: "8.0.30-1.el8"}, "php:8.2": {NEW: "8.2.30-1.el8"}}
    extra = rpm("php-cli", "0:8.0.30-1.el8", "php-8.0.30-1.el8.src.rpm")
    found = judge_module("php:8.1:1:a", data, notice("2026-11-01", NEW), extra=extra)
    assert found == [(NEW, Verdict.CHECK)]


@pytest.mark.parametrize("system", [CENTOS, STREAM, ORACLE])
def test_unverified_distribution_is_never_compared_by_version(
    system: LinuxInfo,
) -> None:
    # 고치지 않은 Stream 패키지가 RHEL의 수정 버전보다 높은 번호일 수 있다.
    data = {"": {NEW: "8.0.30-1.el8", NEWER: "8.0.30-2.el8"}}
    cves = notice("2026-11-01", NEW, NEWER)
    found = judge_module("", data, cves, system=system)
    assert found == [(NEW, Verdict.CHECK), (NEWER, Verdict.CHECK)]


def test_unverified_distribution_is_explained(tmp_path: Path) -> None:
    base = rpm("glibc", "0:1-1", "glibc-1-1.src.rpm", vendor="CentOS")
    result = scan(tmp_path, FakeGrype(), base, system=STREAM)
    assert result.coverage.unmapped == ["glibc 0:1-1"]
    assert ["비교하지 않는 배포판" in text for text in result.coverage.errors] == [True]


def test_almalinux_modules_are_not_compared() -> None:
    # 모듈의 빌드 번호가 Red Hat보다 작아 최신 버전도 취약한 것으로 나온다.
    data = {"php:8.0": {NEW: "8.0.30-2.el8"}}
    days = notice("2026-11-01", NEW)
    assert judge_module("php:8.0:1:a", data, days, system=ALMA) == [
        (NEW, Verdict.CHECK)
    ]
    data = {"": {NEW: "8.0.30-2.el8"}}
    assert judge_module("", data, days, system=ALMA) == [(NEW, Verdict.AFFECTED)]


def test_almalinux_with_modules_has_no_distribution_error(tmp_path: Path) -> None:
    packages = [
        rpm("glibc", "0:1-1", "glibc-1-1.src.rpm", vendor="AlmaLinux"),
        rpm("php", "0:8-1", "php-8-1.src.rpm", vendor="AlmaLinux", module="php:8.2:1"),
    ]
    result = scan(tmp_path, FakeGrype(), *packages, system=ALMA)
    assert not result.coverage.errors
    assert result.coverage.unmapped == ["php 0:8-1"]


# 이름에 버전이 든 패키지


def judge_names(name: str, data: dict[str, dict[str, str]], *notices: Notice) -> Any:
    """``data``는 {원본 이름: {CVE: 수정 버전}}이다."""
    kind = deb if "~" in name else rpm
    name = name.removesuffix("~")
    version = "1.0-1"
    if kind is rpm:
        packages = [rpm(name, f"0:{version}", f"{name}-{version}.src.rpm")]
    else:
        packages = [deb("bash"), deb(name, version, origin="")]
    system = ROCKY if kind is rpm else UBUNTU
    targets, kernel = select(system, packages)
    matches = [match("kisa-secmatch-probe", "CVE-2000-0001", "1")]
    body = json.loads(to_sbom(system, targets, kernel))
    identifiers = [item["id"] for item in body["artifacts"]]
    # Grype는 ID가 같은 항목을 하나만 남긴다.
    assert len(set(identifiers)) == len(identifiers)
    for item in body["artifacts"]:
        for cve, fixed in data.get(item["name"], {}).items():
            if compare_rpm(item["version"], fixed) < 0:
                matches.append(match(item["id"], cve, fixed))
    status = {"db": {"status": {"built": ""}}}
    text = json.dumps({"matches": matches, "descriptor": status}).encode()
    known = {cve: [item] for item in notices for cve in item.cves}
    found = to_findings(read_report(text, targets).matches, known, set())
    return [(finding.product, finding.cve, finding.verdict) for finding in found]


@pytest.mark.parametrize(
    ("name", "next_name"),
    [
        ("java-11-openjdk", "java-17-openjdk"),
        ("dotnet6.0", "dotnet10.0"),
        ("nodejs20", "nodejs22"),
        ("php7.4", "php8.2"),
        ("python3.6", "python3.12"),
        # 배포판을 올린 뒤 남은 deb 패키지
        ("postgresql-13~", "postgresql-15"),
    ],
)
def test_ended_numbered_package_needs_check(name: str, next_name: str) -> None:
    data = {name.removesuffix("~"): {OLD: "1.0-1"}, next_name: {NEW: "2.0-1"}}
    found = judge_names(name, data, notice("2026-11-01", NEW, OLD))
    expected = [(name.removesuffix("~"), NEW, Verdict.CHECK)]
    assert [item for item in found if item[1] == NEW] == expected


def test_unverified_distribution_asks_next_version() -> None:
    vendor = "Oracle America"
    packages = [
        rpm(name, "0:1-1", f"{name}-1-1.src.rpm", vendor=vendor)
        for name in ("glibc", "dotnet6.0")
    ]
    targets, kernel = select(ORACLE, packages)
    items = json.loads(to_sbom(ORACLE, targets, kernel))["artifacts"]
    assert "dotnet10.0" in {item["name"] for item in items}


def test_supported_numbered_package_ignores_next_version() -> None:
    data = {"java-17-openjdk": {NEW: "1.0-1"}, "java-21-openjdk": {NEWER: "2.0-1"}}
    assert not judge_names("java-17-openjdk", data, notice("2026-11-01", NEW, NEWER))


def test_name_with_several_numbers_has_no_next_version() -> None:
    # java-1.8.0-openjdk의 다음 이름은 규칙으로 만들 수 없다.
    data = {"java-1.9.0-openjdk": {NEW: "2.0-1"}, "java-2.8.0-openjdk": {NEW: "2.0-1"}}
    assert not judge_names("java-1.8.0-openjdk", data, notice("2026-11-01", NEW))


# 자료에 없는 패키지와 취약점


def test_leftover_package_is_linked_to_notice_by_name(tmp_path: Path) -> None:
    # Debian 11에서 12로 올리면 php7.4가 남는다. Debian 12의 자료에는 이 이름이 없다.
    old = deb("php7.4-fpm", "7.4.33-1", source="php7.4", origin="")
    answer = notice_site("PHP 8.2")
    result = scan(tmp_path, FakeGrype(), old, KERNEL, answer=answer)
    assert verdicts(result) == [("php7.4", Verdict.CHECK, "")]
    assert "이름이 같은 제품의 공지" in result.findings[0].reason
    # 이유가 하나면 접힌 표를 열지 않아도 보인다.
    assert f"<p>{result.findings[0].reason}</p>" in render(result, datetime.now(UTC))


def test_distribution_package_with_data_is_not_linked_by_name(tmp_path: Path) -> None:
    answer = notice_site("PHP 8.2")
    grype = FakeGrype(**{"php8.2": ("CVE-2020-0001", "8.2.1")})
    for origin in (NOBLE, ""):
        package = deb("php8.2-fpm", "8.2.5-1", source="php8.2", origin=origin)
        assert not scan(tmp_path, grype, package, KERNEL, answer=answer).findings


@pytest.mark.parametrize(
    ("system", "packages", "product", "name"),
    [
        (UBUNTU, [KERNEL], "Linux Kernel", "linux"),
        (
            LinuxInfo("ubuntu", "22.04", "6.8.0-51-generic", "x86_64", "Ubuntu"),
            [deb(KERNEL.name, KERNEL.version, source="linux-hwe-6.8")],
            "Linux Kernel",
            "linux-hwe-6.8",
        ),
        (UBUNTU, [KERNEL, deb("php8.3-fpm", source="php8.3")], "PHP", "php8.3"),
        (
            ROCKY,
            [rpm("httpd-core", "0:2.4-9", "httpd-2.4-9.src.rpm")],
            "Apache HTTP Server",
            "httpd",
        ),
    ],
)
def test_cve_without_record_needs_check(
    tmp_path: Path, system: LinuxInfo, packages: list[Package], product: str, name: str
) -> None:
    # 자료에서 빠진 취약점도 Grype의 결과에는 영향이 없는 것처럼 나오지 않는다.
    answer = notice_site(product)
    grype = FakeGrype(httpd=("CVE-2020-0001", "2.4-9"))
    result = scan(tmp_path, grype, *packages, system=system, answer=answer)
    assert name not in {finding.product for finding in result.findings}
    assert grype.asked == [CVE]
    grype.records = {"nvd", "suse"}
    result = scan(tmp_path, grype, *packages, system=system, answer=answer)
    found = [item for item in result.findings if item.product == name]
    assert [(item.cve, item.verdict) for item in found] == [(CVE, Verdict.CHECK)]
    assert found[0].notices and "기록이 없음" in found[0].reason


@pytest.mark.parametrize(
    ("system", "provider"),
    [(UBUNTU, "ubuntu"), (DEBIAN, "debian"), (ROCKY, "rhel"), (ALMA, "rhel")],
)
def test_record_of_own_distribution_is_used(system: LinuxInfo, provider: str) -> None:
    target = Target(deb("php8.3"), Source.DISTRO, "php8.3", "1")
    mentions, notices = [Mention(target, NEW)], {NEW: [notice("2026-11-01", NEW)]}
    for name in ("ubuntu", "debian", "rhel", "nvd"):
        found = missing_records(system, mentions, {NEW: {name}}, notices, {NEW})
        assert [item.exploited for item in found] == [True] * (name != provider)


def test_external_package_is_not_searched_for_record(tmp_path: Path) -> None:
    grype = FakeGrype()
    nginx = deb("nginx", "8.0", origin="nginx/stable/noble", vendor="N <n@f5.com>")
    scan(tmp_path, grype, nginx, KERNEL, answer=notice_site("nginx"))
    assert grype.asked == []


@pytest.mark.parametrize("body", [b"{}x", b"null", b"[1]", b'[{"id": "CVE-2026-1"}]'])
def test_changed_record_format_is_error(body: bytes) -> None:
    with pytest.raises(LinuxError, match="형식"):
        read_records(body)


@pytest.mark.parametrize("key", ["-1", "0:9:0", "0:1", "0:1:0:0", "a", "1 ", "٠"])
def test_unknown_item_in_result_is_error(key: str) -> None:
    targets, _ = select(UBUNTU, [deb("bash")])
    status = {"db": {"status": {"built": ""}}}
    matches = [match("kisa-secmatch-probe", CVE, ""), match(key, CVE, "")]
    body = {"matches": matches, "descriptor": status}
    with pytest.raises(LinuxError, match="형식"):
        read_report(json.dumps(body).encode(), targets)


def test_zero_epoch_is_hidden_like_rpm(tmp_path: Path) -> None:
    source = "bash-5.1.8-6.el9.src.rpm"
    for fixed, shown in (("0:5.1.8-9.el9", "5.1.8-9.el9"), ("1:5.1-1", "1:5.1-1")):
        grype = FakeGrype(bash=(CVE, fixed))
        package = rpm("bash", "0:5.1.8-6.el9", source)
        result = scan(tmp_path, grype, package, system=ROCKY)
        assert result.findings[0].fix == shown


def test_steps_use_package_order(tmp_path: Path) -> None:
    grype = FakeGrype(a=(CVE, "1.0-1ubuntu9"))

    def change(document: dict[str, Any]) -> dict[str, Any]:
        extra = [match("0", CVE, fixed) for fixed in ("1.0-1ubuntu10",)]
        document["matches"] = [*extra, *document["matches"]]
        return document

    grype.change = change
    result = scan(tmp_path, grype, deb("a"), KERNEL)
    step = group(result.findings, Verdict.AFFECTED)[0].steps[0]
    assert step.version == "1.0-1ubuntu10"


# 버전 순서. dpkg와 rpm의 자체 시험에 있는 대표 값이다.


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1.0~rc1", "1.0", -1),
        ("1.0~~", "1.0~", -1),
        ("1.0", "1.0+b1", -1),
        ("1.0a", "1.0+", -1),
        ("1:0.1", "9.9", 1),
        ("1.0-1", "1.0-1.1", -1),
        ("1.2.3", "1.2.3-0", 0),
        ("1.0-1~deb12u1", "1.0-1", -1),
        ("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.10", -1),
    ],
)
def test_deb_order(left: str, right: str, expected: int) -> None:
    assert compare_deb(left, right) == expected
    assert compare_deb(right, left) == -expected


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("2.0.1", "2.0.1a", -1),
        ("5.5p1", "5.5p10", -1),
        ("xyz.4", "8", -1),
        ("10.0001", "10.1", 0),
        ("1.0~rc1", "1.0", -1),
        ("1.0^", "1.0", 1),
        ("1.0^git1", "1.0.1", -1),
        ("1.0^git1~pre", "1.0^git1", -1),
        ("1:1.0-1", "2.0-1", 1),
        ("0:2.4.57-5.el9", "0:2.4.57-11.el9_4.1", -1),
    ],
)
def test_rpm_order(left: str, right: str, expected: int) -> None:
    assert compare_rpm(left, right) == expected
    assert compare_rpm(right, left) == -expected


def test_highest_version() -> None:
    assert highest("deb", ["1.0-9", "1.0-10", "1.0-2"]) == "1.0-10"
    assert highest("rpm", ["0:1-9.el9", "0:1-10.el9"]) == "0:1-10.el9"
