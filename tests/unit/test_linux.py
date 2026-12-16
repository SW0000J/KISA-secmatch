"""Linux 패키지 판정 시험.

Grype가 오류 없이 "0건"을 돌려주는 경우에 취약한 패키지가 안전한 것처럼 보이지
않는지 확인한다. Grype 대신 만든 결과를 쓴다.
"""

import json
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from kisa_secmatch.feeds.http import Fetcher
from kisa_secmatch.grype import GrypeError
from kisa_secmatch.inventory import Inventory, LinuxInfo, Package, parse_inventory
from kisa_secmatch.judge.linux import to_sbom
from kisa_secmatch.judge.linux_packages import Source, select
from kisa_secmatch.judge.package_versions import compare_deb, compare_rpm, highest
from kisa_secmatch.models import Finding, Verdict
from kisa_secmatch.report import Step, group, render
from kisa_secmatch.scan import Result, Scanner
from kisa_secmatch.store import Store

ROOT = Path(__file__).resolve().parents[2]
UBUNTU = LinuxInfo("ubuntu", "24.04", "6.8.0-51-generic", "x86_64", "Ubuntu 24.04 LTS")
DEBIAN = LinuxInfo("debian", "12", "6.1.0-28-amd64", "x86_64", "Debian 12")
ROCKY = LinuxInfo("rocky", "9.5", "5.14.0-503.14.1.el9_5.x86_64", "x86_64", "Rocky 9.5")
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
    ("system", "vendor", "expected"),
    [
        (ROCKY, "Rocky", Source.DISTRO),
        (ROCKY, "Rocky Enterprise Software Foundation", Source.DISTRO),
        (ROCKY, "Fedora Project", Source.OTHER),
        (ROCKY, "", Source.OTHER),
        (LinuxInfo("centos", "9", "", "", ""), "CentOS", Source.OTHER),
    ],
)
def test_rpm_source(system: LinuxInfo, vendor: str, expected: Source) -> None:
    package = rpm(
        "httpd", "0:2.4.57-5.el9", "httpd-2.4.57-5.el9.src.rpm", vendor=vendor
    )
    targets, _ = select(system, [package])
    assert (targets[0].name, targets[0].source) == ("httpd", expected)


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

    def __call__(self, body: bytes) -> bytes:
        self.packages = json.loads(body)["artifacts"]
        matches = []
        for item in self.packages:
            metadata = item["metadata"]
            source = metadata.get("source") or metadata["sourceRpm"].rsplit("-", 2)[0]
            compare = compare_deb if item["type"] == "deb" else compare_rpm
            if item["id"].startswith("kisa-secmatch"):
                known = self.kernel if "kernel" in item["id"] else self.probe
                if known:
                    matches.append(match(item["id"], "CVE-2000-0001", "1"))
                continue
            cve, fixed = self.affected.get(source, ("", ""))
            if cve and (not fixed or compare(item["version"], fixed) < 0):
                matches.append(match(item["id"], cve, fixed))
        document = {
            "matches": matches,
            "alertsByPackage": self.alerts,
            "descriptor": {"db": {"status": {"built": "2026-12-16T00:00:00Z"}}},
        }
        return json.dumps(self.change(document)).encode()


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
    grype: Callable[[bytes], bytes] | None,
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
    assert "배포판이 아직 고치지 않음" in page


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
    def fail(body: bytes) -> bytes:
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

    def grype(body: bytes) -> bytes:
        sent.append(json.loads(body)["distro"])
        return FakeGrype()(body)

    scan(tmp_path, grype, deb("bash", origin=origin), KERNEL)
    assert sent[0]["extendedSupport"] is expected


def test_ended_distribution_is_reported(tmp_path: Path) -> None:
    grype = FakeGrype()
    grype.alerts = [{"alerts": [{"type": "distro-eol"}]}]
    assert scan(tmp_path, grype, deb("bash"), KERNEL).coverage.errors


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
    probe, openssl, nodejs = body["artifacts"]
    # 빈 문자열은 "모듈이 아님"이라는 뜻이라 모듈의 취약점이 빠진다.
    assert probe["metadata"]["modularityLabel"] is None
    assert openssl["metadata"]["epoch"] == 1
    assert openssl["metadata"]["sourceRpm"] == "openssl-3.2.2-6.el9_5.src.rpm"
    assert nodejs["metadata"]["modularityLabel"].startswith("nodejs:20:")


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
