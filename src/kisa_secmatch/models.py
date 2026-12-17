"""여러 모듈이 함께 쓰는 자료형."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from kisa_secmatch.versions import Version


class Status(StrEnum):
    """자료 하나와 비교한 결과."""

    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    # 자료를 해석하지 못했거나 안전한지 불분명하다. "영향 없음"을 막는다.
    UNKNOWN = "unknown"
    # 이 버전에 관한 내용이 자료에 없다. 다른 자료의 판단을 따른다.
    NO_DATA = "no_data"


class Verdict(StrEnum):
    """여러 자료를 합친 최종 판정."""

    AFFECTED = "영향 있음"
    NOT_AFFECTED = "영향 없음"
    CHECK = "확인 필요"


@dataclass(frozen=True)
class Outcome:
    """버전 범위 비교 결과와 이유.

    ``before_start``는 자료에 적힌 시작 버전보다 낮다는 것이 유일한 근거일 때 참이다.
    """

    status: Status
    reason: str
    fixed: Version | None = None
    before_start: bool = False


@dataclass(frozen=True)
class Evidence:
    """판정에 쓴 자료 하나."""

    source: str
    basis: str
    url: str
    outcome: Outcome


@dataclass(frozen=True)
class Notice:
    """KISA 공지에서 판정에 필요한 값."""

    id: str
    title: str
    url: str
    published: str
    cves: tuple[str, ...]
    rows: tuple["NoticeRow", ...] = ()
    # 아래 둘은 제품 이름이 있는지 확인하는 데만 쓴다.
    unread: str = ""  # 버전 표로 읽지 못한 본문
    text: str = ""  # 버전 표가 있는 공지에서 표 밖에 적힌 글


@dataclass(frozen=True)
class NoticeRow:
    """공지의 영향 버전 표 한 줄."""

    cves: tuple[str, ...]
    product: str
    affected: str
    fixed: str


@dataclass(frozen=True)
class CveRecord:
    """CVE 원본에서 판정에 필요한 값."""

    affected: tuple[Mapping[str, Any], ...]
    cvss: float | None = None


@dataclass(frozen=True)
class Finding:
    """설치된 제품과 취약점 하나의 판정."""

    product: str
    installed: str
    cve: str
    verdict: Verdict
    reason: str
    evidence: tuple[Evidence, ...]
    notices: tuple[Notice, ...] = ()
    exploited: bool = False
    cvss: float | None = None
    fix: str = ""
    # Linux 패키지면 "deb"나 "rpm". 수정 버전을 이 규칙으로 비교한다.
    packaging: str = ""


@dataclass
class Coverage:
    """판정하지 못한 것을 숨기지 않기 위한 기록."""

    unmapped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    not_affected: int = 0
    # "영향 없음" 가운데 CVE 원본에 제품 이름이 없어 KISA 자료만으로 판단한 수.
    unconfirmed: int = 0
    # KISA 공지에 없어 자세히 보여 주지 않는 Linux 취약점의 수와 그중 고칠 수 있는 수.
    other: int = 0
    other_fixable: int = 0
    # KISA 공지에는 있지만 배포판 자료에 없는 rpm 패키지와 커널의 취약점. "이름 CVE" 형식.
    absent: list[str] = field(default_factory=list)
