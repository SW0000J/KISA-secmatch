"""여러 모듈이 함께 쓰는 자료형."""

from dataclasses import dataclass, field
from enum import StrEnum

from kisa_secmatch.versions import Version


class Status(StrEnum):
    """자료 하나와 비교한 결과."""

    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"


class Verdict(StrEnum):
    """여러 자료를 합친 최종 판정."""

    AFFECTED = "영향 있음"
    NOT_AFFECTED = "영향 없음"
    CHECK = "확인 필요"


@dataclass(frozen=True)
class Outcome:
    """버전 범위 비교 결과와 이유."""

    status: Status
    reason: str
    fixed: Version | None = None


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


@dataclass(frozen=True)
class NoticeRow:
    """공지의 영향 버전 표 한 줄."""

    cves: tuple[str, ...]
    product: str
    affected: str
    fixed: str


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


@dataclass
class Coverage:
    """판정하지 못한 것을 숨기지 않기 위한 기록."""

    unmapped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    not_affected: int = 0
