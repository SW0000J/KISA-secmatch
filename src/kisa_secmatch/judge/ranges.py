"""설치 버전이 영향받는 버전 범위에 드는지 판정한다.

취약한 버전을 "영향 없음"으로 돌려주지 않는 것이 가장 중요하다. 같은 버전 계열의
수정 버전을 확인하지 못하면 ``UNKNOWN``을 돌려준다.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from kisa_secmatch.models import Outcome, Status
from kisa_secmatch.versions import Version


@dataclass(frozen=True)
class Range:
    """영향받는 버전 범위. 하한이 없으면 ``low``가 ``None``이다."""

    low: Version | None = None
    high: Version | None = None
    inclusive: bool = False
    exact: bool = False
    fixed: Version | None = None

    def below_high(self, version: Version) -> bool:
        """상한 안에 있는지 확인한다. 상한이 없으면 항상 참이다."""
        if self.high is None:
            return True
        return version <= self.high if self.inclusive else version < self.high

    @property
    def safe_from(self) -> Version | None:
        """이 버전부터는 수정된 것으로 볼 수 있는 값."""
        if self.fixed is not None:
            return self.fixed
        return self.high

    def is_fixed(self, version: Version) -> bool:
        """수정 버전에 도달했는지 확인한다."""
        target = self.safe_from
        if target is None or self.below_high(version):
            return False
        return version >= target


def evaluate(
    version: Version, ranges: Sequence[Range], *, complete: bool = False
) -> Outcome:
    """설치 버전을 범위 목록과 비교한다.

    Args:
        version: 설치된 버전.
        ranges: 취약점 하나의 영향 범위 전체.
        complete: 취약점이 처음 생긴 버전까지 적는 자료인지 여부. 참이면 모든
            하한보다 낮은 버전을 "영향 없음"으로 본다.

    Returns:
        판정과 이유. 판단할 근거가 없으면 ``UNKNOWN``.
    """
    for item in ranges:
        if item.exact and version == item.high:
            return Outcome(
                Status.AFFECTED, f"{item.high} 버전이 명시됨", _fixed(item, version)
            )

    spans = [item for item in ranges if not item.exact]
    if not spans:
        return Outcome(Status.UNKNOWN, "자료에 특정 버전만 적혀 있음")

    for item in spans:
        if item.low is not None and version >= item.low and item.below_high(version):
            return _affected(item, version)

    depth = _branch_depth(spans)
    branch = version.branch(depth)
    same_branch = [
        item
        for item in spans
        if item.safe_from is not None and item.safe_from.branch(depth) == branch
    ]
    for item in same_branch:
        if item.is_fixed(version):
            return Outcome(
                Status.NOT_AFFECTED, f"{item.safe_from}에서 수정됨", item.safe_from
            )

    # 하한이 없는 범위가 여럿이면 높은 계열의 범위가 낮은 계열까지 포함한다.
    # 같은 계열의 수정 여부를 먼저 확인한 뒤에 비교해야 한다.
    open_spans = [s for s in spans if s.low is None and s.below_high(version)]
    if open_spans:
        nearest = min(open_spans, key=_high_key)
        return _affected(nearest, version)

    targets = [item.safe_from for item in spans if item.safe_from is not None]
    if len(targets) == len(spans) and all(s.is_fixed(version) for s in spans):
        return Outcome(
            Status.NOT_AFFECTED,
            f"모든 수정 버전({max(targets)})보다 높음",
            max(targets),
        )

    lows = [item.low for item in spans if item.low is not None]
    if len(lows) == len(spans) and version < min(lows):
        first = min(lows)
        near = max(depth, 2)
        if complete or version.branch(near) == first.branch(near):
            return Outcome(Status.NOT_AFFECTED, f"{first}부터 생긴 취약점")

    return Outcome(Status.UNKNOWN, "자료에 없는 버전 계열이거나 수정 버전이 불분명함")


def _affected(item: Range, version: Version) -> Outcome:
    if item.high is None:
        return Outcome(Status.AFFECTED, "수정 버전이 적혀 있지 않음")
    word = "이하" if item.inclusive else "미만"
    return Outcome(Status.AFFECTED, f"{item.high} {word}", _fixed(item, version))


def _fixed(item: Range, version: Version) -> Version | None:
    if item.fixed is not None and item.fixed > version:
        return item.fixed
    if item.exact or item.inclusive:
        return None
    return item.high


def _high_key(item: Range) -> tuple[bool, Version]:
    high = item.high
    return (high is None, high if high is not None else Version("", ()))


def _branch_depth(spans: Sequence[Range]) -> int:
    """수정 버전들을 서로 구분할 수 있는 가장 짧은 앞자리 길이를 구한다."""
    targets = {item.safe_from for item in spans if item.safe_from is not None}
    longest = max((len(target.tokens) for target in targets), default=0)
    for depth in range(1, longest + 1):
        if len({target.branch(depth) for target in targets}) == len(targets):
            return depth
    return longest
