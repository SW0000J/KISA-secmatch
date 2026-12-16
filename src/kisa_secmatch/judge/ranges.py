"""설치 버전이 영향받는 버전 범위에 드는지 판정한다.

취약한 버전을 "영향 없음"으로 돌려주지 않는 것이 가장 중요하다. 같은 버전 계열의
수정 버전을 확인하지 못하면 "영향 없음"을 주지 않는다.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from kisa_secmatch.models import Outcome, Status
from kisa_secmatch.versions import Token, Version

_MINOR = 2  # 22.3.1의 22.3까지


@dataclass(frozen=True)
class Range:
    """영향받는 버전 범위.

    Attributes:
        low: 시작 버전. 없으면 ``None``.
        high: 끝 버전. 없으면 ``None``.
        inclusive: 끝 버전도 영향받는지 여부.
        exact: 버전 하나만 적힌 자료인지 여부. ``low``와 ``high``가 같다.
        fixed: 자료에 따로 적힌 해결 버전.
        branch: ``22.*``처럼 계열 전체가 영향받을 때 그 계열. ``high``는 그 계열의
            해결 버전이고, 없으면 다음 계열의 시작이다.
    """

    low: Version | None = None
    high: Version | None = None
    inclusive: bool = False
    exact: bool = False
    fixed: Version | None = None
    branch: Version | None = None

    @property
    def valid(self) -> bool:
        """비어 있거나 끝이 0인 범위는 잘못 적힌 자료다."""
        if self.high is None:
            return True
        if not any(number for _, number, _, _ in self.high.tokens):
            return False
        if self.low is None or self.low < self.high:
            return True
        return self.inclusive and self.low == self.high

    def in_branch(self, version: Version) -> bool:
        """전체가 영향받는 계열에 속하는지 확인한다."""
        return self.branch is not None and (
            version == self.branch or version.extends(self.branch)
        )

    def below_high(self, version: Version) -> bool:
        """끝 버전 안에 있는지 확인한다.

        끝이 없으면 해결 버전 전까지로 보고, 해결 버전도 없으면 항상 참이다.
        """
        if self.high is None:
            return self.fixed is None or version < self.fixed
        return version <= self.high if self.inclusive else version < self.high

    def contains(self, version: Version) -> bool:
        """시작과 끝 사이에 있는지 확인한다."""
        return (self.low is None or version >= self.low) and self.below_high(version)

    @property
    def target(self) -> Version | None:
        """수정된 것으로 볼 수 있는 첫 버전."""
        if self.fixed is not None:
            return self.fixed
        # 버전 하나나 계열 전체만 적힌 자료는 언제 고쳤는지 알려 주지 않는다.
        return None if self.exact or self.branch is not None else self.high

    def passed(self, version: Version) -> bool:
        """범위를 확실히 지났는지 확인한다."""
        if self.below_high(version):
            return False
        limit = self.fixed if self.fixed is not None else self.high
        if limit is not None and not version.comparable(limit):
            return False
        if self.high is None:
            # 해결 버전만 적힌 자료는 다른 계열에서도 고쳤는지 알려 주지 않는다.
            return _same_major(version, self.fixed)
        if self.fixed is not None:
            return version >= self.fixed
        # "12.0 이하"가 12.0.0.4204를 포함하는지는 자료만으로 알 수 없다.
        return not (self.inclusive and version.extends(self.high))

    def in_major(self, version: Version) -> bool:
        """주 버전이 같은 계열을 다루는지 확인한다."""
        return any(_same_major(version, end) for end in (self.low, self.target))

    def ends_in(self, branch: tuple[Token, ...]) -> bool:
        """그 계열의 버전을 하나라도 포함하고 그 계열 안에서 끝나는지 확인한다.

        ``10 미만``은 10.0 계열의 버전을 포함하지 않는다.
        """
        if self.high is None or self.high.branch(len(branch)) != branch:
            return False
        return self.inclusive or self.high.deeper_than(len(branch))

    def unclear(self, version: Version) -> bool:
        """끝은 지났지만 고쳐졌는지 알 수 없는 버전인지 확인한다."""
        after_low = self.low is None or version >= self.low
        return after_low and not self.below_high(version) and not self.passed(version)

    def fixes(self, version: Version, depth: int) -> bool:
        """수정 버전이 설치 버전의 계열에도 적용되고, 그 버전 이상인지 확인한다.

        Args:
            version: 설치된 버전.
            depth: 계열을 구분하는 앞자리 길이.
        """
        if self.target is None or not self.passed(version):
            return False
        if self.branch is not None:
            return self.in_branch(version)
        # 22.3.0만 22.3.1에서 고쳤다는 자료는 22.9.0에 관해 말해 주지 않는다.
        size = max(depth, _MINOR) if self.exact else depth
        return self.target.branch(size) == version.branch(size)


def evaluate(version: Version, ranges: Sequence[Range]) -> Outcome:
    """설치 버전을 범위 목록과 비교한다.

    Args:
        version: 설치된 버전.
        ranges: 취약점 하나의 영향 범위 전체.

    Returns:
        판정과 이유. 범위를 지났는지 불분명하면 ``UNKNOWN``, 이 버전에 관한 내용이
        자료에 없으면 ``NO_DATA``.
    """
    for item in ranges:
        bounded = item.low is not None or item.high is None or item.in_branch(version)
        if bounded and item.contains(version):
            return _affected(item, version)
    for item in ranges:
        if item.unclear(version):
            reason = f"{item.high or item.target} 이후의 수정 여부가 불분명함"
            return Outcome(Status.UNKNOWN, reason)

    # 주 버전이 같은 범위끼리만 비교해 계열을 정한다. 8u511과 8u511-perf처럼 다른
    # 주 버전의 세부 표기가 이 버전의 계열 구분에 영향을 주지 않게 한다.
    near = [item for item in ranges if _same_major(version, item.target)]
    depth = _branch_depth(near)
    fixed = [
        item.target
        for item in near
        if item.target is not None and item.fixes(version, depth)
    ]
    open_spans = [item for item in ranges if item.contains(version)]
    if open_spans and not fixed:
        ends = {
            item.high.branch(1)
            for item in ranges
            if item.high is not None and item.low is None
        }
        if not near and len(ends) > 1:
            # "24.22.1 미만, 26.12.1 미만"처럼 계열마다 적은 자료에 이 계열이 없다.
            return Outcome(Status.UNKNOWN, "이 버전 계열이 자료에 따로 적혀 있지 않음")
        return _affected(min(open_spans, key=_end), version)
    # 시작 없이 끝만 적힌 범위는 낮은 계열까지 포함한다. 주 버전이 다르면 다른
    # 계열의 기준으로 볼 수 있지만, 같으면 어느 쪽이 맞는지 알 수 없다.
    if any(_same_major(version, item.high) for item in open_spans):
        return Outcome(Status.UNKNOWN, "같은 주 버전에 더 높은 수정 버전이 있음")
    if _higher_listed(version, ranges):
        return Outcome(Status.UNKNOWN, "같은 주 버전의 더 높은 버전이 영향받음")
    if fixed:
        return Outcome(Status.NOT_AFFECTED, f"{max(fixed)}에서 수정됨", max(fixed))
    spans = [item for item in ranges if not item.exact]
    if not spans:
        return Outcome(Status.NO_DATA, "자료에 특정 버전만 적혀 있음")
    if all(item.passed(version) for item in ranges):
        last = max(_end(item) for item in ranges)
        return Outcome(Status.NOT_AFFECTED, f"영향 범위({last})보다 높음", last)

    lows = [item.low for item in spans if item.low is not None]
    first = min(lows, default=version)
    # 버전 하나만 적힌 줄이 더 낮으면 그 아래 어디서부터 영향받는지 알 수 없다.
    listed = any(item.low is not None and item.low < first for item in ranges)
    if len(lows) == len(spans) and version < first and not listed:
        size = max(depth, 2)
        if version.branch(size) == first.branch(size):
            reason = f"{first}부터 생긴 취약점"
            return Outcome(Status.NOT_AFFECTED, reason, before_start=True)
        return Outcome(Status.NO_DATA, f"{first}부터만 적혀 있음", before_start=True)
    return Outcome(Status.NO_DATA, "자료에 없는 버전 계열")


def _higher_listed(version: Version, ranges: Sequence[Range]) -> bool:
    """설치 버전의 계열에서 더 높은 버전이 영향받는다고 적혀 있는지 확인한다."""
    higher = [
        item.high
        for item in ranges
        if item.exact and item.high is not None and version < item.high
    ]
    own = version.branch(_MINOR)
    if any(item.ends_in(own) and item.passed(version) for item in ranges):
        # "2.50.1, 2.51.2"처럼 계열마다 적은 자료에서는 자기 계열의 줄만 본다.
        return any(high.branch(_MINOR) == own for high in higher)
    return any(_same_major(version, high) for high in higher)


def _affected(item: Range, version: Version) -> Outcome:
    if item.exact:
        fix = _fix(item, version)
        return Outcome(Status.AFFECTED, f"{item.high} 버전이 명시됨", fix)
    if item.branch is not None and item.fixed is None:
        return Outcome(Status.AFFECTED, f"{item.branch} 계열 전체")
    if item.high is None:
        fix = item.fixed
        reason = f"{fix} 미만" if fix else "수정 버전이 적혀 있지 않음"
        return Outcome(Status.AFFECTED, reason, fix)
    word = "이하" if item.inclusive else "미만"
    return Outcome(Status.AFFECTED, f"{item.high} {word}", _fix(item, version))


def _fix(item: Range, version: Version) -> Version | None:
    if item.fixed is not None:
        return item.fixed if item.fixed > version else None
    return None if item.inclusive else item.high


def _end(item: Range) -> Version:
    """범위가 끝나는 버전. 끝이 없는 범위는 이 함수를 쓰기 전에 처리한다."""
    end = item.high if item.high is not None else item.fixed
    if end is None:
        raise ValueError("끝 버전이 없는 범위입니다.")
    return end


def _same_major(version: Version, other: Version | None) -> bool:
    return other is not None and version.branch(1) == other.branch(1)


def _branch_depth(spans: Sequence[Range]) -> int:
    """수정 버전들을 서로 구분할 수 있는 가장 짧은 앞자리 길이를 구한다."""
    targets = {item.target for item in spans if item.target is not None}
    longest = max((len(target.tokens) for target in targets), default=1)
    for depth in range(1, longest + 1):
        if len({target.branch(depth) for target in targets}) == len(targets):
            return depth
    return longest
