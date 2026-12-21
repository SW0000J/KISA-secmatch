"""시간 제한, 재시도, 보관을 적용한 HTTP 요청."""

import time
from collections.abc import Callable
from types import TracebackType
from typing import Self

import httpx

from kisa_secmatch.store import Store

DAY = 24 * 60 * 60
_MAX_BYTES = 100 * 1024 * 1024
_ATTEMPTS = 3
_NOT_FOUND = 404


class FeedError(Exception):
    """자료를 받지 못했거나 내용이 예상과 다르다."""


class NotFoundError(FeedError):
    """서버는 정상이지만 요청한 자료가 없다."""


# 외부 자료의 구조가 예상과 다를 때 해석 코드에서 날 수 있는 예외.
_PARSE_ERRORS = (
    FeedError,
    ValueError,
    KeyError,
    IndexError,
    TypeError,
    AttributeError,
    ArithmeticError,
    EOFError,
    # html.parser가 잘못된 선언을 만나면 낸다.
    AssertionError,
    RuntimeError,
)


class Fetcher:
    """같은 사이트에 요청을 몰아 보내지 않는 수집기."""

    def __init__(
        self,
        store: Store,
        *,
        delay: float = 1.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """수집기를 준비한다.

        Args:
            store: 받은 자료를 보관할 곳.
            delay: 같은 서버에 보내는 요청 사이의 최소 간격(초).
            transport: 시험에서 실제 연결 대신 쓸 전송 방식.
        """
        self.store = store
        self._delay = delay
        self._last: dict[str, float] = {}
        # 여러 번 시도해도 받지 못한 주소. 서버를 여러 대 점검할 때 같은 주소를
        # 서버마다 다시 시도하면 연결이 끊긴 동안 한 대에 30초 넘게 걸린다.
        self._failed: dict[str, str] = {}
        # 다른 주소로 이동하는 응답은 따라가지 않는다. 암호화하지 않은 주소나 다른
        # 서버의 내용을 원래 자료로 저장할 수 있기 때문이다.
        self._client = httpx.Client(
            timeout=httpx.Timeout(60, connect=15),
            follow_redirects=False,
            headers={"User-Agent": "kisa-secmatch/0.1"},
            transport=transport,
        )

    def __enter__(self) -> Self:
        """``with`` 문에서 쓴다."""
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        """연결을 닫는다."""
        self._client.close()

    def get[T](
        self,
        url: str,
        *,
        max_age: float,
        parse: Callable[[bytes], T],
        accept: str = "*/*",
        pace: float = 1.0,
    ) -> T:
        """자료를 받아 해석한 값을 돌려준다.

        Args:
            url: 요청할 주소.
            max_age: 보관한 응답을 그대로 쓸 수 있는 시간(초).
            parse: 응답을 해석하는 함수. 오류 화면도 HTTP 200으로 오는 사이트가
                있어, 끝까지 해석한 응답만 보관한다.
            accept: 받을 형식.
            pace: 요청 간격의 배수. 요청을 많이 허용하는 서버에만 1보다 작게 쓴다.

        Raises:
            NotFoundError: 요청한 자료가 없을 때.
            FeedError: 여러 번 시도해도 올바른 응답을 받지 못했을 때.
        """
        saved = self.store.get(url, max_age)
        if saved is not None:
            try:
                return parse(saved)
            except _PARSE_ERRORS:
                pass  # 해석할 수 없는 보관 자료는 다시 받는다.
        if url in self._failed:
            raise FeedError(self._failed[url])
        problem = ""
        for attempt in range(_ATTEMPTS):
            self._wait(httpx.URL(url).host, attempt, pace)
            try:
                body = self._download(url, accept)
            except httpx.HTTPStatusError as error:
                if error.response.status_code == _NOT_FOUND:
                    raise NotFoundError(f"{url}: 자료가 없음") from error
                problem = f"HTTP {error.response.status_code}"
                continue
            except httpx.HTTPError as error:
                problem = type(error).__name__
                continue
            try:
                value = parse(body)
            except _PARSE_ERRORS as error:
                problem = f"예상한 형식이 아님 ({type(error).__name__}: {error})"[:200]
                continue
            self.store.put(url, body)
            return value
        self._failed[url] = f"{url}: {problem}"
        raise FeedError(self._failed[url])

    def _wait(self, host: str, attempt: int, pace: float) -> None:
        # 실패한 뒤에는 원래 간격으로 늦춘다.
        factor = pace if attempt == 0 else 1 + 2 * attempt
        ready = self._last.get(host, 0.0) + self._delay * factor
        time.sleep(max(0.0, ready - time.monotonic()))
        self._last[host] = time.monotonic()

    def _download(self, url: str, accept: str) -> bytes:
        with self._client.stream("GET", url, headers={"Accept": accept}) as response:
            response.raise_for_status()
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > _MAX_BYTES:
                    raise httpx.DecodingError("응답이 너무 큽니다.")
            return bytes(body)
