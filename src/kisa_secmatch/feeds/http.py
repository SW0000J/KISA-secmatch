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


class FeedError(Exception):
    """자료를 받지 못했거나 내용이 예상과 다르다."""


class Fetcher:
    """같은 사이트에 요청을 몰아 보내지 않는 수집기."""

    def __init__(self, store: Store, *, delay: float = 1.0) -> None:
        """``delay``는 같은 서버에 보내는 요청 사이의 최소 간격(초)이다."""
        self._store = store
        self._delay = delay
        self._last: dict[str, float] = {}
        self._client = httpx.Client(
            timeout=httpx.Timeout(60, connect=15),
            follow_redirects=True,
            headers={"User-Agent": "kisa-secmatch/0.1"},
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

    def get(
        self,
        url: str,
        *,
        max_age: float,
        check: Callable[[bytes], bool],
        accept: str = "*/*",
    ) -> bytes:
        """자료를 받는다.

        Args:
            url: 요청할 주소.
            max_age: 보관한 응답을 그대로 쓸 수 있는 시간(초).
            check: 내용이 올바른지 확인하는 함수. 오류 화면도 HTTP 200으로 오는
                사이트가 있어 상태 코드만으로 판단하지 않는다.
            accept: 받을 형식.

        Raises:
            FeedError: 여러 번 시도해도 올바른 응답을 받지 못했을 때.
        """
        saved = self._store.get(url, max_age)
        if saved is not None:
            return saved
        problem = ""
        for attempt in range(_ATTEMPTS):
            self._wait(httpx.URL(url).host, attempt)
            try:
                body = self._download(url, accept)
            except httpx.HTTPError as error:
                problem = f"{type(error).__name__}: {error}"
                continue
            if check(body):
                self._store.put(url, body)
                return body
            problem = "응답 내용이 예상한 형식이 아님"
        raise FeedError(f"{url}: {problem}")

    def _wait(self, host: str, attempt: int) -> None:
        ready = self._last.get(host, 0.0) + self._delay * (1 + 2 * attempt)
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
