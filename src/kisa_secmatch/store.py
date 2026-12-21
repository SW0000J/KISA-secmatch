"""받은 자료를 SQLite에 보관해 같은 자료를 반복해서 요청하지 않는다."""

import sqlite3
import time
import zlib
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS responses (
    url TEXT PRIMARY KEY,
    body BLOB NOT NULL,
    fetched_at REAL NOT NULL
) STRICT
"""
# Microsoft의 월간 자료는 한 달에 30MB가 넘지만 압축하면 1MB쯤이다. 압축하지 않은 예전
# 자료와 구분하려고 앞에 붙인다.
_PACKED = b"\x00zlib"


def _pack(body: bytes) -> bytes:
    return _PACKED + zlib.compress(body)


def _unpack(body: bytes) -> bytes:
    if not body.startswith(_PACKED):
        return body
    return zlib.decompress(body[len(_PACKED) :])


class Store:
    """외부 자료 보관소."""

    def __init__(self, path: Path) -> None:
        """DB 파일을 열고 테이블을 준비한다."""
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, timeout=30)
        self._db.execute(_SCHEMA)

    def get(self, url: str, max_age: float | None = None) -> bytes | None:
        """보관한 응답을 돌려준다. ``max_age``초보다 오래됐으면 ``None``이다."""
        row = self._db.execute(
            "SELECT body, fetched_at FROM responses WHERE url = ?", (url,)
        ).fetchone()
        if row is None or (max_age is not None and time.time() - row[1] > max_age):
            return None
        try:
            return _unpack(bytes(row[0]))
        except zlib.error:
            return None  # 손상된 자료는 다시 받는다.

    def put(self, url: str, body: bytes) -> None:
        """응답을 보관한다."""
        with self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO responses VALUES (?, ?, ?)",
                (url, _pack(body), time.time()),
            )

    def bodies(self, prefix: str) -> list[bytes]:
        """주소가 ``prefix``로 시작하는 응답을 모두 돌려준다."""
        rows = self._db.execute(
            "SELECT body FROM responses WHERE substr(url, 1, ?) = ? ORDER BY url",
            (len(prefix), prefix),
        )
        return [_unpack(bytes(row[0])) for row in rows]

    def prune(self, max_age: float, keep: str) -> None:
        """``max_age``초 넘게 다시 받지 않은 응답을 지워 파일이 계속 커지지 않게 한다.

        ``keep``으로 시작하는 주소는 다시 받을 수 없는 자료이므로 남긴다. 다른
        프로그램이 쓰고 있으면 다음 실행에서 지운다.
        """
        self._db.execute("PRAGMA busy_timeout = 1000")
        try:
            with self._db:
                removed = self._db.execute(
                    "DELETE FROM responses"
                    " WHERE fetched_at < ? AND substr(url, 1, ?) != ?",
                    (time.time() - max_age, len(keep), keep),
                ).rowcount
            if removed or self._pack_old():
                self._db.execute("VACUUM")
        except sqlite3.OperationalError:
            pass  # 정리하지 못해도 점검에는 영향이 없다.
        finally:
            self._db.execute("PRAGMA busy_timeout = 30000")

    def _pack_old(self) -> bool:
        """압축하지 않고 저장한 예전 자료를 압축한다."""
        rows = self._db.execute(
            "SELECT url, fetched_at FROM responses WHERE substr(body, 1, ?) != ?",
            (len(_PACKED), _PACKED),
        ).fetchall()
        with self._db:
            for key in rows:
                # 그사이 다른 실행이 새로 받은 자료를 옛 내용으로 덮지 않는다.
                where = "WHERE url = ? AND fetched_at = ?"
                query = f"SELECT body FROM responses {where}"  # noqa: S608 - 고정된 값
                if row := self._db.execute(query, key).fetchone():
                    self._db.execute(
                        f"UPDATE responses SET body = ? {where}",  # noqa: S608
                        (_pack(_unpack(bytes(row[0]))), *key),
                    )
        return bool(rows)

    def close(self) -> None:
        """DB를 닫는다."""
        self._db.close()
