"""upstream への同時実行枠を、クライアントの間で分け合う。"""

import asyncio
from collections.abc import Hashable
from typing import Callable, Optional

from .protocol import HttpError

# 1 枠は最大で約 1MB の応答を抱えるので、これがメモリの上限にもなる
_MAX_PER_CONNECTION = 16
_MAX_PER_IP = 64


class _KeyedLimit:
    """キーごとのセマフォ。使われていないキーは残さない。"""

    def __init__(self, limit: int):
        self.limit = limit
        self._entries: dict[Hashable, list] = {}  # key -> [semaphore, 利用者数]

    async def acquire(self, key: Hashable) -> None:
        entry = self._entries.get(key)
        if entry is None:
            entry = self._entries[key] = [asyncio.Semaphore(self.limit), 0]
        entry[1] += 1
        try:
            await entry[0].acquire()
        except BaseException:
            self._leave(key, entry)
            raise

    def release(self, key: Hashable) -> None:
        entry = self._entries[key]
        entry[0].release()
        self._leave(key, entry)

    def _leave(self, key: Hashable, entry: list) -> None:
        entry[1] -= 1
        if not entry[1]:
            del self._entries[key]


class UpstreamGate:
    """応答を受け取らないクライアントが、共有の接続プールやメモリを使い切るのを防ぐ。

    HTTP/2 と HTTP/3 では 1 接続から多数の応答を溜められるため、接続と IP の両方で
    制限する。枠は応答を送り終えるまで返さないので、詰まるのは本人だけになる。
    """

    WAIT_SECONDS = 10.0

    def __init__(self, capacity: int):
        per_connection = max(1, min(_MAX_PER_CONNECTION, capacity // 4))
        self._connections = _KeyedLimit(per_connection)
        self._ips = _KeyedLimit(
            max(per_connection, min(_MAX_PER_IP, capacity // 2))
        )

    async def acquire(self, ip: str, connection: Hashable) -> Callable[[], None]:
        """枠を取り、返却する関数を返す。connection は多重化しない接続では None。"""
        held: Optional[Hashable] = None
        try:
            async with asyncio.timeout(self.WAIT_SECONDS):
                if connection is not None:
                    await self._connections.acquire(connection)
                    held = connection
                await self._ips.acquire(ip)
        except BaseException as e:
            if held is not None:
                self._connections.release(held)
            if isinstance(e, TimeoutError):
                raise HttpError(503, "TOO_MANY_UPSTREAM_REQUESTS") from None
            raise

        released = False

        def release() -> None:
            nonlocal released
            if released:
                return
            released = True
            self._ips.release(ip)
            if connection is not None:
                self._connections.release(connection)

        return release
