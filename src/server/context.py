"""worker プロセスが 1 つだけ持つ、リクエスト間で共有するオブジェクト群。"""

import asyncio
import logging
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import TYPE_CHECKING, Any, Callable, Optional

import httpx

from .config_model import GlobalConfig, ServerConfig, parse_duration
from .FileCache import FileCache
from .ip_table import InMemoryIPTable
from .stats import WorkerStats
from .upstream_gate import UpstreamGate

if TYPE_CHECKING:
    from .fastcgi import FastCGIPool
    from .response_cache import ResponseCache

logger = logging.getLogger(__name__)

DEFAULT_KEEPALIVE_TIMEOUT = 65.0
MAX_PROXY_CONNECTIONS = 256


def _duration_or(value: Any, default: float) -> float:
    try:
        return parse_duration(value)
    except ValueError:
        logger.warning("Invalid duration %r. Falling back to %ss.", value, default)
        return default


class WorkerContext:
    def __init__(
        self,
        server: ServerConfig,
        settings: Optional[GlobalConfig] = None,
        ip_table: Optional[InMemoryIPTable] = None,
        dump_level: int = 0,
        admin_socket: Optional[str] = None,
    ):
        from .worker import WorkerConnectionLimiter

        self.server = server
        self.settings = settings or GlobalConfig()
        self.ip_table = ip_table or InMemoryIPTable(
            max_connections_per_ip=self.settings.max_connections_per_ip
        )
        self.limiter = WorkerConnectionLimiter(self.settings.max_connections)
        self.dump_level = dump_level
        self.stats = WorkerStats(getattr(server, "name", ""))
        self.file_cache = FileCache(
            max_size=self.settings.file_cache.max_size,
            max_file_size=self.settings.file_cache.max_file_size,
            revalidate=self.settings.file_cache.revalidate,
        )
        self.keepalive_timeout = _duration_or(
            self.settings.timeout_keepalive, DEFAULT_KEEPALIVE_TIMEOUT
        )
        # 全 worker の統計を集約する supervisor のソケット (status ルートが使う)
        self.admin_socket = admin_socket
        self.alt_svc = ""  # core が HTTP/3 の待ち受け開始後に設定する
        # graceful shutdown 用。idle_waits は次のリクエストを待つ HTTP/1.x 接続の期限、
        # drain_callbacks は HTTP/2・HTTP/3 接続が GOAWAY を送るための関数
        self.draining = False
        self.idle_waits: set[asyncio.Timeout] = set()
        self.drain_callbacks: set[Callable[[], None]] = set()
        self._response_cache: Optional["ResponseCache"] = None
        self._http_client: Optional[httpx.AsyncClient] = None
        self._fastcgi_pools: dict[int, "FastCGIPool"] = {}
        self._proxy_gate = UpstreamGate(MAX_PROXY_CONNECTIONS)
        self._fastcgi_gates: dict[int, UpstreamGate] = {}

    @property
    def max_body_size(self) -> int:
        return self.settings.max_body_size

    @property
    def response_cache(self) -> "ResponseCache":
        if self._response_cache is None:
            from .response_cache import ResponseCache

            self._response_cache = ResponseCache(
                max_size=self.settings.response_cache.max_size,
                max_object_size=self.settings.response_cache.max_object_size,
            )
        return self._response_cache

    @property
    def http_client(self) -> httpx.AsyncClient:
        """upstream への接続を再利用するクライアント。"""
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(
                follow_redirects=False,
                # 環境変数の HTTP_PROXY などで接続先が変わらないようにする
                trust_env=False,
                # 全利用者で共有するので、upstream の Set-Cookie を覚えさせない
                cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])),
                limits=httpx.Limits(
                    max_connections=MAX_PROXY_CONNECTIONS,
                    max_keepalive_connections=64,
                ),
            )
        return self._http_client

    def upstream_gate(self, route) -> UpstreamGate:
        """接続プールを共有するルートどうしで、同じ枠を使う。"""
        if route.type != "fastcgi" or route.fastcgi is None:
            return self._proxy_gate
        config = route.fastcgi
        gate = self._fastcgi_gates.get(id(config))
        if gate is None:
            gate = self._fastcgi_gates[id(config)] = UpstreamGate(
                config.max_connections
            )
        return gate

    def fastcgi_pool(self, config) -> "FastCGIPool":
        pool = self._fastcgi_pools.get(id(config))
        if pool is None:
            from .fastcgi import FastCGIPool

            pool = self._fastcgi_pools[id(config)] = FastCGIPool(config)
        return pool

    def snapshot(self) -> dict:
        data = self.stats.snapshot()
        data["file_cache"] = self.file_cache.stats()
        if self._response_cache is not None:
            data["response_cache"] = self._response_cache.stats()
        return data

    def purge(
        self,
        url: Optional[str] = None,
        prefix: Optional[str] = None,
        everything: bool = False,
    ) -> int:
        """キャッシュを削除して件数を返す。url と prefix は応答キャッシュだけが対象。"""
        removed = 0
        if self._response_cache is not None:  # 未使用なら作らない
            removed += self._response_cache.purge(url=url, prefix=prefix)
        if everything:
            removed += self.file_cache.clear()
        return removed

    async def aclose(self) -> None:
        if self._response_cache is not None:
            await self._response_cache.aclose()
        if self._http_client is not None:
            await self._http_client.aclose()
        for pool in self._fastcgi_pools.values():
            await pool.aclose()
