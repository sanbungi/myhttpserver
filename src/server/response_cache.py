"""proxy / fastcgi の前段に置くメモリ上の共有キャッシュ (RFC 9111)。

利用者をまたいだ使い回しが最悪の事故なので、判断に迷う応答は保存しない。
"""

import asyncio
import dataclasses
import logging
import re
import time
from collections import OrderedDict
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Awaitable, Callable, Optional

from .config_model import RouteCacheConfig
from .etag_utils import weak_etag_equal
from .paths import RequestTarget
from .protocol import HTTPRequest, HTTPResponse, drop_header, get_header, is_token

logger = logging.getLogger(__name__)

Fetch = Callable[[HTTPRequest], Awaitable[HTTPResponse]]
# (server_name, scheme, host, path, query)
Key = tuple[str, str, str, str, str]
# Vary に挙がったヘッダー名と、保存時のリクエストの値
VaryKey = tuple[tuple[str, Optional[str]], ...]

_WAIT_TIMEOUT = 10.0
_HIT_FOR_PASS_TTL = 5.0
_MAX_HIT_FOR_PASS = 1024
_MAX_VARIANTS = 16
_MAX_BACKGROUND_TASKS = 256
_MAX_LEADER_RETRIES = 3
_ENTRY_OVERHEAD = 512
_HEURISTIC_MAX = 86400.0
# 巨大な delta-seconds は RFC 9111 §1.2.2 の上限に丸める
_MAX_DELTA = 2**31

_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_CACHEABLE_STATUSES = frozenset({200, 203, 204, 300, 301, 302, 307, 308, 404, 410})
_EXPLICIT_ONLY_STATUSES = frozenset({302, 307})
_HEURISTIC_STATUSES = frozenset({200, 203, 301, 308})
_ERROR_STATUSES = frozenset({500, 502, 503, 504})

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
# 保存しうる取得で origin に渡さないもの。条件付き・Range は応答を部分的にし、
# 転送系はキーに含まれないまま応答へ反映されうる (キャッシュ汚染)。
# 必要な X-Forwarded-* はルートの backend.headers で付け直せる
_STRIPPED_FROM_ORIGIN = frozenset(
    {
        "if-none-match",
        "if-modified-since",
        "if-match",
        "if-unmodified-since",
        "if-range",
        "range",
        "accept-encoding",
        "forwarded",
        "x-host",
        "x-original-host",
        "x-real-ip",
        "x-client-ip",
        "x-cluster-client-ip",
        "x-url-scheme",
        "client-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "front-end-https",
        "x-original-url",
        "x-rewrite-url",
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
    }
)
# 304 の値で上書きしないもの。fetcher は 304 にも既定の Content-Type を付ける
_NOT_UPDATED_BY_304 = frozenset(
    {"content-type", "content-length", "content-encoding", "content-range"}
)

_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._\-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?\Z")
_DIRECTIVE_RE = re.compile(
    # 隣り合う空白の繰り返しは二次時間になる。後戻りしない量指定子 (*+) を使う
    r"""[ \t]*+(?:
        (?P<name>[!#$%&'*+\-.^_`|~0-9A-Za-z]++)[ \t]*+
        (?:=[ \t]*+(?:"(?P<quoted>(?:[^"\\]|\\.)*+)"|(?P<token>[^,"\s]*+))[ \t]*+)?
    )?(?:,|\Z)""",
    re.VERBOSE,
)
_COOKIE_SPLIT_RE = re.compile(r"[;,]")

# 先頭の取得を待っていた側に伝える結果
_DONE = "done"
_ERROR = "error"
_ABORTED = "aborted"


def _now() -> float:
    return time.monotonic()


def _wall() -> float:
    return time.time()


def _parse_cache_control(value: str) -> tuple[dict[str, Optional[str]], set[str], bool]:
    """(ディレクティブ, 値が食い違う重複, 構文が正しいか) を返す。"""
    directives: dict[str, Optional[str]] = {}
    conflicts: set[str] = set()
    position = 0
    while position < len(value):
        match = _DIRECTIVE_RE.match(value, position)
        if match is None or match.end() == position:
            return directives, conflicts, False
        position = match.end()
        name = match["name"]
        if name is None:
            continue
        name = name.lower()
        argument = match["quoted"] if match["quoted"] is not None else match["token"]
        if name in directives and directives[name] != argument:
            conflicts.add(name)
        directives[name] = argument
    return directives, conflicts, True


def _delta(value: Optional[str]) -> Optional[int]:
    if value is None or not value.isascii() or not value.isdigit():
        return None
    return _MAX_DELTA if len(value) > 10 else min(int(value), _MAX_DELTA)


def _http_time(value: str) -> Optional[float]:
    try:
        parsed = parsedate_to_datetime(value)
        # タイムゾーンの無い日付は HTTP-date ではない
        return None if parsed.tzinfo is None else parsed.timestamp()
    except (TypeError, ValueError, OverflowError):
        return None


def _all_values(headers: dict, name: str) -> Optional[str]:
    """大文字小文字違いや list も含めて、同名ヘッダーをすべて結合する。"""
    found = []
    for key, value in headers.items():
        if key.lower() == name:
            found.extend(value if isinstance(value, list) else (value,))
    return ", ".join(map(str, found)) if found else None


def _request_value(request: HTTPRequest, name: str) -> Optional[str]:
    value = _all_values(request.headers, name)
    return None if value is None else value.strip()


def _vary_names(headers: dict) -> Optional[tuple[str, ...]]:
    """二次キーにするヘッダー名。保存してはいけない Vary なら None。"""
    names = set()
    for item in (_all_values(headers, "vary") or "").split(","):
        name = item.strip().lower()
        if not name:
            continue
        if name == "*" or not is_token(name):
            return None
        # origin への要求では固定し、圧縮は配信時にクライアントごとに行う
        if name != "accept-encoding":
            names.add(name)
    return tuple(sorted(names))


def _copy_headers(headers: dict) -> dict:
    return {k: list(v) if isinstance(v, list) else v for k, v in headers.items()}


def _storable_headers(headers: dict) -> dict:
    listed = {
        option.strip().lower()
        for option in (_all_values(headers, "connection") or "").split(",")
    }
    excluded = _HOP_BY_HOP | listed | {"age", "set-cookie", "content-length"}
    return _copy_headers(
        {k: v for k, v in headers.items() if k.lower() not in excluded}
    )


@dataclass(eq=False)
class _Entry:
    key: Key
    vary: VaryKey
    status: int
    headers: dict
    body: bytes
    compressible: bool
    stored_at: float
    initial_age: float
    lifetime: float
    stale_while_revalidate: float
    stale_if_error: float
    no_cache: bool
    auth_ok: bool  # Authorization つきのリクエストにも使ってよい
    explicit: bool  # 正の有効期間が明示されている
    etag: str
    last_modified: str
    variants: dict[str, bytes]
    charged: int = 0

    def age(self, now: float) -> float:
        return self.initial_age + now - self.stored_at

    def is_fresh(self, now: float) -> bool:
        return not self.no_cache and self.age(now) < self.lifetime

    def within(self, window: float, now: float) -> bool:
        return not self.no_cache and self.age(now) - self.lifetime < window

    def size(self) -> int:
        size = _ENTRY_OVERHEAD + len(self.body)
        size += sum(map(len, self.variants.values()))
        size += sum(len(k) + len(str(v)) for k, v in self.headers.items())
        size += sum(map(len, self.key))
        size += sum(len(k) + len(v or "") for k, v in self.vary)
        return size


@dataclass(frozen=True)
class _RequestInfo:
    authorization: bool
    cookie: bool
    no_store: bool
    only_if_cached: bool

    def may_use(self, entry: _Entry) -> bool:
        if self.authorization and not entry.auth_ok:
            return False
        return entry.explicit or not self.cookie


@dataclass(eq=False)
class _Token:
    """進行中の取得。途中で無効化されたら結果を保存しない。"""

    key: Key
    dirty: bool = False


def _request_info(request: HTTPRequest) -> _RequestInfo:
    directives = {}
    raw = _all_values(request.headers, "cache-control")
    if raw:
        directives = _parse_cache_control(raw)[0]
    return _RequestInfo(
        authorization=_all_values(request.headers, "authorization") is not None,
        cookie=_all_values(request.headers, "cookie") is not None,
        no_store="no-store" in directives,
        only_if_cached="only-if-cached" in directives,
    )


def _cache_key(
    request: HTTPRequest,
    target: RequestTarget,
    config: RouteCacheConfig,
    server_name: str,
) -> Optional[Key]:
    host = get_header(request.headers, "host").lower()
    if not _HOST_RE.match(host):
        return None
    path = target.raw_path
    # 正規化で変わるリクエストは、origin が別の解釈をしうる (FastCGI の REQUEST_URI など)
    if request.path.partition("?")[0] != path or "#" in request.path:
        return None
    query = target.query if config.include_query else ""
    return server_name, request.scheme, host, path, query


def _has_bypass_cookie(request: HTTPRequest, prefixes: list[str]) -> bool:
    if not prefixes:
        return False
    cookie = _all_values(request.headers, "cookie")
    if not cookie:
        return False
    starts = tuple(prefixes)
    return any(
        part.partition("=")[0].strip().startswith(starts)
        for part in _COOKIE_SPLIT_RE.split(cookie)
    )


def _origin_request(request: HTTPRequest, entry: Optional[_Entry]) -> HTTPRequest:
    headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() not in _STRIPPED_FROM_ORIGIN
        and not k.lower().startswith("x-forwarded-")
    }
    if entry is not None:
        if entry.etag:
            headers["If-None-Match"] = entry.etag
        if entry.last_modified:
            headers["If-Modified-Since"] = entry.last_modified
    return dataclasses.replace(request, method="GET", headers=headers)


def _build_entry(
    request: HTTPRequest,
    info: _RequestInfo,
    key: Key,
    config: RouteCacheConfig,
    status: int,
    source_headers: dict,
    body: bytes,
    delay: float,
) -> Optional[_Entry]:
    """保存してよい応答なら entry を作る。"""
    if info.no_store or status not in _CACHEABLE_STATUSES:
        return None
    if _all_values(source_headers, "set-cookie") is not None:
        return None
    if _all_values(source_headers, "content-range") is not None:
        return None
    encoding = _all_values(source_headers, "content-encoding")
    if encoding and encoding.strip().lower() != "identity":
        return None
    names = _vary_names(source_headers)
    if names is None:
        return None

    raw = _all_values(source_headers, "cache-control")
    directives, conflicts, well_formed = _parse_cache_control(raw or "")
    # 壊れた値は private などを隠している可能性があるので保存しない
    if not well_formed or "no-store" in directives or "private" in directives:
        return None
    no_cache = "no-cache" in directives
    if raw is None:
        no_cache = "no-cache" in (_all_values(source_headers, "pragma") or "").lower()

    # RFC 9111 §3.5 は must-revalidate でも共有を許すが、共有の意図とは限らないので従わない
    auth_ok = "public" in directives or "s-maxage" in directives
    if info.authorization and not auth_ok:
        return None

    wall = _wall()
    date_value = _all_values(source_headers, "date")
    date = _http_time(date_value) if date_value else None
    expires = _all_values(source_headers, "expires")
    last_modified = _all_values(source_headers, "last-modified") or ""
    malformed = False
    explicit = True
    lifetime = 0.0
    freshness = next((n for n in ("s-maxage", "max-age") if n in directives), None)
    if freshness is not None:
        seconds = _delta(directives[freshness])
        if seconds is None or conflicts & {"s-maxage", "max-age"}:
            malformed = True
        else:
            lifetime = seconds
    elif expires is not None:
        expires_at = _http_time(expires)
        if expires_at is None:
            malformed = True
        else:
            lifetime = expires_at - (wall if date is None else date)
    else:
        explicit = False
        if status in _HEURISTIC_STATUSES:
            if last_modified:
                modified = _http_time(last_modified)
                if modified is not None:
                    age_since = (wall if date is None else date) - modified
                    lifetime = min(age_since * 0.1, _HEURISTIC_MAX)
            else:
                lifetime = config.default_ttl
    if status in _EXPLICIT_ONLY_STATUSES and not explicit:
        return None
    lifetime = max(0.0, min(lifetime, config.max_ttl))
    if info.cookie and not (explicit and lifetime > 0):
        return None

    age_value = _all_values(source_headers, "age")
    initial_age = 0.0
    if age_value is not None:
        seconds = _delta(age_value.strip())
        if seconds is None:
            malformed = True
        else:
            initial_age = float(seconds)
    if date is not None:
        initial_age = max(initial_age, wall - date)
    initial_age += max(0.0, delay)
    if malformed:
        lifetime = 0.0

    stale_forbidden = (
        malformed
        or no_cache
        or any(
            n in directives
            for n in ("must-revalidate", "proxy-revalidate", "s-maxage")
        )
    )
    swr = sie = 0.0
    if not stale_forbidden:
        swr = max(
            config.stale_while_revalidate,
            _delta(directives.get("stale-while-revalidate")) or 0,
        )
        sie = max(
            config.stale_if_error, _delta(directives.get("stale-if-error")) or 0
        )

    etag = _all_values(source_headers, "etag") or ""
    usable_later = not no_cache and lifetime + max(swr, sie) > initial_age
    if not usable_later and not etag and not last_modified:
        return None

    return _Entry(
        key=key,
        vary=tuple((name, _request_value(request, name)) for name in names),
        status=status,
        headers=_storable_headers(source_headers),
        body=body,
        compressible=True,
        stored_at=_now(),
        initial_age=initial_age,
        lifetime=lifetime,
        stale_while_revalidate=swr,
        stale_if_error=sie,
        no_cache=no_cache,
        auth_ok=auth_ok,
        explicit=explicit and lifetime > 0,
        etag=etag,
        last_modified=last_modified,
        variants={},
    )


class ResponseCache:
    def __init__(self, max_size: int, max_object_size: int):
        self.max_size = max_size
        self.max_object_size = min(max_object_size, max_size)
        self._lru: "OrderedDict[tuple[Key, VaryKey], _Entry]" = OrderedDict()
        self._index: dict[Key, dict[VaryKey, _Entry]] = {}
        self._paths: dict[tuple[str, str], set[Key]] = {}
        self._used = 0
        self._flights: dict[tuple[Key, VaryKey], asyncio.Future] = {}
        self._tokens: set[_Token] = set()
        self._hit_for_pass: "OrderedDict[tuple[Key, VaryKey], float]" = OrderedDict()
        self._tasks: set[asyncio.Task] = set()
        self._closed = False
        self._counters = dict.fromkeys(
            (
                "hits",
                "misses",
                "stale",
                "bypasses",
                "stores",
                "evictions",
                "coalesced",
                "revalidations",
                "invalidations",
            ),
            0,
        )

    # ------------------------------------------------------------------ public

    async def handle(
        self,
        request: HTTPRequest,
        target: RequestTarget,
        config: RouteCacheConfig,
        server_name: str,
        fetch: Fetch,
    ) -> HTTPResponse:
        if request.method not in ("GET", "HEAD"):
            if request.method in _UNSAFE_METHODS:
                return await self._unsafe(request, target, server_name, fetch)
            return await self._bypass(request, fetch)

        key = _cache_key(request, target, config, server_name)
        # クライアントの no-cache / max-age=0 は意図的に無視する
        # (積極的な共有キャッシュであり、利用者に破らせない)
        info = _request_info(request)
        if (
            key is None
            or request.body
            or _all_values(request.headers, "range") is not None
            or _has_bypass_cookie(request, config.bypass_cookies)
        ):
            if info.only_if_cached:
                return self._gateway_timeout()
            return await self._bypass(request, fetch)

        waited = leader_failed = False
        retries = 0
        while True:
            entry, blocked = self._lookup(key, request, info)
            now = _now()
            if entry is not None:
                if entry.is_fresh(now):
                    if waited:
                        self._counters["coalesced"] += 1
                    return self._serve(entry, "HIT", now)
                if leader_failed and entry.within(entry.stale_if_error, now):
                    return self._serve(entry, "STALE", now)
                if entry.within(entry.stale_while_revalidate, now):
                    if not (info.no_store or info.only_if_cached):
                        self._refresh_later(request, info, key, config, entry, fetch)
                    return self._serve(entry, "STALE", now)
            if info.only_if_cached:
                return self._gateway_timeout()
            if blocked:
                return await self._bypass(request, fetch)
            if request.method == "HEAD":
                return await self._head(request, entry, fetch)
            if info.no_store:
                return await self._no_store(request, entry, fetch)

            flight_key = (key, self._variant_of(key, request))
            flight = self._flights.get(flight_key)
            passing = self._is_hit_for_pass(flight_key)
            if flight is None or waited or passing:
                break
            done, _ = await asyncio.wait((flight,), timeout=_WAIT_TIMEOUT)
            if not done:
                waited = True
                break
            outcome = flight.result()
            if outcome == _ABORTED and retries < _MAX_LEADER_RETRIES:
                # 先頭が切断された。次の 1 本を改めて先頭にする
                retries += 1
                continue
            waited = True
            leader_failed = outcome == _ERROR

        leader = None
        if not (waited or passing):
            leader = asyncio.get_running_loop().create_future()
            self._flights[flight_key] = leader
        return await self._fetch_and_store(
            request, info, key, flight_key, config, entry, fetch, leader
        )

    def stats(self) -> dict[str, int]:
        return {**self._counters, "entries": len(self._lru), "bytes": self._used}

    def purge(self, *, url: Optional[str] = None, prefix: Optional[str] = None) -> int:
        if url is None and prefix is None:
            removed = len(self._lru)
            self._lru.clear()
            self._index.clear()
            self._paths.clear()
            self._hit_for_pass.clear()
            self._used = 0
            for token in self._tokens:
                token.dirty = True
            return removed

        matchers = []
        for pattern, exact in ((url, True), (prefix, False)):
            if pattern is None:
                continue
            pattern = pattern.split("://", 1)[-1] if "://" in pattern[:8] else pattern
            host, slash, rest = pattern.partition("/")
            matchers.append((host.lower(), slash + rest, exact))

        def matches(key: Key) -> bool:
            path = f"{key[3]}?{key[4]}" if key[4] else key[3]
            return any(
                (not host or host == key[2])
                and (path == wanted if exact else path.startswith(wanted))
                for host, wanted, exact in matchers
            )

        for token in self._tokens:
            if matches(token.key):
                token.dirty = True
        doomed = [entry for entry in self._lru.values() if matches(entry.key)]
        for entry in doomed:
            self._remove(entry)
        return len(doomed)

    async def aclose(self) -> None:
        self._closed = True
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    # ----------------------------------------------------------------- request

    async def _bypass(self, request: HTTPRequest, fetch: Fetch) -> HTTPResponse:
        self._counters["bypasses"] += 1
        response = await fetch(request)
        response.cache_status = "BYPASS"
        return response

    def _gateway_timeout(self) -> HTTPResponse:
        response = HTTPResponse(504)
        response.cache_status = "MISS"
        return response

    async def _unsafe(
        self,
        request: HTTPRequest,
        target: RequestTarget,
        server_name: str,
        fetch: Fetch,
    ) -> HTTPResponse:
        succeeded = True  # 途中で切れた場合も、origin では反映済みかもしれない
        try:
            response = await self._bypass(request, fetch)
            succeeded = 200 <= response.status < 400
            return response
        finally:
            if succeeded:
                self._invalidate((server_name, target.raw_path))

    async def _head(
        self, request: HTTPRequest, entry: Optional[_Entry], fetch: Fetch
    ) -> HTTPResponse:
        try:
            response = await fetch(request)
        except Exception:
            now = _now()
            if entry is None or not entry.within(entry.stale_if_error, now):
                raise
            logger.warning(
                "Serving stale response after fetch error: %s",
                request.path,
                exc_info=True,
            )
            return self._serve(entry, "STALE", now)
        now = _now()
        if (
            entry is not None
            and response.status in _ERROR_STATUSES
            and entry.within(entry.stale_if_error, now)
        ):
            await response.aclose()
            return self._serve(entry, "STALE", now)
        self._counters["misses"] += 1
        response.cache_status = "MISS"
        return response

    async def _no_store(
        self, request: HTTPRequest, entry: Optional[_Entry], fetch: Fetch
    ) -> HTTPResponse:
        response = await self._head(request, entry, fetch)
        if response.cache_status == "MISS":
            response.cache_status = "BYPASS"
        return response

    # ------------------------------------------------------------------- fetch

    async def _fetch_and_store(
        self,
        request: HTTPRequest,
        info: _RequestInfo,
        key: Key,
        flight_key: tuple[Key, VaryKey],
        config: RouteCacheConfig,
        stale: Optional[_Entry],
        fetch: Fetch,
        flight: Optional[asyncio.Future],
    ) -> HTTPResponse:
        token = _Token(key)
        self._tokens.add(token)
        outcome = _ABORTED
        try:
            conditional = stale is not None and bool(stale.etag or stale.last_modified)
            started = _now()
            try:
                response = await fetch(
                    _origin_request(request, stale if conditional else None)
                )
                if conditional and response.status == 304:
                    etag = _all_values(response.headers, "etag")
                    if etag and stale.etag and not weak_etag_equal(etag, stale.etag):
                        # 別の表現を指す 304 は信用できないので取り直す
                        await response.aclose()
                        self._remove(stale)
                        stale, conditional = None, False
                        response = await fetch(_origin_request(request, None))
            except Exception:
                outcome = _ERROR
                now = _now()
                if (
                    stale is not None
                    and not token.dirty
                    and stale.within(stale.stale_if_error, now)
                ):
                    logger.warning(
                        "Serving stale response after fetch error: %s",
                        request.path,
                        exc_info=True,
                    )
                    return self._serve(stale, "STALE", now)
                raise

            if response.status in _ERROR_STATUSES:
                outcome = _ERROR
                now = _now()
                if (
                    stale is not None
                    and not token.dirty
                    and stale.within(stale.stale_if_error, now)
                ):
                    await response.aclose()
                    return self._serve(stale, "STALE", now)
                return self._missed(response, stale)

            delay = _now() - started
            if conditional and response.status == 304:
                response = self._revalidated(
                    request, info, key, config, stale, response, delay, token
                )
            else:
                self._missed(response, stale)
                stored = None
                if (
                    response.stream is None
                    and response.head_length is None
                    and not token.dirty
                ):
                    stored = self._store_response(
                        request, info, key, config, response, delay
                    )
                if stored is None and stale is not None:
                    self._remove(stale)
                self._mark(flight_key, stored)
            outcome = _DONE
            return response
        except Exception:
            outcome = _ERROR
            raise
        finally:
            self._tokens.discard(token)
            if flight is not None:
                self._land(flight_key, flight, outcome)

    def _missed(
        self, response: HTTPResponse, stale: Optional[_Entry]
    ) -> HTTPResponse:
        self._counters["misses"] += 1
        response.cache_status = "MISS" if stale is None else "EXPIRED"
        return response

    def _store_response(
        self,
        request: HTTPRequest,
        info: _RequestInfo,
        key: Key,
        config: RouteCacheConfig,
        response: HTTPResponse,
        delay: float,
    ) -> Optional[_Entry]:
        body = response.body
        if isinstance(body, str):
            body = body.encode()
        if len(body) > self.max_object_size:
            return None
        entry = _build_entry(
            request, info, key, config, response.status, response.headers, body, delay
        )
        if entry is None:
            return None
        entry.compressible = response.compression_allowed
        if not self._insert(entry):
            return None
        response.body = body
        response.variants = entry.variants
        return entry

    def _revalidated(
        self,
        request: HTTPRequest,
        info: _RequestInfo,
        key: Key,
        config: RouteCacheConfig,
        stale: _Entry,
        not_modified: HTTPResponse,
        delay: float,
        token: _Token,
    ) -> HTTPResponse:
        self._counters["revalidations"] += 1
        updates = {
            k: v
            for k, v in _storable_headers(not_modified.headers).items()
            if k.lower() not in _NOT_UPDATED_BY_304
        }
        headers = _copy_headers(stale.headers)
        # 古い Date を残すと、更新直後でも経過時間が大きく見える
        drop_header(headers, "date")
        for name in updates:
            drop_header(headers, name)
        headers.update(updates)

        judged = dict(headers)
        for name in ("age", "set-cookie"):
            value = _all_values(not_modified.headers, name)
            if value is not None:
                judged[name] = value
        entry = _build_entry(
            request, info, key, config, stale.status, judged, stale.body, delay
        )
        if entry is not None:
            entry.compressible = stale.compressible
            entry.variants = stale.variants
        self._remove(stale)
        if entry is not None and not token.dirty:
            self._insert(entry)
        else:
            entry = None
        self._mark((key, stale.vary), entry)

        response = HTTPResponse(stale.status, stale.body)
        response.headers = _copy_headers(headers)
        for name, value in not_modified.headers.items():
            if name.lower() == "set-cookie":
                response.headers[name] = value
        response.variants = stale.variants
        if not stale.compressible:
            response.disable_compression()
        response.cache_status = "REVALIDATED"
        return response

    def _refresh_later(
        self,
        request: HTTPRequest,
        info: _RequestInfo,
        key: Key,
        config: RouteCacheConfig,
        entry: _Entry,
        fetch: Fetch,
    ) -> None:
        flight_key = (key, entry.vary)
        if (
            self._closed
            or flight_key in self._flights
            or len(self._tasks) >= _MAX_BACKGROUND_TASKS
        ):
            return
        flight = asyncio.get_running_loop().create_future()
        self._flights[flight_key] = flight
        # 応答の送信後にクライアントのリクエストが変わっても影響を受けないようにする
        snapshot = dataclasses.replace(request, headers=dict(request.headers))

        async def refresh() -> None:
            response = await self._fetch_and_store(
                snapshot, info, key, flight_key, config, entry, fetch, flight
            )
            if response.status in _ERROR_STATUSES:
                logger.warning(
                    "Background revalidation got %s: %s", response.status, snapshot.path
                )
            await response.aclose()

        def finished(task: asyncio.Task) -> None:
            self._tasks.discard(task)
            # 開始前に取り消された場合はここで待ちを解く
            self._land(flight_key, flight, _ABORTED)
            if not task.cancelled() and task.exception() is not None:
                logger.error(
                    "Background revalidation failed: %s",
                    snapshot.path,
                    exc_info=task.exception(),
                )

        task = asyncio.create_task(refresh())
        self._tasks.add(task)
        task.add_done_callback(finished)

    def _land(
        self, flight_key: tuple[Key, VaryKey], flight: asyncio.Future, outcome: str
    ) -> None:
        if self._flights.get(flight_key) is flight:
            del self._flights[flight_key]
        if not flight.done():
            flight.set_result(outcome)

    # ------------------------------------------------------------- hit-for-pass

    def _mark(
        self, flight_key: tuple[Key, VaryKey], stored: Optional[_Entry]
    ) -> None:
        """すぐ使える形で保存できなかったキーは、しばらく待ち合わせをしない。"""
        if stored is not None and stored.is_fresh(_now()):
            self._hit_for_pass.pop(flight_key, None)
            return
        self._hit_for_pass[flight_key] = _now() + _HIT_FOR_PASS_TTL
        self._hit_for_pass.move_to_end(flight_key)
        while len(self._hit_for_pass) > _MAX_HIT_FOR_PASS:
            self._hit_for_pass.popitem(last=False)

    def _is_hit_for_pass(self, flight_key: tuple[Key, VaryKey]) -> bool:
        expires = self._hit_for_pass.get(flight_key)
        if expires is None:
            return False
        if _now() < expires:
            return True
        del self._hit_for_pass[flight_key]
        return False

    # ----------------------------------------------------------------- storage

    def _lookup(
        self, key: Key, request: HTTPRequest, info: _RequestInfo
    ) -> tuple[Optional[_Entry], bool]:
        """(使える entry, 該当はあるがこのリクエストには使えない) を返す。"""
        variants = self._index.get(key)
        if variants:
            for vary, entry in reversed(variants.items()):
                if all(_request_value(request, n) == v for n, v in vary):
                    if info.may_use(entry):
                        return entry, False
                    return None, True
        return None, False

    def _variant_of(self, key: Key, request: HTTPRequest) -> VaryKey:
        variants = self._index.get(key)
        if not variants:
            return ()
        vary = next(reversed(variants))
        return tuple((name, _request_value(request, name)) for name, _ in vary)

    def _serve(self, entry: _Entry, status: str, now: float) -> HTTPResponse:
        self._counters["hits" if status == "HIT" else "stale"] += 1
        self._touch(entry)
        response = HTTPResponse(entry.status, entry.body)
        response.headers = _copy_headers(entry.headers)
        response.headers["Age"] = str(max(0, int(entry.age(now))))
        response.variants = entry.variants
        if not entry.compressible:
            response.disable_compression()
        response.cache_status = status
        return response

    def _insert(self, entry: _Entry) -> bool:
        if entry.size() > self.max_size:
            return False
        names = tuple(name for name, _ in entry.vary)
        for vary, old in list(self._index.get(entry.key, {}).items()):
            # Vary の構成が変わったら、古い組は照合できないので捨てる
            if vary == entry.vary or tuple(name for name, _ in vary) != names:
                self._remove(old)
        variants = self._index.setdefault(entry.key, {})
        while len(variants) >= _MAX_VARIANTS:
            self._remove(next(iter(variants.values())))
            self._counters["evictions"] += 1
        self._index.setdefault(entry.key, variants)[entry.vary] = entry
        self._paths.setdefault((entry.key[0], entry.key[3]), set()).add(entry.key)
        self._lru[(entry.key, entry.vary)] = entry
        self._counters["stores"] += 1
        self._touch(entry)
        return True

    def _touch(self, entry: _Entry) -> None:
        """最近使った印を付け、増えた圧縮バリアントも含めて計上し直す。"""
        slot = (entry.key, entry.vary)
        if self._lru.get(slot) is not entry:
            return
        self._lru.move_to_end(slot)
        size = entry.size()
        self._used += size - entry.charged
        entry.charged = size
        while self._used > self.max_size and self._lru:
            self._remove(next(iter(self._lru.values())))
            self._counters["evictions"] += 1

    def _remove(self, entry: _Entry) -> None:
        slot = (entry.key, entry.vary)
        if self._lru.get(slot) is not entry:
            return
        del self._lru[slot]
        self._used -= entry.charged
        entry.charged = 0
        variants = self._index[entry.key]
        del variants[entry.vary]
        if variants:
            return
        del self._index[entry.key]
        path = (entry.key[0], entry.key[3])
        keys = self._paths[path]
        keys.discard(entry.key)
        if not keys:
            del self._paths[path]

    def _invalidate(self, path: tuple[str, str]) -> None:
        for token in self._tokens:
            if (token.key[0], token.key[3]) == path:
                token.dirty = True
        for key in list(self._paths.get(path, ())):
            for entry in list(self._index.get(key, {}).values()):
                self._remove(entry)
                self._counters["invalidations"] += 1
