"""リバースプロキシ。"""

import logging
import re
import zlib
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlsplit

import httpx

from .config_model import HeadersConfig, RouteConfig, ServerConfig, parse_duration
from .logging_config import pretty_block
from .paths import RequestTarget
from .protocol import (
    LENGTH_UNKNOWN,
    HTTPRequest,
    HTTPResponse,
    drop_header,
    get_header,
)
from .ssrf import UpstreamGuard
from .streaming import BodyStream, buffer_or_stream, decompress

if TYPE_CHECKING:
    from .context import WorkerContext

logger = logging.getLogger(__name__)

# ボディ全体を書き換える必要があるときの上限
_MAX_REWRITE_SIZE = 64 * 1024 * 1024
# これを超える応答はメモリに溜めずストリームで流す
_BUFFER_LIMIT = 1024 * 1024
_DEFAULT_TIMEOUT = 30.0
_CONNECT_TIMEOUT = 10.0

# 復号できる方式。それ以外はヘッダーごとそのまま渡す
_DECODABLE = frozenset({"gzip", "deflate"})

_guard = UpstreamGuard()


async def serve_proxy(
    request: HTTPRequest,
    target: RequestTarget,
    route: RouteConfig,
    server: ServerConfig,
    ctx: "WorkerContext",
) -> HTTPResponse:
    backend = route.backend
    if backend is None or not backend.upstream:
        logger.error("proxy route %s has no upstream", route.path)
        return HTTPResponse(500)

    try:
        await _guard.check(backend.upstream, backend.ssrf_allow)
    except ValueError as e:
        logger.warning("SSRF blocked: %s -> %s: %s", request.path, backend.upstream, e)
        return HTTPResponse(403)

    prefix_length = len([part for part in route.path.split("/") if part])
    path = target.raw_path_after(prefix_length)
    base = httpx.URL(backend.upstream)
    # authority は設定値のまま固定し、パスとクエリだけを差し替える
    raw_path = base.raw_path.partition(b"?")[0].rstrip(b"/") + path.encode("ascii")
    if target.query:
        raw_path += b"?" + target.query.encode("ascii")
    url = base.copy_with(raw_path=raw_path)

    # CGI / WSGI 系の upstream は "X_Real_IP" を "X-Real-IP" と区別しない。
    # 上書きやキャッシュの除外をすり抜けるので、nginx の既定と同じく捨てる
    headers = {k: v for k, v in request.headers.items() if "_" not in k}
    # RFC 7230 §6.1: hop-by-hop ヘッダーを upstream に転送しない
    _strip_hop_by_hop_headers(headers)
    # Host は httpx が upstream URL から自動設定するため除去
    drop_header(headers, "host")
    drop_header(headers, "content-length")
    # 復号できる方式だけを要求する (クライアントが br を名乗っても転送しない)
    drop_header(headers, "accept-encoding")
    # 圧縮済みデータの一部分だけでは復号できないので、Range では無圧縮を求める
    ranged = bool(get_header(headers, "range"))
    headers["Accept-Encoding"] = "identity" if ranged else "gzip"
    # backend.headers 設定を適用（X-Forwarded-* 等）
    _apply_backend_headers(headers, backend.headers, request)
    logger.debug("upstream request url=%s headers=%s", url, pretty_block(headers))

    timeout = _backend_timeout(backend.timeout)
    client = ctx.http_client
    try:
        upstream_request = client.build_request(
            request.method,
            url,
            headers=[
                (key, value.encode("latin-1", errors="replace"))
                for key, value in headers.items()
            ],
            content=request.body or None,
            timeout=httpx.Timeout(timeout, connect=min(timeout, _CONNECT_TIMEOUT)),
        )
        upstream = await client.send(upstream_request, stream=True)
    except httpx.TimeoutException as e:
        ctx.stats.upstream_finished("proxy", False)
        logger.error("Proxy upstream timeout: %s %s: %r", request.method, url, e)
        return HTTPResponse(504)
    except httpx.HTTPError as e:
        ctx.stats.upstream_finished("proxy", False)
        logger.error("Proxy upstream error: %s %s: %r", request.method, url, e)
        return HTTPResponse(502)

    ctx.stats.upstream_finished("proxy", upstream.status_code < 500)
    if upstream.status_code >= 500:
        logger.warning(
            "Proxy upstream returned %s: %s %s",
            upstream.status_code,
            request.method,
            url,
        )
    try:
        return await _build_response(request, upstream, route, server, ctx)
    except (httpx.HTTPError, zlib.error) as e:
        logger.error("Proxy upstream broke off: %s %s: %r", request.method, url, e)
        return HTTPResponse(502)


def _native(value: str) -> str:
    """latin-1 で読んだ値を、送信時に元のバイト列へ戻る str にする。"""
    if value.isascii():
        return value
    return value.encode("latin-1").decode("utf-8", errors="surrogateescape")


def _backend_timeout(value) -> float:
    try:
        return parse_duration(value) or _DEFAULT_TIMEOUT
    except ValueError:
        return _DEFAULT_TIMEOUT


async def _build_response(
    request: HTTPRequest,
    upstream: httpx.Response,
    route: RouteConfig,
    server: ServerConfig,
    ctx: "WorkerContext",
) -> HTTPResponse:
    backend = route.backend
    content_type = upstream.headers.get("content-type", "application/octet-stream")
    upstream_length = upstream.headers.get("content-length", "")
    # UTF-8 でない値もバイト列のまま下流へ渡せるように復号する
    upstream.headers.encoding = "latin-1"
    encoding = upstream.headers.get("content-encoding", "").strip().lower()
    encoded = encoding not in ("", "identity")
    passthrough = encoded and (
        encoding not in _DECODABLE or upstream.status_code == 206
    )

    # Set-Cookie は 1 つに畳めないため、リストのまま扱う
    set_cookies = [
        _native(cookie) for cookie in upstream.headers.get_list("set-cookie")
    ]
    headers = {key: _native(value) for key, value in upstream.headers.items()}
    drop_header(headers, "content-type")
    drop_header(headers, "set-cookie")
    unbuffered = (
        content_type.lower().startswith("text/event-stream")
        or get_header(headers, "x-accel-buffering").lower() == "no"
    )
    date = get_header(headers, "date")
    _strip_proxy_response_headers(headers)
    if passthrough:
        headers["Content-Encoding"] = encoding
        encoded = False  # 以降は届いたバイト列をそのまま扱う
    if date and route.cache is not None and route.cache.enabled:
        # キャッシュが経過時間の計算に使う
        headers["Date"] = date

    if set_cookies:
        from_host = urlsplit(backend.rewrite_url or backend.upstream).hostname or ""
        headers["Set-Cookie"] = [
            _rewrite_set_cookie_header(cookie, from_host, request.scheme == "https")
            for cookie in set_cookies
        ]

    response = HTTPResponse(
        status=upstream.status_code, content_type=content_type, header=headers
    )

    if request.method == "HEAD" or upstream.status_code in (204, 304):
        await upstream.aclose()
        if request.method == "HEAD":
            response.disable_compression()
            if upstream_length.isdigit() and not encoded and not backend.rewrite_url:
                response.head_length = int(upstream_length)
            else:
                response.head_length = LENGTH_UNKNOWN
        if backend.rewrite_url:
            _, response.headers = _rewrite_proxy_urls(
                b"", "", response.headers, backend.rewrite_url, request, server
            )
        return response

    rewrites_body = (
        bool(backend.rewrite_url)
        and not passthrough
        and upstream.status_code != 206
        and content_type.lower().startswith(_REWRITE_TEXT_TYPES)
    )
    if encoded:
        source = decompress(upstream.aiter_raw(), encoding)
    else:
        source = upstream.aiter_raw() if passthrough else upstream.aiter_bytes()
    if rewrites_body:
        limit = _MAX_REWRITE_SIZE
    elif route.cache is not None and route.cache.enabled:
        limit = max(_BUFFER_LIMIT, ctx.settings.response_cache.max_object_size)
    else:
        limit = _BUFFER_LIMIT

    if unbuffered and not rewrites_body:
        body, stream = None, BodyStream(source, upstream.aclose)
    else:
        body, stream = await buffer_or_stream(source, limit, upstream.aclose)

    if stream is not None:
        if rewrites_body:
            await stream.aclose()
            logger.warning("Proxy upstream response too large to rewrite: %s", request.path)
            return HTTPResponse(502)
        response.stream = stream
        # 復号すると長さが変わるので、無圧縮の場合だけ Content-Length を引き継ぐ
        if upstream_length.isdigit() and not encoded:
            response.stream_length = int(upstream_length)
    else:
        response.body = body

    if backend.rewrite_url:
        response.body, response.headers = _rewrite_proxy_urls(
            response.body,
            content_type if rewrites_body else "",
            response.headers,
            backend.rewrite_url,
            request,
            server,
        )
    return response


# RFC 7230 Section 6.1 で定義された静的 hop-by-hop ヘッダー
_STATIC_HOP_BY_HOP_HEADERS = frozenset([
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
])


def _strip_hop_by_hop_headers(headers: dict) -> None:
    """RFC 7230 Section 6.1 準拠の hop-by-hop ヘッダー除去。

    1. Connection ヘッダーに列挙された connection-option を動的に除去
    2. Connection ヘッダー自体を除去
    3. 静的 hop-by-hop ヘッダーを除去（安全策）
    """
    # 1. Connection ヘッダーから動的 hop-by-hop を取得して除去
    connection_value = get_header(headers, "connection", "")
    for opt in connection_value.split(","):
        opt = opt.strip().lower()
        if opt:
            drop_header(headers, opt)

    # 2. Connection ヘッダー自体を除去
    drop_header(headers, "connection")

    # 3. 静的 hop-by-hop ヘッダーを除去（安全策）
    for name in _STATIC_HOP_BY_HOP_HEADERS:
        drop_header(headers, name)


def _strip_proxy_response_headers(headers: dict) -> None:
    """レスポンスヘッダーから hop-by-hop および実装方針上不要なヘッダーを除去する。"""
    _strip_hop_by_hop_headers(headers)
    # httpx が自動デコード済みのため Content-Encoding は除去
    drop_header(headers, "content-encoding")
    # Content-Length / Date / Server はプロキシ側で付与し直す
    drop_header(headers, "content-length")
    drop_header(headers, "date")
    drop_header(headers, "server")


def _apply_backend_headers(
    headers: dict, headers_config: Optional[HeadersConfig], request: HTTPRequest
) -> None:
    """backend.headers 設定をリクエストヘッダーに適用する。

    変数展開:
      $remote_addr  → クライアントの IP アドレス
      $host         → 受信した Host ヘッダー
    """
    if not headers_config:
        return

    variables = {
        "$remote_addr": request.remote_addr,
        "$host": get_header(request.headers, "host", ""),
    }

    for name in headers_config.remove:
        name = name.strip()
        if name:
            drop_header(headers, name)

    for key, value in headers_config.add.items():
        key = key.strip()
        if not key:
            continue
        for var, val in variables.items():
            value = value.replace(var, val)
        drop_header(headers, key)
        headers[key] = value


def _rewrite_set_cookie_header(cookie: str, from_host: str, is_https: bool) -> str:
    """Set-Cookie ヘッダー値のドメインと SameSite を書き換える。

    - Domain=<upstream host> を削除（ブラウザがプロキシのホストをデフォルト使用する）
    - HTTPS でない場合: SameSite=None → SameSite=Lax、Secure 属性を除去
    """
    # Domain=<from_host> を除去（ポート付き・なし両対応）
    from_host_no_port = from_host.split(":")[0]
    cookie = re.sub(
        r";\s*[Dd]omain\s*=\s*\.?" + re.escape(from_host_no_port) + r"(?=\s*;|\s*$)",
        "",
        cookie,
    )

    if not is_https:
        # SameSite=None → SameSite=Lax
        cookie = re.sub(
            r";\s*[Ss]ame[Ss]ite\s*=\s*None",
            "; SameSite=Lax",
            cookie,
            flags=re.IGNORECASE,
        )
        # Secure 属性を除去
        cookie = re.sub(
            r";\s*[Ss]ecure(?=\s*;|\s*$)",
            "",
            cookie,
            flags=re.IGNORECASE,
        )

    return cookie


_REWRITE_TEXT_TYPES = (
    "text/",
    "application/javascript",
    "application/json",
    "application/xml",
    "application/xhtml",
)


def _rewrite_proxy_urls(
    body: bytes,
    content_type: str,
    headers: dict,
    rewrite_from: str,
    request: HTTPRequest,
    server: "ServerConfig",
) -> tuple[bytes, dict]:
    """upstreamのURLをプロキシのURLに置換する。"""
    scheme = request.scheme
    host = get_header(request.headers, "host") or f"{server.host}:{server.port}"
    rewrite_to = f"{scheme}://{host}"

    from_bytes = rewrite_from.rstrip("/").encode()
    to_bytes = rewrite_to.rstrip("/").encode()

    logger.debug("rewrite_url: %s -> %s", from_bytes, to_bytes)

    # テキスト系コンテンツのみボディを置換
    ct_lower = content_type.lower()
    if any(ct_lower.startswith(t) for t in _REWRITE_TEXT_TYPES):
        body = body.replace(from_bytes, to_bytes)

    # Locationヘッダー等も置換
    rewritten_headers = {}
    for k, v in headers.items():
        if isinstance(v, str) and rewrite_from.rstrip("/") in v:
            v = v.replace(rewrite_from.rstrip("/"), rewrite_to.rstrip("/"))
        rewritten_headers[k] = v

    return body, rewritten_headers


def _sanitize_proxy_path(path: str) -> str:
    """先頭スラッシュを保証し、連続スラッシュとバックスラッシュを正規化する。"""
    return "/" + re.sub(r"/{2,}", "/", path.replace("\\", "/")).lstrip("/")
