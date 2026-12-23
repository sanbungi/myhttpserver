"""ルートの選択と、種別ごとのハンドラーへの振り分け。"""

import ipaddress
import json
import logging
import re
from functools import lru_cache
from typing import TYPE_CHECKING, Optional

from .config_model import HeadersConfig, ServerConfig
from .paths import RequestTarget, parse_target
from .protocol import HttpError, HTTPRequest, HTTPResponse, drop_header
from .proxy_handler import _apply_backend_headers, _sanitize_proxy_path, serve_proxy
from .static_handler import (
    build_server_file_path,
    get_content_type,
    is_compressible,
    serve_static,
)

if TYPE_CHECKING:
    from .context import WorkerContext

__all__ = [
    "_apply_backend_headers",
    "_sanitize_proxy_path",
    "apply_response_headers_from_config",
    "build_server_file_path",
    "find_best_route",
    "get_content_type",
    "get_preferred_encoding",
    "is_compressible",
    "normalize_request_path",
    "resolve_route",
]

logger = logging.getLogger(__name__)

_REDIRECT_UNSAFE_RE = re.compile(r"[\r\n\x00]")
# これ以下の応答は、送り終わる前でも upstream の枠を返す
_SMALL_BODY = 64 * 1024
_ORIGIN_TYPES = ("proxy", "fastcgi")
_default_ctx: Optional["WorkerContext"] = None


async def resolve_route(
    request: HTTPRequest,
    server: ServerConfig,
    encoding: str = "",
    ctx: Optional["WorkerContext"] = None,
) -> HTTPResponse:
    if ctx is None:
        ctx = _get_default_context(server)

    # "OPTIONS *" はサーバー全体への問い合わせ
    if request.path == "*":
        if request.method != "OPTIONS":
            return HTTPResponse(400)
        return HTTPResponse(204, header={"Allow": "GET, HEAD, OPTIONS"})

    try:
        # トンネルは提供せず、TRACE は認証情報の反射に使われるため受けない
        if request.method in ("TRACE", "CONNECT"):
            return HTTPResponse(501)

        target = parse_target(request.path)
        route = request.route = find_best_route(server, target.decoded)
        if not route:
            return HTTPResponse(404)

        denied = _apply_route_access_control(request, route)
        if denied is not None:
            return denied

        allow_methods = route.methods
        if allow_methods and request.method not in allow_methods:
            if request.method != "OPTIONS":
                allowed = ", ".join(allow_methods)
                return HTTPResponse(
                    status=405,
                    body=f"405 Method Not Allowed\nAllowed: {allowed}",
                    header={"Allow": allowed},
                    content_type="text/plain; charset=utf-8",
                )
        # CORS preflight などは origin に判断させる
        if request.method == "OPTIONS" and route.type not in _ORIGIN_TYPES:
            allowed = ", ".join(allow_methods or ["GET", "HEAD", "OPTIONS"])
            return HTTPResponse(204, header={"Allow": allowed})

        return await _dispatch(request, target, route, server, encoding, ctx)
    except HttpError as e:
        logger.debug("rejected %s: %s", request.path, e.message)
        return HTTPResponse(e.status)
    except PermissionError:
        logger.warning("Permission error while resolving route", exc_info=True)
        return HTTPResponse(403)
    except Exception:
        logger.exception("Unexpected error while resolving route")
        return HTTPResponse(500)


async def _dispatch(
    request: HTTPRequest,
    target: RequestTarget,
    route,
    server: ServerConfig,
    encoding: str,
    ctx: "WorkerContext",
) -> HTTPResponse:
    if route.type == "static":
        return await serve_static(request, target, route, server, encoding, ctx)

    if route.type in _ORIGIN_TYPES:
        if route.type == "proxy":
            serve = serve_proxy
        else:
            from .fastcgi_handler import serve_fastcgi

            serve = serve_fastcgi

        gate = ctx.upstream_gate(route)

        async def fetch(origin_request: HTTPRequest) -> HTTPResponse:
            release = await gate.acquire(request.remote_addr, request.connection)
            try:
                response = await serve(origin_request, target, route, server, ctx)
            except BaseException:
                release()
                raise
            if response.stream is None and len(response.body) <= _SMALL_BODY:
                release()
            else:
                response.on_close = release
            return response

        cache_config = getattr(route, "cache", None)
        if cache_config is not None and cache_config.enabled:
            return await ctx.response_cache.handle(
                request, target, route.cache, server.name, fetch
            )
        return await fetch(request)

    if route.type == "raw":
        if route.respond:
            return HTTPResponse(route.respond.status, route.respond.body)
        return HTTPResponse(500)

    if route.type == "redirect":
        return _redirect(request, route)

    if route.type == "status":
        return await _serve_status(target, ctx)

    logger.error("Unknown route type %r for %s", route.type, route.path)
    return HTTPResponse(500)


def _redirect(request: HTTPRequest, route) -> HTTPResponse:
    location = route.redirect.url
    if "$request_uri" in location:
        uri = request.path
        if not uri.startswith("/"):
            target = parse_target(uri)
            uri = target.raw_path + (f"?{target.query}" if target.query else "")
        location = location.replace("$request_uri", uri)
    return HTTPResponse(
        status=route.redirect.code,
        header={"Location": _sanitize_redirect_value(location)},
    )


async def _serve_status(target: RequestTarget, ctx: "WorkerContext") -> HTTPResponse:
    """全 worker の統計。"?format=prometheus" で Prometheus 形式を返す。"""
    from .admin import collect_stats, render_prometheus

    stats = await collect_stats(ctx)
    if "format=prometheus" in target.query.split("&"):
        response = HTTPResponse(
            200,
            render_prometheus(stats).encode(),
            content_type="text/plain; version=0.0.4; charset=utf-8",
        )
    else:
        response = HTTPResponse(
            200,
            json.dumps(stats, ensure_ascii=False, indent=2).encode(),
            content_type="application/json; charset=utf-8",
        )
    response.headers["Cache-Control"] = "no-store"
    return response


def _get_default_context(server) -> "WorkerContext":
    """ctx なしで直接呼ばれた場合 (単体テストなど) の共有コンテキスト。"""
    global _default_ctx
    if _default_ctx is None:
        from .context import WorkerContext

        _default_ctx = WorkerContext(server)
        _default_ctx.file_cache.revalidate = 0
    return _default_ctx


def normalize_request_path(raw_path: str) -> str:
    return parse_target(raw_path).decoded


def find_best_route(server, request_path_str: str):
    """セグメント境界で前方一致する、最も長いパスのルートを返す。"""
    best = None
    for route in server.routes:
        path = route.path
        matched = (
            path == "/"
            or request_path_str == path
            or (
                request_path_str.startswith(path)
                and request_path_str[len(path)] == "/"
            )
        )
        if matched and (best is None or len(path) > len(best.path)):
            best = route
    return best


def _parse_accept_encoding(value: str) -> dict[str, float]:
    accepted: dict[str, float] = {}
    for item in value.lower().split(","):
        name, _, params = item.partition(";")
        quality = 1.0
        key, _, raw = params.strip().partition("=")
        if key.strip() == "q":
            try:
                quality = float(raw)
            except ValueError:
                quality = 0.0
        if name.strip():
            accepted[name.strip()] = quality
    return accepted


@lru_cache(maxsize=512)
def _select_encoding(accept_encoding: str, priority: tuple[str, ...]) -> str:
    accepted = _parse_accept_encoding(accept_encoding)
    default = accepted.get("*", 0.0)
    for encoding in priority:
        if accepted.get(encoding, default) > 0:
            return encoding
    return ""


# リストから優先される圧縮方式を取得
def get_preferred_encoding(
    accept_encoding: str, compression_priority: list[str]
) -> str:
    if not accept_encoding or len(accept_encoding) > 256:
        return ""
    return _select_encoding(accept_encoding, tuple(compression_priority))


@lru_cache(maxsize=256)
def _parse_networks(cidrs: tuple[str, ...]):
    return tuple(ipaddress.ip_network(cidr, strict=False) for cidr in cidrs)


def _apply_route_access_control(request: HTTPRequest, route) -> Optional[HTTPResponse]:
    security = getattr(route, "security", None)
    if not security or not security.deny_all:
        return None

    try:
        ip = ipaddress.ip_address(request.remote_addr)
    except ValueError:
        return HTTPResponse(403)
    # デュアルスタックで待ち受けると IPv4 は ::ffff:a.b.c.d で届く
    ip = getattr(ip, "ipv4_mapped", None) or ip

    if any(ip in network for network in _parse_networks(tuple(security.ip_allow or ()))):
        return None
    logger.debug("Access NG: %s is not in allow list", ip)
    return HTTPResponse(403)


def _apply_headers_config(
    response_headers: dict, headers_config: Optional[HeadersConfig]
) -> None:
    if not headers_config:
        return
    for name in headers_config.remove:
        drop_header(response_headers, name)
    for key, value in headers_config.add.items():
        drop_header(response_headers, key)
        response_headers[key] = value


def apply_response_headers_from_config(
    response: HTTPResponse, server: ServerConfig, request_path: str, route=None
) -> None:
    _apply_headers_config(response.headers, server.headers)

    if route is None:
        try:
            route = find_best_route(server, normalize_request_path(request_path))
        except HttpError:
            return
    if route:
        _apply_headers_config(response.headers, route.headers)


def _sanitize_redirect_value(value: str) -> str:
    """リダイレクト先URLから改行・NUL文字を除去してヘッダーインジェクションを防止する。"""
    return _REDIRECT_UNSAFE_RE.sub("", value)
