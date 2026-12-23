"""FastCGI ルート: 実行するスクリプトの決定、CGI 変数の組み立て、応答の変換。"""

import asyncio
import logging
import os
import re
import stat as statmod
from dataclasses import dataclass
from typing import TYPE_CHECKING, AsyncIterator, Optional

from .config_model import FastCGIConfig, RouteConfig, ServerConfig
from .fastcgi import (
    FastCGIError,
    FastCGIPoolExhausted,
    FastCGIResponse,
    FastCGITimeout,
)
from .paths import RequestTarget, extract_absolute_uri_path
from .protocol import (
    LENGTH_UNKNOWN,
    HTTPRequest,
    HTTPResponse,
    get_header,
    has_forbidden_control_chars,
    is_token,
)
from .static_handler import build_server_file_path, is_source_name, serve_static
from .streaming import BodyStream, buffer_or_stream

if TYPE_CHECKING:
    from .context import WorkerContext

logger = logging.getLogger(__name__)

_BUFFER_LIMIT = 1024 * 1024
_MAX_HEADER_BLOCK = 64 * 1024
_DRAIN_TIMEOUT = 5.0
_HEADER_END_RE = re.compile(rb"\n\r?\n")
_STATUS_RE = re.compile(r"^([2-5]\d\d)(?:\s.*)?$")
_VARIABLE_RE = re.compile(r"\$(remote_addr|host|document_root)")

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
# proxy は HTTP_PROXY になってしまう (httpoxy)
_SKIPPED_REQUEST_HEADERS = _HOP_BY_HOP | {"proxy", "content-type", "content-length"}
_DROPPED_RESPONSE_HEADERS = _HOP_BY_HOP | {"content-length", "server", "date", "status"}
_SENDFILE_HEADERS = frozenset(
    {"x-accel-redirect", "x-sendfile", "x-lighttpd-send-file"}
)
# pipeline や cache が名前で参照するため、表記をそろえる
_CANONICAL_NAMES = {
    name.lower(): name
    for name in (
        "Alt-Svc",
        "Cache-Control",
        "Content-Encoding",
        "Content-Type",
        "ETag",
        "Expires",
        "Last-Modified",
        "Location",
        "Referrer-Policy",
        "Set-Cookie",
        "Vary",
        "X-Content-Type-Options",
        "X-Frame-Options",
    )
}


@dataclass(frozen=True)
class _Script:
    name: str  # SCRIPT_NAME (復号済み)
    path_info: str = ""


class _BadResponse(Exception):
    pass


async def serve_fastcgi(
    request: HTTPRequest,
    target: RequestTarget,
    route: RouteConfig,
    server: ServerConfig,
    ctx: "WorkerContext",
) -> HTTPResponse:
    config = route.fastcgi
    if config is None or not config.address:
        logger.error("fastcgi route %s has no address", route.path)
        return HTTPResponse(500)
    if config.check_script and not server.root:
        logger.error(
            "fastcgi route %s needs server.root or check_script=false", route.path
        )
        return HTTPResponse(500)

    resolved = _resolve(target, route, config, server)
    if resolved is None:
        return HTTPResponse(404)
    if isinstance(resolved, HTTPResponse):
        return resolved
    if resolved == "static":
        if request.method == "OPTIONS":
            return HTTPResponse(204, header={"Allow": "GET, HEAD, OPTIONS"})
        return await serve_static(request, target, route, server, "", ctx)

    try:
        pool = ctx.fastcgi_pool(config)
    except ValueError as e:
        logger.error("fastcgi route %s: %s", route.path, e)
        return HTTPResponse(500)

    params = build_params(request, target, route, server, resolved)
    try:
        output = await pool.request(params, request.body)
        response = await _build_response(request, output, route, ctx)
    except FastCGIPoolExhausted as e:
        status, error = 503, e
    except FastCGITimeout as e:
        status, error = 504, e
    except (FastCGIError, _BadResponse) as e:
        status, error = 502, e
    else:
        ctx.stats.upstream_finished("fastcgi", response.status < 500)
        return response
    ctx.stats.upstream_finished("fastcgi", False)
    logger.error(
        "FastCGI %s: %s %r: %s", status, request.method, params["SCRIPT_NAME"], error
    )
    return HTTPResponse(status)


# ---------------------------------------------------------------------------
# スクリプトの決定
# ---------------------------------------------------------------------------


def _mode(root: str, path: str) -> int:
    try:
        return os.stat(build_server_file_path(root, path)).st_mode
    except (OSError, ValueError):
        return 0


def _resolve(
    target: RequestTarget,
    route: RouteConfig,
    config: FastCGIConfig,
    server: ServerConfig,
):
    """_Script (実行)、"static" (静的配信)、HTTPResponse (301)、None (404) を返す。"""
    segments = [part for part in target.decoded.split("/") if part]
    dotted = any(part.startswith(".") and part != ".well-known" for part in segments)
    if dotted and not route.allow_dotfiles:
        return None

    extensions = tuple(config.script_extensions)
    for index, segment in enumerate(segments):
        if not segment.endswith(extensions):
            continue
        if dotted:
            return None
        name = "/" + "/".join(segments[: index + 1])
        if config.check_script and not statmod.S_ISREG(_mode(server.root, name)):
            return _front_controller(config)
        rest = segments[index + 1 :]
        path_info = "/" + "/".join(rest) if rest else ""
        if target.trailing_slash:
            path_info += "/"
        return _Script(name, path_info)

    path = "/" + "/".join(segments)
    is_directory_url = target.trailing_slash or not segments
    index_script = f"{path.rstrip('/')}/{config.index}"

    if not config.check_script:
        if is_directory_url and not dotted:
            return _Script(index_script)
        return None if dotted else _front_controller(config)

    mode = _mode(server.root, path)
    if statmod.S_ISREG(mode) and not target.trailing_slash:
        if is_source_name(segments[-1], config.script_extensions):
            return None
        return "static"
    if dotted:
        return None
    if statmod.S_ISDIR(mode) and statmod.S_ISREG(_mode(server.root, index_script)):
        if is_directory_url:
            return _Script(index_script)
        # "\" はブラウザが "/" と解釈し、別ホストへの誘導になる
        location = target.raw_path.replace("\\", "%5C") + "/"
        if target.query:
            location += f"?{target.query}"
        return HTTPResponse(301, header={"Location": location})
    return _front_controller(config)


def _front_controller(config: FastCGIConfig) -> Optional[_Script]:
    if not config.front_controller:
        return None
    return _Script("/" + config.front_controller.lstrip("/"))


# ---------------------------------------------------------------------------
# CGI 変数
# ---------------------------------------------------------------------------


def _wire(value: str) -> str:
    """ファイルシステム由来の文字列を、UTF-8 のバイト列を表す latin-1 文字列にする。"""
    if value.isascii():
        return value
    return value.encode("utf-8", errors="surrogateescape").decode("latin-1")


def _host_name(host: str) -> str:
    if host.startswith("["):
        return host.partition("]")[0] + "]"
    return host.partition(":")[0]


def build_params(
    request: HTTPRequest,
    target: RequestTarget,
    route: RouteConfig,
    server: ServerConfig,
    script: _Script,
) -> dict[str, str]:
    config = route.fastcgi
    document_root = config.root or (os.path.abspath(server.root) if server.root else "")
    document_root = _wire(document_root.rstrip("/"))
    script_name = _wire(script.name)
    path_info = _wire(script.path_info)

    uri = extract_absolute_uri_path(request.path).partition("#")[0]
    if not uri.startswith("/"):
        uri = target.raw_path + (f"?{target.query}" if target.query else "")
    host = get_header(request.headers, "host")

    params = {
        "GATEWAY_INTERFACE": "CGI/1.1",
        "SERVER_SOFTWARE": "MyHTTPServer",
        "SERVER_PROTOCOL": request.version,
        "REQUEST_METHOD": request.method,
        "REQUEST_URI": uri,
        "SCRIPT_NAME": script_name,
        "SCRIPT_FILENAME": document_root + script_name,
        "PATH_INFO": path_info,
        "DOCUMENT_ROOT": document_root,
        "DOCUMENT_URI": script_name + path_info,
        "QUERY_STRING": target.query,
        "CONTENT_TYPE": get_header(request.headers, "content-type"),
        "CONTENT_LENGTH": str(len(request.body)),
        "REMOTE_ADDR": request.remote_addr,
        "REMOTE_PORT": str(request.remote_port),
        "SERVER_ADDR": server.host,
        "SERVER_NAME": _host_name(host) if host else server.host,
        "SERVER_PORT": str(server.port),
        "REQUEST_SCHEME": request.scheme,
        "REDIRECT_STATUS": "200",
    }
    if path_info:
        params["PATH_TRANSLATED"] = document_root + path_info
    if request.scheme == "https":
        params["HTTPS"] = "on"

    skipped = _SKIPPED_REQUEST_HEADERS
    connection = get_header(request.headers, "connection")
    if connection:
        skipped = skipped | {token.strip().lower() for token in connection.split(",")}
    # キャッシュが保存するのは無圧縮の応答にして、圧縮はこちらで行う
    if route.cache is not None and route.cache.enabled:
        skipped = skipped | {"accept-encoding"}
    for name, value in request.headers.items():
        lowered = name.lower()
        # "_" を含む名前は "-" の名前と同じ変数になり、偽装できてしまう
        if "_" in name or lowered in skipped or not is_token(name):
            continue
        key = "HTTP_" + name.upper().replace("-", "_")
        if key in params:
            separator = "; " if lowered == "cookie" else ", "
            value = f"{params[key]}{separator}{value}"
        params[key] = value

    if config.params:
        variables = {
            "remote_addr": request.remote_addr,
            "host": host,
            "document_root": document_root,
        }
        for key, value in config.params.items():
            params[key] = _VARIABLE_RE.sub(
                lambda m: variables[m.group(1)], _wire(value)
            )
    params.pop("HTTP_PROXY", None)
    return params


# ---------------------------------------------------------------------------
# 応答の変換
# ---------------------------------------------------------------------------


async def _read_header_block(output: FastCGIResponse) -> tuple[bytes, bytes]:
    """(ヘッダー部, 読み過ぎた本体) を返す。"""
    buffer = bytearray()
    searched = 0
    async for chunk in output:
        buffer += chunk
        if buffer.startswith((b"\n", b"\r\n")):
            raise _BadResponse("response has no header block")
        match = _HEADER_END_RE.search(buffer, max(0, searched - 2))
        if match is not None and match.end() <= _MAX_HEADER_BLOCK:
            return bytes(buffer[: match.start()]), bytes(buffer[match.end() :])
        if match is not None or len(buffer) > _MAX_HEADER_BLOCK:
            raise _BadResponse("response header block too large")
        searched = len(buffer)
    raise _BadResponse("response ended inside the header block")


def _parse_headers(block: bytes) -> tuple[int, str, dict, str, str]:
    """(status, content_type, headers, content_length, x_accel_buffering) を返す。"""
    fields: list[tuple[str, str]] = []
    for line in block.split(b"\n"):
        text = line.removesuffix(b"\r").decode("utf-8", errors="surrogateescape")
        name, colon, value = text.partition(":")
        if not colon:
            raise _BadResponse("malformed header line")
        value = value.strip(" \t")
        if not is_token(name) or has_forbidden_control_chars(value):
            logger.warning("Dropping invalid FastCGI response header %r", name[:64])
            continue
        fields.append((name, value))
    if not fields:
        raise _BadResponse("no valid response header")

    hop_by_hop = {
        token.strip().lower()
        for name, value in fields
        if name.lower() == "connection"
        for token in value.split(",")
    }
    status: Optional[int] = None
    content_type = content_length = buffering = ""
    headers: dict = {}
    names: dict[str, str] = {}
    cookies: list[str] = []
    for name, value in fields:
        lowered = name.lower()
        if lowered == "status":
            match = _STATUS_RE.match(value)
            if match is None:
                raise _BadResponse(f"invalid Status {value[:32]!r}")
            status = int(match.group(1))
        elif lowered == "content-type":
            content_type = value
        elif lowered == "content-length":
            content_length = value
        elif lowered == "set-cookie":
            cookies.append(value)
        elif lowered in _SENDFILE_HEADERS:
            logger.warning("Ignoring %s from FastCGI application", name)
        elif lowered.startswith("x-accel-"):
            if lowered == "x-accel-buffering":
                buffering = value.lower()
        elif lowered not in _DROPPED_RESPONSE_HEADERS and lowered not in hop_by_hop:
            key = names.get(lowered)
            if key is None:
                key = names[lowered] = _CANONICAL_NAMES.get(lowered, name)
                headers[key] = value
            else:
                headers[key] = f"{headers[key]}, {value}"
    if cookies:
        headers["Set-Cookie"] = cookies
    if status is None:
        status = 302 if "location" in names else 200
    return status, content_type, headers, content_length, buffering


async def _chain(first: bytes, rest: FastCGIResponse) -> AsyncIterator[bytes]:
    if first:
        yield first
    async for chunk in rest:
        yield chunk


async def _exact_length(
    source: AsyncIterator[bytes], length: int
) -> AsyncIterator[bytes]:
    """広告した Content-Length と本体がずれると、HTTP/1.1 の区切りが壊れる。"""
    remaining = length
    async for chunk in source:
        if len(chunk) > remaining:
            logger.warning("FastCGI body exceeds its Content-Length; truncating")
            if remaining:
                yield chunk[:remaining]
            return
        remaining -= len(chunk)
        yield chunk
    if remaining:
        raise FastCGIError("FastCGI body shorter than its Content-Length")


async def _drain(output: FastCGIResponse) -> None:
    """本体を使わない応答でも、短ければ読み切って接続を再利用する。"""
    total = 0
    try:
        # 出力を続けるアプリに HEAD の応答を待たせない
        async with asyncio.timeout(_DRAIN_TIMEOUT):
            async for chunk in output:
                total += len(chunk)
                if total > _BUFFER_LIMIT:
                    break
    except (FastCGIError, TimeoutError) as e:
        logger.warning("FastCGI failed while discarding body: %r", e)


async def _build_response(
    request: HTTPRequest,
    output: FastCGIResponse,
    route: RouteConfig,
    ctx: "WorkerContext",
) -> HTTPResponse:
    """output は、ストリームで返す場合を除きここで閉じる。"""
    try:
        block, rest = await _read_header_block(output)
        status, content_type, headers, declared, buffering = _parse_headers(block)
        response = HTTPResponse(
            status,
            header=headers,
            content_type=content_type or "application/octet-stream",
        )
        length = int(declared) if declared.isascii() and declared.isdigit() else None
        encoded = get_header(headers, "content-encoding").lower() not in (
            "",
            "identity",
        )
        if encoded:
            response.disable_compression()

        if request.method == "HEAD" or status in (204, 304):
            await _drain(output)
            await output.aclose()
            if request.method == "HEAD":
                response.disable_compression()
                response.head_length = (
                    LENGTH_UNKNOWN if length is None or encoded else length
                )
            return response

        source = _chain(rest, output)
        if length is not None:
            source = _exact_length(source, length)

        limit = _BUFFER_LIMIT
        if route.cache is not None and route.cache.enabled:
            limit = max(limit, ctx.settings.response_cache.max_object_size)

        if content_type.lower().startswith("text/event-stream") or buffering == "no":
            body, stream = None, BodyStream(source, output.aclose)
        else:
            body, stream = await buffer_or_stream(source, limit, output.aclose)
    except BaseException:
        await output.aclose()
        raise

    if stream is not None:
        response.stream = stream
        response.stream_length = length
    else:
        response.body = body
    return response
