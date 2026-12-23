"""HTTP/1.1・HTTP/2・HTTP/3 で共通のリクエスト処理。"""

import logging
import time

from .context import WorkerContext
from .etag_utils import weak_etag_equal
from .logging_config import log_access, pretty_block
from .protocol import (
    MIN_COMPRESS_SIZE,
    HttpError,
    HTTPRequest,
    HTTPResponse,
    drop_header,
    get_header,
    has_forbidden_control_chars,
    is_valid_host,
)
from .router import (
    apply_response_headers_from_config,
    get_preferred_encoding,
    is_compressible,
    resolve_route,
)

logger = logging.getLogger(__name__)

MAX_TARGET_LENGTH = 8192
HTTP_METHODS = {
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "PATCH",
    "TRACE",
    "CONNECT",
}
_DEFAULT_HEADERS = tuple(
    (name.lower(), name, value)
    for name, value in (
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
    )
)
_SUPPORTED_VERSIONS = {"HTTP/1.1", "HTTP/1.0", "HTTP/2", "HTTP/3"}
_PROTOCOL_LABELS = {
    "HTTP/1.0": "http/1.0",
    "HTTP/1.1": "http/1.1",
    "HTTP/2": "h2",
    "HTTP/3": "h3",
}


def vetify_request(request: HTTPRequest) -> None:
    """規約に反するリクエストを HttpError で拒否する。"""
    if request.version not in _SUPPORTED_VERSIONS:
        raise HttpError(400, "INVALID_HTTP_VERSION")

    host = get_header(request.headers, "host")
    if not host:
        if request.version != "HTTP/1.0":
            raise HttpError(400, "MISSING_HOST")
    elif not is_valid_host(host):
        raise HttpError(400, "INVALID_HOST")

    if len(request.path) > MAX_TARGET_LENGTH:
        raise HttpError(414, "REQUEST_URL_TOO_LONG")

    if request.method not in HTTP_METHODS:
        raise HttpError(400, "INVALID_HTTP_METHOD")

    for header_name, header_value in request.headers.items():
        if has_forbidden_control_chars(header_name) or has_forbidden_control_chars(
            header_value
        ):
            raise HttpError(400, "DISALLOW_CONTAILS_CONTROL_CHARCTER")


async def process_request(request: HTTPRequest, ctx: WorkerContext) -> HTTPResponse:
    """リクエストを処理し、送信直前の状態の HTTPResponse を返す。

    Connection など、プロトコル固有のヘッダーは呼び出し側が付ける。
    例外は送出しない (キャンセルを除く)。
    """
    try:
        vetify_request(request)
        response = await _respond(request, ctx)
    except HttpError as e:
        logger.info("rejected request from %s: %s", request.remote_addr, e)
        response = HTTPResponse(e.status)
    except Exception:
        logger.exception("Unhandled error while processing request")
        response = HTTPResponse(500)
    _apply_common_headers(request, response, ctx)
    return response


async def _respond(request: HTTPRequest, ctx: WorkerContext) -> HTTPResponse:
    config = ctx.server
    encoding = get_preferred_encoding(
        get_header(request.headers, "accept-encoding"), config.compression_methods
    )
    response = await resolve_route(request, config, encoding=encoding, ctx=ctx)
    if get_header(request.headers, "if-none-match"):
        response.prepare_default_error_validators()
    _select_compression(response, encoding)
    return response


def _select_compression(response: HTTPResponse, encoding: str) -> None:
    if get_header(response.headers, "content-encoding"):
        return
    if not is_compressible(get_header(response.headers, "content-type")):
        return

    # 圧縮しない場合も、中間キャッシュが混同しないよう Vary は付ける
    vary = get_header(response.headers, "vary")
    if "accept-encoding" not in vary.lower() and vary.strip() != "*":
        for key in [k for k in response.headers if k.lower() == "vary"]:
            del response.headers[key]
        response.headers["Vary"] = f"{vary}, Accept-Encoding" if vary else "Accept-Encoding"

    if (
        not encoding
        or not response.compression_allowed
        or response.stream is not None
        or len(response.body) < MIN_COMPRESS_SIZE
        # 206 の Content-Range は圧縮前のバイト位置を指す
        or response.status == 206
        or "no-transform" in get_header(response.headers, "cache-control").lower()
    ):
        return
    response.set_compress(encoding)
    # 静的配信は ETag に圧縮方式を含めている。それ以外の強い ETag は、
    # 送るバイト列が変わるため弱い ETag に落とす
    etag = get_header(response.headers, "etag")
    if etag and not etag.startswith("W/") and not etag.endswith(f'-{encoding}"'):
        for key in [k for k in response.headers if k.lower() == "etag"]:
            response.headers[key] = f"W/{etag}"


def _apply_common_headers(
    request: HTTPRequest, response: HTTPResponse, ctx: WorkerContext
) -> None:
    headers = response.headers
    present = {name.lower() for name in headers}
    # サーバー名付与（バージョンを含めない）
    if "server" in present:
        drop_header(headers, "server")
    headers["Server"] = "MyHTTPServer"
    # デフォルトセキュリティヘッダー（設定や upstream の値を優先する）
    for lowered, name, value in _DEFAULT_HEADERS:
        if lowered not in present:
            headers[name] = value
    if response.cache_status:
        headers["X-Cache"] = response.cache_status
    if ctx.alt_svc:
        # upstream の Alt-Svc は upstream 自身の案内なので残さない
        drop_header(headers, "alt-svc")
        headers["Alt-Svc"] = ctx.alt_svc

    # Configに設定に沿って、返したくないヘッダーを削除
    apply_response_headers_from_config(
        response, ctx.server, request.path, route=request.route
    )
    _apply_if_none_match_precondition(request, response)


def _apply_if_none_match_precondition(
    request: HTTPRequest, response: HTTPResponse
) -> None:
    if response.status in {304, 412} or response.stream is not None:
        return
    # RFC 9110 §13.2.1: 条件が無くても 2xx にならない応答では評価しない。
    # ただし既定のエラーページは validator つきで配り、再検証に応じる
    if response.status >= 400 and response.body:
        return
    if 300 <= response.status < 400:
        return

    current_etag = get_header(response.headers, "etag")
    raw_tag = get_header(request.headers, "if-none-match").strip()
    if not current_etag or not raw_tag:
        return

    # ハンドラーの実行後なので、更新系の結果を 412 で隠してはならない
    if request.method not in {"GET", "HEAD"}:
        return

    if raw_tag == "*":
        # "*" は「資源が存在すれば」なので、エラーページには一致させない
        if response.status >= 400:
            return
    elif not any(
        weak_etag_equal(tag.strip(), current_etag) for tag in raw_tag.split(",")
    ):
        return

    response.status = 304
    response.body = b""
    response.disable_compression()


def finish_request(
    request: HTTPRequest,
    response: HTTPResponse,
    ctx: WorkerContext,
    started: float,
    bytes_sent: int,
) -> None:
    """送信完了後の統計とアクセスログ。started は time.monotonic()。"""
    ctx.stats.request_finished(
        _PROTOCOL_LABELS.get(request.version, "http/1.1"),
        response.status,
        bytes_sent,
        len(request.body),
        time.monotonic() - started,
        response.cache_status,
    )
    if ctx.dump_level:
        log_request_dump(ctx.dump_level, request, response)
    log_access(
        remote_addr=request.remote_addr,
        method=request.method,
        url=request.path,
        http_version=request.version,
        status_code=response.status,
        response_size=bytes_sent,
        user_agent=get_header(request.headers, "user-agent", default="-"),
    )


# ---------------------------------------------------------------------------
# --dump-requests
# ---------------------------------------------------------------------------

DUMP_NONE = 0
DUMP_LINE = 1
DUMP_HEADERS = 2
DUMP_FULL = 3

_dump_logger = logging.getLogger(f"{__name__}.dump")

_BINARY_CONTENT_TYPE_PREFIXES = (
    "image/",
    "audio/",
    "video/",
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "font/",
)


def setup_dump_logger() -> None:
    """--dump-requests が有効なときに呼び出す。root ロガーとは独立して出力する。"""
    if _dump_logger.handlers:
        return
    _dump_logger.setLevel(logging.INFO)
    _dump_logger.propagate = False
    handler = logging.StreamHandler()
    handler.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter("%(message)s"))
    _dump_logger.addHandler(handler)


def log_request_dump(level: int, request: HTTPRequest, response: HTTPResponse) -> None:
    line = (
        f"[DUMP] {request.remote_addr} {request.method} {request.path} "
        f"{request.version} -> {response.status}"
    )
    if level == DUMP_LINE:
        _dump_logger.info(line)
        return

    parts = [line]
    parts.append(f"  req-headers: {pretty_block(dict(request.headers))}")
    parts.append(f"  res-headers: {pretty_block(dict(response.headers))}")

    if level >= DUMP_FULL:
        parts.append(f"  req-body ({len(request.body)} bytes): {request.body!r}")
        body = response.body or b""
        if isinstance(body, str):
            body = body.encode()
        content_type = get_header(response.headers, "content-type")
        if content_type.lower().startswith(_BINARY_CONTENT_TYPE_PREFIXES):
            parts.append(f"  res-body ({len(body)} bytes): <binary: {content_type}>")
        else:
            parts.append(f"  res-body ({len(body)} bytes): {body!r}")

    _dump_logger.info("\n".join(parts))
