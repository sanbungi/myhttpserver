"""静的ファイル配信。"""

import asyncio
import logging
import os
import re
import stat as statmod
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, AsyncIterator, Optional

from .autoindex_page import get_cached_autoindex_page
from .etag_utils import strong_etag_equal, weak_etag_equal
from .FileCache import CachedFile
from .mime import MIME_MAP
from .paths import RequestTarget
from .protocol import (
    MIN_COMPRESS_SIZE,
    HTTPRequest,
    HTTPResponse,
    get_header,
    get_variant,
)
from .range_requests import (
    build_multipart_byteranges_body,
    format_content_range,
    format_unsatisfied_content_range,
    parse_range_header,
    should_apply_range_for_if_range,
)
from .streaming import BodyStream

if TYPE_CHECKING:
    from .context import WorkerContext

logger = logging.getLogger(__name__)

# 静的配信のデフォルト Cache-Control
DEFAULT_CACHE_CONTROL = "max-age=3600"
_STREAM_CHUNK_SIZE = 256 * 1024
# 小さなレンジを大量に並べて応答を膨らませる要求には、全体を返す
_MAX_RANGES = 32
_COMPRESSIBLE_TYPES = (
    "text/",
    "application/javascript",
    "application/json",
    "application/xml",
    "application/xhtml",
    "application/manifest+json",
    "application/rss+xml",
    "application/atom+xml",
    "application/wasm",
    "image/svg+xml",
    "font/ttf",
    "font/otf",
    "application/vnd.ms-fontobject",
)


# ".php.bak" や ".php~" のような控えも含め、ソースになり得る名前
_SOURCE_NAME_RE = re.compile(r"\.(?:php|phtml|phar|pht(?![a-z])|inc(?![a-z0-9]))")


def is_source_name(name: str, extensions: list[str]) -> bool:
    # 大文字小文字を区別しないファイルシステムや、末尾の "." を無視する環境も想定する
    lowered = name.lower().rstrip(". ")
    return _SOURCE_NAME_RE.search(lowered) is not None or any(
        extension.lower() in lowered for extension in extensions
    )


def _is_protected_source(path: str, server) -> bool:
    """同じ server に fastcgi ルートがあれば、そのスクリプトのソースは配らない。"""
    name = path.rpartition("/")[2]
    return any(
        route.type == "fastcgi"
        and is_source_name(
            name, route.fastcgi.script_extensions if route.fastcgi else []
        )
        for route in server.routes
    )


def is_compressible(content_type: str) -> bool:
    lowered = content_type.lower()
    # event-stream は 1 件ずつ届くことに意味がある
    return lowered.startswith(_COMPRESSIBLE_TYPES) and not lowered.startswith(
        "text/event-stream"
    )


# ファイルパスからContent-Typeを判定し、テキスト/バイナリを返す
def get_content_type(file_path: str) -> tuple[str, bool]:
    ext = os.path.splitext(file_path)[1].lower()
    return MIME_MAP.get(ext, ("application/octet-stream", True))


def build_server_file_path(server_root: str, request_path: str) -> str:
    segments = []
    for segment in request_path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise PermissionError("path traversal detected")
        segments.append(segment)
    root = server_root.rstrip("/")
    return "/".join([root, *segments]) if segments else root or "/"


async def serve_static(
    request: HTTPRequest,
    target: RequestTarget,
    route,
    server,
    encoding: str,
    ctx: "WorkerContext",
) -> HTTPResponse:
    if not server.root:
        return HTTPResponse(404)
    if request.method not in ("GET", "HEAD"):
        return HTTPResponse(405, header={"Allow": "GET, HEAD, OPTIONS"})

    segments = [part for part in target.decoded.split("/") if part]
    if not getattr(route, "allow_dotfiles", False) and any(
        part.startswith(".") and part != ".well-known" for part in segments
    ):
        # .git や .env の存在を悟らせない
        return HTTPResponse(404)

    file_path = build_server_file_path(server.root, target.decoded)
    cached = await ctx.file_cache.get(file_path)
    if cached is None and _is_directory(file_path):
        return await _serve_directory(
            request, target, route, server, file_path, encoding, ctx
        )
    # "/file.txt/" は "/file.txt" とは別の資源
    if cached is None or target.trailing_slash:
        return HTTPResponse(404)
    if _is_protected_source(cached.path, server):
        logger.warning("refused to serve script source: %s", cached.path)
        return HTTPResponse(404)
    return await _serve_file(request, route, cached, encoding)


def _is_directory(path: str) -> bool:
    try:
        return statmod.S_ISDIR(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


async def _serve_directory(
    request: HTTPRequest,
    target: RequestTarget,
    route,
    server,
    directory: str,
    encoding: str,
    ctx: "WorkerContext",
) -> HTTPResponse:
    autoindex = getattr(route, "autoindex", False)
    is_root = not target.raw_segments

    index_file = None
    for name in route.index or ["index.html"]:
        name = name.strip().lstrip("/")
        if not name or ".." in name.split("/"):
            continue
        index_file = await ctx.file_cache.get(f"{directory.rstrip('/')}/{name}")
        if index_file is not None and _is_protected_source(index_file.path, server):
            index_file = None
        if index_file is not None:
            break

    # 相対リンクが壊れないよう末尾スラッシュ付きへ寄せる。
    # autoindex は一覧内のリンクが絶対パスなので、そのまま返す
    if not is_root and not target.trailing_slash and not autoindex:
        if index_file is None:
            return HTTPResponse(404)
        location = target.raw_path + "/"
        if target.query:
            location += f"?{target.query}"
        return HTTPResponse(301, header={"Location": location})

    if index_file is not None:
        return await _serve_file(request, route, index_file, encoding)
    if autoindex:
        return _serve_autoindex(request, target, route, directory)
    return HTTPResponse(404)


def _serve_autoindex(
    request: HTTPRequest, target: RequestTarget, route, directory: str
) -> HTTPResponse:
    page = get_cached_autoindex_page(directory, target.decoded)
    if page is None:
        return HTTPResponse(404)
    body, last_modified, mtime, etag = page
    headers = {
        "Last-Modified": last_modified,
        "Cache-Control": getattr(route, "cache_control", DEFAULT_CACHE_CONTROL),
        "ETag": f'W/"{etag}"',
    }
    status = evaluate_preconditions(request, etag, mtime)
    if status:
        return HTTPResponse(status, header=headers)
    return HTTPResponse(200, body, headers, "text/html; charset=utf-8")


async def _serve_file(
    request: HTTPRequest, route, cached: CachedFile, encoding: str
) -> HTTPResponse:
    content_type, _ = get_content_type(cached.path)
    if (
        cached.body is None
        or len(cached.body) < MIN_COMPRESS_SIZE
        or not is_compressible(content_type)
    ):
        encoding = ""

    range_header = get_header(request.headers, "range")
    if range_header:
        if_range = get_header(request.headers, "if-range")
        if encoding and strong_etag_equal(if_range, f"{cached.etag}-{encoding}"):
            pass  # 圧縮版の続きを求めているので、圧縮版のバイト列から切り出す
        elif should_apply_range_for_if_range(
            if_range, cached.etag, cached.last_modified
        ):
            encoding = ""
        else:
            range_header = ""

    etag = f"{cached.etag}-{encoding}" if encoding else cached.etag
    headers = {
        "Last-Modified": cached.last_modified,
        "Cache-Control": getattr(route, "cache_control", DEFAULT_CACHE_CONTROL),
        "Accept-Ranges": "bytes",
        "ETag": f'"{etag}"',
    }

    status = evaluate_preconditions(request, etag, cached.mtime)
    if status:
        return HTTPResponse(status, header=headers, content_type=content_type)

    if range_header:
        body, size = cached.body, cached.size
        if encoding:
            body = await get_variant(body, encoding, cached.variants)
            size = len(body)
            headers["Content-Encoding"] = encoding
        response = _serve_range(
            cached.path, body, size, range_header, headers, content_type
        )
        headers.pop("Content-Encoding", None)
        if response is not None:
            return response

    response = HTTPResponse(200, b"", headers, content_type)
    if cached.body is not None:
        response.body = cached.body
        response.variants = cached.variants
        return response
    response.disable_compression()
    if request.method == "HEAD":
        response.head_length = cached.size
    else:
        response.stream = _file_stream(cached.path, 0, cached.size)
        response.stream_length = cached.size
    return response


def _serve_range(
    path: str,
    body: Optional[bytes],
    size: int,
    range_header: str,
    headers: dict,
    content_type: str,
) -> Optional[HTTPResponse]:
    """Range を無視して全体を返すべきときは None。"""
    parsed = parse_range_header(range_header, size)
    if not parsed.unit_supported:
        return None

    if not parsed.is_valid or not parsed.ranges:
        headers = headers | {
            "Content-Range": format_unsatisfied_content_range(size)
        }
        headers.pop("Content-Encoding", None)  # 本体はエラーページになる
        response = HTTPResponse(416, b"", headers, content_type)
        response.disable_compression()
        return response

    if len(parsed.ranges) == 1:
        byte_range = parsed.ranges[0]
        headers = headers | {
            "Content-Range": format_content_range(byte_range, size)
        }
        response = HTTPResponse(206, b"", headers, content_type)
        response.disable_compression()
        length = byte_range.end - byte_range.start + 1
        if body is not None:
            response.body = body[byte_range.start : byte_range.end + 1]
        else:
            response.stream = _file_stream(path, byte_range.start, length)
            response.stream_length = length
        return response

    # RFC 9110 §14.2: 重なり合う多数のレンジで応答が元より大きくなるなら全体を返す
    requested = sum(r.end - r.start + 1 for r in parsed.ranges)
    if (
        body is None
        or requested > size
        or len(parsed.ranges) > _MAX_RANGES
    ):
        return None
    multipart_type, multipart = build_multipart_byteranges_body(
        content=body,
        ranges=parsed.ranges,
        content_type=content_type,
        resource_size=size,
    )
    response = HTTPResponse(206, multipart, headers, multipart_type)
    response.disable_compression()
    return response


def _file_stream(path: str, offset: int, length: int) -> BodyStream:
    fp = open(path, "rb")

    async def read_chunks() -> AsyncIterator[bytes]:
        await asyncio.to_thread(fp.seek, offset)
        remaining = length
        while remaining > 0:
            chunk = await asyncio.to_thread(
                fp.read, min(_STREAM_CHUNK_SIZE, remaining)
            )
            if not chunk:
                # 配信中に切り詰められた。広告した長さを満たせないので接続ごと失敗させる
                raise OSError(f"file truncated while streaming: {path}")
            remaining -= len(chunk)
            yield chunk

    async def close() -> None:
        fp.close()

    return BodyStream(read_chunks(), close)


# ---------------------------------------------------------------------------
# 条件付きリクエスト (RFC 9110 §13)
# ---------------------------------------------------------------------------


def _parse_http_date(value: str) -> Optional[int]:
    try:
        parsed = parsedate_to_datetime(value.strip())
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp())
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def _any_etag_matches(raw: str, etag: str, compare) -> bool:
    raw = raw.strip()
    return raw == "*" or any(compare(tag.strip(), etag) for tag in raw.split(","))


def evaluate_preconditions(request: HTTPRequest, etag: str, mtime: float) -> int:
    """RFC 9110 §13.2.2 の順に評価し、304 / 412、または続行の 0 を返す。

    Last-Modified は秒精度のため、日時の比較も秒単位で行う。
    """
    headers = request.headers
    modified = int(mtime)

    if_match = get_header(headers, "if-match")
    if if_match:
        if not _any_etag_matches(if_match, etag, strong_etag_equal):
            return 412
    else:
        since = _parse_http_date(get_header(headers, "if-unmodified-since") or "-")
        if since is not None and modified > since:
            return 412

    if_none_match = get_header(headers, "if-none-match")
    if if_none_match:
        return 304 if _any_etag_matches(if_none_match, etag, weak_etag_equal) else 0

    since = _parse_http_date(get_header(headers, "if-modified-since") or "-")
    return 304 if since is not None and modified <= since else 0
