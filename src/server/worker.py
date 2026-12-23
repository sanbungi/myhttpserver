"""TCP 接続の受け入れと HTTP/1.x のフレーミング。"""

import asyncio
import fcntl
import logging
import re
import ssl
import sys
import termios
import threading
import time
from typing import Any, Awaitable, Callable, Optional

from .context import WorkerContext
from .pipeline import (
    finish_request,
    process_request,
    setup_dump_logger,
    vetify_request,
)
from .protocol import (
    HttpError,
    HTTPRequest,
    HTTPResponse,
    drop_header,
    get_header,
    parse_request,
)

__all__ = [
    "WorkerConnectionLimiter",
    "admit_connection",
    "rejection",
    "release_connection",
    "serve_connection",
    "setup_dump_logger",
    "vetify_request",
]

logger = logging.getLogger(__name__)

# ヘッダーブロックの上限。StreamReader の limit として使う
MAX_HEADER_SIZE = 64 * 1024
MAX_CHUNK_LINE_SIZE = 64  # チャンクサイズ行の最大長
MAX_TRAILER_LINES = 64
HEADER_TIMEOUT_SECONDS = 5.0
BODY_TIMEOUT_SECONDS = 10.0
# クライアントが受信しないまま接続を占有できる時間。
# この間に _MIN_PROGRESS_BYTES 以上受け取っていれば、遅いだけとみなして待ち続ける
WRITE_TIMEOUT_SECONDS = 30.0
_MIN_PROGRESS_BYTES = 16 * 1024
# 配信が止まっている間に、クライアントの切断を確かめる間隔
_DISCONNECT_CHECK_SECONDS = 1.0
_LINGER_SECONDS = 1.0
_LINGER_MAX_BYTES = 256 * 1024
_CHUNK_SIZE_RE = re.compile(rb"[0-9A-Fa-f]{1,16}\Z")
_CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,18}\Z")
_DISCONNECTED = (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)

DEFAULT_MAX_CONNECTIONS_PER_WORKER = 1024


class WorkerConnectionLimiter:
    def __init__(self, max_connections: int = DEFAULT_MAX_CONNECTIONS_PER_WORKER):
        self.max_connections = max(1, int(max_connections))
        self._active_connections = 0
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        with self._lock:
            if self._active_connections >= self.max_connections:
                return False
            self._active_connections += 1
            return True

    def release(self) -> None:
        with self._lock:
            if self._active_connections <= 0:
                return
            self._active_connections -= 1

    def get_active_connections(self) -> int:
        with self._lock:
            return self._active_connections


def admit_connection(ctx: WorkerContext, ip: str) -> int:
    """接続を受け入れるなら 0、拒否するなら HTTP ステータスを返す。

    0 を返したときは、接続終了時に release_connection() を呼ぶこと。
    """
    if ctx.ip_table.is_banned(ip):
        logger.warning("Blocked banned IP: %s", ip)
        ctx.stats.connection_rejected("banned")
        return 403
    if not ctx.limiter.try_acquire():
        logger.warning("Per-worker connection limit exceeded: ip=%s", ip)
        ctx.stats.connection_rejected("worker_limit")
        return 429
    if not ctx.ip_table.try_acquire_connection(ip):
        ctx.limiter.release()
        logger.warning("Per-IP connection limit exceeded for %s", ip)
        ctx.stats.connection_rejected("ip_limit")
        return 429
    return 0


def release_connection(ctx: WorkerContext, ip: str) -> None:
    ctx.ip_table.release_connection(ip)
    ctx.limiter.release()


def rejection(status: int) -> bytes:
    """受け入れなかった接続に送る応答。"""
    response = HTTPResponse(status)
    response.set_header("Connection", "close")
    if status == 429:
        response.set_header("Retry-After", "1")
    return response.to_bytes()


async def serve_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ctx: WorkerContext,
    ip: str,
    port: int,
) -> None:
    """受け入れ済みの接続を、ALPN で決まったプロトコルで処理して閉じる。"""
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is not None and ssl_object.selected_alpn_protocol() == "h2":
            from .http2 import serve_http2

            await serve_http2(reader, writer, ctx, ip, port)
        else:
            await _Http1Connection(
                reader, writer, ctx, ip, port, "https" if ssl_object else "http"
            ).run()
    except (*_DISCONNECTED, ssl.SSLError, TimeoutError):
        pass
    except Exception:
        logger.exception("Unhandled error in client handler")
    except asyncio.CancelledError:
        # 停止の期限が来た。受信を止めた相手を待つと、終了処理が間に合わない
        writer.transport.abort()
        raise
    finally:
        await _close_writer(writer)


class _Http1Connection:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ctx: WorkerContext,
        ip: str,
        port: int,
        scheme: str,
    ):
        self.reader = reader
        self.writer = writer
        self.ctx = ctx
        self.ip = ip
        self.port = port
        self.scheme = scheme

    async def run(self) -> None:
        stats = self.ctx.stats
        stats.connection_opened("http/1.1")
        try:
            first = True
            while not self.ctx.draining:
                if not await self._serve_one(first):
                    break
                first = False
        finally:
            stats.connection_closed("http/1.1")

    async def _serve_one(self, first: bool) -> bool:
        """1 リクエストを処理する。接続を続けてよければ True。"""
        started = time.monotonic()
        request: Optional[HTTPRequest] = None
        try:
            head = await self._read_head(first)
            if head is None:
                return False
            started = time.monotonic()
            request = parse_request(head, self.ip)
            if request is None or not request.version.startswith("HTTP/1."):
                raise HttpError(400, "MALFORMED_REQUEST_LINE")
            request.scheme = self.scheme
            request.remote_port = self.port
            await self._read_body(request)
        except HttpError as e:
            # 以降のバイト列の境界を信用できないため、応答したら必ず切断する
            logger.info("bad request from %s: %s", self.ip, e)
            response = HTTPResponse(e.status)
            placeholder = request or HTTPRequest("-", "-", "HTTP/1.1", self.ip)
            await self._send(placeholder, response, started, close=True)
            await self._linger()
            return False

        options = [
            option.strip()
            for option in get_header(request.headers, "connection").lower().split(",")
        ]
        for option in options:
            # RFC 9110 §7.6.1: 列挙されたヘッダーはこの接続限り。
            # キャッシュのキーと upstream に送る内容がずれないよう、最初に取り除く
            if option not in ("", "close", "keep-alive"):
                drop_header(request.headers, option)
        response = await process_request(request, self.ctx)
        close = (
            request.version == "HTTP/1.0" or "close" in options or self.ctx.draining
        )
        return await self._send(request, response, started, close)

    async def _read_head(self, first: bool) -> Optional[bytes]:
        reader = self.reader
        idle_timeout = HEADER_TIMEOUT_SECONDS if first else self.ctx.keepalive_timeout
        idle = self.ctx.idle_waits
        waiting = asyncio.timeout(idle_timeout)
        try:
            async with waiting:
                idle.add(waiting)
                start = await reader.read(1)
                # RFC 9112 §2.2: リクエスト行の前の空行は読み飛ばす
                skipped = 0
                while start in (b"\r", b"\n") and skipped < 4:
                    start = await reader.read(1)
                    skipped += 1
        except TimeoutError:
            return None
        finally:
            idle.discard(waiting)
        if not start:
            return None

        try:
            async with asyncio.timeout(HEADER_TIMEOUT_SECONDS):
                return start + await reader.readuntil(b"\r\n\r\n")
        except asyncio.LimitOverrunError:
            raise HttpError(431, "HEADER_TOO_LARGE") from None
        except TimeoutError:
            raise HttpError(408, "HEADER_TIMEOUT") from None
        except asyncio.IncompleteReadError:
            return None

    async def _read_body(self, request: HTTPRequest) -> None:
        """ボディを読み切って request.body に入れる。"""
        headers = request.headers
        encoding = get_header(headers, "transfer-encoding", None)
        length = get_header(headers, "content-length", None)

        if encoding is not None:
            # 両方あるリクエストや HTTP/1.0 の chunked は、前段と長さの解釈が割れる
            if length is not None or request.version == "HTTP/1.0":
                raise HttpError(400, "AMBIGUOUS_BODY_LENGTH")
            if not encoding:
                raise HttpError(400, "EMPTY_TRANSFER_ENCODING")
            if encoding.lower() != "chunked":
                raise HttpError(501, "UNSUPPORTED_TRANSFER_ENCODING")
            await self._send_continue(request)
            request.body = await self._with_body_timeout(self._read_chunked())
            # デコード済みのため後段には渡さない
            drop_header(headers, "transfer-encoding")
            drop_header(headers, "trailer")
            return

        if length is None:
            return
        if not _CONTENT_LENGTH_RE.match(length):
            raise HttpError(400, "INVALID_CONTENT_LENGTH")
        size = int(length)
        if size >= self.ctx.max_body_size:
            logger.warning("Body too large (%s bytes) from %s", size, self.ip)
            raise HttpError(413, "BODY_TOO_LARGE")
        if size:
            await self._send_continue(request)
            request.body = await self._with_body_timeout(self.reader.readexactly(size))

    async def _send_continue(self, request: HTTPRequest) -> None:
        if (
            request.version == "HTTP/1.1"
            and get_header(request.headers, "expect").lower() == "100-continue"
        ):
            self.writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            await self.writer.drain()
        drop_header(request.headers, "expect")

    async def _with_body_timeout(self, read) -> bytes:
        # 遅い回線の大きなアップロードを切らないよう、上限サイズに応じて延ばす
        allowance = BODY_TIMEOUT_SECONDS + self.ctx.max_body_size / (1024 * 1024)
        try:
            async with asyncio.timeout(allowance):
                return await read
        except TimeoutError:
            raise HttpError(408, "BODY_TIMEOUT") from None
        except asyncio.IncompleteReadError:
            raise ConnectionResetError("client closed while sending body") from None

    async def _read_chunked(self) -> bytes:
        reader = self.reader
        limit = self.ctx.max_body_size
        body = bytearray()
        while True:
            line = await self._read_line()
            if len(line) > MAX_CHUNK_LINE_SIZE:
                raise HttpError(400, "CHUNK_LINE_TOO_LONG")
            # chunk-extension は解釈せず捨てる (";ext=value" 等)
            size_text = line.partition(b";")[0].rstrip(b" \t")
            if not _CHUNK_SIZE_RE.match(size_text):
                raise HttpError(400, "INVALID_CHUNK_SIZE")
            size = int(size_text, 16)
            if size == 0:
                break
            if len(body) + size > limit:
                logger.warning("Chunked body too large from %s", self.ip)
                raise HttpError(413, "BODY_TOO_LARGE")
            body += await reader.readexactly(size)
            if await reader.readexactly(2) != b"\r\n":
                raise HttpError(400, "INVALID_CHUNK_TERMINATOR")
        # トレーラーは使わないので空行まで読み飛ばす
        for _ in range(MAX_TRAILER_LINES):
            if not await self._read_line():
                return bytes(body)
        raise HttpError(400, "TOO_MANY_TRAILERS")

    async def _read_line(self) -> bytes:
        try:
            line = (await self.reader.readuntil(b"\r\n"))[:-2]
        except asyncio.LimitOverrunError:
            raise HttpError(400, "LINE_TOO_LONG") from None
        if b"\n" in line or b"\r" in line:
            raise HttpError(400, "BARE_LINE_BREAK")
        return line

    async def _send(
        self,
        request: HTTPRequest,
        response: HTTPResponse,
        started: float,
        close: bool,
    ) -> bool:
        writer = self.writer
        sent = 0
        try:
            stream = response.stream
            fields, body = await response.prepare()
            chunked = False
            if stream is not None and response.stream_length is None:
                # HTTP/1.0 は chunked を解釈できないので、切断で終端を示す
                if request.version == "HTTP/1.0":
                    close = True
                else:
                    chunked = True
                    fields.append(("Transfer-Encoding", "chunked"))
            fields.append(("Connection", "close" if close else "keep-alive"))
            head = response.head_bytes(fields)

            if request.method == "HEAD" or response.status in (204, 304):
                writer.write(head)
            elif stream is None:
                writer.write(head + body)
                sent = len(body)
            else:
                writer.write(head)
                sent = await self._send_stream(stream, chunked, response.stream_length)
            await self._drain()
        except (*_DISCONNECTED, TimeoutError):
            close = True
        except Exception:
            # ヘッダー送信後の失敗は伝えられない。途中で切断して不完全だと示す
            logger.exception("Failed while sending response for %s", request.path)
            writer.transport.abort()
            close = True
        finally:
            await response.aclose()
            finish_request(request, response, self.ctx, started, sent)
        return not close

    async def _send_stream(
        self, stream, chunked: bool, expected: Optional[int]
    ) -> int:
        writer = self.writer
        loop = asyncio.get_running_loop()
        sent = checked = 0

        def check_disconnect() -> None:
            """SSE のように書き込みが無い間は、切断されても書き込みエラーで気づけない。"""
            nonlocal checked, timer
            gone = self.reader.at_eof() or writer.transport.is_closing()
            if gone and sent == checked:
                guard.reschedule(loop.time())
                return
            checked = sent
            timer = loop.call_later(_DISCONNECT_CHECK_SECONDS, check_disconnect)

        timer = loop.call_later(_DISCONNECT_CHECK_SECONDS, check_disconnect)
        try:
            async with asyncio.timeout(None) as guard:
                async for chunk in stream:
                    if not chunk:
                        continue
                    sent += len(chunk)
                    if expected is not None and sent > expected:
                        raise ValueError("stream is longer than its Content-Length")
                    if chunked:
                        writer.write(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
                    else:
                        writer.write(chunk)
                    await self._drain()
        finally:
            timer.cancel()
        if expected is not None and sent != expected:
            raise ValueError("stream is shorter than its Content-Length")
        if chunked:
            writer.write(b"0\r\n\r\n")
        return sent

    async def _drain(self) -> None:
        writer = self.writer
        if not writer.transport.get_write_buffer_size():
            await writer.drain()
            return
        await wait_while_receiving(writer.drain, lambda: -unsent_bytes(writer))

    async def _linger(self) -> None:
        """未読データを残して閉じると RST になり、エラー応答が届かないことがある。"""
        try:
            if self.writer.can_write_eof():
                self.writer.write_eof()
            remaining = _LINGER_MAX_BYTES
            async with asyncio.timeout(_LINGER_SECONDS):
                while remaining > 0:
                    data = await self.reader.read(16384)
                    if not data:
                        return
                    remaining -= len(data)
        except (OSError, TimeoutError, RuntimeError):
            return


def extract_peer(peer: Any) -> tuple[str, int]:
    if isinstance(peer, tuple) and len(peer) >= 2:
        return str(peer[0]), int(peer[1])
    return (str(peer) if peer else "-"), 0


def unsent_bytes(writer: asyncio.StreamWriter) -> int:
    """相手がまだ受け取っていない量。カーネルの送信バッファも含む。"""
    size = writer.transport.get_write_buffer_size()
    sock = writer.get_extra_info("socket")
    try:
        queued = fcntl.ioctl(sock.fileno(), termios.TIOCOUTQ, bytes(4))
    except (AttributeError, OSError, ValueError):
        return size
    return size + int.from_bytes(queued, sys.byteorder)


async def wait_while_receiving(
    wait: Callable[[], Awaitable], delivered: Callable[[], int]
) -> None:
    """wait() を待つ。相手が受信を続けている間は、遅くても期限を延ばす。

    delivered は、相手が受け取るほど増える値を返す。進まなくなったら TimeoutError。
    """
    before = delivered()
    while True:
        try:
            async with asyncio.timeout(WRITE_TIMEOUT_SECONDS):
                await wait()
                return
        except TimeoutError:
            now = delivered()
            if now - before < _MIN_PROGRESS_BYTES:
                raise
            before = now


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    """残りを相手が受け取るのを待って閉じる。"""
    writer.close()
    closed = asyncio.ensure_future(writer.wait_closed())
    # クライアントが先に切断した場合の例外は正常なので捨てる
    closed.add_done_callback(_ignore_result)
    loop = asyncio.get_running_loop()
    before = unsent_bytes(writer)
    deadline = loop.time() + WRITE_TIMEOUT_SECONDS
    try:
        while not closed.done():
            await asyncio.wait({closed}, timeout=_LINGER_SECONDS)
            left = unsent_bytes(writer)
            if not left:
                # すべて届いた。TLS の close_notify が返らなくても、これ以上は待たない
                break
            if loop.time() >= deadline:
                if before - left < _MIN_PROGRESS_BYTES:
                    break
                before, deadline = left, loop.time() + WRITE_TIMEOUT_SECONDS
    finally:
        if not closed.done():
            writer.transport.abort()


def _ignore_result(future: asyncio.Future) -> None:
    if not future.cancelled():
        future.exception()
