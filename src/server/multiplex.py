"""HTTP/2 と HTTP/3 に共通する、1 接続上の多重ストリーム処理。

フレーミングとフロー制御は派生クラスが担い、ここではリクエストの組み立て、
ボディの上限、応答タスクの寿命、悪用対策を扱う。
"""

import asyncio
import logging
import time
from typing import Iterable, Optional

from .context import WorkerContext
from .pipeline import finish_request, process_request
from .protocol import (
    MAX_HEADER_COUNT,
    HttpError,
    HTTPRequest,
    HTTPResponse,
    escape_non_ascii,
    get_header,
    has_forbidden_control_chars,
    is_token,
    merge_header,
)
from .worker import BODY_TIMEOUT_SECONDS

logger = logging.getLogger(__name__)

Headers = Iterable[tuple[bytes, bytes]]

MAX_CONCURRENT_STREAMS = 100
# 応答前の取り消しを続けて許す数と、1 秒ごとに回復する数。
# 使い切ったら接続を切る (CVE-2023-44487 対策)
MAX_CLIENT_RESETS = 200
CLIENT_RESETS_PER_SECOND = 50
# 受信途中と処理中のボディが 1 接続で占有できるメモリの下限値
_MIN_BUFFERED_LIMIT = 16 * 1024 * 1024

# 同時に処理する数。受信しない応答がファイルやメモリを占有できる上限になる
_MAX_HANDLING = 50

_CONNECTION_SPECIFIC = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    }
)


class StreamClosed(Exception):
    """相手がストリームか接続を閉じ、応答を送れなくなった。"""


def build_request(
    headers: Headers, version: str, remote_addr: str, remote_port: int
) -> HTTPRequest:
    """疑似ヘッダーを含むヘッダー一覧から HTTPRequest を作る。違反は HttpError。"""
    pseudo: dict[str, str] = {}
    fields: dict[str, str] = {}
    names: dict[str, str] = {}
    for count, (raw_name, raw_value) in enumerate(headers):
        if count > MAX_HEADER_COUNT:
            raise HttpError(431, "TOO_MANY_HEADERS")
        name = bytes(raw_name).decode("latin-1")
        value = bytes(raw_value).decode("latin-1").strip(" \t")
        if has_forbidden_control_chars(value):
            raise HttpError(400, "CONTROL_CHAR_IN_HEADER")
        if name.startswith(":"):
            if fields or name in pseudo:
                raise HttpError(400, "MISPLACED_PSEUDO_HEADER")
            pseudo[name] = value
            continue
        if not is_token(name) or name != name.lower():
            raise HttpError(400, "MALFORMED_HEADER")
        if name in _CONNECTION_SPECIFIC:
            raise HttpError(400, "CONNECTION_SPECIFIC_HEADER")
        merge_header(fields, names, name, value)

    if set(pseudo) - {":method", ":scheme", ":authority", ":path"}:
        # ":protocol" (拡張 CONNECT) を含む未対応の疑似ヘッダー
        raise HttpError(501, "UNSUPPORTED_PSEUDO_HEADER")
    method = pseudo.get(":method", "")
    if method == "CONNECT":
        raise HttpError(501, "CONNECT_NOT_SUPPORTED")
    path = pseudo.get(":path", "")
    if pseudo.get(":scheme") not in ("http", "https"):
        raise HttpError(400, "INVALID_SCHEME")
    if not path.startswith("/") and not (path == "*" and method == "OPTIONS"):
        raise HttpError(400, "INVALID_PATH")
    if any(char in path for char in " \t"):
        raise HttpError(400, "INVALID_PATH")

    # RFC 9113 §8.3.1: :authority を優先し、食い違う Host は受け付けない
    authority = pseudo.get(":authority", "")
    host = fields.get("host", "")
    if authority and host and authority.lower() != host.lower():
        raise HttpError(400, "HOST_AUTHORITY_MISMATCH")
    if authority:
        fields["host"] = authority

    return HTTPRequest(
        method=method,
        path=escape_non_ascii(path),
        version=version,
        remote_addr=remote_addr,
        headers=fields,
        # TLS 上でしか提供しないので、クライアントの申告には依存しない
        scheme="https",
        remote_port=remote_port,
    )


def encode_response_headers(
    status: int, fields: list[tuple[str, str]]
) -> list[tuple[bytes, bytes]]:
    encoded = [(b":status", str(status).encode("ascii"))]
    for key, value in fields:
        name = key.lower()
        if name in _CONNECTION_SPECIFIC:
            continue
        encoded.append(
            (
                name.encode("ascii", errors="ignore"),
                value.strip(" \t").encode("utf-8", errors="surrogateescape"),
            )
        )
    return encoded


class _Stream:
    __slots__ = (
        "id",
        "request",
        "body",
        "buffered",
        "error",
        "ended",
        "task",
        "timer",
        "started",
    )

    def __init__(self, stream_id: int, request: HTTPRequest):
        self.id = stream_id
        self.request = request
        self.body = bytearray()
        self.buffered = 0  # 接続の _buffered に数えている量
        self.error = 0  # 0 以外なら、処理せずこのステータスを返す
        self.ended = False  # リクエストを最後まで受信した
        self.task: Optional[asyncio.Task] = None
        self.timer: Optional[asyncio.TimerHandle] = None
        self.started = time.monotonic()


class MultiplexedConnection:
    version = ""
    protocol_label = ""

    def __init__(self, ctx: WorkerContext, ip: str, port: int):
        self.ctx = ctx
        self.ip = ip
        self.port = port
        self.streams: dict[int, _Stream] = {}
        self._buffered = 0
        self._buffered_limit = max(_MIN_BUFFERED_LIMIT, 2 * ctx.max_body_size)
        self._resets_left = float(MAX_CLIENT_RESETS)
        self._last_reset = time.monotonic()
        self._handling = asyncio.Semaphore(_MAX_HANDLING)

    # -- 派生クラスが実装する送信側 --------------------------------------

    def _send_headers(self, stream_id: int, headers, end: bool) -> None:
        raise NotImplementedError

    async def _send_data(self, stream_id: int, data: bytes, end: bool) -> None:
        """フロー制御に従って送る。送れなくなったら StreamClosed。"""
        raise NotImplementedError

    def _reset_stream(self, stream_id: int, internal_error: bool) -> None:
        """internal_error=False は、応答を終えたので残りの受信を断る場合。"""
        raise NotImplementedError

    def _too_many_resets(self) -> None:
        raise NotImplementedError

    # -- 受信イベント ----------------------------------------------------

    def _on_headers(self, stream_id: int, headers: Headers, ended: bool) -> None:
        try:
            request = build_request(headers, self.version, self.ip, self.port)
            error = 0
        except HttpError as e:
            logger.info("bad %s request from %s: %s", self.version, self.ip, e)
            request = HTTPRequest("-", "-", self.version, self.ip)
            error = e.status
        stream = self.streams[stream_id] = _Stream(stream_id, request)
        stream.ended = ended
        if not error:
            length = get_header(request.headers, "content-length")
            if length.isdigit() and int(length[:19]) >= self.ctx.max_body_size:
                error = 413
        if error:
            stream.error = error
            self._start(stream)
        elif ended:
            self._start(stream)
        else:
            timeout = BODY_TIMEOUT_SECONDS + self.ctx.max_body_size / (1024 * 1024)
            stream.timer = asyncio.get_running_loop().call_later(
                timeout, self._fail_body, stream, 408
            )

    def _on_data(self, stream_id: int, data: bytes, ended: bool) -> None:
        stream = self.streams.get(stream_id)
        if stream is None:
            return
        stream.ended = stream.ended or ended
        if stream.task is not None:
            # すでに応答中 (413 など)。残りのボディは捨てる
            return
        if len(stream.body) + len(data) > self.ctx.max_body_size:
            self._fail_body(stream, 413)
            return
        if self._buffered + len(data) > self._buffered_limit:
            self._fail_body(stream, 503)
            return
        stream.body += data
        stream.buffered += len(data)
        self._buffered += len(data)
        if ended:
            self._start(stream)

    def _on_reset(self, stream_id: int) -> None:
        """相手がリクエストを取り消した。"""
        stream = self.streams.get(stream_id)
        if stream is None:
            return
        now = time.monotonic()
        recovered = (now - self._last_reset) * CLIENT_RESETS_PER_SECOND
        self._resets_left = min(MAX_CLIENT_RESETS, self._resets_left + recovered) - 1
        self._last_reset = now
        if stream.task is not None:
            stream.task.cancel()
        else:
            self._forget(stream)
        if self._resets_left < 0:
            logger.warning("Too many stream resets from %s", self.ip)
            self._too_many_resets()

    def _fail_body(self, stream: _Stream, status: int) -> None:
        if stream.task is None:
            stream.error = status
            self._start(stream)

    def _start(self, stream: _Stream) -> None:
        if stream.timer is not None:
            stream.timer.cancel()
            stream.timer = None
        stream.started = time.monotonic()
        if stream.error:
            self._release_body(stream)
        else:
            # 処理を待つ間もメモリを占めるので、_buffered からは終わるまで引かない
            stream.request.body = bytes(stream.body)
            stream.body = bytearray()
        stream.task = asyncio.create_task(self._serve(stream))
        # 開始前に取り消されたタスクは finally も実行されないので、後始末は外から行う
        stream.task.add_done_callback(lambda _: self._finish(stream))

    def _finish(self, stream: _Stream) -> None:
        self._forget(stream)
        self._on_stream_finished()

    def _forget(self, stream: _Stream) -> None:
        if stream.timer is not None:
            stream.timer.cancel()
        self._release_body(stream)
        self.streams.pop(stream.id, None)

    def _release_body(self, stream: _Stream) -> None:
        self._buffered -= stream.buffered
        stream.buffered = 0
        stream.body = bytearray()
        stream.request.body = b""

    # -- 応答 ------------------------------------------------------------

    async def _serve(self, stream: _Stream) -> None:
        request = stream.request
        request.connection = id(self)
        response: Optional[HTTPResponse] = None
        sent = 0
        admitted = False
        try:
            await self._handling.acquire()
            admitted = True
            if stream.error:
                response = HTTPResponse(stream.error)
            else:
                response = await process_request(request, self.ctx)
            sent = await self._send_response(stream, response)
            if not stream.ended:
                self._reset_stream(stream.id, internal_error=False)
        except StreamClosed:
            pass
        except asyncio.CancelledError:
            # 相手の取り消しか接続の終了。どちらも応答を届ける先がない
            pass
        except Exception:
            logger.exception("Failed while sending response for %s", request.path)
            self._reset_stream(stream.id, internal_error=True)
        finally:
            if response is not None:
                await response.aclose()
                finish_request(request, response, self.ctx, stream.started, sent)
            if admitted:
                self._handling.release()

    async def _send_response(self, stream: _Stream, response: HTTPResponse) -> int:
        body_stream = response.stream
        fields, body = await response.prepare()
        headers = encode_response_headers(response.status, fields)

        if stream.request.method == "HEAD" or response.status in (204, 304):
            self._send_headers(stream.id, headers, end=True)
            return 0
        if body_stream is None:
            self._send_headers(stream.id, headers, end=not body)
            if body:
                await self._send_data(stream.id, body, end=True)
            return len(body)

        self._send_headers(stream.id, headers, end=False)
        sent = 0
        async for chunk in body_stream:
            if chunk:
                sent += len(chunk)
                await self._send_data(stream.id, chunk, end=False)
        if response.stream_length is not None and sent != response.stream_length:
            raise ValueError("stream length does not match its Content-Length")
        await self._send_data(stream.id, b"", end=True)
        return sent

    def _on_stream_finished(self) -> None:
        """応答を 1 つ終えるたびに呼ばれる。"""

    async def _cancel_streams(self) -> None:
        streams = list(self.streams.values())
        tasks = [stream.task for stream in streams if stream.task is not None]
        for stream in streams:
            if stream.task is None:
                self._forget(stream)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
