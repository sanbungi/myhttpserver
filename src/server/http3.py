"""HTTP/3 (RFC 9114) 接続。QUIC と QPACK は aioquic に任せる。"""

import asyncio
import logging
import socket
from functools import partial

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.asyncio.server import QuicServer
from aioquic.h3.connection import H3_ALPN, ErrorCode, H3Connection
from aioquic.h3.events import (
    DataReceived,
    HeadersReceived,
    ResetReceived,
    StopReceived,
)
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    ConnectionTerminated,
    HandshakeCompleted,
    QuicEvent,
)
from aioquic.quic.retry import QuicRetryTokenHandler

from .context import WorkerContext
from .multiplex import MultiplexedConnection, StreamClosed
from .worker import WRITE_TIMEOUT_SECONDS, admit_connection, release_connection

logger = logging.getLogger(__name__)

# aioquic は送信データを無制限に溜めるため、未確認応答のデータ量をここで抑える
_SEND_HIGH_WATER = 1024 * 1024
_SEND_CHUNK = 64 * 1024
# ハンドシェイク途中の接続がこの数を超えたら、送信元を確かめる Retry を要求する
_RETRY_THRESHOLD = 64
# さらに超えたら新規接続を無視する。送信元を偽装した Initial の洪水への備え
_MAX_PENDING_HANDSHAKES = 1024


class _Http3Connection(MultiplexedConnection):
    version = "HTTP/3"
    protocol_label = "h3"

    def __init__(self, protocol: "_Http3Protocol", ctx: WorkerContext, ip, port):
        super().__init__(ctx, ip, port)
        self.protocol = protocol
        self.quic = protocol.quic_connection
        self.http = H3Connection(self.quic)
        self._writable = asyncio.Event()

    def handle_event(self, event: QuicEvent) -> None:
        for http_event in self.http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                if http_event.is_trailers:
                    self._on_data(http_event.stream_id, b"", http_event.stream_ended)
                else:
                    self._on_headers(
                        http_event.stream_id,
                        http_event.headers,
                        http_event.stream_ended,
                    )
            elif isinstance(http_event, DataReceived):
                self._on_data(
                    http_event.stream_id, http_event.data, http_event.stream_ended
                )
            elif isinstance(http_event, (ResetReceived, StopReceived)):
                self._on_reset(http_event.stream_id)
                if not self.quic.is_closing():
                    self.http.terminate_request(http_event.stream_id)

    def _send_headers(self, stream_id: int, headers, end: bool) -> None:
        self._check_writable(stream_id)
        self.http.send_headers(stream_id, headers, end_stream=end)
        self.protocol.schedule_transmit()

    async def _send_data(self, stream_id: int, data: bytes, end: bool) -> None:
        view = memoryview(data)
        offset = 0
        while True:
            self._check_writable(stream_id)
            size = min(_SEND_CHUNK, len(view) - offset)
            last = offset + size == len(view)
            self.http.send_data(
                stream_id, view[offset : offset + size].tobytes(), end and last
            )
            self.protocol.schedule_transmit()
            offset += size
            if last:
                break
            await self._wait_writable(stream_id)
        if not end:
            await self._wait_writable(stream_id)

    def _check_writable(self, stream_id: int) -> None:
        if self.quic.is_closing() or not self.quic.can_send_stream_data(stream_id):
            raise StreamClosed

    def _unacknowledged(self, stream_id: int) -> int:
        # aioquic に公開 API が無いため、送信バッファの長さを直接見る
        stream = self.quic._streams.get(stream_id)
        return len(stream.sender._buffer) if stream is not None else 0

    async def _wait_writable(self, stream_id: int) -> None:
        while (pending := self._unacknowledged(stream_id)) > _SEND_HIGH_WATER:
            self._writable.clear()
            try:
                async with asyncio.timeout(WRITE_TIMEOUT_SECONDS):
                    while self._unacknowledged(stream_id) >= pending:
                        self._check_writable(stream_id)
                        self._writable.clear()
                        await self._writable.wait()
            except TimeoutError:
                logger.info("HTTP/3 send stalled: ip=%s stream=%s", self.ip, stream_id)
                self._reset_stream(stream_id, internal_error=True)
                raise StreamClosed from None

    def notify_progress(self) -> None:
        self._writable.set()

    def _reset_stream(self, stream_id: int, internal_error: bool) -> None:
        if self.quic.is_closing():
            return
        self.http.terminate_request(
            stream_id,
            error_code=ErrorCode.H3_INTERNAL_ERROR if internal_error else None,
        )
        self.protocol.schedule_transmit()

    def _too_many_resets(self) -> None:
        self.protocol.close(ErrorCode.H3_EXCESSIVE_LOAD)

    def begin_drain(self) -> None:
        if self.quic.is_closing():
            return
        self.http.send_goaway()
        self.protocol.schedule_transmit()
        if not self.streams:
            self._close_after_drain()

    def _on_stream_finished(self) -> None:
        if self.ctx.draining and not self.streams:
            self._close_after_drain()

    def _close_after_drain(self) -> None:
        # 直後に CONNECTION_CLOSE を送ると未送達の応答が捨てられるため、少し待つ
        self.protocol.server.spawn(self._linger_and_close())

    async def _linger_and_close(self) -> None:
        try:
            async with asyncio.timeout(2.0):
                while any(s.sender._buffer for s in self.quic._streams.values()):
                    self._writable.clear()
                    await self._writable.wait()
        except TimeoutError:
            pass
        self.protocol.close(ErrorCode.H3_NO_ERROR)


class _Http3Protocol(QuicConnectionProtocol):
    def __init__(self, *args, server: "Http3Server", **kwargs):
        super().__init__(*args, **kwargs)
        self.server = server
        self._http: _Http3Connection | None = None
        self._pending = True
        server.pending += 1
        server.protocols.add(self)

    def schedule_transmit(self) -> None:
        """同じイベントループ周回の書き込みを 1 回の送信にまとめる。"""
        self._transmit_soon()

    def datagram_received(self, data, addr) -> None:
        super().datagram_received(data, addr)
        if self._http is not None:
            self._http.notify_progress()

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, HandshakeCompleted):
            self._on_handshake()
        elif isinstance(event, ConnectionTerminated):
            self._on_terminated()
        elif self._http is not None:
            self._http.handle_event(event)

    def _settle(self) -> None:
        if self._pending:
            self._pending = False
            self.server.pending -= 1

    def _on_handshake(self) -> None:
        self._settle()
        # ハンドシェイクが済むまで送信元アドレスは偽装できるため、ここで初めて数える
        ctx = self.server.ctx
        address = self._quic.get_peer_address()
        ip, port = str(address[0]), int(address[1])
        if ctx.draining or admit_connection(ctx, ip):
            self._quic.close(error_code=ErrorCode.H3_EXCESSIVE_LOAD)
            return
        self._http = _Http3Connection(self, ctx, ip, port)
        ctx.stats.connection_opened("h3")

    def _on_terminated(self) -> None:
        self._settle()
        self.server.protocols.discard(self)
        http, self._http = self._http, None
        if http is None:
            return
        http.notify_progress()
        ctx = self.server.ctx
        release_connection(ctx, http.ip)
        ctx.stats.connection_closed("h3")
        self.server.spawn(http._cancel_streams())

    def begin_drain(self) -> None:
        if self._http is not None:
            self._http.begin_drain()
        else:
            self.close(ErrorCode.H3_NO_ERROR)


class Http3Server(QuicServer):
    def __init__(self, ctx: WorkerContext, configuration: QuicConfiguration):
        super().__init__(
            configuration=configuration,
            create_protocol=partial(_Http3Protocol, server=self),
        )
        self.ctx = ctx
        self.pending = 0
        self.protocols: set[_Http3Protocol] = set()
        self._retry_handler = QuicRetryTokenHandler()
        self._tasks: set[asyncio.Task] = set()

    def spawn(self, coroutine) -> None:
        task = asyncio.get_running_loop().create_task(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def datagram_received(self, data, addr) -> None:
        # long header (最上位ビット) でバージョンの後ろに宛先 CID が続く
        if data and data[0] & 0x80 and len(data) > 6:
            cid = data[6 : 6 + data[5]]
            if cid not in self._protocols:
                if self.ctx.draining or self.pending >= _MAX_PENDING_HANDSHAKES:
                    return
                self._update_retry()
        super().datagram_received(data, addr)

    def _update_retry(self) -> None:
        if self.pending >= _RETRY_THRESHOLD:
            self._retry = self._retry_handler
        elif self.pending == 0:
            # Retry 済みのクライアントが戻ってくる途中で無効にすると接続に失敗する。
            # 混雑が完全に解けるまで有効のままにする
            self._retry = None

    def begin_drain(self) -> None:
        for protocol in list(self.protocols):
            protocol.begin_drain()

    async def wait_idle(self) -> None:
        for protocol in list(self.protocols):
            await protocol.wait_closed()


async def serve_http3(ctx: WorkerContext, sock: socket.socket) -> Http3Server:
    tls = ctx.server.tls
    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN,
        idle_timeout=ctx.keepalive_timeout,
        max_data=4 * 1024 * 1024,
        max_stream_data=1024 * 1024,
    )
    configuration.load_cert_chain(tls.cert, tls.key)
    _, server = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: Http3Server(ctx, configuration), sock=sock
    )
    ctx.drain_callbacks.add(server.begin_drain)
    return server
