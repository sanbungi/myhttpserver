"""HTTP/2 (RFC 9113) 接続。フレーミングと HPACK は h2 に任せる。"""

import asyncio
import logging
import time
from typing import Optional

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import h2.settings
from hyperframe.frame import GoAwayFrame

from .context import WorkerContext
from .multiplex import MAX_CONCURRENT_STREAMS, MultiplexedConnection, StreamClosed
from .worker import HEADER_TIMEOUT_SECONDS, unsent_bytes, wait_while_receiving

logger = logging.getLogger(__name__)

_READ_SIZE = 64 * 1024
_STREAM_WINDOW = 1024 * 1024
_CONNECTION_WINDOW = 4 * 1024 * 1024
_MAX_HEADER_LIST_SIZE = 64 * 1024
# 応答を伴わない制御フレームだけを送り続ける接続を切るための上限
_MAX_IDLE_FRAMES = 10_000


class _Http2Connection(MultiplexedConnection):
    version = "HTTP/2"
    protocol_label = "h2"

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ctx: WorkerContext,
        ip: str,
        port: int,
    ):
        super().__init__(ctx, ip, port)
        self.reader = reader
        self.writer = writer
        self.conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding=None)
        )
        self.conn.local_settings = h2.settings.Settings(
            client=False,
            initial_values={
                h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: MAX_CONCURRENT_STREAMS,
                h2.settings.SettingCodes.MAX_HEADER_LIST_SIZE: _MAX_HEADER_LIST_SIZE,
                h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: _STREAM_WINDOW,
            },
        )
        self._window_waiters: dict[int, asyncio.Event] = {}
        self._closing = False
        self._written = 0
        self._waiting: Optional[asyncio.Timeout] = None
        self._last_activity = time.monotonic()
        self._control_events = 0

    async def run(self) -> None:
        stats = self.ctx.stats
        stats.connection_opened(self.protocol_label)
        self.ctx.drain_callbacks.add(self._begin_drain)
        try:
            self.conn.initiate_connection()
            self.conn.increment_flow_control_window(_CONNECTION_WINDOW - 65535)
            await self._flush_and_drain()
            if self.ctx.draining:
                self._begin_drain()
            await self._read_loop()
        finally:
            self._closing = True
            self.ctx.drain_callbacks.discard(self._begin_drain)
            for event in self._window_waiters.values():
                event.set()
            await self._cancel_streams()
            stats.connection_closed(self.protocol_label)

    async def _read_loop(self) -> None:
        first = True
        while not self._closing:
            timeout = HEADER_TIMEOUT_SECONDS if first else self.ctx.keepalive_timeout
            try:
                async with asyncio.timeout(timeout) as self._waiting:
                    data = await self.reader.read(_READ_SIZE)
            except TimeoutError:
                if self._closing:
                    return
                if self.streams:
                    continue
                self._send_goaway(h2.errors.ErrorCodes.NO_ERROR)
                return
            finally:
                self._waiting = None
            if not data:
                return
            first = False

            try:
                events = self.conn.receive_data(data)
            except h2.exceptions.ProtocolError as e:
                logger.info("HTTP/2 protocol error from %s: %s", self.ip, e)
                # h2 が送信バッファに用意した GOAWAY を届けてから切る
                await self._flush_and_drain()
                return
            for event in events:
                if not self._handle_event(event):
                    await self._flush_and_drain()
                    return
            # 読まない相手へ PING や SETTINGS の応答を溜め込まないよう、ここで待つ
            await self._flush_and_drain()

            # PING で延命するだけの接続は、最後の応答からの経過時間で閉じる
            idle = time.monotonic() - self._last_activity
            if not self.streams and idle > self.ctx.keepalive_timeout:
                self._send_goaway(h2.errors.ErrorCodes.NO_ERROR)
                return

    def _handle_event(self, event: h2.events.Event) -> bool:
        """接続を続けるなら True。"""
        if isinstance(event, h2.events.RequestReceived):
            self._control_events = 0
            if self.ctx.draining:
                self._refuse(event.stream_id)
            else:
                self._on_headers(
                    event.stream_id, event.headers, event.stream_ended is not None
                )
        elif isinstance(event, h2.events.DataReceived):
            if event.flow_controlled_length:
                self.conn.acknowledge_received_data(
                    event.flow_controlled_length, event.stream_id
                )
            if event.data:
                self._control_events = 0
            self._on_data(event.stream_id, event.data, event.stream_ended is not None)
        elif isinstance(event, h2.events.TrailersReceived):
            self._on_data(event.stream_id, b"", True)
        elif isinstance(event, h2.events.StreamReset):
            self._wake(event.stream_id)
            self._on_reset(event.stream_id)
        elif isinstance(event, h2.events.WindowUpdated):
            self._wake(event.stream_id)
        elif isinstance(event, h2.events.RemoteSettingsChanged):
            self._wake(0)
        elif isinstance(event, h2.events.ConnectionTerminated):
            return False

        self._control_events += 1
        if self._control_events > _MAX_IDLE_FRAMES and not self.streams:
            logger.warning("HTTP/2 control frame flood from %s", self.ip)
            self._send_goaway(h2.errors.ErrorCodes.ENHANCE_YOUR_CALM)
        return not self._closing

    # -- 送信 --------------------------------------------------------------

    def _flush(self) -> None:
        data = self.conn.data_to_send()
        if data:
            self._written += len(data)
            self.writer.write(data)

    async def _flush_and_drain(self) -> None:
        self._flush()
        if self.writer.transport.get_write_buffer_size():
            await wait_while_receiving(self.writer.drain, self._delivered)
        else:
            await self.writer.drain()

    def _delivered(self) -> int:
        return self._written - unsent_bytes(self.writer)

    def _send_headers(self, stream_id: int, headers, end: bool) -> None:
        try:
            self.conn.send_headers(stream_id, headers, end_stream=end)
        except h2.exceptions.ProtocolError as e:
            raise StreamClosed from e
        self._flush()

    async def _send_data(self, stream_id: int, data: bytes, end: bool) -> None:
        view = memoryview(data)
        offset = 0
        try:
            while offset < len(view):
                window = self.conn.local_flow_control_window(stream_id)
                if window <= 0:
                    await self._wait_window(stream_id)
                    continue
                size = min(window, self.conn.max_outbound_frame_size, len(view) - offset)
                last = end and offset + size == len(view)
                self.conn.send_data(
                    stream_id, view[offset : offset + size].tobytes(), end_stream=last
                )
                offset += size
                await self._flush_and_drain()
            if end and not len(view):
                self.conn.end_stream(stream_id)
                await self._flush_and_drain()
        except (h2.exceptions.ProtocolError, OSError) as e:
            raise StreamClosed from e
        except TimeoutError as e:
            # 受信を止めた相手がストリームとメモリを占有し続けるのを防ぐ
            logger.info("HTTP/2 send stalled: ip=%s stream=%s", self.ip, stream_id)
            self._reset_stream(stream_id, internal_error=True)
            raise StreamClosed from e

    async def _wait_window(self, stream_id: int) -> None:
        event = self._window_waiters.setdefault(stream_id, asyncio.Event())
        event.clear()
        try:
            await wait_while_receiving(event.wait, self._delivered)
        finally:
            self._window_waiters.pop(stream_id, None)
        if self._closing:
            raise StreamClosed

    def _wake(self, stream_id: int) -> None:
        """stream_id が 0 か None なら接続全体のウィンドウが動いたことを示す。"""
        if stream_id:
            event = self._window_waiters.get(stream_id)
            if event is not None:
                event.set()
            return
        for event in self._window_waiters.values():
            event.set()

    def _reset_stream(self, stream_id: int, internal_error: bool) -> None:
        code = (
            h2.errors.ErrorCodes.INTERNAL_ERROR
            if internal_error
            else h2.errors.ErrorCodes.NO_ERROR
        )
        self._try_reset(stream_id, code)

    def _refuse(self, stream_id: int) -> None:
        self._try_reset(stream_id, h2.errors.ErrorCodes.REFUSED_STREAM)

    def _try_reset(self, stream_id: int, code: h2.errors.ErrorCodes) -> None:
        try:
            self.conn.reset_stream(stream_id, code)
        except h2.exceptions.ProtocolError:
            return
        self._flush()

    # -- 終了 --------------------------------------------------------------

    def _too_many_resets(self) -> None:
        self._send_goaway(h2.errors.ErrorCodes.ENHANCE_YOUR_CALM)

    def _send_goaway(self, code: h2.errors.ErrorCodes) -> None:
        self._closing = True
        try:
            self.conn.close_connection(code)
        except h2.exceptions.ProtocolError:
            return
        self._flush()

    def _begin_drain(self) -> None:
        """新規ストリームを断り、処理中の応答を終えてから閉じる。"""
        # conn.close_connection() は以後の送信も禁じるため、GOAWAY だけを直接送る
        frame = GoAwayFrame(
            stream_id=0, last_stream_id=self.conn.highest_inbound_stream_id
        )
        self._flush()
        self.writer.write(frame.serialize())
        if not self.streams:
            self._close_transport()

    def _on_stream_finished(self) -> None:
        self._last_activity = time.monotonic()
        if self.ctx.draining and not self.streams:
            self._close_transport()

    def _close_transport(self) -> None:
        """読み取りをやめさせる。送り残しは接続を閉じるときに送られる。"""
        self._closing = True
        if self._waiting is not None:
            self._waiting.reschedule(asyncio.get_running_loop().time())


async def serve_http2(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ctx: WorkerContext,
    ip: str,
    port: int,
) -> None:
    await _Http2Connection(reader, writer, ctx, ip, port).run()
