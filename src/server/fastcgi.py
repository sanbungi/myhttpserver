"""FastCGI 1.0 (responder) のレコード層とコネクションプール。

params の値は 1 文字 1 バイト (latin-1) として送る。latin-1 に収まらない値は UTF-8 になる。
"""

import asyncio
import logging
import struct
from typing import Optional

from .config_model import FastCGIConfig

logger = logging.getLogger(__name__)

FCGI_VERSION = 1

FCGI_BEGIN_REQUEST = 1
FCGI_ABORT_REQUEST = 2
FCGI_END_REQUEST = 3
FCGI_PARAMS = 4
FCGI_STDIN = 5
FCGI_STDOUT = 6
FCGI_STDERR = 7

FCGI_RESPONDER = 1
FCGI_KEEP_CONN = 1

FCGI_REQUEST_COMPLETE = 0
FCGI_OVERLOADED = 2

_HEADER = struct.Struct("!BBHHBx")
_BEGIN_BODY = struct.Struct("!HB5x")
_END_BODY = struct.Struct("!IB3x")
_PADDING = tuple(b"\x00" * n for n in range(8))
_MAX_CONTENT = 0xFFFF
# パディングが要らない 8 の倍数
_STDIN_CHUNK = 0xFFF8
# これ以下のボディは transport のバッファに一括で積み、送信タスクを作らない
_INLINE_BODY = 64 * 1024
_READ_SIZE = 64 * 1024
_MAX_STDERR_LOG = 4096
# 待機中の接続は FPM の子プロセスを 1 つ占有し続けるので、長くは持たない
_IDLE_TIMEOUT = 10.0
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"})


class FastCGIError(Exception):
    pass


class FastCGIConnectError(FastCGIError):
    pass


class FastCGITimeout(FastCGIError):
    pass


class FastCGIProtocolError(FastCGIError):
    pass


class FastCGIConnectionClosed(FastCGIProtocolError):
    """END_REQUEST より前に接続が切れた。"""


class FastCGIPoolExhausted(FastCGIError):
    pass


def encode_record(record_type: int, request_id: int, content: bytes = b"") -> bytes:
    length = len(content)
    padding = -length & 7
    header = _HEADER.pack(FCGI_VERSION, record_type, request_id, length, padding)
    return b"".join((header, content, _PADDING[padding]))


def encode_stream(record_type: int, request_id: int, data: bytes) -> bytes:
    """data を必要な数のレコードに分け、終端の空レコードを付ける。"""
    view = memoryview(data)
    records = [
        encode_record(record_type, request_id, view[offset : offset + _STDIN_CHUNK])
        for offset in range(0, len(data), _STDIN_CHUNK)
    ]
    records.append(encode_record(record_type, request_id))
    return b"".join(records)


def _encode_text(value: str) -> bytes:
    try:
        return value.encode("latin-1")
    except UnicodeEncodeError:
        return value.encode("utf-8", errors="surrogateescape")


def _encode_length(length: int) -> bytes:
    if length < 128:
        return bytes((length,))
    return (length | 0x80000000).to_bytes(4, "big")


def encode_params(params: dict[str, str]) -> bytes:
    parts: list[bytes] = []
    for name, value in params.items():
        raw_name, raw_value = _encode_text(name), _encode_text(value)
        parts.append(_encode_length(len(raw_name)))
        parts.append(_encode_length(len(raw_value)))
        parts.append(raw_name)
        parts.append(raw_value)
    return b"".join(parts)


def parse_address(address: str) -> tuple[Optional[str], Optional[str], int]:
    """(unix_path, host, port) を返す。不正なら ValueError。"""
    if address.startswith("unix:"):
        path = address[5:]
        if not path:
            raise ValueError(f"invalid FastCGI address: {address!r}")
        return path, None, 0
    host, colon, port = address.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    elif ":" in host:
        host = ""
    if not colon or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"invalid FastCGI address: {address!r}")
    return None, host, int(port)


class _Connection:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer
        self.buffer = bytearray()
        self.request_id = 0
        self.expiry: Optional[asyncio.TimerHandle] = None

    def next_request_id(self) -> int:
        # 前のリクエストの残りレコードを取り違えないよう、毎回変える
        self.request_id = self.request_id % 0xFFFF + 1
        return self.request_id

    def usable(self) -> bool:
        return not (
            self.writer.is_closing()
            or self.reader.at_eof()
            or self.reader.exception() is not None
            or self.buffer
            or getattr(self.reader, "_buffer", None)
        )

    def close(self) -> None:
        transport = self.writer.transport
        # 未送信分があると close() は相手が読むまで閉じない
        if transport.get_write_buffer_size():
            transport.abort()
        else:
            self.writer.close()


class FastCGIResponse:
    """1 リクエスト分の STDOUT を返すイテレータ。終わったら aclose() する。"""

    def __init__(self, pool: "FastCGIPool", conn: _Connection):
        self._pool = pool
        self._conn: Optional[_Connection] = conn
        self._request_id = conn.next_request_id()
        self._send_task: Optional[asyncio.Task] = None
        self._send_failed = False
        self._last_send = 0.0
        self._stderr = bytearray()
        self._first = b""
        self.received = False  # 応答を 1 バイトでも受け取ったか

    async def _start(self, params: bytes, body: bytes) -> None:
        conn = self._conn
        request_id = self._request_id
        flags = FCGI_KEEP_CONN if self._pool.config.keep_alive else 0
        head = encode_record(
            FCGI_BEGIN_REQUEST, request_id, _BEGIN_BODY.pack(FCGI_RESPONDER, flags)
        ) + encode_stream(FCGI_PARAMS, request_id, params)
        if len(body) <= _INLINE_BODY:
            conn.writer.write(head + encode_stream(FCGI_STDIN, request_id, body))
        else:
            conn.writer.write(head)
            # STDOUT を読まずに送り切ろうとすると、双方のバッファが詰まって止まる
            self._send_task = asyncio.create_task(self._send_body(conn, body))
        self._first = await self._read_output()

    async def _send_body(self, conn: _Connection, body: bytes) -> None:
        loop = asyncio.get_running_loop()
        view = memoryview(body)
        try:
            for offset in range(0, len(body), _STDIN_CHUNK):
                conn.writer.write(
                    encode_record(
                        FCGI_STDIN,
                        self._request_id,
                        view[offset : offset + _STDIN_CHUNK],
                    )
                )
                await conn.writer.drain()
                self._last_send = loop.time()
            conn.writer.write(encode_record(FCGI_STDIN, self._request_id))
            await conn.writer.drain()
        except (OSError, RuntimeError):  # uvloop は閉じた transport に RuntimeError
            # 切断の扱いは読み取り側で決める
            self._send_failed = True

    def __aiter__(self):
        return self

    async def __anext__(self) -> bytes:
        if self._first:
            first, self._first = self._first, b""
            return first
        if self._conn is None:
            raise StopAsyncIteration
        try:
            chunk = await self._read_output()
        except BaseException:
            await self.aclose()
            raise
        if not chunk:
            raise StopAsyncIteration
        return chunk

    async def _read_output(self) -> bytes:
        """次の STDOUT を返す。END_REQUEST に達したら接続を手放して b"" を返す。"""
        while True:
            record_type, request_id, content = await self._read_record()
            if request_id != self._request_id:
                if request_id == 0:  # management record
                    continue
                raise FastCGIProtocolError(f"unexpected request id {request_id}")
            if record_type == FCGI_STDOUT:
                if content:
                    return content
            elif record_type == FCGI_STDERR:
                room = _MAX_STDERR_LOG - len(self._stderr)
                if room > 0:
                    self._stderr += content[:room]
            elif record_type == FCGI_END_REQUEST:
                self._finish(content)
                return b""
            else:
                raise FastCGIProtocolError(f"unexpected record type {record_type}")

    async def _read_record(self) -> tuple[int, int, bytes]:
        conn = self._conn
        buffer = conn.buffer
        timeout = self._pool.config.timeout or None
        while True:
            if len(buffer) >= _HEADER.size:
                version, record_type, request_id, length, padding = _HEADER.unpack_from(
                    buffer
                )
                if version != FCGI_VERSION:
                    raise FastCGIProtocolError(f"unsupported version {version}")
                end = _HEADER.size + length
                if len(buffer) >= end + padding:
                    content = bytes(buffer[_HEADER.size : end])
                    del buffer[: end + padding]
                    return record_type, request_id, content
            try:
                async with asyncio.timeout(timeout):
                    data = await conn.reader.read(_READ_SIZE)
            except TimeoutError:
                # 大きなボディの送信が進んでいる間は、応答が無くても待つ
                if (
                    self._send_task is not None
                    and not self._send_task.done()
                    and asyncio.get_running_loop().time() - self._last_send < timeout
                ):
                    continue
                raise FastCGITimeout(f"no data for {timeout}s") from None
            except OSError as e:
                raise FastCGIConnectionClosed(f"connection lost: {e}") from e
            if not data:
                raise FastCGIConnectionClosed("connection closed before END_REQUEST")
            self.received = True
            buffer += data

    def _finish(self, content: bytes) -> None:
        if len(content) != _END_BODY.size:
            raise FastCGIProtocolError("malformed END_REQUEST")
        app_status, protocol_status = _END_BODY.unpack(content)
        if protocol_status == FCGI_OVERLOADED:
            raise FastCGIPoolExhausted("application is overloaded")
        if protocol_status != FCGI_REQUEST_COMPLETE:
            raise FastCGIProtocolError(f"request rejected: status {protocol_status}")
        if app_status:
            logger.warning("FastCGI application exited with status %d", app_status)
        reusable = (
            self._pool.config.keep_alive
            and not self._send_failed
            and (self._send_task is None or self._send_task.done())
            and self._conn.usable()
        )
        self._detach(reusable)

    def _detach(self, reusable: bool) -> None:
        conn, self._conn = self._conn, None
        if conn is None:
            return
        if self._send_task is not None:
            self._send_task.cancel()
            self._send_task = None
        if self._stderr:
            message = self._stderr.decode("utf-8", errors="replace")
            logger.warning(
                "FastCGI stderr: %s", message.encode("unicode_escape").decode()
            )
            self._stderr.clear()
        self._pool._release(conn, reusable)

    def _discard(self) -> None:
        """スロットを保持したまま、壊れた接続だけを捨てる。"""
        conn, self._conn = self._conn, None
        if self._send_task is not None:
            self._send_task.cancel()
        conn.close()

    async def aclose(self) -> None:
        self._first = b""
        conn = self._conn
        if conn is not None:
            if not conn.writer.is_closing():
                conn.writer.write(encode_record(FCGI_ABORT_REQUEST, self._request_id))
            self._detach(False)


class FastCGIPool:
    def __init__(self, config: FastCGIConfig):
        self.config = config
        self._unix_path, self._host, self._port = parse_address(config.address)
        self._slots = asyncio.Semaphore(config.max_connections)
        self._idle: list[_Connection] = []
        self._closed = False

    async def request(self, params: dict[str, str], body: bytes) -> FastCGIResponse:
        """送信して最初の出力まで待つ。失敗は FastCGIError。"""
        encoded = encode_params(params)
        try:
            async with asyncio.timeout(self.config.connect_timeout or None):
                await self._slots.acquire()
        except TimeoutError:
            raise FastCGIPoolExhausted("no free FastCGI connection") from None

        response: Optional[FastCGIResponse] = None
        try:
            conn = self._take_idle()
            reused = conn is not None
            while True:
                if conn is None:
                    conn = await self._connect()
                response = FastCGIResponse(self, conn)
                try:
                    await response._start(encoded, body)
                    return response
                except FastCGIConnectionClosed:
                    # 使い回した接続が相手側で閉じられていた場合だけ、安全なら一度やり直す
                    if not (
                        reused
                        and not response.received
                        and params.get("REQUEST_METHOD") in _IDEMPOTENT_METHODS
                    ):
                        raise
                response._discard()
                conn = response = None
                reused = False
        except BaseException:
            if response is None:
                self._slots.release()
            elif response._conn is not None:
                await response.aclose()
            raise

    def _take_idle(self) -> Optional[_Connection]:
        while self._idle:
            conn = self._idle.pop()
            conn.expiry.cancel()
            if conn.usable():
                return conn
            conn.close()
        return None

    async def _connect(self) -> _Connection:
        try:
            async with asyncio.timeout(self.config.connect_timeout or None):
                if self._unix_path is not None:
                    streams = await asyncio.open_unix_connection(self._unix_path)
                else:
                    streams = await asyncio.open_connection(self._host, self._port)
        except (OSError, TimeoutError) as e:
            raise FastCGIConnectError(
                f"cannot connect to {self.config.address}: {e!r}"
            ) from e
        return _Connection(*streams)

    def _release(self, conn: _Connection, reusable: bool) -> None:
        if reusable and not self._closed:
            conn.expiry = asyncio.get_running_loop().call_later(
                _IDLE_TIMEOUT, self._expire, conn
            )
            self._idle.append(conn)
        else:
            conn.close()
        self._slots.release()

    def _expire(self, conn: _Connection) -> None:
        if conn in self._idle:
            self._idle.remove(conn)
            conn.close()

    async def aclose(self) -> None:
        self._closed = True
        idle, self._idle = self._idle, []
        for conn in idle:
            conn.expiry.cancel()
            conn.close()
