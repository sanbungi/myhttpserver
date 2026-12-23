"""テスト用の小さな FastCGI responder。

クライアント実装の誤りを写さないよう、レコードの処理は独立に書く。
"""

import asyncio
import hashlib
import json
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field


def record(kind: int, request_id: int, content: bytes = b"", padding: int = 0) -> bytes:
    return (
        bytes((1, kind))
        + request_id.to_bytes(2, "big")
        + len(content).to_bytes(2, "big")
        + bytes((padding, 0))
        + content
        + b"\x00" * padding
    )


def decode_pairs(data: bytes) -> dict[str, str]:
    pairs: dict[str, str] = {}
    position = 0

    def length() -> int:
        nonlocal position
        if data[position] < 128:
            position += 1
            return data[position - 1]
        value = int.from_bytes(data[position : position + 4], "big") & 0x7FFFFFFF
        position += 4
        return value

    while position < len(data):
        name_length, value_length = length(), length()
        name = data[position : position + name_length]
        position += name_length
        value = data[position : position + value_length]
        position += value_length
        assert len(name) == name_length and len(value) == value_length
        pairs[name.decode("latin-1")] = value.decode("latin-1")
    return pairs


@dataclass
class FcgiRequest:
    request_id: int
    flags: int
    connection: int  # 何本目の接続か (1 始まり)
    sequence: int  # その接続で何件目か (1 始まり)
    params: dict[str, str] = field(default_factory=dict)
    stdin: bytes = b""


class Connection:
    def __init__(self, responder, reader, writer, number: int):
        self.responder = responder
        self.reader = reader
        self.writer = writer
        self.number = number
        self.request_id = 0
        self.closed = False

    async def read_record(self) -> tuple[int, int, bytes]:
        header = await self.reader.readexactly(8)
        assert header[0] == 1
        length = int.from_bytes(header[4:6], "big")
        data = await self.reader.readexactly(length + header[6])
        return header[1], int.from_bytes(header[2:4], "big"), data[:length]

    async def send_raw(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def stdout(self, data: bytes) -> None:
        for offset in range(0, len(data), 30000):
            chunk = data[offset : offset + 30000]
            await self.send_raw(record(6, self.request_id, chunk, -len(chunk) & 7))

    async def stderr(self, data: bytes) -> None:
        await self.send_raw(record(7, self.request_id, data))

    async def end(self, app_status: int = 0, protocol_status: int = 0) -> None:
        body = app_status.to_bytes(4, "big") + bytes((protocol_status, 0, 0, 0))
        await self.send_raw(
            record(6, self.request_id) + record(3, self.request_id, body)
        )

    async def respond(self, output: bytes) -> None:
        await self.stdout(output)
        await self.end()

    def close(self) -> None:
        self.closed = True
        self.writer.close()

    async def wait_closed_by_peer(self) -> None:
        """相手が切るまで読み、ABORT_REQUEST を数える。"""
        try:
            while True:
                kind, _, _ = await self.read_record()
                if kind == 2:
                    self.responder.aborts += 1
        except (asyncio.IncompleteReadError, OSError):
            self.responder.peer_closed += 1
            self.close()


async def echo_handler(request: FcgiRequest, connection: Connection) -> None:
    if request.params.get("QUERY_STRING") == "raw":
        await connection.respond(
            b"Content-Type: application/octet-stream\r\n\r\n" + request.stdin
        )
        return
    payload = {
        "params": request.params,
        "length": len(request.stdin),
        "sha256": hashlib.sha256(request.stdin).hexdigest(),
    }
    await connection.respond(
        b"Content-Type: application/json\r\n\r\n" + json.dumps(payload).encode()
    )


class Responder:
    def __init__(self, handler=echo_handler):
        self.handler = handler
        self.connections = 0
        self.requests: list[FcgiRequest] = []
        self.aborts = 0
        self.peer_closed = 0
        self._server = None
        self._tasks: set[asyncio.Task] = set()

    async def start(self, unix_path: str | None = None) -> str:
        if unix_path:
            self._server = await asyncio.start_unix_server(self._serve, unix_path)
            return f"unix:{unix_path}"
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        return f"127.0.0.1:{self._server.sockets[0].getsockname()[1]}"

    async def aclose(self) -> None:
        self._server.close()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _serve(self, reader, writer) -> None:
        self._tasks.add(asyncio.current_task())
        self.connections += 1
        connection = Connection(self, reader, writer, self.connections)
        sequence = 0
        try:
            while not connection.closed:
                sequence += 1
                request = await self._read_request(connection, sequence)
                self.requests.append(request)
                await self.handler(request, connection)
                if not request.flags & 1:
                    break
        except (asyncio.IncompleteReadError, OSError):
            self.peer_closed += 1
        except asyncio.CancelledError:
            pass
        finally:
            writer.close()
            self._tasks.discard(asyncio.current_task())

    async def _read_request(self, connection: Connection, sequence: int) -> FcgiRequest:
        request = None
        params = bytearray()
        stdin = bytearray()
        while True:
            kind, request_id, content = await connection.read_record()
            if kind == 1:
                assert int.from_bytes(content[:2], "big") == 1
                connection.request_id = request_id
                request = FcgiRequest(
                    request_id, content[2], connection.number, sequence
                )
                continue
            assert request is not None and request_id == request.request_id
            if kind == 4:
                params += content
            elif kind == 5:
                if not content:
                    request.params = decode_pairs(bytes(params))
                    request.stdin = bytes(stdin)
                    return request
                stdin += content


@contextmanager
def responder_thread(handler=echo_handler, unix_path: str | None = None):
    """別スレッドのイベントループで responder を動かし、(responder, address) を返す。"""
    responder = Responder(handler)
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        address = asyncio.run_coroutine_threadsafe(
            responder.start(unix_path), loop
        ).result(5)
        yield responder, address
        asyncio.run_coroutine_threadsafe(responder.aclose(), loop).result(5)
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        loop.close()
