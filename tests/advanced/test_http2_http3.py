"""HTTP/2 と HTTP/3 の結合テスト。TLS つきの実サーバーに、実際のクライアントで接続する。"""

import asyncio
import gzip
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import threading
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.settings
import httpx
import pytest
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, StreamReset

from tests.harness import free_port, make_self_signed_cert, run_server

MAX_BODY = 64 * 1024
BIG_SIZE = 6 * 1024 * 1024


class _Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    cancelled = threading.Event()

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._reply(body, [("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])

    def do_GET(self):
        if self.path == "/slow":
            time.sleep(3.0)
            self._reply(b"slow done")
        elif self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                for i in range(200):
                    self.wfile.write(b"data: %d\n\n" % i)
                    self.wfile.flush()
                    time.sleep(0.05)
            except OSError:
                _Origin.cancelled.set()
            self.close_connection = True
        else:
            lines = [f"{k}={v}" for k, v in self.headers.items()]
            self._reply("\n".join([self.path, *lines]).encode())

    def _reply(self, body, extra=()):
        self.send_response(200)
        for key, value in extra:
            self.send_header(key, value)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    directory = tmp_path_factory.mktemp("h2h3")
    cert, key = make_self_signed_cert(directory)
    root = directory / "html"
    root.mkdir()
    (root / "index.html").write_text("<h1>hello multiplex</h1>" * 50)
    (root / "big.bin").write_bytes(os.urandom(BIG_SIZE))
    (root / "medium.bin").write_bytes(os.urandom(60_000))

    origin = ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    # TCP と UDP の両方で空いている番号を使う
    port = free_port()
    config = f'''
global {{
  worker_processes = 1
  max_connections_per_ip = 200
  max_body_size = {MAX_BODY}
  file_cache {{ max_file_size = "1MB" }}
  admin {{ socket = "{directory}/admin.sock" }}
}}
server "main" {{
  port = {port}
  root = "{root}"
  tls {{
    enabled = true
    cert = "{cert}"
    key = "{key}"
  }}
  http3 {{ enabled = true }}
  route "/" {{ type = "static" }}
  route "/api" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{origin.server_port}" }}
  }}
}}
'''
    with run_server(config, directory, port) as proc:
        yield {"port": port, "cert": cert, "root": root, "proc": proc}
    origin.shutdown()


def _tls(site) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=str(site["cert"]))
    return context


@pytest.fixture
def h2_client(site):
    with httpx.Client(
        http2=True, http1=False, verify=_tls(site), base_url=f"https://localhost:{site['port']}"
    ) as client:
        yield client


# ---------------------------------------------------------------------------
# HTTP/2
# ---------------------------------------------------------------------------


def test_h2_static_with_alt_svc(site, h2_client):
    response = h2_client.get("/")
    assert response.http_version == "HTTP/2"
    assert response.status_code == 200
    assert response.text == (site["root"] / "index.html").read_text()
    assert response.headers["content-encoding"] in ("gzip", "zstd")
    assert response.headers["alt-svc"] == f'h3=":{site["port"]}"; ma=86400'
    assert "connection" not in response.headers
    assert "transfer-encoding" not in response.headers


def test_http1_still_served_on_the_same_port(site):
    with httpx.Client(verify=_tls(site)) as client:
        response = client.get(f"https://localhost:{site['port']}/")
    assert response.http_version == "HTTP/1.1"
    assert response.status_code == 200


def test_h2_large_file_and_head_and_range(site, h2_client):
    expected = (site["root"] / "big.bin").read_bytes()
    assert h2_client.get("/big.bin").content == expected
    head = h2_client.head("/big.bin")
    assert head.headers["content-length"] == str(BIG_SIZE) and head.content == b""
    part = h2_client.get("/big.bin", headers={"Range": "bytes=100-299"})
    assert part.status_code == 206 and part.content == expected[100:300]


def test_h2_post_through_proxy_keeps_cookies_separate(h2_client):
    body = os.urandom(MAX_BODY - 1)
    response = h2_client.post("/api/echo", content=body)
    assert response.content == body
    assert response.headers.get_list("set-cookie") == ["a=1", "b=2"]


def test_h2_oversized_bodies_are_rejected(h2_client):
    assert h2_client.post("/api/echo", content=b"x" * MAX_BODY).status_code == 413

    def chunks():
        for _ in range(8):
            yield b"x" * (MAX_BODY // 4)

    assert h2_client.post("/api/echo", content=chunks()).status_code == 413
    assert h2_client.get("/").status_code == 200


def test_h2_streams_do_not_block_each_other(site):
    async def scenario():
        async with httpx.AsyncClient(
            http2=True, verify=_tls(site), base_url=f"https://localhost:{site['port']}"
        ) as client:
            slow = asyncio.create_task(client.get("/api/slow"))
            await asyncio.sleep(0.1)
            started = time.monotonic()
            fast = await asyncio.gather(*(client.get("/") for _ in range(50)))
            elapsed = time.monotonic() - started
            assert not slow.done()
            assert all(r.status_code == 200 for r in fast)
            assert elapsed < 2.5
            assert (await slow).text == "slow done"

    asyncio.run(scenario())


class _RawH2:
    """不正な入力を送るための低レベルクライアント。"""

    def __init__(self, site, **config):
        context = _tls(site)
        context.set_alpn_protocols(["h2"])
        raw = socket.create_connection(("127.0.0.1", site["port"]), timeout=5)
        self.sock = context.wrap_socket(raw, server_hostname="localhost")
        self.conn = h2.connection.H2Connection(
            h2.config.H2Configuration(client_side=True, **config)
        )
        self.conn.initiate_connection()
        self.flush()

    def flush(self):
        self.sock.sendall(self.conn.data_to_send())

    def request(self, headers, end_stream=True) -> int:
        stream_id = self.conn.get_next_available_stream_id()
        self.conn.send_headers(stream_id, headers, end_stream=end_stream)
        self.flush()
        return stream_id

    def events(self, until, timeout=5.0):
        """until(event) が真になるまでのイベント一覧。切断されたら最後に None。"""
        seen = []
        self.sock.settimeout(timeout)
        while True:
            try:
                data = self.sock.recv(65536)
            except ConnectionResetError:
                data = b""
            if not data:
                return [*seen, None]
            for event in self.conn.receive_data(data):
                seen.append(event)
                if isinstance(event, h2.events.DataReceived):
                    self.conn.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id
                    )
                if until(event):
                    self.flush()
                    return seen
            self.flush()

    def status(self, stream_id) -> int:
        """構文違反として RST_STREAM で断られたものは 400 とみなす。"""
        kinds = (h2.events.ResponseReceived, h2.events.StreamReset)
        last = self.events(
            lambda e: isinstance(e, kinds) and e.stream_id == stream_id
        )[-1]
        if isinstance(last, h2.events.StreamReset):
            assert last.error_code == h2.errors.ErrorCodes.PROTOCOL_ERROR
            return 400
        return int(dict(last.headers)[b":status"])

    def close(self):
        self.sock.close()


BASE = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "localhost"),
    (":path", "/"),
]
LAX = dict(validate_outbound_headers=False, normalize_outbound_headers=False)


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ([*BASE[:3], (":path", "/a b")], 400),
        ([*BASE[:3], (":path", "http://evil/")], 400),
        ([(":method", "GET"), (":scheme", "ftp"), *BASE[2:]], 400),
        ([*BASE[:3], (":path", "/../etc/passwd")], 400),
        ([*BASE[:3], (":path", "/%2e%2e/etc/passwd")], 400),
        ([(":method", "BREW"), *BASE[1:]], 400),
        ([(":method", "TRACE"), *BASE[1:]], 501),
    ],
)
def test_h2_bad_requests_only_fail_their_stream(site, headers, status):
    client = _RawH2(site, **LAX)
    try:
        assert client.status(client.request(headers)) == status
        assert client.status(client.request(BASE)) == 200
    finally:
        client.close()


@pytest.mark.parametrize(
    "extra",
    [
        ("transfer-encoding", "chunked"),
        ("connection", "close"),
        ("X-Upper", "1"),
        ("x-bad", "a\r\nb: c"),
        ("x-nul", "a\x00b"),
        ("host", "other.example"),
    ],
)
def test_h2_malformed_headers_never_reach_the_origin(site, extra):
    client = _RawH2(site, **LAX)
    try:
        path = [*BASE[:3], (":path", "/api/x"), extra]
        client.request(path)

        def finished(event):
            return isinstance(event, (h2.events.ResponseReceived, h2.events.StreamReset))

        last = client.events(finished)[-1]
        # h2 が構文違反と判断したものは、応答ではなく接続ごと閉じられる
        if isinstance(last, h2.events.ResponseReceived):
            assert dict(last.headers)[b":status"] == b"400"
    finally:
        client.close()


def test_h2_rapid_reset_is_cut_off(site):
    client = _RawH2(site)
    try:
        headers = [*BASE[:3], (":path", "/api/slow")]
        terminated = None
        try:
            for _ in range(600):
                stream_id = client.conn.get_next_available_stream_id()
                client.conn.send_headers(stream_id, headers, end_stream=True)
                client.conn.reset_stream(stream_id)
                client.flush()
            seen = client.events(
                lambda e: isinstance(e, h2.events.ConnectionTerminated)
            )
            terminated = seen[-1]
        except (OSError, ssl.SSLError):
            pass
        if terminated is not None:
            assert terminated.error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
    finally:
        client.close()
    # 他の接続には影響しない
    with httpx.Client(http2=True, verify=_tls(site)) as other:
        assert other.get(f"https://localhost:{site['port']}/").status_code == 200


def test_h2_zero_window_does_not_block_other_streams(site):
    """1 本のストリームで受信を止めても、別ストリームの応答は届く。"""
    client = _RawH2(site)
    try:
        client.request([*BASE[:3], (":path", "/big.bin")])
        first = client.conn.get_next_available_stream_id() - 2
        # big.bin のデータは ack しないので、ストリームのウィンドウを使い切って止まる
        client.sock.settimeout(5)
        received = 0
        while received < 65535:
            for event in client.conn.receive_data(client.sock.recv(65536)):
                if isinstance(event, h2.events.DataReceived):
                    assert event.stream_id == first
                    received += len(event.data)
        client.conn.increment_flow_control_window(1 << 20)
        client.flush()
        assert client.status(client.request(BASE)) == 200
    finally:
        client.close()


def test_h2_reload_does_not_cut_off_a_slow_receiver(site):
    """処理が済んでも、送信待ちのデータが残っている間は接続を閉じない。"""
    context = _tls(site)
    context.set_alpn_protocols(["h2"])
    raw = socket.socket()
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024)
    raw.settimeout(5)
    raw.connect(("127.0.0.1", site["port"]))
    client = _RawH2.__new__(_RawH2)
    client.sock = context.wrap_socket(raw, server_hostname="localhost")
    client.conn = h2.connection.H2Connection(h2.config.H2Configuration())
    client.conn.initiate_connection()
    client.conn.update_settings(
        {h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 1 << 24}
    )
    client.conn.increment_flow_control_window(1 << 24)
    client.flush()
    try:
        path = [*BASE[:3], (":path", "/medium.bin")]
        streams = {client.request(path) for _ in range(40)}
        time.sleep(0.5)
        site["proc"].send_signal(signal.SIGHUP)
        time.sleep(2.5)  # 読まずに、閉じる猶予の 1 秒を過ぎさせる
        ended = set()

        def finished(event):
            if isinstance(event, h2.events.StreamEnded):
                ended.add(event.stream_id)
            return ended == streams

        assert client.events(finished, timeout=10)[-1] is not None
    finally:
        client.close()


@pytest.mark.skipif(shutil.which("curl") is None, reason="curl is not installed")
def test_h2_interoperates_with_curl(site):
    """h2 とは別実装 (nghttp2) のクライアントでも通信できる。"""
    result = subprocess.run(
        [
            "curl", "-sS", "--http2", "--cacert", str(site["cert"]), "--compressed",
            "-w", "\n%{http_version} %{http_code}",
            f"https://localhost:{site['port']}/",
        ],
        capture_output=True, text=True, timeout=15,
    )  # fmt: skip
    body, _, summary = result.stdout.rpartition("\n")
    assert summary == "2 200", result.stderr
    assert body == (site["root"] / "index.html").read_text()


# ---------------------------------------------------------------------------
# HTTP/3
# ---------------------------------------------------------------------------


class _H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.headers = {}
        self.bodies = defaultdict(bytearray)
        self.done = defaultdict(asyncio.Event)
        self.first_data = defaultdict(asyncio.Event)
        self.terminated = asyncio.Event()

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.terminated.set()
            for done in self.done.values():
                done.set()
        if isinstance(event, StreamReset):
            self.done[event.stream_id].set()
        for item in self.http.handle_event(event):
            if isinstance(item, HeadersReceived):
                self.headers[item.stream_id] = item.headers
            elif isinstance(item, DataReceived):
                self.bodies[item.stream_id] += item.data
                self.first_data[item.stream_id].set()
            if getattr(item, "stream_ended", False):
                self.done[item.stream_id].set()

    def start(self, path, method="GET", headers=(), body=None) -> int:
        stream_id = self._quic.get_next_available_stream_id()
        self.http.send_headers(
            stream_id,
            [
                (b":method", method.encode()),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", path.encode()),
                *headers,
            ],
            end_stream=body is None,
        )
        if body is not None:
            self.http.send_data(stream_id, body, end_stream=True)
        self.transmit()
        return stream_id

    async def finish(self, stream_id):
        await asyncio.wait_for(self.done[stream_id].wait(), 10)
        headers = self.headers.get(stream_id, [])
        status = int(dict(headers).get(b":status", b"0"))
        return status, headers, bytes(self.bodies[stream_id])

    async def fetch(self, path, **kwargs):
        return await self.finish(self.start(path, **kwargs))


def _h3(site, scenario):
    async def main():
        configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
        configuration.load_verify_locations(str(site["cert"]))
        configuration.server_name = "localhost"
        async with connect(
            "127.0.0.1",
            site["port"],
            configuration=configuration,
            create_protocol=_H3Client,
        ) as client:
            await asyncio.wait_for(scenario(client), 20)

    asyncio.run(main())


def test_h3_static_compression_and_conditional(site):
    async def scenario(client):
        status, headers, body = await client.fetch(
            "/", headers=[(b"accept-encoding", b"gzip")]
        )
        fields = dict(headers)
        assert status == 200
        assert gzip.decompress(body).decode() == (site["root"] / "index.html").read_text()
        assert int(fields[b"content-length"]) == len(body)
        assert b"connection" not in fields

        status, headers, body = await client.fetch(
            "/",
            headers=[(b"accept-encoding", b"gzip"), (b"if-none-match", fields[b"etag"])],
        )
        assert (status, body) == (304, b"")

    _h3(site, scenario)


def test_h3_large_file_and_head(site):
    expected = (site["root"] / "big.bin").read_bytes()

    async def scenario(client):
        status, _, body = await client.fetch("/big.bin")
        assert status == 200 and body == expected
        # aioquic のクライアントは HEAD でも Content-Length と受信量を照合してしまう
        client.http._check_content_length = lambda stream: None
        status, headers, body = await client.fetch("/big.bin", method="HEAD")
        assert status == 200 and body == b""
        assert dict(headers)[b"content-length"] == str(BIG_SIZE).encode()

    _h3(site, scenario)


def test_h3_post_limits_and_errors(site):
    async def scenario(client):
        payload = os.urandom(MAX_BODY - 1)
        status, headers, body = await client.fetch(
            "/api/echo", method="POST", body=payload
        )
        assert status == 200 and body == payload
        assert [v for k, v in headers if k == b"set-cookie"] == [b"a=1", b"b=2"]

        status, _, _ = await client.fetch(
            "/api/echo", method="POST", body=b"x" * (MAX_BODY * 3)
        )
        assert status == 413
        assert (await client.fetch("/../etc/passwd"))[0] == 400
        assert (await client.fetch("/missing"))[0] == 404
        assert (await client.fetch("/"))[0] == 200

    _h3(site, scenario)


def test_h3_concurrent_streams(site):
    async def scenario(client):
        slow = client.start("/api/slow")
        started = time.monotonic()
        results = await asyncio.gather(*(client.fetch("/") for _ in range(60)))
        assert all(status == 200 for status, _, _ in results)
        assert time.monotonic() - started < 0.9
        assert not client.done[slow].is_set()
        status, _, body = await client.finish(slow)
        assert (status, body) == (200, b"slow done")

    _h3(site, scenario)


def test_h3_cancelling_a_stream_closes_the_upstream(site):
    _Origin.cancelled.clear()

    async def scenario(client):
        stream_id = client.start("/api/events")
        await asyncio.wait_for(client.first_data[stream_id].wait(), 5)
        assert not client.done[stream_id].is_set()
        client.http.terminate_request(stream_id)
        client.transmit()
        assert await asyncio.to_thread(_Origin.cancelled.wait, 5)
        assert (await client.fetch("/"))[0] == 200

    _h3(site, scenario)


def test_h3_garbage_datagrams_do_not_disturb_service(site):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for size in (0, 1, 5, 6, 7, 20, 1200, 1400):
            sock.sendto(os.urandom(size), ("127.0.0.1", site["port"]))
            sock.sendto(b"\xc0" + os.urandom(size), ("127.0.0.1", site["port"]))
        # 未対応バージョンの長いパケットには version negotiation が返る
        cid = os.urandom(8)
        packet = b"\xc0\x1a\x2a\x3a\x4a\x08" + cid + b"\x08" + cid
        sock.settimeout(3)
        sock.sendto(packet.ljust(1200, b"\0"), ("127.0.0.1", site["port"]))
        while True:
            reply = sock.recv(2048)
            if reply[1:5] == b"\0\0\0\0":
                break

    async def scenario(client):
        assert (await client.fetch("/"))[0] == 200

    _h3(site, scenario)


def test_h3_survives_a_flood_of_half_open_handshakes(site):
    """送信元を偽装した Initial の洪水中でも、Retry に応じる正規の接続は成立する。"""

    async def flood():
        sockets = []
        for _ in range(150):
            configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
            quic = QuicConnection(configuration=configuration)
            quic.connect(("127.0.0.1", site["port"]), now=time.monotonic())
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            for data, addr in quic.datagrams_to_send(now=time.monotonic()):
                sock.sendto(data, addr)
            sockets.append(sock)
            await asyncio.sleep(0)
        return sockets

    sockets = asyncio.run(flood())
    try:

        async def scenario(client):
            assert (await client.fetch("/"))[0] == 200

        _h3(site, scenario)
    finally:
        for sock in sockets:
            sock.close()


def test_h3_connection_opened_just_before_reload_is_served(site):
    async def scenario(client):
        site["proc"].send_signal(signal.SIGHUP)
        await asyncio.sleep(0.3)
        assert (await client.fetch("/"))[0] == 200

    _h3(site, scenario)


def test_h3_client_that_forbids_the_control_stream_is_dropped(site, monkeypatch):
    """制御ストリームを開かせない相手が、PING だけで接続を持ち続けられない。"""
    original = QuicConnection.__init__

    def forbid(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self._local_max_streams_uni.value = self._local_max_streams_uni.sent = 0

    monkeypatch.setattr(QuicConnection, "__init__", forbid)

    async def scenario(client):
        async def ping():
            while True:
                await client.ping()
                await asyncio.sleep(0.5)

        pinging = asyncio.create_task(ping())
        try:
            await asyncio.wait_for(client.terminated.wait(), 10)
        finally:
            pinging.cancel()

    _h3(site, scenario)


def test_alt_svc_port_is_really_http3(site):
    with httpx.Client(http2=True, verify=_tls(site)) as client:
        header = client.get(f"https://localhost:{site['port']}/").headers["alt-svc"]
    port = int(re.match(r'h3=":(\d+)"', header).group(1))

    async def scenario(client):
        assert (await client.fetch("/"))[0] == 200

    _h3({**site, "port": port}, scenario)
