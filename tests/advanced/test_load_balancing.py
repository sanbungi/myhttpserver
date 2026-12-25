"""upstream の組への振り分け、失敗時のやり直し、ヘルスチェック、WebSocket の中継。"""

import base64
import hashlib
import json
import socket
import struct
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.advanced.test_nginx_config import ask
from tests.harness import BINARY, free_port, run_server


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.server.open.append(self.connection)

    def do_GET(self):
        member = self.server
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        if self.path == "/health":
            status = 200 if member.healthy else 503
        else:
            member.seen.append((self.command, self.path))
            status = member.status
        if self.path == "/health":
            member.checks += 1
        if self.headers.get("Upgrade") == "websocket":
            return self.echo_frames()
        if self.path.startswith("/slow"):
            member.gate.wait(10)
        body = member.label.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def echo_frames(self):
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        accept = base64.b64encode(hashlib.sha1(key.encode()).digest()).decode()
        self.send_response(101)
        for name, value in [
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Accept", accept),
        ]:
            self.send_header(name, value)
        self.end_headers()
        while data := self.connection.recv(65536):
            self.connection.sendall(b"echo:" + data)
        self.server.seen.append("closed")
        self.close_connection = True

    def log_message(self, *args):
        pass


class Member(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, label, port=0):
        super().__init__(("127.0.0.1", port), _Handler)
        self.label, self.status, self.healthy = label, 200, True
        self.seen, self.open, self.checks = [], [], 0
        self.gate = threading.Event()
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def port(self):
        return self.server_address[1]

    def stop(self):
        self.gate.set()
        self.shutdown()
        self.server_close()
        # 使い回されている接続も切る
        for connection in self.open:
            with suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)


@pytest.fixture
def members():
    created = [Member(name) for name in "abc"]
    yield created
    for member in created:
        member.stop()


@contextmanager
def balanced(directory, pool, backend="", route="", scheme="http"):
    port = free_port()
    config = f"""
global {{
  max_connections_per_ip = 200
  graceful_timeout = "1s"
  admin {{ socket = "{directory}/admin.sock" }}
}}
upstream "app" {{ {pool} }}
server "main" {{
  port = {port}
  route "/" {{
    type = "proxy"
    backend {{
      upstream = "{scheme}://app"
      {backend}
    }}
    {route}
  }}
}}
"""
    with run_server(config, directory, port):
        yield port


def listed(members):
    return "servers = [" + ", ".join(f'"127.0.0.1:{m.port}"' for m in members) + "]\n"


def tally(port, count, path="/", headers=None):
    return Counter(ask(port, path, headers)[2] for _ in range(count))


def test_round_robin_follows_the_weights(tmp_path, members):
    a, b, _ = members
    pool = f"""
  server "127.0.0.1:{a.port}" {{ weight = 3 }}
  server "127.0.0.1:{b.port}" {{}}
"""
    with balanced(tmp_path, pool) as port:
        assert tally(port, 40) == {"a": 30, "b": 10}


@pytest.mark.parametrize("balance", ["client_ip", 'hash"\nhash_key = "$http_x_user', "first"])
def test_the_same_client_gets_the_same_member(tmp_path, members, balance):
    with balanced(tmp_path, listed(members) + f'balance = "{balance}"') as port:
        assert len(tally(port, 12, headers={"X-User": "alice"})) == 1


def test_hash_spreads_keys_and_moves_few_when_a_member_dies(tmp_path, members):
    pool = listed(members) + 'balance = "hash"\nhash_key = "$http_x_user"'

    def assign(port):
        return {
            user: ask(port, "/", {"X-User": f"user-{user}"})[2] for user in range(60)
        }

    with balanced(tmp_path, pool) as port:
        before = assign(port)
        assert set(before.values()) == {"a", "b", "c"}
        members[2].stop()
        after = assign(port)
        assert set(after.values()) == {"a", "b"}
        # 残っている 2 台に割り当たっていた利用者は動かない
        assert all(after[u] == m for u, m in before.items() if m != "c")


def test_least_conn_avoids_the_busy_member(tmp_path, members):
    pool = listed(members[:2]) + 'balance = "least_conn"'
    with balanced(tmp_path, pool) as port, ThreadPoolExecutor(8) as threads:
        slow = [threads.submit(ask, port, "/slow") for _ in range(1)]
        while not (members[0].seen or members[1].seen):
            time.sleep(0.02)
        busy = members[0] if members[0].seen else members[1]
        assert tally(port, 6) == {({"a", "b"} - {busy.label}).pop(): 6}
        busy.gate.set()
        assert slow[0].result()[2] == busy.label


def test_sticky_cookie_keeps_the_member(tmp_path, members):
    pool = listed(members) + 'sticky { cookie = "route" }'
    with balanced(tmp_path, pool) as port:
        _, response, first = ask(port, "/")
        cookie = response.getheader("Set-Cookie")
        assert cookie.startswith("route=") and "HttpOnly" in cookie
        assert str(members[0].port) not in cookie  # 内部のアドレスを見せない
        mine = {"Cookie": cookie.split(";")[0]}
        assert tally(port, 9, headers=mine) == {first: 9}
        assert ask(port, "/", mine)[1].getheader("Set-Cookie") is None
        assert len(tally(port, 9, headers={"Cookie": "route=forged"})) == 3


def test_failures_move_on_to_the_next_member(tmp_path, members):
    dead = free_port()
    pool = f'servers = ["127.0.0.1:{dead}", "127.0.0.1:{members[1].port}"]'
    with balanced(tmp_path, pool) as port:
        assert tally(port, 10) == {"b": 10}
        # 接続できなかったのなら、何も届いていないので POST でもやり直せる
        assert ask(port, "/", method="POST", body="x")[:1] == (200,)


def test_non_idempotent_requests_are_sent_once(tmp_path, members):
    a, b, _ = members
    a.status = b.status = 503
    retry = 'retry { on = ["error", "503"] }'
    with balanced(tmp_path, listed([a, b]) + "", retry) as port:
        assert ask(port, "/post", method="POST", body="x")[0] == 503
        assert len(a.seen) + len(b.seen) == 1
        assert ask(port, "/get")[0] == 503
        assert len(a.seen) + len(b.seen) == 3


def test_backup_and_down_members(tmp_path, members):
    a, b, c = members
    pool = f"""
  server "127.0.0.1:{a.port}" {{
    max_fails = 1
    fail_timeout = "1s"
  }}
  server "127.0.0.1:{b.port}" {{ backup = true }}
  server "127.0.0.1:{c.port}" {{ down = true }}
"""
    with balanced(tmp_path, pool) as port:
        assert tally(port, 5) == {"a": 5}
        old = a.port
        a.stop()
        assert tally(port, 5) == {"b": 5}
        again = Member("again", old)
        try:
            time.sleep(1.2)
            assert "again" in tally(port, 5)
        finally:
            again.stop()


def test_health_checks_take_members_out_and_back(tmp_path, members):
    pool = listed(members[:2]) + """
  health_check {
    path = "/health"
    interval = "200ms"
    fall = 2
    rise = 1
  }
"""

    def until(expected):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if set(tally(port, 4)) == expected:
                return
            time.sleep(0.1)
        raise AssertionError(f"never {expected}")

    with balanced(tmp_path, pool) as port:
        until({"a", "b"})
        members[0].healthy = False
        until({"b"})
        result = subprocess.run(
            [BINARY, "stats", "--socket", f"{tmp_path}/admin.sock", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        states = [m["state"] for m in json.loads(result.stdout)["upstreams"]["app"]]
        assert states == ["down", "up"]
        members[0].healthy = True
        until({"a", "b"})


def test_all_members_down_is_an_error_not_a_hang(tmp_path):
    pool = f'servers = ["127.0.0.1:{free_port()}", "127.0.0.1:{free_port()}"]'
    with balanced(tmp_path, pool) as port:
        started = time.monotonic()
        assert {ask(port, "/")[0] for _ in range(4)} <= {502, 503}
        assert time.monotonic() - started < 5


# --- WebSocket ----------------------------------------------------------------

HANDSHAKE = (
    "GET /chat HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n"
    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
).encode()


def read_head(stream):
    head = b""
    while b"\r\n\r\n" not in head:
        data = stream.recv(4096)
        assert data, head
        head += data
    return head


def test_websocket_is_relayed_both_ways(tmp_path, members):
    member = members[0]
    with balanced(tmp_path, listed([member]), "websocket = true") as port:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
            # 応答を待たずに続けて送ったデータも失わない
            stream.sendall(HANDSHAKE + b"early")
            head = read_head(stream)
            assert head.startswith(b"HTTP/1.1 101 ")
            assert b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in head
            rest = head.split(b"\r\n\r\n", 1)[1]
            while rest != b"echo:early":
                rest += stream.recv(100)
            stream.sendall(struct.pack("!H", 0x8182))
            assert stream.recv(100) == b"echo:" + struct.pack("!H", 0x8182)
        deadline = time.monotonic() + 5
        while "closed" not in member.seen and time.monotonic() < deadline:
            time.sleep(0.02)
        assert "closed" in member.seen


def test_many_tunnels_do_not_block_other_requests(tmp_path, members):
    with balanced(tmp_path, listed(members[:1]), "websocket = true") as port:
        streams = []
        try:
            for _ in range(80):
                stream = socket.create_connection(("127.0.0.1", port), timeout=5)
                streams.append(stream)
                stream.sendall(HANDSHAKE)
                assert read_head(stream).startswith(b"HTTP/1.1 101 ")
            started = time.monotonic()
            assert ask(port, "/")[0] == 200
            assert time.monotonic() - started < 2
        finally:
            for stream in streams:
                stream.close()


def test_reload_ends_tunnels_and_old_health_checks(tmp_path, members):
    member = members[0]
    pool = listed([member]) + 'health_check {\npath = "/health"\ninterval = "200ms"\n}'
    with balanced(tmp_path, pool, "websocket = true") as port:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
            stream.sendall(HANDSHAKE)
            read_head(stream)
            for _ in range(3):
                command = [BINARY, "reload", "--socket", f"{tmp_path}/admin.sock"]
                subprocess.run(command, check=True, capture_output=True)
                assert ask(port, "/")[0] == 200
            started = time.monotonic()
            assert stream.recv(10) == b""
            assert time.monotonic() - started < 4
        # 世代が 4 つになっても、調べるのは最新の 1 つだけ
        time.sleep(1.2)
        before = member.checks
        time.sleep(2)
        assert 5 <= member.checks - before <= 13


def test_websocket_needs_to_be_enabled(tmp_path, members):
    with balanced(tmp_path, listed(members[:1])) as port:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
            stream.sendall(HANDSHAKE)
            assert read_head(stream).startswith(b"HTTP/1.1 200 ")


def test_idle_tunnels_are_closed(tmp_path, members):
    backend = 'websocket = true\ntunnel_timeout = "500ms"'
    with balanced(tmp_path, listed(members[:1]), backend) as port:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
            stream.sendall(HANDSHAKE)
            read_head(stream)
            started = time.monotonic()
            assert stream.recv(10) == b""
            assert 0.3 < time.monotonic() - started < 4
