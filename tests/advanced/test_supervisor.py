"""起動・reload・停止のテスト。"""

import os
import signal
import socket
import subprocess
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from tests.admin_client import AdminError, call, wait_until
from tests.harness import (
    BINARY,
    free_port,
    make_self_signed_cert,
    run_server,
    wait_for_port,
)


def config_text(
    tmp_path,
    port,
    *,
    version="v1",
    threads=2,
    graceful="5s",
    server_extra="",
    more_servers="",
):
    return f"""
global {{
  worker_processes = {threads}
  graceful_timeout = "{graceful}"
  admin {{ socket = "{tmp_path}/admin.sock" }}
  logging {{ log_dir = "{tmp_path}/logs" }}
}}
server "main" {{
  host = "localhost"
  port = {port}
  {server_extra}
  route "/" {{
    type = "raw"
    respond {{
      status = 200
      body   = "{version}"
    }}
  }}
}}
{more_servers}
"""


@contextmanager
def server(tmp_path, **options):
    port = free_port()
    with run_server(config_text(tmp_path, port, **options), tmp_path, port) as proc:
        yield proc, port, str(tmp_path / "admin.sock")


def get(port, path="/"):
    return requests.get(
        f"http://127.0.0.1:{port}{path}", headers={"Connection": "close"}, timeout=10
    )


def rewrite(tmp_path, text):
    (tmp_path / "server.hcl").write_text(text, encoding="utf-8")


def workers(sock):
    return call(sock, "status")["workers"]


def only_generation(sock, generation):
    """古い世代が片付いて、指定の世代だけが動いているか。"""
    return {(w["generation"], w["state"]) for w in workers(sock)} == {
        (generation, "running")
    }


class _UpstreamHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.received.set()
        self.server.release.wait(10)
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=60")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@contextmanager
def upstream(path="/slow", extra=""):
    """release を set するまで応答しない上流と、そこへ中継する route。"""
    backend = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    backend.received = threading.Event()
    backend.release = threading.Event()
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    backend.route = f"""route "{path}" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{backend.server_port}" }}
    {extra}
  }}"""
    try:
        yield backend
    finally:
        backend.release.set()
        backend.shutdown()
        backend.server_close()


def read_response(client):
    """1 つの応答を (ヘッダー, 本文) で返す。"""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = client.recv(4096)
        assert chunk, data
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    head = head.lower()
    length = int(head.split(b"content-length:")[1].split(b"\r\n")[0])
    while len(body) < length:
        chunk = client.recv(4096)
        assert chunk, body
        body += chunk
    return head, body


def send_get(client, path="/"):
    client.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())


def start_get(port, path, result):
    def run():
        try:
            result["response"] = get(port, path)
        except requests.RequestException as e:
            result["error"] = e

    thread = threading.Thread(target=run)
    thread.start()
    return thread


# --- 停止 -----------------------------------------------------------------


def test_graceful_stop_finishes_in_flight_request(tmp_path):
    result = {}
    with upstream() as backend, server(tmp_path, server_extra=backend.route) as srv:
        proc, port, sock = srv
        client = start_get(port, "/slow", result)
        assert backend.received.wait(5)

        os.killpg(proc.pid, signal.SIGTERM)

        wait_until(
            lambda: [w["state"] for w in workers(sock)] == ["draining"],
            message="draining",
        )
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", port), timeout=2)
        assert proc.poll() is None

        backend.release.set()
        client.join(10)
        assert result["response"].status_code == 200
        assert result["response"].text == "ok"
        assert proc.wait(10) == 0
        assert not os.path.exists(sock)


def test_second_stop_signal_closes_connections(tmp_path):
    result = {}
    with (
        upstream() as backend,
        server(tmp_path, graceful="30s", server_extra=backend.route) as srv,
    ):
        proc, port, sock = srv
        client = start_get(port, "/slow", result)
        assert backend.received.wait(5)
        proc.send_signal(signal.SIGTERM)
        # 1 回目が処理されてから 2 回目を送る
        wait_until(
            lambda: [w["state"] for w in workers(sock)] == ["draining"],
            message="draining",
        )

        proc.send_signal(signal.SIGTERM)

        assert proc.wait(5) == 0
        client.join(5)
        assert "error" in result
        assert not os.path.exists(sock)


def test_graceful_timeout_is_shared_by_all_servers(tmp_path):
    """server の数だけ停止が延びない。"""
    with upstream() as backend:
        ports = [free_port() for _ in range(2)]
        more = "\n".join(
            f"""server "extra{n}" {{
  port = {port}
  {backend.route}
}}"""
            for n, port in enumerate(ports)
        )
        options = dict(graceful="1s", server_extra=backend.route, more_servers=more)
        with server(tmp_path, **options) as (proc, port, _):
            clients = []
            for number in [port, *ports]:
                backend.received.clear()
                clients.append(start_get(number, "/slow", {}))
                assert backend.received.wait(5)
            started = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            assert proc.wait(10) == 0
            assert 0.9 < time.monotonic() - started < 2
            for client in clients:
                client.join(5)


def test_stop_does_not_wait_for_an_unfinished_tls_handshake(tmp_path):
    cert, key = make_self_signed_cert(tmp_path)
    tls = f"""tls {{
    enabled = true
    cert = "{cert}"
    key = "{key}"
  }}"""
    with server(tmp_path, graceful="30s", server_extra=tls) as (proc, port, sock):
        with socket.create_connection(("127.0.0.1", port), timeout=5):
            wait_until(
                lambda: [w["connections"] for w in workers(sock)] == [1],
                message="connected",
            )
            started = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            assert proc.wait(15) == 0
            assert time.monotonic() - started < 3


class _EndlessHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

    def do_GET(self):
        self.do_HEAD()
        try:
            while True:
                self.wfile.write(b"5\r\nhello\r\n")
                time.sleep(0.02)
        except OSError:
            pass

    def log_message(self, *args):
        pass


def test_response_cut_off_by_stop_is_not_mistaken_for_complete(tmp_path):
    """HTTP/1.0 の長さ不明な応答は切断で終わるので、打ち切りは RST で知らせる。"""
    backend = ThreadingHTTPServer(("127.0.0.1", 0), _EndlessHandler)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    route = f"""route "/endless" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{backend.server_port}" }}
  }}"""
    try:
        with (
            server(tmp_path, graceful="1s", server_extra=route) as (proc, port, _),
            socket.create_connection(("127.0.0.1", port), timeout=10) as head,
            socket.create_connection(("127.0.0.1", port), timeout=10) as client,
        ):
            head.sendall(b"HEAD /endless HTTP/1.0\r\nHost: localhost\r\n\r\n")
            while head.recv(4096):
                pass  # 完結した応答は、普通に閉じる
            client.sendall(b"GET /endless HTTP/1.0\r\nHost: localhost\r\n\r\n")
            assert client.recv(4096)
            proc.send_signal(signal.SIGTERM)
            with pytest.raises(ConnectionResetError):
                while client.recv(4096):
                    pass
    finally:
        backend.shutdown()
        backend.server_close()


def test_unread_stderr_does_not_block_the_server(tmp_path):
    """ログの読み手が止まっても、応答は続ける。"""
    port = free_port()
    rewrite(tmp_path, config_text(tmp_path, port))
    proc = subprocess.Popen(
        [BINARY, "--config", str(tmp_path / "server.hcl")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        cwd=tmp_path,
    )
    try:
        wait_for_port(port, proc)
        # 不正なリクエストは 1 件ずつ警告を出す。パイプは 64KB で詰まる
        for _ in range(1500):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                client.sendall(b"BAD\r\n\r\n")
                assert client.recv(100).startswith(b"HTTP/1.1 400")
        assert get(port).status_code == 200
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(10) == 0
    finally:
        proc.kill()
        proc.wait()
        proc.stderr.close()


def test_stop_command_removes_socket(tmp_path):
    with server(tmp_path) as (proc, _, sock):
        result = subprocess.run(
            [BINARY, "stop", "--socket", sock],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, result.stderr
        assert not os.path.exists(sock)
        assert proc.wait(5) == 0


def test_initial_start_failure_exits_non_zero(tmp_path):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        rewrite(tmp_path, config_text(tmp_path, taken.getsockname()[1]))

        result = subprocess.run(
            [BINARY, "--config", str(tmp_path / "server.hcl")],
            capture_output=True,
            text=True,
            cwd=tmp_path,
            timeout=30,
        )

    assert result.returncode == 1
    assert "Cannot start:" in result.stdout + result.stderr
    assert not (tmp_path / "admin.sock").exists()


# --- reload ---------------------------------------------------------------


def test_reload_under_load_without_failures(tmp_path):
    with server(tmp_path) as (_, port, sock):
        stop = threading.Event()
        bodies, failures = [], []

        def load():
            while not stop.is_set():
                try:
                    response = get(port)
                    assert response.status_code == 200
                    bodies.append(response.text)
                except Exception as e:
                    failures.append(repr(e))

        threads = [threading.Thread(target=load) for _ in range(4)]
        for thread in threads:
            thread.start()
        try:
            wait_until(lambda: len(bodies) > 20, message="load")
            rewrite(tmp_path, config_text(tmp_path, port, version="v2", threads=3))
            result = call(sock, "reload", timeout=30)
            assert result["generation"] == 2
            # スレッド数は再起動まで変わらない
            assert any("worker_processes" in w for w in result["warnings"])
            wait_until(lambda: only_generation(sock, 2), message="old generation")
            count = len(bodies)
            wait_until(lambda: len(bodies) > count + 20, message="load after reload")
        finally:
            stop.set()
            for thread in threads:
                thread.join(10)

        assert failures == []
        assert "v1" in bodies and bodies[-1] == "v2"
        # 終了した世代のカウンタも合計に含まれる
        stats = call(sock, "stats")
        assert stats["total"]["requests"]["http/1.1"] == len(bodies)
        assert stats["servers"]["main"]["requests"] == stats["total"]["requests"]


@pytest.mark.parametrize("kind", ["syntax", "certificate", "start-failure"])
def test_invalid_reload_keeps_old_config(tmp_path, kind):
    with server(tmp_path) as (proc, port, sock), socket.socket() as taken:
        if kind == "syntax":
            broken = 'server "main" {\n  port = \n'
        elif kind == "certificate":
            (tmp_path / "bad.pem").write_text("not a certificate")
            tls = f"""tls {{
    enabled = true
    cert = "{tmp_path}/bad.pem"
    key = "{tmp_path}/bad.pem"
  }}"""
            broken = config_text(tmp_path, port, version="v2", server_extra=tls)
        else:
            # 検査は通るが、待ち受けを始められない設定
            taken.bind(("127.0.0.1", 0))
            taken.listen()
            other = f"""server "other" {{
  port = {taken.getsockname()[1]}
  route "/" {{
    type = "status"
  }}
}}"""
            broken = config_text(tmp_path, port, version="v2", more_servers=other)
        rewrite(tmp_path, broken)

        with pytest.raises(AdminError) as error:
            call(sock, "reload", timeout=30)

        assert error.value.errors
        assert call(sock, "status")["generation"] == 1
        assert only_generation(sock, 1)
        assert get(port).text == "v1"

        # SIGHUP でも同じ reload が走る
        rewrite(tmp_path, config_text(tmp_path, port, version="v3"))
        proc.send_signal(signal.SIGHUP)
        # 切り替えの瞬間の接続は負荷テストで扱うので、ここでは片付いてから確かめる
        wait_until(lambda: only_generation(sock, 2), message="SIGHUP reload")
        assert get(port).text == "v3"


def test_concurrent_reload_is_rejected(tmp_path):
    with server(tmp_path) as (_, port, sock):
        # 設定を FIFO にして、書き込むまで 1 回目の読み込みを止める
        path = tmp_path / "server.hcl"
        path.unlink()
        os.mkfifo(path)
        outcomes = []
        first = threading.Thread(
            target=lambda: outcomes.append(call(sock, "reload", timeout=30))
        )
        first.start()
        try:
            wait_until(lambda: call(sock, "status")["reloading"], message="reload")
            with pytest.raises(AdminError, match="already in progress"):
                call(sock, "reload", timeout=5)
        finally:
            path.write_text(config_text(tmp_path, port, version="v2"))
            first.join(30)

        assert [o["generation"] for o in outcomes] == [2]
        assert call(sock, "status")["generation"] == 2
        assert get(port).text == "v2"


def test_reload_adds_and_removes_listen_ports(tmp_path):
    added = free_port()
    other = f"""server "other" {{
  port = {added}
  route "/" {{
    type = "raw"
    respond {{
      status = 200
      body   = "other"
    }}
  }}
}}"""
    with server(tmp_path) as (_, port, sock):
        rewrite(tmp_path, config_text(tmp_path, port, more_servers=other))
        call(sock, "reload", timeout=30)
        assert get(added).text == "other"
        assert get(port).text == "v1"

        rewrite(tmp_path, config_text(tmp_path, port))
        call(sock, "reload", timeout=30)

        def refused():
            try:
                socket.create_connection(("127.0.0.1", added), timeout=2).close()
            except ConnectionRefusedError:
                return True
            return False

        wait_until(refused, message="removed port to close")
        assert get(port).text == "v1"
        assert set(call(sock, "status")["servers"]) == {"main"}


def test_reload_never_drops_requests_on_busy_keepalive_connections(tmp_path):
    with server(tmp_path, threads=3) as (_, port, sock):
        stop = threading.Event()
        served, closed, failures = [], [], []

        def load():
            while not stop.is_set():
                with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
                    while not stop.is_set():
                        data = b""
                        try:
                            send_get(client)
                            while b"\r\n\r\n" not in data and (chunk := client.recv(65536)):
                                data += chunk
                        except OSError as e:
                            failures.append(repr(e))
                        if not data.startswith(b"HTTP/1.1 200"):
                            failures.append(data)
                            break
                        served.append(1)
                        # 閉じるなら、最後の応答で知らせる
                        if b"connection: close" in data.lower():
                            closed.append(1)
                            break

        threads = [threading.Thread(target=load) for _ in range(6)]
        for thread in threads:
            thread.start()
        try:
            for generation in range(2, 22):
                count = len(served)
                wait_until(lambda: len(served) > count + 20, message="load")
                assert call(sock, "reload", timeout=30)["generation"] == generation
        finally:
            stop.set()
            for thread in threads:
                thread.join(10)
        assert failures == []
        assert len(closed) >= 20


def test_reload_closes_keepalive_connections_gracefully(tmp_path):
    with upstream() as backend, server(tmp_path, server_extra=backend.route) as srv:
        _, port, sock = srv
        address = ("127.0.0.1", port)
        with (
            socket.create_connection(address, timeout=5) as idle,
            socket.create_connection(address, timeout=5) as busy,
        ):
            send_get(idle)
            head, body = read_response(idle)
            assert body == b"v1" and b"connection: close" not in head
            send_get(busy, "/slow")
            assert backend.received.wait(5)

            rewrite(
                tmp_path,
                config_text(tmp_path, port, version="v2", server_extra=backend.route),
            )
            call(sock, "reload", timeout=30)

            # 待っているだけの接続は、RST ではなく EOF で閉じる
            assert idle.recv(4096) == b""
            assert get(port).text == "v2"
            assert "draining" in {w["state"] for w in workers(sock)}

            # 処理中の要求には応答してから閉じる
            backend.release.set()
            head, body = read_response(busy)
            assert head.startswith(b"http/1.1 200") and body == b"ok"
            assert b"connection: close" in head
            assert busy.recv(4096) == b""
        wait_until(lambda: only_generation(sock, 2), message="old generation")


# --- 応答キャッシュ -------------------------------------------------------


def test_purge_response_cache_by_url_and_prefix(tmp_path):
    cache = "cache { enabled = true }"
    with upstream("/api", cache) as backend:
        backend.release.set()
        with server(tmp_path, server_extra=backend.route) as (_, port, sock):

            def cached(path):
                return get(port, path).headers["X-Cache"]

            paths = ("/api/a", "/api/b", "/api/c/d")
            assert [cached(p) for p in paths] == ["MISS"] * 3
            assert [cached(p) for p in paths] == ["HIT"] * 3

            assert call(sock, "purge", url="/api/a")["removed"] == 1
            assert [cached(p) for p in paths] == ["MISS", "HIT", "HIT"]

            assert call(sock, "purge", prefix="/api/c")["removed"] == 1
            assert [cached(p) for p in paths] == ["HIT", "HIT", "MISS"]

            stats = call(sock, "stats")["total"]
            assert stats["response_cache"]["entries"] == 3
            assert stats["cache"]["HIT"] >= 3
