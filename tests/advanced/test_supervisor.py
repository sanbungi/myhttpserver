"""worker の監視・reload・停止と、worker 間で共有する接続数のテスト。"""

import os
import signal
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from src.server.admin import AdminError, call
from src.server.ip_table import (
    SHARED_ROWS,
    InMemoryIPTable,
    SharedIPTable,
    clear_column,
    shared_cells,
)
from tests.harness import PROJECT_ROOT, free_port, run_server

SLOW_SECONDS = 1.5


def wait_until(predicate, timeout=15.0, message="condition"):
    deadline = time.monotonic() + timeout
    while True:
        result = predicate()
        if result:
            return result
        assert time.monotonic() < deadline, f"timed out waiting for {message}"
        time.sleep(0.05)


def config_text(tmp_path, port, *, version="v1", workers=2, extra="", server_extra=""):
    return f"""
global {{
  worker_processes = {workers}
  graceful_timeout = "5s"
  {extra}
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
"""


@contextmanager
def server(tmp_path, *, workers=2, **options):
    port = free_port()
    text = config_text(tmp_path, port, workers=workers, **options)
    sock = str(tmp_path / "admin.sock")
    with run_server(text, tmp_path, port) as proc:
        wait_until(lambda: len(pids(sock)) == workers, message="workers")
        yield proc, port, sock


def pids(sock):
    return {
        w["pid"] for w in call(sock, "status")["workers"] if w["state"] == "running"
    }


def alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as fp:
            return fp.read().rpartition(")")[2].split()[0] != "Z"
    except FileNotFoundError:
        return False


def get(port, path="/"):
    return requests.get(
        f"http://127.0.0.1:{port}{path}", headers={"Connection": "close"}, timeout=10
    )


def rewrite(tmp_path, text):
    (tmp_path / "server.hcl").write_text(text, encoding="utf-8")


class _SlowHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.received.set()
        time.sleep(SLOW_SECONDS)
        self.send_response(200)
        self.send_header("Content-Length", "4")
        self.end_headers()
        self.wfile.write(b"slow")

    def log_message(self, *args):
        pass


def test_graceful_stop_finishes_in_flight_request(tmp_path):
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
    upstream.received = threading.Event()
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    route = f"""route "/slow" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{upstream.server_port}" }}
  }}"""
    result = {}
    try:
        with server(tmp_path, server_extra=route) as (proc, port, sock):
            workers = pids(sock)
            client = threading.Thread(
                target=lambda: result.update(response=get(port, "/slow"))
            )
            client.start()
            assert upstream.received.wait(5)

            # プロセスグループ全体に届いても、worker はリクエストを終えてから止まる
            os.killpg(proc.pid, signal.SIGTERM)

            client.join(10)
            assert result["response"].status_code == 200
            assert result["response"].text == "slow"
            assert proc.wait(10) == 0
            assert not os.path.exists(sock)
            assert not any(alive(pid) for pid in workers)
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_crashed_worker_is_restarted(tmp_path):
    with server(tmp_path, workers=1) as (proc, port, sock):
        assert get(port).text == "v1"
        (first,) = pids(sock)
        assert call(sock, "stats")["total"]["requests"]["http/1.1"] == 1

        os.kill(first, signal.SIGKILL)

        wait_until(lambda: pids(sock) - {first}, message="restart")
        assert get(port).text == "v1"
        assert call(sock, "status")["restarts"] == 1
        # 落ちた worker の分も残る
        assert call(sock, "stats")["total"]["requests"]["http/1.1"] == 2
        assert proc.poll() is None


def test_reload_under_load_without_failures(tmp_path):
    with server(tmp_path) as (proc, port, sock):
        old = pids(sock)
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
            rewrite(tmp_path, config_text(tmp_path, port, version="v2"))
            assert call(sock, "reload", timeout=30)["generation"] == 2
            wait_until(lambda: not any(alive(p) for p in old), message="old workers")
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
        assert not old & pids(sock)


@pytest.mark.parametrize(
    "broken, detail",
    [
        ('server "main" {\n  port = \n', ""),
        # 読み込みは通るが worker が起動できない設定
        (None, ""),
    ],
    ids=["syntax", "worker-start-failure"],
)
def test_invalid_reload_keeps_old_config(tmp_path, broken, detail):
    with server(tmp_path) as (proc, port, sock):
        before = pids(sock)
        if broken is None:
            (tmp_path / "bad.pem").write_text("not a certificate")
            tls = f"""tls {{
    enabled = true
    cert = "{tmp_path}/bad.pem"
    key = "{tmp_path}/bad.pem"
  }}"""
            broken = config_text(tmp_path, port, version="v2", server_extra=tls)
        rewrite(tmp_path, broken)

        with pytest.raises(AdminError) as error:
            call(sock, "reload", timeout=30)

        assert error.value.errors
        assert call(sock, "status")["generation"] == 1
        wait_until(lambda: pids(sock) == before, message="only old workers")
        assert get(port).text == "v1"

        # SIGHUP でも同じ reload が走る
        rewrite(tmp_path, config_text(tmp_path, port, version="v3"))
        proc.send_signal(signal.SIGHUP)
        wait_until(lambda: get(port).text == "v3", message="SIGHUP reload")


def test_stop_command_removes_socket(tmp_path):
    with server(tmp_path) as (proc, port, sock):
        workers = pids(sock)
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "src" / "main.py"), "stop",
             "--socket", sock],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, result.stderr
        assert not os.path.exists(sock)
        assert proc.wait(5) == 0
        assert not any(alive(pid) for pid in workers)


def test_workers_exit_when_master_is_killed(tmp_path):
    with server(tmp_path) as (proc, port, sock):
        workers = pids(sock)

        proc.send_signal(signal.SIGKILL)
        proc.wait(5)

        wait_until(lambda: not any(alive(p) for p in workers), 5, "workers to exit")


def test_initial_start_failure_exits_non_zero(tmp_path):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        rewrite(tmp_path, config_text(tmp_path, port))

        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "src" / "main.py"),
             "--config", str(tmp_path / "server.hcl")],
            capture_output=True,
            text=True,
            cwd=tmp_path,
            timeout=30,
        )

    assert result.returncode == 1
    assert "No worker could start" in result.stdout + result.stderr
    assert not (tmp_path / "admin.sock").exists()


def test_per_ip_limit_spans_workers_and_recovers_after_crash(tmp_path):
    limit = 3
    with server(tmp_path, extra=f"max_connections_per_ip = {limit}") as (_, port, sock):
        def status_line(client):
            client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            return client.recv(4096).split(b"\r\n")[0]

        def connect():
            client = socket.create_connection(("127.0.0.1", port), timeout=5)
            return client, status_line(client)

        # harness の接続確認が解放されるまで待つ
        def held():
            clients = [connect() for _ in range(limit)]
            if all(b"200" in line for _, line in clients):
                return clients
            for client, _ in clients:
                client.close()

        clients = wait_until(held, message="connections within the limit")
        extra, line = connect()
        assert b"429" in line
        extra.close()

        old = pids(sock)
        for pid in old:
            os.kill(pid, signal.SIGKILL)
        wait_until(lambda: len(pids(sock) - old) == 2, message="restart")
        for client, _ in clients:
            client.close()

        fresh = [connect() for _ in range(limit)]
        assert all(b"200" in line for _, line in fresh)
        for client, _ in fresh:
            client.close()


def test_shared_ip_table_columns():
    cells = shared_cells((__import__("ctypes").c_uint16 * (SHARED_ROWS * 2))())
    first, second = (
        SharedIPTable(cells, 2, column, b"key", max_connections_per_ip=2)
        for column in (0, 1)
    )

    assert first.try_acquire_connection("192.0.2.1")
    assert second.try_acquire_connection("::ffff:192.0.2.1")
    assert not first.try_acquire_connection("192.0.2.1")
    assert not second.try_acquire_connection("192.0.2.1")
    assert first.get_active_connections("192.0.2.1") == 2

    # 死んだ worker の列を消すと、その分だけ空く
    clear_column(cells, 2, 1)
    assert first.get_active_connections("192.0.2.1") == 1
    first.release_connection("192.0.2.1")
    first.release_connection("192.0.2.1")
    assert first.get_active_connections("192.0.2.1") == 0


def test_ban_matches_ipv4_mapped_addresses(tmp_path):
    ban = tmp_path / "ban.txt"
    ban.write_text("192.0.2.1\n198.51.100.0/24\n::ffff:203.0.113.5\n")
    table = InMemoryIPTable(ban_list_file=str(ban))

    assert table.is_banned("::ffff:192.0.2.1")
    assert table.is_banned("::ffff:198.51.100.7")
    assert table.is_banned("203.0.113.5")
    assert not table.is_banned("::ffff:192.0.2.2")


def test_concurrent_reload_is_rejected(tmp_path):
    with server(tmp_path) as (_, _, sock):
        outcomes = []

        def reload():
            try:
                outcomes.append(call(sock, "reload", timeout=30))
            except AdminError as e:
                outcomes.append(e)

        threads = [threading.Thread(target=reload) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)

        errors = [o for o in outcomes if isinstance(o, AdminError)]
        assert len(outcomes) == 2 and len(errors) == 1
        assert "already in progress" in str(errors[0])
        assert call(sock, "status")["generation"] == 2


def test_hung_worker_is_reported_and_does_not_block_stats(tmp_path):
    with server(tmp_path) as (_, _, sock):
        hung = min(pids(sock))
        os.kill(hung, signal.SIGSTOP)
        try:
            stats = call(sock, "stats", timeout=5)
        finally:
            os.kill(hung, signal.SIGCONT)

        states = {w["pid"]: w["state"] for w in stats["workers"]}
        assert states.pop(hung) == "unresponsive"
        assert list(states.values()) == ["running"]


class _CacheableHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=60")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def test_purge_response_cache_by_url_and_prefix(tmp_path):
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _CacheableHandler)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    route = f"""route "/api" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{upstream.server_port}" }}
    cache {{ enabled = true }}
  }}"""
    try:
        with server(tmp_path, workers=1, server_extra=route) as (_, port, sock):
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
    finally:
        upstream.shutdown()
        upstream.server_close()
