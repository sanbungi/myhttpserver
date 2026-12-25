"""独立レビューで見つかった欠陥の回帰テスト。"""

import os
import signal
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import h2.config
import h2.connection
import h2.errors
import h2.events
import pytest

from tests.advanced.test_http2_http3 import _RawH2
from tests.advanced.test_request_parsing import Reader, connect
from tests.advanced.test_security import (
    CACHE,
    MB,
    Origin,
    fastcgi,
    fetch,
    proxy,
    pseudo,
    reply,
    rss,
    server,
    tls_connect,
    tls_fetch,
)
from tests.fcgi_responder import responder_thread
from tests.harness import BINARY, free_port, make_self_signed_cert, run_server

STATIC = 'route "/" { type = "static" }'


# --- HTTP/2 -----------------------------------------------------------------


def _h2_client(site):
    sock = tls_connect(site, "h2")
    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    return sock, conn


def test_requests_cancelled_before_they_start_leave_nothing(tmp_path):
    """HEADERS と RST_STREAM が同時に届いても、ボディと接続を抱え続けない。"""
    with server(tmp_path, STATIC, cert=make_self_signed_cert(tmp_path)) as site:
        assert tls_fetch(site, "/missing").status == 404
        pid = site["proc"].pid
        before = rss(pid)
        sock, conn = _h2_client(site)
        with sock:
            body = bytes(16000)
            for number in range(100):
                stream = 1 + 2 * number
                conn.send_headers(stream, pseudo("/", "POST"))
                for _ in range(60):  # 約 1MB
                    if conn.local_flow_control_window(stream) < len(body):
                        break
                    conn.send_data(stream, body)
                conn.end_stream(stream)
                conn.reset_stream(stream)
                sock.sendall(conn.data_to_send())
                sock.settimeout(0.01)
                try:
                    conn.receive_data(sock.recv(65536))
                except TimeoutError:
                    pass
                sock.settimeout(10)
            time.sleep(0.5)
            assert rss(pid) - before < 48 * MB
            started = time.monotonic()
            os.killpg(site["proc"].pid, signal.SIGTERM)
            assert site["proc"].wait(15) == 0
            assert time.monotonic() - started < 4


def _send_body(client: _RawH2, stream_id: int, data: bytes, events: list):
    """フロー制御に従ってボディを送る。先に応答や RST が来たら打ち切る。"""
    offset = 0
    while offset < len(data):
        if any(
            isinstance(e, (h2.events.ResponseReceived, h2.events.StreamReset))
            and e.stream_id == stream_id
            for e in events
        ):
            return
        window = client.conn.local_flow_control_window(stream_id)
        if window == 0:
            events.extend(client.conn.receive_data(client.sock.recv(65536)))
        else:
            size = min(window, client.conn.max_outbound_frame_size, len(data) - offset)
            chunk = data[offset : offset + size]
            offset += size
            client.conn.send_data(stream_id, chunk, end_stream=offset == len(data))
        client.flush()


def _wait_until(condition):
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.02)


def _response_statuses(client: _RawH2, events: list, streams: list) -> dict:
    def found():
        return {
            e.stream_id: int(dict(e.headers)[b":status"])
            for e in events
            if isinstance(e, h2.events.ResponseReceived)
        }

    while not all(s in found() for s in streams):
        events.extend(client.events(lambda _: True))
        assert events[-1] is not None
    return {s: found()[s] for s in streams}


def test_bodies_waiting_to_be_handled_are_counted(tmp_path):
    """処理を待つボディは 1 接続で上限まで。終わるか取り消されれば数え直す。"""
    origin = Origin()
    release = threading.Event()

    def hold(conn, _recorded):
        release.wait(30)
        conn.sendall(reply())

    origin.handlers["/hold"] = hold
    cert = make_self_signed_cert(tmp_path)
    try:
        limit = 'max_body_size = "10m"'
        routes = proxy("/p", origin)
        with server(tmp_path, routes, cert=cert, global_extra=limit) as site:
            client = _RawH2(site)
            events: list = []
            body = bytes(9 * MB)

            def post():
                headers = pseudo("/p/hold", "POST")
                stream = client.request(headers, end_stream=False)
                _send_body(client, stream, body, events)
                return stream

            try:
                client.sock.settimeout(10)
                first, second = post(), post()
                _wait_until(lambda: len(origin.requests) == 2)
                third = post()
                assert _response_statuses(client, events, [third]) == {third: 503}

                client.conn.reset_stream(first)
                client.conn.reset_stream(second)
                client.flush()
                fourth, fifth = post(), post()
                _wait_until(lambda: len(origin.requests) == 4)
                release.set()
                statuses = _response_statuses(client, events, [fourth, fifth])
                assert statuses == {fourth: 200, fifth: 200}
            finally:
                release.set()
                client.close()
    finally:
        origin.close()


def test_occasional_cancels_are_forgiven_but_bursts_are_not(tmp_path):
    """上限は 200 回で、毎秒 50 回ずつ回復する (src/multiplex.rs)。"""
    cert = make_self_signed_cert(tmp_path)
    with server(tmp_path, STATIC, cert=cert) as site:
        client = _RawH2(site)
        log = tmp_path / "logs" / "error.log"

        def cancel(count):
            # accept 前の取り消しが溜まると h2 クレートが先に切るので、間を空けて送る
            for _ in range(count // 10):
                streams = [
                    client.request(pseudo("/", "POST"), end_stream=False)
                    for _ in range(10)
                ]
                time.sleep(0.05)
                for stream in streams:
                    client.conn.reset_stream(stream)
                client.flush()

        def alive():
            return client.status(client.request(pseudo("/missing"))) == 404

        try:
            cancel(150)
            assert alive()
            time.sleep(3.2)
            cancel(150)  # 合計は上限を超えるが、間に回復している
            assert alive()

            try:
                cancel(400)
            except OSError:
                pass
            last = client.events(
                lambda e: isinstance(e, h2.events.ConnectionTerminated)
            )[-1]
            assert isinstance(last, h2.events.ConnectionTerminated), last
            assert last.error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
            # 切ったのが h2 クレートの上限ではなく、こちらの数え方であること
            _wait_until(lambda: "too many stream resets" in log.read_text())
        finally:
            client.close()


# --- 遅い相手・止まった相手 ----------------------------------------------------

# 受信が遅いだけの相手を待ち、止まった相手を切ることは、期限が 30 秒なので
# src/multiplex.rs の waits_only_while_data_moves が時間を進めて見る。


@pytest.mark.parametrize("alpn", [None, "http/1.1", "h2"])
def test_client_that_stops_reading_does_not_delay_shutdown(tmp_path, alpn):
    cert = make_self_signed_cert(tmp_path) if alpn else None
    with server(tmp_path, STATIC, cert=cert, global_extra='graceful_timeout = "1s"') as site:
        (tmp_path / "www" / "big.bin").write_bytes(bytes(8 * MB - 10))
        if alpn == "h2":
            sock, conn = _h2_client(site)
            conn.send_headers(1, pseudo("/big.bin"), end_stream=True)
            conn.increment_flow_control_window(8 * MB)
            sock.sendall(conn.data_to_send())
        else:
            address = ("127.0.0.1", site["port"])
            sock = tls_connect(site) if alpn else socket.create_connection(address)
            sock.sendall(b"GET /big.bin HTTP/1.1\r\nHost: a\r\n\r\n")
        with sock:
            time.sleep(0.5)
            started = time.monotonic()
            os.killpg(site["proc"].pid, signal.SIGTERM)
            assert site["proc"].wait(15) == 0
            assert time.monotonic() - started < 4
        assert "Killing worker" not in (tmp_path / "server.out").read_text()


# --- upstream との受け渡し -----------------------------------------------------


def test_ambiguous_header_names_do_not_reach_the_upstream(tmp_path):
    origin = Origin()

    def reflect(conn, recorded):
        names = ("X_Forwarded_Host", "X_Real_IP", "X.Forwarded.Host")
        body = ",".join(recorded.header(n) or "-" for n in names)
        conn.sendall(reply(body.encode(), headers=("Cache-Control: max-age=60",)))

    origin.handlers["/who"] = reflect
    try:
        with server(tmp_path, proxy("/c", origin, CACHE) + proxy("/p", origin)) as site:
            for path in ("/c/who", "/p/who"):
                headers = {
                    "X_Forwarded_Host": "evil.example",
                    "X_Real_IP": "10.0.0.1",
                    "X.Forwarded.Host": "evil.example",
                }
                assert fetch(site["port"], path, headers).body == b"-,-,-"
    finally:
        origin.close()


def test_fastcgi_head_does_not_claim_an_empty_body(tmp_path):
    async def app(request, connection):
        length = b""
        if request.params["QUERY_STRING"] == "known":
            length = b"Content-Length: 11\r\n"
        await connection.respond(b"Content-Type: text/plain\r\n" + length + b"\r\n")

    (tmp_path / "www" / "php").mkdir(parents=True)
    (tmp_path / "www" / "php" / "index.php").write_bytes(b"<?php")
    with responder_thread(app) as (_, address):
        with server(tmp_path, fastcgi("/php", address)) as site:
            lengths = []
            for query in ("known", "unknown"):
                with socket.create_connection(("127.0.0.1", site["port"]), 5) as sock:
                    sock.sendall(
                        f"HEAD /php/index.php?{query} HTTP/1.1\r\nHost: a\r\n"
                        "Connection: close\r\n\r\n".encode()
                    )
                    head = sock.makefile("rb").read().decode().lower()
                assert head.startswith("http/1.1 200")
                lengths.append("content-length: 11" in head)
                if query == "unknown":
                    assert "content-length" not in head
    assert lengths == [True, False]


def _status_from_upstream(tmp_path, code: int) -> bytes:
    """upstream が code を返したときの、クライアントへのステータス行。"""
    origin = Origin()
    origin.handlers["/s"] = reply(b"x", f"{code} Custom")
    try:
        with server(tmp_path, proxy("/p", origin)) as site:
            with connect(site["port"]) as sock:
                sock.sendall(
                    b"GET /p/s HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
                )
                return Reader(sock).rest().split(b"\r\n")[0]
    finally:
        origin.close()


@pytest.mark.parametrize("status", [299, 420, 499, 520, 599])
def test_unlisted_status_codes_are_kept(tmp_path, status):
    line = _status_from_upstream(tmp_path, status)
    assert line.startswith(f"HTTP/1.1 {status} ".encode())


@pytest.mark.parametrize("status", [199, 600, 999])
def test_impossible_status_codes_become_502(tmp_path, status):
    # Python 版は応答の組み立てで 500 にしていた。Rust 版は upstream の異常として 502
    assert _status_from_upstream(tmp_path, status).startswith(b"HTTP/1.1 502 ")


def test_repeated_header_lines_are_limited_before_merging(tmp_path):
    origin = Origin()
    try:
        with server(tmp_path, proxy("/p", origin)) as site:

            def send(count):
                head = (
                    b"GET /p/h HTTP/1.1\r\nHost: a\r\n"
                    + b"a: 1\r\n" * count
                    + b"\r\n"
                )
                with connect(site["port"]) as sock:
                    sock.sendall(head)
                    return Reader(sock).response().status

            # Host と合わせて 255 行まで
            assert send(254) == 200
            (received,) = origin.requests
            assert "".join(received.all("a")).count("1") == 254
            assert send(255) == 400
            assert len(origin.requests) == 1
    finally:
        origin.close()


# --- ログと設定 ---------------------------------------------------------------


def test_log_rotation_under_concurrent_requests_loses_nothing(tmp_path):
    (tmp_path / "www").mkdir()
    port = free_port()
    logs = tmp_path / "logs"
    config = f"""
global {{
  admin {{ socket = "{tmp_path}/admin.sock" }}
  logging {{
    log_dir = "{logs}"
    access_log_file = "access.log"
    access_format = "%(url)s"
    max_bytes = 20000
    backup_count = 20
  }}
}}
server "t" {{
  port = {port}
  root = "{tmp_path}/www"
  route "/" {{ type = "static" }}
}}
"""

    def write(name):
        with connect(port, timeout=30) as sock:
            reader = Reader(sock)
            for start in range(0, 4000, 100):
                sock.sendall(
                    "".join(
                        f"GET /{name}-{n:05d} HTTP/1.1\r\nHost: a\r\n\r\n"
                        for n in range(start, start + 100)
                    ).encode()
                )
                for _ in range(100):
                    assert reader.response().status == 404

    def lines():
        files = sorted(logs.glob("access.log*"))
        return files, [line for f in files for line in f.read_text().splitlines()]

    with run_server(config, tmp_path, port):
        with ThreadPoolExecutor(6) as pool:
            list(pool.map(write, "abcdef"))
    files, written = lines()
    assert len(written) == len(set(written)) == 24_000
    # 1 回の超過で 1 世代だけ送られ、どの世代もほぼ上限まで使われている
    assert len(files) <= 24_000 * 9 // 20_000 + 2
    assert all(f.stat().st_size <= 20_000 for f in files)


def test_case_insensitive_root_is_reported(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "index.html").write_text("x")
    config = tmp_path / "check.hcl"
    config.write_text(
        f"""server "a" {{
  port = 8080
  root = "{root}"
  route "/admin" {{
    type = "static"
    security {{ deny_all = true }}
  }}
}}
"""
    )

    def warnings():
        result = subprocess.run(
            [BINARY, "check", "--config", str(config)],
            capture_output=True,
            text=True,
            timeout=30,
            cwd=tmp_path,
        )
        assert result.returncode == 0, result.stderr
        output = result.stdout + result.stderr
        return [line for line in output.splitlines() if "letter case" in line]

    assert warnings() == []
    # 別の綴りが同じファイルを指す状態を、hard link で再現する
    os.link(root / "index.html", root / "INDEX.HTML")
    (warning,) = warnings()
    assert "/admin" in warning
