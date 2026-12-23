"""独立レビューで見つかった欠陥の回帰テスト。"""

import asyncio
import logging
import multiprocessing
import os
import signal
import socket
import time

import h2.config
import h2.connection
import h2.events
import pytest

from src.server import multiplex, worker
from src.server.config_loader import file_warnings, parse_config
from src.server.config_model import AppConfig
from src.server.logging_config import _SharedRotatingFileHandler
from src.server.protocol import HttpError, HTTPResponse, parse_request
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
    worker_pid,
)
from tests.fcgi_responder import responder_thread
from tests.harness import make_self_signed_cert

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
        pid = worker_pid(site)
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


class _Connection(multiplex.MultiplexedConnection):
    """送信も処理もせず、受信側の数え方だけを見る。"""

    version = "HTTP/2"

    def __init__(self, ctx):
        super().__init__(ctx, "192.0.2.1", 1)
        self.closed = False
        self.finished = 0

    def _too_many_resets(self):
        self.closed = True

    def _on_stream_finished(self):
        self.finished += 1

    async def _serve(self, stream):
        await asyncio.sleep(60)


class _Ctx:
    max_body_size = 10 * MB


def _post(conn, stream_id, size=0):
    fields = [(k.encode(), v.encode()) for k, v in pseudo("/", "POST")]
    conn._on_headers(stream_id, fields, ended=not size)
    if size:
        conn._on_data(stream_id, bytes(size), ended=True)


def test_bodies_waiting_to_be_handled_are_counted():
    async def main():
        conn = _Connection(_Ctx())
        for number in range(3):
            _post(conn, number, 9 * MB)
        assert conn.streams[1].error == 0
        assert conn.streams[2].error == 503
        assert conn._buffered == 18 * MB
        await asyncio.sleep(0)
        await conn._cancel_streams()
        await asyncio.sleep(0)
        assert conn._buffered == 0 and not conn.streams and conn.finished == 3

    asyncio.run(main())


def test_occasional_cancels_are_forgiven_but_bursts_are_not(monkeypatch):
    now = 1000.0
    monkeypatch.setattr(multiplex.time, "monotonic", lambda: now)

    async def main():
        nonlocal now
        conn = _Connection(_Ctx())
        for number in range(1000):
            now += 0.05
            _post(conn, number)
            conn._on_reset(number)
        assert not conn.closed
        for number in range(1000, 1000 + multiplex.MAX_CLIENT_RESETS + 1):
            _post(conn, number)
            conn._on_reset(number)
        assert conn.closed
        await asyncio.sleep(0)

    asyncio.run(main())


# --- 遅い相手・止まった相手 ----------------------------------------------------


def test_slow_receiver_is_not_cut_off_but_a_stalled_one_is(monkeypatch):
    monkeypatch.setattr(worker, "WRITE_TIMEOUT_SECONDS", 0.05)

    async def main():
        delivered = 0
        finished = asyncio.Event()

        async def receive(chunks):
            nonlocal delivered
            for _ in range(chunks):
                await asyncio.sleep(0.02)
                delivered += 20_000

        reading = asyncio.create_task(receive(20))
        reading.add_done_callback(lambda _: finished.set())
        await worker.wait_while_receiving(finished.wait, lambda: delivered)
        with pytest.raises(TimeoutError):
            await worker.wait_while_receiving(asyncio.Event().wait, lambda: delivered)

    asyncio.run(main())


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


def test_underscore_headers_do_not_reach_the_upstream(tmp_path):
    origin = Origin()

    def reflect(conn, recorded):
        names = ("X_Forwarded_Host", "X_Real_IP")
        body = ",".join(recorded.header(n) or "-" for n in names)
        conn.sendall(reply(body.encode(), headers=("Cache-Control: max-age=60",)))

    origin.handlers["/who"] = reflect
    try:
        with server(tmp_path, proxy("/c", origin, CACHE) + proxy("/p", origin)) as site:
            for path in ("/c/who", "/p/who"):
                headers = {"X_Forwarded_Host": "evil.example", "X_Real_IP": "10.0.0.1"}
                assert fetch(site["port"], path, headers).body == b"-,-"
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


@pytest.mark.parametrize("status", [299, 420, 499, 520, 599])
def test_unlisted_status_codes_are_kept(status):
    line = HTTPResponse(status, body="x").to_bytes().split(b"\r\n")[0]
    assert line.startswith(f"HTTP/1.1 {status} ".encode())


@pytest.mark.parametrize("status", [199, 600, 999])
def test_impossible_status_codes_become_500(status):
    assert HTTPResponse(status, body="x").to_bytes().startswith(b"HTTP/1.1 500 ")


def test_repeated_header_lines_are_limited_before_merging():
    head = b"GET / HTTP/1.1\r\nHost: a\r\n%s\r\n"
    assert parse_request(head % (b"a: 1\r\n" * 254), "-").headers["a"].count("1") == 254
    with pytest.raises(HttpError) as error:
        parse_request(head % (b"a: 1\r\n" * 255), "-")
    assert error.value.status == 400


# --- ログと設定 ---------------------------------------------------------------


def _write_lines(path, name, count):
    handler = _SharedRotatingFileHandler(path, maxBytes=20_000, backupCount=20)
    for number in range(count):
        record = logging.LogRecord("a", 20, "", 0, f"{name}-{number:05d}", (), None)
        handler.emit(record)
    handler.close()


def test_log_rotation_across_processes_loses_nothing(tmp_path):
    context = multiprocessing.get_context("fork")
    path = str(tmp_path / "access.log")
    writers = [
        context.Process(target=_write_lines, args=(path, name, 4000)) for name in "abcdef"
    ]
    for process in writers:
        process.start()
    for process in writers:
        process.join(60)
        assert process.exitcode == 0
    files = sorted(tmp_path.iterdir())
    lines = [line for file in files for line in file.read_text().splitlines()]
    assert len(lines) == len(set(lines)) == 24_000
    # 1 回の超過で 1 世代だけ送られ、どの世代もほぼ上限まで使われている
    assert len(files) <= 24_000 * 8 // 20_000 + 2


def test_case_insensitive_root_is_reported(tmp_path, monkeypatch):
    (tmp_path / "index.html").write_text("x")
    text = """server "a" {
  port = 8080
  root = "%s"
  route "/admin" {
    type = "static"
    security { deny_all = true }
  }
}""" % tmp_path.as_posix()
    config = AppConfig.load(parse_config(text, "test.hcl"))
    assert file_warnings(config) == []

    exists, samefile = os.path.exists, os.path.samefile
    monkeypatch.setattr(os.path, "exists", lambda p: exists(str(p).lower()) or exists(p))
    monkeypatch.setattr(
        os.path, "samefile", lambda a, b: a.lower() == b.lower() or samefile(a, b)
    )
    (warning,) = file_warnings(config)
    assert "/admin" in warning
