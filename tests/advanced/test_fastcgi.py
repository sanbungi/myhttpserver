"""FastCGI のレコード層、スクリプト解決、応答変換、エンドツーエンド。"""

import asyncio
import hashlib
import json
import logging
import shutil
import tempfile
from pathlib import Path

import httpx
import pytest

from src.server.config_model import (
    FastCGIConfig,
    RouteConfig,
    ServerConfig,
)
from src.server.context import WorkerContext
from src.server.fastcgi import encode_params, encode_stream, parse_address
from src.server.protocol import HTTPRequest
from src.server.router import resolve_route
from tests.fcgi_responder import (
    Responder,
    decode_pairs,
    record,
    responder_thread,
)
from tests.harness import free_port, run_server


def make_site(root: Path) -> Path:
    for name in (
        "index.php",
        "info.php",
        "sub/index.php",
        "style.css",
        "uploads/evil.jpg",
        "config.PHP",
        "lib.phtml",
        "lib.inc",
        "app.phar",
        "index.php~",
        "index.php.bak",
        "wp-config.php.save",
        ".env",
        ".hidden/a.php",
        "empty/readme.txt",
    ):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"SECRET {name}")
    (root / "dir.php").mkdir()
    return root


class Env:
    def __init__(self, server, ctx, responder, root):
        self.server = server
        self.ctx = ctx
        self.responder = responder
        self.root = root

    @property
    def pool(self):
        return self.ctx.fastcgi_pool(self.server.routes[0].fastcgi)

    def request(self, path, method="GET", headers=None, body=b""):
        return HTTPRequest(
            method=method,
            path=path,
            version="HTTP/1.1",
            remote_addr="192.0.2.7",
            remote_port=40000,
            headers={"Host": "example.test:8080"} | (headers or {}),
            body=body,
        )

    async def fetch(self, path, **kwargs):
        response = await resolve_route(
            self.request(path, **kwargs), self.server, ctx=self.ctx
        )
        body = response.body
        if response.stream is not None:
            body = b"".join([chunk async for chunk in response.stream])
        await response.aclose()
        return response, body

    async def params(self, path, **kwargs):
        response, body = await self.fetch(path, **kwargs)
        assert response.status == 200, (path, response.status, body)
        return json.loads(body)["params"]

    def assert_no_leak(self):
        assert self.pool._slots._value == self.pool.config.max_connections


def run(tmp_path, scenario, handler=None, **options):
    async def main():
        responder = Responder(handler) if handler else Responder()
        address = await responder.start()
        root = make_site(tmp_path / "www")
        options.setdefault("keep_alive", True)
        config = FastCGIConfig(address=address, **options)
        server = ServerConfig(
            name="s",
            host="127.0.0.1",
            port=8080,
            root=str(root),
            routes=[RouteConfig(path="/", type="fastcgi", fastcgi=config)],
        )
        env = Env(server, WorkerContext(server), responder, root)
        try:
            async with asyncio.timeout(20):
                await scenario(env)
        finally:
            await env.ctx.aclose()
            await responder.aclose()

    asyncio.run(main())


def output(data: bytes):
    async def handler(request, connection):
        await connection.respond(data)

    return handler


async def until(predicate):
    async with asyncio.timeout(3):
        while not predicate():
            await asyncio.sleep(0.01)


# ---------------------------------------------------------------------------
# レコード層
# ---------------------------------------------------------------------------


def test_params_encoding():
    assert encode_params({"A": "B"}) == b"\x01\x01AB"
    long_value = "v" * 200
    assert encode_params({"N": long_value}) == b"\x01\x80\x00\x00\xc8N" + b"v" * 200
    params = {"X" * 300: "y" * 70000, "E": "", "U": "é"}
    assert decode_pairs(encode_params(params)) == params


def test_stream_split_and_padding():
    data = bytes(200_000)
    encoded = encode_stream(5, 7, data)
    position, total, lengths = 0, 0, []
    while position < len(encoded):
        length = int.from_bytes(encoded[position + 4 : position + 6], "big")
        padding = encoded[position + 6]
        assert (length + padding) % 8 == 0
        lengths.append(length)
        total += length
        position += 8 + length + padding
    assert total == len(data) and lengths[-1] == 0 and max(lengths) <= 0xFFFF
    assert encode_stream(5, 1, b"") == record(5, 1)


@pytest.mark.parametrize(
    "address, expected",
    [
        ("unix:/run/php.sock", ("/run/php.sock", None, 0)),
        ("127.0.0.1:9000", (None, "127.0.0.1", 9000)),
        ("[::1]:9000", (None, "::1", 9000)),
    ],
)
def test_parse_address(address, expected):
    assert parse_address(address) == expected


@pytest.mark.parametrize("address", ["", "unix:", "host", "::1:9000", "h:0", "h:x"])
def test_parse_address_rejects(address):
    with pytest.raises(ValueError):
        parse_address(address)


# ---------------------------------------------------------------------------
# スクリプト解決
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path, script, path_info",
    [
        ("/", "/index.php", ""),
        ("/info.php", "/info.php", ""),
        ("/info.php/a/b?x=1", "/info.php", "/a/b"),
        ("/info.php/a/", "/info.php", "/a/"),
        ("/info.php/x.php", "/info.php", "/x.php"),
        ("/sub/", "/sub/index.php", ""),
        ("/sub/index.php", "/sub/index.php", ""),
    ],
)
def test_path_info_split(tmp_path, path, script, path_info):
    async def scenario(env):
        params = await env.params(path)
        assert params["SCRIPT_NAME"] == script
        assert params["PATH_INFO"] == path_info
        assert params["SCRIPT_FILENAME"] == f"{env.root}{script}"
        assert params["DOCUMENT_ROOT"] == str(env.root)
        assert params["REQUEST_URI"] == path
        assert ("PATH_TRANSLATED" in params) == bool(path_info)

    run(tmp_path, scenario)


@pytest.mark.parametrize("front_controller", [None, "/index.php"])
def test_missing_script_never_reaches_fpm_as_requested(tmp_path, front_controller):
    paths = (
        "/uploads/evil.jpg/x.php",
        "/uploads/evil.jpg%2Fx.php",
        "/nope.php",
        "/nope.php/info.php",
        "/dir.php",
        "/pretty/url",
        "/empty/",
    )

    async def scenario(env):
        for path in paths:
            response, body = await env.fetch(path)
            if front_controller is None:
                assert response.status == 404, path
            else:
                params = json.loads(body)["params"]
                assert params["SCRIPT_NAME"] == "/index.php", path
                assert params["PATH_INFO"] == ""
                assert params["REQUEST_URI"] == path
        if front_controller is None:
            assert env.responder.requests == []

    run(tmp_path, scenario, front_controller=front_controller)


@pytest.mark.parametrize(
    "path",
    [
        "/config.PHP",
        "/lib.phtml",
        "/lib.inc",
        "/app.phar",
        "/index.php~",
        "/index.php.bak",
        "/index.php%7E",
        "/wp-config.php.save",
        "/.env",
        "/%2Eenv",
        "/.hidden/a.php",
        "/.hidden/a.php/x",
        "/info.php/.x",
        "/sub%2F..%2F.env",
        "/..%2Fetc/passwd",
        "/../etc/passwd",
    ],
)
def test_no_source_disclosure_or_traversal(tmp_path, path):
    async def scenario(env):
        response, body = await env.fetch(path)
        assert response.status in (400, 404)
        assert b"SECRET" not in body
        assert env.responder.requests == []

    run(tmp_path, scenario, front_controller="/index.php")


def test_static_files_and_directory_redirect(tmp_path):
    async def scenario(env):
        response, body = await env.fetch("/style.css")
        assert response.status == 200 and body == b"SECRET style.css"
        assert response.headers["Content-Type"].startswith("text/css")
        response, _ = await env.fetch("/style.css", method="POST")
        assert response.status == 405
        response, _ = await env.fetch("/sub?a=1&b=2")
        assert response.status == 301
        assert response.headers["Location"] == "/sub/?a=1&b=2"
        assert env.responder.requests == []

    run(tmp_path, scenario)


def test_no_local_stat_with_remote_root(tmp_path):
    async def scenario(env):
        params = await env.params("/remote/only.php/p")
        assert params["SCRIPT_FILENAME"] == "/var/www/remote/only.php"
        assert params["PATH_TRANSLATED"] == "/var/www/p"
        params = await env.params("/blog/")
        assert params["SCRIPT_NAME"] == "/blog/index.php"
        response, _ = await env.fetch("/style.css")
        assert response.status == 404

    run(tmp_path, scenario, check_script=False, root="/var/www/")


# ---------------------------------------------------------------------------
# CGI 変数
# ---------------------------------------------------------------------------


def test_params_and_header_filtering(tmp_path):
    async def scenario(env):
        params = await env.params(
            "/info.php?q=%20",
            method="POST",
            body=b"abc",
            headers={
                "Proxy": "http://evil.test",
                "X_Forwarded_For": "spoofed",
                "X-Real-Thing": "yes",
                "Content-Type": "text/plain",
                "Content-Length": "999",
                "Connection": "close, x-drop",
                "X-Drop": "1",
                "Authorization": "Basic Zm9vOmJhcg==",
            },
        )
        assert "HTTP_PROXY" not in params
        assert "HTTP_X_FORWARDED_FOR" not in params
        assert "HTTP_CONNECTION" not in params and "HTTP_X_DROP" not in params
        assert "HTTP_CONTENT_LENGTH" not in params
        assert params["HTTP_X_REAL_THING"] == "yes"
        assert params["HTTP_AUTHORIZATION"].startswith("Basic ")
        assert params["HTTP_HOST"] == "example.test:8080"
        assert params["SERVER_NAME"] == "example.test"
        assert params["SERVER_PORT"] == "8080"
        assert params["CONTENT_LENGTH"] == "3"
        assert params["CONTENT_TYPE"] == "text/plain"
        assert params["QUERY_STRING"] == "q=%20"
        assert params["REMOTE_ADDR"] == "192.0.2.7"
        assert params["REMOTE_PORT"] == "40000"
        assert params["REDIRECT_STATUS"] == "200"
        assert "HTTPS" not in params
        assert params["X_CUSTOM"] == f"192.0.2.7|example.test:8080|{env.root}"

    run(
        tmp_path,
        scenario,
        params={
            "X_CUSTOM": "$remote_addr|$host|$document_root",
            "HTTP_PROXY": "never",
        },
    )


def test_non_ascii_path_is_utf8(tmp_path):
    async def scenario(env):
        params = await env.params("/info.php/%E6%97%A5")
        assert params["PATH_INFO"].encode("latin-1").decode() == "/日"

    run(tmp_path, scenario)


def test_large_params_and_body(tmp_path):
    body = bytes(range(256)) * 20000  # 5 MB

    async def scenario(env):
        for _ in range(2):
            response, echoed = await env.fetch(
                "/info.php?raw", method="POST", body=body
            )
            assert response.status == 200
            assert hashlib.sha256(echoed).digest() == hashlib.sha256(body).digest()
        params = await env.params("/info.php", headers={"X-Big": "b" * 150_000})
        assert params["HTTP_X_BIG"] == "b" * 150_000
        assert env.responder.connections == 1
        env.assert_no_leak()

    run(tmp_path, scenario)


def test_output_before_stdin_is_consumed_does_not_deadlock(tmp_path):
    async def scenario(env):
        response, body = await env.fetch(
            "/info.php", method="POST", body=bytes(8 * 1024 * 1024)
        )
        assert response.status == 200 and len(body) == 3 * 1024 * 1024
        env.assert_no_leak()

    async def main():
        async def serve(reader, writer):
            async def drop_input():
                while await reader.read(65536):
                    await asyncio.sleep(0)

            # 入力を読まないうちから大量に出力する
            await reader.readexactly(8)
            payload = b"Content-Type: text/plain\n\n" + bytes(3 * 1024 * 1024)
            for offset in range(0, len(payload), 60000):
                writer.write(record(6, 1, payload[offset : offset + 60000]))
            await writer.drain()
            task = asyncio.create_task(drop_input())
            await asyncio.sleep(0.3)
            writer.write(record(3, 1, bytes(8)))
            await task
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        root = make_site(tmp_path / "www")
        config = FastCGIConfig(
            address=f"127.0.0.1:{server.sockets[0].getsockname()[1]}"
        )
        conf = ServerConfig(
            name="s",
            host="127.0.0.1",
            port=80,
            root=str(root),
            routes=[RouteConfig(path="/", type="fastcgi", fastcgi=config)],
        )
        env = Env(conf, WorkerContext(conf), None, root)
        try:
            async with asyncio.timeout(10):
                await scenario(env)
        finally:
            await env.ctx.aclose()
            server.close()

    asyncio.run(main())


# ---------------------------------------------------------------------------
# 応答変換
# ---------------------------------------------------------------------------


def test_response_headers(tmp_path, caplog):
    raw = (
        b"Status: 201 Created\nContent-Type: text/plain\n"
        b"Set-Cookie: a=1; Path=/\r\nSet-Cookie: b=2\n"
        b"X-Multi: one\nx-multi: two\nBad Name: x\nX-Ctl: a\x01b\n"
        b"Connection: x-hop\nX-Hop: 1\nTransfer-Encoding: chunked\n"
        b"Server: PHP\nDate: now\nX-Sendfile: /etc/passwd\n"
        b"X-Accel-Redirect: /internal\nx-frame-options: SAMEORIGIN\n\r\nhello\n\nworld"
    )

    async def scenario(env):
        response, body = await env.fetch("/info.php")
        assert response.status == 201
        assert body == b"hello\n\nworld"
        assert response.headers == {
            "Content-Type": "text/plain",
            "Set-Cookie": ["a=1; Path=/", "b=2"],
            "X-Multi": "one, two",
            "X-Frame-Options": "SAMEORIGIN",
        }

    run(tmp_path, scenario, handler=output(raw))
    assert "X-Sendfile" in caplog.text and "X-Accel-Redirect" in caplog.text


@pytest.mark.parametrize(
    "raw, status",
    [
        (b"Location: /elsewhere\r\n\r\n", 302),
        (b"Location: /elsewhere\nStatus: 301\n\n", 301),
        (b"Status: 404 Not Found\n\n", 404),
    ],
)
def test_status(tmp_path, raw, status):
    async def scenario(env):
        response, _ = await env.fetch("/info.php")
        assert response.status == status

    run(tmp_path, scenario, handler=output(raw))


def test_headers_split_across_records(tmp_path):
    async def handler(request, connection):
        for byte in b"Content-Type: text/x\r\nX-A: 1\r\n\r\nbody":
            await connection.stdout(bytes((byte,)))
        await connection.end()

    async def scenario(env):
        response, body = await env.fetch("/info.php")
        assert response.headers["X-A"] == "1" and body == b"body"

    run(tmp_path, scenario, handler=handler)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"just text",
        b"\r\nbody",
        b"Hello\n\nworld",
        b"Content-Type: text/html\n",
        b"Status: abc\n\n",
        b"Status: 101\n\n",
        b"Bad Name: 1\n\n",
        b"X-Big: " + b"a" * 70000 + b"\n\n",
    ],
    ids=lambda raw: repr(raw[:20]),
)
def test_malformed_output(tmp_path, raw):
    async def scenario(env):
        response, _ = await env.fetch("/info.php")
        assert response.status == 502
        env.assert_no_leak()
        assert env.ctx.stats.upstream_errors == {"fastcgi": 1}

    run(tmp_path, scenario, handler=output(raw))


@pytest.mark.parametrize(
    "raw, status",
    [
        (b"HTTP/1.1 200 OK\r\n\r\n", 502),
        (b"\x02\x06\x00\x01\x00\x00\x00\x00", 502),
        (record(6, 1, b"Content-Type: a/b\n\n")[:-3], 502),
        (record(9, 1), 502),
        (record(6, 999, b"Content-Type: a/b\n\n"), 502),
        (record(3, 1, b"\x00\x00"), 502),
        (record(3, 1, bytes((0, 0, 0, 0, 1, 0, 0, 0))), 502),
        (record(3, 1, bytes((0, 0, 0, 0, 2, 0, 0, 0))), 503),
        (b"", 502),
    ],
)
def test_broken_protocol(tmp_path, raw, status):
    async def handler(request, connection):
        await connection.send_raw(raw)
        connection.close()

    async def scenario(env):
        response, _ = await env.fetch("/info.php")
        assert response.status == status
        env.assert_no_leak()
        assert env.pool._idle == []

    run(tmp_path, scenario, handler=handler)


def test_stderr_is_logged_not_sent(tmp_path, caplog):
    async def handler(request, connection):
        await connection.stderr(b"PHP Warning: x\nFAKE LOG LINE\x1b[31m" + b"z" * 9000)
        await connection.stdout(b"Content-Type: text/plain\n\nok")
        await connection.end(app_status=1)

    async def scenario(env):
        _, body = await env.fetch("/info.php")
        assert body == b"ok"

    with caplog.at_level(logging.WARNING):
        run(tmp_path, scenario, handler=handler)
    (message,) = [m for m in caplog.messages if m.startswith("FastCGI stderr")]
    assert "\n" not in message and "\x1b" not in message and len(message) < 4300
    assert "exited with status 1" in caplog.text


def test_head_and_content_length(tmp_path):
    raw = b"Content-Type: text/plain\nContent-Length: 5\n\nhello"

    async def scenario(env):
        response, body = await env.fetch("/info.php", method="HEAD")
        assert response.head_length == 5 and body == b""
        response, body = await env.fetch("/info.php")
        assert body == b"hello"
        assert env.responder.connections == 1

    run(tmp_path, scenario, handler=output(raw))


def test_origin_content_encoding_is_kept(tmp_path):
    raw = b"Content-Type: text/plain\nContent-Encoding: gzip\n\n\x1f\x8bxx"

    async def scenario(env):
        response, body = await env.fetch("/info.php")
        assert response.headers["Content-Encoding"] == "gzip"
        assert not response.compression_allowed and body == b"\x1f\x8bxx"

    run(tmp_path, scenario, handler=output(raw))


@pytest.mark.parametrize("extra", [b"", b"X-Accel-Buffering: no\n"])
def test_large_response_streams(tmp_path, extra):
    payload = bytes(3 * 1024 * 1024)

    async def scenario(env):
        response = await resolve_route(
            env.request("/info.php"), env.server, ctx=env.ctx
        )
        assert response.stream is not None and response.stream_length == len(payload)
        assert sum([len(chunk) async for chunk in response.stream]) == len(payload)
        await response.aclose()
        env.assert_no_leak()
        assert len(env.pool._idle) == 1

    raw = b"Content-Type: text/plain\nContent-Length: %d\n" % len(payload)
    run(tmp_path, scenario, handler=output(raw + extra + b"\n" + payload))


@pytest.mark.parametrize("declared, sent", [(10, 2_000_000), (3_000_000, 2_000_000)])
def test_streamed_length_mismatch(tmp_path, declared, sent):
    async def scenario(env):
        response = await resolve_route(
            env.request("/info.php"), env.server, ctx=env.ctx
        )
        if declared < sent:
            assert response.body == bytes(declared) and response.stream is None
        else:
            with pytest.raises(Exception, match="shorter than"):
                async for _ in response.stream:
                    pass
        await response.aclose()
        env.assert_no_leak()

    raw = b"Content-Length: %d\n\n" % declared + bytes(sent)
    run(tmp_path, scenario, handler=output(raw))


# ---------------------------------------------------------------------------
# 接続プール
# ---------------------------------------------------------------------------


def test_keep_alive_reuse(tmp_path):
    async def scenario(env):
        for _ in range(5):
            await env.params("/info.php")
        assert env.responder.connections == 1
        assert [r.flags for r in env.responder.requests] == [1] * 5
        env.assert_no_leak()

    run(tmp_path, scenario)


def test_keep_alive_disabled(tmp_path):
    async def scenario(env):
        for _ in range(3):
            await env.params("/info.php")
        assert env.responder.connections == 3
        assert env.responder.requests[0].flags == 0

    run(tmp_path, scenario, keep_alive=False)


async def _drop_second_request(request, connection):
    """使い回された接続を、要求を読んだ直後に何も返さず閉じる。"""
    if request.connection == 1 and request.sequence == 2:
        connection.close()
        return
    await connection.respond(b"Content-Type: text/plain\n\nok")


@pytest.mark.parametrize(
    "method, status, connections", [("GET", 200, 2), ("POST", 502, 1)]
)
def test_stale_connection_retry(tmp_path, method, status, connections):
    async def scenario(env):
        await env.fetch("/info.php")
        response, _ = await env.fetch("/info.php", method=method)
        assert response.status == status
        assert env.responder.connections == connections
        env.assert_no_leak()

    run(tmp_path, scenario, handler=_drop_second_request)


def test_no_retry_on_fresh_connection_or_after_partial_response(tmp_path):
    async def handler(request, connection):
        if request.sequence == 2:
            await connection.stdout(b"Content-Ty")
        if request.sequence == 2 or request.connection == 2:
            connection.close()
            return
        await connection.respond(b"Content-Type: text/plain\n\nok")

    async def scenario(env):
        await env.fetch("/info.php")
        response, _ = await env.fetch("/info.php")
        assert response.status == 502 and len(env.responder.requests) == 2
        response, _ = await env.fetch("/info.php")
        assert response.status == 502 and len(env.responder.requests) == 3
        env.assert_no_leak()

    run(tmp_path, scenario, handler=handler)


def test_idle_connection_closed_by_application(tmp_path):
    async def handler(request, connection):
        await connection.respond(b"Content-Type: text/plain\n\nok")
        connection.close()

    async def scenario(env):
        await env.fetch("/info.php")
        await until(lambda: env.pool._idle and env.pool._idle[0].reader.at_eof())
        response, body = await env.fetch("/info.php", method="POST")
        assert response.status == 200 and body == b"ok"

    run(tmp_path, scenario, handler=handler)


async def _hang(request, connection):
    await connection.wait_closed_by_peer()


def test_timeout(tmp_path):
    async def scenario(env):
        response, _ = await env.fetch("/info.php")
        assert response.status == 504
        env.assert_no_leak()
        await until(lambda: env.responder.peer_closed == 1)

    run(tmp_path, scenario, handler=_hang, timeout=0.2)


def test_connect_failure(tmp_path):
    async def scenario(env):
        env.server.routes[0].fastcgi.address = f"127.0.0.1:{free_port()}"
        response, _ = await env.fetch("/info.php")
        assert response.status == 502
        env.assert_no_leak()

    run(tmp_path, scenario)


def test_pool_exhaustion_and_cancellation(tmp_path):
    async def scenario(env):
        first = asyncio.create_task(env.fetch("/info.php"))
        await until(lambda: len(env.responder.requests) == 1)
        response, _ = await env.fetch("/info.php")
        assert response.status == 503

        # 待ち行列で取り消されてもスロットは減らない
        waiting = asyncio.create_task(env.fetch("/info.php"))
        await asyncio.sleep(0.05)
        for task in (waiting, first):
            task.cancel()
        results = await asyncio.gather(first, waiting, return_exceptions=True)
        assert all(isinstance(r, asyncio.CancelledError) for r in results)
        env.assert_no_leak()
        assert env.pool._idle == []
        await until(lambda: env.responder.peer_closed == 1)
        assert env.responder.aborts == 1

    run(
        tmp_path,
        scenario,
        handler=_hang,
        max_connections=1,
        connect_timeout=0.2,
    )


def test_early_close_aborts(tmp_path):
    async def handler(request, connection):
        await connection.stdout(b"Content-Type: text/event-stream\n\ndata: 1\n\n")
        await connection.wait_closed_by_peer()

    async def scenario(env):
        for consume in (True, False):
            response = await resolve_route(
                env.request("/info.php"), env.server, ctx=env.ctx
            )
            if consume:
                assert await anext(response.stream) == b"data: 1\n\n"
            await response.aclose()
            env.assert_no_leak()
            assert env.pool._idle == []
        await until(lambda: env.responder.peer_closed == 2)
        assert env.responder.aborts == 2

    run(tmp_path, scenario, handler=handler)


def test_many_concurrent_requests(tmp_path):
    async def scenario(env):
        results = await asyncio.gather(
            *(
                env.fetch("/info.php?raw", method="POST", body=str(i).encode() * 100)
                for i in range(200)
            )
        )
        for i, (response, body) in enumerate(results):
            assert response.status == 200 and body == str(i).encode() * 100
        assert env.responder.connections <= 4
        env.assert_no_leak()

    run(tmp_path, scenario, max_connections=4)


# ---------------------------------------------------------------------------
# エンドツーエンド
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("transport", ["unix", "tcp"])
def test_end_to_end(tmp_path, transport):
    root = make_site(tmp_path / "www")
    port = free_port()
    # AF_UNIX のパス長制限と、Windows ドライブ上に socket を作れないことを避ける
    socket_dir = Path(tempfile.mkdtemp(prefix="fcgi-", dir="/tmp"))
    unix_path = str(socket_dir / "f.sock") if transport == "unix" else None
    try:
        with responder_thread(unix_path=unix_path) as (responder, address):
            config = f"""
global {{
  worker_processes = 1
  admin {{ socket = "{socket_dir}/admin.sock" }}
  logging {{ log_dir = "{tmp_path}/logs" }}
}}
server "app" {{
  host = "127.0.0.1"
  port = {port}
  root = "{root}"
  route "/" {{
    type = "fastcgi"
    fastcgi {{
      address = "{address}"
      front_controller = "/index.php"
      keep_alive = true
    }}
  }}
}}
"""
            with run_server(config, tmp_path, port):
                with httpx.Client(
                    base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=10
                ) as client:
                    reply = client.get("/pretty/url?a=1", headers={"Proxy": "x"})
                    assert reply.status_code == 200
                    params = reply.json()["params"]
                    assert params["SCRIPT_NAME"] == "/index.php"
                    assert params["REQUEST_URI"] == "/pretty/url?a=1"
                    assert "HTTP_PROXY" not in params

                    body = bytes(range(256)) * 4096
                    reply = client.post("/info.php?raw", content=body)
                    assert reply.status_code == 200 and reply.content == body

                    reply = client.get("/style.css")
                    assert reply.text == "SECRET style.css"
                    reply = client.head("/info.php")
                    assert reply.status_code == 200 and reply.content == b""
                    reply = client.get("/index.php.bak")
                    assert reply.status_code == 404 and "SECRET" not in reply.text
            assert responder.connections == 1
    finally:
        shutil.rmtree(socket_dir, ignore_errors=True)
