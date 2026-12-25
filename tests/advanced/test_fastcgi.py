"""FastCGI のスクリプト解決、CGI 変数、応答変換、接続プール、エンドツーエンド。

本物のサーバーを起動し、生の HTTP/1.1 で要求を送る。responder は同じイベントループで動かす。
"""

import asyncio
import hashlib
import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

from tests.fcgi_responder import Responder, echo_handler, record, responder_thread
from tests.harness import BINARY, free_port, run_server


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


@dataclass
class Reply:
    status: int
    headers: list[tuple[str, str]]
    body: bytes = b""
    complete: bool = True  # Content-Length / chunked の終端まで届いたか

    def all(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]

    def get(self, name):
        return ", ".join(self.all(name)) or None


async def read_head(reader) -> Reply:
    lines = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
    headers = [line.split(":", 1) for line in lines[1:] if line]
    return Reply(int(lines[0].split()[1]), [(k, v.strip()) for k, v in headers])


def dechunk(data: bytes) -> tuple[bytes, bool]:
    body = bytearray()
    while b"\r\n" in data:
        size, data = data.split(b"\r\n", 1)
        length = int(size, 16)
        if not length:
            return bytes(body), True
        body += data[:length]
        data = data[length + 2 :]
    return bytes(body), False


class Env:
    def __init__(self, port, directory, responder, root):
        self.port = port
        self.directory = directory
        self.responder = responder
        self.root = root

    async def open(self, path, method="GET", headers=None, body=b"", source=None):
        """要求を送り、(reader, writer) を返す。source は接続元アドレス。"""
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            self.port,
            local_addr=(source, 0) if source else None,
        )
        fields = {"Host": "example.test:8080", "Connection": "close"}
        fields |= headers or {}
        if body or method == "POST":
            fields["Content-Length"] = str(len(body))
        lines = [f"{method} {path} HTTP/1.1"]
        lines += [f"{name}: {value}" for name, value in fields.items()]
        writer.write("\r\n".join([*lines, "", ""]).encode("latin-1") + body)
        return reader, writer

    async def fetch(self, path, method="GET", **kwargs) -> Reply:
        reader, writer = await self.open(path, method, **kwargs)
        try:
            reply = await read_head(reader)
            data = bytearray()
            try:
                while chunk := await reader.read(65536):
                    data += chunk
            except ConnectionResetError:  # 途中で打ち切られた応答
                reply.complete = False
            data = bytes(data)
        finally:
            writer.close()
        length = reply.get("Content-Length")
        if method == "HEAD":
            reply.body = data
        elif reply.get("Transfer-Encoding") == "chunked":
            reply.body, reply.complete = dechunk(data)
        else:
            reply.body = data
            reply.complete &= length is None or len(data) == int(length)
        return reply

    async def params(self, path, **kwargs):
        reply = await self.fetch(path, **kwargs)
        assert reply.status == 200, (path, reply.status, reply.body)
        return json.loads(reply.body)["params"]

    def log(self) -> str:
        return (self.directory / "server.out").read_text(errors="replace")

    async def stats(self) -> dict:
        command = [BINARY, "stats", "--json", "--config", "server.hcl"]
        result = await asyncio.to_thread(
            subprocess.run,
            command,
            cwd=self.directory,
            capture_output=True,
            check=True,
            timeout=10,
        )
        return json.loads(result.stdout)


def server_config(directory, port, root, fastcgi) -> str:
    block = "\n".join(
        f"      {name} = {json.dumps(value)}" for name, value in fastcgi.items()
    )
    return f"""
global {{
  worker_processes = 1
  max_body_size = "16MB"
  max_connections_per_ip = 1000
  graceful_timeout = "1s"
  admin {{ socket = "{directory}/admin.sock" }}
  logging {{ log_dir = "{directory}/logs" }}
}}
server "s" {{
  host = "127.0.0.1"
  port = {port}
  root = "{root}"
  route "/" {{
    type = "fastcgi"
    fastcgi {{
{block}
    }}
  }}
}}
"""


def run(tmp_path, scenario, handler=echo_handler, *, upstream=None, **options):
    """options は fastcgi ブロックの設定。upstream は responder の代わりの接続処理。"""

    async def main():
        responder = backend = None
        if upstream:
            backend = await asyncio.start_server(upstream, "127.0.0.1", 0)
            address = f"127.0.0.1:{backend.sockets[0].getsockname()[1]}"
        else:
            responder = Responder(handler)
            address = await responder.start()
        root = make_site(tmp_path / "www")
        port = free_port()
        fastcgi = {"address": address, "keep_alive": True} | options
        config = server_config(tmp_path, port, root, fastcgi)
        server = run_server(config, tmp_path, port)
        try:
            await asyncio.to_thread(server.__enter__)
            try:
                async with asyncio.timeout(20):
                    await scenario(Env(port, tmp_path, responder, root))
            finally:
                await asyncio.to_thread(server.__exit__, None, None, None)
        finally:
            if backend:
                backend.close()
            if responder:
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
# 設定
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("address", ["", "unix:", "host", "::1:9000", "h:0", "h:x"])
def test_fastcgi_address_rejects(tmp_path, address):
    config = server_config(tmp_path, 8080, tmp_path, {"address": address})
    path = tmp_path / "server.hcl"
    path.write_text(config)
    result = subprocess.run(
        [BINARY, "check", "--config", str(path)],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )
    assert result.returncode == 1
    assert "address" in result.stdout + result.stderr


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
            response = await env.fetch(path)
            if front_controller is None:
                assert response.status == 404, path
            else:
                params = json.loads(response.body)["params"]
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
        response = await env.fetch(path)
        assert response.status in (400, 404)
        assert b"SECRET" not in response.body
        assert env.responder.requests == []

    run(tmp_path, scenario, front_controller="/index.php")


def test_static_files_and_directory_redirect(tmp_path):
    async def scenario(env):
        response = await env.fetch("/style.css")
        assert response.status == 200 and response.body == b"SECRET style.css"
        assert response.get("Content-Type").startswith("text/css")
        response = await env.fetch("/style.css", method="POST")
        assert response.status == 405
        response = await env.fetch("/sub?a=1&b=2")
        assert response.status == 301
        assert response.get("Location") == "/sub/?a=1&b=2"
        assert env.responder.requests == []

    run(tmp_path, scenario)


def test_no_local_stat_with_remote_root(tmp_path):
    async def scenario(env):
        params = await env.params("/remote/only.php/p")
        assert params["SCRIPT_FILENAME"] == "/var/www/remote/only.php"
        assert params["PATH_TRANSLATED"] == "/var/www/p"
        params = await env.params("/blog/")
        assert params["SCRIPT_NAME"] == "/blog/index.php"
        response = await env.fetch("/style.css")
        assert response.status == 404

    run(tmp_path, scenario, check_script=False, root="/var/www/")


# ---------------------------------------------------------------------------
# CGI 変数
# ---------------------------------------------------------------------------


def test_params_and_header_filtering(tmp_path):
    async def scenario(env):
        reader, writer = await env.open(
            "/info.php?q=%20",
            method="POST",
            body=b"abc",
            headers={
                "Proxy": "http://evil.test",
                "X_Forwarded_For": "spoofed",
                "X.Forwarded.For": "spoofed",
                "X-Real-Thing": "yes",
                "Content-Type": "text/plain",
                "Connection": "close, x-drop",
                "X-Drop": "1",
                "Authorization": "Basic Zm9vOmJhcg==",
            },
        )
        remote_port = writer.get_extra_info("sockname")[1]
        response = await read_head(reader)
        body = await reader.read()
        writer.close()
        assert response.status == 200
        params = json.loads(body)["params"]
        assert "HTTP_PROXY" not in params
        assert "HTTP_X_FORWARDED_FOR" not in params
        assert "spoofed" not in params.values()
        assert "HTTP_CONNECTION" not in params and "HTTP_X_DROP" not in params
        assert "HTTP_CONTENT_LENGTH" not in params
        assert params["HTTP_X_REAL_THING"] == "yes"
        assert params["HTTP_AUTHORIZATION"].startswith("Basic ")
        assert params["HTTP_HOST"] == "example.test:8080"
        assert params["SERVER_NAME"] == "example.test"
        assert params["SERVER_PORT"] == str(env.port)
        assert params["CONTENT_LENGTH"] == "3"
        assert params["CONTENT_TYPE"] == "text/plain"
        assert params["QUERY_STRING"] == "q=%20"
        assert params["REMOTE_ADDR"] == "127.0.0.1"
        assert params["REMOTE_PORT"] == str(remote_port)
        assert params["REDIRECT_STATUS"] == "200"
        assert "HTTPS" not in params
        assert params["X_CUSTOM"] == f"127.0.0.1|example.test:8080|{env.root}"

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
    long_value = "v" * 100_000  # PARAMS が複数のレコードに分かれる長さ

    async def scenario(env):
        for _ in range(2):
            response = await env.fetch("/info.php?raw", method="POST", body=body)
            assert response.status == 200
            digest = hashlib.sha256(response.body).digest()
            assert digest == hashlib.sha256(body).digest()
        # ヘッダー全体の上限 (64 KiB) に収まる大きさ
        params = await env.params("/info.php", headers={"X-Big": "b" * 60_000})
        assert params["HTTP_X_BIG"] == "b" * 60_000
        assert params["X_LONG"] == long_value
        assert env.responder.connections == 1

    run(tmp_path, scenario, params={"X_LONG": long_value}, max_connections=1)


def test_output_before_stdin_is_consumed_does_not_deadlock(tmp_path):
    async def upstream(reader, writer):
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

    async def scenario(env):
        for _ in range(2):  # 2 回目は枠が返っていないと通らない
            response = await env.fetch(
                "/info.php", method="POST", body=bytes(8 * 1024 * 1024)
            )
            assert response.status == 200
            assert len(response.body) == 3 * 1024 * 1024

    run(tmp_path, scenario, upstream=upstream, keep_alive=False, max_connections=1)


# ---------------------------------------------------------------------------
# 応答変換
# ---------------------------------------------------------------------------


def test_response_headers(tmp_path):
    raw = (
        b"Status: 201 Created\nContent-Type: text/plain\n"
        b"Set-Cookie: a=1; Path=/\r\nSet-Cookie: b=2\n"
        b"X-Multi: one\nx-multi: two\n"
        b"Connection: x-hop\nX-Hop: 1\nTransfer-Encoding: chunked\n"
        b"Server: PHP\nDate: now\nX-Sendfile: /etc/passwd\n"
        b"X-Accel-Redirect: /internal\nx-frame-options: SAMEORIGIN\n\r\nhello\n\nworld"
    )
    # サーバーが付けるもの。値は下で個別に確かめる
    added = {
        "server",
        "date",
        "connection",
        "content-length",
        "x-content-type-options",
        "referrer-policy",
        "vary",
    }

    async def scenario(env):
        response = await env.fetch("/info.php")
        assert response.status == 201
        assert response.body == b"hello\n\nworld"
        names = {name.lower() for name, _ in response.headers} - added
        assert names == {"content-type", "set-cookie", "x-multi", "x-frame-options"}
        assert response.all("Content-Type") == ["text/plain"]
        assert response.all("Set-Cookie") == ["a=1; Path=/", "b=2"]
        assert response.all("X-Multi") == ["one, two"]
        assert response.all("X-Frame-Options") == ["SAMEORIGIN"]
        assert response.all("Server") == ["MyHTTPServer"]
        assert response.all("Date") != ["now"] and len(response.all("Date")) == 1
        assert response.all("Connection") == ["close"]
        await until(
            lambda: "X-Sendfile" in env.log() and "X-Accel-Redirect" in env.log()
        )

    run(tmp_path, scenario, handler=output(raw))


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
        response = await env.fetch("/info.php")
        assert response.status == status

    run(tmp_path, scenario, handler=output(raw))


def test_headers_split_across_records(tmp_path):
    async def handler(request, connection):
        for byte in b"Content-Type: text/x\r\nX-A: 1\r\n\r\nbody":
            await connection.stdout(bytes((byte,)))
        await connection.end()

    async def scenario(env):
        response = await env.fetch("/info.php")
        assert response.get("X-A") == "1" and response.body == b"body"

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
        b"X-A: 1\nCache-Control : private\n\n",
        b"X-A: 1\nCache-Control: private\x01\n\n",
        b"X-Big: " + b"a" * 70000 + b"\n\n",
    ],
    ids=lambda raw: repr(raw[:20]),
)
def test_malformed_output(tmp_path, raw):
    async def scenario(env):
        for _ in range(2):  # 枠が返っていなければ 2 回目は 503 になる
            response = await env.fetch("/info.php")
            assert response.status == 502
        stats = await env.stats()
        assert stats["total"]["upstream_errors"] == {"fastcgi": 2}

    run(
        tmp_path,
        scenario,
        handler=output(raw),
        max_connections=1,
        connect_timeout="500ms",
    )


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
        for _ in range(2):
            response = await env.fetch("/info.php")
            assert response.status == status
        assert env.responder.connections == 2  # 壊れた接続は使い回さない

    run(tmp_path, scenario, handler=handler, max_connections=1)


def test_stderr_is_logged_not_sent(tmp_path):
    async def handler(request, connection):
        await connection.stderr(b"PHP Warning: x\nFAKE LOG LINE\x1b[31m" + b"z" * 9000)
        await connection.stdout(b"Content-Type: text/plain\n\nok")
        await connection.end(app_status=1)

    async def scenario(env):
        response = await env.fetch("/info.php")
        assert response.body == b"ok"
        await until(
            lambda: (
                "FastCGI stderr" in env.log() and "exited with status 1" in env.log()
            )
        )
        (line,) = [s for s in env.log().split("\n") if "FastCGI stderr" in s]
        message = line[line.index("FastCGI stderr") :]
        assert "FAKE LOG LINE" in message  # 改行で別の行に分かれていない
        assert "\x1b" not in message and len(message) < 4300

    run(tmp_path, scenario, handler=handler)


def test_head_and_content_length(tmp_path):
    raw = b"Content-Type: text/plain\nContent-Length: 5\n\nhello"

    async def scenario(env):
        response = await env.fetch("/info.php", method="HEAD")
        assert response.get("Content-Length") == "5" and response.body == b""
        response = await env.fetch("/info.php")
        assert response.body == b"hello"
        assert env.responder.connections == 1

    run(tmp_path, scenario, handler=output(raw))


def test_origin_content_encoding_is_kept(tmp_path):
    payload = b"\x1f\x8b" + b"x" * 5000  # 圧縮の対象になる大きさ
    raw = b"Content-Type: text/plain\nContent-Encoding: gzip\n\n" + payload

    async def scenario(env):
        response = await env.fetch(
            "/info.php", headers={"Accept-Encoding": "zstd, br, gzip"}
        )
        assert response.all("Content-Encoding") == ["gzip"]
        assert response.complete and response.body == payload

    run(tmp_path, scenario, handler=output(raw))


@pytest.mark.parametrize(
    "extra, first",
    [(b"", 2 * 1024 * 1024), (b"X-Accel-Buffering: no\n", 10)],
    ids=["large", "unbuffered"],
)
def test_large_response_streams(tmp_path, extra, first):
    payload = bytes(3 * 1024 * 1024)
    head = b"Content-Type: text/plain\nContent-Length: %d\n" % len(payload)
    received = asyncio.Event()

    async def handler(request, connection):
        await connection.stdout(head + extra + b"\n" + payload[:first])
        await received.wait()
        await connection.stdout(payload[first:])
        await connection.end()

    async def scenario(env):
        for _ in range(2):
            received.clear()
            reader, writer = await env.open("/info.php")
            response = await read_head(reader)
            assert response.get("Content-Length") == str(len(payload))
            # 全体が出そろう前に本文が届く
            start = await reader.readexactly(1)
            received.set()
            assert start + await reader.read() == payload
            writer.close()
        assert env.responder.connections == 1

    run(tmp_path, scenario, handler=handler, max_connections=1)


@pytest.mark.parametrize("declared, sent", [(10, 2_000_000), (3_000_000, 2_000_000)])
def test_streamed_length_mismatch(tmp_path, declared, sent):
    raw = b"Content-Length: %d\n\n" % declared + bytes(sent)

    async def scenario(env):
        for _ in range(2):  # 2 回目は枠が返っていないと 503 になる
            response = await env.fetch("/info.php")
            assert response.status == 200
            assert response.get("Content-Length") == str(declared)
            assert response.complete == (declared < sent)
            if response.complete:
                assert response.body == bytes(declared)
            else:  # 打ち切られたと分かる
                assert len(response.body) < declared
        if declared > sent:
            await until(lambda: "shorter than" in env.log())

    run(
        tmp_path,
        scenario,
        handler=output(raw),
        max_connections=1,
        connect_timeout="500ms",
    )


# ---------------------------------------------------------------------------
# 接続プール
# ---------------------------------------------------------------------------


def test_keep_alive_reuse(tmp_path):
    async def scenario(env):
        for _ in range(5):
            await env.params("/info.php")
        assert env.responder.connections == 1
        assert [r.flags for r in env.responder.requests] == [1] * 5

    run(tmp_path, scenario, max_connections=1)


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
        response = await env.fetch("/info.php", method=method)
        assert response.status == status
        assert env.responder.connections == connections
        assert (await env.fetch("/info.php")).status == 200  # 枠は返っている

    run(tmp_path, scenario, handler=_drop_second_request, max_connections=1)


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
        response = await env.fetch("/info.php")
        assert response.status == 502 and len(env.responder.requests) == 2
        response = await env.fetch("/info.php")
        assert response.status == 502 and len(env.responder.requests) == 3
        assert (await env.fetch("/info.php")).status == 200

    run(tmp_path, scenario, handler=handler, max_connections=1)


def test_idle_connection_closed_by_application(tmp_path):
    async def handler(request, connection):
        await connection.respond(b"Content-Type: text/plain\n\nok")
        connection.close()

    async def scenario(env):
        await env.fetch("/info.php")
        await asyncio.sleep(0.2)  # 切断がサーバーに届くまで (外からは観測できない)
        response = await env.fetch("/info.php", method="POST")
        assert response.status == 200 and response.body == b"ok"

    run(tmp_path, scenario, handler=handler)


async def _hang(request, connection):
    if request.params["QUERY_STRING"] == "ok":
        await connection.respond(b"Content-Type: text/plain\n\nok")
    else:
        await connection.wait_closed_by_peer()


def test_timeout(tmp_path):
    async def scenario(env):
        response = await env.fetch("/info.php")
        assert response.status == 504
        await until(lambda: env.responder.peer_closed == 1)
        assert (await env.fetch("/info.php?ok")).status == 200

    run(tmp_path, scenario, handler=_hang, timeout="200ms", max_connections=1)


def test_connect_failure(tmp_path):
    async def scenario(env):
        for _ in range(2):
            response = await env.fetch("/info.php")
            assert response.status == 502

    run(
        tmp_path,
        scenario,
        address=f"127.0.0.1:{free_port()}",
        max_connections=1,
        connect_timeout="500ms",
    )


def test_pool_exhaustion_returns_503(tmp_path):
    async def scenario(env):
        first = asyncio.create_task(env.fetch("/info.php"))
        await until(lambda: len(env.responder.requests) == 1)
        # 同じ IP は upstream の枠 (gate) で待たされるので、別の IP から送る
        response = await env.fetch("/info.php", source="127.0.0.2")
        assert response.status == 503
        assert len(env.responder.requests) == 1
        assert (await first).status == 504
        await until(lambda: env.responder.peer_closed == 1)
        assert env.responder.aborts == 1
        assert (await env.fetch("/info.php?ok")).status == 200

    run(
        tmp_path,
        scenario,
        handler=_hang,
        max_connections=1,
        connect_timeout="200ms",
        timeout="1s",
    )


def test_early_close_aborts(tmp_path):
    async def handler(request, connection):
        await connection.stdout(b"Content-Type: text/event-stream\n\ndata: 1\n\n")
        await connection.wait_closed_by_peer()

    async def scenario(env):
        for count, consume in enumerate((True, False), 1):
            reader, writer = await env.open("/info.php")
            assert (await read_head(reader)).status == 200
            if consume:
                await reader.readuntil(b"data: 1\n\n")
            writer.close()
            # 次の要求が通るのは、枠が返ってから
            await until(lambda n=count: env.responder.peer_closed == n)
        assert env.responder.aborts == 2
        assert env.responder.connections == 2

    run(tmp_path, scenario, handler=handler, max_connections=1)


def test_many_concurrent_requests(tmp_path):
    async def scenario(env):
        results = await asyncio.gather(
            *(
                env.fetch("/info.php?raw", method="POST", body=str(i).encode() * 100)
                for i in range(200)
            )
        )
        for i, response in enumerate(results):
            assert response.status == 200 and response.body == str(i).encode() * 100
        assert env.responder.connections <= 4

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
