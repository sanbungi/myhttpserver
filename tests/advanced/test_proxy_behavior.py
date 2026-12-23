"""リバースプロキシと SSRF 対策を壊しに行く。"""

import gzip
import ipaddress
import socket
import threading
import time

import pytest
import zstandard

from src.server import ssrf
from tests.advanced.test_request_parsing import (
    Origin,
    Reader,
    connect,
    fetch,
    reply,
    started_server,
)
from tests.harness import free_port

TEXT = b"".join(b"proxied line %05d\n" % i for i in range(300))
LARGE = bytes(range(256)) * (5 * 4096)
TYPE_TEXT = "Content-Type: text/plain"


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    directory = tmp_path_factory.mktemp("proxy")
    origin = Origin()

    def route(path, upstream, extra=""):
        return f"""
  route "{path}" {{
    type = "proxy"
    backend {{
      upstream = "{upstream}"
      {extra}
    }}
  }}
"""

    base = f"http://127.0.0.1:{origin.port}"
    routes = (
        route("/p", base)
        + route("/base", base + "/prefix")
        + route("/slow", base, 'timeout = "300ms"')
        + route("/down", f"http://127.0.0.1:{free_port()}")
    )
    with started_server(directory, routes) as port:
        yield port, origin
    origin.close()


@pytest.fixture
def port(env):
    env[1].requests.clear()
    env[1].handlers.clear()
    return env[0]


@pytest.fixture
def origin(env):
    return env[1]


# --- リクエストの組み立て -----------------------------------------------------


@pytest.mark.parametrize(
    "path, forwarded",
    [
        ("/p", "/"),
        ("/p/", "/"),
        ("/p/a/", "/a/"),
        ("/p/a", "/a"),
        ("/p/a%20b/%E6%97%A5", "/a%20b/%E6%97%A5"),
        ("/p/x%2Fy", "/x%2Fy"),
        ("/p/%23%3F", "/%23%3F"),
        ("/p/a;v=1/+:,!$'()*", "/a;v=1/+:,!$'()*"),
        ("/p/s?q=%20a+b&u=http://x/y&e=", "/s?q=%20a+b&u=http://x/y&e="),
        ("/p/@evil.example/x", "/@evil.example/x"),
        ("/p//evil.example/x", "/evil.example/x"),
        ("/base/x/y/", "/prefix/x/y/"),
    ],
)
def test_target_forwarded_verbatim(port, origin, path, forwarded):
    assert fetch(port, path).status == 200
    assert [r.target for r in origin.requests] == [forwarded]
    assert origin.requests[0].header("host") == f"127.0.0.1:{origin.port}"


def test_hop_by_hop_and_accept_encoding_not_forwarded(port, origin):
    fetch(
        port,
        "/p/x",
        {
            "Connection": "close, X-Secret",
            "X-Secret": "1",
            "Keep-Alive": "timeout=5",
            "TE": "trailers",
            "Trailer": "X-T",
            "Upgrade": "websocket",
            "Proxy-Authorization": "Basic x",
            "Accept-Encoding": "br",
            "X-Keep": "1",
        },
    )
    seen = origin.requests[0]
    for name in ("x-secret", "keep-alive", "te", "trailer", "upgrade", "proxy-authorization"):
        assert seen.header(name) is None, name
    assert seen.header("x-keep") == "1"
    assert "br" not in seen.header("accept-encoding", "")
    assert "x-secret" not in seen.header("connection", "").lower()


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_method_and_body_forwarded(port, origin, method):
    assert fetch(port, "/p/x", method=method, body=b"payload").status == 200
    assert (origin.requests[0].method, origin.requests[0].body) == (method, b"payload")


def test_empty_post_keeps_content_length_zero(port, origin):
    fetch(port, "/p/x", {"Content-Length": "0"}, method="POST")
    assert origin.requests[0].header("content-length") == "0"


def test_upstream_cookies_never_leak_to_another_client(port, origin):
    """共有クライアントの cookie jar が別の利用者へ Cookie を付けてはならない。"""
    origin.handlers["/login"] = reply(headers=("Set-Cookie: session=alice-secret; Path=/",))
    assert fetch(port, "/p/login").header("set-cookie").startswith("session=alice-secret")
    fetch(port, "/p/me")
    assert origin.requests[-1].header("cookie") is None


def test_client_cookie_forwarded_unchanged(port, origin):
    origin.handlers["/login2"] = reply(headers=("Set-Cookie: other=bob; Path=/",))
    fetch(port, "/p/login2")
    fetch(port, "/p/me", {"Cookie": "mine=1"})
    assert origin.requests[-1].all("cookie") == ["mine=1"]


# --- 応答の中継 ---------------------------------------------------------------


def test_response_hop_by_hop_dropped(port, origin):
    origin.handlers["/h"] = (
        b"HTTP/1.1 200 OK\r\nConnection: close, X-Internal\r\nX-Internal: 1\r\n"
        b"Keep-Alive: timeout=1\r\nProxy-Authenticate: Basic\r\nUpgrade: h2c\r\n"
        b"Server: upstream/9.9\r\nX-Keep: 1\r\nContent-Length: 2\r\n\r\nok"
    )
    res = fetch(port, "/p/h")
    for name in ("x-internal", "keep-alive", "proxy-authenticate", "upgrade"):
        assert res.header(name) is None, name
    assert res.all("server") == ["MyHTTPServer"]
    assert res.header("x-keep") == "1"
    assert res.all("connection") == ["close"]
    assert res.all("content-length") == ["2"]


@pytest.mark.parametrize("accept", ["", "gzip", "zstd"])
def test_gzip_origin_is_decoded_and_recompressed(port, origin, accept):
    origin.handlers["/gz"] = reply(gzip.compress(TEXT), headers=(TYPE_TEXT, "Content-Encoding: gzip"))
    res = fetch(port, "/p/gz", {"Accept-Encoding": accept})
    assert res.all("content-encoding") == ([accept] if accept else [])
    body = res.body
    if accept == "gzip":
        body = gzip.decompress(body)
    elif accept == "zstd":
        body = zstandard.ZstdDecompressor().decompressobj().decompress(body)
    assert body == TEXT


def test_unrequested_br_encoding_is_not_silently_stripped(port, origin):
    """RFC 9110 §8.4: 復号していない符号化は Content-Encoding を残すか失敗させる。"""
    payload = b"\x1b\x03\x00not-really-brotli" * 4
    origin.handlers["/br"] = reply(payload, headers=(TYPE_TEXT, "Content-Encoding: br"))
    res = fetch(port, "/p/br", {"Accept-Encoding": "br"})
    assert res.status == 502 or res.header("content-encoding") == "br", (res.status, res.fields)


def test_partial_content_is_not_recompressed(port, origin):
    """206 を圧縮すると Content-Range が指すバイトと本体が食い違う。"""
    part = TEXT[100:1100]
    origin.handlers["/r"] = reply(
        part,
        "206 Partial Content",
        (TYPE_TEXT, f"Content-Range: bytes 100-1099/{len(TEXT)}"),
    )
    res = fetch(port, "/p/r", {"Range": "bytes=100-1099", "Accept-Encoding": "gzip"})
    assert res.status == 206
    assert res.header("content-encoding") is None
    assert res.body == part


def test_no_transform_is_honoured(port, origin):
    """RFC 9111 §5.2.2.6"""
    origin.handlers["/nt"] = reply(TEXT, headers=(TYPE_TEXT, "Cache-Control: no-transform"))
    res = fetch(port, "/p/nt", {"Accept-Encoding": "gzip"})
    assert res.header("content-encoding") is None


def test_upstream_vary_is_preserved(port, origin):
    origin.handlers["/v"] = reply(TEXT, headers=(TYPE_TEXT, "Vary: Cookie"))
    vary = fetch(port, "/p/v", {"Accept-Encoding": "gzip"}).header("vary").lower()
    assert "cookie" in vary and "accept-encoding" in vary


def test_head_keeps_content_length(port, origin):
    origin.handlers["/head"] = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 12345\r\n\r\n"
    res = fetch(port, "/p/head", method="HEAD")
    assert (res.status, res.header("content-length")) == (200, "12345")


def test_head_of_encoded_resource_does_not_advertise_zero(port, origin):
    """RFC 9110 §8.6: HEAD の Content-Length は GET と同じか、省略する。"""
    origin.handlers["/hgz"] = (
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Encoding: gzip\r\nContent-Length: 999\r\n\r\n"
    )
    res = fetch(port, "/p/hgz", method="HEAD")
    assert res.header("content-length") != "0", res.fields


@pytest.mark.parametrize("status, code", [("204 No Content", 204), ("304 Not Modified", 304)])
def test_bodyless_status_pass_through(port, origin, status, code):
    origin.handlers["/n"] = f'HTTP/1.1 {status}\r\nConnection: close\r\nETag: "u1"\r\n\r\n'.encode()
    # 204 は 2xx なので、一致する条件付き GET を 304 にするのは正しい。一致しない値で送る
    condition = "u1" if code == 304 else "u0"
    with connect(port) as sock:
        one = f'GET /p/n HTTP/1.1\r\nHost: a\r\nIf-None-Match: "{condition}"\r\n\r\n'.encode()
        sock.sendall(one + b"GET /p/after HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        reader = Reader(sock)
        first, second = reader.response(), reader.response()
    assert (first.status, first.header("etag"), first.header("content-length")) == (code, '"u1"', None)
    assert second.body == b"ok"
    assert origin.requests[0].header("if-none-match") == f'"{condition}"'


def test_multiple_set_cookie_rewritten_separately(port, origin):
    origin.handlers["/c"] = reply(
        headers=(
            "Set-Cookie: a=1; Domain=127.0.0.1; Path=/; Secure; SameSite=None",
            "Set-Cookie: b=2; Expires=Wed, 21 Oct 2037 07:28:00 GMT",
            "Set-Cookie: c=3; Domain=other.example",
        )
    )
    cookies = fetch(port, "/p/c").all("set-cookie")
    assert cookies == [
        "a=1; Path=/; SameSite=Lax",
        "b=2; Expires=Wed, 21 Oct 2037 07:28:00 GMT",
        "c=3; Domain=other.example",
    ]


@pytest.mark.parametrize("status", ["301 Moved", "302 Found", "307 Temporary Redirect"])
def test_redirect_not_followed(port, origin, status):
    origin.handlers["/go"] = reply(b"", status, ("Location: http://169.254.169.254/latest",))
    res = fetch(port, "/p/go")
    assert res.status == int(status[:3])
    assert res.header("location") == "http://169.254.169.254/latest"
    assert len(origin.requests) == 1


def test_obs_text_header_bytes_are_preserved(port, origin):
    """RFC 9110 §5.5: obs-text は不透明なバイトとして中継する。"""
    origin.handlers["/o"] = reply(headers=("X-Name: caf\xe9",))
    assert fetch(port, "/p/o").header("x-name") == "caf\xe9"


# --- ストリーミング -----------------------------------------------------------


@pytest.mark.parametrize("encoded", [False, True], ids=["identity", "gzip"])
def test_large_response(port, origin, encoded):
    if encoded:
        origin.handlers["/big"] = reply(gzip.compress(LARGE, 1), headers=("Content-Encoding: gzip",))
    else:
        origin.handlers["/big"] = reply(LARGE)
    res = fetch(port, "/p/big")
    assert res.complete and res.body == LARGE
    if not encoded:
        assert res.header("content-length") == str(len(LARGE))


def _chunk(data: bytes) -> bytes:
    return b"%x\r\n" % len(data) + data + b"\r\n"


def _chunked_head(content_type: str) -> bytes:
    return (
        f"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: {content_type}\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
    ).encode()


@pytest.mark.parametrize(
    "content_type, first",
    [("text/event-stream", b"data: 1\n\n"), ("application/octet-stream", b"A" * (2 * 1024 * 1024))],
    ids=["event_stream", "large_chunked"],
)
def test_first_data_arrives_before_origin_finishes(port, origin, content_type, first):
    release = threading.Event()

    def handler(conn, _):
        conn.sendall(_chunked_head(content_type) + _chunk(first))
        release.wait(8)
        conn.sendall(_chunk(b"END") + b"0\r\n\r\n")

    origin.handlers["/s"] = handler
    try:
        with connect(port, timeout=3) as sock:
            sock.sendall(b"GET /p/s HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAccept-Encoding: gzip\r\n\r\n")
            reader = Reader(sock)
            head = reader.head()
            assert head.header("transfer-encoding") == "chunked"
            assert head.header("content-encoding") is None
            size = int(reader.until(b"\r\n"), 16)
            assert reader.exactly(size + 2)[0][:size] == first[:size]
            release.set()
            assert b"END" in reader.rest()
    finally:
        release.set()


@pytest.mark.parametrize(
    "response",
    [
        b"HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n" + b"x" * 1_500_000,
        _chunked_head("application/octet-stream") + _chunk(b"x" * 1_500_000),
        _chunked_head("text/event-stream") + _chunk(b"data: 1\n\n"),
        b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n" + b"x" * 10,
        _chunked_head("text/plain") + _chunk(b"x" * 10),
    ],
    ids=["streamed_length", "streamed_chunked", "event_stream", "buffered_length", "buffered_chunked"],
)
def test_origin_dying_mid_body_is_not_a_clean_response(port, origin, response):
    origin.handlers["/die"] = response
    with connect(port) as sock:
        sock.sendall(b"GET /p/die HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        res = Reader(sock).response()
    assert res is None or res.status == 502 or not res.complete, (res.status, len(res.body))


def test_connection_refused_is_502(port):
    assert fetch(port, "/down/x").status == 502


def test_origin_closing_without_response_is_502(port, origin):
    origin.handlers["/nothing"] = b""
    assert fetch(port, "/p/nothing").status == 502


def test_timeout_is_504(port, origin):
    release = threading.Event()
    origin.handlers["/t"] = lambda conn, _: release.wait(4)
    try:
        started = time.monotonic()
        assert fetch(port, "/slow/t").status == 504
        assert time.monotonic() - started < 3
    finally:
        release.set()


@pytest.mark.parametrize("idle", [False, True], ids=["sending", "idle"])
def test_client_disconnect_closes_upstream(port, origin, idle):
    closed = threading.Event()

    def handler(conn, _):
        conn.sendall(_chunked_head("text/event-stream") + _chunk(b"data: 1\n\n"))
        conn.settimeout(0.05)
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                if not conn.recv(1):
                    break
            except TimeoutError:
                if not idle:
                    try:
                        conn.sendall(_chunk(b"data: tick\n\n"))
                    except OSError:
                        break
            except OSError:
                break
        else:
            return
        closed.set()

    origin.handlers["/sse"] = handler
    sock = connect(port)
    sock.sendall(b"GET /p/sse HTTP/1.1\r\nHost: a\r\n\r\n")
    reader = Reader(sock)
    assert reader.head().status == 200
    assert reader.until(b"data: 1") is not None
    sock.close()
    assert closed.wait(3), "upstream connection is still open 3s after the client left"


# --- SSRF --------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.2", "169.254.169.254",
        "172.31.255.255", "192.168.1.1", "198.19.0.1", "::1", "fd00::1", "fe80::1",
        "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:192.168.0.1",
        "::ffff:169.254.169.254", "::ffff:100.64.0.1", "::ffff:0.0.0.0", "::",
    ],
)
def test_private_addresses_are_recognised(address):
    assert ssrf._is_private_ip(ipaddress.ip_address(address))


@pytest.mark.parametrize("address", ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:4860:4860::8888"])
def test_public_addresses_are_allowed(address):
    assert not ssrf._is_private_ip(ipaddress.ip_address(address))


def _resolver(monkeypatch, table: dict):
    def fake(host, *_args, **_kwargs):
        if not table.get(host):
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in table[host]]

    monkeypatch.setattr(ssrf.socket, "getaddrinfo", fake)


def test_guard_allows_configured_upstream_and_allowlist(monkeypatch):
    import asyncio

    _resolver(monkeypatch, {"app.internal": ["10.0.0.5"], "lan.internal": ["192.168.3.3"]})
    guard = ssrf.UpstreamGuard()
    asyncio.run(guard.check("http://app.internal:8080", []))
    asyncio.run(guard.check("http://127.0.0.1:1", []))
    asyncio.run(guard.check("http://lan.internal", ["192.168.0.0/16"]))


def test_guard_blocks_rebinding_to_another_private_address(monkeypatch):
    import asyncio

    table = {"ext.example": ["93.184.216.34"]}
    _resolver(monkeypatch, table)
    guard = ssrf.UpstreamGuard()
    guard.TTL = 0
    asyncio.run(guard.check("http://ext.example", []))
    table["ext.example"] = ["169.254.169.254"]
    with pytest.raises(ValueError):
        asyncio.run(guard.check("http://ext.example", []))


def test_guard_follows_an_upstream_that_moves_within_the_lan(monkeypatch):
    """コンテナの作り直しで IP が変わっても使え、loopback や metadata へは動けない。"""
    import asyncio

    table = {"app": ["172.18.0.4"]}
    _resolver(monkeypatch, table)
    guard = ssrf.UpstreamGuard()
    guard.TTL = 0
    asyncio.run(guard.check("http://app:8080", []))
    table["app"] = ["172.18.0.5"]
    asyncio.run(guard.check("http://app:8080", []))
    for address in ("169.254.169.254", "127.0.0.1"):
        table["app"] = [address]
        with pytest.raises(ValueError, match="ssrf_allow"):
            asyncio.run(guard.check("http://app:8080", []))


def test_guard_public_upstream_cannot_move_into_the_lan(monkeypatch):
    import asyncio

    table = {"ext.example": ["93.184.216.34"]}
    _resolver(monkeypatch, table)
    guard = ssrf.UpstreamGuard()
    guard.TTL = 0
    asyncio.run(guard.check("http://ext.example", []))
    table["ext.example"] = ["10.0.0.5"]
    with pytest.raises(ValueError):
        asyncio.run(guard.check("http://ext.example", []))


def test_guard_recovers_after_dns_failure(monkeypatch):
    import asyncio

    table: dict = {}
    _resolver(monkeypatch, table)
    guard = ssrf.UpstreamGuard()
    guard.TTL = 0
    for allow in ([], ["192.168.0.0/16"]):
        table.clear()
        with pytest.raises(ValueError):
            asyncio.run(guard.check("http://app.internal", allow))
        table["app.internal"] = ["10.0.0.5"]
        asyncio.run(guard.check("http://app.internal", allow))
