"""docs/architecture.md「過去の修正で守る挙動」の表を 1 行 1 テストで固定する。"""

import asyncio
import gzip
import ipaddress

import httpx
import pytest

from src.server import proxy_handler, ssrf
from src.server.config_model import BackendConfig, RouteConfig, ServerConfig
from src.server.context import WorkerContext
from src.server.paths import parse_target
from src.server.protocol import HTTPRequest, HTTPResponse
from tests.advanced.test_request_parsing import (
    Origin,
    Reader,
    connect,
    fetch,
    reply,
    started_server,
)


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    directory = tmp_path_factory.mktemp("history")
    root = directory / "www"
    (root / "list" / ".secretdir").mkdir(parents=True)
    (root / "list" / "visible.txt").write_bytes(b"v")
    (root / "list" / ".htpasswd").write_bytes(b"s")
    (root / "page.txt").write_bytes(b"page " * 100)
    origin = Origin()
    base = f"http://127.0.0.1:{origin.port}"
    routes = f"""
  route "/" {{ type = "static" }}
  route "/list" {{
    type = "static"
    autoindex = true
  }}
  route "/p" {{
    type = "proxy"
    backend {{ upstream = "{base}" }}
  }}
  route "/rw" {{
    type = "proxy"
    backend {{
      upstream = "{base}"
      rewrite_url = "http://backend.internal:9000"
    }}
  }}
  route "/go" {{
    type = "redirect"
    redirect {{
      url = "https://example.test$request_uri"
      code = 301
    }}
  }}
"""
    with started_server(directory, routes) as port:
        yield port, origin, root
    origin.close()


@pytest.fixture
def port(env):
    env[1].requests.clear()
    env[1].handlers.clear()
    return env[0]


@pytest.fixture
def origin(env):
    return env[1]


def test_79e3576_188110e_ssrf_validation_trusts_only_configured_targets(port, origin):
    with pytest.raises(ValueError):
        ssrf._validate_upstream_target("http://127.0.0.1:1/x", ())
    with pytest.raises(ValueError):
        ssrf._validate_upstream_target(
            "http://10.0.0.1/", ssrf.build_ssrf_allowlist("http://127.0.0.1:1")
        )
    allowed = ssrf.build_ssrf_allowlist("http://127.0.0.1:1", ["10.0.0.0/8", "192.168.1.5"])
    for url in ("http://127.0.0.1/", "http://10.9.9.9/", "http://192.168.1.5/"):
        ssrf._validate_upstream_target(url, allowed)
    assert not any(ipaddress.ip_address("192.168.1.6") in net for net in allowed)
    assert fetch(port, "/p/x").status == 200
    # 79e3576: パスで接続先ホストを差し替えられない
    assert fetch(port, "/p/@169.254.169.254/").status == 200
    assert origin.requests[-1].target.endswith("169.254.169.254/")


def test_2b1e0fa_no_crlf_nul_in_response_headers_and_location(port):
    response = HTTPResponse(302, header={"Location": "/a\r\nX-Evil: 1\x00", "X-List": ["a\nb"]})
    response.set_header("X-Set", "v\r\n\r\nbody")
    head = response.to_bytes().split(b"\r\n\r\n")[0]
    assert b"\r\nX-Evil" not in head and b"\x00" not in head
    assert head.count(b"\n") == head.count(b"\r\n")

    res = fetch(port, "/go/%0d%0aX-Evil:%201")
    assert res.status == 301 and res.header("x-evil") is None
    assert res.header("location") == "https://example.test/go/%0d%0aX-Evil:%201"


def test_faaac4e_set_cookie_not_folded_and_rewritten(port, origin):
    origin.handlers["/c"] = reply(
        headers=(
            "Set-Cookie: a=1; Domain=.backend.internal; SameSite=none; secure",
            "Set-Cookie: b=2; Path=/",
        )
    )
    assert fetch(port, "/rw/c").all("set-cookie") == ["a=1; SameSite=Lax", "b=2; Path=/"]
    secure = "a=1; Domain=h; SameSite=None; Secure"
    assert (
        proxy_handler._rewrite_set_cookie_header(secure, "h:80", True)
        == "a=1; SameSite=None; Secure"
    )


def test_faaac4e_cookie_domain_removed_when_upstream_has_base_path():
    """upstream にポートが無くパスがある場合も、upstream の Domain は消える。"""
    route = RouteConfig(
        path="/v", type="proxy", backend=BackendConfig(upstream="http://localhost/api")
    )
    server = ServerConfig(name="t", host="localhost", port=80, routes=[route])

    def upstream(_request):
        return httpx.Response(200, headers={"Set-Cookie": "a=1; Domain=localhost"}, content=b"ok")

    async def run():
        ctx = WorkerContext(server)
        ctx._http_client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
        request = HTTPRequest("GET", "/v/x", "HTTP/1.1", "127.0.0.1", {"Host": "a"})
        response = await proxy_handler.serve_proxy(
            request, parse_target("/v/x"), route, server, ctx
        )
        await ctx.aclose()
        return response.headers["Set-Cookie"]

    assert asyncio.run(run()) == ["a=1"]


def test_2998a7e_hop_by_hop_removed_and_rewrite_url_applied(port, origin):
    origin.handlers["/r"] = reply(
        b'<a href="http://backend.internal:9000/x">x</a>',
        "302 Found",
        (
            "Content-Type: text/html",
            "Location: http://backend.internal:9000/next",
            "Keep-Alive: timeout=1",
        ),
    )
    res = fetch(port, "/rw/r", {"Connection": "close, X-Drop", "X-Drop": "1"})
    assert res.header("location") == "http://localhost/next"
    assert res.body == b'<a href="http://localhost/x">x</a>'
    assert res.header("content-length") == str(len(res.body))
    assert res.header("keep-alive") is None
    assert origin.requests[0].header("x-drop") is None


def test_e9b4a6d_upstream_content_encoding_not_doubled(port, origin):
    text = b"hello " * 200
    origin.handlers["/gz"] = reply(
        gzip.compress(text), headers=("Content-Type: text/plain", "Content-Encoding: gzip")
    )
    res = fetch(port, "/p/gz", {"Accept-Encoding": "gzip"})
    assert res.all("content-encoding") == ["gzip"]
    assert gzip.decompress(res.body) == text
    # Content-Type の無い応答でも失敗しない
    origin.handlers["/nt"] = reply(b"raw")
    assert fetch(port, "/p/nt").header("content-type") == "application/octet-stream"


def test_7bc313f_size_limit_and_no_redirect_follow(port, origin, monkeypatch):
    origin.handlers["/go"] = reply(b"", "302 Found", ("Location: /elsewhere",))
    assert fetch(port, "/p/go").status == 302
    assert [r.target for r in origin.requests] == ["/go"]

    monkeypatch.setattr(proxy_handler, "_MAX_REWRITE_SIZE", 1000)
    origin.handlers["/big"] = reply(b"x" * 5000, headers=("Content-Type: text/plain",))
    route = RouteConfig(
        path="/v",
        type="proxy",
        backend=BackendConfig(
            upstream=f"http://127.0.0.1:{origin.port}", rewrite_url="http://b.internal"
        ),
    )
    server = ServerConfig(name="t", host="localhost", port=80, routes=[route])

    async def run():
        ctx = WorkerContext(server)
        request = HTTPRequest("GET", "/v/big", "HTTP/1.1", "127.0.0.1", {"Host": "a"})
        response = await proxy_handler.serve_proxy(
            request, parse_target("/v/big"), route, server, ctx
        )
        await ctx.aclose()
        return response.status

    assert asyncio.run(run()) == 502


def test_3690f76_query_string_reaches_upstream(port, origin):
    fetch(port, "/p/s?a=1&b=%26&c")
    fetch(port, "http://localhost/p/s?abs=1")
    assert [r.target for r in origin.requests] == ["/s?a=1&b=%26&c", "/s?abs=1"]


def test_76caa09_decad90_server_header_and_security_headers(port, origin):
    origin.handlers["/s"] = reply(headers=("Server: nginx/1.0", "X-Frame-Options: SAMEORIGIN"))
    for path, status in (("/page.txt", 200), ("/missing", 404), ("/p/x", 200), ("/list/", 200)):
        res = fetch(port, path)
        assert res.status == status
        assert res.all("server") == ["MyHTTPServer"]
        assert res.header("x-content-type-options") == "nosniff"
        assert res.header("x-frame-options") == "DENY"
        assert res.header("referrer-policy") == "strict-origin-when-cross-origin"
        assert b"MyHTTPServer/" not in res.body
    # 既定値は上書き可能で、二重に付かない
    assert fetch(port, "/p/s").all("x-frame-options") == ["SAMEORIGIN"]


def test_f1abf95_autoindex_hides_dotfiles(port):
    body = fetch(port, "/list/").body
    assert b"visible.txt" in body
    assert b".htpasswd" not in body and b".secretdir" not in body


def test_7ef6288_autoindex_is_a_startup_snapshot(env, port):
    (env[2] / "list" / "created-later.txt").write_bytes(b"x")
    assert b"created-later" not in fetch(port, "/list/").body


def test_7974b0c_a7b9319_error_validators_and_weak_vs_strong(port):
    error = fetch(port, "/missing")
    etag = error.header("etag")
    assert etag.startswith("W/") and error.header("last-modified")
    again = fetch(port, "/missing", {"If-None-Match": etag})
    assert (again.status, again.body) == (304, b"")

    strong = fetch(port, "/page.txt").header("etag")
    assert not strong.startswith("W/")
    assert fetch(port, "/page.txt", {"If-None-Match": f"W/{strong}"}).status == 304
    ranged = {"Range": "bytes=0-3"}
    assert fetch(port, "/page.txt", ranged | {"If-Range": strong}).status == 206
    assert fetch(port, "/page.txt", ranged | {"If-Range": f"W/{strong}"}).status == 200
    assert fetch(port, "/page.txt", {"If-Match": f"W/{strong}"}).status == 412


@pytest.mark.parametrize(
    "path, headers",
    [
        ("/page.txt", {}),
        ("/page.txt", {"Range": "bytes=0-9"}),
        ("/page.txt", {"Accept-Encoding": "gzip"}),
        ("/missing", {}),
        ("/list/", {}),
        ("/go/x", {}),
        ("/p/x", {}),
    ],
)
def test_6ee1ae7_head_has_length_but_no_body(port, path, headers):
    get = fetch(port, path, headers)
    head = fetch(port, path, headers, method="HEAD")
    assert head.status == get.status
    assert head.body == b""
    assert head.header("content-length") == get.header("content-length")

    with connect(port) as sock:
        extra = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        request = f"HEAD {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{extra}\r\n"
        sock.sendall(request.encode())
        reader = Reader(sock)
        reader.head()
        assert reader.rest() == b""
