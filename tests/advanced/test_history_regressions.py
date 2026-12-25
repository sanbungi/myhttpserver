"""docs/architecture.md「過去の修正で守る挙動」の表を 1 行 1 テストで固定する。"""

import gzip

import pytest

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
  route "/v" {{
    type = "proxy"
    backend {{ upstream = "http://localhost:{origin.port}/api" }}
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
    # 拒否と ssrf_allow の判定は src/ssrf.rs、src/net.rs の単体テストが見る
    assert fetch(port, "/p/x").status == 200
    # 79e3576: パスで接続先ホストを差し替えられない
    assert fetch(port, "/p/@169.254.169.254/").status == 200
    assert origin.requests[-1].target.endswith("169.254.169.254/")


def test_2b1e0fa_no_crlf_nul_in_response_headers_and_location(port, origin):
    # 値から CR / LF を落とすこと自体は src/http.rs の単体テストが見る
    origin.handlers["/bad"] = reply(headers=("X-List: a\nX-Evil: 1", "X-Nul: v\x00"))
    with connect(port) as sock:
        sock.sendall(b"GET /p/bad HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        head = Reader(sock).rest().split(b"\r\n\r\n")[0]
    assert b"\r\nX-Evil" not in head and b"\x00" not in head
    assert head.count(b"\n") == head.count(b"\r\n")

    res = fetch(port, "/go/%0d%0aX-Evil:%201")
    assert res.status == 301 and res.header("x-evil") is None
    assert res.header("location") == "https://example.test/go/%0d%0aX-Evil:%201"


def test_faaac4e_set_cookie_not_folded_and_rewritten(port, origin):
    # HTTPS のときに Secure と SameSite=None を残すことは src/proxy.rs の cookies が見る
    origin.handlers["/c"] = reply(
        headers=(
            "Set-Cookie: a=1; Domain=.backend.internal; SameSite=none; secure",
            "Set-Cookie: b=2; Path=/",
        )
    )
    cookies = fetch(port, "/rw/c").all("set-cookie")
    assert cookies == ["a=1; SameSite=Lax", "b=2; Path=/"]


def test_faaac4e_cookie_domain_removed_when_upstream_has_base_path(port, origin):
    """upstream にパスがある場合も、upstream の Domain は消える。"""
    # ポート省略の URL の解釈は src/proxy.rs の urls が見る (80 番は待ち受けられない)
    origin.handlers["/api/x"] = reply(headers=("Set-Cookie: a=1; Domain=localhost",))
    assert fetch(port, "/v/x").all("set-cookie") == ["a=1"]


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
        gzip.compress(text),
        headers=("Content-Type: text/plain", "Content-Encoding: gzip"),
    )
    res = fetch(port, "/p/gz", {"Accept-Encoding": "gzip"})
    assert res.all("content-encoding") == ["gzip"]
    assert gzip.decompress(res.body) == text
    # Content-Type の無い応答でも失敗しない
    origin.handlers["/nt"] = reply(b"raw")
    assert fetch(port, "/p/nt").header("content-type") == "application/octet-stream"


def test_7bc313f_size_limit_and_no_redirect_follow(port, origin):
    origin.handlers["/go"] = reply(b"", "302 Found", ("Location: /elsewhere",))
    assert fetch(port, "/p/go").status == 302
    assert [r.target for r in origin.requests] == ["/go"]

    # 書き換える応答は全体を持つので、8MB を超えたら断る
    origin.handlers["/big"] = reply(
        b"x" * (8 * 1024 * 1024 + 1), headers=("Content-Type: text/plain",)
    )
    assert fetch(port, "/rw/big").status == 502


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
