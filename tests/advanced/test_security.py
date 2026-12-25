"""コンポーネントをまたいでサーバーを壊しに行く結合テスト。

単体の挙動は各モジュールのテストが見るので、ここではアクセス制御の迂回、ダウングレード時の
密輸、利用者をまたぐ漏れ、少ない通信量での資源枯渇、情報漏れを実サーバーで確かめる。
"""

import asyncio
import gzip
import json
import os
import socket
import ssl
import stat
import time
from contextlib import contextmanager
from pathlib import Path

import h2.config
import h2.connection
import h2.events
import h2.settings
import pytest
from aioquic.buffer import encode_uint_var

from tests.advanced.test_http2_http3 import _h3, _RawH2
from tests.advanced.test_request_parsing import Origin, Reader, connect, fetch, reply
from tests.fcgi_responder import responder_thread
from tests.harness import free_port, make_self_signed_cert, run_server

SECRET = b"TOP-SECRET-7f3a"
SOURCE = b"<?php $password = 'hunter2'; ?>"
MB = 1024 * 1024
MALFORMED_FIELDS = {
    "bare-cr": b"X-A: 1\rInjected: yes",
    "bad-name": b"Bad Name: 1",
    "nul": b"X-Nul: a\x00b",
}

# ---------------------------------------------------------------------------
# ヘルパー
# ---------------------------------------------------------------------------


@contextmanager
def server(directory: Path, routes: str, *, cert=None, global_extra="", per_ip=500):
    """サーバーを起動し、接続先と Popen を返す。cert があれば TLS + HTTP/3。"""
    port = free_port()
    webroot = directory / "www"
    webroot.mkdir(exist_ok=True)
    (directory / "test-assets" / "html").mkdir(parents=True, exist_ok=True)
    tls = ""
    if cert:
        tls = f'tls {{\n enabled = true\n cert = "{cert[0]}"\n key = "{cert[1]}"\n }}\n http3 {{ enabled = true }}'
    config = f"""
global {{
  worker_processes = 1
  max_connections_per_ip = {per_ip}
  admin {{ socket = "{directory}/admin.sock" }}
  logging {{
    log_dir = "{directory}/logs"
    access_log_file = "access.log"
    error_log_file = "error.log"
  }}
  {global_extra}
}}
server "t" {{
  port = {port}
  root = "{webroot}"
  {tls}
  {routes}
}}
"""
    with run_server(config, directory, port) as proc:
        yield {"port": port, "proc": proc, "dir": directory, "cert": cert[0] if cert else None}


def proxy(path: str, origin: Origin, extra: str = "", backend: str = "") -> str:
    return f"""
  route "{path}" {{
    type = "proxy"
    backend {{
      upstream = "http://127.0.0.1:{origin.port}"
      {backend}
    }}
    {extra}
  }}"""


def fastcgi(path: str, address: str, extra: str = "", options: str = "") -> str:
    return f"""
  route "{path}" {{
    type = "fastcgi"
    fastcgi {{
      address = "{address}"
      front_controller = "/php/index.php"
      {options}
    }}
    {extra}
  }}"""


DENY = "security { deny_all = true }"
CACHE = "cache { default_ttl = \"60s\" }"


def _socket_links(pid: int) -> set:
    links = set()
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            links.add(os.readlink(f"/proc/{pid}/fd/{fd}"))
    except OSError:
        pass
    return links


def listening_sockets() -> dict:
    """待ち受け中の TCP ソケット: "socket:[inode]" -> ポート。"""
    found = {}
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        with open(table) as fp:
            for line in fp.readlines()[1:]:
                fields = line.split()
                if fields[3] == "0A":
                    found[f"socket:[{fields[9]}]"] = int(fields[1].rpartition(":")[2], 16)
    return found


def rss(pid: int, field: str = "VmRSS") -> int:
    with open(f"/proc/{pid}/status") as fp:
        for line in fp:
            if line.startswith(field + ":"):
                return int(line.split()[1]) * 1024
    raise RuntimeError(field)


def reset_peak(pid: int) -> None:
    with open(f"/proc/{pid}/clear_refs", "w") as fp:
        fp.write("5")


def tls_connect(site, alpn: str = "http/1.1") -> ssl.SSLSocket:
    context = ssl.create_default_context(cafile=str(site["cert"]))
    context.set_alpn_protocols([alpn])
    return context.wrap_socket(connect(site["port"]), server_hostname="localhost")


def tls_fetch(site, path: str, headers: dict | None = None):
    fields = {"Host": "localhost", "Connection": "close"} | (headers or {})
    head = f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in fields.items())
    with tls_connect(site) as sock:
        sock.sendall(head.encode("latin-1") + b"\r\n")
        return Reader(sock).response()


def h2_exchange(site, headers, data: bytes | None = None, lax: bool = True):
    """1 ストリームを送り、(status, body) を返す。拒否されて応答が無ければ (0, b"")。"""
    options = dict(validate_outbound_headers=False, normalize_outbound_headers=False) if lax else {}
    client = _RawH2(site, **options)
    try:
        stream_id = client.request(headers, end_stream=data is None)
        if data is not None:
            client.conn.send_data(stream_id, data, end_stream=True)
            client.flush()
        events = client.events(
            lambda e: isinstance(e, (h2.events.StreamEnded, h2.events.StreamReset, h2.events.ConnectionTerminated))
        )
    except (OSError, h2.exceptions.ProtocolError):
        return 0, b""
    finally:
        client.close()
    status, body = 0, b""
    for event in events:
        if isinstance(event, h2.events.ResponseReceived):
            status = int(dict(event.headers)[b":status"])
        elif isinstance(event, h2.events.DataReceived):
            body += event.data
    return status, body


def pseudo(path: str, method: str = "GET", authority: str = "localhost"):
    return [(":method", method), (":scheme", "https"), (":authority", authority), (":path", path)]


# ---------------------------------------------------------------------------
# 共有サーバー
# ---------------------------------------------------------------------------


def _reflect(*names: str):
    """指定ヘッダーの値を本文に映し、共有キャッシュに載せてよいと返す origin。"""

    def handler(conn, recorded):
        body = "|".join(f"{n}={recorded.header(n) or recorded.header(n.lower()) or '-'}" for n in names)
        conn.sendall(reply(body.encode(), headers=("Cache-Control: max-age=60",)))

    return handler


def _vary_language(conn, recorded):
    language = recorded.header("Accept-Language") or recorded.header("accept-language") or "-"
    conn.sendall(reply(f"lang={language}".encode(), headers=("Cache-Control: max-age=60", "Vary: Accept-Language")))


def _per_user(headers: tuple):
    def handler(conn, recorded):
        who = recorded.header("x-user") or recorded.header("X-User") or "anonymous"
        conn.sendall(reply(f"user={who}".encode(), headers=headers))

    return handler


PER_USER = {
    "/set-cookie": ("Cache-Control: max-age=60", "Set-Cookie: sid=1"),
    "/priv": ("Cache-Control: private, max-age=60",),
    "/auth": ("Cache-Control: max-age=60",),
    "/account/x.css": ("Content-Type: text/css", "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT"),
}


@pytest.fixture(scope="module")
def backends(tmp_path_factory):
    origin = Origin()
    for path, headers in PER_USER.items():
        origin.handlers[path] = _per_user(headers)

    async def app(request, connection):
        query = request.params.get("QUERY_STRING")
        if query in MALFORMED_FIELDS:
            field = MALFORMED_FIELDS[query]
            await connection.respond(b"Content-Type: text/plain\r\n" + field + b"\r\n\r\nbody")
            return
        if query == "inject":
            await connection.respond(
                b"Content-Type: text/plain\r\n"
                b"X-Sendfile: /etc/passwd\r\n"
                b"X-Accel-Redirect: /admin\r\n"
                b"X-LIGHTTPD-send-file: /etc/passwd\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close, X-Gone\r\nX-Gone: 1\r\n"
                b"\r\nbody"
            )
            return
        await connection.respond(b"Content-Type: application/json\r\n\r\n" + json.dumps(request.params).encode())

    with responder_thread(app) as (responder, address):
        yield origin, responder, address
    origin.close()


def _routes(origin: Origin, address: str) -> str:
    return (
        '\n  route "/" { type = "static" }'
        f'\n  route "/admin" {{\n type = "static"\n {DENY}\n }}'
        + proxy("/open", origin)
        + proxy("/open/private", origin, DENY)
        + proxy("/c", origin, CACHE)
        + proxy("/c/private", origin, CACHE + "\n" + DENY)
        + proxy("/get", origin, CACHE + '\n methods = ["GET", "HEAD"]')
        + fastcgi("/php", address)
        + fastcgi("/php/admin", address, DENY)
        + '\n  route "/go" {\n type = "redirect"\n redirect {\n url = "https://example.com$request_uri"\n code = 302\n }\n }'
    )


def _webroot(directory: Path) -> None:
    root = directory / "www"
    for name in ("admin", "php/admin", "evil.com"):
        (root / name).mkdir(parents=True)
    (root / "index.html").write_bytes(b"INDEX")
    (root / "evil.com" / "index.html").write_bytes(b"EVIL")
    (root / "admin" / "secret.txt").write_bytes(SECRET)
    for name in ("php/index.php", "php/admin/index.php", "config.php", "db.inc", "config.php.bak", "old.PHP"):
        (root / name).write_bytes(SOURCE)


@pytest.fixture(scope="module")
def plain(tmp_path_factory, backends):
    origin, _, address = backends
    directory = tmp_path_factory.mktemp("sec")
    _webroot(directory)
    with server(directory, _routes(origin, address)) as site:
        yield site


@pytest.fixture(scope="module")
def secure(tmp_path_factory, backends):
    origin, _, address = backends
    directory = tmp_path_factory.mktemp("sectls")
    _webroot(directory)
    with server(directory, _routes(origin, address), cert=make_self_signed_cert(directory)) as site:
        yield site


@pytest.fixture
def seen(backends):
    """このテストで origin と FastCGI に届いたものだけを見る。"""
    origin, responder, _ = backends
    origin.requests.clear()
    responder.requests.clear()
    return origin, responder


# ---------------------------------------------------------------------------
# アクセス制御
# ---------------------------------------------------------------------------

PROTECTED = [
    "/admin/secret.txt",
    "/%61dmin/secret.txt",
    "//admin//secret.txt",
    "/./admin/secret.txt",
    "/x/../admin/secret.txt",
    "/x/%2e%2E/admin/secret.txt",
    "/admin%2Fsecret.txt",
    "/%2Fadmin/secret.txt",
    "/admin%5Csecret.txt",
    "/admin\\secret.txt",
    "/open/private/x",
    "/open/%70rivate/x",
    "/open%2Fprivate/x",
    "/open/public/../private/x",
    "/c/private/x",
    "/c%5Cprivate/x",
    "/php/admin/index.php",
    "/php/admin%2Findex.php",
    "/php/%61dmin",
    "/php/admin/index.php/extra",
]


def _assert_nothing_reached(seen):
    origin, responder = seen
    assert [r.target for r in origin.requests] == []
    assert [r.params["SCRIPT_NAME"] for r in responder.requests] == []


def test_deny_routes_hold_against_respellings_and_methods_h1(plain, seen):
    leaked = []
    for path in PROTECTED:
        for target in (path, f"http://localhost{path}", f"http://evil.example{path}?a=/.."):
            for method in ("GET", "HEAD", "OPTIONS", "POST"):
                res = fetch(plain["port"], target, method=method)
                if res.status not in (400, 403, 404) or SECRET in res.body:
                    leaked.append((method, target, res.status))
    assert leaked == []
    _assert_nothing_reached(seen)


def test_deny_routes_hold_over_h2_and_h3(secure, seen):
    leaked = []
    for path in PROTECTED:
        status, body = h2_exchange(secure, pseudo(path))
        if status not in (400, 403, 404) or SECRET in body:
            leaked.append(("h2", path, status))

    async def scenario(client):
        for path in PROTECTED:
            for method in ("GET", "OPTIONS"):
                status, _, body = await client.fetch(path, method=method)
                if status not in (400, 403, 404) or SECRET in body:
                    leaked.append(("h3", method, path, status))

    _h3(secure, scenario)
    assert leaked == []
    _assert_nothing_reached(seen)


def test_warm_cache_never_bypasses_method_or_security_checks(plain, seen):
    port = plain["port"]
    assert fetch(port, "/get/item").status == 200
    assert fetch(port, "/get/item").header("x-cache") == "HIT"
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        assert fetch(port, "/get/item", method=method, body=b"x").status == 405, method
    assert fetch(port, "/get/item", method="TRACE").status == 501
    assert fetch(port, "/c/item").status == 200
    assert fetch(port, "/c/item").header("x-cache") == "HIT"
    for path in ("/c/private/../private/x", "/c/private%2F..%2Fitem", "/c/item/../private/x"):
        res = fetch(port, path)
        assert res.status in (400, 403) and res.header("x-cache") is None, path


# ---------------------------------------------------------------------------
# 利用者をまたぐ漏れとキャッシュ汚染
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "credential"),
    [
        ("/set-cookie", {}),
        ("/priv", {}),
        ("/auth", {"Authorization": "Bearer alice"}),
        ("/account/x.css", {"Cookie": "sid=alice"}),
    ],
)
def test_per_user_response_is_never_shared_across_protocols(secure, path, credential):
    target = f"/c{path}"
    first = tls_fetch(secure, target, {"X-User": "alice"} | credential)
    assert first.body == b"user=alice"
    assert h2_exchange(secure, pseudo(target))[1] == b"user=anonymous"

    async def scenario(client):
        assert (await client.fetch(target))[2] == b"user=anonymous"

    _h3(secure, scenario)


def test_authority_variants_do_not_share_cache_entries(secure, backends):
    backends[0].handlers["/who"] = _reflect("X-User")
    target = "/c/who"
    assert h2_exchange(secure, [*pseudo(target, authority="evil.example"), ("x-user", "attacker")])[1] == b"X-User=attacker"
    assert tls_fetch(secure, target).body == b"X-User=-"
    assert tls_fetch(secure, f"https://evil.example{target}", {"Host": "localhost"}).body == b"X-User=-"


@pytest.mark.parametrize("name", ["X-Forwarded-For", "X-Real-IP", "X-Original-Host", "X-Forwarded-Ssl"])
def test_unkeyed_forwarding_header_cannot_poison_the_cache(plain, backends, name):
    # origin が信じがちな転送系ヘッダーはキーに無いので、保存する取得に含めてはならない
    backends[0].handlers[f"/fwd-{name}"] = _reflect(name)
    target = f"/c/fwd-{name}"
    fetch(plain["port"], target, {name: "attacker.example"})
    victim = fetch(plain["port"], target)
    assert b"attacker.example" not in victim.body, (victim.header("x-cache"), victim.body)


def test_connection_option_cannot_poison_a_vary_variant(plain, backends):
    # RFC 9111 §4.1: Accept-Language: fr の枠には fr を送って得た応答しか入れてはならない
    backends[0].handlers["/lang"] = _vary_language
    fetch(plain["port"], "/c/lang", {"Accept-Language": "fr", "Connection": "close, accept-language"})
    victim = fetch(plain["port"], "/c/lang", {"Accept-Language": "fr"})
    assert victim.body == b"lang=fr", (victim.header("x-cache"), victim.body)


# ---------------------------------------------------------------------------
# HTTP/2・HTTP/3 から HTTP/1.1 / FastCGI への密輸
# ---------------------------------------------------------------------------

CRLF_REQUEST = "\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n"
HOSTILE = [
    ("x-a", "1\r\nsmuggled: yes"),
    ("x-a", "1\nsmuggled: yes"),
    ("x-a", "1\rsmuggled: yes"),
    ("x-a", "1\x00smuggled"),
    ("x-a\r\nsmuggled", "yes"),
    ("x-a: smuggled", "yes"),
    ("x-a smuggled", "yes"),
    ("transfer-encoding", "chunked"),
    ("content-length", "0"),
    ("content-length", "400"),
    ("content-length", "4, 4"),
    ("te", "chunked"),
    ("connection", "x-forwarded-for"),
    ("cookie", "a=1\r\nsmuggled: yes"),
]
HOSTILE_PSEUDO = [
    {"path": "/open/x HTTP/1.1\r\nsmuggled: yes"},
    {"path": "/open/x" + CRLF_REQUEST},
    {"path": "/open/x\x00smuggled"},
    {"authority": "localhost\r\nsmuggled: yes"},
    {"method": "GET /smuggled HTTP/1.1\r\n\r\nGET"},
    {"method": "POST\x00"},
]


def _check_forwarded(seen, label: str, bad: list):
    """届いたものがあれば、本文の長さと構文が崩れていないことを確かめる。"""
    origin, responder = seen
    time.sleep(0.02)
    for r in origin.requests:
        names = [k.lower() for k, _ in r.fields]
        lengths = [int(v) for v in r.all("content-length")]
        if (
            "smuggled" in r.target
            or any("smuggled" in n or n in ("te", "transfer-encoding") for n in names)
            or names.count("host") != 1
            or len(lengths) > 1
            or (lengths and lengths[0] != len(r.body))
        ):
            bad.append((label, r.method, r.target, r.fields))
    for r in responder.requests:
        keys = r.params
        if (
            any("SMUGGLED" in k for k in keys)
            or "HTTP_TRANSFER_ENCODING" in keys
            or int(keys["CONTENT_LENGTH"]) != len(r.stdin)
            or any(c in v for v in keys.values() for c in "\r\n\x00")
        ):
            bad.append((label, keys))
    origin.requests.clear()
    responder.requests.clear()


def test_h2_downgrade_cannot_smuggle(secure, seen):
    bad = []
    # 対照: 正しい要求は両方の backend に届く (届かなければ以下の検査は空振り)
    for route in ("/open/x", "/php/index.php"):
        assert h2_exchange(secure, pseudo(route, "POST"), data=b"body")[0] == 200
    assert len(seen[0].requests) == 1 and len(seen[1].requests) == 1
    _check_forwarded(seen, "control", bad)
    for route in ("/open/x", "/php/index.php"):
        for extra in HOSTILE:
            h2_exchange(secure, [*pseudo(route, "POST"), extra], data=b"body")
            _check_forwarded(seen, f"{route} {extra!r}", bad)
    for override in HOSTILE_PSEUDO:
        h2_exchange(secure, pseudo(**{"path": "/open/x"} | override))
        _check_forwarded(seen, repr(override), bad)
    assert bad == []


def test_h3_downgrade_cannot_smuggle(secure, seen):
    bad = []

    async def one(headers, override):
        configuration = {"path": "/open/x", "method": "GET", "authority": "localhost"} | override

        async def scenario(client):
            stream_id = client._quic.get_next_available_stream_id()
            client.http.send_headers(
                stream_id,
                [
                    (b":method", configuration["method"].encode()),
                    (b":scheme", b"https"),
                    (b":authority", configuration["authority"].encode()),
                    (b":path", configuration["path"].encode()),
                    *headers,
                ],
                end_stream=False,
            )
            client.http.send_data(stream_id, b"body", end_stream=True)
            client.transmit()
            try:
                await asyncio.wait_for(client.done[stream_id].wait(), 0.4)
            except TimeoutError:
                pass

        return scenario

    cases = [(route, [(k.encode(), v.encode())], {"path": route, "method": "POST"})
             for route in ("/open/x", "/php/index.php") for k, v in HOSTILE]  # fmt: skip
    cases += [("pseudo", [], o) for o in HOSTILE_PSEUDO]
    _h3(secure, asyncio.run(one([], {"method": "POST"})))
    assert len(seen[0].requests) == 1
    _check_forwarded(seen, "control", bad)
    for route, headers, override in cases:
        scenario = asyncio.run(one(headers, override))
        try:
            _h3(secure, scenario)
        except (ConnectionError, TimeoutError):
            pass
        _check_forwarded(seen, f"{route} {headers!r} {override!r}", bad)
    assert bad == []


def test_h2_cookie_crumbs_are_joined_with_semicolons(secure, seen):
    crumbs = [("cookie", "a=1"), ("cookie", "b=2")]
    assert h2_exchange(secure, [*pseudo("/open/x"), *crumbs])[0] == 200
    assert seen[0].requests[-1].all("cookie") == ["a=1; b=2"]


@pytest.mark.parametrize("host", ["a b", "evil.example/path", "user@evil.example", 'x"><script>'])
def test_invalid_host_value_is_rejected(plain, seen, host):
    # RFC 9112 §3.2: 値が不正な Host には 400 を返さなければならない
    res = fetch(plain["port"], "/php/index.php", {"Host": host})
    received = seen[1].requests[-1].params.get("HTTP_HOST") if seen[1].requests else None
    assert res.status == 400, f"status={res.status} HTTP_HOST={received!r}"


# ---------------------------------------------------------------------------
# FastCGI とソース開示
# ---------------------------------------------------------------------------


def test_fastcgi_params_cannot_be_forged_by_headers(plain, seen):
    headers = {
        "Proxy": "http://evil:1",
        "pRoXy": "http://evil:2",
        "X-Foo": "real",
        "X_Foo": "forged",
        "Content_Length": "999",
        "Content_Type": "forged",
        "Script_Filename": "/etc/passwd",
        "SCRIPT-FILENAME": "/etc/passwd",
        "Redirect-Status": "0",
    }
    res = fetch(plain["port"], "/php/index.php/a/../b?x=/etc", headers, method="POST", body=b"hi")
    params = json.loads(res.body)
    assert "HTTP_PROXY" not in params
    assert params["HTTP_X_FOO"] == "real"
    assert "HTTP_CONTENT_LENGTH" not in params and "HTTP_CONTENT_TYPE" not in params
    assert params["CONTENT_LENGTH"] == "2" and params["CONTENT_TYPE"] == ""
    assert params["SCRIPT_FILENAME"].endswith("/www/php/index.php")
    assert params["PATH_INFO"] == "/b" and params["REDIRECT_STATUS"] == "200"


def test_fastcgi_app_cannot_inject_headers_or_sendfile(plain):
    res = fetch(plain["port"], "/php/index.php?inject")
    names = {k.lower() for k, _ in res.fields}
    forbidden = {"x-sendfile", "x-accel-redirect", "x-lighttpd-send-file", "transfer-encoding", "x-gone"}
    assert res.status == 200 and res.body == b"body"
    assert not names & forbidden, res.fields


@pytest.mark.parametrize("name", MALFORMED_FIELDS)
def test_malformed_fastcgi_header_fails_the_response(plain, name):
    """読み捨てると、保存を禁じる Cache-Control や Set-Cookie を見落とす。"""
    res = fetch(plain["port"], f"/php/index.php?{name}")
    assert res.status == 502
    assert not {"injected", "bad name", "x-nul"} & {k.lower() for k, _ in res.fields}


def test_php_source_is_not_served_by_any_spelling(plain, seen):
    names = ("config.php", "db.inc", "config.php.bak", "old.PHP", "php/index.php", "php/admin/index.php")
    leaked = []
    for name in names:
        spellings = [f"/{name}", f"/{name}.", f"/{name}%20", f"/{name}/", f"//{name}", f"/x/../{name}",
                     f"/{name.replace('.', '%2E')}", f"/{name}%00.txt", f"/{name}?.txt",
                     f"/go/../{name}", f"/evil.com/..%5C{name}"]  # fmt: skip
        for target in spellings:
            for headers in ({}, {"Range": "bytes=0-"}, {"Accept-Encoding": "gzip"}):
                res = fetch(plain["port"], target, headers)
                if b"hunter2" in res.body:
                    leaked.append((target, headers, res.status))
    assert leaked == []


# ---------------------------------------------------------------------------
# オープンリダイレクト、情報漏れ、ログ
# ---------------------------------------------------------------------------


def test_location_never_points_to_another_host(plain):
    for path in ("//evil.com", "/\\evil.com", "/%5Cevil.com", "/%2F%2Fevil.com", "/%2F/evil.com",
                 "/%09/evil.com", "/./%5C/evil.com", "http://localhost//evil.com"):  # fmt: skip
        res = fetch(plain["port"], path)
        location = res.header("location")
        if location is not None:
            assert location.startswith("/") and location[1:2] not in ("/", "\\"), (path, location)
    for path in ("/go", "/go//evil.com", "/go/%0d%0aSet-Cookie:x", "/go/\\evil.com", "http://evil.com/go/a"):
        res = fetch(plain["port"], path)
        assert res.status == 302 and res.header("location").startswith("https://example.com/go"), path
        assert res.header("set-cookie") is None


def test_error_responses_leak_nothing(plain):
    port = plain["port"]
    requests = [
        ("GET", "/" + "a" * 4000), ("GET", "/" + "a" * 9000), ("GET", "/%ff%fe"), ("GET", "/%00"),
        ("GET", "/../.."), ("GET", "/.env"), ("BREW", "/"), ("TRACE", "/"), ("GET", "/admin/secret.txt"),
        ("GET", "/open/%zz"), ("GET", "/%ff.php"), ("OPTIONS", "*"), ("GET", "/index.html/x"),
    ]  # fmt: skip
    needles = (b"Traceback", str(plain["dir"]).encode(), b"/mnt/", b"Python", b"uvloop", b"httpx", b"MyHTTPServer/")
    for method, path in requests:
        res = fetch(port, path, method=method)
        blob = res.body + repr(res.fields).encode()
        assert res.status < 500 or (method, res.status) == ("TRACE", 501), (method, path[:40], res.status)
        assert not any(n in blob for n in needles), (method, path[:40])
        assert res.header("server") == "MyHTTPServer"


@pytest.mark.parametrize(
    "headers",
    [
        {"If-Modified-Since": "Mon, 01 Jan 99999999999999999999 00:00:00 GMT"},
        {"If-Unmodified-Since": "Mon, 01 Jan 2020 00:00:00 +99999999999999999999"},
        {"Range": "bytes=0-1", "If-Range": "Mon, 99999999999999999999 Jan 2020 00:00:00 GMT"},
    ],
    ids=["if-modified-since", "if-unmodified-since", "if-range"],
)
def test_absurd_http_date_is_ignored_not_500(plain, headers):
    # RFC 9110 §13.1: HTTP-date として不正な条件は無視する
    res = fetch(plain["port"], "/index.html", headers)
    assert res.status in (200, 206), res.status


def test_log_lines_cannot_be_forged(plain):
    port = plain["port"]
    fetch(port, "/log-ctl%0d%0aFAKE%1b[31m", {"User-Agent": "ua-ctl"})
    for raw in (b"User-Agent: a\x1b[2J", b"User-Agent: a\rFAKE", b"User-Agent: a\nFAKE"):
        with connect(port) as sock:
            sock.sendall(b"GET /log-raw HTTP/1.1\r\nHost: a\r\n" + raw + b"\r\n\r\n")
            assert Reader(sock).response().status == 400
    fetch(port, "/log-c1", {"User-Agent": "log-c1\x85FAKE-LINE\x9b31m"})
    fetch(port, "/log-quote", {"User-Agent": 'log-quote\\" 200 1 "forged'})
    time.sleep(0.2)
    logs = plain["dir"] / "logs"
    access = (logs / "access.log").read_bytes()
    everything = access + (logs / "error.log").read_bytes()
    assert b"\x1b" not in everything and b"\r" not in everything
    problems = []
    lines = access.decode("utf-8", errors="replace")
    if "\x85" in lines or "\x9b" in lines:
        problems.append("C1 control characters (NEL, CSI) are written unescaped")
    # "\\\\" を消した後に裸の引用符が残れば、フィールドを抜け出せている
    quoted = next(line for line in lines.split("\n") if "log-quote" in line)
    if quoted.replace("\\\\", "").replace('\\"', "").count('"') != 4:
        problems.append(f"quote escaping can be undone with a backslash: {quoted}")
    assert problems == []


def test_admin_socket_is_private_local_and_survives_garbage(plain):
    path = plain["dir"] / "admin.sock"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    links = _socket_links(plain["proc"].pid)
    assert {port for link, port in listening_sockets().items() if link in links} == {plain["port"]}

    payloads = [
        b"[" * 60000 + b"\n", b'{"cmd":' * 8000 + b"\n", b"\xff\xfe\n", b"null\n", b'"stats"\n',
        b'{"cmd":["stats"]}\n', b'{"cmd":{"a":1}}\n', b'{"cmd":"purge","url":1}\n',
        b'{"cmd":"purge","prefix":["a"]}\n', b'{"cmd":"reload","config":"/etc/passwd"}\n', b"x" * 200000 + b"\n",
    ]  # fmt: skip
    for payload in payloads:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(3)
            sock.connect(str(path))
            try:
                sock.sendall(payload)
                answer = sock.recv(65536)
            except ConnectionError:
                answer = b""
        assert b"Traceback" not in answer and b"root:" not in answer, payload[:40]
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(str(path))
        sock.sendall(b'{"cmd":"stats"}\n')
        assert json.loads(sock.makefile("rb").readline())["ok"] is True


# ---------------------------------------------------------------------------
# 資源枯渇
# ---------------------------------------------------------------------------


def test_cache_control_header_cannot_stall_the_event_loop(plain):
    """64KB 以内の 1 リクエストの解析で、他の利用者を待たせてはならない。"""
    value = "a," + " " * 24000 + "@"
    head = f"GET /c/redos HTTP/1.1\r\nHost: localhost\r\nCache-Control: {value}\r\n\r\n"
    with connect(plain["port"], timeout=30) as attacker:
        attacker.sendall(head.encode())
        time.sleep(0.2)
        started = time.monotonic()
        assert fetch(plain["port"], "/index.html").status == 200
        waited = time.monotonic() - started
        Reader(attacker).response()
    assert waited < 1.0, f"second client waited {waited:.2f}s for one {len(head)}-byte request"


def test_slow_headers_are_cut_off(plain):
    with connect(plain["port"]) as sock:
        sock.sendall(b"GET / HTTP/1.1\r\n")
        sock.settimeout(0.5)
        started, received = time.monotonic(), b""
        while time.monotonic() - started < 7.5:
            try:
                sock.sendall(b"X-Slow: 1\r\n")
                data = sock.recv(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            if not data:
                break
            received += data
        else:
            pytest.fail("connection still open after 7.5s of trickled headers")
    assert received.startswith(b"HTTP/1.1 408")


def test_idle_connections_from_one_ip_do_not_shut_out_others(tmp_path):
    with server(tmp_path, 'route "/" { type = "static" }', per_ip=10) as site:
        (tmp_path / "www" / "index.html").write_bytes(b"INDEX")
        held = [connect(site["port"]) for _ in range(40)]
        try:
            time.sleep(0.3)
            refused = 0
            for sock in held:
                sock.setblocking(False)
                try:
                    refused += sock.recv(100).startswith(b"HTTP/1.1 429")
                except OSError:
                    pass
            # 起動確認の接続がまだ数えられていても許す
            assert 30 <= refused <= 31
            other = socket.create_connection(("127.0.0.1", site["port"]), timeout=2, source_address=("127.0.0.2", 0))
            with other:
                other.sendall(b"GET /index.html HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                assert Reader(other).response().status == 200
        finally:
            for sock in held:
                sock.close()


def test_unfinished_tls_handshakes_respect_the_per_ip_limit(tmp_path):
    """ハンドシェイク前の接続にも max_connections_per_ip か同等の上限が要る。"""
    cert = make_self_signed_cert(tmp_path)
    with server(tmp_path, 'route "/" { type = "static" }', cert=cert, per_ip=10) as site:
        pid = site["proc"].pid
        time.sleep(0.3)
        before = rss(pid)
        held = []
        try:
            for _ in range(600):
                held.append(connect(site["port"]))
            time.sleep(1.0)
            grown = rss(pid) - before
            alive = 0
            for sock in held:
                sock.setblocking(False)
                try:
                    alive += sock.recv(1) != b""
                except BlockingIOError:
                    alive += 1
                except OSError:
                    pass
        finally:
            for sock in held:
                sock.close()
    assert alive <= 100 and grown < 64 * MB, f"{alive} silent connections held, RSS +{grown // MB}MB"


class _Stalled:
    """受信ウィンドウ 0 の HTTP/2 クライアント。応答ヘッダーだけ受け取り、本体は読まない。"""

    def __init__(self, site, path: str, streams: int):
        self.sock = tls_connect(site, "h2")
        self.conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
        self.conn.initiate_connection()
        self.conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 0})
        for number in range(streams):
            self.conn.send_headers(1 + 2 * number, pseudo(f"{path}&n={number}"), end_stream=True)
        self.sock.sendall(self.conn.data_to_send())

    def wait_responses(self, count: int, deadline: float) -> int:
        got = 0
        while got < count and time.monotonic() < deadline:
            self.sock.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                data = self.sock.recv(65536)
            except (TimeoutError, ssl.SSLError, OSError):
                break
            if not data:
                break
            got += sum(isinstance(e, h2.events.ResponseReceived) for e in self.conn.receive_data(data))
            self.sock.sendall(self.conn.data_to_send())
        return got

    def close(self):
        self.sock.close()


@contextmanager
def stalled(site, path: str, connections: int, streams: int):
    clients = [_Stalled(site, path, streams) for _ in range(connections)]
    try:
        deadline = time.monotonic() + 4
        for client in clients:
            client.wait_responses(streams, deadline)
        yield
    finally:
        for client in clients:
            client.close()


def _payload_origin(size: int) -> Origin:
    origin = Origin()
    body = b"x" * size
    origin.handlers["/big"] = reply(body, headers=("Content-Type: application/octet-stream",))
    return origin


def test_zero_window_streams_do_not_starve_the_proxy_for_others(tmp_path):
    origin = _payload_origin(2 * MB)
    routes = proxy("/up", origin, backend='timeout = "2s"')
    try:
        with server(tmp_path, routes, cert=make_self_signed_cert(tmp_path), per_ip=20) as site:
            assert tls_fetch(site, "/up/small").status == 200
            # 3 接続 (per_ip の上限 20 より十分少ない)
            with stalled(site, "/up/big?s=1", connections=3, streams=100):
                started = time.monotonic()
                status = tls_fetch(site, "/up/small").status
                elapsed = time.monotonic() - started
        assert status == 200 and elapsed < 1.5, f"status={status} after {elapsed:.2f}s"
    finally:
        origin.close()


def test_zero_window_streams_do_not_starve_fastcgi_for_others(tmp_path):
    async def app(request, connection):
        size = 2 * MB if request.params["QUERY_STRING"].startswith("big") else 2
        await connection.respond(b"Content-Type: application/octet-stream\r\n\r\n" + b"x" * size)

    (tmp_path / "www" / "php").mkdir(parents=True)
    (tmp_path / "www" / "php" / "index.php").write_bytes(SOURCE)
    with responder_thread(app) as (_, address):
        routes = fastcgi("/php", address, options='connect_timeout = "1s"')
        with server(tmp_path, routes, cert=make_self_signed_cert(tmp_path), per_ip=20) as site:
            assert tls_fetch(site, "/php/index.php").status == 200
            with stalled(site, "/php/index.php?big", connections=1, streams=40):
                status = tls_fetch(site, "/php/index.php").status
    assert status == 200, f"one HTTP/2 connection made FastCGI answer {status} to others"


def test_zero_window_streams_hold_bounded_memory(tmp_path):
    origin = _payload_origin(1000 * 1000)
    try:
        with server(tmp_path, proxy("/up", origin), cert=make_self_signed_cert(tmp_path), per_ip=20) as site:
            pid = site["proc"].pid
            assert tls_fetch(site, "/up/big").status == 200
            before = rss(pid)
            with stalled(site, "/up/big?s=1", connections=3, streams=100):
                grown = rss(pid) - before
                assert tls_fetch(site, "/up/small").status == 200
        # 1 IP は 20 接続まで張れるので、ここの約 7 倍まで増やせる
        assert grown < 128 * MB, f"3 idle connections pin {grown // MB}MB"
    finally:
        origin.close()


@pytest.mark.parametrize(
    ("backend", "limit"),
    [("", 96), ('rewrite_url = "http://internal.example"', 320)],
    ids=["streamed", "rewrite"],
)
def test_upstream_gzip_bomb_has_bounded_memory(tmp_path, backend, limit):
    # 約 200KB が 200MB に展開される
    bomb = gzip.compress(bytes(200 * MB), compresslevel=9)
    origin = Origin()
    origin.handlers["/bomb"] = reply(bomb, headers=("Content-Type: text/plain", "Content-Encoding: gzip"))
    origin.handlers["/warm"] = reply(b"ok", headers=("Content-Type: text/plain",))
    try:
        with server(tmp_path, proxy("/up", origin, backend=backend)) as site:
            pid = site["proc"].pid
            assert fetch(site["port"], "/up/warm").status == 200
            reset_peak(pid)
            before = rss(pid)
            with connect(site["port"], timeout=20) as sock:
                sock.sendall(b"GET /up/bomb HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                head = Reader(sock)
                assert head.head() is not None
                # 本体を読まないクライアントに対して溜め込む量を見る
                time.sleep(0.5)
                peak = rss(pid, "VmHWM") - before
                assert fetch(site["port"], "/up/warm").status == 200
        assert peak < limit * MB, f"{len(bomb) // 1024}KB upstream body made RSS peak +{peak // MB}MB"
    finally:
        origin.close()


def _frame(kind: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream_id.to_bytes(4, "big") + payload


def _h2_flood(site, data: bytes) -> int:
    """生のフレーム列を送りつけ、サーバーの RSS 増分を返す。"""
    pid = site["proc"].pid
    before = rss(pid)
    with tls_connect(site, "h2") as sock:
        sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + _frame(4, 0, 0, b""))
        sock.settimeout(1.0)
        try:
            sock.sendall(data)
            while True:
                if not sock.recv(65536):
                    break
        except OSError:
            pass
        return rss(pid) - before


def _hpack_bomb() -> bytes:
    # 4000 バイトの値を動的表に登録し、1 バイトの参照を大量に並べる
    value = b"v" * 4000
    block = b"\x82\x87\x84\x41\x09localhost" + b"\x40\x01x\x7f\xa1\x1e" + value + b"\xbe" * 12000
    return _frame(1, 0x05, 1, block)


FLOODS = {
    "continuation": _frame(1, 0x01, 1, b"\x82") + _frame(9, 0, 1, b"\x00\x01a\x01b" * 800) * 500,
    "hpack_bomb": _hpack_bomb(),
    "ping_unread": _frame(6, 0, 0, b"12345678") * 100_000,
    "settings": _frame(4, 0, 0, b"") * 50_000,
    "empty_data": _frame(1, 0x04, 1, b"\x83\x87\x84\x41\x09localhost") + _frame(0, 0, 1, b"") * 100_000,
}


def test_h2_frame_floods_and_bombs_stay_bounded(secure):
    results = {}
    for name, data in FLOODS.items():
        grown = _h2_flood(secure, data)
        started = time.monotonic()
        assert tls_fetch(secure, "/index.html").status == 200, name
        results[name] = (grown // MB, round(time.monotonic() - started, 2))
    assert all(grown < 48 and waited < 1.5 for grown, waited in results.values()), results


def test_h2_server_reset_streams_still_count_against_concurrency(tmp_path):
    """END_STREAM 後の DATA でサーバーに RST させても、処理中の本数は増やせない (MadeYouReset)。"""
    origin = Origin()
    origin.handlers["/slow"] = lambda conn, recorded: time.sleep(2)
    block = b"\x82\x87\x41\x09localhost\x04\x08/up/slow"
    try:
        with server(tmp_path, proxy("/up", origin), cert=make_self_signed_cert(tmp_path)) as site:
            with tls_connect(site, "h2") as sock:
                sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + _frame(4, 0, 0, b""))
                try:
                    for sid in range(1, 801, 2):
                        sock.sendall(_frame(1, 0x05, sid, block))
                        time.sleep(0.003)  # origin への接続を始めさせてから RST を誘う
                        sock.sendall(_frame(0, 0, sid, b"x"))
                except OSError:
                    pass
                reader, received = Reader(sock), b""
                try:
                    received = reader.rest()
                except OSError:
                    received = reader.buffer
                reached = len(origin.requests)
            assert tls_fetch(site, "/up/ok").status == 200
        # GOAWAY: 閉じたストリームへの DATA は接続エラーになる (PROTOCOL_ERROR か ENHANCE_YOUR_CALM)
        assert b"\x00\x00\x08\x07\x00\x00\x00\x00\x00" in received, "connection was not cut off"
        assert received.endswith((b"\x00\x00\x00\x01", b"\x00\x00\x00\x0b"))
        assert reached <= 250, f"{reached} upstream requests from one connection"
    finally:
        origin.close()


def test_h3_oversized_header_frame_is_not_buffered_without_limit(tmp_path):
    """HEADERS フレームは全部届くまで解釈できないので、大きさに上限が要る。"""
    cert = make_self_signed_cert(tmp_path)
    total = 24 * MB
    with server(tmp_path, 'route "/" { type = "static" }', cert=cert) as site:
        pid = site["proc"].pid
        outcome = {}

        async def scenario(client):
            before = rss(pid)
            stream_id = client._quic.get_next_available_stream_id()
            head = encode_uint_var(0x01) + encode_uint_var(256 * MB)
            client._quic.send_stream_data(stream_id, head + bytes(total))
            client.transmit()
            sender = client._quic._streams[stream_id].sender
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline and not client.terminated.is_set():
                if not sender._buffer or client.done[stream_id].is_set():
                    break
                await asyncio.sleep(0.05)
            outcome["sent"] = total - len(sender._buffer)
            outcome["grown"] = rss(pid) - before

        _h3(site, scenario)
    assert outcome["grown"] < 12 * MB, (
        f"one request stream: server accepted {outcome['sent'] // MB}MB of one HEADERS frame, "
        f"RSS +{outcome['grown'] // MB}MB"
    )
