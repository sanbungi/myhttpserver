"""共有レスポンスキャッシュのエンドツーエンド。

鮮度や保存の条件などの細かい表は src/response_cache.rs の単体テストにある。
"""

import gzip
import http.client
import json
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.harness import BINARY, free_port, run_server

SHARED = b"shared-body\n" * 100


class _OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        origin = self.server
        with origin.lock:
            counter = origin.heads if self.command == "HEAD" else origin.hits
            counter[self.path] += 1
            version = counter[self.path]
        origin.received[self.path] = self.headers
        who = self.headers.get("Authorization") or self.headers.get("Cookie") or "anon"
        path = self.path.split("?")[0]
        status = 200
        headers = {"Content-Type": "text/plain"}
        body = f"{self.path} for {who}\n".encode() * 50
        if path == "/shared":
            headers |= {"Cache-Control": "max-age=60", "Age": "5", "X-Keep": "1"}
            headers |= {"Connection": "X-Hop", "X-Hop": "1", "TE": "x"}
            headers["Keep-Alive"] = "timeout=5"
            body = SHARED
        elif path == "/setcookie":
            headers["Cache-Control"] = "max-age=60"
            headers["Set-Cookie"] = "sid=1"
        elif path == "/private":
            headers["Cache-Control"] = "private, max-age=60"
        elif path == "/vary":
            headers["Cache-Control"] = "max-age=60"
            headers["Vary"] = "Accept-Language"
            body = self.headers.get("Accept-Language", "-").encode()
        elif path == "/slow":
            origin.gate.wait(5)
            headers["Cache-Control"] = "max-age=60"
        elif path in ("/if-error", "/while-revalidate", "/never-stored"):
            headers["Cache-Control"] = "max-age=1"
            if path == "/while-revalidate":
                headers["Cache-Control"] += ", stale-while-revalidate=30"
            body = f"version {version}".encode()
            if path in origin.broken:
                status, body = 503, b"broken"
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_HEAD = do_GET

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


class Site:
    def __init__(self, port, origin, socket):
        self.port = port
        self.origin = origin
        self.socket = socket

    def fetch(self, path, method="GET", headers=None):
        """(応答, 本文) を返す。gzip は展開する。"""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(method, path, headers=headers or {})
            response = connection.getresponse()
            body = response.read()
            if response.getheader("Content-Encoding") == "gzip" and body:
                body = gzip.decompress(body)
            return response, body
        finally:
            connection.close()

    def cache_status(self, path, **kwargs):
        return self.fetch(path, **kwargs)[0].getheader("X-Cache")

    def admin(self, *args) -> str:
        return subprocess.run(
            [BINARY, *args, "--socket", self.socket],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout


def until(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not (result := predicate()):
        assert time.monotonic() < deadline, "条件が満たされない"
        time.sleep(0.05)
    return result


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    directory = tmp_path_factory.mktemp("cache")
    origin = ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
    origin.lock = threading.Lock()
    origin.hits = Counter()  # GET の回数
    origin.heads = Counter()
    origin.received = {}
    origin.broken = set()
    origin.gate = threading.Event()
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = free_port()
    config = f"""
global {{
  worker_processes = 1
  admin {{ socket = "{directory}/admin.sock" }}
  logging {{ log_dir = "{directory}/logs" }}
}}
server "main" {{
  host = "127.0.0.1"
  port = {port}
  route "/" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{origin.server_address[1]}" }}
    cache {{
      enabled = true
      default_ttl = "60s"
      stale_if_error = "30s"
    }}
  }}
  route "/noquery" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{origin.server_address[1]}" }}
    cache {{ include_query = false }}
  }}
}}
"""
    try:
        with run_server(config, directory, port):
            yield Site(port, origin, f"{directory}/admin.sock")
    finally:
        origin.gate.set()
        origin.shutdown()
        origin.server_close()


def test_end_to_end(site):
    first, body = site.fetch("/shared", headers={"Accept-Encoding": "gzip"})
    assert first.getheader("X-Cache") == "MISS"
    assert body == SHARED
    for encoding in ("identity", "gzip", "identity", "gzip"):
        response, body = site.fetch("/shared", headers={"Accept-Encoding": encoding})
        assert response.getheader("X-Cache") == "HIT"
        assert body == SHARED
        expected = "gzip" if encoding == "gzip" else None
        assert response.getheader("Content-Encoding") == expected

    for path in ("/setcookie", "/private"):
        for _ in range(2):
            assert site.cache_status(path) == "MISS"
        assert site.origin.hits[path] == 2

    for header in ("Authorization", "Cookie"):
        path = f"/user-{header.lower()}"
        for user in ("u=alice", "u=bob", "u=alice"):
            response, body = site.fetch(path, headers={header: user})
            assert body == f"{path} for {user}\n".encode() * 50
            assert response.getheader("X-Cache") != "HIT"
        response, body = site.fetch(path)
        assert body.startswith(f"{path} for anon".encode())
        response, body = site.fetch(path, headers={header: "u=carol"})
        assert body.startswith(f"{path} for u=carol".encode())
        # 認証つきの要求の後も、匿名向けの保存分はそのまま
        response, body = site.fetch(path)
        assert response.getheader("X-Cache") == "HIT"
        assert body.startswith(f"{path} for anon".encode())


def test_age_and_hop_by_hop_headers(site):
    site.fetch("/shared?age")
    response, _ = site.fetch("/shared?age")
    assert response.getheader("X-Cache") == "HIT"
    # origin の Age に、保存してからの時間が足される
    assert 5 <= int(response.getheader("Age")) <= 7
    assert response.getheader("X-Keep") == "1"
    for name in ("X-Hop", "TE", "Keep-Alive"):
        assert response.getheader(name) is None, name


def test_vary(site):
    for language, expected in [
        ("ja", "MISS"),
        ("en", "MISS"),
        ("ja", "HIT"),
        ("en", "HIT"),
    ]:
        response, body = site.fetch("/vary", headers={"Accept-Language": language})
        assert response.getheader("X-Cache") == expected
        assert body == language.encode()
    assert site.origin.hits["/vary"] == 2


def test_head_is_answered_from_get(site):
    # HEAD への応答は保存しない
    assert site.cache_status("/head", method="HEAD") == "MISS"
    response, body = site.fetch("/head")
    assert response.getheader("X-Cache") == "MISS"
    head, empty = site.fetch("/head", method="HEAD")
    assert head.getheader("X-Cache") == "HIT" and empty == b""
    assert head.getheader("Content-Length") == str(len(body))
    # MISS の HEAD はそのまま HEAD で、HIT は origin に届かない
    assert site.origin.heads["/head"] == 1 and site.origin.hits["/head"] == 1


def test_origin_does_not_see_conditional_or_forwarding_headers(site):
    stripped = {
        "If-None-Match": '"c"',
        "If-Modified-Since": "Thu, 01 Jan 2026 00:00:00 GMT",
        "If-Match": '"c"',
        "If-Unmodified-Since": "Thu, 01 Jan 2026 00:00:00 GMT",
        "If-Range": '"c"',
        "Accept-Encoding": "br",
        "X-Forwarded-Host": "evil.example",
    }
    response, _ = site.fetch("/strip", headers=stripped | {"User-Agent": "t"})
    assert response.status == 200
    received = site.origin.received["/strip"]
    assert received["User-Agent"] == "t"
    for name, value in stripped.items():
        assert value not in received.get_all(name, []), name


def test_query_outside_the_key_does_not_reach_the_origin(site):
    response, body = site.fetch("/noquery/shared?utm=evil")
    assert response.getheader("X-Cache") == "MISS"
    assert "/shared" in site.origin.received
    assert "/shared?utm=evil" not in site.origin.received
    assert site.cache_status("/noquery/shared?utm=other") == "HIT"


def test_concurrent_misses_reach_the_origin_once(site):
    with ThreadPoolExecutor(10) as pool:
        requests = [pool.submit(site.cache_status, "/slow") for _ in range(10)]
        until(lambda: site.origin.hits["/slow"])
        time.sleep(0.3)  # 残りが待ち合わせに入るまで (外からは観測できない)
        site.origin.gate.set()
        statuses = Counter(request.result() for request in requests)
    assert statuses == {"MISS": 1, "HIT": 9}
    assert site.origin.hits["/slow"] == 1


def test_unsafe_method_invalidates(site):
    paths = ("/post", "/post?q=1", "/post-other")
    for path in paths:
        assert site.cache_status(path) == "MISS"
        assert site.cache_status(path) == "HIT"
    response, _ = site.fetch("/post", method="POST")
    assert response.status == 204
    assert [site.cache_status(path) for path in paths] == ["MISS", "MISS", "HIT"]


def test_stale_when_the_origin_fails(site):
    paths = ("/if-error", "/while-revalidate")
    for path in paths:
        assert site.cache_status(path) == "MISS"
    site.origin.broken.update((*paths, "/never-stored"))
    assert site.fetch("/never-stored")[0].status == 503

    for path in paths:
        response, body = until(
            lambda p=path: (
                (reply := site.fetch(p))[0].getheader("X-Cache") != "HIT" and reply
            )
        )
        assert response.status == 200 and body == b"version 1", path
        assert response.getheader("X-Cache") == "STALE", path
        assert site.cache_status(path, method="HEAD") == "STALE", path

    # 裏の再検証が失敗しても保存分は残り、直れば入れ替わる
    until(lambda: site.origin.hits["/while-revalidate"] >= 2)
    response, body = site.fetch("/while-revalidate")
    assert response.getheader("X-Cache") == "STALE" and body == b"version 1"
    site.origin.broken.clear()
    until(lambda: site.fetch("/while-revalidate")[1] != b"version 1")


def test_purge_with_the_admin_cli(site):
    paths = ("/purge/a", "/purge/a?x=1", "/purge/b", "/keep")
    for path in paths:
        site.fetch(path)

    def purge(*selector):
        return site.admin("cache", "purge", *selector).strip()

    def stats():
        return json.loads(site.admin("stats", "--json"))["total"]["response_cache"]

    before = stats()
    assert all(type(value) is int for value in before.values())
    assert purge("--url", "/purge/a") == "removed 1 entries from 1 worker(s)"
    assert purge("--prefix", "/purge/") == "removed 2 entries from 1 worker(s)"
    assert stats()["entries"] == before["entries"] - 3
    assert site.cache_status("/keep") == "HIT"
    assert site.cache_status("/purge/a") == "MISS"
    purge("--all")
    assert stats()["entries"] == 0 and stats()["bytes"] == 0
    assert site.cache_status("/keep") == "MISS"
