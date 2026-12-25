"""応答キャッシュの管理: タグ、正規表現、soft purge、PURGE メソッド、一覧、静的ファイル向けの設定。"""

import json
import subprocess
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.advanced.test_nginx_config import ask
from tests.harness import BINARY, free_port, run_server


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        path = self.path.split("?")[0]
        self.server.hits[self.path] += 1
        broken = path in self.server.broken
        body = f"{self.path} {self.server.hits[self.path]} {self.headers.get('Cookie')}".encode()
        self.send_response(503 if broken else 200)
        if path.startswith("/post/"):
            self.send_header("Cache-Control", "max-age=600")
            self.send_header("Surrogate-Key", f"post {path[6:]}")
        if path == "/assets/login.css":
            self.send_header("Set-Cookie", "sid=secret")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def cached(tmp_path):
    origin = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    origin.hits, origin.broken = Counter(), set()
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = free_port()
    upstream = f'backend {{ upstream = "http://127.0.0.1:{origin.server_address[1]}" }}'
    config = f"""
global {{ admin {{ socket = "{tmp_path}/admin.sock" }} }}
server "main" {{
  port = {port}
  route "/" {{
    type = "proxy"
    {upstream}
    cache {{
      stale_if_error = "10m"
      ignore_query   = ["utm_*"]
      key            = ["$cookie_theme"]
      bypass         = ["$arg_nocache"]
      purge_allow    = ["127.0.0.1"]
    }}
  }}
  route "/closed" {{
    type = "proxy"
    {upstream}
    cache {{ default_ttl = "10m" }}
  }}
  route "~* \\\\.css$" {{
    type = "proxy"
    {upstream}
    cache {{
      default_ttl      = "10m"
      strip_cookies    = true
      strip_set_cookie = true
    }}
  }}
}}
"""
    with run_server(config, tmp_path, port):
        yield port, origin, tmp_path / "admin.sock"
    origin.shutdown()


def cache(cached, *args):
    command = [BINARY, "cache", *args, "--socket", str(cached[2])]
    return subprocess.run(command, capture_output=True, text=True)


def state(port, path, headers=None, method="GET"):
    status, response, body = ask(port, path, headers, method)
    return status, response.getheader("X-Cache"), body.split(" ")[1] if status < 400 else None


def test_purge_by_tag_regex_and_url(cached):
    port = cached[0]
    paths = ["/post/1", "/post/2", "/post/3?a=1"]
    for path in paths:
        assert state(port, path)[1] == "MISS"
        assert state(port, path)[1] == "HIT"
        assert ask(port, path)[1].getheader("Surrogate-Key") is None
    listing = json.loads(cache(cached, "list", "--json").stdout)
    assert listing["total"] == 3
    assert {tuple(e["tags"]) for e in listing["entries"]} == {
        ("1", "post"),
        ("2", "post"),
        ("3", "post"),
    }
    assert "/post/2" in cache(cached, "list", "--tag", "2").stdout
    assert cache(cached, "purge", "--tag", "1").stdout.startswith("removed 1 ")
    assert [state(port, p)[1] for p in paths] == ["MISS", "HIT", "HIT"]
    assert cache(cached, "purge", "--regex", "^/post/[23]").stdout.startswith("removed 2 ")
    assert [state(port, p)[1] for p in paths] == ["HIT", "MISS", "MISS"]
    assert cache(cached, "purge", "--regex", "(").returncode != 0
    assert cache(cached, "purge", "--tag", "1", "--regex", "x").returncode != 0


def test_soft_purge_falls_back_to_the_stale_copy(cached):
    port, origin, _ = cached
    state(port, "/post/1")
    assert cache(cached, "purge", "--all", "--soft").stdout.startswith("expired 1 ")
    origin.broken.add("/post/1")
    assert state(port, "/post/1") == (200, "STALE", "1")
    origin.broken.clear()
    assert state(port, "/post/1")[2] == "3"


def test_purge_method(cached):
    port = cached[0]
    for path in ("/post/1", "/post/2", "/post/3"):
        state(port, path)
    status, _, body = ask(port, "/post/1", method="PURGE")
    assert (status, json.loads(body)) == (200, {"purged": 1})
    assert state(port, "/post/1")[1] == "MISS"
    # ほかのホストの分は消さない
    assert json.loads(ask(port, "/post/2", {"Host": "other.test"}, "PURGE")[2])["purged"] == 0
    assert json.loads(ask(port, "/", {"Surrogate-Key": "2 3"}, "PURGE")[2])["purged"] == 2
    # 許していないルートでは、誰も消せない
    state(port, "/closed/x")
    assert ask(port, "/closed/x", method="PURGE")[0] == 405
    assert state(port, "/closed/x")[1] == "HIT"


def test_key_bypass_and_ignored_queries(cached):
    port = cached[0]
    assert state(port, "/post/1?utm_source=a")[1] == "MISS"
    assert state(port, "/post/1?utm_source=b")[1] == "HIT"
    assert state(port, "/post/1?nocache=1")[1] == "BYPASS"
    dark = {"Cookie": "theme=dark"}
    assert state(port, "/post/1", dark)[1] != "HIT"


def test_stripped_cookies_never_mix_users(cached):
    port = cached[0]
    first = ask(port, "/assets/login.css", {"Cookie": "sid=alice"})
    second = ask(port, "/assets/login.css", {"Cookie": "sid=bob"})
    assert [r[1].getheader("X-Cache") for r in (first, second)] == ["MISS", "HIT"]
    assert first[2] == second[2] and first[2].endswith("None")
    assert first[1].getheader("Set-Cookie") is second[1].getheader("Set-Cookie") is None
