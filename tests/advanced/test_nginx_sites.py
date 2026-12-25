"""実際によくある形の nginx の設定: WordPress、Laravel、キャッシュつきの中継、レート制限、HTTPS。"""

import json
import ssl
import subprocess
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from tests.advanced.test_http2_http3 import _h3
from tests.advanced.test_nginx_config import ask, write_tree
from tests.fcgi_responder import responder_thread
from tests.harness import BINARY, free_port, make_self_signed_cert, run_server

# Debian の nginx に付くものと同じ内容
FASTCGI_CONF = """
fastcgi_param  SCRIPT_FILENAME    $document_root$fastcgi_script_name;
fastcgi_param  QUERY_STRING       $query_string;
fastcgi_param  REQUEST_METHOD     $request_method;
fastcgi_param  CONTENT_TYPE       $content_type;
fastcgi_param  CONTENT_LENGTH     $content_length;
fastcgi_param  SCRIPT_NAME        $fastcgi_script_name;
fastcgi_param  REQUEST_URI        $request_uri;
fastcgi_param  DOCUMENT_URI       $document_uri;
fastcgi_param  DOCUMENT_ROOT      $document_root;
fastcgi_param  SERVER_PROTOCOL    $server_protocol;
fastcgi_param  REQUEST_SCHEME     $scheme;
fastcgi_param  HTTPS              $https if_not_empty;
fastcgi_param  GATEWAY_INTERFACE  CGI/1.1;
fastcgi_param  SERVER_SOFTWARE    nginx/$nginx_version;
fastcgi_param  REMOTE_ADDR        $remote_addr;
fastcgi_param  REMOTE_PORT        $remote_port;
fastcgi_param  REMOTE_USER        $remote_user;
fastcgi_param  SERVER_ADDR        $server_addr;
fastcgi_param  SERVER_PORT        $server_port;
fastcgi_param  SERVER_NAME        $server_name;
fastcgi_param  REDIRECT_STATUS    200;
fastcgi_param  HTTP_HOST          $host$is_request_port$request_port;
"""
SNIPPET = r"""
fastcgi_split_path_info ^(.+?\.php)(/.*)$;
try_files $fastcgi_script_name =404;
set $path_info $fastcgi_path_info;
fastcgi_param PATH_INFO $path_info;
fastcgi_index index.php;
include fastcgi.conf;
"""


@pytest.fixture(scope="module")
def php(tmp_path_factory):
    directory = tmp_path_factory.mktemp("php")
    blog, app = free_port(), free_port()
    with responder_thread() as (responder, fcgi):
        write_tree(
            directory,
            {
                "nginx.conf": "events {} http { include sites-enabled/*; }",
                "fastcgi.conf": FASTCGI_CONF,
                "snippets/fastcgi-php.conf": SNIPPET,
                "sites-enabled/blog": rf"""
server {{
    listen 127.0.0.1:{blog};
    root {directory}/blog;
    index index.php index.html;
    client_max_body_size 64m;

    location = /favicon.ico {{ log_not_found off; access_log off; }}
    location ~* /(?:uploads|files)/.*\.php$ {{ deny all; }}
    location ~ /\.ht {{ deny all; }}
    location / {{ try_files $uri $uri/ /index.php?$args; }}
    location ~ \.php$ {{
        include snippets/fastcgi-php.conf;
        fastcgi_pass {fcgi};
        fastcgi_read_timeout 120s;
    }}
    location ~* \.(js|css|png)$ {{ expires max; log_not_found off; }}
}}
""",
                "sites-enabled/app": rf"""
server {{
    listen 127.0.0.1:{app};
    root {directory}/app/public;
    add_header X-Frame-Options "SAMEORIGIN";
    index index.php;
    charset utf-8;
    error_page 404 /index.php;

    location / {{ try_files $uri $uri/ /index.php?$query_string; }}
    location ~ ^/index\.php(/|$) {{
        fastcgi_pass {fcgi};
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
        include fastcgi_params;
        fastcgi_hide_header X-Powered-By;
    }}
    location ~ /\.(?!well-known).* {{ deny all; }}
}}
""",
                "blog/index.php": "<?php",
                "blog/wp-login.php": "<?php",
                "blog/wp-admin/index.php": "<?php",
                "blog/wp-content/uploads/evil.php": "<?php",
                "blog/style.css": "body{}",
                "app/public/index.php": "<?php",
                "app/public/app.js": "js",
            },
        )
        text = (directory / "nginx.conf").read_text()
        with run_server(text, directory, blog, name="nginx.conf"):
            yield blog, app, directory


def params(port, path, headers=None):
    status, _, body = ask(port, path, headers)
    assert status == 200, body
    return json.loads(body)["params"]


def test_wordpress(php):
    port, _, directory = php
    # 末尾の "/" の無いディレクトリは index.php を探さず、"/" を付けて送り直す
    for path, script in [
        ("/", "/index.php"),
        ("/2026/hello-world/?p=1", "/index.php"),
        ("/wp-login.php", "/wp-login.php"),
        ("/wp-admin/", "/wp-admin/index.php"),
    ]:
        seen = params(port, path, {"Host": "blog.test:81"})
        assert seen["SCRIPT_NAME"] == script, path
        assert seen["SCRIPT_FILENAME"] == f"{directory}/blog{script}"
        assert seen["REQUEST_URI"] == path
        assert seen["HTTP_HOST"] == "blog.test:81"
    assert params(port, "/a?p=1&q=%20")["QUERY_STRING"] == "p=1&q=%20"
    status, response, _ = ask(port, "/style.css")
    assert (status, response.getheader("Cache-Control")) == (200, "max-age=315360000")


@pytest.mark.parametrize(
    "path, status",
    [
        ("/wp-content/uploads/evil.php", 403),
        ("/wp-content/uploads/%65vil.php", 403),
        ("/x/../wp-content/uploads/evil.php", 403),
        ("/.htaccess", 403),
        ("/none.php", 404),
        ("/style.css/x.php", 404),
        ("/favicon.ico", 404),
    ],
)
def test_wordpress_refuses(php, path, status):
    got = ask(php[0], path)
    assert got[0] == status
    assert "SCRIPT_FILENAME" not in got[2]


def test_laravel(php):
    _, port, directory = php
    seen = params(port, "/users/1?x=2")
    assert seen["SCRIPT_FILENAME"] == f"{directory}/app/public/index.php"
    assert (seen["REQUEST_URI"], seen["QUERY_STRING"]) == ("/users/1?x=2", "x=2")
    assert ask(port, "/app.js")[2] == "js"
    assert ask(port, "/.env")[0] == 403


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.hits[self.path] += 1
        body = f"{self.server.hits[self.path]}".encode()
        self.send_response(404 if "missing" in self.path else 200)
        if "private" in self.path:
            self.send_header("Cache-Control", "private")
        if "accel" in self.path:
            self.send_header("X-Accel-Expires", "0")
        if "login" in self.path:
            self.send_header("Set-Cookie", "sid=1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def cached(tmp_path_factory):
    directory = tmp_path_factory.mktemp("cached")
    origin = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    origin.hits = Counter()
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = free_port()
    text = f"""
events {{}}
http {{
  proxy_cache_path /tmp/none levels=1:2 keys_zone=pages:10m inactive=1h;
  limit_req_zone $binary_remote_addr zone=login:10m rate=1r/m;
  server {{
    listen 127.0.0.1:{port};
    location / {{
      proxy_pass http://127.0.0.1:{origin.server_address[1]};
      proxy_cache pages;
      proxy_cache_key $scheme$host$request_uri;
      proxy_cache_valid 200 10m;
      proxy_cache_valid 404 1m;
      proxy_cache_bypass $cookie_session $arg_nocache;
      proxy_no_cache $cookie_session;
      proxy_cache_use_stale error timeout updating;
      add_header X-Cache-Status $upstream_cache_status always;
    }}
    location /limited {{
      limit_req zone=login burst=2 nodelay;
      limit_req_status 429;
      proxy_pass http://127.0.0.1:{origin.server_address[1]};
    }}
    # nginx の return は limit_req より先に働く
    location /unlimited {{
      limit_req zone=login;
      return 204;
    }}
  }}
}}
"""
    with run_server(text, directory, port, name="nginx.conf"):
        yield port
    origin.shutdown()


def test_proxy_cache(cached):
    def go(path, headers=None):
        _, response, body = ask(cached, path, headers)
        return response.getheader("X-Cache-Status"), body

    assert [go("/a"), go("/a")] == [("MISS", "1"), ("HIT", "1")]
    assert [go("/missing"), go("/missing")] == [("MISS", "1"), ("HIT", "1")]
    assert go("/a", {"Cookie": "session=1"}) == ("BYPASS", "2")
    assert go("/a?nocache=1")[0] == "BYPASS"
    assert [go(p)[1] for p in ("/private", "/private")] == ["1", "2"]
    assert [go(p)[1] for p in ("/login", "/login")] == ["1", "2"]
    # アプリが X-Accel-Expires: 0 で保存を断った応答
    assert [go(p)[1] for p in ("/accel", "/accel")] == ["1", "2"]
    assert ask(cached, "/accel")[1].getheader("X-Accel-Expires") is None


def test_limit_req(cached):
    assert [ask(cached, "/limited")[0] for _ in range(5)] == [200, 200, 200, 429, 429]
    assert ask(cached, "/unlimited")[0] == 204


def test_the_example_of_the_documentation_is_valid(tmp_path):
    """include で、サイトごとのファイルに分けた nginx.conf。"""
    write_tree(
        tmp_path,
        {
            "nginx.conf": "events {} http { include conf.d/*.conf; }",
            "conf.d/a.conf": "server { listen 8080; include common; return 204; }",
            "common": "client_max_body_size 1m;",
            "conf.d/notes.txt": "not a configuration",
        },
    )
    command = [BINARY, "check", "--config", "nginx.conf"]
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_http2_and_http3_choose_the_same_server(tmp_path):
    """1 本の接続で別のホストを頼まれても (RFC 9113 §9.1.1)、その server の制限が効く。"""
    cert, _ = make_self_signed_cert(tmp_path)
    port = free_port()
    common = """
        ssl_certificate server.crt;
        ssl_certificate_key server.key;
    """
    text = f"""
events {{}}
http {{
    server {{
        listen 127.0.0.1:{port} ssl default_server;
        listen 127.0.0.1:{port} quic;
        http2 on;
        server_name localhost;
        {common}
        add_header Alt-Svc 'h3=":{port}"; ma=60';
        location / {{ return 200 "open $server_name"; }}
    }}
    server {{
        listen 127.0.0.1:{port} ssl;
        listen 127.0.0.1:{port} quic;
        http2 on;
        server_name closed.test;
        {common}
        location / {{ deny all; }}
    }}
}}
"""
    hosts = [("localhost", 200), ("closed.test", 403)]
    with run_server(text, tmp_path, port, name="nginx.conf"):
        context = ssl.create_default_context(cafile=str(cert))
        base = f"https://localhost:{port}"
        with httpx.Client(http2=True, http1=False, verify=context, base_url=base) as client:
            for host, status in hosts:
                assert client.get("/", headers={"Host": host}).status_code == status

        async def scenario(client):
            for host, status in hosts:
                assert (await fetch_h3(client, host))[0] == status

        _h3({"port": port, "cert": cert}, scenario)


async def fetch_h3(client, host):
    stream = client._quic.get_next_available_stream_id()
    fields = [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")]
    client.http.send_headers(stream, [*fields, (b":authority", host.encode())], end_stream=True)
    client.transmit()
    return await client.finish(stream)
