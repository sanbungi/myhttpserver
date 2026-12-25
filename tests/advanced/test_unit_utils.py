"""RFC 2616 の主要要件と、ルーティングの小さな決まりを実サーバーで検証する。

- Section 4 / 5.1: Request-Line と Request-URI 解析
- Section 8.1: HTTP/1.1 の持続接続前提
- Section 9.2: OPTIONS
- Section 14.23: Host ヘッダー要件
"""

import gzip
import socket
import ssl
import subprocess

import pytest

from tests.advanced.test_request_parsing import (
    Origin,
    Reader,
    connect,
    exchange,
    fetch,
    reply,
    started_server,
)
from tests.harness import BINARY, make_self_signed_cert

TEXT = b"abcdef" * 100
FILES = {
    "index.html": b"INDEX",
    "a/b/index.html": b"AB",
    "hello.txt": b"hello",
    "long.txt": TEXT,
    "unknown": b"root",
    "open/index.html": b"ok",
}
TYPES = [
    ("image.jpg", "image/jpeg"),
    ("image.avif", "image/avif"),
    ("image.webp", "image/webp"),
    ("movie.webm", "video/webm"),
    ("movie.mp4", "video/mp4"),
    ("font.woff2", "font/woff2"),
    ("module.wasm", "application/wasm"),
    ("site.webmanifest", "application/manifest+json; charset=utf-8"),
]


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    directory = tmp_path_factory.mktemp("utils")
    files = FILES | {name: b"\x00\xff" + name.encode() for name, _ in TYPES}
    for name, content in files.items():
        path = directory / "www" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    origin = Origin()
    backend = f'upstream = "http://127.0.0.1:{origin.port}"'
    deny = 'security { deny_all = true\n ip_allow = ["10.0.0.0/24"] }'
    routes = f"""
  route "/" {{ type = "static" }}
  route "/site1" {{
    type = "raw"
    respond {{ status = 200
      body = "site1" }}
  }}
  route "/site1/assets" {{
    type = "raw"
    respond {{ status = 200
      body = "assets" }}
  }}
  route "/admin" {{
    type = "static"
    {deny}
  }}
  route "/v1" {{
    type = "proxy"
    backend {{ {backend} }}
    {deny}
  }}
  route "/open" {{
    type = "static"
    security {{ deny_all = false }}
  }}
  route "/p" {{
    type = "proxy"
    backend {{ {backend} }}
  }}
  route "/h" {{
    type = "proxy"
    backend {{
      {backend}
      headers {{
        add = {{
          "Host" = "$host"
          "X-Forwarded-Host" = "$host"
          "X-Forwarded-For" = "$remote_addr"
        }}
      }}
    }}
  }}
"""
    with started_server(directory, routes) as port:
        yield port, origin
    origin.close()


@pytest.fixture
def port(env):
    env[1].requests.clear()
    return env[0]


@pytest.fixture
def origin(env):
    return env[1]


def request(line: str, host: str | None = "localhost") -> bytes:
    fields = "" if host is None else f"Host: {host}\r\n"
    return f"{line}\r\n{fields}Connection: close\r\n\r\n".encode()


def statuses(port: int, data: bytes) -> list:
    return [r.status for r in exchange(port, data)]


class TestProtocolParseRequest:
    """Section 4/5.1: Request-Line とヘッダーの最低限解析。"""

    def test_parse_origin_form_get(self, port, origin):
        assert fetch(port, "/index.html").body == b"INDEX"
        assert fetch(port, "/p/index.html").status == 200
        (received,) = origin.requests
        assert (received.method, received.target) == ("GET", "/index.html")

    def test_absolute_uri_is_accepted(self, port):
        assert fetch(port, "http://localhost:8001/index.html").body == b"INDEX"

    def test_invalid_request_line_is_400(self, port):
        assert statuses(port, request("BROKEN")) == [400]


class TestWorkerVerifyRequest:
    """Section 14.23 と method 制約の検証。"""

    def test_http11_requires_host_header(self, port):
        assert statuses(port, request("GET /index.html HTTP/1.1", None)) == [400]

    def test_get_head_options_are_allowed(self, port):
        assert fetch(port, "/index.html").status == 200
        assert fetch(port, "/index.html", method="HEAD").status == 200
        assert fetch(port, "*", method="OPTIONS").status == 204

    def test_invalid_http_version_rejected(self, port):
        assert statuses(port, request("GET /index.html HTTP/2.0")) == [400]


class TestProtocolResponse:
    """Section 4.4: Message body length とレスポンス形式。"""

    def test_response_serialization_contains_status_headers_body(self, port):
        with connect(port) as sock:
            sock.sendall(request("GET /hello.txt HTTP/1.1"))
            raw = Reader(sock).rest()

        assert raw.startswith(b"HTTP/1.1 200")
        assert b"Content-Type: text/plain; charset=utf-8\r\n" in raw
        assert b"Content-Length: 5\r\n" in raw
        assert raw.endswith(b"\r\n\r\nhello")

    def test_response_gzip_sets_content_encoding(self, port):
        response = fetch(port, "/long.txt", {"Accept-Encoding": "gzip"})

        assert response.header("content-encoding") == "gzip"
        assert gzip.decompress(response.body) == TEXT


class TestRouterHelpers:
    """RFC2616関連の URI/path 処理補助。"""

    @pytest.mark.parametrize(
        ("path", "forwarded"),
        [("/p/install.php", "/install.php"), ("/p", "/"), ("/p//wiki", "/wiki")],
    )
    def test_proxy_path_always_has_leading_slash(self, port, origin, path, forwarded):
        assert fetch(port, path).status == 200
        assert [r.target for r in origin.requests] == [forwarded]

    def test_backend_header_expands_public_host(self, port, origin):
        fetch(port, "/h", {"Host": "wiki.example.com"})
        (received,) = origin.requests

        assert received.all("host") == ["wiki.example.com"]
        assert received.all("x-forwarded-host") == ["wiki.example.com"]
        assert received.all("x-forwarded-for") == ["127.0.0.1"]

    @pytest.mark.parametrize(
        ("path", "body"),
        [
            ("/a/b/?q=1#frag", b"AB"),
            ("//index.html", b"INDEX"),
            # RFC 2616 Section 5.1.2: absoluteURI 受理
            ("http://localhost:8001/index.html?x=1", b"INDEX"),
        ],
    )
    def test_request_path_is_normalized(self, port, path, body):
        response = fetch(port, path)
        assert (response.status, response.body) == (200, body)

    def test_traversal_is_rejected(self, port):
        assert fetch(port, "/index.html").body == b"INDEX"
        response = fetch(port, "/../../etc/passwd")
        assert response.status == 400
        assert b"root:" not in response.body

    def test_content_type_and_encoding_priority(self, port):
        response = fetch(port, "/index.html")
        assert "text/html" in response.header("content-type")

        response = fetch(port, "/long.txt", {"Accept-Encoding": "br, gzip"})
        assert response.header("content-encoding") == "gzip"

    @pytest.mark.parametrize(("name", "content_type"), TYPES)
    def test_content_type_extended_map(self, port, name, content_type):
        response = fetch(port, f"/{name}")
        assert response.header("content-type") == content_type
        assert response.body == b"\x00\xff" + name.encode()

    def test_longer_route_prefix_wins(self, port):
        assert fetch(port, "/site1/assets/app.js").body == b"assets"
        assert fetch(port, "/unknown").body == b"root"


class TestRouteAccessControl:
    """Route security.deny_all に応じたアクセス制御を確認。"""

    def test_static_route_blocks_non_allow_ip(self, port):
        assert fetch(port, "/admin/index.html").status == 403

    def test_proxy_route_blocks_non_allow_ip(self, port, origin):
        assert fetch(port, "/v1/users").status == 403
        assert origin.requests == []

    def test_static_route_does_not_block_when_deny_all_false(self, port):
        assert fetch(port, "/open/index.html").status == 200

    def test_ip_allow_without_deny_all_is_a_config_error(self, tmp_path):
        """制限したつもりのまま公開しないよう、設定の段階で断る。"""
        result = check_config(
            tmp_path,
            'server "t" {\n port = 8080\n route "/" {\n type = "static"\n'
            ' security { ip_allow = ["10.0.0.0/24"] }\n }\n}\n',
        )
        assert result.returncode == 1
        assert "without deny_all" in result.stdout + result.stderr


def check_config(directory, text: str) -> subprocess.CompletedProcess:
    path = directory / "check.hcl"
    path.write_text(text, encoding="utf-8")
    command = [BINARY, "check", "--config", str(path)]
    return subprocess.run(
        command, capture_output=True, text=True, timeout=30, cwd=directory
    )


@pytest.fixture(scope="module")
def headers_env(tmp_path_factory):
    directory = tmp_path_factory.mktemp("headers")
    origin = Origin()
    origin.handlers["/"] = origin.handlers["/panel"] = reply(
        headers=("Server: MyHTTPServer/0.1", "X-Powered-By: legacy")
    )
    backend = f'backend {{ upstream = "http://127.0.0.1:{origin.port}" }}'
    server_headers = """
  headers {
    add = {
      "X-Frame-Options" = "DENY"
      "X-App" = "server"
      "X-Trace" = "on"
    }
    remove = ["Server", "X-Powered-By"]
  }
"""
    routes = f"""
  route "/" {{
    type = "proxy"
    {backend}
    headers {{ add = {{ "X-App" = "root" }} }}
  }}
  route "/admin" {{
    type = "proxy"
    {backend}
    headers {{
      add = {{
        "X-App" = "route"
        "Cache-Control" = "no-store"
      }}
      remove = ["X-Trace"]
    }}
  }}
"""
    with started_server(directory, routes, server_extra=server_headers) as port:
        yield port
    origin.close()


class TestConfiguredResponseHeaders:
    def test_server_headers_add_and_remove(self, headers_env):
        response = fetch(headers_env, "/")

        assert response.status == 200
        assert response.header("server") is None
        assert response.header("x-powered-by") is None
        assert response.all("x-frame-options") == ["DENY"]

    def test_route_headers_override_server_headers(self, headers_env):
        response = fetch(headers_env, "/admin/panel")

        assert response.all("x-app") == ["route"]
        assert response.all("cache-control") == ["no-store"]
        assert response.header("x-trace") is None


class TestTlsMinVersion:
    @pytest.mark.parametrize(
        ("name", "accepts_tls12"),
        [("TLS1.2", True), ("tlsv1.2", True), ("TLS1.3", False)],
    )
    def test_min_version_names(self, tmp_path, name, accepts_tls12):
        cert, key = make_self_signed_cert(tmp_path)
        tls = (
            f'tls {{\n enabled = true\n cert = "{cert}"\n key = "{key}"\n'
            f' min_version = "{name}"\n }}'
        )
        route = 'route "/" { type = "static" }'
        with started_server(tmp_path, route, server_extra=tls) as port:
            assert handshake(port, cert, ssl.TLSVersion.TLSv1_3) == "TLSv1.3"
            if accepts_tls12:
                assert handshake(port, cert, ssl.TLSVersion.TLSv1_2) == "TLSv1.2"
            else:
                with pytest.raises(ssl.SSLError):
                    handshake(port, cert, ssl.TLSVersion.TLSv1_2)

    def test_invalid_value_is_a_config_error(self, tmp_path):
        result = check_config(
            tmp_path,
            'server "t" {\n port = 8443\n tls { min_version = "TLS9.9" }\n}\n',
        )
        assert result.returncode == 1
        assert "min_version" in result.stdout + result.stderr


def handshake(port: int, cert, maximum: ssl.TLSVersion) -> str:
    context = ssl.create_default_context(cafile=str(cert))
    context.maximum_version = maximum
    with socket.create_connection(("127.0.0.1", port), 5) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as sock:
            return sock.version()
