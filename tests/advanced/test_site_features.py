"""HCL で書く、名前ベースの仮想ホスト、認証、レート制限、try_files、error_pages など。"""

import base64
import socket
import ssl
import subprocess
import urllib.request

import pytest

from tests.advanced.test_nginx_config import BASIC, ask, origin, write_tree  # noqa: F401
from tests.harness import BINARY, free_port, make_self_signed_cert, run_server


@pytest.fixture(scope="module")
def site(tmp_path_factory, origin):  # noqa: F811
    directory = tmp_path_factory.mktemp("features")
    write_tree(
        directory,
        {
            "www/index.html": "www",
            "www/404.html": "not here",
            "www/about.html": "about",
            "www/secret/x.html": "secret",
            "www/hidden/x.html": "internal",
            "files/a.txt": "file a",
            "users": "alice:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n",
        },
    )
    port = free_port()
    config = f"""
global {{ admin {{ socket = "{directory}/admin.sock" }} }}
server "main" {{
  port           = {port}
  default_server = true
  server_names   = ["www.test"]
  root           = "www"

  route "/" {{
    type        = "static"
    try_files   = ["$uri", "$uri.html", "$uri/", "=404"]
    error_pages = {{ "404" = "/404.html" }}
  }}
  route "/secret" {{
    type = "static"
    auth {{ users_file = "users" }}
  }}
  route "/hidden" {{
    type     = "static"
    internal = true
  }}
  route "/files" {{
    type  = "static"
    alias = "files"
  }}
  route "/limited" {{
    type = "raw"
    respond {{
      status = 200
      body   = "ok"
    }}
    rate_limit {{
      rate  = "1r/m"
      burst = 1
      key   = "$http_x_user"
    }}
  }}
  route "~ ^/item/[0-9]+$" {{
    type = "raw"
    respond {{
      status = 200
      body   = "item"
    }}
  }}
  route "= /item/1" {{
    type = "raw"
    respond {{
      status = 200
      body   = "one"
    }}
  }}
  route "/app" {{
    type      = "static"
    try_files = ["$uri", "@app"]
  }}
  route "@app" {{
    type = "proxy"
    backend {{
      upstream      = "http://127.0.0.1:{origin}"
      preserve_path = true
    }}
  }}
}}
server "api" {{
  port         = {port}
  server_names = ["api.test", "*.api.test"]
  route "/" {{
    type = "raw"
    respond {{
      status = 200
      body   = "api"
    }}
  }}
}}
"""
    with run_server(config, directory, port):
        yield port, directory


def test_servers_are_chosen_by_host(site):
    port = site[0]
    for host, body in [
        ("www.test", "www"),
        ("unknown.test", "www"),
        ("api.test", "api"),
        ("API.test:99", "api"),
        ("a.b.api.test", "api"),
    ]:
        assert ask(port, "/", {"Host": host})[2] == body, host
    # 絶対形式の URL では Host より優先する (RFC 9112 §3.2.2)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
        stream.sendall(
            b"GET http://api.test/ HTTP/1.1\r\nHost: www.test\r\nConnection: close\r\n\r\n"
        )
        answer = b"".join(iter(lambda: stream.recv(4096), b""))
    assert answer.endswith(b"api")


def test_try_files_and_error_pages(site):
    port = site[0]
    assert ask(port, "/about")[2] == "about"
    status, _, body = ask(port, "/nothing")
    assert (status, body) == (404, "not here")
    assert '"path": "/app/x?y"' in ask(port, "/app/x?y")[2]


def test_basic_auth(site):
    port = site[0]
    status, response, _ = ask(port, "/secret/x.html")
    assert status == 401
    assert response.getheader("WWW-Authenticate").startswith("Basic realm=")
    assert ask(port, "/secret/x.html", BASIC)[2] == "secret"
    wrong = base64.b64encode(b"alice:nope").decode()
    assert ask(port, "/secret/x.html", {"Authorization": f"Basic {wrong}"})[0] == 401
    # try_files が拡張子を補っても、向かう先のルートの制限が効く
    assert ask(port, "/secret/x")[0] == 401
    for path in ("/%73ecret/x.html", "//secret/x.html", "/a/../secret/x.html", "/secret%2fx.html"):
        assert ask(port, path)[2] != "secret", path


def test_internal_and_alias(site):
    port = site[0]
    assert ask(port, "/hidden/x.html")[0] == 404
    assert ask(port, "/files/a.txt")[2] == "file a"
    for path in ("/files../users", "/files/../users", "/files/%2e%2e/users"):
        assert ask(port, path)[0] in (400, 404), path


def test_rate_limit_counts_by_key(site):
    port = site[0]

    def go(user):
        return ask(port, "/limited", {"X-User": user})[0]

    assert [go("a"), go("a"), go("a"), go("b")] == [200, 200, 429, 200]


def test_rate_limits_of_servers_are_separate(tmp_path):
    ports = {"loose": free_port(), "strict": free_port()}
    config = f'global {{ admin {{ socket = "{tmp_path}/admin.sock" }} }}'
    for name, rate in [("loose", "100r/s"), ("strict", "1r/m")]:
        config += f"""
server "{name}" {{
  port = {ports[name]}
  route "/" {{
    type = "raw"
    respond {{
      status = 200
      body   = "ok"
    }}
    rate_limit {{
      rate  = "{rate}"
      burst = 50
    }}
  }}
}}
"""
    with run_server(config, tmp_path, ports["strict"]):
        seen = []
        for _ in range(60):
            seen.append(ask(ports["strict"], "/")[0])
            ask(ports["loose"], "/")
    assert seen == [200] * 51 + [429] * 9


def test_exact_and_regex_routes(site):
    port = site[0]
    assert ask(port, "/item/1")[2] == "one"
    assert ask(port, "/item/22")[2] == "item"
    assert ask(port, "/item/x")[0] == 404


def test_certificates_are_chosen_by_name(tmp_path):
    names = ("one", "two")
    port = free_port()
    servers = ""
    for name in names:
        (tmp_path / name).mkdir()
        make_self_signed_cert(tmp_path / name)
        servers += f"""
server "{name}" {{
  port         = {port}
  server_names = ["{name}.test"]
  tls {{
    enabled = true
    cert    = "{name}/server.crt"
    key     = "{name}/server.key"
  }}
  route "/" {{
    type = "raw"
    respond {{
      status = 200
      body   = "{name}"
    }}
  }}
}}
"""
    text = f'global {{ admin {{ socket = "{tmp_path}/admin.sock" }} }}\n{servers}'
    with run_server(text, tmp_path, port):
        for name in names:
            expected = ssl.PEM_cert_to_DER_cert((tmp_path / name / "server.crt").read_text())
            context = ssl._create_unverified_context()
            with (
                socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
                context.wrap_socket(raw, server_hostname=f"{name}.test") as stream,
            ):
                assert stream.getpeercert(binary_form=True) == expected
                request = f"GET / HTTP/1.1\r\nHost: {name}.test\r\nConnection: close\r\n\r\n"
                stream.sendall(request.encode())
                answer = b"".join(iter(lambda: stream.recv(4096), b""))
            assert answer.endswith(name.encode())


def test_prometheus_shows_every_backend(tmp_path, origin):  # noqa: F811
    port = free_port()
    config = f"""
global {{ admin {{ socket = "{tmp_path}/admin.sock" }} }}
upstream "app" {{ servers = ["127.0.0.1:{origin}"] }}
server "main" {{
  port = {port}
  route "/" {{
    type = "proxy"
    backend {{ upstream = "http://app" }}
  }}
  route "/_status" {{ type = "status" }}
}}
"""
    with run_server(config, tmp_path, port):
        ask(port, "/")
        url = f"http://127.0.0.1:{port}/_status?format=prometheus"
        text = urllib.request.urlopen(url).read().decode()
        shown = subprocess.run(
            [BINARY, "stats", "--socket", f"{tmp_path}/admin.sock"], capture_output=True, text=True
        ).stdout
    line = next(x for x in text.splitlines() if "backend_requests_total{" in x)
    assert f"127.0.0.1:{origin}" in line and line.endswith(" 1")
    assert f"127.0.0.1:{origin}" in shown


@pytest.mark.parametrize(
    "text, message",
    [
        ('upstream "a" {}', "needs at least one server"),
        ('upstream "a" { servers = ["x:1"]\nbalance = "magic" }', "must be one of"),
        ('upstream "a" { servers = ["x:1"]\nhash_key = "$uri" }', "has no effect without"),
        ('route "/" { type = "static"\ntry_files = ["$uri"] }', "must end with"),
        ('route "/" { type = "static"\nroot = "a"\nalias = "b" }', "cannot be used together"),
        ('route "/" { type = "static"\nrate_limit { rate = "fast" } }', "rate"),
        ('route "/" { type = "static"\nauth {} }', "users_file"),
        (
            'route "/a" {\nrate_limit {\nrate = "1r/s"\nzone = "z"\n}\n}\n'
            'route "/b" {\nrate_limit {\nrate = "9r/s"\nzone = "z"\n}\n}',
            "different rates",
        ),
        ('route "~ (" { type = "static" }', "regular expression"),
    ],
)
def test_mistakes_are_reported(tmp_path, text, message):
    head = 'server {\n  port = 8080\n  root = "."\n}\n'
    (tmp_path / "a.hcl").write_text(head + text)
    command = [BINARY, "check", "--config", "a.hcl"]
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode != 0
    assert message in result.stdout + result.stderr
