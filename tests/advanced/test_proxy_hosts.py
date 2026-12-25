"""proxy_host / redirect_host / access_list の簡易定義。"""

import socket
import ssl
import subprocess

import pytest

from tests.advanced.test_load_balancing import HANDSHAKE, Member, read_head
from tests.advanced.test_nginx_config import BASIC, _Origin, ask, origin  # noqa: F401
from tests.harness import BINARY, free_port, make_self_signed_cert, run_server


@pytest.fixture(scope="module")
def hosts(tmp_path_factory, origin):  # noqa: F811
    directory = tmp_path_factory.mktemp("hosts")
    make_self_signed_cert(directory)
    (directory / "users").write_text("alice:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n")
    members = [Member("one"), Member("two")]
    port, secure = free_port(), free_port()
    config = f"""
global {{ admin {{ socket = "{directory}/admin.sock" }} }}

access_list "staff" {{
  allow      = ["10.0.0.0/8"]
  users_file = "{directory}/users"
  satisfy    = "any"
}}

proxy_host "app" {{
  domains        = ["app.test", "*.app.test"]
  port           = {port}
  forward        = "http://127.0.0.1:{origin}"
  block_exploits = true
  headers {{ set = {{ "X-Edge" = "1" }} }}

  location "/api" {{ forward = "http://127.0.0.1:{origin}/v1" }}
  location "/pool" {{
    forward = ["http://127.0.0.1:{members[0].port}", "http://127.0.0.1:{members[1].port}"]
  }}
  location "/admin" {{
    forward     = "http://127.0.0.1:{origin}"
    access_list = "staff"
  }}
}}

proxy_host "secure" {{
  domains    = ["localhost"]
  port       = {port}
  https_port = {secure}
  forward    = "http://127.0.0.1:{members[0].port}"
  hsts       = true
  tls {{
    cert = "{directory}/server.crt"
    key  = "{directory}/server.key"
  }}
}}

redirect_host "old" {{
  domains = ["old.test"]
  port    = {port}
  to      = "https://new.test"
}}
"""
    with run_server(config, directory, port):
        yield port, secure, directory, members
    for member in members:
        member.stop()


def test_forwards_by_host(hosts):
    port = hosts[0]
    status, response, body = ask(port, "/a%20b?c", {"Host": "app.test"})
    assert (status, response.getheader("X-Edge")) == (200, "1")
    assert '"path": "/a%20b?c"' in body
    assert '"host": "app.test"' in body and '"x-real-ip": "127.0.0.1"' in body
    assert ask(port, "/", {"Host": "deep.app.test"})[0] == 200


def test_locations(hosts):
    port = hosts[0]
    assert '"path": "/v1/x"' in ask(port, "/api/x", {"Host": "app.test"})[2]
    seen = {ask(port, "/pool", {"Host": "app.test"})[2] for _ in range(4)}
    assert seen == {"one", "two"}


def test_generated_pools_do_not_mix(tmp_path, hosts):
    one, two = (f"http://127.0.0.1:{member.port}" for member in hosts[3])
    port = free_port()
    config = f"""
global {{ admin {{ socket = "{tmp_path}/admin.sock" }} }}
upstream "a-b" {{ servers = ["127.0.0.1:1"] }}
proxy_host "a" {{
  domains = ["a.test"]
  port    = {port}
  forward = "{one}"
  location "/b" {{ forward = ["{one}", "{one}"] }}
}}
proxy_host "a-b" {{
  domains = ["ab.test"]
  port    = {port}
  forward = ["{two}", "{two}"]
}}
proxy_host "localhost" {{
  domains = ["group.test"]
  port    = {port}
  forward = ["{one}", "{one}"]
}}
upstream "127.0.0.1" {{ servers = ["127.0.0.1:1"] }}
proxy_host "real" {{
  domains = ["real.test"]
  port    = {port}
  forward = "{two.replace("127.0.0.1", "localhost")}"
}}
"""
    with run_server(config, tmp_path, port):
        assert ask(port, "/b", {"Host": "a.test"})[2] == "one"
        assert ask(port, "/", {"Host": "ab.test"})[2] == "two"
        # 組と同じ名前でも、ポートを書いたものは実在のホスト
        assert ask(port, "/", {"Host": "group.test"})[2] == "one"
        assert ask(port, "/", {"Host": "real.test"})[2] == "two"


def test_access_list(hosts):
    port = hosts[0]
    assert ask(port, "/admin", {"Host": "app.test"})[0] == 401
    assert ask(port, "/admin", {"Host": "app.test"} | BASIC)[0] == 200


@pytest.mark.parametrize(
    "query, status",
    [
        ("q=1+union+all+select+concat(1)", 403),
        ("x=%3Cscript%3Ealert(1)%3C/script%3E", 403),
        ("file=../../etc/passwd", 403),
        ("q=union+jack&sort=asc", 200),
        ("next=/home", 200),
    ],
)
def test_exploits_in_the_query_are_blocked(hosts, query, status):
    assert ask(hosts[0], f"/?{query}", {"Host": "app.test"})[0] == status


def test_https_and_the_redirect_to_it(hosts):
    port, secure, directory, _ = hosts
    status, response, _ = ask(port, "/x?y", {"Host": "localhost"})
    assert status == 308
    assert response.getheader("Location") == f"https://localhost:{secure}/x?y"
    context = ssl.create_default_context(cafile=str(directory / "server.crt"))
    with (
        socket.create_connection(("127.0.0.1", secure), timeout=5) as raw,
        context.wrap_socket(raw, server_hostname="localhost") as stream,
    ):
        stream.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        answer = b"".join(iter(lambda: stream.recv(4096), b""))
    assert b"strict-transport-security: max-age=31536000\r\n" in answer.lower()
    assert answer.endswith(b"one")
    # WebSocket は既定で通す
    with (
        socket.create_connection(("127.0.0.1", secure), timeout=5) as raw,
        context.wrap_socket(raw, server_hostname="localhost") as stream,
    ):
        stream.sendall(HANDSHAKE.replace(b"Host: x", b"Host: localhost"))
        assert read_head(stream).startswith(b"HTTP/1.1 101 ")


def test_redirect_host(hosts):
    status, response, _ = ask(hosts[0], "/a?b=c", {"Host": "old.test"})
    assert (status, response.getheader("Location")) == (301, "https://new.test/a?b=c")


@pytest.mark.parametrize(
    "body, message",
    [
        ('domains = ["a.test"]', "forward"),
        ('domains = ["a.test"]\nforward = "http://x"\nhsts = true', "without a tls block"),
        ('domains = ["a.test"]\nforward = "nowhere"', 'no upstream is named "nowhere"'),
        ('domains = ["a.test"]\nforward = "http://x"\naccess_list = "y"', "no access_list"),
        ('domains = ["a.test"]\nforward = ["http://x", "https://y"]', "cannot be mixed"),
        ('domains = ["bad host"]\nforward = "http://x"', "invalid server name"),
    ],
)
def test_mistakes_are_reported(tmp_path, body, message):
    (tmp_path / "a.hcl").write_text(f'proxy_host "a" {{\n{body}\n}}\n')
    result = subprocess.run(
        [BINARY, "check", "--config", "a.hcl"], cwd=tmp_path, capture_output=True, text=True
    )
    assert result.returncode != 0
    assert message in result.stdout + result.stderr
