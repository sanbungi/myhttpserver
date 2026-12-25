"""接続の受け入れ判断 (IP ごとの上限、server の上限、ban list) のテスト。

送信元に 127.0.0.2 などを使うと、複数の IP からの接続を試せる。
"""

import socket
import subprocess
from contextlib import contextmanager

import pytest

from tests.admin_client import call, wait_until
from tests.harness import BINARY, free_port, run_server

PER_IP_LIMIT = 20


def config_text(directory, ports, global_extra):
    servers = "".join(
        f"""
server "{name}" {{
  port = {port}
  route "/" {{
    type = "raw"
    respond {{
      status = 200
      body   = "ok"
    }}
  }}
}}
"""
        for name, port in ports.items()
    )
    return f"""
global {{
  worker_processes = 4
  {global_extra}
  admin {{ socket = "{directory}/admin.sock" }}
  logging {{ log_dir = "{directory}/logs" }}
}}
{servers}
"""


@contextmanager
def server(directory, global_extra, *args, names=("main",)):
    ports = {name: free_port() for name in names}
    text = config_text(directory, ports, global_extra)
    with run_server(text, directory, ports[names[0]], *args):
        yield ports, str(directory / "admin.sock")


def request(sock):
    """要求を 1 つ送り、ステータス行を返す。接続は閉じない。"""
    sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data.split(b"\r\n")[0]


class Clients:
    """開いたままの接続をまとめて持ち、最後に閉じる。"""

    def __enter__(self):
        self.sockets = []
        return self

    def __exit__(self, *exc):
        for sock in self.sockets:
            sock.close()

    def open(self, port, ip="127.0.0.1"):
        """(接続, ステータス行) を返す。"""
        sock = socket.create_connection(
            ("127.0.0.1", port), timeout=3, source_address=(ip, 0)
        )
        self.sockets.append(sock)
        return sock, request(sock)

    def status(self, port, ip="127.0.0.1"):
        return self.open(port, ip)[1]

    def eventually_accepted(self, port, ip="127.0.0.1"):
        """閉じた接続の枠が空くまで繰り返す。"""

        def attempt():
            sock, line = self.open(port, ip)
            if b" 200 " in line:
                return sock
            sock.close()

        return wait_until(attempt, 5, "a free slot")


def rejected(sock, name="main"):
    return call(sock, "stats")["servers"][name]["connections_rejected"]


def test_limit_per_ip(tmp_path):
    extra = f"max_connections_per_ip = {PER_IP_LIMIT}"
    with server(tmp_path, extra, names=("main", "other")) as (ports, admin):
        port = ports["main"]
        with Clients() as clients:
            held = [clients.open(port, "127.0.0.2") for _ in range(PER_IP_LIMIT)]
            assert all(b" 200 " in line for _, line in held)

            assert b" 429 " in clients.status(port, "127.0.0.2")
            # 上限は IP ごとで、すべての server を合わせて数える
            assert b" 200 " in clients.status(port, "127.0.0.3")
            assert b" 429 " in clients.status(ports["other"], "127.0.0.2")
            assert rejected(admin)["ip_limit"] == 1

            # 設定を読み直しても、開いている接続の分は数えたまま
            call(admin, "reload")
            wait_until(
                lambda: (
                    {w["generation"] for w in call(admin, "status")["workers"]} == {2}
                ),
                message="old generation",
            )
            clients.eventually_accepted(port, "127.0.0.2")
            # reload で閉じた分がすべて空くので、上限まで開き直せる
            for _ in range(PER_IP_LIMIT - 1):
                assert b" 200 " in clients.status(port, "127.0.0.2")
            last, _ = held[0]
            last.close()
            assert b" 429 " in clients.status(port, "127.0.0.2")


def test_released_slot_is_reused(tmp_path):
    with server(tmp_path, "max_connections_per_ip = 2") as (ports, _):
        with Clients() as clients:
            first = clients.eventually_accepted(ports["main"], "127.0.0.2")
            assert b" 200 " in clients.status(ports["main"], "127.0.0.2")
            assert b" 429 " in clients.status(ports["main"], "127.0.0.2")

            first.close()

            clients.eventually_accepted(ports["main"], "127.0.0.2")


def test_server_max_connections(tmp_path):
    # 数値は文字列でも書ける
    extra = 'max_connections = "3"'
    with server(tmp_path, extra, names=("main", "other")) as (ports, admin):
        port = ports["main"]
        with Clients() as clients:
            # harness の接続確認の枠が空くのを待ちながら、上限まで開く
            held = [
                clients.eventually_accepted(port, f"127.0.0.{n}") for n in (2, 3, 4)
            ]
            before = rejected(admin).get("server_limit", 0)

            assert b" 429 " in clients.status(port, "127.0.0.5")
            assert rejected(admin)["server_limit"] == before + 1
            # 上限は server ごと
            assert b" 200 " in clients.status(ports["other"], "127.0.0.5")

            held[0].close()
            clients.eventually_accepted(port, "127.0.0.5")


def test_max_connections_must_be_positive(tmp_path):
    path = tmp_path / "server.hcl"
    path.write_text(config_text(tmp_path, {"main": 1}, "max_connections = 0"))

    result = subprocess.run(
        [BINARY, "check", "--config", str(path)],
        capture_output=True,
        text=True,
        timeout=20,
    )

    assert result.returncode == 1
    assert "global > max_connections" in result.stderr


def test_debug_ip_table_logs_events(tmp_path):
    extra = "max_connections_per_ip = 1"
    with server(tmp_path, extra, "--debug-ip-table") as (ports, _):
        with Clients() as clients:
            first = clients.eventually_accepted(ports["main"], "127.0.0.2")
            assert b" 429 " in clients.status(ports["main"], "127.0.0.2")
            first.close()

            def logged():
                log = (tmp_path / "server.out").read_text(errors="replace")
                return all(
                    f"event={event} ip=127.0.0.2" in log
                    for event in ("acquire", "deny", "release")
                )

            wait_until(logged, 5, "ip_table log lines")


BAN_LIST = """\
# single ip
127.0.0.2

# cidr
127.0.1.0/24
# IPv4-mapped IPv6 の表記
::ffff:127.0.0.5
# unsupported range syntax
127.0.0.10-127.0.0.20
"""


# "::" で待ち受けると、IPv4 の接続元は IPv4-mapped IPv6 で届く
@pytest.fixture(scope="module", params=["127.0.0.1", "::"], ids=["ipv4", "mapped"])
def banning(request, tmp_path_factory):
    directory = tmp_path_factory.mktemp("ban")
    ban = directory / "ban-list.txt"
    ban.write_text(BAN_LIST, encoding="utf-8")
    # global の中の global ブロックでも指定できる
    extra = f'global {{ ban_list_file = "{ban}" }}'
    with server(directory, extra, "--host", request.param) as (ports, admin):
        yield ports["main"], admin


@pytest.mark.parametrize("ip", ["127.0.0.2", "127.0.1.99", "127.0.0.5"])
def test_banned_address(banning, ip):
    port, admin = banning
    before = rejected(admin).get("banned", 0)

    with Clients() as clients:
        assert b" 403 " in clients.status(port, ip)

    assert rejected(admin)["banned"] == before + 1


@pytest.mark.parametrize("ip", ["127.0.0.3", "127.0.2.1", "127.0.0.15"])
def test_allowed_address(banning, ip):
    port, _ = banning

    with Clients() as clients:
        assert b" 200 " in clients.status(port, ip)
