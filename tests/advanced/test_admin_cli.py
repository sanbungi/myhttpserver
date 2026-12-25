"""管理 CLI・制御ソケット・統計のテスト。"""

import os
import re
import socket
import ssl
import stat
import subprocess

import pytest
import requests
from cryptography import x509

from tests.admin_client import call
from tests.harness import BINARY, free_port, run_server

THREADS = 3


def cli(*args, cwd=None):
    return subprocess.run(
        [BINARY, *args], capture_output=True, text=True, cwd=cwd, timeout=20
    )


def cli_ok(*args):
    result = cli(*args)
    assert result.returncode == 0, result.stderr
    return result.stdout


def get(port, path="/"):
    return requests.get(
        f"http://127.0.0.1:{port}{path}", headers={"Connection": "close"}, timeout=5
    )


# ------------------------------------------------------- Prometheus の厳格パーサ

_NAME = r"[a-zA-Z_:][a-zA-Z0-9_:]*"
_LABEL = r'[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\\\|\\"|\\n)*"'
_SAMPLE = re.compile(rf"^({_NAME})(?:\{{({_LABEL}(?:,{_LABEL})*)\}})? (\S+)$")


def parse_prometheus(text):
    assert text.endswith("\n")
    types, helps, samples = {}, set(), {}
    current = None
    for line in text[:-1].split("\n"):
        if line.startswith("# HELP "):
            name = line.split(" ", 3)[2]
            assert name not in helps, f"duplicate HELP {name}"
            helps.add(name)
        elif line.startswith("# TYPE "):
            _, _, name, kind = line.split(" ")
            assert name in helps and name not in types
            assert kind in ("counter", "gauge", "histogram")
            types[name] = kind
            current = name
        else:
            match = _SAMPLE.match(line)
            assert match, f"bad sample line: {line!r}"
            name, labels, value = match.groups()
            suffixes = ("_bucket", "_sum", "_count")
            family = name
            if types.get(current) == "histogram":
                assert name in [current + s for s in suffixes]
                family = current
            assert family == current, f"{name} outside its family"
            key = (name, tuple(sorted(re.findall(_LABEL, labels or ""))))
            assert key not in samples, f"duplicate series {key}"
            samples[key] = float(value)

    for family in (n for n, kind in types.items() if kind == "histogram"):
        series = {}
        for (name, labels), value in samples.items():
            if name == f"{family}_bucket":
                le = next(x for x in labels if x.startswith("le="))[4:-1]
                rest = tuple(x for x in labels if not x.startswith("le="))
                series.setdefault(rest, []).append((float(le), value))
        for labels, buckets in series.items():
            buckets.sort()
            counts = [count for _, count in buckets]
            assert counts == sorted(counts), "buckets are not cumulative"
            assert buckets[-1][0] == float("inf")
            assert samples[(f"{family}_count", labels)] == counts[-1]
            assert (f"{family}_sum", labels) in samples
    return types, samples


# ------------------------------------------------------------- 起動中サーバー


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    directory = tmp_path_factory.mktemp("admin")
    webroot = directory / "www"
    webroot.mkdir()
    (webroot / "index.html").write_text("hello", encoding="utf-8")
    port = free_port()
    sock = str(directory / "run" / "admin.sock")
    config = f"""
global {{
  worker_processes = {THREADS}
  graceful_timeout = "3s"
  admin {{ socket = "{sock}" }}
  logging {{ log_dir = "{directory}/logs" }}
}}
server "main" {{
  host = "localhost"
  port = {port}
  root = "{webroot}"
  route "/" {{
    type  = "static"
    index = ["index.html"]
  }}
  route "/status" {{
    type = "status"
  }}
}}
"""
    with run_server(config, directory, port) as proc:
        yield {
            "dir": directory,
            "port": port,
            "socket": sock,
            "proc": proc,
            "config": str(directory / "server.hcl"),
            "text": config,
        }


def test_socket_permissions(live):
    st = os.stat(live["socket"])
    assert stat.S_ISSOCK(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.dirname(live["socket"])).st_mode) == 0o700


def test_stats_count_requests(live):
    sock = live["socket"]
    before = call(sock, "stats")["total"].get("requests", {}).get("http/1.1", 0)

    for _ in range(60):
        assert get(live["port"]).status_code == 200

    stats = call(sock, "stats")
    assert stats["total"]["requests"]["http/1.1"] - before == 60
    assert sum(stats["total"]["latency_counts"]) == before + 60
    assert stats["servers"]["main"]["requests"] == stats["total"]["requests"]
    # スレッド数を増やしても、項目は (server, 世代) ごとに 1 つ
    (worker,) = stats["workers"]
    assert worker["server"] == "main"
    assert worker["generation"] == 1
    assert worker["state"] == "running"
    assert worker["pid"] == live["proc"].pid


def test_cli_output_formats(live):
    get(live["port"])
    args = ["--config", live["config"]]

    assert cli_ok("status", *args).count("state=running") == 1

    table = cli_ok("stats", *args)
    for label in ("uptime", "latency", "p99=", "file cache", "upstream errors"):
        assert label in table

    text = cli_ok("stats", "--prometheus", "--socket", live["socket"])
    types, _ = parse_prometheus(text)
    assert types["myhttpserver_requests_total"] == "counter"

    assert "file_cache" in cli_ok("cache", "stats", *args)


def test_status_route_returns_aggregate(live):
    for _ in range(9):
        get(live["port"])

    body = get(live["port"], "/status").json()
    assert len(body["workers"]) == 1
    assert body["total"]["requests"]["http/1.1"] >= 9

    text = get(live["port"], "/status?format=prometheus").text
    parse_prometheus(text)


def test_cache_purge(live):
    for _ in range(12):
        get(live["port"])
    args = ["--socket", live["socket"]]

    removed = int(cli_ok("cache", "purge", "--all", *args).split()[1])
    assert removed >= 1
    assert call(live["socket"], "stats")["total"]["file_cache"]["entries"] == 0

    cli_ok("cache", "purge", "--prefix", "/", "--server", "main", *args)
    unknown = cli("cache", "purge", "--all", "--server", "nope", *args)
    assert unknown.returncode == 1
    assert "unknown server: nope" in unknown.stderr


@pytest.mark.parametrize("selector", [[], ["--all", "--url", "/a"]])
def test_cache_purge_needs_exactly_one_selector(selector):
    assert cli("cache", "purge", *selector).returncode == 2


def test_bad_admin_clients_do_not_block(live):
    path = live["socket"]
    silent = socket.socket(socket.AF_UNIX)
    silent.connect(path)
    silent.sendall(b'{"cmd":')  # 行を完結させない

    def exchange(payload):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(3)
            client.connect(path)
            try:
                client.sendall(payload)
                return client.recv(4096)
            except (BrokenPipeError, ConnectionResetError):
                return b""

    assert b'"ok": false' in exchange(b'{"cmd":"exec"}\n')
    assert b'"ok": false' in exchange(b"[1]\n")
    assert b'"ok": false' in exchange(b"not json\n")
    assert exchange(b"x" * (256 * 1024)) == b""
    assert call(path, "ping", timeout=2) == "pong"
    silent.close()


def test_second_instance_is_refused(live):
    other = live["dir"] / "other.hcl"
    other.write_text(
        live["text"].replace(str(live["port"]), str(free_port())), encoding="utf-8"
    )

    result = cli("--config", str(other))

    assert result.returncode == 1
    assert "already running" in result.stderr + result.stdout
    assert call(live["socket"], "ping") == "pong"


# ----------------------------------------------------------- サーバーなしの操作


def test_stale_socket_is_replaced_but_other_files_are_kept(tmp_path):
    path = tmp_path / "admin.sock"
    port = free_port()
    config = f"""
global {{
  admin {{ socket = "{path}" }}
  logging {{ log_dir = "{tmp_path}/logs" }}
}}
server "main" {{
  port = {port}
  root = "{tmp_path}"
  route "/" {{ type = "static" }}
}}
"""
    with socket.socket(socket.AF_UNIX) as old:
        old.bind(str(path))
    with run_server(config, tmp_path, port):
        assert call(str(path), "ping") == "pong"
    assert not path.exists()

    path.write_text("keep")
    result = cli("--config", str(tmp_path / "server.hcl"), cwd=tmp_path)

    assert result.returncode == 1
    assert "not a socket" in result.stderr + result.stdout
    assert path.read_text() == "keep"


def test_not_running_exits_2(tmp_path):
    result = cli("status", "--socket", str(tmp_path / "no.sock"))

    assert result.returncode == 2, result.stderr
    assert result.stderr.count("\n") == 1
    assert "not running" in result.stderr


def test_init_output_passes_check(tmp_path):
    config = tmp_path / "new.hcl"

    cli_ok("init", str(config))
    cli_ok("check", "--config", str(config))

    config.write_text("# mine\n" + config.read_text(encoding="utf-8"))
    assert cli("init", str(config)).returncode == 1
    assert config.read_text().startswith("# mine")
    cli_ok("init", str(config), "--force")
    assert not config.read_text().startswith("# mine")


def test_check_reports_errors(tmp_path):
    broken = tmp_path / "broken.hcl"
    broken.write_text('server "x" {\n  port = \n', encoding="utf-8")

    result = cli("check", "--config", str(broken))
    assert result.returncode == 1
    assert "error:" in result.stderr
    assert cli("check", "--config", str(tmp_path / "missing.hcl")).returncode == 1


def test_cert(tmp_path):
    out = tmp_path / "certs"
    args = ["cert", "--out", str(out), "--domain", "example.test", "--domain", "::1"]

    cli_ok(*args)

    assert stat.S_IMODE(os.stat(out / "server.key").st_mode) == 0o600
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(out / "server.crt", out / "server.key")
    cert = x509.load_pem_x509_certificate((out / "server.crt").read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["example.test"]
    assert [str(ip) for ip in san.get_values_for_type(x509.IPAddress)] == ["::1"]

    key = (out / "server.key").read_bytes()
    assert cli(*args).returncode == 1
    assert (out / "server.key").read_bytes() == key
    cli_ok(*args, "--force")
    assert (out / "server.key").read_bytes() != key
