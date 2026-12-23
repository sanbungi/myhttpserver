"""管理 CLI・制御ソケット・統計のテスト。"""

import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import time

import pytest
import requests

from src.server.admin import (
    AdminSocketBusy,
    bind_admin_socket,
    call,
    render_prometheus,
)
from src.server.cli import main
from src.server.stats import LATENCY_BUCKETS, latency_quantile
from tests.harness import PROJECT_ROOT, free_port, run_server

WORKERS = 3


def wait_until(predicate, timeout=10.0, message="condition"):
    deadline = time.monotonic() + timeout
    while True:
        result = predicate()
        if result:
            return result
        assert time.monotonic() < deadline, f"timed out waiting for {message}"
        time.sleep(0.05)


def running_workers(sock):
    workers = call(sock, "status")["workers"]
    return [w for w in workers if w["state"] == "running"]


def get(port, path="/"):
    # 接続を毎回作り直して、複数の worker に散らす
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


def test_render_prometheus_escapes_labels():
    name = 'a"b\\c\nd'
    data = {
        "requests": {"h2": 3},
        "latency_counts": [1] * (len(LATENCY_BUCKETS) + 1),
        "latency_sum": 1.5,
        "file_cache": {"hits": 2, "entries": 1},
    }
    stats = {"started_at": 1.0, "generation": 1, "workers": [], "servers": {name: data}}

    text = render_prometheus(stats)

    types, samples = parse_prometheus(text)
    assert 'server="a\\"b\\\\c\\nd"' in text
    assert types["myhttpserver_request_duration_seconds"] == "histogram"
    assert types["myhttpserver_file_cache_entries"] == "gauge"
    assert types["myhttpserver_file_cache_hits_total"] == "counter"


def test_latency_quantile():
    counts = [0] * (len(LATENCY_BUCKETS) + 1)
    assert latency_quantile(counts, 0.5) is None
    counts[1] = 10  # (0.001, 0.005]
    assert latency_quantile(counts, 0.5) == pytest.approx(0.003)
    counts[-1] = 990
    assert latency_quantile(counts, 0.99) == float("inf")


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
  worker_processes = {WORKERS}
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
        wait_until(lambda: len(running_workers(sock)) == WORKERS, message="workers")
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


def test_stats_count_requests_across_workers(live):
    sock = live["socket"]
    before = call(sock, "stats")["total"].get("requests", {}).get("http/1.1", 0)

    for _ in range(60):
        assert get(live["port"]).status_code == 200

    stats = call(sock, "stats")
    assert stats["total"]["requests"]["http/1.1"] - before == 60
    assert sum(stats["total"]["latency_counts"]) == before + 60
    assert stats["servers"]["main"]["requests"] == stats["total"]["requests"]
    per_worker = [sum(w.get("requests", {}).values()) for w in stats["workers"]]
    assert sum(per_worker) == before + 60
    assert sum(1 for count in per_worker if count) >= 2
    assert {w["state"] for w in stats["workers"]} == {"running"}


def test_cli_output_formats(live, capsys):
    get(live["port"])
    args = ["--config", live["config"]]

    assert main(["status", *args]) == 0
    assert capsys.readouterr().out.count("state=running") == WORKERS

    assert main(["stats", *args]) == 0
    table = capsys.readouterr().out
    for label in ("uptime", "latency", "p99=", "file cache", "upstream errors"):
        assert label in table

    assert main(["stats", "--prometheus", "--socket", live["socket"]]) == 0
    types, _ = parse_prometheus(capsys.readouterr().out)
    assert types["myhttpserver_requests_total"] == "counter"

    assert main(["cache", "stats", *args]) == 0
    assert "file_cache" in capsys.readouterr().out


def test_status_route_returns_aggregate(live):
    for _ in range(9):
        get(live["port"])

    body = get(live["port"], "/status").json()
    assert len(body["workers"]) == WORKERS
    assert body["total"]["requests"]["http/1.1"] >= 9

    text = get(live["port"], "/status?format=prometheus").text
    parse_prometheus(text)


def test_cache_purge(live, capsys):
    for _ in range(12):
        get(live["port"])
    args = ["--socket", live["socket"]]

    assert main(["cache", "purge", "--all", *args]) == 0
    removed = int(capsys.readouterr().out.split()[1])
    assert removed >= 1
    assert call(live["socket"], "stats")["total"]["file_cache"]["entries"] == 0

    assert main(["cache", "purge", "--prefix", "/", "--server", "main", *args]) == 0
    with pytest.raises(SystemExit) as error:
        main(["cache", "purge", "--all", "--server", "nope", *args])
    assert error.value.code == 1


@pytest.mark.parametrize("selector", [[], ["--all", "--url", "/a"]])
def test_cache_purge_needs_exactly_one_selector(selector):
    with pytest.raises(SystemExit) as error:
        main(["cache", "purge", *selector])
    assert error.value.code == 2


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

    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "src" / "main.py"), "--config", str(other)],
        capture_output=True,
        text=True,
        timeout=20,
    )

    assert result.returncode != 0
    assert "already running" in result.stderr + result.stdout
    assert call(live["socket"], "ping") == "pong"


# ----------------------------------------------------------- サーバーなしの操作


def test_stale_socket_is_replaced_but_other_files_are_kept(tmp_path):
    stale = str(tmp_path / "stale.sock")
    with socket.socket(socket.AF_UNIX) as old:
        old.bind(stale)
    bind_admin_socket(stale).close()

    regular = tmp_path / "file.sock"
    regular.write_text("keep")
    with pytest.raises(AdminSocketBusy):
        bind_admin_socket(str(regular))
    assert regular.read_text() == "keep"


def test_not_running_exits_2_without_heavy_imports(tmp_path):
    code = (
        "import sys\n"
        "from src.server.cli import main\n"
        f"rc = main(['status', '--socket', {str(tmp_path / 'no.sock')!r}])\n"
        "heavy = {'httpx', 'aioquic', 'uvloop', 'h2'} & set(sys.modules)\n"
        "assert not heavy, heavy\n"
        "sys.exit(rc)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
        timeout=30,
    )
    assert result.returncode == 2, result.stderr
    assert result.stderr.count("\n") == 1
    assert "not running" in result.stderr


def test_init_output_passes_check(tmp_path, capsys):
    config = tmp_path / "new.hcl"

    assert main(["init", str(config)]) == 0
    assert main(["check", "--config", str(config)]) == 0

    config.write_text("# mine\n" + config.read_text(encoding="utf-8"))
    assert main(["init", str(config)]) == 1
    assert config.read_text().startswith("# mine")
    assert main(["init", str(config), "--force"]) == 0
    assert not config.read_text().startswith("# mine")


def test_check_reports_errors(tmp_path, capsys):
    broken = tmp_path / "broken.hcl"
    broken.write_text('server "x" {\n  port = \n', encoding="utf-8")

    assert main(["check", "--config", str(broken)]) == 1
    assert "error:" in capsys.readouterr().err
    assert main(["check", "--config", str(tmp_path / "missing.hcl")]) == 1


def test_cert(tmp_path, capsys):
    out = tmp_path / "certs"
    args = ["cert", "--out", str(out), "--domain", "example.test", "--domain", "::1"]

    assert main(args) == 0

    assert stat.S_IMODE(os.stat(out / "server.key").st_mode) == 0o600
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(out / "server.crt", out / "server.key")
    from cryptography import x509

    cert = x509.load_pem_x509_certificate((out / "server.crt").read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["example.test"]
    assert [str(ip) for ip in san.get_values_for_type(x509.IPAddress)] == ["::1"]

    key = (out / "server.key").read_bytes()
    assert main(args) == 1
    assert (out / "server.key").read_bytes() == key
    assert main([*args, "--force"]) == 0
    assert (out / "server.key").read_bytes() != key
