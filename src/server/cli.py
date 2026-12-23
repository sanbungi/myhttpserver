"""コマンドライン。サブコマンドが無ければ serve。

管理コマンドをすぐ起動できるよう、サーバー本体は serve のときだけ import する。
"""

import argparse
import datetime
import ipaddress
import json
import os
import sys
import time
from pathlib import Path

DEFAULT_CONFIG = "test-assets/config/example.hcl"
COMMANDS = ("serve", "check", "status", "stats", "cache", "reload", "stop", "init", "cert")
_DUMP_LEVEL = {"line": 1, "headers": 2, "full": 3}

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_UNAVAILABLE = 2


class Unavailable(Exception):
    """サーバーに接続できない。"""


def _add_serve_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--webroot", default="test-assets/html/",
                        help="Web root for --port mode (default: %(default)s)")
    parser.add_argument("--config", default=DEFAULT_CONFIG,
                        help="Configuration file (default: %(default)s)")
    parser.add_argument("--port", type=int, help="Serve --webroot on this HTTP port")
    parser.add_argument("--http-port", type=int, help="Alias for --port")
    parser.add_argument("--enable-https", action="store_true", help="(unused)")
    parser.add_argument("--https-port", type=int, default=443, help="(unused)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Bind host (default: %(default)s)")
    parser.add_argument("--debug-ip-table", action="store_true",
                        help="Log IP table acquire/release/deny")
    parser.add_argument("--dump-requests", choices=list(_DUMP_LEVEL),
                        help="Dump requests: line, headers or full")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="myhttpserver",
        description="My HTTP Server. Without a command, starts the server.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    _add_serve_options(commands.add_parser("serve", help="Start the server"))

    check = commands.add_parser("check", help="Validate a configuration file")
    check.add_argument("--config", default=DEFAULT_CONFIG)

    def admin_parser(parent, name: str, help_text: str):
        sub = parent.add_parser(name, help=help_text)
        sub.add_argument("--socket", help="Admin socket path")
        sub.add_argument("--config", help="Read the admin socket path from this file")
        return sub

    admin_parser(commands, "status", "Show the server and worker state")
    stats = admin_parser(commands, "stats", "Show statistics")
    form = stats.add_mutually_exclusive_group()
    form.add_argument("--json", action="store_true")
    form.add_argument("--prometheus", action="store_true")
    stats.add_argument("--watch", type=float, metavar="SECONDS")

    cache = commands.add_parser("cache", help="Inspect or purge caches")
    actions = cache.add_subparsers(dest="action", required=True)
    purge = admin_parser(actions, "purge", "Remove cached entries")
    selector = purge.add_mutually_exclusive_group(required=True)
    selector.add_argument("--url")
    selector.add_argument("--prefix")
    selector.add_argument("--all", action="store_true")
    purge.add_argument("--server", help="Only workers of this server")
    admin_parser(actions, "stats", "Show cache statistics")

    admin_parser(commands, "reload", "Reload the configuration")
    admin_parser(commands, "stop", "Stop the server gracefully")

    init = commands.add_parser("init", help="Write a starter configuration")
    init.add_argument("path", nargs="?", default="myhttpserver.hcl")
    init.add_argument("--force", action="store_true", help="Overwrite")

    cert = commands.add_parser("cert", help="Create a self-signed certificate")
    cert.add_argument("--domain", action="append",
                      help="Host name or IP address (repeatable)")
    cert.add_argument("--out", default=".", metavar="DIR")
    cert.add_argument("--force", action="store_true", help="Overwrite")
    return parser


def parse_args(argv: list[str]) -> argparse.Namespace:
    if argv and (argv[0] in COMMANDS or argv[0] in ("-h", "--help")):
        return _build_parser().parse_args(argv)
    # サブコマンドなしの起動は従来の引数のまま受け付ける
    parser = argparse.ArgumentParser(prog="myhttpserver", description="My HTTP Server")
    _add_serve_options(parser)
    args = parser.parse_args(argv)
    args.command = "serve"
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    handler = {
        "serve": _serve,
        "check": _check,
        "status": _status,
        "stats": _stats,
        "cache": _cache,
        "reload": _reload,
        "stop": _stop,
        "init": _init,
        "cert": _cert,
    }[args.command]
    try:
        return handler(args)
    except Unavailable as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    except KeyboardInterrupt:
        return 130


def _serve(args) -> int:
    from .supervisor import ServeOptions, serve

    return serve(
        ServeOptions(
            config_path=args.config,
            host=args.host,
            port=args.http_port if args.http_port is not None else args.port,
            webroot=args.webroot,
            debug_ip_table=args.debug_ip_table,
            dump_level=_DUMP_LEVEL.get(args.dump_requests, 0),
        )
    )


def _check(args) -> int:
    from .config_loader import ConfigError, check_files, file_warnings, load_config

    warnings = []
    try:
        config = load_config(args.config)
        errors = check_files(config)
        warnings = file_warnings(config)
    except ConfigError as e:
        errors = e.errors
    except Exception as e:
        errors = [f"{type(e).__name__}: {e}"]
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR
    print(f"OK: {args.config} ({len(config.servers)} server(s))")
    return EXIT_OK


# ------------------------------------------------------------ 管理コマンド


def _socket_path(args) -> str:
    if args.socket:
        return args.socket
    path = args.config or (DEFAULT_CONFIG if os.path.exists(DEFAULT_CONFIG) else None)
    if path is None:
        from .config_model import AdminConfig

        return AdminConfig.socket
    from .config_loader import load_config

    try:
        admin = load_config(path).global_settings.admin
    except Exception as e:
        reason = " ".join(str(e).split())
        raise Unavailable(f"cannot read {path} (use --socket): {reason}") from e
    if not admin.enabled:
        raise Unavailable(f"the admin socket is disabled in {path}")
    return admin.socket


def _request(path: str, command: str, timeout: float = 10.0, **params):
    """接続できなければ Unavailable、サーバーが拒否したら exit 1。"""
    from .admin import AdminError, call

    try:
        return call(path, command, timeout=timeout, **params)
    except AdminError as e:
        print(f"error: {e}", file=sys.stderr)
        for detail in e.errors:
            print(f"  {detail}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None
    except (FileNotFoundError, ConnectionRefusedError):
        raise Unavailable(f"server is not running (socket: {path})") from None
    except (OSError, ValueError) as e:
        raise Unavailable(f"cannot talk to the server on {path}: {e}") from None


def _status(args) -> int:
    status = _request(_socket_path(args), "status")
    print(f"pid         {status['pid']}")
    print(f"uptime      {_duration(status['uptime'])}")
    print(f"config      {status['config']} (generation {status['generation']})")
    print(f"restarts    {status['restarts']}")
    for name, server in status["servers"].items():
        features = [k for k in ("tls", "http3") if server[k]]
        print(f"server      {name} port={server['port']} {' '.join(features)}".rstrip())
    for worker in status["workers"]:
        print(
            f"worker      pid={worker['pid']} server={worker['server']} "
            f"state={worker['state']} uptime={_duration(worker['uptime'])}"
        )
    return EXIT_OK


def _duration(seconds: float) -> str:
    return str(datetime.timedelta(seconds=int(seconds)))


def _size(value: float) -> str:
    if value < 1024:
        return f"{value:.0f} B"
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        value /= 1024
        if value < 1024 or unit == "TiB":
            break
    return f"{value:.1f} {unit}"


def _latency(value: float | None) -> str:
    from .stats import LATENCY_BUCKETS

    if value is None:
        return "-"
    if value == float("inf"):
        return f">{LATENCY_BUCKETS[-1]:g}s"
    return f"{value * 1000:.1f}ms"


def _ratio(hits: int, total: int) -> str:
    return f"{100 * hits / total:.1f}% ({hits}/{total})" if total else "-"


def _counts(counter: dict) -> str:
    return "  ".join(f"{k}={v}" for k, v in sorted(counter.items()) if v) or "-"


def format_stats(stats: dict) -> str:
    from .stats import latency_quantile

    total = stats.get("total", {})
    uptime = max(time.time() - stats["started_at"], 0.001)
    requests = sum(total.get("requests", {}).values())
    states: dict[str, int] = {}
    for worker in stats["workers"]:
        states[worker["state"]] = states.get(worker["state"], 0) + 1
    classes: dict[str, int] = {}
    for status, count in total.get("responses", {}).items():
        key = f"{status[0]}xx"
        classes[key] = classes.get(key, 0) + count
    counts = total.get("latency_counts", [])
    percentiles = "  ".join(
        f"p{p}={_latency(latency_quantile(counts, p / 100))}" for p in (50, 95, 99)
    )
    cache = total.get("cache", {})
    served = sum(cache.get(k, 0) for k in ("HIT", "STALE", "REVALIDATED"))
    looked_up = sum(v for k, v in cache.items() if k != "BYPASS")
    files = total.get("file_cache", {})
    rows = [
        ("uptime", _duration(uptime)),
        ("workers", f"{len(stats['workers'])} ({_counts(states)})"),
        ("requests", f"{requests} ({requests / uptime:.2f}/s)"),
        ("protocols", _counts(total.get("requests", {}))),
        ("status", _counts(classes)),
        ("latency", percentiles),
        ("bytes", f"sent {_size(total.get('bytes_sent', 0))}, "
                  f"received {_size(total.get('bytes_received', 0))}"),
        ("response cache", _ratio(served, looked_up)),
        ("file cache", _ratio(files.get("hits", 0),
                              files.get("hits", 0) + files.get("misses", 0))),
        ("connections", f"active {sum(total.get('connections_active', {}).values())}, "
                        f"rejected {_counts(total.get('connections_rejected', {}))}"),
        ("upstream errors", _counts(total.get("upstream_errors", {}))),
    ]
    return "\n".join(f"{name:<16}{value}" for name, value in rows)


def _stats(args) -> int:
    path = _socket_path(args)
    while True:
        stats = _request(path, "stats")
        if args.json:
            output = json.dumps(stats, indent=2)
        elif args.prometheus:
            from .admin import render_prometheus

            output = render_prometheus(stats).rstrip("\n")
        else:
            output = format_stats(stats)
        if args.watch is None:
            print(output)
            return EXIT_OK
        if sys.stdout.isatty():
            print("\x1b[H\x1b[2J", end="")
        print(output, end="\n\n", flush=True)
        time.sleep(max(args.watch, 0.1))


def _cache(args) -> int:
    path = _socket_path(args)
    if args.action == "purge":
        result = _request(
            path, "purge", url=args.url, prefix=args.prefix, all=args.all,
            server=args.server,
        )
        print(f"removed {result['removed']} entries from {result['workers']} worker(s)")
        if result["unresponsive"]:
            print(f"warning: {result['unresponsive']} worker(s) did not respond",
                  file=sys.stderr)
            return EXIT_ERROR
        return EXIT_OK

    stats = _request(path, "stats")
    for name, data in [*stats["servers"].items(), ("total", stats["total"])]:
        print(name)
        for key in ("response_cache", "file_cache"):
            cache = data.get(key)
            if cache is None:
                print(f"  {key:<16}-")
                continue
            hits, misses = cache.get("hits", 0), cache.get("misses", 0)
            print(
                f"  {key:<16}entries={cache.get('entries', 0)} "
                f"size={_size(cache.get('bytes', 0))} "
                f"hit={_ratio(hits, hits + misses)} "
                f"evictions={cache.get('evictions', 0)}"
            )
        print(f"  {'statuses':<16}{_counts(data.get('cache', {}))}")
    return EXIT_OK


def _reload(args) -> int:
    result = _request(_socket_path(args), "reload", timeout=90.0)
    for warning in result["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    print(f"reloaded (generation {result['generation']})")
    return EXIT_OK


def _stop(args) -> int:
    from .admin import call

    path = _socket_path(args)
    result = _request(path, "stop")
    deadline = time.monotonic() + result["graceful_timeout"] + 15
    while time.monotonic() < deadline:
        # master は worker がすべて終了してからソケットを消す
        try:
            call(path, "ping", timeout=2.0)
        except (FileNotFoundError, ConnectionRefusedError):
            print("stopped")
            return EXIT_OK
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    print("error: server did not stop in time", file=sys.stderr)
    return EXIT_ERROR


# ------------------------------------------------------------- init / cert

_TEMPLATE = """\
# myhttpserver configuration (HCL).
#   myhttpserver check --config this-file
#   myhttpserver serve --config this-file --host 0.0.0.0

global {
  worker_processes       = 2
  max_connections        = 1024  # per worker
  max_connections_per_ip = 20
  timeout_keepalive      = "65s"
  graceful_timeout       = "30s"
  compression_methods    = ["zstd", "gzip"]

  # Control socket used by status / stats / reload / stop / cache.
  # A relative path is resolved against the current directory.
  admin {
    socket = "run/myhttpserver.sock"
  }

  logging {
    level   = "info"
    log_dir = "logs"
  }
}

server "main" {
  host = "localhost"
  port = 8080
  root = @ROOT@

  # Create a self-signed certificate with `myhttpserver cert --out certs`.
  # tls {
  #   enabled = true
  #   cert    = "certs/server.crt"
  #   key     = "certs/server.key"
  # }

  # HTTP/3 (requires tls).
  # http3 {
  #   enabled = true
  # }

  route "/" {
    type    = "static"
    index   = ["index.html"]
    methods = ["GET", "HEAD", "OPTIONS"]
  }

  # Aggregated statistics. Keep it restricted.
  # route "/status" {
  #   type = "status"
  #   security {
  #     ip_allow = ["127.0.0.1/32"]
  #     deny_all = true
  #   }
  # }

  # route "/api" {
  #   type = "proxy"
  #   backend {
  #     upstream = "http://127.0.0.1:9000"
  #     timeout  = "30s"
  #   }
  #   cache {
  #     enabled     = true
  #     default_ttl = "10s"
  #   }
  # }
}
"""


def _init(args) -> int:
    path = Path(args.path)
    if path.exists() and not args.force:
        print(f"error: {path} already exists (use --force to overwrite)",
              file=sys.stderr)
        return EXIT_ERROR
    webroot = path.resolve().parent / "public"
    # HCL の "${" と "%{" はテンプレート構文なのでエスケープする
    quoted = json.dumps(str(webroot)).replace("${", "$${").replace("%{", "%%{")
    try:
        webroot.mkdir(parents=True, exist_ok=True)
        index = webroot / "index.html"
        if not index.exists():
            index.write_text(
                "<!doctype html>\n<title>myhttpserver</title>\n<p>It works.</p>\n",
                encoding="utf-8",
            )
        path.write_text(_TEMPLATE.replace("@ROOT@", quoted), encoding="utf-8")
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(f"wrote {path} (web root: {webroot})")
    return EXIT_OK


def _cert(args) -> int:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    domains = args.domain or ["localhost", "127.0.0.1", "::1"]
    names = []
    try:
        for domain in domains:
            try:
                names.append(x509.IPAddress(ipaddress.ip_address(domain)))
            except ValueError:
                if not domain:
                    raise ValueError("empty domain") from None
                names.append(x509.DNSName(domain))
    except ValueError as e:
        print(f"error: invalid --domain: {e}", file=sys.stderr)
        return EXIT_ERROR

    out = Path(args.out)
    cert_path, key_path = out / "server.crt", out / "server.key"
    existing = [p for p in (cert_path, key_path) if os.path.lexists(p)]
    if existing and not args.force:
        print(f"error: {existing[0]} already exists (use --force to overwrite)",
              file=sys.stderr)
        return EXIT_ERROR

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, domains[0][:64])]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    try:
        out.mkdir(parents=True, exist_ok=True)
        for path in existing:
            os.unlink(path)
        # 作った時点から 0600。O_EXCL で、すり替えられた symlink には書かない
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fp:
            fp.write(key_pem)
        with open(cert_path, "xb") as fp:
            fp.write(cert.public_bytes(serialization.Encoding.PEM))
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(f"wrote {cert_path} and {key_path} for {', '.join(domains)}")
    return EXIT_OK
