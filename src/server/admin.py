"""管理用 Unix ソケット (サーバーとクライアント) と統計の整形。

プロトコルは改行区切りの JSON。要求は {"cmd": ..., ...}、応答は
{"ok": true, "result": ...} か {"ok": false, "error": ..., "errors": [...]}。
CLI の起動を速く保つため、重いモジュールは import しない。
"""

import asyncio
import errno
import fcntl
import json
import logging
import os
import socket
import stat as statmod
from typing import Any, Awaitable, Callable, Optional

from .stats import LATENCY_BUCKETS, merge_snapshots

logger = logging.getLogger(__name__)

MAX_REQUEST_SIZE = 64 * 1024
MAX_RESPONSE_SIZE = 16 * 1024 * 1024
CLIENT_IDLE_TIMEOUT = 5.0
CLIENT_WRITE_TIMEOUT = 5.0
MAX_CLIENTS = 64
_COLLECT_TIMEOUT = 3.0


class AdminError(Exception):
    """要求が失敗した。errors は利用者に見せる詳細。"""

    def __init__(self, message: str, errors: Optional[list[str]] = None):
        super().__init__(message)
        self.errors = errors or []


class AdminSocketBusy(Exception):
    """ソケットのパスが他のサーバーか別のファイルに使われている。"""


# ---------------------------------------------------------------- サーバー側


def _make_parent(directory: str) -> None:
    missing = []
    while directory and not os.path.isdir(directory):
        missing.append(directory)
        directory = os.path.dirname(directory)
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            continue
        os.chmod(path, 0o700)


def _remove_stale(path: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not statmod.S_ISSOCK(st.st_mode):
        raise AdminSocketBusy(f"{path} exists and is not a socket; refusing to remove")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1.0)
        try:
            probe.connect(path)
        except ConnectionRefusedError:
            os.unlink(path)
            return
        except FileNotFoundError:
            return
        except OSError as e:
            raise AdminSocketBusy(f"cannot check admin socket {path}: {e}") from e
    raise AdminSocketBusy(f"another server is already running on {path}")


def bind_admin_socket(path: str) -> socket.socket:
    """0600 の待ち受けソケットを作る。

    使用中なら AdminSocketBusy、ファイルシステムが対応しないなど作れないときは OSError。
    """
    directory = os.path.dirname(os.path.abspath(path))
    _make_parent(directory)
    # 同時に起動した 2 つが互いの新しいソケットを stale 扱いしないようにする
    lock_fd = os.open(directory, os.O_RDONLY)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        except OSError:
            pass
        _remove_stale(path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            # bind した瞬間から 0600 にする
            previous = os.umask(0o177)
            try:
                sock.bind(path)
            except OSError as e:
                if e.errno == errno.EADDRINUSE:
                    raise AdminSocketBusy(f"{path} is already in use") from e
                raise
            finally:
                os.umask(previous)
            os.chmod(path, 0o600)
            sock.listen(64)
            sock.setblocking(False)
        except BaseException:
            sock.close()
            raise
        return sock
    finally:
        os.close(lock_fd)


Handler = Callable[[dict], Awaitable[Any]]


class AdminServer:
    def __init__(self, path: str, handlers: dict[str, Handler]):
        self.path = os.path.abspath(path)
        self._handlers = handlers
        self._sock: Optional[socket.socket] = None
        self._inode: Optional[int] = None
        self._server: Optional[asyncio.Server] = None
        self._clients: set[asyncio.Task] = set()

    def bind(self) -> None:
        self._sock = bind_admin_socket(self.path)
        self._inode = os.lstat(self.path).st_ino

    async def start(self) -> None:
        self._server = await asyncio.start_unix_server(
            self._on_client, sock=self._sock, limit=MAX_REQUEST_SIZE
        )

    async def close(self) -> None:
        # 別のインスタンスが作り直したソケットは消さない
        try:
            if os.lstat(self.path).st_ino == self._inode:
                os.unlink(self.path)
        except OSError:
            pass
        if self._server is not None:
            self._server.close()
        if self._clients:
            _, pending = await asyncio.wait(set(self._clients), timeout=1.0)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    async def _on_client(self, reader, writer) -> None:
        task = asyncio.current_task()
        if len(self._clients) >= MAX_CLIENTS:
            writer.transport.abort()
            return
        self._clients.add(task)
        try:
            while True:
                async with asyncio.timeout(CLIENT_IDLE_TIMEOUT):
                    line = await reader.readline()
                if not line.endswith(b"\n"):
                    break
                reply = await self._dispatch(line)
                writer.write(json.dumps(reply).encode() + b"\n")
                async with asyncio.timeout(CLIENT_WRITE_TIMEOUT):
                    await writer.drain()
        except (TimeoutError, ValueError, ConnectionError):
            # ValueError は行が長すぎる場合
            pass
        finally:
            self._clients.discard(task)
            if writer.transport.get_write_buffer_size():
                writer.transport.abort()
            else:
                writer.close()

    async def _dispatch(self, line: bytes) -> dict:
        try:
            request = json.loads(line)
            command = request["cmd"]
            handler = self._handlers[command]
        except (ValueError, TypeError, KeyError, RecursionError):
            return {"ok": False, "error": "invalid request or unknown command"}
        try:
            return {"ok": True, "result": await handler(request)}
        except AdminError as e:
            return {"ok": False, "error": str(e), "errors": e.errors}
        except Exception as e:
            logger.exception("Admin command %r failed", command)
            return {"ok": False, "error": f"internal error: {e}"}


# -------------------------------------------------------------- クライアント側


def _unwrap(line: bytes) -> Any:
    reply = json.loads(line)
    if not reply.get("ok"):
        raise AdminError(reply.get("error", "request failed"), reply.get("errors"))
    return reply.get("result")


def call(path: str, command: str, timeout: float = 10.0, **params: Any) -> Any:
    """CLI 用の同期クライアント。接続できなければ OSError。"""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(path)
        sock.sendall(json.dumps({"cmd": command, **params}).encode() + b"\n")
        with sock.makefile("rb") as stream:
            line = stream.readline(MAX_RESPONSE_SIZE)
    if not line.endswith(b"\n"):
        raise ConnectionError("connection closed by server")
    return _unwrap(line)


async def async_call(path: str, command: str, **params: Any) -> Any:
    reader, writer = await asyncio.open_unix_connection(path, limit=MAX_RESPONSE_SIZE)
    try:
        writer.write(json.dumps({"cmd": command, **params}).encode() + b"\n")
        await writer.drain()
        line = await reader.readline()
        if not line.endswith(b"\n"):
            raise ConnectionError("connection closed by server")
        return _unwrap(line)
    finally:
        writer.close()


async def collect_stats(ctx) -> dict:
    """全 worker の集計を返す。取れなければこの worker の分だけを同じ形で返す。"""
    if ctx.admin_socket:
        try:
            async with asyncio.timeout(_COLLECT_TIMEOUT):
                return await async_call(ctx.admin_socket, "stats")
        except (OSError, TimeoutError, ValueError, AdminError) as e:
            logger.warning("Could not collect stats from supervisor: %s", e)

    snapshot = ctx.snapshot()
    name = snapshot["server"]
    return {
        "started_at": snapshot["started_at"],
        "generation": 0,
        "workers": [{**snapshot, "state": "running"}],
        "servers": {name: merge_snapshots([snapshot])},
        "total": merge_snapshots([snapshot]),
    }


# ----------------------------------------------------------------- Prometheus


def _escape_label(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(labels: dict) -> str:
    if not labels:
        return ""
    body = ",".join(f'{k}="{_escape_label(v)}"' for k, v in labels.items())
    return "{" + body + "}"


# (メトリクス名, snapshot のキー, ラベル名, 型, 説明)
_LABELED = (
    ("requests_total", "requests", "protocol", "counter", "Requests handled."),
    ("responses_total", "responses", "status", "counter", "Responses by status."),
    ("connections_total", "connections_total", "protocol", "counter",
     "Accepted connections."),
    ("connections_active", "connections_active", "protocol", "gauge",
     "Open connections."),
    ("connections_rejected_total", "connections_rejected", "reason", "counter",
     "Rejected connections."),
    ("cache_responses_total", "cache", "status", "counter",
     "Responses by cache status."),
    ("upstream_requests_total", "upstream_requests", "kind", "counter",
     "Upstream requests."),
    ("upstream_errors_total", "upstream_errors", "kind", "counter",
     "Failed upstream requests."),
)
_CACHE_METRICS = (
    ("hits", "_total", "counter"),
    ("misses", "_total", "counter"),
    ("evictions", "_total", "counter"),
    ("entries", "", "gauge"),
    ("bytes", "", "gauge"),
)


def render_prometheus(stats: dict) -> str:
    lines: list[str] = []
    servers = stats.get("servers", {})

    def family(name: str, kind: str, help_text: str, samples: list) -> None:
        if not samples:
            return
        lines.append(f"# HELP myhttpserver_{name} {help_text}")
        lines.append(f"# TYPE myhttpserver_{name} {kind}")
        for suffix, labels, value in samples:
            lines.append(f"myhttpserver_{name}{suffix}{_labels(labels)} {value}")

    family("start_time_seconds", "gauge", "Server start time (unix time).",
           [("", {}, stats.get("started_at", 0))])
    family("config_generation", "gauge", "Number of the loaded configuration.",
           [("", {}, stats.get("generation", 0))])

    workers: dict[tuple, int] = {}
    for worker in stats.get("workers", []):
        key = (worker.get("server", ""), worker.get("state", ""))
        workers[key] = workers.get(key, 0) + 1
    family("workers", "gauge", "Worker processes by state.",
           [("", {"server": s, "state": st}, n) for (s, st), n in workers.items()])

    for name, key, label, kind, help_text in _LABELED:
        family(name, kind, help_text, [
            ("", {"server": server, label: item}, value)
            for server, data in servers.items()
            for item, value in data.get(key, {}).items()
        ])

    for name, key, help_text in (
        ("sent_bytes_total", "bytes_sent", "Response bytes sent."),
        ("received_bytes_total", "bytes_received", "Request bytes received."),
    ):
        family(name, "counter", help_text, [
            ("", {"server": server}, data.get(key, 0))
            for server, data in servers.items()
        ])

    histogram = []
    for server, data in servers.items():
        counts = data.get("latency_counts")
        if not counts:
            continue
        cumulative = 0
        for upper, count in zip((*LATENCY_BUCKETS, "+Inf"), counts):
            cumulative += count
            histogram.append(("_bucket", {"server": server, "le": upper}, cumulative))
        histogram.append(("_sum", {"server": server}, data.get("latency_sum", 0.0)))
        histogram.append(("_count", {"server": server}, cumulative))
    family("request_duration_seconds", "histogram", "Request processing time.",
           histogram)

    for cache in ("file_cache", "response_cache"):
        for key, suffix, kind in _CACHE_METRICS:
            family(f"{cache}_{key}{suffix}", kind, f"{cache} {key}.", [
                ("", {"server": server}, data[cache][key])
                for server, data in servers.items()
                if key in data.get(cache, {})
            ])

    return "\n".join(lines) + "\n"
