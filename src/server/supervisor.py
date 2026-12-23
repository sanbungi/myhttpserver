"""master プロセス。worker の起動・監視・reload・停止と、管理コマンドの処理。

worker とは 1 本ずつのソケットペアで改行区切り JSON をやり取りする。
master が死ぬと worker 側で EOF になり、worker も終了する。
"""

import asyncio
import json
import logging
import multiprocessing
import os
import resource
import secrets
import signal
import socket
import sys
import time
from dataclasses import dataclass
from multiprocessing import forkserver
from typing import Any, Optional

from .admin import AdminError, AdminServer, AdminSocketBusy
from .config_loader import ConfigError, check_files, file_warnings, load_config
from .config_model import (
    AppConfig,
    GlobalConfig,
    LoggingConfig,
    RouteConfig,
    ServerConfig,
    parse_duration,
)
from .ip_table import SHARED_ROWS, SharedIPTable, clear_column, shared_cells
from .logging_config import setup_logging
from .stats import merge_snapshots, without_gauges

logger = logging.getLogger(__name__)

READY_TIMEOUT = 30.0
BACKOFF_INITIAL = 0.5
BACKOFF_MAX = 30.0
HEALTHY_SECONDS = 60.0
ASK_TIMEOUT = 1.0
KILL_MARGIN = 5.0
STATS_PUSH_INTERVAL = 5.0
DEFAULT_GRACEFUL_TIMEOUT = 30.0
_MIN_COLUMNS = 64
_MAX_OPEN_FILES = 65536
_CHANNEL_LIMIT = 4 * 1024 * 1024
_IGNORED_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
_PRELOAD = [
    "src.server.supervisor",
    "src.server.core",
    "src.server.context",
    "src.server.autoindex_page",
    "src.server.http2",
    "src.server.http3",
    "src.server.response_cache",
    "uvloop",
]


@dataclass
class ServeOptions:
    config_path: str
    host: str = "127.0.0.1"
    port: Optional[int] = None  # 指定すると静的配信 1 サーバーの互換モード
    webroot: str = "test-assets/html/"
    debug_ip_table: bool = False
    dump_level: int = 0


@dataclass
class WorkerSpec:
    server: ServerConfig
    settings: GlobalConfig
    host: str
    port: int
    cells: Any  # RawArray("H")
    columns: int
    column: int
    hash_key: bytes
    channel: socket.socket
    admin_socket: Optional[str]
    graceful_timeout: float
    debug_ip_table: bool
    dump_level: int


def logging_kwargs(config: LoggingConfig) -> dict:
    return {
        "app_name": config.app_name,
        "log_dir": config.log_dir,
        "log_file": config.error_log_file,
        "access_log_file": config.access_log_file,
        "access_logger_name": config.access_logger_name,
        "access_format": config.access_format,
        "access_datefmt": config.access_datefmt,
        "max_bytes": config.max_bytes,
        "backup_count": config.backup_count,
        "level_name": config.level,
    }


def _graceful_timeout(settings: GlobalConfig) -> float:
    try:
        return parse_duration(settings.graceful_timeout)
    except ValueError:
        logger.warning("Invalid graceful_timeout %r", settings.graceful_timeout)
        return DEFAULT_GRACEFUL_TIMEOUT


def _encode(message: dict) -> bytes:
    return json.dumps(message).encode() + b"\n"


# ------------------------------------------------------------------- worker


def worker_main(spec: WorkerSpec) -> None:
    # 停止の指示は master からだけ受ける
    for signum in _IGNORED_SIGNALS:
        signal.signal(signum, signal.SIG_IGN)
    setup_logging(**logging_kwargs(spec.settings.logging))
    _raise_file_limit()

    import uvloop

    with asyncio.Runner(loop_factory=uvloop.new_event_loop) as runner:
        code = runner.run(_worker(spec))
    sys.exit(code)


def _raise_file_limit() -> None:
    """接続数の上限より先にファイル記述子が尽きないよう、許される最大まで上げる。"""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = _MAX_OPEN_FILES if hard == resource.RLIM_INFINITY else hard
    target = min(target, _MAX_OPEN_FILES)
    if soft == resource.RLIM_INFINITY or soft >= target:
        return
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except (OSError, ValueError) as e:
        logger.warning("Could not raise the open file limit from %s: %s", soft, e)


async def _worker(spec: WorkerSpec) -> int:
    reader, writer = await asyncio.open_connection(
        sock=spec.channel, limit=_CHANNEL_LIMIT
    )
    try:
        from .autoindex_page import prime_autoindex_cache_for_server
        from .context import WorkerContext
        from .core import HTTPServer
        from .worker import setup_dump_logger

        if spec.dump_level:
            setup_dump_logger()
        prime_autoindex_cache_for_server(spec.server)
        ip_table = SharedIPTable(
            shared_cells(spec.cells),
            spec.columns,
            spec.column,
            spec.hash_key,
            max_connections_per_ip=spec.settings.max_connections_per_ip,
            ban_list_file=spec.settings.ban_list_file,
            debug_enabled=spec.debug_ip_table,
        )
        ctx = WorkerContext(
            spec.server, spec.settings, ip_table, spec.dump_level, spec.admin_socket
        )
        server = HTTPServer(ctx, spec.host, spec.port)
        await server.start()
    except Exception as e:
        logger.exception("Worker failed to start")
        writer.write(_encode({"type": "error", "message": f"{type(e).__name__}: {e}"}))
        await writer.drain()
        return 1

    writer.write(_encode({"type": "ready"}))
    start_drain = asyncio.Event()

    async def push_stats() -> None:
        # worker が落ちても、直近までのカウンタは master に残る
        while True:
            await asyncio.sleep(STATS_PUSH_INTERVAL)
            writer.write(_encode({"type": "stats", "stats": ctx.snapshot()}))

    async def drain_when_asked() -> None:
        await start_drain.wait()
        # 受け付け直後でまだリクエストを読んでいない接続を idle 扱いで切らないよう、
        # 先に listen だけ止めて少し待つ
        server.stop_accepting()
        await asyncio.sleep(0.2)
        await server.shutdown(spec.graceful_timeout)

    async def commands() -> None:
        while line := await reader.readline():
            message = json.loads(line)
            command = message.get("cmd")
            if command == "drain":
                start_drain.set()
                continue
            try:
                if command == "stats":
                    reply = {"result": ctx.snapshot()}
                elif command == "purge":
                    reply = {
                        "result": ctx.purge(
                            url=message.get("url"),
                            prefix=message.get("prefix"),
                            everything=bool(message.get("all")),
                        )
                    }
                else:
                    reply = {"error": "unknown command"}
            except Exception as e:
                logger.exception("Command %r failed", command)
                reply = {"error": str(e)}
            writer.write(_encode({"id": message.get("id"), **reply}))

    drain_task = asyncio.create_task(drain_when_asked())
    command_task = asyncio.create_task(commands())
    push_task = asyncio.create_task(push_stats())

    await asyncio.wait({drain_task, command_task}, return_when=asyncio.FIRST_COMPLETED)
    if not drain_task.done():
        # master が居なくなった
        logger.error("Lost connection to supervisor; exiting")
        os._exit(1)
    push_task.cancel()
    command_task.cancel()
    if drain_task.exception() is not None:
        logger.error("Drain failed", exc_info=drain_task.exception())
    writer.write(_encode({"type": "final", "stats": ctx.snapshot()}))
    await writer.drain()
    writer.close()
    return 0


# ------------------------------------------------------------------- master


class Slot:
    """常に 1 つの worker を動かしておく枠。"""

    def __init__(self, server: ServerConfig):
        self.server = server
        self.worker: Optional["Worker"] = None
        self.delay = BACKOFF_INITIAL
        self.restart: Optional[asyncio.Task] = None


class Worker:
    def __init__(self, slot: Slot, process, column: int):
        self.slot = slot
        self.server_name = slot.server.name
        self.process = process
        self.pid = process.pid
        self.column = column
        self.state = "starting"
        self.ready_at: Optional[float] = None
        # True か、起動に失敗した理由の文字列
        self.ready: asyncio.Future = asyncio.get_running_loop().create_future()
        self.exited = asyncio.Event()
        self.last_stats: Optional[dict] = None
        self.pending: dict[int, asyncio.Future] = {}
        self.task: Optional[asyncio.Task] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self._unsent: list[bytes] = []  # チャネルが開くまでの送信

    def attach(self, writer: asyncio.StreamWriter) -> None:
        self.writer = writer
        for data in self._unsent:
            writer.write(data)
        self._unsent.clear()

    def send(self, message: dict) -> None:
        if self.writer is None:
            self._unsent.append(_encode(message))
        elif not self.writer.is_closing():
            self.writer.write(_encode(message))

    def resolve_ready(self, value) -> None:
        if not self.ready.done():
            self.ready.set_result(value)

    def kill(self) -> None:
        if not self.exited.is_set() and self.process.exitcode is None:
            self.process.kill()


def build_servers(app: AppConfig, options: ServeOptions) -> list[tuple]:
    """(ServerConfig, worker 数) のリスト。互換モードなら静的サーバー 1 つ。"""
    if options.port is not None:
        # webroot を使うのは互換モードだけなので、ここでだけ確認する
        webroot = os.path.abspath(options.webroot)
        if not os.path.isdir(webroot):
            raise ConfigError([f"No such directory: {webroot}"])
        server = ServerConfig(
            name="compat",
            host=options.host,
            port=options.port,
            root=webroot,
            routes=[RouteConfig(path="/", type="static", index=["index.html"])],
        )
        return [(server, 1)]

    if not app.servers:
        raise ConfigError(["no server block is defined"])
    total = max(1, app.global_settings.worker_processes)
    base, remainder = divmod(total, len(app.servers))
    # どのサーバーにも最低 1 worker を割り当てる
    return [
        (server, max(1, base + (1 if i < remainder else 0)))
        for i, server in enumerate(app.servers)
    ]


class Supervisor:
    def __init__(self, app: AppConfig, options: ServeOptions):
        self.options = options
        self.settings = app.global_settings
        self.plan = build_servers(app, options)
        self.generation = 1
        self.started_at = time.time()
        self.restarts = 0
        self.slots: list[Slot] = []
        self.workers: set[Worker] = set()
        self.retained: dict[str, dict] = {}
        self.admin: Optional[AdminServer] = None
        self.stopping = False
        self.supervising = False  # True の間は、落ちた worker を再起動する
        self._stop = asyncio.Event()
        self._reloading = False
        self._background: set[asyncio.Task] = set()
        self._next_id = 0

        method = (
            "forkserver"
            if "forkserver" in multiprocessing.get_all_start_methods()
            else "spawn"
        )
        self.mp = multiprocessing.get_context(method)
        if method == "forkserver":
            self.mp.set_forkserver_preload(_PRELOAD)
        total = sum(count for _, count in self.plan)
        self.columns = max(_MIN_COLUMNS, total * 4)
        self.cells = self.mp.RawArray("H", SHARED_ROWS * self.columns)
        self.cell_view = shared_cells(self.cells)
        self.free_columns = list(range(self.columns - 1, -1, -1))
        self.hash_key = secrets.token_bytes(32)

    # ---- 起動と停止

    async def run(self) -> int:
        if not self._bind_admin():
            return 1
        loop = asyncio.get_running_loop()
        self._start_forkserver()
        for signum in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(signum, self._on_stop_signal)
        loop.add_signal_handler(signal.SIGHUP, self._on_hup)
        try:
            if self.admin is not None:
                await self.admin.start()
            return await self._supervise()
        finally:
            await self._shutdown()

    def _bind_admin(self) -> bool:
        config = self.settings.admin
        if not config.enabled:
            return True
        admin = AdminServer(
            config.socket,
            {
                "ping": self._cmd_ping,
                "status": self._cmd_status,
                "stats": self._cmd_stats,
                "purge": self._cmd_purge,
                "reload": self._cmd_reload,
                "stop": self._cmd_stop,
            },
        )
        try:
            admin.bind()
        except (AdminSocketBusy, OSError) as e:
            # 互換モードは設定ファイルなしで複数起動するため、失敗しても配信は続ける
            if isinstance(e, AdminSocketBusy) and self.options.port is None:
                logger.error("Cannot start: %s", e)
                return False
            logger.warning("Admin socket is disabled: %s", e)
            return True
        self.admin = admin
        return True

    def _start_forkserver(self) -> None:
        if self.mp.get_start_method() != "forkserver":
            return
        # forkserver と、そこから fork する worker がプロセスグループ宛ての
        # シグナルで落ちないよう、無視した状態で起動する
        previous = {s: signal.signal(s, signal.SIG_IGN) for s in _IGNORED_SIGNALS}
        try:
            forkserver.ensure_running()
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)

    async def _supervise(self) -> int:
        for server, count in self.plan:
            logger.info(
                "Starting %s workers for %s on port %s", count, server.name, server.port
            )
        self.slots = [Slot(s) for s, count in self.plan for _ in range(count)]
        workers = [self._spawn(slot, self.settings) for slot in self.slots]
        errors = await self._wait_ready(workers)
        if self.stopping:
            return 0
        if len(errors) == len(workers):
            logger.error("No worker could start: %s", "; ".join(sorted(set(errors))))
            return 1
        self.supervising = True
        for slot in self.slots:
            # 起動に失敗した分は、終了時 (または終了済みならここ) で再起動を予約する
            if slot.worker.exited.is_set():
                self._schedule_restart(slot)
        await self._stop.wait()
        return 0

    async def _wait_ready(self, workers: list) -> list[str]:
        """全 worker の準備完了か失敗を待ち、失敗の理由を返す。停止指示でも抜ける。"""
        ready = asyncio.gather(*(asyncio.shield(w.ready) for w in workers))
        stop = asyncio.create_task(self._stop.wait())
        await asyncio.wait(
            {ready, stop}, timeout=READY_TIMEOUT, return_when=asyncio.FIRST_COMPLETED
        )
        stop.cancel()
        ready.cancel()
        errors = []
        for worker in workers:
            if not worker.ready.done():
                worker.resolve_ready("timed out while starting")
                worker.kill()
            if worker.ready.result() is not True:
                errors.append(worker.ready.result())
        return errors

    def _on_stop_signal(self) -> None:
        if self.stopping:
            logger.warning("Second stop signal; killing workers")
            for worker in self.workers:
                worker.kill()
        self._begin_stop()

    def _begin_stop(self) -> None:
        if not self.stopping:
            logger.info("Server shutdown...")
        self.stopping = True
        self.supervising = False
        self._stop.set()

    async def _shutdown(self) -> None:
        self._begin_stop()
        for slot in self.slots:
            if slot.restart is not None:
                slot.restart.cancel()
        timeout = _graceful_timeout(self.settings)
        await asyncio.gather(*(self._drain(w, timeout) for w in list(self.workers)))
        if self.admin is not None:
            await self.admin.close()

    async def _drain(self, worker: Worker, timeout: float) -> None:
        worker.state = "draining"
        worker.send({"cmd": "drain"})
        try:
            async with asyncio.timeout(timeout + KILL_MARGIN):
                await worker.exited.wait()
        except TimeoutError:
            logger.warning("Killing worker pid=%s after drain timeout", worker.pid)
            worker.kill()
            await worker.exited.wait()

    # ---- worker の起動と監視

    def _spawn(self, slot: Slot, settings: GlobalConfig) -> Worker:
        if not self.free_columns:
            raise AdminError("too many worker processes; restart the server")
        column = self.free_columns.pop()
        ours, theirs = socket.socketpair()
        try:
            spec = WorkerSpec(
                server=slot.server,
                settings=settings,
                host=self.options.host,
                port=slot.server.port,
                cells=self.cells,
                columns=self.columns,
                column=column,
                hash_key=self.hash_key,
                channel=theirs,
                admin_socket=self.admin.path if self.admin else None,
                graceful_timeout=_graceful_timeout(settings),
                debug_ip_table=self.options.debug_ip_table,
                dump_level=self.options.dump_level,
            )
            process = self.mp.Process(target=worker_main, args=(spec,))
            process.start()
        except BaseException:
            ours.close()
            self.free_columns.append(column)
            raise
        finally:
            theirs.close()
        worker = Worker(slot, process, column)
        slot.worker = worker
        self.workers.add(worker)
        worker.task = asyncio.create_task(self._watch(worker, ours))
        return worker

    async def _watch(self, worker: Worker, channel: socket.socket) -> None:
        try:
            reader, writer = await asyncio.open_connection(
                sock=channel, limit=_CHANNEL_LIMIT
            )
            worker.attach(writer)
            while line := await reader.readline():
                self._on_message(worker, json.loads(line))
        except (OSError, ValueError) as e:
            logger.warning("Lost channel to worker pid=%s: %s", worker.pid, e)
        finally:
            await self._reap(worker)
            self._on_exit(worker)

    def _on_message(self, worker: Worker, message: dict) -> None:
        kind = message.get("type")
        if kind == "ready":
            worker.ready_at = time.monotonic()
            if worker.state == "starting":
                worker.state = "running"
            worker.resolve_ready(True)
        elif kind == "error":
            worker.resolve_ready(message.get("message", "unknown error"))
        elif kind in ("stats", "final"):
            worker.last_stats = message["stats"]
        else:
            if isinstance(message.get("result"), dict):
                worker.last_stats = message["result"]
            future = worker.pending.pop(message.get("id"), None)
            if future is not None and not future.done():
                future.set_result(message)

    async def _reap(self, worker: Worker) -> None:
        process = worker.process
        for _ in range(200):
            if process.exitcode is not None:
                return
            await asyncio.sleep(0.01)
        process.kill()
        process.join(1)

    def _on_exit(self, worker: Worker) -> None:
        exitcode = worker.process.exitcode
        clear_column(self.cell_view, self.columns, worker.column)
        self.free_columns.append(worker.column)
        if worker.last_stats is not None:
            name = worker.server_name
            previous = [self.retained[name]] if name in self.retained else []
            self.retained[name] = merge_snapshots(
                [*previous, without_gauges(worker.last_stats)]
            )
        worker.resolve_ready(f"worker exited with code {exitcode} while starting")
        for future in worker.pending.values():
            future.cancel()
        if worker.writer is not None:
            worker.writer.close()
        self.workers.discard(worker)
        worker.exited.set()
        if exitcode is not None:
            worker.process.close()

        slot = worker.slot
        if worker.state != "draining":
            logger.error("Worker pid=%s exited with code %s", worker.pid, exitcode)
        if self.supervising and slot in self.slots and slot.worker is worker:
            self._schedule_restart(slot)

    def _schedule_restart(self, slot: Slot) -> None:
        if slot.restart is not None and not slot.restart.done():
            return
        ready_at = slot.worker.ready_at
        if ready_at is not None and time.monotonic() - ready_at >= HEALTHY_SECONDS:
            slot.delay = BACKOFF_INITIAL
        delay, slot.delay = slot.delay, min(slot.delay * 2, BACKOFF_MAX)
        logger.info("Restarting worker for %s in %.1fs", slot.server.name, delay)
        slot.restart = asyncio.create_task(self._restart(slot, delay))

    async def _restart(self, slot: Slot, delay: float) -> None:
        await asyncio.sleep(delay)
        # 次の失敗で再予約できるよう、slot からは先に手放す (参照は自分で保つ)
        self._keep(asyncio.current_task())
        slot.restart = None
        try:
            worker = self._spawn(slot, self.settings)
        except Exception:
            logger.exception("Could not restart worker")
            self._schedule_restart(slot)
            return
        self.restarts += 1
        try:
            async with asyncio.timeout(READY_TIMEOUT):
                await asyncio.shield(worker.ready)
        except TimeoutError:
            worker.kill()

    # ---- worker への問い合わせ

    async def _ask(self, worker: Worker, command: str, **params) -> Optional[dict]:
        """応答が無ければ None。"""
        self._next_id += 1
        request_id = self._next_id
        future = asyncio.get_running_loop().create_future()
        worker.pending[request_id] = future
        worker.send({"id": request_id, "cmd": command, **params})
        done, _ = await asyncio.wait({future}, timeout=ASK_TIMEOUT)
        worker.pending.pop(request_id, None)
        if not done or future.cancelled():
            return None
        return future.result()

    async def aggregate(self) -> dict:
        asked = [w for w in self.workers if w.ready_at is not None]
        replies = await asyncio.gather(*(self._ask(w, "stats") for w in asked))
        silent = {w for w, reply in zip(asked, replies) if reply is None}

        # ここから先は await しない。終了した worker の分は retained に移っている
        workers = []
        by_server = {name: [data] for name, data in self.retained.items()}
        for worker in sorted(self.workers, key=lambda w: (w.server_name, w.pid)):
            entry = dict(worker.last_stats or {})
            entry.update(
                pid=worker.pid,
                server=worker.server_name,
                state="unresponsive" if worker in silent else worker.state,
            )
            workers.append(entry)
            if worker.last_stats is not None:
                by_server.setdefault(worker.server_name, []).append(worker.last_stats)
        servers = {name: merge_snapshots(items) for name, items in by_server.items()}
        return {
            "started_at": self.started_at,
            "generation": self.generation,
            "restarts": self.restarts,
            "workers": workers,
            "servers": servers,
            "total": merge_snapshots(servers.values()),
        }

    # ---- 管理コマンド

    async def _cmd_ping(self, request: dict) -> str:
        return "pong"

    async def _cmd_stats(self, request: dict) -> dict:
        return await self.aggregate()

    async def _cmd_status(self, request: dict) -> dict:
        now = time.monotonic()
        return {
            "pid": os.getpid(),
            "started_at": self.started_at,
            "uptime": time.time() - self.started_at,
            "generation": self.generation,
            "restarts": self.restarts,
            "reloading": self._reloading,
            "config": os.path.abspath(self.options.config_path),
            "servers": {
                server.name: {
                    "port": server.port,
                    "tls": server.tls.enabled,
                    "http3": server.tls.enabled and server.http3.enabled,
                }
                for server, _ in self.plan
            },
            "workers": [
                {
                    "pid": w.pid,
                    "server": w.server_name,
                    "state": w.state,
                    "uptime": now - w.ready_at if w.ready_at else 0.0,
                }
                for w in sorted(self.workers, key=lambda w: (w.server_name, w.pid))
            ],
        }

    async def _cmd_purge(self, request: dict) -> dict:
        url, prefix = request.get("url"), request.get("prefix")
        purge_all = request.get("all") is True
        if sum((url is not None, prefix is not None, purge_all)) != 1:
            raise AdminError("specify exactly one of url, prefix or all")
        if any(v is not None and not isinstance(v, str) for v in (url, prefix)):
            raise AdminError("url and prefix must be strings")
        name = request.get("server")
        if name is not None and name not in [s.name for s, _ in self.plan]:
            raise AdminError(f"unknown server: {name}")
        targets = [
            w
            for w in self.workers
            if w.ready_at is not None and (name is None or w.server_name == name)
        ]
        replies = await asyncio.gather(
            *(
                self._ask(w, "purge", url=url, prefix=prefix, all=purge_all)
                for w in targets
            )
        )
        errors = [r["error"] for r in replies if r and "error" in r]
        if errors:
            raise AdminError("purge failed", sorted(set(errors)))
        return {
            "removed": sum(r["result"] for r in replies if r),
            "workers": sum(1 for r in replies if r),
            "unresponsive": sum(1 for r in replies if r is None),
        }

    async def _cmd_stop(self, request: dict) -> dict:
        # 応答を書き終えてから停止を始める
        asyncio.get_running_loop().call_later(0.05, self._begin_stop)
        return {"pid": os.getpid(), "graceful_timeout": _graceful_timeout(self.settings)}

    async def _cmd_reload(self, request: dict) -> dict:
        return await self.reload()

    # ---- reload

    def _on_hup(self) -> None:
        async def run() -> None:
            try:
                await self.reload()
            except AdminError as e:
                logger.error("Reload failed: %s %s", e, "; ".join(e.errors))
            except Exception:
                logger.exception("Reload failed")

        self._keep(asyncio.create_task(run()))

    def _keep(self, task: asyncio.Task) -> None:
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    async def reload(self) -> dict:
        if self._reloading:
            raise AdminError("a reload is already in progress")
        if self.stopping or not self.supervising:
            raise AdminError("server is starting or stopping")
        self._reloading = True
        try:
            return await self._reload()
        finally:
            self._reloading = False

    def _load(self) -> tuple[AppConfig, list]:
        try:
            app = load_config(self.options.config_path)
            errors = check_files(app)
            if errors:
                raise ConfigError(errors)
            return app, build_servers(app, self.options)
        except ConfigError as e:
            raise AdminError("invalid configuration", e.errors) from e
        except Exception as e:
            raise AdminError(
                "invalid configuration", [f"{type(e).__name__}: {e}"]
            ) from e

    async def _reload(self) -> dict:
        app, plan = await asyncio.to_thread(self._load)
        settings = app.global_settings
        if sum(count for _, count in plan) > len(self.free_columns):
            raise AdminError(
                "not enough free worker slots; wait for old workers to exit or restart"
            )
        warnings = file_warnings(app)
        if settings.admin != self.settings.admin:
            warnings.append("global.admin changes take effect after a restart")

        slots = [Slot(s) for s, count in plan for _ in range(count)]
        try:
            workers = [self._spawn(slot, settings) for slot in slots]
            errors = await self._wait_ready(workers)
        except BaseException:
            await self._discard(slots)
            raise
        if not errors and any(w.exited.is_set() for w in workers):
            errors = ["new worker exited right after starting"]
        if errors or self.stopping:
            await self._discard(slots)
            raise AdminError(
                "new workers failed to start; keeping the old configuration",
                sorted(set(errors)),
            )

        old_workers = [w for w in self.workers if w not in workers]
        for slot in self.slots:
            if slot.restart is not None:
                slot.restart.cancel()
        self.slots, self.plan, self.settings = slots, plan, settings
        self.generation += 1
        timeout = _graceful_timeout(settings)
        for worker in old_workers:
            if worker.state != "draining":
                self._keep(asyncio.create_task(self._drain(worker, timeout)))
        logger.info("Reloaded configuration (generation %d)", self.generation)
        return {"generation": self.generation, "warnings": warnings}

    async def _discard(self, slots: list) -> None:
        workers = [s.worker for s in slots if s.worker is not None]
        for worker in workers:
            worker.state = "draining"
            worker.kill()
        await asyncio.gather(*(w.exited.wait() for w in workers))


def serve(options: ServeOptions) -> int:
    try:
        app = load_config(options.config_path)
        setup_logging(**logging_kwargs(app.global_settings.logging))
        for warning in file_warnings(app):
            logger.warning(warning)
        supervisor = Supervisor(app, options)
    except ConfigError as e:
        for error in e.errors:
            print(f"config error: {error}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"cannot load {options.config_path}: {e}", file=sys.stderr)
        return 1
    try:
        return asyncio.run(supervisor.run())
    finally:
        logger.info("Server stopped.")
