import hashlib
import ipaddress
import logging
import threading
from collections.abc import MutableMapping
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# 共有テーブルの行数。衝突しても上限が少し厳しくなるだけ
SHARED_ROWS = 65536
_CELL_MAX = 0xFFFF


def _normalize_ip(ip: str) -> str:
    """IPv4-mapped IPv6 を IPv4 表記にする。デュアルスタックでも ban が効くように。"""
    if ":" not in ip:
        return ip
    try:
        mapped = ipaddress.IPv6Address(ip.partition("%")[0]).ipv4_mapped
    except ValueError:
        return ip
    return str(mapped) if mapped is not None else ip


class InMemoryIPTable:
    """In-memory table for per-IP state (connection limits today, rate/BAN later)."""

    def __init__(
        self,
        max_connections_per_ip: int = 20,
        active_connections: MutableMapping[str, int] | None = None,
        lock: Any | None = None,
        ban_list_file: str | None = None,
        debug_enabled: bool = False,
    ) -> None:
        self.max_connections_per_ip = max(1, int(max_connections_per_ip))
        self._active_connections = (
            active_connections if active_connections is not None else {}
        )
        self._lock = lock if lock is not None else threading.Lock()
        self._debug_enabled = debug_enabled
        self._banned_exact_ips, self._banned_networks = _load_ban_list_file(
            ban_list_file
        )
        if self._banned_exact_ips or self._banned_networks:
            logger.info(
                "Loaded ban list: exact_ips=%d cidrs=%d source=%s",
                len(self._banned_exact_ips),
                len(self._banned_networks),
                ban_list_file,
            )

    def is_banned(self, ip: str) -> bool:
        if not self._banned_exact_ips and not self._banned_networks:
            return False

        ip = _normalize_ip(ip)
        if ip in self._banned_exact_ips:
            self._log_ban_hit(ip)
            return True

        blocked = self._is_banned_by_network_cached(ip)
        if blocked:
            self._log_ban_hit(ip)
        return blocked

    def try_acquire_connection(self, ip: str) -> bool:
        with self._lock:
            current = int(self._active_connections.get(ip, 0))
            if current >= self.max_connections_per_ip:
                self._log(
                    "deny",
                    ip,
                    current,
                )
                return False

            new_count = current + 1
            self._active_connections[ip] = new_count
            self._log("acquire", ip, new_count)
            return True

    def release_connection(self, ip: str) -> None:
        with self._lock:
            current = int(self._active_connections.get(ip, 0))
            if current <= 1:
                self._active_connections.pop(ip, None)
                self._log("release", ip, 0)
                return
            new_count = current - 1
            self._active_connections[ip] = new_count
            self._log("release", ip, new_count)

    def get_active_connections(self, ip: str) -> int:
        with self._lock:
            return int(self._active_connections.get(ip, 0))

    def _log(self, event: str, ip: str, active: int) -> None:
        if not self._debug_enabled:
            return
        logger.info(
            "ip_table event=%s ip=%s active=%d limit=%d",
            event,
            ip,
            active,
            self.max_connections_per_ip,
        )

    def _log_ban_hit(self, ip: str) -> None:
        if not self._debug_enabled:
            return
        logger.info("ip_table event=ban_hit ip=%s", ip)

    @lru_cache(maxsize=8192)
    def _is_banned_by_network_cached(self, ip: str) -> bool:
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            return False

        for network in self._banned_networks:
            if parsed in network:
                return True
        return False


class SharedIPTable(InMemoryIPTable):
    """worker 間で共有する接続数テーブル。

    cells は SHARED_ROWS x columns の uint16。各 worker は自分の列だけを書き、
    読むときは行を合計するのでロックが要らない。死んだ worker の列は
    supervisor が clear_column() で 0 に戻す。
    """

    def __init__(
        self,
        cells: memoryview,
        columns: int,
        column: int,
        key: bytes,
        max_connections_per_ip: int = 20,
        ban_list_file: str | None = None,
        debug_enabled: bool = False,
    ) -> None:
        super().__init__(
            max_connections_per_ip=max_connections_per_ip,
            ban_list_file=ban_list_file,
            debug_enabled=debug_enabled,
        )
        self._cells = cells
        self._columns = columns
        self._column = column
        self._key = key

    def _row_start(self, ip: str) -> int:
        digest = hashlib.blake2b(
            _normalize_ip(ip).encode(), key=self._key, digest_size=2
        ).digest()
        return int.from_bytes(digest, "little") * self._columns

    def try_acquire_connection(self, ip: str) -> bool:
        cells = self._cells
        start = self._row_start(ip)
        index = start + self._column
        own = cells[index]
        if own < _CELL_MAX:
            # 先に加算してから合計する。同時に来ても上限を超えて受け付けない
            cells[index] = own + 1
            total = sum(cells[start : start + self._columns])
            if total <= self.max_connections_per_ip:
                self._log("acquire", ip, total)
                return True
            cells[index] = own
        self._log("deny", ip, self.max_connections_per_ip)
        return False

    def release_connection(self, ip: str) -> None:
        start = self._row_start(ip)
        index = start + self._column
        own = self._cells[index]
        if own:
            self._cells[index] = own - 1
        if self._debug_enabled:
            self._log("release", ip, self.get_active_connections(ip))

    def get_active_connections(self, ip: str) -> int:
        start = self._row_start(ip)
        return sum(self._cells[start : start + self._columns])


def shared_cells(raw_array) -> memoryview:
    """multiprocessing の RawArray("H") を添字・スライスできる形にする。"""
    return memoryview(raw_array).cast("B").cast("H")


def clear_column(cells: memoryview, columns: int, column: int) -> None:
    cells[column::columns] = memoryview(bytes(2 * SHARED_ROWS)).cast("H")


def _load_ban_list_file(
    ban_list_file: str | None,
) -> tuple[set[str], tuple[Any, ...]]:
    if not ban_list_file:
        return set(), tuple()

    path = Path(ban_list_file)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        logger.warning("ban_list_file was not found: %s", path)
        return set(), tuple()
    except OSError as e:
        logger.warning("Failed to read ban_list_file=%s: %s", path, e)
        return set(), tuple()

    banned_exact_ips: set[str] = set()
    banned_networks: list[Any] = []
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        if "-" in line:
            logger.warning(
                "Unsupported ban list entry ignored (range syntax): %s:%d %s",
                path,
                line_no,
                line,
            )
            continue

        try:
            if "/" in line:
                network = ipaddress.ip_network(line, strict=False)
                mapped = getattr(network.network_address, "ipv4_mapped", None)
                if mapped is not None and network.prefixlen >= 96:
                    network = ipaddress.ip_network((mapped, network.prefixlen - 96))
                banned_networks.append(network)
            else:
                banned_exact_ips.add(
                    _normalize_ip(str(ipaddress.ip_address(line)))
                )
        except ValueError:
            logger.warning(
                "Invalid ban list entry ignored: %s:%d %s",
                path,
                line_no,
                line,
            )

    return banned_exact_ips, tuple(banned_networks)
