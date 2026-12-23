"""worker 単位の統計。イベントループ上でだけ更新するためロックは持たない。"""

import os
import time
from typing import Any, Dict, Iterable

# 処理時間ヒストグラムの上限 (秒)
LATENCY_BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
CACHE_STATUSES = ("HIT", "MISS", "STALE", "REVALIDATED", "EXPIRED", "BYPASS")
PROTOCOLS = ("http/1.0", "http/1.1", "h2", "h3")


class WorkerStats:
    def __init__(self, server_name: str = "") -> None:
        self.server_name = server_name
        self.started_at = time.time()
        self.connections_total: Dict[str, int] = {}
        self.connections_active: Dict[str, int] = {}
        self.connections_rejected: Dict[str, int] = {}
        self.requests: Dict[str, int] = {}
        self.responses: Dict[str, int] = {}
        self.bytes_sent = 0
        self.bytes_received = 0
        self.latency_counts = [0] * (len(LATENCY_BUCKETS) + 1)
        self.latency_sum = 0.0
        self.cache: Dict[str, int] = {}
        self.upstream_requests: Dict[str, int] = {}
        self.upstream_errors: Dict[str, int] = {}

    @staticmethod
    def _inc(counter: Dict[str, int], key: str, amount: int = 1) -> None:
        counter[key] = counter.get(key, 0) + amount

    def connection_opened(self, protocol: str) -> None:
        self._inc(self.connections_total, protocol)
        self._inc(self.connections_active, protocol)

    def connection_closed(self, protocol: str) -> None:
        self._inc(self.connections_active, protocol, -1)

    def connection_rejected(self, reason: str) -> None:
        self._inc(self.connections_rejected, reason)

    def request_finished(
        self,
        protocol: str,
        status: int,
        bytes_sent: int,
        bytes_received: int,
        duration: float,
        cache_status: str = "",
    ) -> None:
        self._inc(self.requests, protocol)
        self._inc(self.responses, str(status))
        self.bytes_sent += bytes_sent
        self.bytes_received += bytes_received
        self.latency_sum += duration
        index = 0
        for upper in LATENCY_BUCKETS:
            if duration <= upper:
                break
            index += 1
        self.latency_counts[index] += 1
        if cache_status:
            self._inc(self.cache, cache_status)

    def upstream_finished(self, kind: str, ok: bool) -> None:
        """kind は "proxy" か "fastcgi"。"""
        self._inc(self.upstream_requests, kind)
        if not ok:
            self._inc(self.upstream_errors, kind)

    def snapshot(self) -> Dict[str, Any]:
        """JSON にできる辞書。merge_snapshots() で worker をまたいで合算できる。"""
        return {
            "pid": os.getpid(),
            "server": self.server_name,
            "started_at": self.started_at,
            "connections_total": dict(self.connections_total),
            "connections_active": dict(self.connections_active),
            "connections_rejected": dict(self.connections_rejected),
            "requests": dict(self.requests),
            "responses": dict(self.responses),
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "latency_counts": list(self.latency_counts),
            "latency_sum": self.latency_sum,
            "cache": dict(self.cache),
            "upstream_requests": dict(self.upstream_requests),
            "upstream_errors": dict(self.upstream_errors),
        }


_IDENTITY_KEYS = frozenset({"pid", "server", "started_at"})


def _merge_value(left: Any, right: Any) -> Any:
    if isinstance(left, dict):
        merged = dict(left)
        for key, value in right.items():
            merged[key] = _merge_value(merged[key], value) if key in merged else value
        return merged
    if isinstance(left, list):
        return [a + b for a, b in zip(left, right)]
    return left + right


def merge_snapshots(snapshots: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """数値を合算する。pid などの識別子は落とす。"""
    merged: Dict[str, Any] = {}
    for snapshot in snapshots:
        counters = {k: v for k, v in snapshot.items() if k not in _IDENTITY_KEYS}
        merged = _merge_value(merged, counters) if merged else counters
    return merged


_GAUGE_KEYS = ("entries", "bytes")


def without_gauges(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """終了した worker から引き継ぐカウンタだけを残す。"""
    kept = {k: v for k, v in snapshot.items() if k != "connections_active"}
    for name in ("file_cache", "response_cache"):
        if name in kept:
            kept[name] = {
                k: v for k, v in kept[name].items() if k not in _GAUGE_KEYS
            }
    return kept


def latency_quantile(counts: list, quantile: float) -> "float | None":
    """ヒストグラムから分位点 (秒) を線形補間で推定する。

    データが無ければ None、最後の上限を超える区間なら inf。
    """
    total = sum(counts)
    if not total:
        return None
    rank = quantile * total
    seen = 0
    lower = 0.0
    for upper, count in zip(LATENCY_BUCKETS, counts):
        if count and seen + count >= rank:
            return lower + (upper - lower) * (rank - seen) / count
        seen += count
        lower = upper
    return float("inf")
