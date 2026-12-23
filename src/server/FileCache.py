"""静的ファイルのメモリキャッシュ。

本体と圧縮済みバリアントを合計サイズ上限つきの LRU で持つ。revalidate 秒ごとに stat し、
更新時刻・サイズ・inode が変わっていれば読み直す。
"""

import asyncio
import os
import stat as statmod
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from email.utils import formatdate
from typing import Dict, Optional, Tuple

# これ以下のファイルは、スレッドへ渡すよりその場で読む方が速い
_INLINE_READ_SIZE = 64 * 1024


@dataclass
class CachedFile:
    path: str
    size: int
    mtime: float
    signature: Tuple[int, int, int]
    last_modified: str
    etag: str  # 引用符とエンコーディング接尾辞なし
    body: Optional[bytes]  # max_file_size を超える場合は None (都度ディスクから流す)
    checked_at: float = 0.0
    variants: Dict[str, bytes] = field(default_factory=dict)
    charged: int = 0  # LRU が計上済みのバイト数


def _signature(st: os.stat_result) -> Tuple[int, int, int]:
    return st.st_mtime_ns, st.st_size, st.st_ino


def _read_file(path: str) -> Tuple[os.stat_result, bytes]:
    # stat と内容が食い違わないよう、開いたファイルに対して fstat する
    with open(path, "rb") as fp:
        return os.fstat(fp.fileno()), fp.read()


class FileCache:
    def __init__(
        self,
        max_size: int = 256 * 1024 * 1024,
        max_file_size: int = 8 * 1024 * 1024,
        revalidate: float = 1.0,
    ):
        self.max_size = max_size
        self.max_file_size = min(max_file_size, max_size)
        self.revalidate = revalidate
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self._entries: "OrderedDict[str, CachedFile]" = OrderedDict()
        self._used = 0

    async def get(self, path: str) -> Optional[CachedFile]:
        """通常ファイルなら CachedFile、存在しない・通常ファイルでないなら None。"""
        now = time.monotonic()
        entry = self._entries.get(path)
        if entry is not None:
            if now - entry.checked_at < self.revalidate:
                self.hits += 1
                self._touch(entry)
                return entry
            st = self._stat(path)
            if st is None:
                self._remove(path)
                return None
            if _signature(st) == entry.signature:
                entry.checked_at = now
                self.hits += 1
                self._touch(entry)
                return entry
            self._remove(path)
        else:
            st = self._stat(path)

        if st is None or not statmod.S_ISREG(st.st_mode):
            return None

        self.misses += 1
        body: Optional[bytes] = None
        if st.st_size <= self.max_file_size:
            if st.st_size <= _INLINE_READ_SIZE:
                st, body = _read_file(path)
            else:
                st, body = await asyncio.to_thread(_read_file, path)
        entry = CachedFile(
            path=path,
            size=st.st_size if body is None else len(body),
            mtime=st.st_mtime,
            signature=_signature(st),
            last_modified=formatdate(st.st_mtime, usegmt=True),
            etag=f"{st.st_mtime_ns:x}-{st.st_size:x}",
            body=body,
            checked_at=now,
        )
        self._remove(path)
        self._entries[path] = entry
        self._touch(entry)
        return entry

    @staticmethod
    def _stat(path: str) -> Optional[os.stat_result]:
        try:
            return os.stat(path)
        except PermissionError:
            raise
        except (OSError, ValueError):
            # 不在のほか ENAMETOOLONG、ENOTDIR、NUL を含むパス
            return None

    def _touch(self, entry: CachedFile) -> None:
        """最近使った印を付け、前回以降に増えたバリアントも含めて計上し直す。"""
        self._entries.move_to_end(entry.path)
        size = 512 + len(entry.body or b"") + sum(map(len, entry.variants.values()))
        self._used += size - entry.charged
        entry.charged = size
        while self._used > self.max_size and len(self._entries) > 1:
            self._remove(next(iter(self._entries)))
            self.evictions += 1

    def _remove(self, path: str) -> None:
        entry = self._entries.pop(path, None)
        if entry is not None:
            self._used -= entry.charged
            entry.charged = 0

    def stats(self) -> Dict[str, int]:
        return {
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "entries": len(self._entries),
            "bytes": self._used,
        }

    def clear(self) -> int:
        count = len(self._entries)
        self._entries.clear()
        self._used = 0
        return count
