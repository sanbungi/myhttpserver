import asyncio
import gzip
import logging
import re
from dataclasses import dataclass, field
from typing import AsyncIterator, Callable, Dict, List, Optional, Tuple

import zstandard as zstd

from .error_page import (
    get_cached_error_page_body,
    get_error_page_etag_opaque,
    get_error_page_last_modified,
)
from .http_date import http_date_now
from .reason_phrase import get_http_reason_phrase

logger = logging.getLogger(__name__)

# RFC 7230 §3.2.6: ヘッダー値に CR/LF/NUL が含まれるとレスポンス分割になる
_HEADER_UNSAFE_RE = re.compile(r"[\r\n\x00]")
# RFC 9110 §5.6.2 の token。"$" は末尾の LF を見逃すので \Z を使う
_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
# フィールド値に許されない制御文字 (HTAB は許可)
_FIELD_CTL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_HTTP_VERSION_RE = re.compile(r"HTTP/[0-9]+(?:\.[0-9]+)?\Z")
# RFC 3986 §3.2.2 の host と、省略可能な port
_HOST_RE = re.compile(
    r"(?:[A-Za-z0-9._~!$&'()*+,;=%\-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{0,5})?\Z"
)
_NON_ASCII_RE = re.compile(r"[\x80-\xff]")

# 同名ヘッダーが複数あるとき 1 つに決められず、解釈違いを突かれるもの
_SINGLETON_HEADERS = frozenset({"host", "transfer-encoding"})

# これより小さいボディは圧縮しても得をしない
MIN_COMPRESS_SIZE = 128
# このサイズを超える圧縮はイベントループを止めないようスレッドで行う
_COMPRESS_IN_THREAD_SIZE = 256 * 1024
_GZIP_LEVEL_DYNAMIC = 1
_GZIP_LEVEL_CACHED = 6
_ZSTD_LEVEL_DYNAMIC = 3
_ZSTD_LEVEL_CACHED = 9


def _sanitize_header_value(value: str) -> str:
    """ヘッダー値から改行・NUL文字を除去してインジェクションを防止する。"""
    return _HEADER_UNSAFE_RE.sub("", value)


def is_token(value: str) -> bool:
    return _TOKEN_RE.match(value) is not None


def is_valid_host(value: str) -> bool:
    return _HOST_RE.match(value) is not None


def has_forbidden_control_chars(value: str) -> bool:
    return _FIELD_CTL_RE.search(value) is not None


def get_header(headers: dict, name: str, default: str = "") -> str:
    """大文字小文字を区別せずにヘッダーを取得する。"""
    if name in headers:
        return headers[name]
    lowered_name = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered_name:
            return value
    return default


def drop_header(headers: dict, name: str) -> None:
    lowered_name = name.lower()
    for key in [k for k in headers if k.lower() == lowered_name]:
        del headers[key]


@dataclass
class HTTPRequest:
    method: str
    path: str
    version: str
    remote_addr: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    scheme: str = "http"
    remote_port: int = 0
    # router が決定する。同じリクエストで経路探索を繰り返さないために持つ
    route: object = None
    # HTTP/2・HTTP/3 で、同じ接続のリクエストを見分けるための値
    connection: object = None


def compress_body(body: bytes, encoding: str, cached: bool = False) -> bytes:
    """cached=True は結果を使い回す場合で、時間をかけて小さくする。"""
    if encoding == "gzip":
        level = _GZIP_LEVEL_CACHED if cached else _GZIP_LEVEL_DYNAMIC
        return gzip.compress(body, compresslevel=level, mtime=0)
    if encoding == "zstd":
        level = _ZSTD_LEVEL_CACHED if cached else _ZSTD_LEVEL_DYNAMIC
        return zstd.ZstdCompressor(level=level).compress(body)
    raise ValueError(f"unsupported encoding: {encoding}")


async def get_variant(body: bytes, encoding: str, variants: Dict[str, bytes]) -> bytes:
    """使い回す圧縮版を返す。無ければ作って variants に残す。"""
    cached = variants.get(encoding)
    if cached is None:
        if len(body) > _COMPRESS_IN_THREAD_SIZE:
            cached = await asyncio.to_thread(compress_body, body, encoding, cached=True)
        else:
            cached = compress_body(body, encoding, cached=True)
        variants[encoding] = cached
    return cached


LENGTH_UNKNOWN = -1
MAX_HEADER_COUNT = 255


class HTTPResponse:
    def __init__(
        self,
        status: int = 200,
        body: bytes = b"",
        header: Optional[Dict] = None,
        content_type="text/html; charset=utf-8",
    ):
        self.status = status
        self.body = body
        self.headers = {"Content-Type": content_type} | (header or {})
        # body の代わりに逐次送信する本体。圧縮の対象にはしない
        self.stream: Optional[AsyncIterator[bytes]] = None
        self.stream_length: Optional[int] = None
        # HEAD 応答で広告する Content-Length (ボディを取得していない場合)。
        # GET の長さが分からなければ LENGTH_UNKNOWN にして省略する
        self.head_length: Optional[int] = None
        # 圧縮済みボディの共有辞書。所有者はキャッシュエントリ
        self.variants: Optional[Dict[str, bytes]] = None
        self.cache_status = ""
        # 送信を終えたか、送らずに捨てたときに 1 回だけ呼ぶ
        self.on_close: Optional[Callable[[], None]] = None
        self.__compress = ""
        self.__allow_compress = True

    def set_header(self, key: str, value: str):
        self.headers[key] = _sanitize_header_value(value)

    def set_compress(self, compress_type):
        if not self.__allow_compress:
            return
        if compress_type in ("gzip", "zstd"):
            self.__compress = compress_type

    def disable_compression(self):
        self.__allow_compress = False
        self.__compress = ""

    @property
    def compression(self) -> str:
        return self.__compress

    @property
    def compression_allowed(self) -> bool:
        return self.__allow_compress

    def _resolve_reason_phrase(self) -> str:
        reason = get_http_reason_phrase(self.status)
        if reason is None:
            self.status = 500
            reason = get_http_reason_phrase(self.status)
        return reason

    def prepare_default_error_validators(self) -> None:
        reason = self._resolve_reason_phrase()

        # 400-5xxで明示bodyがない場合、共通HTMLとvalidatorを付与する。
        if 400 <= self.status < 600 and not self.body and self.stream is None:
            etag_opaque = get_error_page_etag_opaque(self.status, reason)
            self.headers.setdefault("ETag", f'W/"{etag_opaque}"')
            self.headers.setdefault("Last-Modified", get_error_page_last_modified())

    def _fill_default_error_body(self, reason: str) -> None:
        if (
            400 <= self.status < 600
            and not self.body
            and self.stream is None
            and self.head_length is None
        ):
            self.prepare_default_error_validators()
            self.body = get_cached_error_page_body(self.status, reason)

    def _encoded_body(self) -> bytes:
        body = self.body
        if isinstance(body, str):
            body = body.encode()
        if not self.__compress or not body:
            return body
        cached = self.variants.get(self.__compress) if self.variants is not None else None
        if cached is None:
            cached = compress_body(
                body, self.__compress, cached=self.variants is not None
            )
            if self.variants is not None:
                self.variants[self.__compress] = cached
        self.headers["Content-Encoding"] = self.__compress
        return cached

    def _finish(self, reason: str) -> Tuple[List[Tuple[str, str]], bytes]:
        if self.status == 405:
            self.headers.setdefault("Allow", "GET, HEAD")
        self._fill_default_error_body(reason)

        if self.status < 200 or self.status in (204, 304):
            # RFC 9110 §8.6: 1xx / 204 では Content-Length を送ってはならない。
            # 304 の値は 200 と一致しなければならないため省略する
            body = b""
            drop_header(self.headers, "content-length")
            if self.status == 204:
                drop_header(self.headers, "content-type")
        elif self.stream is not None:
            body = b""
            if self.stream_length is not None:
                self.headers["Content-Length"] = str(self.stream_length)
            else:
                drop_header(self.headers, "content-length")
        else:
            body = self._encoded_body()
            length = len(body) if self.head_length is None else self.head_length
            # Content-Length は圧縮後のボディ長で返す
            if length == LENGTH_UNKNOWN:
                drop_header(self.headers, "content-length")
            else:
                self.headers["Content-Length"] = str(length)

        self.headers["Date"] = http_date_now()

        # 値がリストの場合は同名ヘッダーを複数行に展開する。
        # ヘッダー値の改行をサニタイズしてレスポンス分割攻撃を防止する
        fields: List[Tuple[str, str]] = []
        for key, value in self.headers.items():
            for item in value if isinstance(value, list) else (value,):
                fields.append((key, _sanitize_header_value(str(item))))
        return fields, body

    async def prepare(self) -> Tuple[List[Tuple[str, str]], bytes]:
        """送信するヘッダー一覧とボディを確定する。stream があればボディは空。"""
        reason = self._resolve_reason_phrase()
        if (
            self.__compress
            and len(self.body) > _COMPRESS_IN_THREAD_SIZE
            and (self.variants is None or self.__compress not in self.variants)
        ):
            return await asyncio.to_thread(self._finish, reason)
        return self._finish(reason)

    def head_bytes(self, fields: List[Tuple[str, str]]) -> bytes:
        """HTTP/1.1 のステータス行とヘッダーブロックを組み立てる。"""
        lines = [f"HTTP/1.1 {self.status} {get_http_reason_phrase(self.status)}"]
        lines.extend(f"{key}: {value}" for key, value in fields)
        lines.append("\r\n")
        return "\r\n".join(lines).encode("utf-8", errors="surrogateescape")

    def to_bytes(self) -> bytes:
        fields, body = self._finish(self._resolve_reason_phrase())
        return self.head_bytes(fields) + body

    async def aclose(self) -> None:
        """未消費の stream を閉じる。何度呼んでもよい。"""
        stream, self.stream = self.stream, None
        on_close, self.on_close = self.on_close, None
        try:
            close = getattr(stream, "aclose", None)
            if close is not None:
                await close()
        finally:
            if on_close is not None:
                on_close()


@dataclass
class HttpError(Exception):
    status: int
    message: str = ""


def merge_header(headers: Dict[str, str], names: Dict[str, str], key: str, value: str):
    """重複ヘッダーを RFC 9110 §5.3 に従って結合する。

    names は小文字名から headers 上の実キーへの対応表。
    """
    lowered = key.lower()
    existing = names.get(lowered)
    if existing is None:
        names[lowered] = key
        headers[key] = value
        return
    if lowered in _SINGLETON_HEADERS:
        raise HttpError(400, "DUPLICATE_HEADER")
    if lowered == "content-length":
        if headers[existing] != value:
            raise HttpError(400, "CONFLICTING_CONTENT_LENGTH")
        return
    separator = "; " if lowered == "cookie" else ", "
    headers[existing] = f"{headers[existing]}{separator}{value}"


def escape_non_ascii(target: str) -> str:
    """latin-1 で読んだ request-target の非 ASCII バイトを percent-encode する。"""
    return _NON_ASCII_RE.sub(lambda m: f"%{ord(m.group()):02X}", target)


def parse_request(data: bytes, remote_addr: str) -> Optional[HTTPRequest]:
    """リクエスト行とヘッダーを解析する。

    リクエスト行として成立しない入力は None、構文違反のヘッダーは HttpError(400)。
    前段のプロキシと解釈がずれるとリクエストスマグリングになるため、寛容な補正はしない。
    """
    text = data.decode("latin-1")
    if text.endswith("\r\n\r\n"):
        text = text[:-4]
    lines = text.split("\r\n")

    request_line = lines[0].split(" ")
    if len(request_line) != 3:
        return None
    method, path, version = request_line
    if not method or not path or not _HTTP_VERSION_RE.match(version):
        raise HttpError(400, "MALFORMED_REQUEST_LINE")
    if has_forbidden_control_chars(lines[0]) or "\t" in lines[0]:
        raise HttpError(400, "CONTROL_CHAR_IN_REQUEST_LINE")

    # 同名ヘッダーの結合は二次時間なので、結合する前の行数で制限する
    if len(lines) - 1 > MAX_HEADER_COUNT:
        raise HttpError(400, "TOO_MANY_HEADERS")
    headers: Dict[str, str] = {}
    names: Dict[str, str] = {}
    for line in lines[1:]:
        key, colon, value = line.partition(":")
        # コロン前の空白、行折り返し (obs-fold)、名前なしの行はここで落ちる
        if not colon or not is_token(key):
            raise HttpError(400, "MALFORMED_HEADER")
        value = value.strip(" \t")
        if has_forbidden_control_chars(value):
            raise HttpError(400, "CONTROL_CHAR_IN_HEADER")
        merge_header(headers, names, key, value)

    return HTTPRequest(
        method=method,
        path=escape_non_ascii(path),
        version=version,
        remote_addr=remote_addr,
        headers=headers,
    )
