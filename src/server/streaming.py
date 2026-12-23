"""origin 応答のバッファリングとストリーミングの切り替え。"""

import zlib
from typing import AsyncIterator, Awaitable, Callable, Optional

_DECOMPRESS_CHUNK = 256 * 1024


class BodyStream:
    """先読みした chunk を先頭に付けて残りを流し、終了時に必ず後始末するイテレータ。

    async generator と違い、一度も反復されずに閉じられても on_close が呼ばれる。
    """

    def __init__(
        self,
        source: AsyncIterator[bytes],
        on_close: Callable[[], Awaitable[None]],
        prefix: bytes = b"",
    ):
        self._source = source
        self._on_close: Optional[Callable[[], Awaitable[None]]] = on_close
        self._prefix = prefix

    def __aiter__(self):
        return self

    async def __anext__(self) -> bytes:
        if self._prefix:
            prefix, self._prefix = self._prefix, b""
            return prefix
        if self._on_close is None:
            raise StopAsyncIteration
        try:
            return await anext(self._source)
        except BaseException:
            await self.aclose()
            raise

    async def aclose(self) -> None:
        on_close, self._on_close = self._on_close, None
        self._prefix = b""
        if on_close is not None:
            await on_close()


async def decompress(
    source: AsyncIterator[bytes], encoding: str
) -> AsyncIterator[bytes]:
    """gzip / deflate を展開する。壊れたデータは zlib.error。

    小さなデータが巨大に展開されても、一度に作る量を抑えて受け手の速度に合わせる。
    """
    decoder = None
    members = 0
    head = b""
    async for data in source:
        while data:
            if decoder is None:
                if members and (encoding != "gzip" or data[0] != 0x1F):
                    return  # 終端より後ろの余り。gzip だけは次のメンバーが続きうる
                data = head + data
                if encoding == "deflate" and len(data) < 2:
                    head = data  # 形式は先頭 2 バイトで見分ける
                    break
                head = b""
                decoder = zlib.decompressobj(_window_bits(encoding, data))
            chunk = decoder.decompress(data, _DECOMPRESS_CHUNK)
            data = decoder.unconsumed_tail
            if chunk:
                yield chunk
            if not data and len(chunk) == _DECOMPRESS_CHUNK:
                # 入力は使い切ったが、展開済みのデータが内部に残っている
                while not decoder.eof and (
                    chunk := decoder.decompress(b"", _DECOMPRESS_CHUNK)
                ):
                    yield chunk
            if decoder.eof:
                data = decoder.unused_data
                decoder = None
                members += 1
    if decoder is not None or head:
        raise zlib.error("compressed data ended before the end marker")


def _window_bits(encoding: str, data: bytes) -> int:
    if encoding == "gzip":
        return zlib.MAX_WBITS | 16
    # "deflate" は zlib 形式だが、ヘッダーの無い生の deflate を返す実装もある
    has_header = data[0] & 0x0F == 8 and int.from_bytes(data[:2], "big") % 31 == 0
    return zlib.MAX_WBITS if has_header else -zlib.MAX_WBITS


async def buffer_or_stream(
    source: AsyncIterator[bytes],
    limit: int,
    on_close: Callable[[], Awaitable[None]],
) -> tuple[Optional[bytes], Optional[BodyStream]]:
    """limit バイトまで読み切れたら (body, None)、超えたら (None, stream) を返す。

    読み切った場合とエラーの場合は on_close をここで呼ぶ。
    """
    chunks: list[bytes] = []
    total = 0
    try:
        async for chunk in source:
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                return None, BodyStream(source, on_close, b"".join(chunks))
    except BaseException:
        await on_close()
        raise
    await on_close()
    return b"".join(chunks), None
