"""UpstreamGate と展開処理の単体テスト。"""

import asyncio
import gzip
import zlib

import pytest

from src.server.protocol import HttpError
from src.server.streaming import decompress
from src.server.upstream_gate import UpstreamGate


def idle(gate: UpstreamGate) -> bool:
    return not gate._connections._entries and not gate._ips._entries


def test_one_connection_cannot_take_every_slot():
    async def main():
        gate = UpstreamGate(32)
        held = [await gate.acquire("1.1.1.1", "c1") for _ in range(8)]
        blocked = asyncio.create_task(gate.acquire("1.1.1.1", "c1"))
        await asyncio.sleep(0)
        assert not blocked.done()
        # 同じ IP の別の接続も、別の IP も待たされない
        async with asyncio.timeout(1):
            held.append(await gate.acquire("1.1.1.1", "c2"))
            held.append(await gate.acquire("2.2.2.2", "c3"))
            held.pop(0)()
            held.append(await blocked)
        for release in held:
            release()
            release()  # 2 回呼んでも二重に返さない
        assert idle(gate)

    asyncio.run(main())


def test_one_ip_is_limited_across_connections():
    async def main():
        gate = UpstreamGate(32)
        held = [await gate.acquire("1.1.1.1", None) for _ in range(16)]
        blocked = asyncio.create_task(gate.acquire("1.1.1.1", None))
        await asyncio.sleep(0)
        assert not blocked.done()
        blocked.cancel()
        await asyncio.gather(blocked, return_exceptions=True)
        for release in held:
            release()
        assert idle(gate)

    asyncio.run(main())


def test_timeout_is_503_and_returns_the_connection_slot():
    async def main():
        gate = UpstreamGate(1)
        gate.WAIT_SECONDS = 0.05
        release = await gate.acquire("1.1.1.1", None)
        with pytest.raises(HttpError) as error:
            await gate.acquire("1.1.1.1", "c1")
        assert error.value.status == 503
        release()
        assert idle(gate)
        (await gate.acquire("1.1.1.1", "c1"))()

    asyncio.run(main())


def raw_deflate(data: bytes) -> bytes:
    encoder = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return encoder.compress(data) + encoder.flush()


DATA = b"".join(b"%d," % n for n in range(200_000))


@pytest.mark.parametrize("size", [1, 7, 4096, 10**9])
@pytest.mark.parametrize(
    "encoding, compressed",
    [
        ("gzip", gzip.compress(DATA)),
        ("gzip", gzip.compress(DATA[:1000]) + gzip.compress(DATA[1000:])),
        ("gzip", gzip.compress(DATA) + b"\0" * 20),
        ("deflate", zlib.compress(DATA)),
        ("deflate", raw_deflate(DATA)),
    ],
    ids=["gzip", "members", "padding", "zlib", "raw"],
)
def test_decompress_any_chunking(encoding, compressed, size):
    assert collect(compressed, encoding, size) == DATA


@pytest.mark.parametrize("broken", [gzip.compress(DATA)[:-9], b"not gzip"])
def test_decompress_rejects_broken_data(broken):
    with pytest.raises(zlib.error):
        collect(broken, "gzip", 4096)


def test_decompress_bomb_is_produced_in_small_chunks():
    bomb = gzip.compress(bytes(50 * 1024 * 1024))

    async def main():
        async for chunk in decompress(pieces(bomb, 10**9), "gzip"):
            assert len(chunk) <= 256 * 1024

    asyncio.run(main())


async def pieces(data: bytes, size: int):
    for start in range(0, len(data), size):
        yield data[start : start + size]


def collect(data: bytes, encoding: str, size: int) -> bytes:
    async def main():
        return b"".join([c async for c in decompress(pieces(data, size), encoding)])

    return asyncio.run(main())
