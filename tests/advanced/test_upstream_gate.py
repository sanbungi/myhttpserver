"""upstream の同時実行枠と、upstream の圧縮の展開。"""

import gzip
import threading
import time
import zlib

import pytest

from tests.advanced.test_request_parsing import (
    Origin,
    Reader,
    connect,
    fetch,
    reply,
    started_server,
)

# 接続単位の上限と枠の返却は src/gate.rs、細切れの入力と展開爆弾は
# src/upstream.rs の単体テストが見る。
MAX_PER_IP = 64


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    origin = Origin()
    route = f"""
  route "/" {{
    type = "proxy"
    backend {{
      upstream = "http://127.0.0.1:{origin.port}"
      timeout = "60s"
    }}
  }}
"""
    with started_server(tmp_path_factory.mktemp("gate"), route) as port:
        yield port, origin
    origin.close()


def test_one_ip_is_limited_and_waiting_times_out_with_503(env):
    port, origin = env
    release = threading.Event()

    def hold(conn, _recorded):
        release.wait(40)
        conn.sendall(reply())

    origin.handlers["/hold"] = hold
    request = b"GET /hold HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
    held = []
    try:
        for _ in range(MAX_PER_IP):
            held.append(connect(port, timeout=30))
            held[-1].sendall(request)
        deadline = time.monotonic() + 10
        while len(origin.requests) < MAX_PER_IP:
            assert time.monotonic() < deadline, len(origin.requests)
            time.sleep(0.02)

        with connect(port, timeout=20) as sock:
            sock.sendall(request)
            response = Reader(sock).response()
        assert response.status == 503
        assert response.header("retry-after") == "1"
        assert len(origin.requests) == MAX_PER_IP

        release.set()
        assert [Reader(s).response().status for s in held] == [200] * MAX_PER_IP
        # 枠は返っている
        assert fetch(port, "/after").status == 200
    finally:
        release.set()
        for sock in held:
            sock.close()


def raw_deflate(data: bytes) -> bytes:
    encoder = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return encoder.compress(data) + encoder.flush()


DATA = b"".join(b"%d," % n for n in range(200_000))


def upstream_body(env, encoding: str, compressed: bytes):
    port, origin = env
    origin.handlers["/z"] = reply(
        compressed,
        headers=("Content-Type: text/plain", f"Content-Encoding: {encoding}"),
    )
    return fetch(port, "/z")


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
def test_decompress_upstream_encodings(env, encoding, compressed):
    response = upstream_body(env, encoding, compressed)
    assert response.status == 200 and response.complete
    assert response.header("content-encoding") is None
    assert response.body == DATA


@pytest.mark.parametrize(
    "broken",
    [gzip.compress(DATA[:10_000])[:-9], b"not gzip"],
    ids=["truncated", "garbage"],
)
def test_decompress_rejects_broken_data(env, broken):
    assert upstream_body(env, "gzip", broken).status == 502
