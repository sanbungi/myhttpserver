"""静的配信と FileCache を壊しに行く。"""

import asyncio
import gzip
import os
import shutil
import socket
import time

import pytest
import zstandard

from src.server.FileCache import FileCache
from tests.advanced.test_request_parsing import Reader, connect, fetch, started_server

TEXT = b"".join(b"line %05d of compressible text\n" % i for i in range(200))
BIG = os.urandom(1024 * 1024 + 123)
OLD_DATE = "Mon, 01 Jan 1990 00:00:00 GMT"
FUTURE_DATE = "Fri, 01 Jan 2100 00:00:00 GMT"


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    directory = tmp_path_factory.mktemp("static")
    root = directory / "www"
    root.mkdir()
    files = {
        "text.txt": TEXT,
        "image.png": b"\x89PNG" + b"a" * 4000,
        "ten.txt": b"0123456789" * 1000,
        "big.txt": BIG,
        "日本語 ファイル.txt": b"nihongo",
        "100%.txt": b"percent",
        "a+b;c=d.txt": b"punct",
        ".env": b"SECRET",
        ".git/config": b"SECRET",
        "dir/.hidden": b"SECRET",
        ".well-known/acme": b"token",
        "dir/index.html": b"DIR-INDEX",
        "multi/index.htm": b"HTM",
        "noindex/a.txt": b"a",
        "sub/index.html": b"SUB",
    }
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    routes = """
  route "/" {
    type = "static"
    index = ["index.html", "index.htm"]
  }
"""
    cache = 'file_cache { revalidate = "50ms" max_file_size = "256k" }'
    with started_server(directory, routes, global_extra=cache) as port:
        yield port, root


@pytest.fixture
def port(env):
    return env[0]


@pytest.fixture
def root(env):
    return env[1]


@pytest.mark.parametrize(
    "path, body",
    [
        ("/%E6%97%A5%E6%9C%AC%E8%AA%9E%20%E3%83%95%E3%82%A1%E3%82%A4%E3%83%AB.txt", b"nihongo"),
        ("/100%25.txt", b"percent"),
        ("/a+b;c=d.txt", b"punct"),
        ("/a%2Bb%3Bc%3Dd.txt", b"punct"),
        ("/dir/", b"DIR-INDEX"),
        ("/multi/", b"HTM"),
        ("/.well-known/acme", b"token"),
        ("/text.txt?x=../../etc/passwd", TEXT),
    ],
)
def test_file_is_served(port, path, body):
    res = fetch(port, path)
    assert (res.status, res.body) == (200, body)


def test_raw_utf8_request_target(port):
    path = "/日本語".encode() + b"%20" + "ファイル.txt".encode()
    assert fetch(port, path.decode("latin-1")).body == b"nihongo"


@pytest.mark.parametrize(
    "path",
    [
        "/.env",
        "/%2eenv",
        "/.git/config",
        "/.git/",
        "/%2Egit/config",
        "/dir/.hidden",
        "/dir%2F.hidden",
        "/.well-known/../.env",
        "/text.txt/",
        "/text.txt/x",
        "/text.txt/.",
        "/noindex",
        "/noindex/",
        "/missing",
        "/%ff%fe",
        "/" + "a" * 300,
    ],
)
def test_not_found(port, path):
    res = fetch(port, path)
    assert res.status == 404
    assert b"SECRET" not in res.body


@pytest.mark.parametrize("path, location", [("/dir", "/dir/"), ("/dir?a=1&b=%2F", "/dir/?a=1&b=%2F"), ("//dir", "/dir/")])
def test_directory_redirect(port, path, location):
    res = fetch(port, path)
    assert (res.status, res.header("location")) == (301, location)


@pytest.mark.parametrize("path", ["/\\sub", "/\\/sub"])
def test_directory_redirect_is_never_protocol_relative(port, path):
    """ブラウザは Location の "\\" を "/" とみなすため "/\\host" は外部サイトになる。"""
    res = fetch(port, path)
    location = res.header("location", "/")
    assert not location.replace("\\", "/").startswith("//"), location


def test_special_files_do_not_hang(port, root):
    os.mkfifo(root / "fifo")
    (root / "fifodir").mkdir()
    os.mkfifo(root / "fifodir" / "index.html")
    (root / "zero").symlink_to("/dev/zero")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(root / "sock"))
        for path in ("/fifo", "/fifodir/", "/zero", "/sock"):
            assert fetch(port, path).status in (403, 404), path
    assert fetch(port, "/text.txt").status == 200


def test_symlink_loop_and_unreadable(port, root):
    (root / "loop").symlink_to(root / "loop")
    assert fetch(port, "/loop").status in (403, 404)


def test_changed_file_is_fresh_after_revalidate(port, root):
    path = root / "mutable.txt"
    path.write_bytes(b"version-1 " * 50)
    first = fetch(port, "/mutable.txt", {"Accept-Encoding": "gzip"})
    path.write_bytes(b"version-2 " * 50)
    os.utime(path, ns=(time.time_ns(), time.time_ns() + 10_000_000))
    time.sleep(0.1)
    second = fetch(port, "/mutable.txt", {"Accept-Encoding": "gzip", "If-None-Match": first.header("etag")})
    assert second.status == 200
    assert gzip.decompress(second.body) == b"version-2 " * 50
    assert second.header("etag") != first.header("etag")

    path.unlink()
    time.sleep(0.1)
    assert fetch(port, "/mutable.txt").status == 404
    path.mkdir()
    time.sleep(0.1)
    assert fetch(port, "/mutable.txt").status == 404
    shutil.rmtree(path)


# --- 条件付きリクエスト (RFC 9110 §13.2.2) -----------------------------------

CONDITIONS = [
    ({"If-Match": "{etag}"}, 200),
    ({"If-Match": '"zzz", {etag}'}, 200),
    ({"If-Match": "*"}, 200),
    ({"If-Match": '"zzz"'}, 412),
    ({"If-Match": "W/{etag}"}, 412),
    ({"If-Match": '"zzz"', "If-None-Match": "{etag}"}, 412),
    ({"If-Match": "{etag}", "If-Unmodified-Since": OLD_DATE}, 200),
    ({"If-Unmodified-Since": OLD_DATE}, 412),
    ({"If-Unmodified-Since": "{modified}"}, 200),
    ({"If-Unmodified-Since": "garbage"}, 200),
    ({"If-None-Match": "{etag}"}, 304),
    ({"If-None-Match": "W/{etag}"}, 304),
    ({"If-None-Match": '"zzz", {etag}'}, 304),
    ({"If-None-Match": "*"}, 304),
    ({"If-None-Match": '"zzz"', "If-Modified-Since": FUTURE_DATE}, 200),
    ({"If-None-Match": "{etag}", "If-Modified-Since": OLD_DATE}, 304),
    ({"If-Modified-Since": "{modified}"}, 304),
    ({"If-Modified-Since": FUTURE_DATE}, 304),
    ({"If-Modified-Since": OLD_DATE}, 200),
    ({"If-Modified-Since": "garbage"}, 200),
    ({"If-None-Match": "{etag}", "Range": "bytes=0-1"}, 304),
    ({"Range": "bytes=0-1", "If-Range": "{etag}"}, 206),
    ({"Range": "bytes=0-1", "If-Range": "W/{etag}"}, 200),
    ({"Range": "bytes=0-1", "If-Range": '"zzz"'}, 200),
]


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("headers, status", CONDITIONS, ids=[str(c[0]) for c in CONDITIONS])
def test_precondition_precedence(port, method, headers, status):
    base = fetch(port, "/text.txt")
    values = {"etag": base.header("etag"), "modified": base.header("last-modified")}
    res = fetch(port, "/text.txt", {k: v.format(**values) for k, v in headers.items()}, method=method)
    assert res.status == status


def test_if_none_match_star_on_missing_resource_is_not_304(port):
    """RFC 9110 §13.1.2: 現在の表現が無ければ "*" は一致しない。"""
    assert fetch(port, "/missing", {"If-None-Match": "*"}).status == 404


@pytest.mark.parametrize("encoding", ["", "gzip"])
def test_304_has_no_body_and_no_content_length_zero(port, encoding):
    etag = fetch(port, "/text.txt", {"Accept-Encoding": encoding}).header("etag")
    with connect(port) as sock:
        first = (
            f"GET /text.txt HTTP/1.1\r\nHost: a\r\nAccept-Encoding: {encoding}\r\nIf-None-Match: {etag}\r\n\r\n"
        )
        sock.sendall(first.encode() + b"GET /dir/ HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        reader = Reader(sock)
        not_modified, following = reader.response(), reader.response()
    assert not_modified.status == 304
    assert not_modified.header("content-length") != "0"
    assert not_modified.header("content-encoding") is None
    assert not_modified.header("etag") == etag
    assert following.body == b"DIR-INDEX"


# --- 圧縮 ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "accept, expected",
    [
        ("gzip", "gzip"),
        ("GZIP", "gzip"),
        ("zstd", "zstd"),
        ("gzip, zstd", "gzip|zstd"),
        ("gzip;q=0", None),
        ("gzip; q=0.0, zstd ;q=0", None),
        ("*;q=0", None),
        ("identity", None),
        ("br", None),
        ("", None),
        ("gzip;q=0, *", "zstd"),
        ("*;q=0, gzip", "gzip"),
        ("gzip;q=abc", None),
    ],
)
def test_accept_encoding(port, accept, expected):
    res = fetch(port, "/text.txt", {"Accept-Encoding": accept})
    encoding = res.header("content-encoding")
    if expected is None:
        assert encoding is None and res.body == TEXT
    else:
        assert encoding in expected.split("|")
        decode = gzip.decompress if encoding == "gzip" else zstandard.ZstdDecompressor().decompress
        assert decode(res.body) == TEXT
    assert "accept-encoding" in res.header("vary", "").lower()


def test_distinct_etags_per_encoding(port):
    tags = {e: fetch(port, "/text.txt", {"Accept-Encoding": e}).header("etag") for e in ("identity", "gzip", "zstd")}
    assert len(set(tags.values())) == 3, tags
    res = fetch(port, "/text.txt", {"Accept-Encoding": "gzip", "If-None-Match": tags["identity"]})
    assert res.status == 200


def test_head_matches_compressed_get(port):
    get = fetch(port, "/text.txt", {"Accept-Encoding": "gzip"})
    head = fetch(port, "/text.txt", {"Accept-Encoding": "gzip"}, method="HEAD")
    for name in ("content-length", "content-encoding", "etag", "vary"):
        assert head.header(name) == get.header(name), name


def test_image_is_not_compressed(port):
    res = fetch(port, "/image.png", {"Accept-Encoding": "gzip, zstd"})
    assert res.header("content-encoding") is None
    assert res.body.startswith(b"\x89PNG")


@pytest.mark.parametrize(
    "headers, status",
    [({"If-None-Match": "*"}, 304), ({"Range": "bytes=0-3"}, 206)],
    ids=["304", "206"],
)
def test_vary_is_kept_on_304_and_206(port, headers, status):
    """RFC 9110 §15.4.5 / §15.3.7: 200 に付く Vary は 304 / 206 にも必要。"""
    res = fetch(port, "/text.txt", {"Accept-Encoding": "gzip"} | headers)
    assert res.status == status
    assert "accept-encoding" in res.header("vary", "").lower()


def test_range_with_gzip_etag_does_not_splice_identity_bytes(port):
    """RFC 9110 §8.8.1: 強い ETag が同じならバイト列も同じ。違うと再開で壊れる。"""
    full = fetch(port, "/text.txt", {"Accept-Encoding": "gzip"})
    part = fetch(
        port,
        "/text.txt",
        {"Accept-Encoding": "gzip", "Range": "bytes=10-", "If-Range": full.header("etag")},
    )
    assert part.status == 206
    assert part.header("etag") == full.header("etag")
    assert part.header("content-encoding") == "gzip"
    assert part.body == full.body[10:], "206 carries identity bytes under the gzip ETag"
    assert gzip.decompress(full.body[:10] + part.body) == TEXT

    beyond = fetch(
        port,
        "/text.txt",
        {
            "Accept-Encoding": "gzip",
            "Range": "bytes=999999-",
            "If-Range": full.header("etag"),
        },
    )
    assert beyond.status == 416
    assert beyond.header("content-encoding") is None


# --- Range と大きなファイル ---------------------------------------------------


@pytest.mark.parametrize(
    "value, start, end",
    [("bytes=0-99", 0, 100), ("bytes=500000-", 500000, len(BIG)), ("bytes=-100", len(BIG) - 100, len(BIG))],
)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_large_file_single_range(port, method, value, start, end):
    res = fetch(port, "/big.txt", {"Range": value}, method=method)
    assert res.status == 206
    assert res.header("content-range") == f"bytes {start}-{end - 1}/{len(BIG)}"
    assert res.header("content-length") == str(end - start)
    if method == "GET":
        assert res.body == BIG[start:end]


def test_large_file_full_head_and_keep_alive(port):
    request = b"GET /big.txt HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n"
    with connect(port) as sock:
        sock.sendall(request.replace(b"GET", b"HEAD") + request + request)
        reader = Reader(sock)
        head = reader.response(head_only=True)
        one, two = reader.response(), reader.response()
    assert head.header("content-length") == str(len(BIG))
    assert one.header("content-encoding") is None
    assert one.body == BIG and two.body == BIG


def test_large_file_multi_range_returns_whole_file(port):
    res = fetch(port, "/big.txt", {"Range": "bytes=0-1,5-6"})
    assert (res.status, res.body) == (200, BIG)


@pytest.mark.parametrize("path", ["/ten.txt", "/big.txt"])
def test_unsatisfiable_range(port, path):
    res = fetch(port, path, {"Range": "bytes=999999999-"})
    assert res.status == 416
    assert res.header("content-range").startswith("bytes */")


@pytest.mark.parametrize(
    "value",
    ["bytes=" + ",".join(["0-"] * 200), "bytes=" + ",".join(["0-9999"] * 50)],
    ids=["open", "closed"],
)
def test_overlapping_ranges_do_not_amplify(port, value):
    res = fetch(port, "/ten.txt", {"Range": value})
    assert res.status in (200, 206, 416)
    assert len(res.body) <= 11000


def test_many_tiny_ranges_do_not_amplify(port):
    """RFC 9110 §14.2 / §17.15: パートのヘッダーで膨らむ大量の小レンジも拒む。"""
    res = fetch(port, "/ten.txt", {"Range": "bytes=" + ",".join(["0-0"] * 3000)})
    assert len(res.body) <= 20000, f"{len(res.body)} bytes for a 10000 byte file"


# --- FileCache 単体 -----------------------------------------------------------


def _assert_accounting(cache: FileCache):
    assert cache.stats()["bytes"] == sum(e.charged for e in cache._entries.values())


def test_lru_eviction_and_byte_accounting(tmp_path):
    for name in "abcd":
        (tmp_path / name).write_bytes(name.encode() * 1000)

    async def scenario():
        cache = FileCache(max_size=4600, max_file_size=2000, revalidate=0)
        get = lambda n: cache.get(str(tmp_path / n))  # noqa: E731
        for name in "abc":
            await get(name)
        await get("a")  # b が最古になる
        await get("d")
        assert sorted(os.path.basename(p) for p in cache._entries) == ["a", "c", "d"]
        assert cache.stats()["evictions"] == 1
        _assert_accounting(cache)

        entry = await get("d")
        entry.variants["gzip"] = b"v" * 1500
        await get("d")
        assert cache.stats()["bytes"] <= 4600
        assert entry.charged == 512 + 1000 + 1500
        _assert_accounting(cache)

        (tmp_path / "d").write_bytes(b"new")
        assert (await get("d")).variants == {}
        _assert_accounting(cache)
        for name in "abcd":
            (tmp_path / name).unlink(missing_ok=True)
            assert await get(name) is None
        assert cache.stats()["bytes"] == 0

    asyncio.run(scenario())


def test_concurrent_misses_keep_accounting(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"x" * 200_000)

    async def scenario():
        cache = FileCache(max_size=10_000_000, revalidate=0)
        entries = await asyncio.gather(*[cache.get(str(path)) for _ in range(8)])
        assert all(e.body == path.read_bytes() for e in entries)
        _assert_accounting(cache)
        assert cache.stats()["bytes"] == 200_512

    asyncio.run(scenario())


def test_oversized_file_is_not_held_in_memory(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"x" * 5000)

    async def scenario():
        cache = FileCache(max_size=10_000, max_file_size=1000)
        entry = await cache.get(str(path))
        assert entry.body is None and entry.size == 5000
        assert cache.stats()["bytes"] == 512

    asyncio.run(scenario())


def test_autoindex_with_non_utf8_filename(tmp_path):
    """UTF-8 でない名前のファイルが 1 つあっても、起動も一覧もできること。"""
    listing = tmp_path / "www" / "list"
    listing.mkdir(parents=True)
    (listing / "ok.txt").write_bytes(b"ok")
    with open(os.path.join(os.fsencode(listing), b"caf\xe9.txt"), "wb") as fp:
        fp.write(b"latin1")
    routes = """
  route "/" { type = "static" }
  route "/list" {
    type = "static"
    autoindex = true
  }
"""
    with started_server(tmp_path, routes) as port:
        res = fetch(port, "/list/")
        assert res.status == 200 and b"ok.txt" in res.body
        assert fetch(port, "/list/caf%E9.txt").body == b"latin1"


def test_static_route_never_serves_php_source_next_to_fastcgi(tmp_path):
    """/wp-content のような static ルートからスクリプトのソースを漏らさない。"""
    assets = tmp_path / "www" / "assets"
    assets.mkdir(parents=True)
    for name in ("db.php", "db.php.bak", "lib.inc", "index.php"):
        (assets / name).write_text("<?php $password = 'hunter2';")
    (assets / "ok.css").write_text("body{}")
    routes = """
  route "/" {
    type = "fastcgi"
    fastcgi { address = "127.0.0.1:9" }
  }
  route "/assets" {
    type  = "static"
    index = ["index.php"]
  }
"""
    with started_server(tmp_path, routes) as port:
        assert fetch(port, "/assets/ok.css").status == 200
        for name in ("db.php", "db.php.bak", "lib.inc", "index.php", "DB.PHP", ""):
            res = fetch(port, f"/assets/{name}")
            assert res.status == 404, name
            assert b"hunter2" not in res.body
