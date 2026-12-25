"""sendfile で送る静的ファイル。32KB 以上はメモリ上の複製から、max_file_size を超えたらディスクから送る。"""

import os
import socket
import time

import pytest

from tests.advanced.test_request_parsing import Reader, connect, fetch
from tests.harness import free_port, run_server

MB = 1024 * 1024
CACHED = os.urandom(200_000)
DISK = os.urandom(24 * MB + 17)


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    directory = tmp_path_factory.mktemp("large")
    root = directory / "www"
    root.mkdir()
    (root / "cached.bin").write_bytes(CACHED)
    (root / "disk.bin").write_bytes(DISK)
    port = free_port()
    config = f"""
global {{
  worker_processes = 2
  max_connections_per_ip = 500
  file_cache {{ revalidate = "10ms" max_size = "200MB" max_file_size = "1MB" }}
  admin {{ socket = "{directory}/admin.sock" }}
  logging {{ log_dir = "{directory}/logs" }}
}}
server "t" {{
  port = {port}
  root = "{root}"
  route "/" {{ type = "static" }}
}}
"""
    with run_server(config, directory, port) as proc:
        yield port, root, proc.pid


def descriptors(pid: int) -> list[str]:
    links = []
    for entry in os.scandir(f"/proc/{pid}/fd"):
        try:
            links.append(os.readlink(entry.path))
        except FileNotFoundError:
            pass
    return links


def request(path: str, *headers: str) -> bytes:
    return "\r\n".join([f"GET {path} HTTP/1.1", "Host: localhost", *headers, "", ""]).encode()


@pytest.mark.parametrize("path, content", [("/cached.bin", CACHED), ("/disk.bin", DISK)], ids=["cached", "disk"])
def test_full_range_and_head_on_one_connection(env, path, content):
    port, _, _ = env
    size = len(content)
    with connect(port, timeout=20) as sock:
        reader = Reader(sock)
        for start, end in [(0, 1), (100, 40_000), (1, size - 1), (size - 70_000, size - 1), (size - 1, size - 1)]:
            sock.sendall(request(path, f"Range: bytes={start}-{end}"))
            res = reader.response()
            assert res.status == 206
            assert res.header("content-range") == f"bytes {start}-{end}/{size}"
            assert res.body == content[start : end + 1]
        sock.sendall(request(path).replace(b"GET", b"HEAD", 1))
        head = reader.response(head_only=True)
        assert (head.status, head.header("content-length")) == (200, str(size))
        # 続けて送ったリクエストの応答が混ざらない
        sock.sendall(request(path) * 3)
        for _ in range(3):
            assert reader.response().body == content


def test_slow_reader_gets_the_whole_file(env):
    port, _, _ = env
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024)
        sock.settimeout(20)
        sock.connect(("127.0.0.1", port))
        sock.sendall(request("/disk.bin", "Connection: close"))
        received = bytearray()
        while chunk := sock.recv(256 * 1024):
            received += chunk
            if len(received) < MB:
                time.sleep(0.01)
    assert received.split(b"\r\n\r\n", 1)[1] == DISK


def test_rewriting_a_file_never_mixes_old_and_new(env):
    port, root, _ = env
    old, new = b"a" * 150_000, b"b" * 150_000
    path = root / "rewritten.bin"
    path.write_bytes(old)
    assert fetch(port, "/rewritten.bin").body == old
    count = 100
    with connect(port, timeout=20) as sock:
        # 受け取らずに溜めておき、送っている途中で中身を直接書き換える
        sock.sendall(request("/rewritten.bin") * count)
        time.sleep(0.2)
        with path.open("r+b") as file:
            file.write(new)
        time.sleep(0.1)
        reader = Reader(sock)
        bodies = [reader.response().body for _ in range(count)]
    assert bodies[0] == old
    assert all(body in (old, new) for body in bodies)
    assert fetch(port, "/rewritten.bin").body == new


def test_file_truncated_while_sending_ends_the_connection(env):
    port, root, _ = env
    path = root / "shrinking.bin"
    size = 64 * MB
    with path.open("wb") as file:
        file.truncate(size)
    with connect(port, timeout=20) as sock:
        sock.sendall(request("/shrinking.bin") + request("/cached.bin"))
        received = len(sock.recv(65536))
        time.sleep(0.2)
        os.truncate(path, 1000)
        tail = b""
        try:
            while chunk := sock.recv(MB):
                received += len(chunk)
                tail = (tail + chunk)[-2000:]
        except ConnectionResetError:
            pass
    # 足りない分を、次の応答や別のデータで埋めない
    assert received < size
    assert b"HTTP/1.1" not in tail
    assert fetch(port, "/cached.bin").body == CACHED


def test_abandoned_transfers_release_everything(env):
    port, _, pid = env
    assert fetch(port, "/disk.bin", method="HEAD").status == 200
    before = len(descriptors(pid))
    for _ in range(10):
        socks = [connect(port, timeout=20) for _ in range(8)]
        for sock in socks:
            sock.sendall(request("/disk.bin"))
            assert sock.recv(100).startswith(b"HTTP/1.1 200")
        for sock in socks:
            sock.close()
        # 閉じた接続の番号がすぐ使い回されても、残りのデータが紛れ込まない
        assert fetch(port, "/cached.bin").body == CACHED
    deadline = time.monotonic() + 10
    while len(descriptors(pid)) > before + 2 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert len(descriptors(pid)) <= before + 2
    assert not any("disk.bin" in link for link in descriptors(pid))


def test_descriptors_for_cached_files_are_bounded(env):
    port, root, pid = env
    count = 1100
    for i in range(count):
        (root / f"many{i}.bin").write_bytes(b"%05d" % i * 8000)
    with connect(port, timeout=20) as sock:
        reader = Reader(sock)
        for i in range(count):
            sock.sendall(request(f"/many{i}.bin"))
            assert reader.response().body == b"%05d" % i * 8000
        used = sum("memfd:" in link for link in descriptors(pid))
        assert 500 < used <= 1024
        # 複製を作れなかったものも、キャッシュから同じ内容を返す
        for i in (0, count - 1):
            sock.sendall(request(f"/many{i}.bin"))
            assert reader.response().body == b"%05d" % i * 8000
