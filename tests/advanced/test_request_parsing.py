"""HTTP/1.1 のパースとフレーミングを生ソケットで壊しに行く。

他のテストファイルが使う生ソケット用ヘルパーと記録用 origin もここに置く。
"""

import socket
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from tests.harness import free_port, run_server

# ---------------------------------------------------------------------------
# 共有ヘルパー
# ---------------------------------------------------------------------------


@contextmanager
def started_server(directory: Path, routes: str, server_extra: str = "", global_extra: str = ""):
    """routes を持つサーバーを 起動してポートを返す。"""
    port = free_port()
    webroot = directory / "www"
    webroot.mkdir(exist_ok=True)
    # main.py の --webroot 既定値が cwd 相対で存在確認されるため
    (directory / "test-assets" / "html").mkdir(parents=True, exist_ok=True)
    config = f"""
global {{
  worker_processes = 1
  max_connections_per_ip = 500
  admin {{ socket = "{directory}/admin.sock" }}
  logging {{ log_dir = "{directory}/logs" }}
  {global_extra}
}}
server "t" {{
  port = {port}
  root = "{webroot}"
  {server_extra}
  {routes}
}}
"""
    with run_server(config, directory, port):
        yield port


@dataclass
class Response:
    status: int
    fields: list
    body: bytes
    complete: bool = True

    def all(self, name: str) -> list:
        return [v for k, v in self.fields if k.lower() == name.lower()]

    def header(self, name: str, default=None):
        values = self.all(name)
        return values[0] if values else default


class Reader:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buffer = b""

    def _fill(self) -> bool:
        try:
            data = self.sock.recv(65536)
        except ConnectionError:
            return False
        self.buffer += data
        return bool(data)

    def until(self, marker: bytes):
        while marker not in self.buffer:
            if not self._fill():
                return None
        head, _, self.buffer = self.buffer.partition(marker)
        return head

    def exactly(self, count: int):
        while len(self.buffer) < count:
            if not self._fill():
                rest, self.buffer = self.buffer, b""
                return rest, False
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data, True

    def rest(self) -> bytes:
        while self._fill():
            pass
        data, self.buffer = self.buffer, b""
        return data

    def head(self):
        head = self.until(b"\r\n\r\n")
        if head is None:
            return None
        lines = head.decode("latin-1").split("\r\n")
        fields = []
        for line in lines[1:]:
            key, _, value = line.partition(":")
            fields.append((key, value.strip()))
        return Response(int(lines[0].split(" ")[1]), fields, b"")

    def response(self, head_only: bool = False):
        """次の応答を読む。接続が閉じていれば None。"""
        res = self.head()
        if res is None:
            return None
        if head_only or res.status < 200 or res.status in (204, 304):
            return res
        if res.header("transfer-encoding") == "chunked":
            chunks = []
            while True:
                line = self.until(b"\r\n")
                if line is None:
                    res.complete = False
                    break
                size = int(line.split(b";")[0], 16)
                data, ok = self.exactly(size + 2)
                chunks.append(data[:size])
                if not ok:
                    res.complete = False
                    break
                if size == 0:
                    break
            res.body = b"".join(chunks)
        elif res.header("content-length") is not None:
            res.body, res.complete = self.exactly(int(res.header("content-length")))
        else:
            res.body = self.rest()
        return res


def connect(port: int, timeout: float = 5.0) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def fetch(port: int, path: str, headers: dict | None = None, method: str = "GET", body: bytes = b"") -> Response:
    """path をそのまま (正規化せずに) 送る。"""
    fields = {"Host": "localhost", "Connection": "close"} | (headers or {})
    if body:
        fields["Content-Length"] = str(len(body))
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in fields.items())
    with connect(port) as sock:
        sock.sendall(head.encode("latin-1") + b"\r\n" + body)
        res = Reader(sock).response(head_only=method == "HEAD")
    assert res is not None, f"no response for {method} {path}"
    return res


def exchange(port: int, data: bytes) -> list:
    """data を送り、サーバーが閉じるまでに返した応答をすべて返す。"""
    responses = []
    with connect(port) as sock:
        sock.sendall(data)
        reader = Reader(sock)
        while (res := reader.response()) is not None:
            responses.append(res)
    return responses


@dataclass
class Recorded:
    method: str
    target: str
    fields: list
    body: bytes = b""

    def all(self, name: str) -> list:
        return [v for k, v in self.fields if k.lower() == name.lower()]

    def header(self, name: str, default=None):
        values = self.all(name)
        return values[0] if values else default


def reply(body: bytes = b"ok", status: str = "200 OK", headers: tuple = (), length: bool = True) -> bytes:
    lines = [f"HTTP/1.1 {status}", "Connection: close", *headers]
    if length:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


@dataclass
class Origin:
    """受けたリクエストを記録し、handlers[target のパス] に応答を書かせる origin。"""

    handlers: dict = field(default_factory=dict)
    requests: list = field(default_factory=list)

    def __post_init__(self):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.listener.close()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        with conn:
            conn.settimeout(10)
            try:
                reader = Reader(conn)
                head = reader.until(b"\r\n\r\n")
                if head is None:
                    return
                lines = head.decode("latin-1").split("\r\n")
                method, target, _ = lines[0].split(" ")
                fields = [(k, v.strip()) for k, _, v in (line.partition(":") for line in lines[1:])]
                recorded = Recorded(method, target, fields)
                if recorded.header("content-length"):
                    recorded.body, _ = reader.exactly(int(recorded.header("content-length")))
                elif recorded.header("transfer-encoding") == "chunked":
                    while (size := int(reader.until(b"\r\n"), 16)) != 0:
                        recorded.body += reader.exactly(size + 2)[0][:size]
                    reader.until(b"\r\n")
                self.requests.append(recorded)
                handler = self.handlers.get(target.partition("?")[0])
                if handler is None:
                    conn.sendall(reply())
                elif isinstance(handler, bytes):
                    conn.sendall(handler)
                else:
                    handler(conn, recorded)
            except OSError:
                return


# ---------------------------------------------------------------------------
# テスト
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    directory = tmp_path_factory.mktemp("parsing")
    (directory / "www").mkdir()
    (directory / "www" / "index.html").write_bytes(b"INDEX")
    origin = Origin()
    routes = f"""
  route "/" {{ type = "static" }}
  route "/up" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{origin.port}" }}
  }}
"""
    with started_server(directory, routes) as port:
        yield port, origin
    origin.close()


@pytest.fixture
def port(env):
    env[1].requests.clear()
    return env[0]


@pytest.fixture
def origin(env):
    return env[1]


FOLLOW_UP = b"GET /index.html HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"


def req(*headers: bytes, body: bytes = b"", line: bytes = b"POST /up HTTP/1.1") -> bytes:
    return b"\r\n".join((line, *headers)) + b"\r\n\r\n" + body


H = b"Host: a"
CHUNKED = b"Transfer-Encoding: chunked"
OK_CHUNKS = b"5\r\nhello\r\n0\r\n\r\n"

# 境界があいまい、または構文違反。応答は 1 つだけで、後続は処理してはならない
AMBIGUOUS = {
    "cl_and_te": req(H, b"Content-Length: 4", CHUNKED, body=OK_CHUNKS),
    "te_and_cl": req(H, CHUNKED, b"Content-Length: 4", body=OK_CHUNKS),
    "duplicate_differing_cl": req(H, b"Content-Length: 5", b"Content-Length: 6", body=b"hello!"),
    "duplicate_cl_case": req(H, b"Content-Length: 5", b"content-length: 0", body=b"hello"),
    "empty_then_real_cl": req(H, b"Content-Length:", b"Content-Length: 5", body=b"hello"),
    "cl_plus": req(H, b"Content-Length: +5", body=b"hello"),
    "cl_minus": req(H, b"Content-Length: -5", body=b"hello"),
    "cl_list": req(H, b"Content-Length: 5,5", body=b"hello"),
    "cl_hex": req(H, b"Content-Length: 0x5", body=b"hello"),
    "cl_underscore": req(H, b"Content-Length: 1_0", body=b"hellohello"),
    "cl_inner_space": req(H, b"Content-Length: 1 0", body=b"hellohello"),
    "cl_empty": req(H, b"Content-Length:", body=b""),
    "cl_vtab": req(H, b"Content-Length: \x0b5", body=b"hello"),
    "cl_nbsp": req(H, b"Content-Length: 5\xa0", body=b"hello"),
    "space_before_colon_cl": req(H, b"Content-Length : 5", body=b"hello"),
    "space_before_colon_te": req(H, b"Transfer-Encoding : chunked", body=OK_CHUNKS),
    "tab_before_colon": req(H, b"X-A\t: 1"),
    "obs_fold": req(H, b"X-A: 1", b" folded"),
    "obs_fold_te": req(H, b"Transfer-Encoding:", b"\tchunked", body=OK_CHUNKS),
    "leading_space_first_header": req(b" Host: a"),
    "bare_lf_between_headers": req(H, b"X-A: 1\nContent-Length: 5", body=b"hello"),
    "bare_cr_in_value": req(H, b"X-A: 1\rContent-Length: 5", body=b"hello"),
    "bare_lf_request_line": b"POST /up HTTP/1.1\nHost: a\r\n\r\n",
    "bare_lf_after_version": req(H, line=b"POST /up HTTP/1.1\n"),
    "lf_in_header_name_cl": req(H, b"Content-Length\n: 5", body=b"hello"),
    "lf_in_header_name_te": req(H, b"Transfer-Encoding\n: chunked", body=OK_CHUNKS),
    "te_xchunked": req(H, b"Transfer-Encoding: xchunked", body=OK_CHUNKS),
    "te_chunked_identity": req(H, b"Transfer-Encoding: chunked, identity", body=OK_CHUNKS),
    "te_identity_chunked": req(H, b"Transfer-Encoding: identity, chunked", body=OK_CHUNKS),
    "te_twice": req(H, CHUNKED, CHUNKED, body=OK_CHUNKS),
    "te_two_values": req(H, CHUNKED, b"Transfer-Encoding: identity", body=OK_CHUNKS),
    "te_vtab": req(H, b"Transfer-Encoding: \x0bchunked", body=OK_CHUNKS),
    "te_empty_with_cl": req(H, b"Transfer-Encoding:", b"Content-Length: 5", body=b"hello"),
    "te_http10": req(H, CHUNKED, b"Connection: keep-alive", body=OK_CHUNKS, line=b"POST /up HTTP/1.0"),
    "chunk_plus": req(H, CHUNKED, body=b"+5\r\nhello\r\n0\r\n\r\n"),
    "chunk_0x": req(H, CHUNKED, body=b"0x5\r\nhello\r\n0\r\n\r\n"),
    "chunk_underscore": req(H, CHUNKED, body=b"1_0\r\n" + b"a" * 16 + b"\r\n0\r\n\r\n"),
    "chunk_leading_space": req(H, CHUNKED, body=b" 5\r\nhello\r\n0\r\n\r\n"),
    "chunk_negative": req(H, CHUNKED, body=b"-1\r\nhello\r\n0\r\n\r\n"),
    "chunk_empty_size": req(H, CHUNKED, body=b"\r\nhello\r\n0\r\n\r\n"),
    "chunk_overflow": req(H, CHUNKED, body=b"1" + b"0" * 20 + b"\r\nhello\r\n0\r\n\r\n"),
    "chunk_longer_than_size": req(H, CHUNKED, body=b"5\r\nhello!!\r\n0\r\n\r\n"),
    "chunk_lf_terminator": req(H, CHUNKED, body=b"5\r\nhello\n0\r\n\r\n"),
    "chunk_size_lf_only": req(H, CHUNKED, body=b"5\nhello\r\n0\r\n\r\n"),
    "chunk_ext_bare_lf": req(H, CHUNKED, body=b"5;a=\nb\r\nhello\r\n0\r\n\r\n"),
    "trailer_bare_lf": req(H, CHUNKED, body=b"0\r\nX-T: 1\n\r\n\r\n"),
    "duplicate_host": req(H, b"Host: b"),
    "duplicate_host_same": req(H, H),
    "duplicate_host_case": req(H, b"hOST: b"),
    "name_with_space": req(H, b"X Y: 1"),
    "name_with_paren": req(H, b"X(Y): 1"),
    "name_non_ascii": req(H, b"X-\xe9: 1"),
    "name_empty": req(H, b": 1"),
    "no_colon": req(H, b"garbage"),
    "too_many_connection_options": req(H, b"Connection: " + b"a," * 20000 + b"b"),
    "nul_in_name": req(H, b"X\x00: 1"),
    "nul_in_value": req(H, b"X-A: a\x00b"),
    "nul_in_target": req(H, line=b"GET /a\x00b HTTP/1.1"),
    "tab_in_request_line": req(H, line=b"GET\t/ HTTP/1.1"),
    "double_space_request_line": req(H, line=b"GET  / HTTP/1.1"),
    "http2_on_h1": req(H, line=b"GET / HTTP/2.0"),
    "body_too_large": req(H, b"Content-Length: 999999999"),
}


@pytest.mark.parametrize("name", list(AMBIGUOUS))
def test_rejected_and_pipelined_request_not_answered(port, origin, name):
    responses = exchange(port, AMBIGUOUS[name] + FOLLOW_UP)
    statuses = [r.status for r in responses]
    assert len(statuses) == 1 and statuses[0] in (400, 408, 413, 431, 501, 505), statuses
    assert origin.requests == []


@pytest.mark.parametrize("framing", [b"Content-Length\n: ", b"Content-Length: "], ids=["lf_in_name", "control"])
def test_body_is_never_executed_as_a_request(port, framing):
    """ヘッダー名末尾の LF を token と認めると、本体が次のリクエストになる。"""
    smuggled = b"GET /index.html HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
    data = req(H, framing + str(len(smuggled)).encode(), body=smuggled)
    responses = exchange(port, data + (FOLLOW_UP if framing == b"Content-Length: " else b""))
    assert [r.body for r in responses[1:]].count(b"INDEX") == (1 if framing == b"Content-Length: " else 0)


@pytest.mark.parametrize(
    "request_bytes",
    [
        req(line=b"GET /index.html HTTP/1.1"),
        req(b"Host:", line=b"GET /index.html HTTP/1.1"),
        req(H, line=b"get /index.html HTTP/1.1"),
        req(H, line=b"GET /index.html HTTP/1.2"),
    ],
    ids=["missing_host", "empty_host", "lowercase_method", "http12"],
)
def test_invalid_but_unambiguously_framed_request_is_refused(port, request_bytes):
    """境界は確定できるので接続維持は許す (RFC 9112 §3.2 は 400 のみ要求)。"""
    responses = exchange(port, request_bytes + FOLLOW_UP)
    assert responses[0].status in (400, 405, 501, 505)


@pytest.mark.parametrize("target", [b"index.html", b"localhost:80"])
def test_request_target_without_leading_slash_is_rejected(port, target):
    """RFC 9112 §3.2: GET の request-target は origin-form か absolute-form のみ。"""
    responses = exchange(port, req(H, b"Connection: close", line=b"GET " + target + b" HTTP/1.1"))
    assert responses[0].status == 400


def test_oversized_header_block(port):
    responses = exchange(port, req(H, b"X-A: " + b"a" * 70000) + FOLLOW_UP)
    assert [r.status for r in responses] == [431]


# --- 正しい入力は通ること ----------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        (b"Host:localhost",),
        (b"Host:\tlocalhost\t",),
        (b"host: localhost",),
        (b"HOST: localhost", b"X-Empty:", b"X-Space: "),
    ],
    ids=["no_space", "tab", "lower_case", "empty_values"],
)
def test_valid_header_forms(port, headers):
    data = req(*headers, b"Connection: close", line=b"GET /index.html HTTP/1.1")
    assert [(r.status, r.body) for r in exchange(port, data)] == [(200, b"INDEX")]


@pytest.mark.parametrize("prefix", [b"\r\n", b"\r\n\r\n"])
def test_leading_empty_lines_are_ignored(port, prefix):
    assert [r.status for r in exchange(port, prefix + FOLLOW_UP)] == [200]


def test_http10_without_host(port):
    assert exchange(port, b"GET /index.html HTTP/1.0\r\n\r\n")[0].body == b"INDEX"


def test_absolute_form(port):
    data = req(H, b"Connection: close", line=b"GET http://a/index.html HTTP/1.1")
    assert exchange(port, data)[0].body == b"INDEX"


def test_pipelined_keep_alive_requests_answered_in_order(port):
    one = b"GET /index.html HTTP/1.1\r\nHost: a\r\n\r\n"
    missing = b"GET /nope HTTP/1.1\r\nHost: a\r\n\r\n"
    head = b"HEAD /index.html HTTP/1.1\r\nHost: a\r\n\r\n"
    with connect(port) as sock:
        sock.sendall(one + missing + head + FOLLOW_UP)
        reader = Reader(sock)
        first, second = reader.response(), reader.response()
        third, fourth = reader.response(head_only=True), reader.response()
    assert [first.status, second.status, third.status, fourth.status] == [200, 404, 200, 200]
    assert fourth.body == b"INDEX"


def test_body_of_unused_method_is_consumed_before_next_request(port):
    data = req(H, b"Content-Length: 5", body=b"hello", line=b"POST /index.html HTTP/1.1")
    assert [r.status for r in exchange(port, data + FOLLOW_UP)] == [405, 200]


def test_connection_close_stops_pipeline(port):
    assert len(exchange(port, FOLLOW_UP + FOLLOW_UP)) == 1


@pytest.mark.parametrize(
    "body",
    [
        OK_CHUNKS,
        b"5;ext=1;q=\"a b\"\r\nhello\r\n0;last\r\n\r\n",
        b"2\r\nhe\r\n3\r\nllo\r\n0\r\nX-Trailer: 1\r\nContent-Length: 99\r\n\r\n",
        b"0005\r\nhello\r\n000\r\n\r\n",
    ],
    ids=["plain", "extensions", "trailers", "leading_zeros"],
)
def test_valid_chunked_body_reaches_upstream_decoded(port, origin, body):
    data = req(H, CHUNKED, body=body) + FOLLOW_UP
    assert [r.status for r in exchange(port, data)] == [200, 200]
    assert origin.requests[0].body == b"hello"
    assert origin.requests[0].header("content-length") == "5"
    assert origin.requests[0].header("transfer-encoding") is None


def test_identical_duplicate_content_length(port, origin):
    data = req(H, b"Content-Length: 5", b"Content-Length: 5", body=b"hello")
    assert [r.status for r in exchange(port, data + FOLLOW_UP)] == [200, 200]
    assert origin.requests[0].body == b"hello"


def test_transfer_encoding_is_case_insensitive(port, origin):
    data = req(H, b"Transfer-Encoding: CHUNKED", body=OK_CHUNKS)
    assert [r.status for r in exchange(port, data + FOLLOW_UP)] == [200, 200]
    assert origin.requests[0].body == b"hello"


@pytest.mark.parametrize("chunked", [False, True], ids=["content_length", "chunked"])
def test_expect_100_continue(port, origin, chunked):
    framing = CHUNKED if chunked else b"Content-Length: 5"
    with connect(port, timeout=3) as sock:
        sock.sendall(req(H, b"Expect: 100-continue", framing, b"Connection: close"))
        reader = Reader(sock)
        assert reader.head().status == 100
        sock.sendall(OK_CHUNKS if chunked else b"hello")
        assert reader.response().status == 200
    assert origin.requests[0].body == b"hello"
    assert origin.requests[0].header("expect") is None


def test_body_split_over_many_packets(port, origin):
    data = req(H, CHUNKED, b"Connection: close", body=b"5;a=b\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
    with connect(port) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for i in range(0, len(data), 3):
            sock.sendall(data[i : i + 3])
            threading.Event().wait(0.002)
        assert Reader(sock).response().status == 200
    assert origin.requests[0].body == b"hello world"


def test_large_binary_body_round_trip(port, origin):
    body = bytes(range(256)) * 4096
    assert fetch(port, "/up", method="POST", body=body).status == 200
    assert origin.requests[0].body == body


def test_client_closing_mid_body_does_not_reach_upstream(port, origin):
    with connect(port) as sock:
        sock.sendall(req(H, b"Content-Length: 10", body=b"abc"))
    assert fetch(port, "/index.html").status == 200
    assert origin.requests == []
