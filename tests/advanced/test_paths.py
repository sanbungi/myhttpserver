"""request-target の正規化と、それを頼るアクセス制御を壊しに行く。"""

import os
import random
import shutil
import socket
import threading
from urllib.parse import unquote_to_bytes

import pytest

from tests.advanced.test_request_parsing import (
    Origin,
    Reader,
    connect,
    fetch,
    started_server,
)

# raw, decoded, raw_path, query, trailing_slash
TABLE = [
    ("/", "/", "/", "", False),
    ("/a/b", "/a/b", "/a/b", "", False),
    ("/a/b/", "/a/b", "/a/b/", "", True),
    ("//a///b", "/a/b", "/a/b", "", False),
    ("/a/./b", "/a/b", "/a/b", "", False),
    ("/a/.", "/a", "/a/", "", True),
    ("/a/%2e", "/a", "/a/", "", True),
    ("/a/b/..", "/a", "/a/", "", True),
    ("/a/../b", "/b", "/b", "", False),
    ("/a/%2e%2e/b", "/b", "/b", "", False),
    ("/a/.%2E/b", "/b", "/b", "", False),
    ("/a%2Fb", "/a/b", "/a%2Fb", "", False),
    ("/%2Fadmin", "/admin", "/%2Fadmin", "", False),
    ("/%5Cadmin", "/admin", "/%5Cadmin", "", False),
    ("/a\\b", "/a/b", "/a%5Cb", "", False),
    ("/%61dmin", "/admin", "/%61dmin", "", False),
    ("/%E6%97%A5%20x", "/日 x", "/%E6%97%A5%20x", "", False),
    ("/%ff", "/\udcff", "/%ff", "", False),
    ("/%c0%ae%c0%ae", "/\udcc0\udcae\udcc0\udcae", "/%c0%ae%c0%ae", "", False),
    ("/%zz", "/%zz", "/%zz", "", False),
    ("/100%", "/100%", "/100%", "", False),
    ("/%252e%252e", "/%2e%2e", "/%252e%252e", "", False),
    ("/...", "/...", "/...", "", False),
    ("/a?x=1&y=%2F..", "/a", "/a", "x=1&y=%2F..", False),
    ("/a?next=http://evil/x", "/a", "/a", "next=http://evil/x", False),
    ("/a??b", "/a", "/a", "?b", False),
    ("/a%3Fb", "/a?b", "/a%3Fb", "", False),
    ("/a#frag?x", "/a", "/a", "", False),
    ("http://h", "/", "/", "", False),
    ("http://h/", "/", "/", "", False),
    ("http://h?x=1", "/", "/", "x=1", False),
    ("http://h#f", "/", "/", "", False),
    ("http://h:80/p/q/?k=v", "/p/q", "/p/q/", "k=v", True),
    ("https://h//admin", "/admin", "/admin", "", False),
]


@pytest.fixture(scope="module")
def forwarding(tmp_path_factory):
    """すべてを origin へ転送するサーバー。raw_path と query が届いた形で分かる。"""
    origin = Origin()
    route = f"""
  route "/" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{origin.port}" }}
  }}
"""
    with started_server(tmp_path_factory.mktemp("forwarding"), route) as port:
        yield port, origin
    origin.close()


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    """静的配信のサーバー。どのファイルが返るかで decoded が分かる。"""
    directory = tmp_path_factory.mktemp("decoded")
    route = """
  route "/" {
    type = "static"
    allow_dotfiles = true
  }
"""
    cache = 'file_cache { revalidate = "0s" }'
    with started_server(directory, route, global_extra=cache) as port:
        yield port, directory / "www"


@pytest.mark.parametrize(
    "raw, decoded, raw_path, query, trailing", TABLE, ids=[r[0] for r in TABLE]
)
def test_request_target_table(
    forwarding, files, raw, decoded, raw_path, query, trailing
):
    port, origin = forwarding
    origin.requests.clear()
    assert fetch(port, raw).status == 200
    expected = raw_path + (f"?{query}" if query else "")
    assert [r.target for r in origin.requests] == [expected]

    port, root = files
    name = decoded.lstrip("/")
    if trailing or not name:
        name = os.path.join(name, "index.html")
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"FOUND")
    try:
        response = fetch(port, raw)
        assert (response.status, response.body) == (200, b"FOUND")
    finally:
        shutil.rmtree(root)
        root.mkdir()


@pytest.mark.parametrize(
    "raw",
    [
        "/..",
        "/../a",
        "/%2e%2e",
        "/a/../..",
        "/..%2Fadmin",
        "/a%2F..%2Fadmin",
        "/a%2F%2e%2e%2Fadmin",
        "/a%5C..%5Cadmin",
        "/a\\..\\admin",
        "/a%2F.",
        "/a%00b",
        "/%00",
        "http://h/..",
        # URL のホストは Host より優先する。ホスト名でないものは受けない
        "http://user@h/admin",
    ],
)
def test_request_target_rejected(forwarding, raw):
    port, origin = forwarding
    origin.requests.clear()
    assert fetch(port, raw).status == 400
    assert origin.requests == []


# --- 性質テスト --------------------------------------------------------------

_PIECES = [
    "admin", "%61dmin", "a%64min", "ad%6Din", "api", "x", "y", "",
    ".", "%2e", "..", "%2e%2e", ".%2E", "%2e.", "%252e%252e",
    "%2F", "%5C", "\\", "x%2F..", "..%2F", "x%5Cadmin", "%2Fadmin", "%23", "%3F", ";",
]
_SEPARATORS = ["/"] * 6 + ["%2F", "%2f", "%5C", "\\", "//"]


def _generate(rng: random.Random) -> str:
    path = ""
    for _ in range(rng.randint(1, 6)):
        path += rng.choice(_SEPARATORS) + rng.choice(_PIECES)
    if rng.random() < 0.2:
        path += "/"
    return "/" + path.lstrip("/") if not path.startswith("/") else path


def _resolve(segments) -> list:
    out: list = []
    for segment in segments:
        if segment == "..":
            if out:
                out.pop()
        elif segment not in ("", "."):
            out.append(segment)
    return out


def _upstream_views(path: str) -> list:
    """よくある upstream の正規化 2 通り。"""

    def decode(text: str) -> str:
        return unquote_to_bytes(text).decode("utf-8", "replace")

    # nginx 型: 復号してから区切りと dot segment を解決する
    decode_first = _resolve(decode(path).replace("\\", "/").split("/"))
    # RFC 3986 型: dot segment を解決してから各セグメントを復号する
    resolve_first = [
        decode(s) for s in _resolve(path.replace("%2e", ".").replace("%2E", ".").split("/"))
    ]
    return [decode_first, resolve_first]


class _EchoOrigin:
    """受けた request-target を本文にして返す。大量に送るので keep-alive にする。"""

    def __init__(self):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        with conn:
            reader = Reader(conn)
            try:
                while (head := reader.until(b"\r\n\r\n")) is not None:
                    target = head.split(b" ", 2)[1]
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s"
                        % (len(target), target)
                    )
            except OSError:
                return


@pytest.fixture(scope="module")
def echo(tmp_path_factory):
    origin = _EchoOrigin()

    def route(path, prefix):
        upstream = f"http://127.0.0.1:{origin.port}{prefix}"
        return f"""
  route "{path}" {{
    type = "proxy"
    backend {{ upstream = "{upstream}" }}
  }}
"""

    def fixed(path):
        return f"""
  route "{path}" {{
    type = "raw"
    respond {{
      status = 200
      body = "local"
    }}
  }}
"""

    routes = (
        route("/", "/from-root")
        + route("/api", "/from-api")
        + fixed("/admin")
        + fixed("/api/admin")
    )
    with started_server(tmp_path_factory.mktemp("echo"), routes) as port:
        yield port
    origin.listener.close()


def _send_all(port: int, targets: list):
    """1 接続にまとめて流し、(送った target, 応答) を順に返す。"""
    with connect(port, timeout=30) as sock:
        reader = Reader(sock)
        for start in range(0, len(targets), 100):
            batch = targets[start : start + 100]
            sock.sendall(
                "".join(f"GET {t} HTTP/1.1\r\nHost: a\r\n\r\n" for t in batch).encode()
            )
            for target in batch:
                response = reader.response()
                assert response is not None, target
                yield target, response


def _forwarded(body: bytes, prefix: str) -> str | None:
    text = body.decode("latin-1")
    return text.removeprefix(prefix) if text.startswith(prefix + "/") else None


def test_property_no_dotdot_and_admin_cannot_be_respelled(echo):
    rng = random.Random(20261224)
    accepted = 0
    for raw, response in _send_all(echo, [_generate(rng) for _ in range(40000)]):
        assert response.status in (200, 400), (raw, response.status)
        if response.status != 200:
            continue
        accepted += 1
        forwarded = _forwarded(response.body, "/from-root")
        if forwarded is None:
            continue
        assert not forwarded.startswith("//"), (raw, forwarded)
        assert "\\" not in forwarded, (raw, forwarded)
        pieces = unquote_to_bytes(forwarded).replace(b"\\", b"/").split(b"/")
        assert b".." not in pieces and b"." not in pieces, (raw, forwarded)
        # upstream が /admin と解釈するものは、こちらの /admin ルートに当たるはず
        for view in _upstream_views(forwarded):
            assert view[:1] != ["admin"], (raw, forwarded, view)
    assert accepted > 10000


def test_property_prefix_stripping_keeps_route_boundary(echo):
    """/api ルートに落ちた要求が upstream の /admin に届いてはならない。"""
    rng = random.Random(7)
    targets = [
        "/api" + _generate(rng) if rng.random() < 0.5 else _generate(rng)
        for _ in range(40000)
    ]
    failures = []
    stripped = 0
    for raw, response in _send_all(echo, targets):
        forwarded = _forwarded(response.body, "/from-api")
        if response.status != 200 or forwarded is None:
            continue
        stripped += 1
        for view in _upstream_views(forwarded):
            if view[:1] == ["admin"]:
                failures.append((raw, forwarded))
    assert stripped > 1000
    assert not failures, failures[:5]


# --- 実サーバーでの /api/admin 迂回 ------------------------------------------


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    directory = tmp_path_factory.mktemp("paths")
    origin = Origin()
    backend = f'backend {{ upstream = "http://127.0.0.1:{origin.port}" }}'
    routes = f"""
  route "/api" {{
    type = "proxy"
    {backend}
  }}
  route "/api/admin" {{
    type = "proxy"
    {backend}
    security {{ deny_all = true }}
  }}
  route "/two/deep" {{
    type = "proxy"
    {backend}
  }}
"""
    with started_server(directory, routes) as port:
        yield port, origin
    origin.close()


@pytest.mark.parametrize(
    "path",
    [
        "/api/admin",
        "/api/%61dmin",
        "/api%2Fadmin",
        "/api%5Cadmin",
        "/api//admin",
        "/api/./admin",
        "/api/x/../admin",
        "/api/x/%2e%2e/admin",
        "/%2Fapi/admin",
        "/api/%2Fadmin",
        "/api%2Fx/admin",
        "/api%5Cx/admin",
        "/api%2F/admin",
        "/x/..%2F..%2Fapi/admin",
        "http://h/api/admin",
    ],
)
def test_restricted_upstream_path_is_unreachable(env, path):
    port, origin = env
    origin.requests.clear()
    status = fetch(port, path).status
    reached = [r.target for r in origin.requests if _upstream_views(r.target)[0][:1] == ["admin"]]
    assert not reached, (status, reached)


@pytest.mark.parametrize(
    "path, forwarded",
    [
        ("/api%2Fusers/1", "/users/1"),
        ("/%2F/api/users", "/users"),
        ("/two%2Fdeep/x", "/x"),
        ("/two/deep%2Fx/y", "/x/y"),
    ],
)
def test_encoded_slash_inside_route_prefix_keeps_rest_of_path(env, path, forwarded):
    port, origin = env
    origin.requests.clear()
    assert fetch(port, path).status in (200, 400, 404)
    for request in origin.requests:
        assert _upstream_views(request.target)[0] == _upstream_views(forwarded)[0], request.target
