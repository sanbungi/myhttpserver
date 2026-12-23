"""request-target の正規化と、それを頼るアクセス制御を壊しに行く。"""

import random
from urllib.parse import unquote_to_bytes

import pytest

from src.server.paths import parse_target
from src.server.protocol import HttpError
from tests.advanced.test_request_parsing import Origin, fetch, started_server

# raw, decoded, raw_path, query, trailing_slash
TABLE = [
    ("/", "/", "/", "", False),
    ("", "/", "/", "", False),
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
    ("http://user@h/admin", "/admin", "/admin", "", False),
    ("https://h//admin", "/admin", "/admin", "", False),
]


@pytest.mark.parametrize("raw, decoded, raw_path, query, trailing", TABLE, ids=[r[0] for r in TABLE])
def test_parse_target_table(raw, decoded, raw_path, query, trailing):
    target = parse_target(raw)
    assert (target.decoded, target.raw_path, target.query, target.trailing_slash) == (
        decoded,
        raw_path,
        query,
        trailing,
    )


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
    ],
)
def test_parse_target_rejects(raw):
    with pytest.raises(HttpError) as error:
        parse_target(raw)
    assert error.value.status == 400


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


def test_property_no_dotdot_and_admin_cannot_be_respelled():
    rng = random.Random(20261224)
    accepted = 0
    for _ in range(40000):
        raw = _generate(rng)
        try:
            target = parse_target(raw)
        except HttpError:
            continue
        accepted += 1
        decoded = target.decoded.split("/")
        assert ".." not in decoded and "." not in decoded, (raw, target)
        assert target.decoded.startswith("/") and "\\" not in target.decoded, (raw, target)
        assert not target.raw_path.startswith("//"), (raw, target)
        # 転送するパスを upstream が /admin と解釈するなら、こちらの判定も /admin でなければならない
        for view in _upstream_views(target.raw_path):
            if view[:1] == ["admin"]:
                assert decoded[1:2] == ["admin"], (raw, target, view)
    assert accepted > 10000


def test_property_prefix_stripping_keeps_route_boundary():
    """proxy の転送パスは、照合に使った decoded から接頭辞を除いたものと一致するはず。"""
    rng = random.Random(7)
    failures = []
    for _ in range(40000):
        raw = "/api" + _generate(rng) if rng.random() < 0.5 else _generate(rng)
        try:
            target = parse_target(raw)
        except HttpError:
            continue
        parts = target.decoded.split("/")[1:]
        if parts[:1] != ["api"]:
            continue
        forwarded = target.raw_path_after(1)
        for view in _upstream_views(forwarded):
            # /api/admin は別ルートで制限されている想定。/api ルートに落ちた要求が
            # upstream の /admin に届いてはならない
            if parts[1:2] != ["admin"] and view[:1] == ["admin"]:
                failures.append((raw, target.decoded, forwarded))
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
