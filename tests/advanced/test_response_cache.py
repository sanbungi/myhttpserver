import asyncio
import gzip
import http.client
import threading
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.server import response_cache as rc
from src.server.config_model import RouteCacheConfig
from src.server.paths import parse_target
from src.server.protocol import HTTPRequest, HTTPResponse, get_header
from tests.harness import free_port, run_server

EPOCH = 1_700_000_000.0


class Clock:
    def __init__(self):
        self.t = 0.0

    def advance(self, seconds):
        self.t += seconds


@pytest.fixture
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(rc, "_now", lambda: 1000.0 + clock.t)
    monkeypatch.setattr(rc, "_wall", lambda: EPOCH + clock.t)
    return clock


def date(offset):
    return formatdate(EPOCH + offset, usegmt=True)


def req(path="/a", method="GET", headers=None, host="example.com", body=b""):
    merged = {"Host": host} if host is not None else {}
    merged.update(headers or {})
    return HTTPRequest(method, path, "HTTP/1.1", "127.0.0.1", merged, body)


class Origin:
    """応答を順に返し、最後の 1 件は繰り返す fetch。"""

    def __init__(self, *replies):
        self.replies = list(replies) or [reply()]
        self.requests = []
        self.gate = None

    @property
    def calls(self):
        return len(self.requests)

    async def __call__(self, request):
        self.requests.append(request)
        make = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if self.gate is not None:
            await self.gate.wait()
        if isinstance(make, BaseException):
            raise make
        return make(request)


def reply(body=b"body", status=200, cc="max-age=60", **headers):
    def make(request):
        extra = {k.replace("_", "-").title(): v for k, v in headers.items()}
        if cc is not None:
            extra["Cache-Control"] = cc
        return HTTPResponse(status, body, extra, content_type="text/plain")

    return make


def make_cache(max_size=1 << 20, max_object=1 << 16):
    return rc.ResponseCache(max_size, max_object)


async def get(cache, origin, request=None, config=None):
    request = request or req()
    config = config or RouteCacheConfig(enabled=True)
    return await cache.handle(
        request, parse_target(request.path), config, "srv", origin
    )


async def settle(cache):
    while cache._tasks:
        await asyncio.gather(*list(cache._tasks), return_exceptions=True)


def run(coro):
    return asyncio.run(coro)


def twice(origin, first=None, second=None, config=None):
    async def scenario():
        cache = make_cache()
        a = await get(cache, origin, first, config)
        b = await get(cache, origin, second or first, config)
        return a, b, cache

    return run(scenario())


# --------------------------------------------------------------------- freshness


@pytest.mark.parametrize(
    "cc, headers, config, fresh_for",
    [
        ("s-maxage=10, max-age=100", {}, {}, 10),
        ("max-age=20", {"expires": date(500)}, {}, 20),
        ('MAX-AGE="20"', {}, {}, 20),
        ('ext="a, max-age=999", max-age=20', {}, {}, 20),
        (None, {"expires": date(30), "date": date(0)}, {}, 30),
        (None, {"last_modified": date(-1000), "date": date(0)}, {}, 100),
        (None, {"last_modified": date(-10_000_000)}, {}, 86400),
        (None, {}, {"default_ttl": 40}, 40),
        ("max-age=100000", {}, {"max_ttl": 50}, 50),
        ("max-age=100", {"age": "70"}, {}, 30),
        ("max-age=100", {"date": date(-60)}, {}, 40),
    ],
)
def test_freshness_table(clock, cc, headers, config, fresh_for):
    async def scenario():
        clock.t = 0.0
        cache = make_cache()
        origin = Origin(reply(cc=cc, **headers))
        config_object = RouteCacheConfig(enabled=True, max_ttl=10**9)
        for name, value in config.items():
            setattr(config_object, name, value)
        await get(cache, origin, config=config_object)
        clock.advance(fresh_for - 1)
        assert (await get(cache, origin, config=config_object)).cache_status == "HIT"
        clock.advance(2)
        assert (await get(cache, origin, config=config_object)).cache_status != "HIT"

    run(scenario())


@pytest.mark.parametrize(
    "cc, headers",
    [
        ("max-age=abc", {}),
        ("max-age=-1", {}),
        ("max-age", {}),
        ("max-age=10, max-age=20", {}),
        ("s-maxage=x, max-age=100", {}),
        (None, {"expires": "0"}),
        (None, {"expires": "tomorrow"}),
        ("max-age=100", {"age": "10, 20"}),
    ],
)
def test_malformed_freshness_is_already_stale(clock, cc, headers):
    origin = Origin(reply(cc=cc, etag='"v"', **headers))
    config = RouteCacheConfig(
        enabled=True, default_ttl=100, stale_while_revalidate=100
    )
    _, second, _ = twice(origin, config=config)
    assert second.cache_status == "EXPIRED"
    assert origin.calls == 2


def test_age_header_on_hit(clock):
    async def scenario():
        cache = make_cache()
        origin = Origin(reply(cc="max-age=100", age="5"))
        await get(cache, origin)
        clock.advance(7)
        assert (await get(cache, origin)).headers["Age"] == "12"

    run(scenario())


# ----------------------------------------------------------------- storage rules


@pytest.mark.parametrize(
    "response",
    [
        reply(cc="no-store, max-age=60"),
        reply(cc="private, max-age=60"),
        reply(cc='private="x-user", max-age=60'),
        reply(cc="PRIVATE"),
        reply(cc='max-age=60, x="unterminated'),
        reply(set_cookie="s=1"),
        reply(set_cookie=["s=1", "t=2"]),
        reply(vary="*"),
        reply(vary="Cookie, *"),
        reply(content_encoding="br"),
        reply(status=500),
        reply(status=206),
        reply(status=401),
        reply(status=302, cc=None, last_modified=date(-1000)),
        reply(status=404, cc=None, last_modified=""),
        reply(cc=None),
        reply(cc="max-age=0"),
        reply(cc="no-cache"),
        reply(body=b"x" * ((1 << 16) + 1)),
    ],
)
def test_not_stored(clock, response):
    origin = Origin(response)
    _, _, cache = twice(origin)
    assert origin.calls == 2
    assert cache.stats()["entries"] == 0


@pytest.mark.parametrize(
    "response",
    [
        reply(status=203),
        reply(status=204, body=b""),
        reply(status=301),
        reply(status=404),
        reply(status=410),
        reply(status=302),
        reply(status=307),
    ],
)
def test_stored_statuses(clock, response):
    origin = Origin(response)
    _, second, _ = twice(origin)
    assert second.cache_status == "HIT"
    assert origin.calls == 1


@pytest.mark.parametrize(
    "headers, cc, stored",
    [
        ({"Authorization": "Bearer a"}, "max-age=60", False),
        ({"authorization": "Bearer a"}, "max-age=60", False),
        ({"Authorization": "Bearer a"}, "public, max-age=60", True),
        ({"Authorization": "Bearer a"}, "s-maxage=60", True),
        ({"Authorization": "Bearer a"}, "max-age=60, must-revalidate", False),
        ({"Cookie": "a=1"}, None, False),
        ({"Cookie": "a=1"}, "max-age=60", True),
        ({"Cookie": "a=1"}, "max-age=0", False),
        ({"Cache-Control": "no-store"}, "max-age=60", False),
    ],
)
def test_request_dependent_storage(clock, headers, cc, stored):
    origin = Origin(reply(cc=cc, etag='"v"'))
    config = RouteCacheConfig(enabled=True, default_ttl=60)
    _, _, cache = twice(origin, req(headers=headers), config=config)
    assert cache.stats()["entries"] == int(stored)


@pytest.mark.parametrize("headers", [{"Authorization": "x"}, {"Cookie": "u=1"}])
def test_credentialed_request_skips_implicit_entry(clock, headers):
    origin = Origin(reply(b"anon", cc=None), reply(b"mine", cc=None))
    config = RouteCacheConfig(enabled=True, default_ttl=60)

    async def scenario():
        cache = make_cache()
        await get(cache, origin, config=config)
        mine = await get(cache, origin, req(headers=headers), config)
        assert (mine.body, mine.cache_status) == (b"mine", "BYPASS")
        assert (await get(cache, origin, config=config)).body == b"anon"

    run(scenario())


def test_bypass_cookies_neither_read_nor_store(clock):
    config = RouteCacheConfig(enabled=True, bypass_cookies=["sess"])
    origin = Origin(reply(b"anon"), reply(b"user"))

    async def scenario():
        cache = make_cache()
        await get(cache, origin, config=config)
        request = req(headers={"Cookie": "x=1; session_id=2", "If-None-Match": '"q"'})
        response = await get(cache, origin, request, config)
        assert (response.body, response.cache_status) == (b"user", "BYPASS")
        assert origin.requests[-1] is request
        assert (await get(cache, origin, config=config)).body == b"anon"

    run(scenario())


@pytest.mark.parametrize(
    "request_",
    [
        req(host=None),
        req(host="a.com, b.com"),
        req(host="a.com/x"),
        req(headers={"Range": "bytes=0-1"}),
        req(body=b"payload"),
        req(path="/x/../a"),
        req(path="/x/%2e%2e/a"),
        req(path="//a"),
        req(path="http://other/a"),
    ],
)
def test_ambiguous_requests_bypass(clock, request_):
    origin = Origin()
    a, b, cache = twice(origin, request_)
    assert (a.cache_status, b.cache_status) == ("BYPASS", "BYPASS")
    assert cache.stats()["entries"] == 0


def test_stream_and_head_responses_are_not_stored(clock):
    def streaming(request):
        response = reply()(request)

        async def chunks():
            yield b"x"

        response.stream = chunks()
        return response

    _, _, cache = twice(Origin(streaming))
    assert cache.stats()["entries"] == 0
    _, _, cache = twice(Origin(reply()), req(method="HEAD"))
    assert cache.stats()["entries"] == 0


def test_key_components(clock):
    origin = Origin()

    async def scenario():
        cache = make_cache()
        secure = req()
        secure.scheme = "https"
        for request in (
            req(),
            req(host="other.com"),
            secure,
            req("/b"),
            req("/a?x=1"),
            req("/a/"),
        ):
            assert (await get(cache, origin, request)).cache_status == "MISS"
        assert (await get(cache, origin, req(host="EXAMPLE.com"))).cache_status == "HIT"
        ignoring = RouteCacheConfig(enabled=True, include_query=False)
        hit = await get(cache, origin, req("/a?utm=1"), ignoring)
        assert hit.cache_status == "HIT"

    run(scenario())


def test_origin_request_is_a_sanitised_copy(clock):
    headers = {
        "If-None-Match": '"c"',
        "If-Modified-Since": date(0),
        "If-Match": '"c"',
        "If-Unmodified-Since": date(0),
        "If-Range": '"c"',
        "Accept-Encoding": "br",
        "X-Forwarded-Host": "evil.example",
        "User-Agent": "t",
    }
    request = req(headers=headers)
    origin = Origin()
    run(get(make_cache(), origin, request))
    assert origin.requests[0].headers == {"Host": "example.com", "User-Agent": "t"}
    assert request.headers == {"Host": "example.com", **headers}


def test_head_is_answered_from_get(clock):
    origin = Origin()
    _, head, _ = twice(origin, req(), req(method="HEAD"))
    assert (head.cache_status, head.body, origin.calls) == ("HIT", b"body", 1)


def test_client_cannot_bust_the_cache(clock):
    origin = Origin()
    directives = {"Cache-Control": "no-cache, max-age=0"}
    _, second, _ = twice(origin, req(), req(headers=directives))
    assert (second.cache_status, origin.calls) == ("HIT", 1)


def test_only_if_cached(clock):
    async def scenario():
        cache = make_cache()
        origin = Origin()
        only = req(headers={"Cache-Control": "only-if-cached"})
        assert (await get(cache, origin, only)).status == 504
        assert origin.calls == 0
        await get(cache, origin)
        assert (await get(cache, origin, only)).cache_status == "HIT"
        clock.advance(61)
        assert (await get(cache, origin, only)).status == 504

    run(scenario())


def test_hits_are_isolated_and_drop_hop_by_hop(clock):
    origin = Origin(
        reply(connection="X-Hop", x_hop="1", keep_alive="5", te="x", x_keep="1")
    )

    async def scenario():
        cache = make_cache()
        await get(cache, origin)
        first = await get(cache, origin)
        lowered = {k.lower() for k in first.headers}
        assert lowered == {"content-type", "cache-control", "x-keep", "age"}
        first.headers["X-Keep"] = "mutated"
        first.variants["gzip"] = b"zz"
        second = await get(cache, origin)
        assert second.headers["X-Keep"] == "1"
        assert second.headers is not first.headers
        assert second.body is first.body and second.variants is first.variants

    run(scenario())


# -------------------------------------------------------------------------- vary


def test_vary(clock):
    origin = Origin(reply(b"ja", vary="Accept-Language"), reply(b"en", vary="Accept-Language"))

    async def scenario():
        cache = make_cache()
        ja = req(headers={"Accept-Language": "ja"})
        en = req(headers={"accept-language": "en"})
        await get(cache, origin, ja)
        await get(cache, origin, en)
        assert (await get(cache, origin, ja)).body == b"ja"
        assert (await get(cache, origin, en)).body == b"en"
        assert origin.calls == 2

    run(scenario())


def test_vary_ignores_accept_encoding(clock):
    origin = Origin(reply(vary="Accept-Encoding"))
    _, second, _ = twice(
        origin,
        req(headers={"Accept-Encoding": "gzip"}),
        req(headers={"Accept-Encoding": "identity"}),
    )
    assert second.cache_status == "HIT"


def test_vary_variants_are_bounded(clock):
    origin = Origin(reply(vary="X-V"))

    async def scenario():
        cache = make_cache()
        for index in range(40):
            await get(cache, origin, req(headers={"X-V": str(index)}))
        assert cache.stats()["entries"] == rc._MAX_VARIANTS

    run(scenario())


# ------------------------------------------------------------------ revalidation


def test_revalidation_304_refreshes(clock):
    def not_modified(request):
        return HTTPResponse(304, header={"Cache-Control": "max-age=30", "X-New": "1"})

    origin = Origin(reply(etag='"v1"', last_modified=date(-5)), not_modified)

    async def scenario():
        cache = make_cache()
        await get(cache, origin)
        clock.advance(61)
        response = await get(cache, origin, req(headers={"If-None-Match": '"zz"'}))
        assert (response.status, response.cache_status) == (200, "REVALIDATED")
        assert response.body == b"body" and response.headers["X-New"] == "1"
        assert response.headers["Content-Type"] == "text/plain"
        assert origin.requests[1].headers["If-None-Match"] == '"v1"'
        assert origin.requests[1].headers["If-Modified-Since"] == date(-5)
        clock.advance(29)
        assert (await get(cache, origin)).cache_status == "HIT"

    run(scenario())


@pytest.mark.parametrize(
    "extra", [{"Set-Cookie": "s=1"}, {"Cache-Control": "private"}]
)
def test_304_that_forbids_storage_drops_entry(clock, extra):
    origin = Origin(
        reply(etag='"v1"'), lambda r: HTTPResponse(304, header=dict(extra))
    )

    async def scenario():
        cache = make_cache()
        await get(cache, origin)
        clock.advance(61)
        response = await get(cache, origin)
        assert response.body == b"body"
        assert cache.stats()["entries"] == 0

    run(scenario())


def test_304_for_another_etag_refetches(clock):
    origin = Origin(
        reply(etag='"v1"'),
        lambda r: HTTPResponse(304, header={"ETag": '"v2"'}),
        reply(b"new", etag='"v2"'),
    )

    async def scenario():
        cache = make_cache()
        await get(cache, origin)
        clock.advance(61)
        assert (await get(cache, origin)).body == b"new"
        assert "If-None-Match" not in origin.requests[2].headers

    run(scenario())


def test_no_cache_always_revalidates_and_replaces(clock):
    origin = Origin(
        reply(cc="no-cache", etag='"1"'), reply(b"new", cc="no-cache", etag='"2"')
    )
    config = RouteCacheConfig(enabled=True, stale_while_revalidate=100)
    _, second, _ = twice(origin, config=config)
    assert (second.cache_status, second.body) == ("EXPIRED", b"new")


# ---------------------------------------------------------------------- stale


@pytest.mark.parametrize(
    "cc, config_window",
    [("max-age=10", 100), ("max-age=10, stale-while-revalidate=100", 0)],
)
def test_stale_while_revalidate(clock, cc, config_window):
    origin = Origin(reply(b"old", cc=cc), reply(b"new", cc=cc))
    config = RouteCacheConfig(enabled=True, stale_while_revalidate=config_window)

    async def scenario():
        cache = make_cache()
        await get(cache, origin, config=config)
        clock.advance(11)
        origin.gate = asyncio.Event()
        stale = [await get(cache, origin, config=config) for _ in range(5)]
        assert {(r.body, r.cache_status) for r in stale} == {(b"old", "STALE")}
        origin.gate.set()
        await settle(cache)
        assert origin.calls == 2
        fresh = await get(cache, origin, config=config)
        assert (fresh.body, fresh.cache_status) == (b"new", "HIT")

    run(scenario())


def test_failed_background_refresh_and_aclose(clock):
    origin = Origin(reply(cc="max-age=10"), RuntimeError("boom"), reply())
    config = RouteCacheConfig(enabled=True, stale_while_revalidate=100)

    async def scenario():
        cache = make_cache()
        await get(cache, origin, config=config)
        clock.advance(11)
        await get(cache, origin, config=config)
        await settle(cache)
        assert not cache._flights and cache.stats()["entries"] == 1
        origin.gate = asyncio.Event()
        await get(cache, origin, config=config)
        await cache.aclose()
        assert not cache._tasks and not cache._flights and not cache._tokens

    run(scenario())


@pytest.mark.parametrize("failure", [500, 502, 503, 504, "raise"])
def test_stale_if_error(clock, failure):
    broken = RuntimeError("x") if failure == "raise" else reply(status=failure)
    origin = Origin(reply(b"old", cc="max-age=10"), broken)
    config = RouteCacheConfig(enabled=True, stale_if_error=100)

    async def scenario():
        cache = make_cache()
        await get(cache, origin, config=config)
        clock.advance(11)
        response = await get(cache, origin, config=config)
        assert (response.body, response.cache_status) == (b"old", "STALE")
        head = await get(cache, origin, req(method="HEAD"), config)
        assert head.cache_status == "STALE"
        clock.advance(200)
        if failure == "raise":
            with pytest.raises(RuntimeError):
                await get(cache, origin, config=config)
        else:
            assert (await get(cache, origin, config=config)).status == failure

    run(scenario())


@pytest.mark.parametrize(
    "cc",
    [
        "max-age=10, must-revalidate",
        "max-age=10, proxy-revalidate",
        "s-maxage=10",
        "max-age=10, no-cache",
    ],
)
def test_stale_forbidden(clock, cc):
    origin = Origin(reply(cc=cc, etag='"1"'), reply(status=503))
    config = RouteCacheConfig(
        enabled=True, stale_if_error=100, stale_while_revalidate=100
    )

    async def scenario():
        cache = make_cache()
        await get(cache, origin, config=config)
        clock.advance(11)
        assert (await get(cache, origin, config=config)).status == 503

    run(scenario())


# ------------------------------------------------------------------- coalescing


async def concurrent(cache, origin, requests, config=None):
    origin.gate = asyncio.Event()
    tasks = [asyncio.create_task(get(cache, origin, r, config)) for r in requests]
    for _ in range(5):
        await asyncio.sleep(0)
    return tasks


def test_coalescing(clock):
    origin = Origin()

    async def scenario():
        cache = make_cache()
        tasks = await concurrent(cache, origin, [req() for _ in range(50)])
        assert origin.calls == 1
        origin.gate.set()
        responses = await asyncio.gather(*tasks)
        assert origin.calls == 1
        assert {r.body for r in responses} == {b"body"}
        assert cache.stats()["coalesced"] == 49
        assert not cache._flights and not cache._tokens

    run(scenario())


def test_waiters_fetch_in_parallel_when_not_stored(clock):
    origin = Origin(reply(cc="private"))

    async def scenario():
        cache = make_cache()
        tasks = await concurrent(cache, origin, [req() for _ in range(20)])
        first_gate = origin.gate
        origin.gate = asyncio.Event()
        first_gate.set()
        for _ in range(5):
            await asyncio.sleep(0)
        assert origin.calls == 20
        origin.gate.set()
        await asyncio.gather(*tasks)
        # 以降はしばらく待ち合わせをしない
        tasks = await concurrent(cache, origin, [req() for _ in range(5)])
        assert origin.calls == 25
        origin.gate.set()
        await asyncio.gather(*tasks)
        clock.advance(rc._HIT_FOR_PASS_TTL + 1)
        tasks = await concurrent(cache, origin, [req() for _ in range(5)])
        assert origin.calls == 26
        origin.gate.set()
        await asyncio.gather(*tasks)

    run(scenario())


def test_waiter_rechecks_vary_and_credentials(clock):
    def personal(request):
        who = get_header(request.headers, "authorization") or get_header(
            request.headers, "x-user"
        )
        return reply(who.encode(), vary="X-User")(request)

    origin = Origin(personal)
    requests = [req(headers={"X-User": str(i)}) for i in range(5)]
    requests.append(req(headers={"Authorization": "secret"}))

    async def scenario():
        cache = make_cache()
        tasks = await concurrent(cache, origin, requests)
        origin.gate.set()
        bodies = [r.body for r in await asyncio.gather(*tasks)]
        assert bodies == [b"0", b"1", b"2", b"3", b"4", b"secret"]

    run(scenario())


def test_cancelled_leader(clock):
    origin = Origin()

    async def scenario():
        cache = make_cache()
        tasks = await concurrent(cache, origin, [req() for _ in range(10)])
        tasks[0].cancel()
        for _ in range(5):
            await asyncio.sleep(0)
        assert origin.calls == 2
        origin.gate.set()
        responses = await asyncio.wait_for(asyncio.gather(*tasks[1:]), 1)
        assert len(responses) == 9 and origin.calls == 2
        assert not cache._flights and not cache._tokens

    run(scenario())


def test_waiting_is_bounded(clock, monkeypatch):
    monkeypatch.setattr(rc, "_WAIT_TIMEOUT", 0.01)
    origin = Origin()

    async def scenario():
        cache = make_cache()
        tasks = await concurrent(cache, origin, [req(), req()])
        await asyncio.sleep(0.05)
        assert origin.calls == 2
        origin.gate.set()
        await asyncio.gather(*tasks)

    run(scenario())


def test_waiters_get_stale_when_leader_fails(clock):
    origin = Origin(reply(b"old", cc="max-age=10"), reply(status=503))
    config = RouteCacheConfig(enabled=True, stale_if_error=100)

    async def scenario():
        cache = make_cache()
        await get(cache, origin, config=config)
        clock.advance(11)
        tasks = await concurrent(cache, origin, [req() for _ in range(10)], config)
        origin.gate.set()
        responses = await asyncio.gather(*tasks)
        assert {r.body for r in responses} == {b"old"}
        assert origin.calls == 2

    run(scenario())


# ------------------------------------------------------ invalidation and purge


@pytest.mark.parametrize(
    "method, status, dropped",
    [
        ("POST", 200, True),
        ("PUT", 204, True),
        ("DELETE", 303, True),
        ("PATCH", 403, False),
        ("OPTIONS", 204, False),
    ],
)
def test_unsafe_methods_invalidate(clock, method, status, dropped):
    origin = Origin()

    async def scenario():
        cache = make_cache()
        for path in ("/a", "/a?q=1", "/b"):
            await get(cache, origin, req(path))
        await get(cache, Origin(reply(status=status)), req(method=method))
        assert cache.stats()["entries"] == (1 if dropped else 3)

    run(scenario())


@pytest.mark.parametrize("action", ["post", "purge"])
def test_inflight_fetch_is_not_stored_after_invalidation(clock, action):
    origin = Origin()

    async def scenario():
        cache = make_cache()
        tasks = await concurrent(cache, origin, [req()])
        if action == "post":
            await get(cache, Origin(), req(method="POST"))
        else:
            cache.purge(url="/a")
        origin.gate.set()
        await tasks[0]
        assert cache.stats()["entries"] == 0

    run(scenario())


@pytest.mark.parametrize(
    "arguments, removed",
    [
        ({}, 5),
        ({"url": "/a"}, 2),
        ({"url": "/a?x=1"}, 1),
        ({"url": "example.com/a"}, 1),
        ({"url": "http://EXAMPLE.com/a"}, 1),
        ({"prefix": "/a"}, 4),
        ({"prefix": "other.com/"}, 1),
        ({"url": "/nothing"}, 0),
    ],
)
def test_purge(clock, arguments, removed):
    origin = Origin()

    async def scenario():
        cache = make_cache()
        for request in (
            req("/a"),
            req("/a", host="other.com"),
            req("/a?x=1"),
            req("/ab"),
            req("/b"),
        ):
            await get(cache, origin, request)
        assert cache.purge(**arguments) == removed
        assert cache.stats()["entries"] == 5 - removed

    run(scenario())


# ------------------------------------------------------------------------ memory


def assert_consistent(cache):
    entries = list(cache._lru.values())
    assert cache.stats()["bytes"] == sum(e.charged for e in entries)
    assert sum(len(v) for v in cache._index.values()) == len(entries)
    assert set().union(*cache._paths.values()) == set(cache._index)


def test_lru_accounting(clock):
    origin = Origin(reply(b"x" * 1000))

    async def scenario():
        cache = make_cache(max_size=5000, max_object=2000)
        for index in range(3):
            await get(cache, origin, req(f"/{index}"))
        await get(cache, origin, req("/0"))
        await get(cache, origin, req("/3"))
        assert cache.stats()["evictions"] == 1
        assert (await get(cache, origin, req("/0"))).cache_status == "HIT"
        assert_consistent(cache)
        hit = await get(cache, origin, req("/0"))
        before = cache.stats()["bytes"]
        hit.variants["gzip"] = b"z" * 500
        await get(cache, origin, req("/0"))
        assert cache.stats()["bytes"] > before - 2000
        assert cache.stats()["bytes"] <= 5000
        assert_consistent(cache)
        cache.purge()
        assert cache.stats()["bytes"] == 0 and not cache._paths

    run(scenario())


def test_stats_are_flat_ints(clock):
    assert all(type(v) is int for v in make_cache().stats().values())


# -------------------------------------------------------------------- end to end


class _OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.hits.append(self.path)
        who = self.headers.get("Authorization") or self.headers.get("Cookie") or "anon"
        headers = {"Content-Type": "text/plain"}
        body = f"{self.path} for {who}\n".encode() * 50
        if self.path == "/shared":
            headers["Cache-Control"] = "max-age=60"
            body = b"shared-body\n" * 100
        elif self.path == "/setcookie":
            headers["Cache-Control"] = "max-age=60"
            headers["Set-Cookie"] = "sid=1"
        elif self.path == "/private":
            headers["Cache-Control"] = "private, max-age=60"
        self.send_response(200)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_end_to_end(tmp_path):
    origin = ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
    origin.hits = []
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = free_port()
    config = f"""
global {{
  worker_processes = 1
  admin {{ socket = "{tmp_path}/admin.sock" }}
  logging {{ log_dir = "{tmp_path}/logs" }}
}}
server "main" {{
  host = "127.0.0.1"
  port = {port}
  route "/" {{
    type = "proxy"
    backend {{ upstream = "http://127.0.0.1:{origin.server_address[1]}" }}
    cache {{
      enabled = true
      default_ttl = "60s"
    }}
  }}
}}
"""

    def fetch(path, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            body = response.read()
            if response.getheader("Content-Encoding") == "gzip":
                body = gzip.decompress(body)
            return response, body
        finally:
            connection.close()

    try:
        with run_server(config, tmp_path, port):
            first, body = fetch("/shared", **{"Accept-Encoding": "gzip"})
            assert first.getheader("X-Cache") == "MISS"
            assert body == b"shared-body\n" * 100
            for encoding in ("identity", "gzip", "identity", "gzip"):
                response, body = fetch("/shared", **{"Accept-Encoding": encoding})
                assert response.getheader("X-Cache") == "HIT"
                assert body == b"shared-body\n" * 100
                expected = "gzip" if encoding == "gzip" else None
                assert response.getheader("Content-Encoding") == expected

            for path in ("/setcookie", "/private"):
                for _ in range(2):
                    response, _ = fetch(path)
                    assert response.getheader("X-Cache") == "MISS"
                assert origin.hits.count(path) == 2

            for header in ("Authorization", "Cookie"):
                path = f"/user-{header.lower()}"
                for user in ("u=alice", "u=bob", "u=alice"):
                    response, body = fetch(path, **{header: user})
                    assert body == f"{path} for {user}\n".encode() * 50
                    assert response.getheader("X-Cache") != "HIT"
                response, body = fetch(path)
                assert body.startswith(f"{path} for anon".encode())
                response, body = fetch(path, **{header: "u=carol"})
                assert body.startswith(f"{path} for u=carol".encode())
    finally:
        origin.shutdown()
        origin.server_close()
