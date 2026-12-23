"""設定ローダーのテスト。サーバーは起動しない。"""

import dataclasses
import json
import re

import pytest

from src.server import config_loader, config_model
from src.server.config_loader import ConfigError, check_files, load_config, parse_config
from tests.harness import PROJECT_ROOT, make_self_signed_cert

DOC_PATH = PROJECT_ROOT / "docs" / "configuration.md"


def server(body: str = "", route: str | None = None) -> str:
    route = 'route "/" { type = "static" }' if route is None else route
    return f'server "main" {{\n  root = "."\n  {body}\n  {route}\n}}\n'


def route(body: str, path: str = "/v1") -> str:
    return server(route=f'route "{path}" {{\n{body}\n}}')


def proxy(backend: str = "", extra: str = "") -> str:
    upstream = "" if "upstream" in backend else 'upstream = "http://example.com"\n'
    return route(f'type = "proxy"\nbackend {{\n{upstream}{backend}\n}}\n{extra}')


def fastcgi(body: str = "") -> str:
    address = "" if "address" in body else 'address = "127.0.0.1:9000"\n'
    return route(f'type = "fastcgi"\nfastcgi {{\n{address}{body}\n}}')


def errors_of(text: str) -> list[str]:
    with pytest.raises(ConfigError) as caught:
        parse_config(text)
    assert all("\n" not in line for line in caught.value.errors)
    return caught.value.errors


def load(tmp_path, text: str):
    path = tmp_path / "server.hcl"
    path.write_text(text, encoding="utf-8")
    return load_config(path)


def value_of(literal: str) -> str:
    text = server(f"headers {{ set = {{ X = {literal} }} }}")
    return parse_config(text)["server"]["main"]["headers"]["set"]["X"]


# --- 文字列と環境変数 -----------------------------------------------------


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        (r'"a\tb"', "a\tb"),
        (r'"say \"hi\""', 'say "hi"'),
        (r'"back\\slash"', "back\\slash"),
        (r'"back\\n"', "back\\n"),
        (r'"\u00e9\U0001F600"', "é\U0001f600"),
        ('"$remote_addr $host $request_uri"', "$remote_addr $host $request_uri"),
        ('"$${env.HOME}"', "${env.HOME}"),
        ('"%%{x} 100% $ $$x"', "%{x} 100% $ $$x"),
    ],
)
def test_string_literals(literal, expected):
    assert value_of(literal) == expected


@pytest.mark.parametrize(
    ("heredoc", "expected"),
    [
        ('<<EOF\n  a "q" \\n $host\n$${x}\nEOF', '  a "q" \\n $host\n${x}\n'),
        ("<<-EOF\n    a\n      b\n\n    EOF", "a\n  b\n\n"),
        ("<<EOF\nEOF", ""),
    ],
)
def test_heredoc(heredoc, expected):
    text = route(f'type = "raw"\nrespond {{\n status = 200\n body = {heredoc}\n}}')
    body = parse_config(text)["server"]["main"]["route"][0]["/v1"]["respond"]["body"]
    assert body == expected


@pytest.mark.parametrize("newline", ["\r\n", "\n"])
def test_crlf_and_bom(newline):
    text = "\ufeff" + server("port = 81").replace("\n", newline)
    assert parse_config(text)["server"]["main"]["port"] == 81


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        ('"${env.CFG_A}"', "alpha"),
        ('"pre-${env.CFG_A}-post"', "pre-alpha-post"),
        ('"${ env.CFG_A }"', "alpha"),
        ('"${env("CFG_A")}"', "alpha"),
        ('"${env("CFG_A", "d")}"', "alpha"),
        ('"${env("CFG_UNSET", "d e}")}"', "d e}"),
        ('"${env("CFG_UNSET", "")}"', ""),
        ('"${env("CFG_EMPTY", "d")}"', ""),
        (r'"${env("CFG_UNSET", "a\"b")}"', 'a"b'),
        ('"${env.CFG_DOLLAR}"', "${env.CFG_A}"),
    ],
)
def test_env_interpolation(monkeypatch, literal, expected):
    monkeypatch.setenv("CFG_A", "alpha")
    monkeypatch.setenv("CFG_EMPTY", "")
    monkeypatch.setenv("CFG_DOLLAR", "${env.CFG_A}")
    monkeypatch.delenv("CFG_UNSET", raising=False)
    assert value_of(literal) == expected


def test_env_in_heredoc_and_label(monkeypatch):
    monkeypatch.setenv("CFG_A", "alpha")
    text = """
server "${env.CFG_A}" {
  root = "."
  host = <<EOF
${env.CFG_A}
EOF
}
"""
    # ヒアドキュメントの末尾改行は 1 行の値では許可しない
    assert "host" in errors_of(text)[0]
    assert list(
        parse_config(text.replace("host = <<EOF\n${env.CFG_A}\nEOF", ""))["server"]
    ) == ["alpha"]


def test_env_numbers_and_bools(monkeypatch, tmp_path):
    monkeypatch.setenv("CFG_PORT", "8123")
    monkeypatch.setenv("CFG_BOOL", "false")
    config = load(
        tmp_path,
        server('port = "${env.CFG_PORT}"\nhttp2 = "${env.CFG_BOOL}"'),
    )
    assert config.servers[0].port == 8123
    assert config.servers[0].http2 is False


def test_undefined_env_is_error(monkeypatch):
    monkeypatch.delenv("CFG_UNSET", raising=False)
    errors = errors_of(server('host = "${env.CFG_UNSET}"'))
    assert errors == [
        'server "main" > host: environment variable "CFG_UNSET" is not set'
    ]


@pytest.mark.parametrize(
    "literal",
    [
        '"${var.name}"',
        '"${upper("a")}"',
        '"${1 + 2}"',
        '"${env.A:-d}"',
        '"${env.A}-${local.b}"',
        '"%{if true}a%{endif}"',
        '"${env("A", env("B", "c"))}"',
        "env.HOME",
        'env("HOME")',
        "some_name",
        "1 + 2",
        '"a" == "b"',
        "[for x in [1]: x]",
        r'"\q"',
        r'"\uD800"',
    ],
)
def test_expressions_are_rejected(literal):
    # env.A:-d は python-hcl2 が解釈できないので構文エラーになる
    errors = errors_of(server(f"host = {literal}"))
    assert errors


# --- 構造 -----------------------------------------------------------------


def test_unlabeled_server_with_top_level_route(tmp_path):
    text = 'server {\n port = 8080\n root = "."\n}\nroute "/" { type = "static" }\n'
    config = load(tmp_path, text)
    assert [s.name for s in config.servers] == ["default"]
    assert [r.path for r in config.servers[0].routes] == ["/"]


def test_top_level_route_joins_labeled_server():
    text = server() + 'route "/x" { type = "static" }\n'
    paths = [list(r) for r in parse_config(text)["server"]["main"]["route"]]
    assert paths == [["/x"], ["/"]]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (
            'server "a" { port = 1 }\nserver "b" { port = 2 }\nroute "/" {}\n',
            "top-level route blocks require exactly one server (found 2)",
        ),
        ('route "/" {}\n', "top-level route blocks require exactly one server"),
        ("", "at least one server block is required"),
        ("global {}\n", "at least one server block is required"),
        (
            'server "a" { port = 1 }\nserver "a" { port = 2 }\n',
            'server "a": duplicate server name',
        ),
        (
            "server { port = 1 }\nserver { port = 2 }\n",
            'server "default": duplicate server name',
        ),
        (
            'server "a" { port = 1 }\nserver "b" { port = 1 }\n',
            'server "b": port 1 is already used by server "a"',
        ),
        (
            'server "a" {}\nserver "b" { port = 80 }\n',
            'port 80 is already used by server "a"',
        ),
        ('server "a" "b" {}\n', 'unknown key "b"'),
        ('server "" {}\n', "server name must not be empty"),
        (server() + "global {}\nglobal {}\n", "global: may appear only once"),
        (server("tls {}\ntls {}"), "tls: may appear only once (found 2)"),
        (server('tls "x" {}'), 'tls: takes no label, got "x"'),
        (server("port = 1\nport = 2"), 'duplicate attribute "port"'),
        (server("headers { set = { A = 1, A = 2 } }"), 'duplicate key "A"'),
        (server("tls = {}\ntls {}"), "both an attribute and a block"),
        (server(route='route "/a" {}\nroute "/a/" {}'), 'duplicate route path "/a"'),
        (server(route='route "a" {}\nroute "/a" {}'), 'duplicate route path "/a"'),
        (server(route="route {}"), "a path label is required"),
        (server(route='route "" {}'), "a path label is required"),
        (server(route='route "a" "b" {}'), "route takes exactly one label"),
        (server('tls = "yes"'), "tls: expected a block"),
        (server("unknown {}"), 'unknown key "unknown"'),
    ],
)
def test_structure_errors(text, message):
    assert any(message in line for line in errors_of(text)), errors_of(text)


def test_unknown_key_has_path_and_suggestion():
    errors = errors_of(proxy('upsteam = "http://x"'))
    assert (
        'server "main" > route "/v1" > backend: unknown key "upsteam" '
        '(did you mean "upstream"?)'
    ) in errors


def test_all_errors_are_collected():
    text = """
global {
  worker_processes = 0
  logging { level = "loud" }
}
server "main" {
  port = 70000
  colour = "red"
  route "/a" { type = "proxy" }
  route "/b" { type = "nope" }
}
"""
    errors = errors_of(text)
    assert len(errors) == 6, errors


@pytest.mark.parametrize(
    ("text", "path"),
    [
        (server() + "global { worker_processes = 0 }", "global > worker_processes"),
        (server() + "global { max_connections = 1.5 }", "global > max_connections"),
        (
            server() + "global { max_connections_per_ip = true }",
            "max_connections_per_ip",
        ),
        (server() + 'global { timeout = "soon" }', "global > timeout"),
        (server() + "global { timeout_keepalive = 0 }", "timeout_keepalive"),
        (server() + 'global { graceful_timeout = "-1s" }', "graceful_timeout"),
        (server() + 'global { max_body_size = "lots" }', "max_body_size"),
        (server() + "global { max_body_size = 0 }", "max_body_size"),
        (
            server() + 'global { compression_methods = ["br"] }',
            "compression_methods[0]",
        ),
        (server() + "global { compression_methods = [] }", "compression_methods"),
        (
            server() + 'global { file_cache { max_size = "1tb" } }',
            "file_cache > max_size",
        ),
        (
            server() + "global { response_cache { max_object_size = -1 } }",
            "max_object_size",
        ),
        (server() + 'global { admin { enabled = "maybe" } }', "admin > enabled"),
        (server() + "global { logging { backup_count = -1 } }", "backup_count"),
        (server() + "global { global { worker_processes = 1 } }", "global > global"),
        (server("port = 0"), "port"),
        (server("port = 65536"), "port"),
        (server('port = "http"'), "port"),
        (server('host = ""'), "host"),
        (server("host = 1"), "host"),
        (server('compression_methods = ["gzip"]'), 'unknown key "compression_methods"'),
        (server('tls { enabled = true\n key = "k" }'), 'missing required key "cert"'),
        (server('tls { enabled = true\n cert = "c" }'), 'missing required key "key"'),
        (server('tls { min_version = "SSL3" }'), "tls > min_version"),
        (server("http3 {}"), "http3: requires tls.enabled = true"),
        (server("http3 {\n enabled = false\n port = 0\n }"), "http3 > port"),
        (server('headers { set = { "Bad Name" = "v" } }'), "invalid header name"),
        (server('headers { add = { X = "a\\r\\nb" } }'), "CR or LF"),
        (server('headers { add = { X = "a\\u0000" } }'), "NUL"),
        (server('headers { remove = ["a:b"] }'), "remove[0]"),
        (server("headers { put = {} }"), 'unknown key "put"'),
        (server(route='route "/" { type = "php" }'), "type: must be one of"),
        (server(route='route "/" { path = "/x" }'), 'unknown key "path"'),
        (route('methods = ["TRACE"]'), "methods[0]"),
        (route('methods = ["FETCH"]'), "methods[0]"),
        (route("autoindex = 3"), "autoindex"),
        (route("index = [1]"), "index[0]"),
        (route('type = "proxy"'), 'requires a "backend" block'),
        (route('type = "proxy"\nbackend {}'), 'missing required key "upstream"'),
        (route('type = "fastcgi"'), 'requires a "fastcgi" block'),
        (route('type = "fastcgi"\nfastcgi {}'), 'missing required key "address"'),
        (route('type = "raw"'), 'requires a "respond" block'),
        (route('type = "raw"\nrespond { status = 200 }'), 'required key "body"'),
        (route('type = "raw"\nrespond {\n status = 99\n body = ""\n }'), "status"),
        (route('type = "redirect"'), 'requires a "redirect" block'),
        (route('type = "redirect"\nredirect { url = "/" }'), 'required key "code"'),
        (
            route('type = "redirect"\nredirect {\n url = "/"\n code = 300\n }'),
            "redirect > code: must be one of 301, 302, 303, 307, 308",
        ),
        ('server "main" { route "/" {} }', 'static route requires "root"'),
        (route("cache {}"), "only allowed on proxy and fastcgi"),
        (route('security { ip_allow = ["10.0.0.0/33"] }'), "ip_allow[0]"),
        (route('security { ip_allow = ["example.com"] }'), "ip_allow[0]"),
        (route('security { ip_allow = ["10.0.0.0/8"] }'), "deny_all"),
        (proxy(extra='cache { default_ttl = "x" }'), "cache > default_ttl"),
        (proxy('timeout = "0s"'), "backend > timeout"),
        (proxy('ssrf_allow = ["10.0.0.0/99"]'), "ssrf_allow[0]"),
        (proxy('ssrf_allow = ["300.1.1.1"]'), "ssrf_allow[0]"),
        (proxy('ssrf_allow = ["bad host"]'), "ssrf_allow[0]"),
        (fastcgi('front_controller = "index.php"'), "front_controller"),
        (fastcgi('script_extensions = ["php"]'), "script_extensions[0]"),
        (fastcgi('params = { "A B" = "1" }'), "invalid parameter name"),
        (fastcgi("max_connections = 0"), "max_connections"),
    ],
)
def test_schema_errors(text, path):
    errors = errors_of(text)
    assert len(errors) == 1 and path in errors[0], errors


@pytest.mark.parametrize(
    "upstream",
    [
        "example.com",
        "ftp://example.com",
        "http://",
        "http://:80",
        "http://host:99999",
        "http://host:0",
        "http://a b",
        "http://[::1",
    ],
)
def test_invalid_upstream(upstream):
    assert "upstream" in errors_of(proxy(f'upstream = "{upstream}"'))[0]


@pytest.mark.parametrize(
    "address", ["unix:/run/php.sock", "127.0.0.1:9000", "php:9000", "[::1]:9000"]
)
def test_valid_fastcgi_address(address):
    parse_config(fastcgi(f'address = "{address}"'))


@pytest.mark.parametrize(
    "address",
    ["unix:", "unix:run/php.sock", "localhost", "host:0", "host:70000", "::1:9000", ""],
)
def test_invalid_fastcgi_address(address):
    assert "address" in errors_of(fastcgi(f'address = "{address}"'))[0]


def test_fastcgi_requires_server_root_to_check_scripts():
    text = """
server "a" {
  route "/" {
    type = "fastcgi"
    fastcgi {
      address = "127.0.0.1:9000"
      root = "/srv"
    }
  }
}
"""
    assert "check_script = false" in errors_of(text)[0]
    parse_config(text.replace('root = "/srv"', "check_script = false"))


def test_http3_port_conflict():
    block = 'tls {\n enabled = true\n cert = "c"\n key = "k"\n }\nhttp3 { port = 9443 }'
    text = (
        f'server "a" {{\n port = 1\n {block}\n }}\n'
        f'server "b" {{\n port = 2\n {block}\n }}\n'
    )
    assert "HTTP/3 UDP port 9443" in errors_of(text)[0]


@pytest.mark.parametrize("name", ["http3", "cache"])
def test_empty_block_enables_feature(tmp_path, name):
    if name == "http3":
        tls = 'tls {\n enabled = true\n cert = "c"\n key = "k"\n }\n'
        assert load(tmp_path, server(tls + "http3 {}")).servers[0].http3.enabled
    else:
        config = load(tmp_path, proxy(extra="cache {}"))
        assert config.servers[0].routes[0].cache.enabled


def test_null_is_unset(tmp_path):
    config = load(tmp_path, server("port = null\nheaders = null"))
    assert config.servers[0].port == 80


@pytest.mark.parametrize(
    ("text", "position"),
    [
        ('server "a" {\n  port = }\n}\n', ":2:"),
        ('server "a" {\n  route /x {}\n}\n', ":2:9:"),
        ('a = "unterminated', ":1:"),
        ('{"server": }', ":1:12:"),
    ],
)
def test_syntax_error_has_position(tmp_path, text, position):
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, text)
    (message,) = caught.value.errors
    assert f"server.hcl{position}" in message and "\n" not in message


@pytest.mark.parametrize("text", ["a = " + "[" * 3000 + "]" * 3000, '{"a":' * 100000])
def test_deep_nesting_is_config_error(text):
    errors_of(text)


def test_missing_file_is_config_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "none.hcl")


# --- JSON -----------------------------------------------------------------


def test_json_form(tmp_path):
    data = {
        "server": {"a": {"port": 81, "root": ".", "route": {"/": {"type": "static"}}}}
    }
    config = load(tmp_path, json.dumps(data))
    assert config.servers[0].routes[0].path == "/"


def test_json_is_validated_and_not_interpolated():
    assert 'unknown key "prot"' in errors_of('{"server": {"a": {"prot": 1}}}')[0]
    assert "duplicate key" in errors_of('{"server": {"a": {}, "a": {}}}')[0]
    text = '{"server": {"a": {"host": "${x}"}}}'
    assert parse_config(text)["server"]["a"]["host"] == "${x}"


def _full_config() -> str:
    return r"""
global {
  worker_processes = 2
  max_body_size = "64MB"
  compression_methods = ["ZSTD"]
  global { ban_list_file = "ban.txt" }
  logging {
    level = "debug"
    max_bytes = "1MB"
    access_format = "%(remote_addr)s \"$${x}\""
  }
  file_cache { revalidate = "500ms" }
  response_cache { max_size = "1g" }
  admin { socket = "a.sock" }
}
server "a" {
  port = 8443
  root = "."
  tls {
    enabled = true
    cert = "c"
    key = "k"
    min_version = "tls1_3"
  }
  http3 {}
  headers {
    add = { X-A = "1" }
    remove = "X-B"
  }
  route "/p/" {
    type = "proxy"
    methods = ["get"]
    backend {
      upstream = "https://example.com:8/x"
      ssrf_allow = "10.0.0.1"
      headers {
        set = { Host = "$host" }
      }
    }
    cache {}
    security {
      deny_all = true
      ip_allow = "10.0.0.0/8"
    }
  }
  route "/f" {
    type = "fastcgi"
    fastcgi {
      address = "unix:/s"
      params {
        A = 1
      }
    }
  }
}
"""


@pytest.mark.parametrize(
    "path",
    [
        None,
        PROJECT_ROOT / "test-assets" / "config" / "example.hcl",
        PROJECT_ROOT / "deploy" / "vm" / "myhttpserver.hcl",
    ],
    ids=["full", "example", "deploy"],
)
def test_real_configs_and_json_round_trip(tmp_path, path):
    text = _full_config() if path is None else path.read_text(encoding="utf-8")
    text = text.replace("__DOMAIN__", "example.org")
    direct = load(tmp_path, text)
    dumped = json.dumps(parse_config(text))
    assert load(tmp_path, dumped) == direct
    assert parse_config(dumped) == parse_config(text)


def test_normalized_values(tmp_path):
    config = load(tmp_path, _full_config())
    settings, main = config.global_settings, config.servers[0]
    assert settings.max_body_size == 64 * 1024 * 1024
    assert settings.logging.max_bytes == 1024 * 1024
    assert settings.logging.access_format == '%(remote_addr)s "${x}"'
    assert settings.ban_list_file == "ban.txt"
    assert main.compression_methods == ["zstd"]
    assert main.tls.min_version == "TLS1.3"
    assert main.headers.remove == ["X-B"]
    routes = {r.path: r for r in main.routes}
    assert routes["/p"].methods == ["GET"]
    assert routes["/p"].security.ip_allow == ["10.0.0.0/8"]
    assert routes["/p"].backend.headers.add == {"Host": "$host"}
    assert routes["/f"].fastcgi.params == {"A": "1"}


@pytest.mark.parametrize(
    ("check", "model", "extra", "not_keys"),
    [
        (config_loader.GLOBAL, config_model.GlobalConfig, {"global"}, set()),
        (config_loader.LOGGING, config_model.LoggingConfig, set(), set()),
        (config_loader.TLS, config_model.TlsConfig, set(), set()),
        (config_loader.BACKEND, config_model.BackendConfig, set(), set()),
        (config_loader.FASTCGI, config_model.FastCGIConfig, set(), set()),
        (config_loader.CACHE, config_model.RouteCacheConfig, set(), set()),
        (config_loader.HTTP3, config_model.Http3Config, set(), set()),
        (config_loader.ROUTE, config_model.RouteConfig, set(), {"path"}),
    ],
)
def test_schema_matches_model(check, model, extra, not_keys):
    """config_model にフィールドが増えたら、ローダーにも追加が必要。"""
    for field in dataclasses.fields(model):
        if field.name in not_keys:
            continue
        errors: list[str] = []
        check({field.name: None}, (), errors)
        assert not any("unknown key" in e for e in errors), field.name
    for key in extra:
        errors = []
        check({key: None}, (), errors)
        assert not any("unknown key" in e for e in errors), key


# --- check_files ----------------------------------------------------------


def test_check_files(tmp_path):
    cert, key = make_self_signed_cert(tmp_path)
    ban = tmp_path / "ban.txt"
    ban.write_text("")

    def config(cert_path, key_path, root, ban_path):
        return load(
            tmp_path,
            f"""
global {{ ban_list_file = "{ban_path}" }}
server "a" {{
  root = "{root}"
  tls {{
    enabled = true
    cert = "{cert_path}"
    key = "{key_path}"
  }}
}}
""",
        )

    assert check_files(config(cert, key, tmp_path, ban)) == []
    missing = tmp_path / "missing"
    problems = check_files(config(missing, tmp_path, ban, missing))
    assert [p.split(": ")[0] for p in problems] == [
        "global > ban_list_file",
        'server "a" > root',
        'server "a" > tls > cert',
        'server "a" > tls > key',
    ]


# --- ドキュメントの例 -----------------------------------------------------


def _doc_examples() -> list[str]:
    text = DOC_PATH.read_text(encoding="utf-8")
    return re.findall(r"^```hcl\n(.*?)^```$", text, re.MULTILINE | re.DOTALL)


def test_doc_has_examples():
    assert len(_doc_examples()) >= 6


@pytest.mark.parametrize("index", range(len(_doc_examples())))
def test_doc_example_loads(tmp_path, monkeypatch, index):
    monkeypatch.delenv("APP_UPSTREAM", raising=False)
    assert load(tmp_path, _doc_examples()[index]).servers
