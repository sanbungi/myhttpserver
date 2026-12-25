"""nginx の設定ファイルをそのまま読ませる。

期待する値を書いた表に加えて、nginx が入っていれば、同じ設定で動かした本物とも比べる。
"""

import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from email.utils import parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.fcgi_responder import responder_thread
from tests.harness import (
    BINARY,
    free_port,
    make_self_signed_cert,
    run_server,
    stop_process_group,
    wait_for_port,
)

NGINX = shutil.which("nginx") or shutil.which("nginx", path="/usr/sbin")

MAIN = """
# comment; with {{ symbols }}
user nobody;
worker_processes 2;
daemon off;
pid {dir}/nginx.pid;
error_log {dir}/error.log;
events {{ worker_connections 512; multi_accept on; }}

http {{
    sendfile on;
    tcp_nopush on;
    types_hash_max_size 2048;
    include mime.types;
    default_type text/plain;
    access_log off;
    client_body_temp_path {dir}/tmp-body;
    proxy_temp_path {dir}/tmp-proxy;
    fastcgi_temp_path {dir}/tmp-fastcgi;
    uwsgi_temp_path {dir}/tmp-uwsgi;
    scgi_temp_path {dir}/tmp-scgi;
    proxy_cache_path {dir}/cache levels=1:2 keys_zone=pages:1m max_size=10m inactive=60m;
    limit_req_zone $binary_remote_addr zone=slow:1m rate=1r/m;

    map $uri $moved {{
        default      "";
        /old-page    /new-page;
        ~^/legacy/   /legacy-home;
    }}
    map $http_upgrade $connection_upgrade {{ default upgrade; '' close; }}
    map $arg_m $mapped {{ default "from map"; }}

    upstream app {{
        least_conn;
        server 127.0.0.1:{origin} max_fails=0;
        server 127.0.0.1:{unused} backup;
        keepalive 8;
    }}

    include conf.d/*.conf;
    include sites-enabled/*;
}}
"""

SITE = r"""
server {
    listen 127.0.0.1:PORT;
    server_name example.test www.example.test;
    root site;
    index index.html;
    error_page 404 /404.html;
    add_header X-Server main;

    if ($moved) { return 301 $moved; }
    set $picked "@DIRECTORY@/$arg_root";
    if ($arg_root = "") { set $picked "@DIRECTORY@/other"; }

    location / { }
    location = /exact { return 200 "exact $uri\n"; }
    location /prefix { return 200 "prefix $uri [$args]"; }
    location ^~ /static/ { expires 1h; add_header X-Static "a b"; }
    location ~* \.(txt|css)$ { add_header X-Regex $1; }
    location /alias/ { alias other/; }
    location = /single { alias other/a.txt; }

    location /api/ {
        proxy_pass http://app/v1/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Dropped "";
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_hide_header X-Hidden;
    }
    location /keep/ { proxy_pass http://app; }
    location /moved/ { proxy_pass http://app/redirect/; }
    location /fixed/ {
        set $backend http://127.0.0.1:ORIGIN;
        proxy_pass $backend;
    }
    location /inner-rewrite/ {
        rewrite ^/inner-rewrite/(.*)$ /inner/$1 break;
        proxy_pass http://app/ignored/;
    }
    location /intercept/ {
        proxy_pass http://app/status/;
        proxy_intercept_errors on;
        error_page 500 502 /50x.html;
        error_page 503 =200 /empty.txt;
    }
    location /passed/ { proxy_pass http://app/status/; error_page 500 /50x.html; }

    location ~ ^/user/(\d+)$ { return 200 "user $1"; }
    location ~ ^/re/(?<name>\w+) { return 200 "name $name"; }
    location /rw/ { rewrite ^/rw/(.*)$ /prefix/$1?x=1 last; }
    location /rwq/ { rewrite ^/rwq/(.*)$ /prefix/$1? last; }
    location /brk/ { rewrite ^/brk/(.*)$ /static/$1 break; }
    location /perm/ { rewrite ^/perm/(.*)$ /new/$1 permanent; }
    location /redirect/ { return 302 https://$host$request_uri; }
    location /loop { rewrite ^ /loop last; }

    location /secret/ { internal; }
    location /denied { deny all; }
    location /allowed { allow 127.0.0.1; deny all; return 204; }
    location /auth/ { auth_basic "members"; auth_basic_user_file htpasswd; }
    location /any/ {
        satisfy any; allow 127.0.0.1; deny all;
        auth_basic "members"; auth_basic_user_file htpasswd;
    }

    location /try/ { try_files $uri $uri/ /prefix/fallback?from=$uri; }
    location /named/ { try_files $uri @app; }
    location @app { proxy_pass http://app; add_header X-Via named; }
    location /gone/ { try_files $uri =410; }
    location /list/ { autoindex on; }
    location ^~ /charset/ { charset koi8-r; }
    location ^~ /charset/off/ { charset off; }
    location ^~ /charset/more/ { charset utf-8; charset_types text/css; }
    location /epoch/ { expires epoch; }
    location /past/ { expires -1; }
    location /far/ { expires max; add_header Cache-Control "public"; }
    location /picked/ {
        root $picked;
        location ~ \.php$ {
            include fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass FCGI;
        }
    }
    location /picked/try/ { root $picked; try_files $uri $uri/ /prefix/none; }
    location /mapped { return 200 "$mapped"; }
    location /mapped/set { set $mapped "from set"; return 200 "$mapped"; }
    location /unasked/ { auth_request off; }

    location /nested/ {
        add_header X-Level outer;
        location ~ \.txt$ { return 200 "nested text"; }
        location /nested/deep/ { return 200 "deep"; }
        return 200 "outer";
    }
    location /only-get/ { limit_except GET { deny all; } proxy_pass http://app; }
    location /cond/ {
        if ($request_method = POST) { return 405; }
        if ($arg_a ~ ^b(.*)) { return 200 "b then $1"; }
        if ($http_user_agent ~* "(bot|spider)") { return 403; }
        if (!-f $request_filename) { return 410; }
    }
    location /small/ { client_max_body_size 10; proxy_pass http://app; }
    location /vars {
        return 200 "$scheme|$host|$request_method|$args|$arg_a|$http_x_test|$cookie_c|$server_name|$request_uri|$uri$is_args";
    }
    location /set/ {
        set $a one;
        if ($arg_two) { set $a two; }
        return 200 "${a}!";
    }
    location ~ /\.(?!well-known) { deny all; }

    # nginx より緩くなってはいけないもの
    location /satisfy/ {
        satisfy any; allow 10.0.0.0/8;
        auth_basic "members"; auth_basic_user_file htpasswd;
    }
    location ~ \.sql$ { deny all; }
    location /tree/ {
        location ^~ /tree/data/ { }
        location /tree/abcd { return 200 "inner"; }
        location = /tree/exact { return 200 "inner exact"; }
    }
    location /tree/abc { return 403; }
    location /tree/exac { return 403; }
    location /writes/ {
        limit_except GET { deny all; }
        proxy_pass http://app;
        location /writes/inner/ { proxy_pass http://app; }
    }
    location /upload/ { types { } default_type application/octet-stream; }
    location /typed/ { types { text/x-own own; } default_type text/x-other; }
    location ~ ^/admin$ { return 403; }
    location /xss/ { if ($args ~* "=\<") { return 403; } return 200 "clean"; }
    location /page-refused/ { error_page 404 =200 /denied; }
    location /page-login/ {
        auth_basic "members"; auth_basic_user_file htpasswd;
        error_page 401 /empty.html;
    }
    location = /stub { stub_status; }

    location ~ \.php$ {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param APP_ENV test;
        fastcgi_pass FCGI;
    }
}

server {
    listen 127.0.0.1:PORT;
    server_name *.wild.test ~^re\d+\.test$;
    return 200 "wild $host";
}
"""

DEFAULT = """
server {
    listen 127.0.0.1:PORT default_server;
    server_name _;
    return 200 "default";
}
"""

MIME = "types { text/html html; text/css css; text/plain txt; application/javascript js; }\n"

FASTCGI_PARAMS = """
fastcgi_param QUERY_STRING $query_string;
fastcgi_param REQUEST_METHOD $request_method;
fastcgi_param CONTENT_TYPE $content_type;
fastcgi_param CONTENT_LENGTH $content_length;
fastcgi_param SCRIPT_NAME $fastcgi_script_name;
fastcgi_param REQUEST_URI $request_uri;
fastcgi_param DOCUMENT_URI $document_uri;
fastcgi_param DOCUMENT_ROOT $document_root;
fastcgi_param SERVER_PROTOCOL $server_protocol;
fastcgi_param REQUEST_SCHEME $scheme;
fastcgi_param HTTPS $https if_not_empty;
fastcgi_param GATEWAY_INTERFACE CGI/1.1;
fastcgi_param REMOTE_ADDR $remote_addr;
fastcgi_param SERVER_PORT $server_port;
fastcgi_param SERVER_NAME $server_name;
fastcgi_param REDIRECT_STATUS 200;
"""


class _Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        port = self.server.server_address[1]
        status, headers = 200, {"X-Hidden": "1", "Content-Type": "application/json"}
        if self.path.startswith("/v1/status/") or self.path.startswith("/status/"):
            status = int(self.path.rsplit("/", 1)[1])
        elif self.path.startswith("/redirect/"):
            status = 302
            headers["Location"] = {
                "own": "http://app/redirect/next",
                "path": "/elsewhere",
            }.get(self.path.rsplit("/", 1)[1], f"http://127.0.0.1:{port}/x")
        seen = {k.lower(): v for k, v in self.headers.items()}
        shown = ("host", "x-real-ip", "x-forwarded-for", "x-dropped", "x-kept")
        content = json.dumps(
            {
                "method": self.command,
                "path": self.path,
                "headers": {name: seen.get(name) for name in shown},
                "body": body.decode(),
            }
        ).encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_GET

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def origin():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


def write_tree(directory, files):
    for name, text in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


SITE_FILES = {
    "site/index.html": "home",
    "site/404.html": "custom not found",
    "site/50x.html": "custom error",
    "site/empty.txt": "empty",
    "site/style.css": "body{}",
    "site/static/a.txt": "static a",
    "site/static/sub/index.html": "static sub",
    "site/try/file.html": "try file",
    "site/try/dir/index.html": "try dir",
    "site/named/there.html": "named there",
    "site/secret/x.html": "secret",
    "site/auth/x.html": "for members",
    "site/any/x.html": "for any",
    "site/cond/x.html": "cond",
    "site/.env.html": "hidden",
    "site/app.php": "<?php",
    "site/empty.html": "log in",
    "site/satisfy/x.html": "for members",
    "site/tree/data/x.sql": "dump",
    "site/tree/data/x.txt": "data",
    "site/upload/evil.html": "<script>",
    "site/typed/a.own": "own",
    "site/typed/a.html": "other",
    "other/a.txt": "other a",
    "other/deep/b.html": "other b",
    "site/list/x.txt": "listed",
    "site/unasked/x.html": "unasked",
    "site/charset/a.html": "koi8",
    "site/charset/a.css": "koi8",
    "site/charset/off/a.html": "bytes",
    "site/charset/more/a.html": "utf-8",
    "site/charset/more/a.css": "utf-8",
    "site/epoch/index.html": "epoch",
    "site/past/index.html": "past",
    "site/far/index.html": "far",
    "other/picked/index.html": "picked other",
    "other/picked/try/dir/index.html": "tried",
    "second/picked/index.html": "picked second",
}


def configuration(directory, port, origin, fcgi):
    def fill(text):
        text = text.replace("PORT", str(port)).replace("ORIGIN", str(origin))
        return text.replace("FCGI", fcgi).replace("@DIRECTORY@", str(directory))

    write_tree(
        directory,
        SITE_FILES
        | {
            "mime.types": MIME,
            "fastcgi_params": FASTCGI_PARAMS,
            # 同じ名前は、最初の行 (secret) だけが有効。次の行は wrong
            "htpasswd": "alice:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n"
            "alice:{SHA}pLSKgc2rHhpd03kH1shcocYd3Hw=\n",
            "conf.d/site.conf": fill(SITE),
            "sites-enabled/default": fill(DEFAULT),
        },
    )
    return MAIN.format(dir=directory, origin=origin, unused=free_port())


@pytest.fixture(scope="module")
def ports(tmp_path_factory, origin):
    """(このサーバーのポート, nginx のポートか None)。"""
    with responder_thread() as (_, fcgi):
        ours, theirs = (tmp_path_factory.mktemp(name) for name in ("ours", "theirs"))
        port = free_port()
        text = configuration(ours, port, origin, fcgi)
        with run_server(text, ours, port, name="nginx.conf"):
            if NGINX is None:
                yield port, None, ours, theirs
                return
            other = free_port()
            (theirs / "nginx.conf").write_text(configuration(theirs, other, origin, fcgi))
            nginx = subprocess.Popen(
                [NGINX, "-p", str(theirs), "-c", str(theirs / "nginx.conf")],
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            try:
                wait_for_port(other, nginx)
                yield port, other, ours, theirs
            finally:
                stop_process_group(nginx)


def ask(port, path, headers=None, method="GET", body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, body, {"Host": "example.test"} | (headers or {}))
        response = connection.getresponse()
        return response.status, response, response.read().decode()
    finally:
        connection.close()


BASIC = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}
WRONG = {"Authorization": "Basic YWxpY2U6d3Jvbmc="}

# (リクエスト, 期待するステータス, 本文に含まれるもの, 期待するヘッダー)
CASES = [
    (("/",), 200, "home", {"X-Server": "main"}),
    (("/index.html",), 200, "home", {}),
    (("/none",), 404, "custom not found", {"X-Server": None}),
    (("/old-page",), 301, None, {"Location": "/new-page"}),
    (("/legacy/a/b",), 301, None, {"Location": "/legacy-home"}),
    (("/exact",), 200, "exact /exact\n", {}),
    (("/exact/",), 404, None, {}),
    (("/prefixed/%61?q=1",), 200, "prefix /prefixed/a [q=1]", {}),
    (("/static/a.txt",), 200, "static a", {"X-Static": "a b", "X-Server": None, "X-Regex": None}),
    (("/static/a.txt",), 200, None, {"Cache-Control": "max-age=3600"}),
    (("/static/sub",), 301, None, {}),
    (("/static/sub/",), 200, "static sub", {}),
    (("/style.css",), 200, "body{}", {"X-Regex": "css"}),
    (("/STYLE.CSS",), 404, None, {}),
    (("/alias/a.txt",), 404, "custom not found", {}),  # 正規表現の location が優先
    (("/alias/deep/b.html",), 200, "other b", {}),
    (("/single",), 200, "other a", {}),
    (("/api",), 301, None, {}),
    (("/api/x%20y?q=%2F",), 200, '"path": "/v1/x%20y?q=%2F"', {"X-Hidden": None}),
    (("/api/", {"X-Dropped": "1", "X-Kept": "1"}), 200, '"x-dropped": null, "x-kept": "1"', {}),
    (("/api/h", {"X-Forwarded-For": "1.1.1.1"}), 200, '"1.1.1.1, 127.0.0.1"', {}),
    (("/keep/a/../b//c?d",), 200, None, {}),
    (("/keep/%7Euser",), 200, '"path": "/keep/%7Euser"', {"X-Hidden": "1"}),
    (("/keep/x",), 200, '"host": "app"', {}),
    (("/moved/own",), 302, None, {"Location": "/moved/next"}),
    (("/moved/path",), 302, None, {"Location": "/elsewhere"}),
    (("/fixed/y",), 200, '"path": "/fixed/y"', {}),
    (("/inner-rewrite/a%20b?c=1",), 200, '"path": "/inner/a%20b?c=1"', {}),
    (("/intercept/500",), 500, "custom error", {}),
    (("/intercept/503",), 200, "empty", {}),
    (("/intercept/404",), 404, '"path": "/status/404"', {}),
    (("/passed/500",), 500, '"path": "/status/500"', {}),
    (("/user/42",), 200, "user 42", {}),
    (("/user/42x",), 404, None, {}),
    (("/re/word/more",), 200, "name word", {}),
    (("/rw/a?b=2",), 200, "prefix /prefix/a [x=1&b=2]", {}),
    (("/rwq/a?b=2",), 200, "prefix /prefix/a []", {}),
    (("/brk/sub/",), 200, "static sub", {}),
    (("/perm/a%20b?c=1",), 301, None, {}),
    (("/redirect/a?b",), 302, None, {"Location": "https://example.test/redirect/a?b"}),
    (("/loop",), 500, None, {}),
    (("/secret/x.html",), 404, None, {}),
    (("/denied",), 403, None, {}),
    (("/allowed",), 204, None, {}),
    (("/auth/x.html",), 401, None, {}),
    (("/auth/x.html", WRONG), 401, None, {}),
    (("/auth/x.html", BASIC), 200, "for members", {}),
    (("/any/x.html",), 200, "for any", {}),
    (("/try/file.html",), 200, "try file", {}),
    (("/try/dir/",), 200, "try dir", {}),
    (("/try/zzz",), 200, "prefix /prefix/fallback [from=/try/zzz]", {}),
    (("/named/there.html",), 200, "named there", {"X-Via": None}),
    (("/named/else",), 200, '"path": "/named/else"', {"X-Via": "named"}),
    (("/gone/x",), 410, None, {}),
    # "/" の無いディレクトリをそのまま返すと、相対リンクが壊れる
    (("/try/dir",), 301, None, {"Location": "/try/dir/"}),
    (("/try/dir?a=1",), 301, None, {"Location": "/try/dir/?a=1"}),
    (("/try/file.html/",), 200, "prefix /prefix/fallback [from=/try/file.html/]", {}),
    (("/try/",), 403, None, {}),
    (("/list",), 301, None, {"Location": "/list/"}),
    (("/list/",), 200, None, {}),
    (("/tree/data",), 301, None, {"Location": "/tree/data/"}),
    # 文字コードは、設定に書かれたときだけ付ける
    (("/try/file.html",), 200, None, {"Content-Type": "text/html"}),
    (("/style.css",), 200, None, {"Content-Type": "text/css"}),
    (("/exact",), 200, None, {"Content-Type": "text/plain"}),
    (("/charset/a.html",), 200, None, {"Content-Type": "text/html; charset=koi8-r"}),
    (("/charset/a.css",), 200, None, {"Content-Type": "text/css"}),
    (("/charset/off/a.html",), 200, None, {"Content-Type": "text/html"}),
    (("/charset/more/a.html",), 200, None, {"Content-Type": "text/html; charset=utf-8"}),
    (("/charset/more/a.css",), 200, None, {"Content-Type": "text/css; charset=utf-8"}),
    (("/epoch/",), 200, "epoch", {"Expires": "Thu, 01 Jan 1970 00:00:01 GMT"}),
    (("/past/",), 200, "past", {"Cache-Control": "no-cache"}),
    (("/far/",), 200, "far", {"Cache-Control": "max-age=315360000, public"}),
    # 変数で決まる root
    (("/picked/",), 200, "picked other", {}),
    (("/picked/?root=second",), 200, "picked second", {}),
    (("/picked/none?root=second",), 404, None, {}),
    (("/picked/try/dir/",), 200, "tried", {}),
    (("/picked/try/dir",), 301, None, {"Location": "/picked/try/dir/"}),
    (("/picked/x.php?root=second",), 200, '/second/picked/x.php"', {}),
    (("/mapped",), 200, "from map", {}),
    (("/mapped/set",), 200, "from set", {}),
    (("/unasked/x.html",), 200, "unasked", {}),
    (("/nested/x",), 200, "outer", {"X-Level": "outer"}),
    (("/nested/x.txt",), 200, "nested text", {"X-Level": "outer"}),
    (("/nested/deep/x",), 200, "deep", {}),
    (("/only-get/x",), 200, '"method": "GET"', {}),
    (("/cond/x.html",), 200, "cond", {}),
    (("/cond/x.html", {}, "POST"), 405, None, {}),
    (("/cond/x.html?a=bcd",), 200, "b then cd", {}),
    (("/cond/x.html", {"User-Agent": "GoogleBot"}), 403, None, {}),
    (("/cond/none",), 410, None, {}),
    (("/small/x", {}, "POST", "12345"), 200, '"body": "12345"', {}),
    (("/small/x", {}, "POST", "x" * 11), 413, None, {}),
    (
        ("/vars/%61?a=1&b", {"X-Test": "t", "Cookie": "c=d"}),
        200,
        "http|example.test|GET|a=1&b|1|t|d|example.test|/vars/%61?a=1&b|/vars/a?",
        {},
    ),
    (("/satisfy/x.html",), 401, None, {}),
    (("/satisfy/x.html", BASIC), 200, "for members", {}),
    (("/tree/data/x.sql",), 403, None, {}),
    (("/tree/data/x.txt",), 200, "data", {}),
    (("/tree/abcd",), 403, None, {}),
    (("/tree/exact",), 403, None, {}),
    (("/writes/x",), 200, '"method": "GET"', {}),
    (("/writes/x", {}, "OPTIONS"), 403, None, {}),
    (("/writes/x", {}, "POST"), 403, None, {}),
    (("/writes/inner/x", {}, "POST"), 200, '"method": "POST"', {}),
    (("/upload/evil.html",), 200, None, {"Content-Type": "application/octet-stream"}),
    (("/typed/a.own",), 200, None, {}),
    (("/typed/a.html",), 200, None, {"Content-Type": "text/x-other"}),
    (("/admin",), 403, None, {}),
    (("/admin%0a",), 403, None, {}),
    (("/xss/?a=<script>",), 403, None, {}),
    (("/xss/?a=script",), 200, "clean", {}),
    (("/page-refused/x",), 403, None, {}),
    (("/page-login/x",), 401, "log in", {}),
    (("/set/",), 200, "one!", {}),
    (("/set/?two=1",), 200, "two!", {}),
    (("/.env.html",), 403, None, {}),
    (("/app.php?q=1",), 200, '"APP_ENV": "test"', {}),
    (("/", {"Host": "a.wild.test"}), 200, "wild a.wild.test", {}),
    (("/", {"Host": "re12.test"}), 200, "wild re12.test", {}),
    (("/", {"Host": "WWW.Example.test:81"}), 200, "home", {}),
    (("/", {"Host": "unknown.test"}), 200, "default", {}),
]


def name_of(case):
    request = case[0]
    return " ".join(str(part)[:40] for part in request)


@pytest.mark.parametrize("case", CASES, ids=name_of)
def test_behaves_as_configured(ports, case):
    request, status, body, headers = case
    port, other, ours, theirs = ports
    got = ask(port, *request)
    assert got[0] == status, got[2]
    if body is not None:
        assert body in got[2]
    for name, value in headers.items():
        assert got[1].getheader(name) == value, name
    if other is None:
        return

    def comparable(answer, own_port, directory):
        status, response, text = answer
        text = text.replace(str(directory), "DIR").replace(str(own_port), "OWN")
        if body is None:
            text = None
        elif text.startswith('{"params"'):
            params = json.loads(text)["params"]
            # 空の値を渡すか省くかは、どちらでもよい
            params["CONTENT_LENGTH"] = params["CONTENT_LENGTH"] or "0"
            params = {k: v for k, v in params.items() if v}
            for name in ("SERVER_SOFTWARE", "SERVER_ADDR", "REMOTE_PORT", "HTTP_CONNECTION"):
                params.pop(name, None)
            text = params
        shown = {}
        for name in (
            "Location",
            "Content-Type",
            "Cache-Control",
            "X-Server",
            "X-Static",
            "X-Regex",
            "X-Level",
        ):
            shown[name] = response.getheader(name)
        expires = response.getheader("Expires")
        if expires is not None:
            # 比べる 2 つを受け取るまでに、1 秒は進みうる
            date = parsedate_to_datetime(expires).timestamp()
            shown["Expires"] = round((date - time.time()) / 60) if date > 1e9 else date
        # nginx は絶対 URL で、このサーバーはパスで答える
        prefix = "http://example.test"
        for start in (f"{prefix}:{own_port}/", f"{prefix}/"):
            if (shown["Location"] or "").startswith(start):
                shown["Location"] = "/" + shown["Location"][len(start) :]
        # 一覧とエラーページは、それぞれのサーバーが作る
        own_page = status != 200 or "Index of" in answer[2]
        shown["Content-Type"] = None if own_page else shown["Content-Type"]
        return status, shown, text

    expected = comparable(ask(other, *request), other, theirs)
    assert comparable(got, port, ours) == expected


def test_a_login_page_still_asks_for_the_password(ports):
    _, response, _ = ask(ports[0], "/page-login/x")
    assert response.getheader("WWW-Authenticate").startswith('Basic realm="members"')


def test_stub_status_has_the_format_of_nginx(ports):
    pattern = re.compile(
        r"Active connections: \d+ \nserver accepts handled requests\n \d+ \d+ \d+ \n"
        r"Reading: \d+ Writing: \d+ Waiting: \d+ \n"
    )
    for port in filter(None, ports[:2]):
        assert pattern.fullmatch(ask(port, "/stub")[2])


def test_keepalive_and_other_ignored_settings_are_reported(tmp_path, origin):
    port = free_port()
    (tmp_path / "nginx.conf").write_text(configuration(tmp_path, port, origin, "127.0.0.1:9"))
    result = subprocess.run(
        [BINARY, "check", "--config", "nginx.conf"], cwd=tmp_path, capture_output=True, text=True
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "no effect here" in output and "tcp_nopush" in output
    assert "cached in memory" in output


@pytest.mark.parametrize(
    "text, message",
    [
        ("location / { auth_request /auth; }", '"auth_request" is unknown or not supported'),
        ("ssl_verify_client on;", '"ssl_verify_client" is unknown or not supported'),
        ("location / { proxy_pass http://$host; }", "variables in proxy_pass"),
        ("location / { return 200 $nope; }", 'variable "$nope" is not supported'),
        ("location / { if ($a) { proxy_pass http://b; } } set $a 1;", 'not supported inside "if"'),
        ("location / { } location / { }", 'duplicate location "/"'),
        ("location ~ ( { }", "invalid regular expression"),
        ("limit_req zone=none;", 'unknown limit_req_zone "none"'),
        ("root /srv/$host; autoindex on;", 'does not work with variables in "root"'),
        ("location / { root $document_root/a; }", '"root" refers to itself'),
        ("source_charset koi8-r; charset utf-8;", "converting between character sets"),
        ("set $uri /a;", '"$uri" cannot be changed'),
        ("include none.conf;", 'cannot include "none.conf"'),
    ],
)
def test_unsupported_directives_are_errors_with_a_place(tmp_path, text, message):
    (tmp_path / "a.conf").write_text(f"server {{\n  listen 8080;\n  {text}\n}}\n")
    result = subprocess.run(
        [BINARY, "check", "--config", "a.conf"], cwd=tmp_path, capture_output=True, text=True
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert message in output
    assert "a.conf:3" in output or "a.conf:" in output


def test_hcl_includes_hcl_and_nginx_files(tmp_path, origin):
    port, other = free_port(), free_port()
    write_tree(
        tmp_path,
        {
            "site/index.html": "from hcl",
            "parts/b.hcl": f'''
upstream "app" {{ servers = ["127.0.0.1:{origin}"] }}
server "included" {{
  port = {port}
  server_names = ["two.test"]
  route "/" {{
    type = "proxy"
    backend {{ upstream = "http://app" }}
  }}
}}
''',
            "nginx/legacy.conf": f"""
server {{ listen 127.0.0.1:{other}; location / {{ return 200 "from nginx"; }} }}
""",
        },
    )
    text = f"""
include = ["parts/*.hcl", "nginx/*.conf"]
global {{ admin {{ socket = "{tmp_path}/admin.sock" }} }}
server "main" {{
  port = {port}
  default_server = true
  root = "site"
  route "/" {{ type = "static" }}
}}
"""
    with run_server(text, tmp_path, port):
        wait_ready = ask(other, "/")
        assert wait_ready[2] == "from nginx"
        assert ask(port, "/")[2] == "from hcl"
        assert '"path": "/x"' in ask(port, "/x", {"Host": "two.test"})[2]


def test_https_and_http_share_a_name(tmp_path):
    import ssl
    import urllib.request

    make_self_signed_cert(tmp_path)
    port, secure = free_port(), free_port()
    text = f"""
server {{ listen 127.0.0.1:{port}; server_name localhost; return 301 https://$host:{secure}$request_uri; }}
server {{
    listen 127.0.0.1:{secure} ssl;
    http2 on;
    server_name localhost;
    ssl_certificate server.crt;
    ssl_certificate_key server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    add_header Strict-Transport-Security "max-age=63072000" always;
    location / {{ return 200 "secure $https $scheme"; }}
}}
"""
    with run_server(text, tmp_path, port, name="site.conf"):
        context = ssl.create_default_context(cafile=str(tmp_path / "server.crt"))
        with urllib.request.urlopen(f"http://localhost:{port}/a", context=context) as response:
            assert response.read() == b"secure on https"
            assert response.headers["Strict-Transport-Security"] == "max-age=63072000"


def test_a_computed_root_stays_inside(tmp_path):
    write_tree(tmp_path, {"sites/a/x.txt": "a", "x.txt": "outside"})
    port = free_port()
    text = f"""
server {{
    listen 127.0.0.1:{port};
    location / {{ root {tmp_path}/sites/$arg_site; }}
    location /free {{ root $arg_site; }}
    location /check {{
        root {tmp_path}/sites/$arg_site;
        if (-f $document_root/x.txt) {{ return 200 "found"; }}
        return 200 "none";
    }}
}}
"""
    with run_server(text, tmp_path, port, name="site.conf"):
        assert ask(port, "/x.txt?site=a")[2] == "a"
        for site in ("..", "a/../..", "../sites/a", "none", "a%00"):
            assert ask(port, f"/x.txt?site={site}")[0] == 404, site
            assert ask(port, f"/free?site={site}")[0] == 404, site
        assert ask(port, "/check?site=a")[2] == "found"
        assert ask(port, "/check?site=..")[2] == "none"


def test_a_server_without_a_certificate_can_refuse_handshakes(tmp_path, origin):
    """nginx-proxy が書き出す形。"""
    import ssl

    make_self_signed_cert(tmp_path)
    port, secure = free_port(), free_port()
    text = f"""
upstream *.wild.test-8f6e {{ server 127.0.0.1:{origin}; }}
server {{
    listen 127.0.0.1:{port};
    listen 127.0.0.1:{secure} ssl default_server;
    server_name _;
    ssl_reject_handshake on;
    return 503;
}}
server {{
    listen 127.0.0.1:{port};
    listen 127.0.0.1:{secure} ssl;
    server_name *.wild.test;
    ssl_certificate server.crt;
    ssl_certificate_key server.key;
    location / {{ proxy_pass http://*.wild.test-8f6e; }}
}}
"""
    context = ssl._create_unverified_context()

    def handshake(name):
        with socket.create_connection(("127.0.0.1", secure), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=name) as stream:
                return stream.version()

    with run_server(text, tmp_path, port, name="site.conf"):
        assert ask(port, "/", {"Host": "other.test"})[0] == 503
        status, _, body = ask(port, "/a", {"Host": "x.wild.test"})
        assert (status, json.loads(body)["path"]) == (200, "/a")
        assert json.loads(body)["headers"]["host"] == "*.wild.test-8f6e"
        assert handshake("x.wild.test") == "TLSv1.3"
        for name in ("other.test", None):
            with pytest.raises((ssl.SSLError, ConnectionError)):
                handshake(name)


@pytest.mark.skipif(not os.path.isdir("/etc/nginx"), reason="nginx is not installed")
def test_reads_the_distribution_config():
    result = subprocess.run(
        [BINARY, "check", "--config", "/etc/nginx/nginx.conf"], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr
