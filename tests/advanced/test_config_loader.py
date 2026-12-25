"""`check` コマンドを通した設定の読み込みのテスト。サーバーは起動しない。

項目ごとの検証は src/config_loader.rs の単体テストにある。
"""

import json
import re
import subprocess

import pytest

from tests.harness import BINARY, PROJECT_ROOT, make_self_signed_cert

DOC_PATH = PROJECT_ROOT / "docs" / "configuration.md"
# 例が指すファイルが無いときに出る、check_files の指摘
FILE_PROBLEM = re.compile(
    r"^error: .+ > (ban_list_file|root|tls|tls > cert|tls > key|auth > users_file): "
    r"(cannot read|not a directory)"
)


def check(tmp_path, text):
    path = tmp_path / "server.hcl"
    path.write_text(text, encoding="utf-8")
    return subprocess.run(
        [BINARY, "check", "--config", str(path)],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
        timeout=20,
    )


def errors_of(tmp_path, text):
    result = check(tmp_path, text)
    assert result.returncode == 1, result.stdout
    lines = result.stderr.splitlines()
    assert all(line.startswith("error: ") for line in lines), result.stderr
    return [line.removeprefix("error: ") for line in lines]


def assert_ok(tmp_path, text, servers=1):
    result = check(tmp_path, text)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("OK: ")
    assert f"({servers} server(s))" in result.stdout


def test_valid_config(tmp_path):
    text = f'server "main" {{\n root = "{tmp_path}"\n route "/" {{}}\n}}\n'
    assert_ok(tmp_path, text)


def test_all_errors_are_reported_with_paths(tmp_path):
    errors = errors_of(
        tmp_path,
        """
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
""",
    )

    assert len(errors) == 6, errors
    for place in (
        "global > worker_processes",
        "global > logging > level",
        'server "main" > port',
        'server "main": unknown key "colour"',
        'server "main" > route "/a"',
        'server "main" > route "/b" > type',
    ):
        assert any(line.startswith(place) for line in errors), (place, errors)


@pytest.mark.parametrize(
    "path", ["/my%20docs", "/a/../b", "/a/./b", "/a//b", "/a?b", "/a#b", r"/a\\b"]
)
def test_route_paths_that_never_match_are_rejected(tmp_path, path):
    """deny_all を付けたつもりのルートが、どの要求にも当たらないのを防ぐ。"""
    (error,) = errors_of(tmp_path, f'server "a" {{\n root = "."\n route "{path}" {{}}\n}}\n')
    assert "decoded, normalized path" in error


def test_json_form(tmp_path):
    route = {"/": {"type": "static"}}
    server = {"port": 81, "root": str(tmp_path), "route": route}
    assert_ok(tmp_path, json.dumps({"server": {"a": server}}))

    (error,) = errors_of(tmp_path, '{"server": {"a": {"prot": 1}}}')
    assert 'unknown key "prot"' in error


@pytest.mark.parametrize(
    ("text", "position"),
    [
        ('server "a" {\n  port = }\n}\n', ":2:"),
        ('server "a" {\n  route /x {}\n}\n', ":2:9:"),
        ('{"server": }', ":1:12:"),
    ],
)
def test_syntax_error_has_position(tmp_path, text, position):
    (error,) = errors_of(tmp_path, text)
    assert f"server.hcl{position}" in error and "syntax error" in error


def test_check_files(tmp_path):
    cert, key = make_self_signed_cert(tmp_path)
    ban = tmp_path / "ban.txt"
    ban.write_text("")

    def config(cert_path, key_path, root, ban_path):
        return f"""
global {{ ban_list_file = "{ban_path}" }}
server "a" {{
  root = "{root}"
  tls {{
    enabled = true
    cert = "{cert_path}"
    key = "{key_path}"
  }}
  route "/php" {{
    type = "fastcgi"
    fastcgi {{
      address = "127.0.0.1:9000"
      root = "{root}"
    }}
  }}
}}
"""

    assert_ok(tmp_path, config(cert, key, tmp_path, ban))

    missing = tmp_path / "missing"
    errors = errors_of(tmp_path, config(missing, tmp_path, ban, missing))
    assert [line.split(": ")[0] for line in errors] == [
        "global > ban_list_file",
        'server "a" > root',
        'server "a" > tls > cert',
        'server "a" > tls > key',
        'server "a" > route "/php" > fastcgi > root',
    ]
    # 読めるが証明書と鍵の組ではない
    (error,) = errors_of(tmp_path, config(key, key, tmp_path, ban))
    assert error.startswith('server "a" > tls: ')


def test_deploy_config(tmp_path):
    cert, key = make_self_signed_cert(tmp_path)
    path = PROJECT_ROOT / "deploy" / "vm" / "myhttpserver.hcl"
    text = path.read_text(encoding="utf-8").replace("__DOMAIN__", "example.org")
    # この環境に無いファイルだけを差し替える
    text = text.replace("/etc/letsencrypt/live/example.org/fullchain.pem", str(cert))
    text = text.replace("/etc/letsencrypt/live/example.org/privkey.pem", str(key))
    text = text.replace("/opt/dokuwiki-dist", str(tmp_path))
    assert_ok(tmp_path, text)


def _doc_examples() -> list[str]:
    text = DOC_PATH.read_text(encoding="utf-8")
    return re.findall(r"^```hcl\n(.*?)^```$", text, re.MULTILINE | re.DOTALL)


def test_doc_has_examples():
    assert len(_doc_examples()) >= 6


@pytest.mark.parametrize("index", range(len(_doc_examples())))
def test_doc_example_loads(tmp_path, monkeypatch, index):
    monkeypatch.delenv("APP_UPSTREAM", raising=False)
    result = check(tmp_path, _doc_examples()[index])
    if result.returncode != 0:
        # 読み込みに成功し、残るのはこの環境に無いファイルの指摘だけ
        lines = result.stderr.splitlines()
        assert lines and all(FILE_PROBLEM.match(x) for x in lines), result.stderr
