"""既存のブラックボックステストを rust-static に対して実行する pytest プラグイン。

    RUST_STATIC_BIN=... PYTHONPATH=labs/rust-static \
        uv run pytest -p pytest_rust --server-mode=cli tests/

サーバーに接続しないテストと、試作に無い機能 (TLS、応答キャッシュなど) を使うテストは外す。
"""

import dataclasses
import os
import re
import subprocess
from contextlib import contextmanager

BINARY = os.environ["RUST_STATIC_BIN"]
HARNESS_MODULES = ("test_request_parsing", "test_static_serving", "test_proxy_behavior")
PROXY_ROUTE = re.compile(
    r'route "(?P<path>[^"]+)" \{\s*type = "proxy"\s*backend \{(?P<backend>[^}]*)\}'
)


@contextmanager
def _run_rust(config_text, directory, port, *extra_args):
    from tests.harness import stop_process_group, wait_for_port

    command = [BINARY, "--http-port", str(port), "--webroot", str(directory / "www")]
    command += ["--index", "index.html,index.htm", "--max-connections-per-ip", "500"]
    command += ["--revalidate-ms", "50", "--max-file-size", str(256 * 1024)]
    for route in PROXY_ROUTE.finditer(config_text):
        options = dict(re.findall(r'(\w+) = "([^"]*)"', route["backend"]))
        spec = f"{route['path']}={options.pop('upstream')}"
        if "timeout" in options:
            # 試作は ms だけを受け取る
            value = options.pop("timeout")
            spec += f",timeout={value if value.endswith('ms') else value[:-1] + '000ms'}"
        assert not options, f"rust-static has no {options}"
        command += ["--proxy", spec]
    proc = subprocess.Popen(command, start_new_session=True)
    try:
        wait_for_port(port, proc)
        yield proc
    finally:
        stop_process_group(proc)


def pytest_collection_modifyitems(config, items):
    for plugin in config.pluginmanager.get_plugins():
        if getattr(plugin, "__file__", None) and hasattr(plugin, "_build_runtime_config"):
            _use_rust(plugin)

    kept, dropped = [], []
    for item in items:
        module = item.module.__name__.rpartition(".")[2]
        if module in HARNESS_MODULES:
            item.module.run_server = _run_rust
            wanted = "port" in item.fixturenames
        elif module == "test_security":
            wanted = item.name == "test_upstream_gzip_bomb_has_bounded_memory[streamed]"
            item.module.run_server = _run_rust
            item.module.worker_pid = lambda site: site["proc"].pid
        else:
            wanted = "server_process" in item.fixturenames
        (kept if wanted else dropped).append(item)
    if kept and any(i.module.__name__.endswith(HARNESS_MODULES) for i in kept):
        import tests.advanced.test_request_parsing as parsing

        parsing.run_server = _run_rust
    config.hook.pytest_deselected(items=dropped)
    items[:] = kept


def _use_rust(conftest):
    build = conftest._build_runtime_config
    if getattr(build, "is_rust", False):
        return

    def build_rust(*args):
        runtime = build(*args)
        webroot = runtime.command[runtime.command.index("--webroot") + 1]
        command = [BINARY, "--http-port", str(runtime.port), "--webroot", webroot]
        return dataclasses.replace(runtime, command=command)

    build_rust.is_rust = True
    conftest._build_runtime_config = build_rust
