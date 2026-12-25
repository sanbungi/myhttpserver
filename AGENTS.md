# Agent Guide for myhttpserver

## Purpose
- Repository for implementing and validating the custom HTTP server `myhttpserver`.
- Goal: incrementally add and test HTTP/1.1, HTTP/2 and HTTP/3 features, incl. static serving, proxying, FastCGI, response caching, redirects, Range, and compression.
- The server is written in Rust (tokio); the black-box tests are written in Python (`pytest`).
- Read `docs/architecture.md` before changing `src/`: it holds the design contracts and the past fixes that must not regress.

## Dev Setup
- Linux only (use WSL on Windows). Rust comes from `rustup`; `uv` manages the Python test environment.
- Common commands:
  - Build: `cargo build --release`
  - Lint and format: `cargo clippy --all-targets`, `cargo fmt`
  - Start server: `./target/release/myhttpserver --host 0.0.0.0 --config test-assets/config/example.hcl`
  - Unit tests: `cargo test`
  - Black-box tests: `uv sync`, then `uv run pytest tests/ --server-mode=config-http`
- The black-box tests run `target/release/myhttpserver`. Set `MYHTTPSERVER_BIN` to test another build.

## Project Layout
- `src/`: Server implementation, one file per module. Unit tests live at the end of each file.
- `tests/`: Basic/advanced black-box tests based on `pytest`.
- `test-assets/config/example.hcl`: Server definitions (`main-server`, `redirect-server`, etc.).
- `scripts/`: Dev helper scripts (debug/bench).
- `docs/configuration.md`: Configuration reference. Update it with every config change.
- `test-assets/html/`: Static content for serving tests.
- `labs/`: Experimental snippets for new features; typically ignore.

## test-assets Submodule Sync
- `test-assets/` is a git submodule. Source repo is typically `../myhttpserver-test-asset`.
- Preferred workflow:
  - Edit and commit assets/config in `../myhttpserver-test-asset` first.
  - Then sync submodule pointer in this repo.
- Use helper script:
  - Sync + stage gitlink only: `scripts/sync_test_assets.sh`
  - Sync + commit gitlink update: `scripts/sync_test_assets.sh --commit`
  - Custom source/branch/message:
    - `scripts/sync_test_assets.sh --source-dir ../myhttpserver-test-asset --branch main --commit --message "test-assets submodule更新"`
- Safety behavior:
  - Script stops if source repo has uncommitted changes.

## Core Files
- `docs/architecture.md` lists every module. The ones to know first:
  - `server.rs`: Listeners, configuration generations, reload and graceful shutdown.
  - `cores.rs`: The threads that serve connections. A connection stays on one thread; do not contend on tokio locks per request.
  - `site.rs`: `Site`, the shared state of one server in one generation (routes, caches, stats).
  - `http1.rs`, `http2.rs`, `http3.rs`: One connection each. They build a `Request` and send a `Response`.
    `multiplex.rs` holds what HTTP/2 and HTTP/3 share. `request.rs` is the strict HTTP/1.x parser.
  - `pipeline.rs`: `process`, shared by every protocol: validation, routing, compression, common headers, access log.
  - `target.rs`: The only place that decodes and normalizes a request target.
  - `router.rs`: Route selection, access control and dispatch to `static_files`, `proxy` or `fastcgi_handler`.
  - `response_cache.rs`: Shared response cache (RFC 9111) in front of proxy and fastcgi.
  - `balancer.rs`: Upstream pools: balancing, health checks, sticky sessions.
  - `rules.rs`, `vars.rs`: Rewrite rules, `try_files` and `$variables`, shared by HCL and nginx configs.
  - `nginx.rs`, `nginx_import.rs`: Read nginx configs. A directive that is not supported must be an error, never skipped.
  - `privileges.rs`: Drops root on the threads that handle requests. Never run request work on the `Keeper` thread.
  - `nginx_command.rs`: Command line used when the binary is started as `nginx` (drop-in replacement).
  - `config_loader.rs`: Parses and validates HCL2 / JSON into `config.rs`. A new key needs both.
- `tests/harness.py`: Starts a server from an HCL string for tests that need their own config. `tests/fcgi_responder.py`: Fake FastCGI application.
- `tests/conftest.py`
  - Test server bootstrap + fixtures: `server`, `server_port`, `http_socket`.

## Server Mode in Tests
- Test server startup is managed in `tests/conftest.py`.
- Default to `config-http` mode (closest to production-like config).
- Use `cli` mode only for quick checks with minimal config.
- Frequently used options:
  - `--server-mode`: `config-http` / `cli`
  - `--server-config-template`: HCL template path (default: `test-assets/config/example.hcl`)
  - `--server-config-target`: target `server` name for base URL (default: `main-server`)
  - `--server-config-port-offset`: port-collision offset (default: `1`)
- Typical runs:
  - `uv run pytest tests/basic -q --server-mode=config-http`
  - `uv run pytest tests/advanced -q --server-mode=config-http`

## HCL Config Overview
- Project config is written in HCL (HashiCorp Configuration Language).
- Human-readable structured format centered on `global { ... }` and `server "name" { ... }`.
- `global`: shared settings (thread count, timeouts, logging, etc.).
- `upstream "name"`: a pool of servers. `proxy_host` / `redirect_host` / `access_list`: shorthand that expands to `server`.
- `include`: other HCL files, or nginx configs (`*.conf`, `sites-enabled/*`).
- `server`: listener port, TLS, and `route` blocks (`static` / `proxy` / `fastcgi` / `redirect` / `raw` / `status`).
- `docs/configuration.md` is the reference; `test-assets/config/example.hcl` is the config used by the tests.
- Validate a file with `myhttpserver check --config FILE`.

## Implementation Rules (Security)
- Never let one user's data reach another: the HTTP client, FastCGI pools and caches are shared by all users. When in doubt, do not store a response.
- Do not repair malformed requests; reject them. Lenient parsing causes request smuggling.
- Routing uses the decoded path, forwarding uses the raw path. Both come from `target::parse`; do not decode anywhere else.
- Bound what one client can hold (memory, slots, descriptors). See 資源の上限 in `docs/architecture.md`.
- Never allocate from a length the peer merely claims. Release resources in `Drop`: a cancelled task runs no further code.

## Implementation Rules (Perf/Maintainability)
- No heavy work per request.
- Specifically avoid:
  - Copying bodies or headers that a `Bytes` can share.
  - Blocking file or DNS calls on the async threads; use `spawn_blocking` for anything that is not cached.
  - Holding a lock across an `await`.
- Policy:
  - Prepare reusable objects when a `Site` is built.
  - Minimize allocations and I/O on hot paths (`http1`, `request::parse`, `pipeline::process`).

## Minimum Verification After Changes
- Run target tests first, then broader tests if needed:
  - `cargo clippy --all-targets` (no warnings) and `cargo test`
  - `cargo build --release`
  - `uv run pytest tests/basic -q --server-mode=config-http`
  - `uv run pytest tests/advanced -q --server-mode=config-http`
