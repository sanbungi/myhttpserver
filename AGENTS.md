# Agent Guide for myhttpserver

## Purpose
- Repository for implementing and validating the custom HTTP server `myhttpserver`.
- Goal: incrementally add and test HTTP/1.1, HTTP/2 and HTTP/3 features, incl. static serving, proxying, FastCGI, response caching, redirects, Range, and compression.
- Read `docs/architecture.md` before changing `src/server/`: it holds the design contracts and the past fixes that must not regress.

## Dev Setup
- Use `uv` for package management and execution.
- Common commands:
  - Sync env: `uv sync`
  - Start server: `uv run src/main.py --host 0.0.0.0 --config test-assets/config/example.hcl`
  - Run tests: `uv run pytest tests/ --server-mode=config-http`

## Project Layout
- `src/main.py`: Entry point; delegates to `src/server/cli.py`.
- `src/server/`: Core server implementation.
- `tests/`: Basic/advanced tests based on `pytest`.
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
- Processes
  - `cli.py`: Commands (`serve`, `check`, `status`, `stats`, `cache`, `reload`, `stop`, `init`, `cert`). No command means `serve`.
  - `supervisor.py`: Master process; starts, restarts, reloads and drains workers.
  - `admin.py`: Admin Unix socket (newline-delimited JSON), stats collection, Prometheus output.
  - `core.py`: Per-worker listeners (TCP and UDP with `SO_REUSEPORT`), TLS context, graceful shutdown.
  - `context.py`: `WorkerContext`, the per-worker shared state (caches, HTTP client, FastCGI pools, stats).
- Protocols (each builds an `HTTPRequest` and sends an `HTTPResponse`)
  - `worker.py`: Connection admission and HTTP/1.x framing.
  - `http2.py`, `http3.py`, `multiplex.py`: HTTP/2 (h2), HTTP/3 (aioquic) and what they share.
  - `protocol.py`: `HTTPRequest` / `HTTPResponse` models and the strict HTTP/1.x parser.
- Request handling
  - `pipeline.py`: `process_request`, shared by every protocol: validation, routing, compression, common headers, access log.
  - `paths.py`: The only place that decodes and normalizes a request target.
  - `router.py`: Route selection, access control and dispatch to a handler.
  - `static_handler.py`, `proxy_handler.py`, `fastcgi_handler.py`: One handler per route type. `fastcgi.py` is the FastCGI client.
  - `upstream_gate.py`: Limits concurrent upstream use per connection and per IP.
  - `response_cache.py`: Shared response cache (RFC 9111) in front of proxy and fastcgi. `FileCache.py`: static file cache.
- Configuration
  - `config_loader.py`: Parses and validates HCL2 / JSON. `config_model.py`: Dataclasses. A new key needs both.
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
- `global`: shared settings (worker count, timeouts, logging, etc.).
- `server`: listener port, TLS, and `route` blocks (`static` / `proxy` / `fastcgi` / `redirect` / `raw` / `status`).
- `docs/configuration.md` is the reference; `test-assets/config/example.hcl` is the config used by the tests.
- Validate a file with `uv run src/main.py check --config FILE`.

## Implementation Rules (Security)
- Never let one user's data reach another: the HTTP client, FastCGI pools and caches are shared by all users of a worker. When in doubt, do not store a response.
- Do not repair malformed requests; reject them. Lenient parsing causes request smuggling.
- Routing uses the decoded path, forwarding uses the raw path. Both come from `parse_target`; do not decode anywhere else.
- Bound what one client can hold (memory, slots, descriptors). See 資源の上限 in `docs/architecture.md`.
- Anchor validating regexes with `\Z` or `fullmatch`; `$` accepts a trailing newline.

## Implementation Rules (Perf/Maintainability)
- No heavy work per request.
- Specifically avoid:
  - Per-request class creation, dynamic definitions, expensive initialization.
  - Per-request config reload, logger reconfiguration, large-object regeneration.
  - Recompiling identical regexes or rebuilding high-cost structures each time.
- Policy:
  - Prepare reusable objects at process start or module load.
  - Minimize allocations and I/O on hot paths (`serve_connection`, `parse_request`, `resolve_route`).
  - Use caches (e.g., `FileCache`, metadata caches).

## Minimum Verification After Changes
- Run target tests first, then broader tests if needed:
  - `uv run pytest tests/basic -q --server-mode=config-http`
  - `uv run pytest tests/advanced -q --server-mode=config-http`
