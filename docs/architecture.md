# アーキテクチャ設計 (0.3)

HTTP/1.1・HTTP/2・HTTP/3 を同じリクエスト処理パイプラインに載せ、HCL2 設定、
レスポンスキャッシュ、FastCGI、管理 CLI を加えるための設計と、モジュール間の契約をまとめる。

## 全体像

```
                 supervisor (master)  <-- myhttpserver CLI (Unix socket)
                 |  設定ロード / worker 起動・再起動 / reload / stats 集約
      +----------+-----------+
   worker 1 ... worker N        (SO_REUSEPORT: TCP + UDP)
      |
      |  worker.py  HTTP/1.x --+
      |  http2.py   HTTP/2   --+--> pipeline.process_request() --> router.resolve_route()
      |  http3.py   HTTP/3   --+                                      |
      |                                        +----------------------+------------------+
      |                                     static_handler   response_cache          raw/redirect/status
      |                                        |                 |
      |                                     FileCache      proxy_handler / fastcgi_handler
```

## モジュールの責務

| モジュール | 責務 |
| --- | --- |
| `config_model.py` | 正規化済み設定の dataclass。duration / size のパース |
| `config_loader.py` | HCL2 (および JSON) の読み込み、スキーマ検証、`ConfigError` |
| `context.py` | `WorkerContext`: worker が 1 つだけ持つ再利用オブジェクト群 |
| `protocol.py` | `HTTPRequest` / `HTTPResponse`、HTTP/1.x ヘッダーの厳格パース |
| `paths.py` | request-target の正規化 (dot segment、percent-encoding) |
| `pipeline.py` | プロトコル非依存の処理。検証→ルーティング→圧縮→ヘッダー→条件付き |
| `worker.py` / `http2.py` / `http3.py` | 各プロトコルのフレーミングと接続寿命 |
| `core.py` | ソケット / TLS / ALPN / QUIC の待ち受けと graceful shutdown |
| `router.py` | ルート選択・アクセス制御・種別ごとの振り分け |
| `static_handler.py`, `FileCache.py` | 静的配信。stat 検証つき LRU と圧縮済みバリアント |
| `upstream_gate.py` | upstream の同時実行枠を接続と IP で分け合う |
| `response_cache.py` | proxy / fastcgi 用の共有キャッシュ (RFC 9111) |
| `proxy_handler.py`, `ssrf.py` | リバースプロキシ |
| `fastcgi.py`, `fastcgi_handler.py` | FastCGI レコード層とコネクションプール / CGI 変数の組み立て |
| `stats.py` | worker ごとのカウンタ、集約、Prometheus 形式 |
| `supervisor.py`, `admin.py`, `cli.py` | プロセス管理、制御ソケット、CLI |

## 契約

### HTTPResponse

- `body: bytes | str` か `stream: AsyncIterator[bytes]` のどちらかを持つ。`stream` があるときは圧縮しない。
- `stream_length`: 分かっていれば Content-Length になる。`None` なら HTTP/1.1 は chunked。
- `variants: dict[str, bytes] | None`: 圧縮済みボディの共有辞書。キャッシュエントリが所有し、
  パイプラインが圧縮結果を書き込む。
- `head_length`: HEAD 応答で、ボディの代わりに広告する Content-Length。長さが分からなければ `LENGTH_UNKNOWN`。
- `on_close`: 送り終えたか捨てたときに 1 回だけ呼ばれる。upstream の枠の返却に使う。
- `cache_status`: `HIT` / `MISS` / `STALE` / `REVALIDATED` / `EXPIRED` / `BYPASS`。`X-Cache` と stats に出る。
- 送信側は `await response.prepare(...)` の結果を送り、最後に必ず `await response.aclose()` を呼ぶ。

### origin fetcher

`fetch(request: HTTPRequest) -> Awaitable[HTTPResponse]`。`proxy_handler` と `fastcgi_handler` は
この形で `response_cache` に渡される。キャッシュは条件付きヘッダーを差し替えた `HTTPRequest` を渡して再検証する。

### バッファリング

origin の応答は `streaming.buffer_or_stream()` で上限までバッファし、超えたら先頭を付けたストリームに切り替える。
`text/event-stream` と `X-Accel-Buffering: no` は最初からストリームにする。

## 資源の上限

1 人のクライアントが他の利用者を止められないよう、次の上限を守る。変えるときは `tests/advanced/test_security.py` と
`test_review_findings.py` を必ず実行する。

| 対象 | 上限 | 場所 |
| --- | --- | --- |
| upstream の同時実行 | 接続あたり 16、IP あたり 64 (プールの 1/4、1/2 を超えない)。応答を送り終えるまで返さない | `upstream_gate.py` |
| HTTP/2・HTTP/3 で同時に処理するストリーム | 接続あたり 50 | `multiplex.py` |
| HTTP/2・HTTP/3 の受信ボディ | 接続あたり 16MB か `max_body_size` の 2 倍。処理が終わるまで数える | `multiplex.py` |
| 応答前の取り消し | 連続 200 回、毎秒 50 回まで回復 | `multiplex.py` |
| 受信しない相手 | 30 秒で 16KB も受け取らなければ切断。遅いだけなら待つ | `worker.py` `wait_while_receiving` |
| TLS ハンドシェイク前の接続 | `max_connections` と `max_connections_per_ip` に数える | `core.py` |
| upstream の圧縮データ | 256KB ずつ展開する | `streaming.py` `decompress` |
| ヘッダー | 結合する前の行数で 255 | `protocol.py` |

- ストリームの後始末は `add_done_callback` で行う。開始前に取り消されたタスクは `finally` を実行しない。
- 停止時は `writer.close()` で読み取りを終わらせない。TLS では相手が `close_notify` を返すまで終わらない。
- worker は同じログファイルに書く。世代を送るのは `_SharedRotatingFileHandler` だけにする。

## 過去の修正で守る挙動

履歴にある次の修正は、リファクタ後も維持する。

| 経緯 | 維持する挙動 |
| --- | --- |
| `79e3576`, `188110e` | upstream の最終アドレスを検証する。設定に明記した upstream と `ssrf_allow` は許可 |
| `2b1e0fa` | レスポンスヘッダーと Location から CR/LF/NUL を除去 |
| `faaac4e` | 複数の Set-Cookie を畳まず転送し、Domain / SameSite / Secure を書き換える |
| `2998a7e` | hop-by-hop ヘッダーの除去、`rewrite_url` |
| `e9b4a6d` | upstream の Content-Encoding を二重に扱わない |
| `7bc313f` | upstream の応答サイズ上限、リダイレクトを追わない |
| `3690f76` | クエリ文字列を upstream へ渡す |
| `76caa09`, `decad90` | バージョンを出さない Server ヘッダー、既定のセキュリティヘッダー |
| `f1abf95` | autoindex で隠しファイルを出さない |
| `7ef6288` | autoindex は起動時スナップショット |
| `7974b0c`, `a7b9319` | エラーページの validator、弱い ETag と強い ETag の区別 |
| `6ee1ae7` | HEAD はボディを送らず Content-Length は返す |

## キャッシュ方針

「積極的」にするのは共有してよい応答だけで、利用者ごとの応答は保存しない。

- 静的ファイル: 本体と gzip / zstd の圧縮結果をメモリに置く。`file_cache.revalidate` ごとに stat で検証する。
- proxy / fastcgi: `cache { enabled = true }` のルートだけが対象。`s-maxage` > `max-age` > `Expires` >
  経験則 (`Last-Modified` の 10%) > `default_ttl` の順で鮮度を決める。
- `no-store`、`private`、`Set-Cookie`、`Vary: *` は保存しない。`Authorization` つきは `public` か `s-maxage` が
  明示された場合だけ (`must-revalidate` だけでは共有しない)、Cookie つきは明示的な鮮度指定がある場合だけ保存する。
- 同じキーへの同時ミスは 1 本にまとめる。`stale-while-revalidate` と `stale-if-error` に対応する。

キャッシュは worker ごとに独立しており、purge は supervisor が全 worker へ配る。

## HTTP/3

- QUIC と TLS 1.3 は aioquic、HTTP/2 のフレーミングは h2 を使う。
- TCP 側の応答に `Alt-Svc` を付けて HTTP/3 を広告する。
- UDP も SO_REUSEPORT で worker に分散する。カーネルは 4-tuple で振り分けるため、
  クライアントのアドレスが変わる connection migration は、別の worker に届いた時点で切断になる。
- reload で worker の数が変わる間は振り分け先も変わるため、確立済みの HTTP/3 接続は切れることがある。
  ブラウザーは再接続するか HTTP/2 に戻る。古い worker は HTTP/3 の接続が無くなりしだい UDP ソケットを閉じる。
- 0-RTT は有効にしない (リプレイ対策)。
