# rust-static

Python 版を Rust に移植したときの速度を見積もるための試作。HTTP/1.1 の静的配信と proxy だけを、Python 版と同じ仕様で実装した。

**あるもの**: 厳格なリクエスト解析、パスの正規化、ファイルキャッシュ、gzip / zstd、ETag と条件付きリクエスト、Range、
エラーページ、アクセスログ (ローテーションつき)、接続数の上限、graceful shutdown。
proxy は、接続の再利用、ヘッダーの整理、gzip / deflate の展開と再圧縮、ストリーミング、Cookie の書き換え、IP ごとの同時実行枠。

**無いもの**: HCL、autoindex、レスポンスキャッシュ、FastCGI、TLS、HTTP/2・3、管理 CLI。
proxy では https の接続先、`rewrite_url`、`backend.headers`、`ssrf_allow` も無い。接続先の名前は起動時に一度だけ解決する。

## 使い方

Linux (WSL) で実行する。

```sh
cd labs/rust-static
cargo build --release
target/release/rust-static --http-port 8080 --webroot ../../test-assets/html --workers 4 \
  --proxy /api=http://127.0.0.1:9000/base,timeout=5000ms
```

既存のテストのうち、サーバーに接続するものを Rust 版に対して実行する (リポジトリのルートで):

```sh
RUST_STATIC_BIN=$PWD/labs/rust-static/target/release/rust-static PYTHONPATH=labs/rust-static \
  uv run pytest tests -q -p pytest_rust --server-mode=cli
```

負荷をかける (ポート、パス、秒数、接続数、スレッド数、Accept-Encoding):

```sh
target/release/load 8080 /index.html 5 32 4 identity
```

計測用の接続先 (ポート、スレッド数)。`/small`、`/big`、`/wait20` (20ms 待つ) に答える:

```sh
target/release/origin 9000 2
```

## 計測結果: 静的配信 (2026-12-24)

Ryzen 9 3900X の WSL2 (8 論理 CPU)、32 接続の keep-alive、アクセスログあり。サーバーと負荷生成は別の CPU に固定した。
2 秒の計測を交互に 3 回行った中央値。

| worker | 対象 | Python | Rust | 倍率 |
| --- | --- | --- | --- | --- |
| 1 | 600B | 6,058 req/s | 31,675 req/s | 5.2 |
| 1 | 135KB | 4,548 req/s | 13,218 req/s | 2.9 |
| 1 | 135KB (gzip) | 4,618 req/s | 15,803 req/s | 3.4 |
| 4 | 600B | 22,728 req/s | 150,626 req/s | 6.6 |
| 4 | 135KB | 17,356 req/s | 52,088 req/s | 3.0 |
| 4 | 135KB (gzip) | 18,135 req/s | 62,960 req/s | 3.5 |

- メモリ (PSS、負荷後、worker 4): Python 130.5MB、Rust 3.5MB。
- 固定の応答を返すだけのサーバーが約 29,000 req/s (600B、1 CPU) なので、小さいファイルではカーネルの通信処理がほぼ上限になる。
- Python 版はアクセスログを止めると約 1.3 倍になる。1 行ごとに書いているため。Rust 版は最大 50ms ぶんをまとめて書く。

## 計測結果: proxy (2026-12-24)

条件は静的配信と同じで、1.5 秒の計測を 3 回行った中央値 (req/s)。接続先は `origin` で、
単体では 600B が 106,000〜181,000 req/s、135KB が 35,000〜43,000 req/s。
「Python (修正)」は、下に書いた `sniffio` の検索をなくした場合。どちらの Python もソースを Linux 側のディスクに置いた。

| worker | 対象 | Python | Python (修正) | Rust | Rust / Python (修正) |
| --- | --- | --- | --- | --- | --- |
| 1 | 600B | 341 | 891 | 15,219 | 17 |
| 1 | 135KB | 395 | 541 | 7,032 | 13 |
| 1 | 135KB (gzip) | 234 | 271 | 683 | 2.5 |
| 1 | 600B、接続先が 20ms かかる | 212 | 263 | 1,407 | 5.3 |
| 4 | 600B | 2,050 | 3,232 | 72,205 | 22 |
| 4 | 135KB | 2,029 | 2,854 | 20,593 | 7.2 |
| 4 | 135KB (gzip) | 1,012 | 1,326 | 3,207 | 2.4 |
| 4 | 600B、接続先が 20ms かかる | 1,297 | 1,341 | 1,493 | 1.1 |

- worker 4 の Rust は CPU を使い切っておらず (3.3〜3.9 個分)、接続先や負荷生成の側にも制限されている。
- 接続先が 20ms かかる場合、32 接続で出せる上限は 1,600 req/s。余裕があれば差は消えるが、Python 版は worker 1 つでは届かない。
- メモリ (PSS、負荷後、worker 4): Python 192MB、Rust 5MB。
- gzip はリクエストごとの圧縮そのものが重いので、差が小さい。
- Python 版の遅さは主に httpx / httpcore にある。同時に使う接続が増えるほど、1 リクエストの CPU 時間も増える。
- `httpcore` はリクエストごとに `import sniffio` を試みる。anyio 4.12 は `sniffio` に依存しなくなったため入っておらず、
  そのたびに `sys.path` を探して失敗する。リポジトリを `/mnt/c` に置いて動かすとさらに遅く、600B で 86 req/s だった。
