# myhttpserver

[![Build](https://github.com/sanbungi/myhttpserver/actions/workflows/build.yml/badge.svg)](https://github.com/sanbungi/myhttpserver/actions/workflows/build.yml)
[![Test](https://github.com/sanbungi/myhttpserver/actions/workflows/test.yml/badge.svg)](https://github.com/sanbungi/myhttpserver/actions/workflows/test.yml)

## Overview

- HTTPの学習を目的にしたサーバー実装です。

- プロトコルのコア部分と、NginxのようなConfig機能を実装。

- HTTP/1.1・HTTP/2・HTTP/3 (QUIC) に対応。RFC 9110〜9114を参考に実装。

- PHP-FPMなど既存のHTTPスタックとFastCGIやリバースプロキシで連携。

- Rust (tokio) 製の単一バイナリ。0.2まではPythonで書いていました。

- 実運用サイトとしてインターネットの攻撃パケットを受ける実験をしていました。

> 実稼働サイトは閉鎖中です、外部Ipv4アドレスとLets'Encryptの要件からVPSに専用のVMが必要でコストがかかるので……

## Demo

https://github.com/user-attachments/assets/1bb80d72-59de-4145-9ac2-824f96ec124c

## Features

Webサーバーとして必要な基本機能を提供します。

主な機能:

- [x] HTTP/1.1・HTTP/2 (ALPN)・HTTP/3 (Alt-Svcで案内)
- [x] 静的ファイル配信 (Range、条件付きリクエスト、autoindex、メモリキャッシュ)
- [x] リバースプロキシ (HTTPS、WebSocket)
- [x] 負荷分散 (round robin、least conn、hash など7種、ヘルスチェック、sticky、再試行)
- [x] nginxの設定ファイルの読み込み (`include`、`location`、`rewrite`、`map`、`upstream` など)
- [x] Nginx Proxy Manager風の簡易定義 (`proxy_host`、`redirect_host`、`access_list`)
- [x] FastCGI (PHP-FPMなど。Unixソケット / TCP、フロントコントローラー対応)
- [x] レスポンスキャッシュ (RFC 9111。stale-while-revalidate、stale-if-error、同時リクエストの集約)
- [x] Varnish風のキャッシュ管理 (タグ・正規表現・PURGEメソッドでの削除、soft purge、キーの調整)
- [x] gzip / zstd レスポンス圧縮
- [x] パスベースルーティング、IPベースアクセス制御、BANリスト
- [x] HCL2ベース設定ファイル (起動前に全項目を検証)
- [x] 管理CLI (状態、統計、キャッシュ削除、無停止リロード、停止)
- [x] Prometheus形式のメトリクス
- [x] ストリーミングによる分割レスポンス
- [x] ユーザー情報がキャッシュや接続の共有で他の利用者へ漏れないことをテスト
- [x] 名前ベースのバーチャルホスト (SNIによる証明書の選択)
- [x] レート制限、Basic認証

## Develop

Rust (rustup) とCコンパイラが必要です。外から見た動作のテストはpytestで書いており、uvで実行します。

```bash
git clone --recursive https://github.com/sanbungi/myhttpserver.git
cd myhttpserver

# ビルドと起動
cargo build --release
./target/release/myhttpserver --host 0.0.0.0 --config test-assets/config/example.hcl

# テスト (pytestは target/release/myhttpserver を起動する)
cargo test
uv sync
uv run pytest tests --server-mode=config-http
```

Linuxが必要です (Windowsでは WSL を使用)。

## Usage

```bash
# ひな形の設定と自己署名証明書を作る
myhttpserver init myhttpserver.hcl
myhttpserver cert --domain localhost --out certs

# 設定を検証して起動する
myhttpserver check --config myhttpserver.hcl
myhttpserver serve --config myhttpserver.hcl
```

起動中のサーバーは、管理用Unixソケット経由で操作します。

| コマンド | 内容 |
| --- | --- |
| `status` | サーバーの状態 |
| `stats [--watch 秒] [--json \| --prometheus]` | 統計 |
| `cache stats` | キャッシュの件数・サイズ・ヒット率 |
| `cache list [--prefix /path] [--tag 名前]` | 保存している応答の一覧 |
| `cache purge --url /path \| --prefix /path \| --regex 式 \| --tag 名前 \| --all [--soft]` | キャッシュの削除 |
| `reload` (または `SIGHUP`) | 接続を切らずに設定を入れ替える。誤りがあれば今の設定のまま動き続ける |
| `stop` (または `SIGTERM`) | 処理中のリクエストを終えてから停止 |

`--config` か `--socket` で対象のサーバーを指定します。
WSLの `/mnt/c` などUnixソケットを作れない場所では管理コマンドが使えないので、
`global.admin.socket` にLinux側のパス (`/tmp/myhttpserver.sock` など) を指定してください。
`reload` で入れ替わるのは設定だけです。バイナリ、`global.admin`、`worker_processes` の変更は再起動で反映されます。

`--host 0.0.0.0` を付けるまでは `127.0.0.1` だけで待ち受けます。
HTTP/3を外部に公開するときは、TCPと同じ番号のUDPポートも開けてください。

## Architecture

リクエストは以下の処理フローで処理されます。

![server_flow_yoko](https://github.com/user-attachments/assets/347f6492-5dfa-4916-941d-53d63d8e432c)

## Configuration

myhttpserver は **HCL (HashiCorp Configuration Language)** を使用して設定を定義します。

設定は次の3階層構造で構成されています。

```
Global → Server → Route
```

### 最小設定例

```hcl
global {
  worker_processes = 4
}

server {
  host = "localhost"
  port = 8080
  root = "./public"
}

route "/" {
  type = "static"
}
```

### PHPとの連携 (HTTPS、HTTP/3、キャッシュつき)

```hcl
server "app" {
  port = 443
  root = "/var/www/app/public"

  tls {
    enabled = true
    cert    = "/etc/letsencrypt/live/example.com/fullchain.pem"
    key     = "/etc/letsencrypt/live/example.com/privkey.pem"
  }

  http3 {
    enabled = true
  }

  route "/" {
    type = "fastcgi"

    fastcgi {
      address          = "unix:/run/php/php-fpm.sock"
      front_controller = "/index.php"
    }

    # 保存するのは、アプリが Cache-Control などで許可した応答だけ
    cache {
      stale_if_error = "1h"
    }
  }
}
```

### nginxの設定を使う

```bash
myhttpserver check --config /etc/nginx/nginx.conf
myhttpserver serve --config /etc/nginx/nginx.conf
```

HCLの設定からも `include = ["sites-enabled/*"]` で読み込めます。対応していない命令は、無視せずに行番号の付いたエラーにします。

### 負荷分散と簡易定義

```hcl
proxy_host "blog" {
  domains = ["blog.example.com"]
  forward = ["http://10.0.0.1:3000", "http://10.0.0.2:3000"]
  balance = "least_conn"
}
```

- 設定リファレンス: [docs/configuration.md](docs/configuration.md)
- 設計と制約: [docs/architecture.md](docs/architecture.md)

## Roadmap

今後予定している機能:

- 証明書の自動取得 (ACME)
- TCP / UDPの中継
- HTTP/2とgRPCのupstream
