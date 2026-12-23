# myhttpserver

[![Build](https://github.com/sanbungi/myhttpserver/actions/workflows/build-wheel.yml/badge.svg)](https://github.com/sanbungi/myhttpserver/actions/workflows/build-wheel.yml)
[![Pytest](https://github.com/sanbungi/myhttpserver/actions/workflows/pytest.yml/badge.svg)](https://github.com/sanbungi/myhttpserver/actions/workflows/pytest.yml)

## Overview

- HTTPの学習を目的にしたサーバー実装です。

- プロトコルのコア部分と、NginxのようなConfig機能を実装。

- HTTP/1.1・HTTP/2・HTTP/3 (QUIC) に対応。RFC 9110〜9114を参考に実装。

- PHP-FPMなど既存のHTTPスタックとFastCGIやリバースプロキシで連携。

- Pythonでありながらコアあたり約2kリクエスト/秒の処理能力。

- 実運用サイトとしてインターネットの攻撃パケットを受ける実験をしていました。

> 実稼働サイトは閉鎖中です、外部Ipv4アドレスとLets'Encryptの要件からVPSに専用のVMが必要でコストがかかるので……

## Demo

https://github.com/user-attachments/assets/1bb80d72-59de-4145-9ac2-824f96ec124c

## Features

Webサーバーとして必要な基本機能を提供します。

主な機能:

- [x] HTTP/1.1・HTTP/2 (ALPN)・HTTP/3 (Alt-Svcで案内)
- [x] 静的ファイル配信 (Range、条件付きリクエスト、autoindex、メモリキャッシュ)
- [x] リバースプロキシ
- [x] FastCGI (PHP-FPMなど。Unixソケット / TCP、フロントコントローラー対応)
- [x] レスポンスキャッシュ (RFC 9111。stale-while-revalidate、stale-if-error、同時リクエストの集約)
- [x] gzip / zstd レスポンス圧縮
- [x] パスベースルーティング、IPベースアクセス制御、BANリスト
- [x] HCL2ベース設定ファイル (起動前に全項目を検証)
- [x] 管理CLI (状態、統計、キャッシュ削除、無停止リロード、停止)
- [x] Prometheus形式のメトリクス
- [x] ストリーミングによる分割レスポンス
- [x] ユーザー情報がキャッシュや接続の共有で他の利用者へ漏れないことをテスト
- [ ] 名前ベースのバーチャルホスト
- [ ] ルールベースのレート制限

## Develop

パッケージ管理に uv を使用しています。

```bash
# 未インストールの場合
curl -LsSf https://astral.sh/uv/install.sh | sh

git clone https://github.com/sanbungi/myhttpserver.git
uv sync

# テスト用静的アセット取得
git submodule update --init --recursive

# 起動
uv run src/main.py --host 0.0.0.0 --config test-assets/config/example.hcl

# テスト
uv run pytest tests --server-mode=config-http
```

Linuxが必要です (Windowsでは WSL を使用)。

## Usage

```bash
# ひな形の設定と自己署名証明書を作る
uv run src/main.py init myhttpserver.hcl
uv run src/main.py cert --domain localhost --out certs

# 設定を検証して起動する
uv run src/main.py check --config myhttpserver.hcl
uv run src/main.py serve --config myhttpserver.hcl
```

起動中のサーバーは、管理用Unixソケット経由で操作します。

| コマンド | 内容 |
| --- | --- |
| `status` | master / workerの状態 |
| `stats [--watch 秒] [--json \| --prometheus]` | 全workerを合算した統計 |
| `cache stats` | キャッシュの件数・サイズ・ヒット率 |
| `cache purge --url /path \| --prefix /path \| --all` | キャッシュの削除 |
| `reload` (または `SIGHUP`) | 接続を切らずに設定を入れ替える。誤りがあれば今の設定のまま動き続ける |
| `stop` (または `SIGTERM`) | 処理中のリクエストを終えてから停止 |

`--config` か `--socket` で対象のサーバーを指定します。
WSLの `/mnt/c` などUnixソケットを作れない場所では管理コマンドが使えないので、
`global.admin.socket` にLinux側のパス (`/tmp/myhttpserver.sock` など) を指定してください。
`reload` で入れ替わるのは設定だけです。コードや `global.admin` の変更は再起動で反映されます。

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

- 設定リファレンス: [docs/configuration.md](docs/configuration.md)
- 設計と制約: [docs/architecture.md](docs/architecture.md)

## Roadmap

今後予定している機能:

- 名前ベースのバーチャルホスト
- レート制限
- 負荷分散やロードバランサー機能の実験
