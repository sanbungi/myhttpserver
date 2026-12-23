# 設定リファレンス

設定は HCL2 で書く。`{` で始まるファイルは同じ構造の JSON として読む。
誤りは 1 回の読み込みでまとめて報告される (構文エラーは `ファイル:行:列`)。
未知のキー・ブロック、型や範囲の誤り、重複は起動エラーになる。

## 書き方

```hcl
global {
  worker_processes = 2
}

server "main" {
  port = 8080
  root = "./public"

  route "/" {
    type = "static"
  }
}
```

- `server` が 1 つだけなら、ラベルを省略し (名前は `default`)、`route` をファイル直下に書ける。
  `server` が 2 つ以上あるときの直下の `route` はエラー。

```hcl
server {
  port = 8080
  root = "./public"
}

route "/" {
  type = "static"
}
```

- 値が `null` の属性は未指定と同じ。
- 1 つだけのブロック (`tls` など) の重複、同じ属性・キーの重複はエラー。
- 文字列内の `$remote_addr`、`$host`、`$request_uri` はそのまま扱う。
- ヒアドキュメント (`<<EOF` / `<<-EOF`) が使える。

### 環境変数

| 記法 | 意味 |
| --- | --- |
| `"${env.NAME}"` | 環境変数の値。未定義ならエラー |
| `"${env("NAME", "default")}"` | 未定義なら `default` (定義済みの空文字はそのまま空) |
| `"$${...}"` | 文字としての `${...}` |

必ず引用符の中に書く。数値や真偽値のキーにも使える (`port = "${env("PORT", "8080")}"`)。
これ以外の `${...}`、`%{...}`、式 (`1 + 2`、関数呼び出しなど) はエラー。
JSON で書いた場合は展開しない。

### 型

| 型 | 書き方 |
| --- | --- |
| duration | `"500ms"` `"30s"` `"5m"` `"1h"` `"1d"`、数値は秒 |
| size | `"512k"` `"64MB"` `"1g"` (1k = 1024)、数値はバイト |
| list | `["a", "b"]`。文字列 1 つは 1 要素のリストになる |

## global

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `worker_processes` | int ≥1 | `1` | worker プロセス数 |
| `max_connections` | int ≥1 | `1024` | worker あたりの同時接続数 |
| `max_connections_per_ip` | int ≥1 | `20` | 1 つの IP からの同時接続数 |
| `timeout` | duration >0 | `"30s"` | リクエストのタイムアウト |
| `timeout_keepalive` | duration >0 | `"65s"` | keep-alive の待ち時間 |
| `graceful_timeout` | duration | `"30s"` | 停止時に処理中のリクエストを待つ時間 |
| `max_body_size` | size ≥1 | `"2MB"` | リクエストボディの上限 |
| `compression_methods` | list | `["gzip", "zstd"]` | 使う圧縮方式 (優先順)。`gzip` / `zstd`。空は不可 |
| `ban_list_file` | string | なし | 拒否する IP / CIDR を 1 行ずつ書いたファイル |
| `global { ban_list_file }` | block | なし | 上と同じ (互換用の書き方) |

相対パスはサーバーを起動したディレクトリが基準。

### global > logging

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `level` | enum | `"info"` | `debug` `info` `warning` (`warn`) `error` `critical` (`fatal`) |
| `app_name` | string | `"myhttpserver"` | アプリ名 |
| `log_dir` | string | `"logs"` | ログの出力先ディレクトリ |
| `error_log_file` | string | なし | エラーログのファイル名 |
| `access_log_file` | string | なし | アクセスログのファイル名 |
| `max_bytes` | size ≥1 | `"5MB"` | ローテーションするサイズ |
| `backup_count` | int ≥0 | `5` | 残す世代数 |
| `access_format` | string | combined 風 | アクセスログの書式 (`%(remote_addr)s` など) |
| `access_datefmt` | string | `"%d/%b/%Y:%H:%M:%S %z"` | 日時の書式 |
| `access_logger_name` | string | `"access"` | アクセスログのロガー名 |
| `output` | string | `"stdout"` | 互換用 |
| `format` | string | `"text"` | 互換用 |

### global > file_cache (静的ファイル)

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `max_size` | size | `"256MB"` | キャッシュ全体の上限 |
| `max_file_size` | size | `"8MB"` | これを超えるファイルはキャッシュせずストリーム配信 |
| `revalidate` | duration | `"1s"` | この間は stat による確認を省く |

### global > response_cache (proxy / fastcgi)

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `max_size` | size | `"128MB"` | worker ごとのキャッシュ上限 |
| `max_object_size` | size | `"4MB"` | 保存する応答 1 件の上限 |

### global > admin (管理ソケット)

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `enabled` | bool | `true` | 管理 CLI 用の Unix ソケットを開く |
| `socket` | string | `"run/myhttpserver.sock"` | ソケットのパス |

## server "名前"

1 つ以上必要。複数の `server` に同じポートは指定できない。

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `host` | string | `"localhost"` | サーバーのホスト名 (待ち受けアドレスは `--host`) |
| `port` | 1-65535 | `80` | TCP の待ち受けポート |
| `root` | string | なし | ドキュメントルート。`static` ルート、`check_script = true` の `fastcgi` ルートがあれば必須 |
| `http2` | bool | `true` | TLS の ALPN で h2 を提示する |
| `tls` | block | 無効 | TLS |
| `http3` | block | 無効 | HTTP/3 |
| `headers` | block | なし | このサーバーの応答ヘッダー |
| `route "/path"` | block | なし | ルート。最も長く一致したものを使う |

### tls

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | TLS を使う |
| `cert` | string | なし | 証明書チェーン (PEM)。有効時は必須 |
| `key` | string | なし | 秘密鍵 (PEM)。有効時は必須 |
| `min_version` | enum | `"TLS1.2"` | `TLS1.2` / `TLS1.3` (互換用に `TLS1.0` `TLS1.1` も可、非推奨) |

### http3

ブロックを書けば有効 (`enabled = false` で無効)。`tls.enabled = true` が必須。

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `enabled` | bool | `true` | HTTP/3 を待ち受ける |
| `port` | 1-65535 | `server.port` | UDP ポート。他の server の HTTP/3 と重複不可 |
| `advertise` | bool | `true` | TCP の応答に `Alt-Svc` を付ける |
| `alt_svc_max_age` | int ≥0 | `86400` | `Alt-Svc` の `ma` (秒) |

### headers

`server`、`route`、`backend` に書ける。

| キー | 型 | 意味 |
| --- | --- | --- |
| `set` | map | ヘッダーを設定する |
| `add` | map | `set` と同じ。同じ名前があれば `set` が優先 |
| `remove` | list | ヘッダーを取り除く |

ヘッダー名は RFC 9110 の token。値に CR / LF / NUL は使えない。

## route "/path"

パスの末尾の `/` は無視する。同じ server 内で重複するパスはエラー。

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `type` | enum | `"static"` | `static` `proxy` `raw` `redirect` `fastcgi` `status` |
| `methods` | list | 制限なし | `GET` `HEAD` `POST` `PUT` `DELETE` `PATCH` `OPTIONS` |
| `index` | list | `["index.html"]` | ディレクトリのインデックス (`static`) |
| `autoindex` | bool | `false` | ディレクトリ一覧を出す (`static`) |
| `cache_control` | string | `"max-age=3600"` | 静的配信の `Cache-Control` |
| `allow_dotfiles` | bool | `false` | `.` で始まるファイルを配信する |
| `headers` | block | なし | このルートの応答ヘッダー |
| `security` | block | なし | アクセス制御 |
| `backend` | block | なし | `proxy` で必須 |
| `fastcgi` | block | なし | `fastcgi` で必須 |
| `respond` | block | なし | `raw` で必須 |
| `redirect` | block | なし | `redirect` で必須 |
| `cache` | block | なし | 応答キャッシュ。`proxy` / `fastcgi` のみ |

`status` は全 worker の統計を返す (`?format=prometheus` で Prometheus 形式)。`security` で保護すること。

### security

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `deny_all` | bool | `false` | `ip_allow` 以外を拒否する |
| `ip_allow` | list | `[]` | 許可する IP / CIDR |

`ip_allow` は `deny_all = true` と一緒に使う。`ip_allow` だけの設定は、制限が効かないまま公開されるのを防ぐためエラーにする。

ルートは大文字と小文字を区別する。`/mnt/c` や macOS の既定のように、区別しないファイルシステムを `root` にすると、
`/ADMIN/` のような別の綴りで `/admin` の制限を避けられる。該当する設定は `check` と起動ログが警告する。

### backend

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `upstream` | URL | 必須 | 転送先 (`http://` / `https://`) |
| `timeout` | duration >0 | `"30s"` | upstream のタイムアウト |
| `headers` | block | なし | upstream へ送るヘッダー (`$remote_addr` `$host` が使える) |
| `rewrite_url` | string | なし | 応答内のこの URL をサーバー側の URL に書き換える |
| `ssrf_allow` | list | `[]` | 追加で接続を許可する IP / CIDR / ホスト名 |

- `upstream` に書いたホストは、内部アドレスでも許可する。最初に LAN 内 (`10.0.0.0/8` など) を指していた名前は、
  コンテナの作り直しで IP が変わっても LAN 内なら使い続けられる。公開アドレスだった名前が内部を指すようになった
  場合は 403 にするので、意図した変更なら `ssrf_allow` に書く。
- 名前に `_` を含むリクエストヘッダーは upstream に送らない (nginx の既定と同じ)。CGI / WSGI 系のアプリが
  `X_Real_IP` を `X-Real-IP` と同じに扱い、偽装できてしまうため。
- `rewrite_url` を使う応答は 64MB まで。超えた応答は 502 になる。

### respond

| キー | 型 | 意味 |
| --- | --- | --- |
| `status` | 200-599 | 必須。ステータスコード |
| `body` | string | 必須。本文 |

### redirect

| キー | 型 | 意味 |
| --- | --- | --- |
| `url` | string | 必須。転送先 (`$request_uri` が使える) |
| `code` | enum | 必須。`301` `302` `303` `307` `308` |

### fastcgi

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `address` | string | 必須 | `unix:/path` または `host:port` (IPv6 は `[::1]:9000`) |
| `root` | string | `server.root` | FastCGI サーバーから見たドキュメントルート |
| `index` | string | `"index.php"` | ディレクトリのインデックス |
| `front_controller` | string | なし | スクリプトが無いときに渡す先 (`/` で始める) |
| `script_extensions` | list | `[".php"]` | スクリプトとして扱う拡張子 |
| `params` | map | `{}` | 追加の CGI 変数 |
| `connect_timeout` | duration >0 | `"5s"` | 接続のタイムアウト |
| `timeout` | duration >0 | `"60s"` | 応答のタイムアウト |
| `max_connections` | int ≥1 | `32` | 接続プールの上限 |
| `keep_alive` | bool | `false` | 接続を再利用する |
| `check_script` | bool | `true` | このホストの `root` でスクリプトの実在を確認する |

- `keep_alive = true` にすると、待機中の接続が PHP-FPM の子プロセスを占有する (最大 10 秒)。
  `worker_processes × max_connections` を `pm.max_children` より小さくすること。
- `check_script = false` は、PHP-FPM が別ホストにありファイルを確認できない場合だけ使う。
  `/uploads/evil.jpg/x.php` のような要求もそのまま渡るので、PHP 側で
  `cgi.fix_pathinfo = 0` と `security.limit_extensions = .php` を必ず設定する。
- fastcgi ルートを持つ server では、static ルートからも PHP のソース (`.php` `.inc` など) を配信しない。

### cache

ブロックを書けば有効 (`enabled = false` で無効)。

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `enabled` | bool | `true` | キャッシュする |
| `default_ttl` | duration | `0` | 鮮度の指定が無い 200 応答の TTL |
| `max_ttl` | duration | `"1d"` | TTL の上限 |
| `stale_while_revalidate` | duration | `0` | 期限切れを返しつつ裏で再検証する時間 |
| `stale_if_error` | duration | `0` | origin の失敗時に期限切れを返す時間 |
| `include_query` | bool | `true` | クエリ文字列をキーに含める |
| `bypass_cookies` | list | `[]` | この名前で始まる Cookie があればキャッシュを使わない |

## 例

### 静的配信

```hcl
global {
  worker_processes = 4

  file_cache {
    max_size   = "512MB"
    revalidate = "2s"
  }
}

server "static" {
  port = 8080
  root = "./public"

  headers {
    set = { "X-Frame-Options" = "DENY" }
  }

  route "/" {
    type    = "static"
    index   = ["index.html"]
    methods = ["GET", "HEAD", "OPTIONS"]
  }

  route "/_status" {
    type = "status"

    security {
      deny_all = true
      ip_allow = ["127.0.0.1/32", "::1/128"]
    }
  }
}
```

### リバースプロキシとキャッシュ

```hcl
global {
  response_cache {
    max_size        = "256MB"
    max_object_size = "8MB"
  }
}

server "app" {
  port = 8080

  route "/" {
    type = "proxy"

    backend {
      upstream = "${env("APP_UPSTREAM", "http://127.0.0.1:3000")}"
      timeout  = "15s"

      headers {
        set = {
          Host            = "$host"
          X-Forwarded-For = "$remote_addr"
        }
      }
    }

    cache {
      default_ttl            = "30s"
      max_ttl                = "1h"
      stale_while_revalidate = "10s"
      stale_if_error         = "10m"
      bypass_cookies         = ["session"]
    }
  }
}
```

### FastCGI (PHP)

```hcl
server "php" {
  port = 8080
  root = "/var/www/html"

  route "/" {
    type = "fastcgi"

    fastcgi {
      address          = "unix:/run/php/php-fpm.sock"
      index            = "index.php"
      front_controller = "/index.php"
      timeout          = "60s"
      params           = { APP_ENV = "production" }
    }
  }

  route "/assets" {
    type          = "static"
    cache_control = "public, max-age=86400"
  }
}
```

### HTTP/3

```hcl
server "h3" {
  port = 8443
  root = "./public"

  tls {
    enabled     = true
    cert        = "/etc/ssl/example/fullchain.pem"
    key         = "/etc/ssl/example/privkey.pem"
    min_version = "TLS1.3"
  }

  http3 {
    advertise       = true
    alt_svc_max_age = 3600
  }

  route "/" {
    type = "static"
  }
}
```
