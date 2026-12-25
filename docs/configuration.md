# 設定リファレンス

設定は HCL2 で書く。`{` で始まるファイルは同じ構造の JSON として読む。
誤りは 1 回の読み込みでまとめて報告される (構文エラーは `ファイル:行:列`)。
未知のキー・ブロック、型や範囲の誤り、重複は起動エラーになる。

nginx の設定ファイルもそのまま読める。[nginx の設定を使う](#nginx-の設定を使う)を参照。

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
- 文字列内の `$host` などは[変数](#変数)として、リクエストごとに置き換える。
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

### include

```hcl
include = ["conf.d/*.hcl", "sites-enabled/*"]

server "main" {
  port = 8080
}
```

ファイルの直下に書く。`*` `?` `[...]` が使え、名前の順に読む。相対パスは、書いたファイルのあるディレクトリが起点。
読み込んだファイルのブロックは、1 つのファイルに書いたのと同じに扱う。`global` は全体で 1 つだけ。

- ワイルドカードに当たるファイルが無いのは正常。名前を指定したファイルが無ければエラー。
- 名前が `.conf` などのファイルは nginx の設定として読む ([見分け方](#nginx-の設定を使う))。HCL の設定に混ぜてよい。

### 変数

`headers`、`backend.headers`、`redirect.url`、`try_files`、`rate_limit.key`、`cache.key` などで使える。

| 変数 | 値 |
| --- | --- |
| `$remote_addr` `$remote_port` | クライアントのアドレスとポート |
| `$remote_user` | Basic 認証の名前 (正しいとは限らない) |
| `$host` | ポートを除いた小文字のホスト名 |
| `$request_port` `$is_request_port` | `Host` に書かれたポートと、あれば `:` |
| `$scheme` `$https` | `http` / `https`、`on` か空 |
| `$request_method` `$server_protocol` | メソッド、`HTTP/1.1` など |
| `$request_uri` | 届いたままのパスとクエリ |
| `$uri` | 復号して正規化した、今のパス |
| `$args` `$is_args` | クエリと、あれば `?` |
| `$server_name` `$server_port` `$server_addr` | このサーバー |
| `$document_root` `$request_filename` | ルート、対応するファイル |
| `$http_NAME` `$arg_NAME` `$cookie_NAME` | ヘッダー、クエリ、Cookie。ヘッダーの `-` は `_` と書く |
| `$proxy_add_x_forwarded_for` | 届いた `X-Forwarded-For` に接続元を足したもの |
| `$upstream_cache_status` | `HIT` `MISS` など |
| `$1`〜`$9`、`$名前` | 正規表現のルートのグループ |

知らない `$名前` は、文字のまま残る。

### 型

| 型 | 書き方 |
| --- | --- |
| duration | `"500ms"` `"30s"` `"5m"` `"1h"` `"1d"`、数値は秒 |
| size | `"512k"` `"64MB"` `"1g"` (1k = 1024)、数値はバイト |
| list | `["a", "b"]`。文字列 1 つは 1 要素のリストになる |

## global

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `worker_processes` | int ≥1 | `1` | 接続を処理するスレッド数。CPU のコア数が目安。1 つの接続は 1 つのスレッドが受け持つ。変更は再起動で反映される |
| `max_connections` | int ≥1 | `1024` | `server` ごとの同時接続数 |
| `max_connections_per_ip` | int ≥1 | `20` | 1 つの IP (IPv6 は /64) からの同時接続数 |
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
| `max_size` | size | `"128MB"` | `server` ごとのキャッシュ上限 |
| `max_object_size` | size | `"4MB"` | 保存する応答 1 件の上限 |

### global > admin (管理ソケット)

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `enabled` | bool | `true` | 管理 CLI 用の Unix ソケットを開く |
| `socket` | string | `"run/myhttpserver.sock"` | ソケットのパス |

## server "名前"

`server` か `proxy_host` / `redirect_host` が 1 つ以上必要。

同じポートの `server` は、`Host` ヘッダーと `server_names` を比べて選ぶ。完全一致、最も長い `*.名前`、`名前.*`、
正規表現の順に調べ、どれにも当たらなければ `default_server` (無ければ最初の `server`) が受ける。
TLS の証明書は SNI で選ぶ。同じポートに TLS の有無を混ぜることはできない。

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `host` | string | `"localhost"` | サーバーのホスト名 (待ち受けアドレスは `listen` か `--host`) |
| `server_names` | list | なし | 受け持つ名前。`example.com` `*.example.com` `www.*` `~正規表現` |
| `default_server` | bool | `false` | 名前がどれにも当たらないリクエストを受ける |
| `listen` | list | `--host` | 待ち受ける IP アドレス |
| `port` | 1-65535 | `80` | TCP の待ち受けポート |
| `root` | string | なし | ドキュメントルート。`static` ルート、`check_script = true` の `fastcgi` ルートがあれば必須 |
| `http2` | bool | `true` | TLS の ALPN で h2 を提示する |
| `compress` | bool | `true` | 応答を圧縮する |
| `default_headers` | bool | `true` | `X-Frame-Options` などの既定のヘッダーを付ける |
| `tls` | block | 無効 | TLS |
| `http3` | block | 無効 | HTTP/3 |
| `headers` | block | なし | このサーバーの応答ヘッダー |
| `route "/path"` | block | なし | [ルート](#route-path) |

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

ラベルの先頭に、nginx の `location` と同じ記号を書ける。

| ラベル | 照合 |
| --- | --- |
| `"/path"` | `/` 区切りの前方一致 (`/pathology` には当たらない)。最も長いものを使う |
| `"= /path"` | 完全一致。最優先 |
| `"^~ /path"` | 前方一致。最も長く一致したら、正規表現を調べない |
| `"~ 正規表現"` `"~* 正規表現"` | 正規表現。書いた順に調べ、前方一致より優先する。`~*` は大文字と小文字を区別しない |
| `"@名前"` | URL では届かない。`try_files` と `error_pages` の行き先 |

パスの末尾の `/` は無視する。同じ server 内で重複するパスはエラー。
要求のパスは復号と正規化をしてから比べるので、`/my%20docs` ではなく `/my docs` と書く。`%`、`..`、`//` を含むパスはエラー。

`static` はシンボリックリンクをたどる。`root` の外や PHP のソースを指すリンクを置くと、その中身を配信する。

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `type` | enum | `"static"` | `static` `proxy` `raw` `redirect` `fastcgi` `status` |
| `methods` | list | 制限なし | `GET` `HEAD` `POST` `PUT` `DELETE` `PATCH` `OPTIONS` |
| `index` | list | `["index.html"]` | ディレクトリのインデックス (`static`) |
| `autoindex` | bool | `false` | ディレクトリ一覧を出す (`static`) |
| `cache_control` | string | `"max-age=3600"` | 静的配信の `Cache-Control` |
| `allow_dotfiles` | bool | `false` | `.` で始まるファイルを配信する |
| `root` | string | `server.root` | このルートのドキュメントルート |
| `alias` | string | なし | ルートのパスの部分を、このディレクトリに置き換える。`root` とは併用できない |
| `try_files` | list | なし | 順に探し、最初にあったファイルを使う。`"$uri/"` のように `/` で終わるものはディレクトリを探す。最後は必ず行き先: `"/path"` `"@名前"` `"=404"` |
| `error_pages` | map | なし | ステータスごとの行き先。`{ "502 503" = "/error.html" }`、`"=200 /path"` でステータスを変える |
| `internal` | bool | `false` | 外からは 404。`try_files` や `error_pages` からだけ使える |
| `max_body_size` | size | `global.max_body_size` | リクエストボディの上限 |
| `headers` | block | なし | このルートの応答ヘッダー |
| `security` | block | なし | IP アドレスによるアクセス制御 |
| `auth` | block | なし | Basic 認証 |
| `satisfy` | enum | `"all"` | `any` なら、`security` と `auth` のどちらかを満たせばよい |
| `rate_limit` | block | なし | リクエストの頻度の制限 |
| `backend` | block | なし | `proxy` で必須 |
| `fastcgi` | block | なし | `fastcgi` で必須 |
| `respond` | block | なし | `raw` で必須 |
| `redirect` | block | なし | `redirect` で必須 |
| `cache` | block | なし | 応答キャッシュ。`proxy` / `fastcgi` のみ |

`status` はサーバー全体の統計を返す (`?format=prometheus` で Prometheus 形式)。`security` で保護すること。

### security

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `deny_all` | bool | `false` | `ip_allow` 以外を拒否する |
| `ip_allow` | list | `[]` | 許可する IP / CIDR |

`ip_allow` は `deny_all = true` と一緒に使う。`ip_allow` だけの設定は、制限が効かないまま公開されるのを防ぐためエラーにする。

ルートは大文字と小文字を区別する。`/mnt/c` や macOS の既定のように、区別しないファイルシステムを `root` にすると、
`/ADMIN/` のような別の綴りで `/admin` の制限を避けられる。該当する設定は `check` と起動ログが警告する。

### auth

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `users_file` | string | 必須 | `名前:ハッシュ` を 1 行ずつ書いたファイル (`htpasswd` の形式)。変更は `reload` で反映する。同じ名前は最初の行だけが有効 |
| `realm` | string | `"Restricted"` | 認証の画面に出す名前 |

ハッシュは bcrypt、`$apr1$`、`$1$`、`$5$`、`$6$`、`{SHA}`、`{PLAIN}` (平文)。先頭の印の無い平文は受け付けない。
パスワードは暗号化されずに流れるので、HTTPS と一緒に使う。

### rate_limit

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `rate` | string | 必須 | `"10r/s"` `"30r/m"` |
| `burst` | int ≥0 | `0` | 頻度を超えて受け付ける数 |
| `nodelay` | bool | `true` | `false` なら、`burst` の分は間隔が空くまで待たせる |
| `key` | string | 接続元 | 数える単位。`"$http_x_api_key"` など。空になるリクエストは制限しない |
| `zone` | string | ルートごと | 同じ名前のルートどうしで、数を共有する。`rate` も同じにする |
| `status` | 400-599 | `429` | 超えたときのステータス |

### backend

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `upstream` | URL | 必須 | 転送先。ホストに [`upstream` ブロック](#upstream-名前)の名前を書くと、その組に振り分ける |
| `connect_timeout` | duration >0 | `"10s"` | 接続のタイムアウト |
| `timeout` | duration >0 | `"30s"` | upstream のタイムアウト |
| `preserve_path` | bool | `false` | `false` ならルートのパスを除いて送る。`true` なら届いたパスのまま送る |
| `headers` | block | なし | upstream へ送るヘッダー ([変数](#変数)が使える) |
| `hide_headers` | list | `[]` | 応答から除くヘッダー |
| `buffering` | bool | `true` | `false` なら、応答を溜めずにそのまま流す (Server-Sent Events など) |
| `websocket` | bool | `false` | WebSocket を中継する (HTTP/1.1 のみ) |
| `tunnel_timeout` | duration >0 | `"1h"` | WebSocket で何も流れないときに切るまでの時間 |
| `intercept_errors` | bool | `false` | upstream のエラー応答も `error_pages` で置き換える |
| `tls` | block | なし | `https://` の検証。`verify` (`true`)、`name` (照合する名前)、`ca` (PEM) |
| `retry` | block | 下記 | 別のサーバーでやり直す条件 |
| `rewrite_url` | string | なし | 応答内のこの URL をサーバー側の URL に書き換える |
| `ssrf_allow` | list | `[]` | 追加で接続を許可する IP / CIDR / ホスト名 |

- `upstream` に書いたホストは、内部アドレスでも許可する。最初に LAN 内 (`10.0.0.0/8` など) を指していた名前は、
  コンテナの作り直しで IP が変わっても LAN 内なら使い続けられる。公開アドレスだった名前が内部を指すようになった
  場合は 403 にするので、意図した変更なら `ssrf_allow` に書く。
- 名前が英数字と `-` だけのリクエストヘッダーを upstream に送る (`fastcgi` も同じ)。CGI / WSGI 系のアプリや PHP が
  `X_Real_IP` や `X.Real.IP` を `X-Real-IP` と同じに扱い、偽装できてしまうため。
- `rewrite_url` で書き換える応答は 8MB まで。超えた応答は 502 になる。

#### retry

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `on` | list | `["error", "timeout"]` | やり直す理由。`error` `timeout` と `502` などのステータス |
| `non_idempotent` | bool | `false` | `POST` `PATCH` なども、送った後でやり直す (二重に実行されうる) |
| `tries` | int ≥0 | `0` | 最初の 1 回を含む回数。`0` は台数まで |
| `timeout` | duration | `0` | これを過ぎたらやり直さない。`0` は制限なし |

接続できなかったときは何も届いていないので、`POST` でも次のサーバーに送る。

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
| `intercept_errors` | bool | `false` | アプリのエラー応答も `error_pages` で置き換える |

- `keep_alive = true` にすると、待機中の接続が PHP-FPM の子プロセスを占有する (最大 10 秒)。
  `max_connections` を `pm.max_children` より小さくすること。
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
| `status_ttl` | map | `{}` | ステータスごとの `default_ttl`。`{ "404" = "10s" }`。500・502・503・504 は保存しない |
| `max_ttl` | duration | `"1d"` | TTL の上限 |
| `stale_while_revalidate` | duration | `0` | 期限切れを返しつつ裏で再検証する時間 |
| `stale_if_error` | duration | `0` | origin の失敗時に期限切れを返す時間 |
| `include_query` | bool | `true` | クエリ文字列をキーに含める。`false` なら、保存する応答の取得では origin にもクエリを渡さない |
| `bypass_cookies` | list | `[]` | この名前で始まる Cookie があればキャッシュを使わない |
| `ignore_query` | list | `[]` | キーから除き、origin にも渡さないクエリ。`["utm_*", "fbclid"]` |
| `sort_query` | bool | `false` | クエリを名前の順に並べてからキーにする |
| `key` | list | `[]` | キーに足す値。`["$cookie_lang"]` なら言語ごとに保存する |
| `bypass` | list | `[]` | どれかが空でも `"0"` でもなければ、キャッシュを使わない。`["$arg_nocache"]` |
| `strip_cookies` | bool | `false` | `Cookie` を origin に渡さず、Cookie のあるリクエストにもキャッシュを使う |
| `strip_set_cookie` | bool | `false` | `Set-Cookie` を除いて保存する。`strip_cookies` が必須 |
| `ignore_cache_control` | bool | `false` | origin の `max-age` や `no-cache` に従わず、`default_ttl` を使う。`private` と `no-store` には従う |
| `purge_allow` | list | `[]` | `PURGE` メソッドを許す IP / CIDR |

`strip_cookies` は、利用者ごとに内容が変わらないルート (画像、CSS など) だけに使う。

#### キャッシュを消す

| 方法 | CLI | PURGE メソッド |
| --- | --- | --- |
| URL | `cache purge --url /a` | `PURGE /a` (`Host` も一致するもの) |
| 前方一致 | `cache purge --prefix /blog` | — |
| 正規表現 | `cache purge --regex '^/post/[0-9]+$'` | — |
| タグ | `cache purge --tag post-1` | `Surrogate-Key: post-1` ヘッダー (空白区切りで複数) |
| 全部 | `cache purge --all` | — |

- タグは、origin が応答の `Surrogate-Key`、`Cache-Tag`、`xkey` に書く。クライアントには送らない。
- origin は、`X-Accel-Expires` でこのキャッシュだけの TTL を秒数で指定できる。ほかの指定より優先し、`0` なら保存しない。
- `--soft` は消さずに期限切れにする。origin が落ちていれば `stale_if_error` で、更新中は
  `stale_while_revalidate` で、前の内容を返せる。
- `cache list` は、保存している応答を使われた回数の多い順に表示する。

## upstream "名前"

負荷を分け合うサーバーの組。`backend.upstream` に `"http://名前"` と書いて使う。

```hcl
upstream "app" {
  balance = "least_conn"

  server "10.0.0.1:3000" { weight = 2 }
  server "10.0.0.2:3000" {}
  server "10.0.0.9:3000" { backup = true }

  health_check { path = "/health" }
  sticky { cookie = "route" }
}

server "main" {
  port = 8080

  route "/" {
    type = "proxy"
    backend { upstream = "http://app" }
  }
}
```

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `balance` | enum | `"round_robin"` | 振り分け方 (下の表) |
| `hash_key` | string | `"$request_uri"` | `balance = "hash"` で使う値 |
| `servers` | list | `[]` | 設定の要らないサーバーの `"host:port"` |
| `server "host:port"` | block | なし | サーバー。`servers` と合わせて 1 つ以上必要 |
| `health_check` | block | なし | 定期的に調べる |
| `sticky` | block | なし | Cookie で同じサーバーに送る |

`http://名前:3000` のようにポートを書いた URL は、組ではなく実在のホストとして扱う。

| `balance` | 送り先 | HAProxy の名前 |
| --- | --- | --- |
| `round_robin` | 重みに応じて順番に | `roundrobin` |
| `least_conn` | 処理中のリクエストが最も少ない | `leastconn` |
| `least_time` | 応答時間と処理中の数の積が最も小さい | — |
| `random` | 無作為に選んだ 2 台の、空いている方 | `random` |
| `first` | 上限 (`max_connections`) に達していない最初の 1 台 | `first` |
| `client_ip` | 接続元の IP で決まる | `source` |
| `hash` | `hash_key` の値で決まる。サーバーが減っても、残りへの割り当ては変わらない | `uri` |

HAProxy の名前で書いてもよい。

### server "host:port"

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `address` | string | ラベル | `host:port` か `unix:/path` |
| `weight` | int ≥1 | `1` | 重み |
| `max_fails` | int ≥0 | `1` | `fail_timeout` の間にこれだけ失敗したら、`fail_timeout` の間使わない。`0` は無効 |
| `fail_timeout` | duration >0 | `"10s"` | 同上 |
| `max_connections` | int ≥0 | `0` | 同時に送る数。`0` は制限なし |
| `backup` | bool | `false` | ほかが使えないときだけ使う |
| `down` | bool | `false` | 使わない |

### health_check

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `path` | string | なし | `GET` するパス。無ければ TCP で接続できるかだけを調べる |
| `host` | string | サーバー | 送る `Host` |
| `interval` | duration >0 | `"10s"` | 間隔 |
| `timeout` | duration >0 | `"5s"` | 応答を待つ時間 |
| `rise` | int ≥1 | `2` | 続けてこれだけ成功したら戻す |
| `fall` | int ≥1 | `3` | 続けてこれだけ失敗したら外す |
| `status` | list | `["200-399"]` | 正常とみなすステータス |

### sticky

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `cookie` | string | `"lb"` | Cookie の名前。値はアドレスのハッシュ (総当たりで推測はできる) |
| `max_age` | duration | なし | 無ければブラウザを閉じるまで |
| `path` | string | `"/"` | Cookie の `Path` |

状態は `stats` と、`status` ルートの Prometheus 形式 (`myhttpserver_backend_up` など) に出る。

## proxy_host "名前"

ドメインを転送するだけの設定を、Nginx Proxy Manager のように短く書く。

```hcl
access_list "staff" {
  allow      = ["10.0.0.0/8"]
  users_file = "/etc/myhttpserver/users"
  satisfy    = "any"
}

proxy_host "blog" {
  domains        = ["blog.example.com", "*.blog.example.com"]
  forward        = "http://10.0.0.5:3000"
  hsts           = true
  block_exploits = true

  tls {
    cert = "/etc/letsencrypt/live/blog.example.com/fullchain.pem"
    key  = "/etc/letsencrypt/live/blog.example.com/privkey.pem"
  }

  location "/admin" {
    forward     = "http://10.0.0.6:8080"
    access_list = "staff"
  }
}

redirect_host "old" {
  domains = ["old.example.com"]
  to      = "https://blog.example.com"
}
```

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `domains` | list | 必須 | 受け持つ名前 (`server_names` と同じ書き方) |
| `forward` | URL / list | 必須 | 転送先。複数書けば振り分ける。`upstream` の名前でもよい |
| `balance` | enum | `"round_robin"` | 振り分け方 |
| `port` `https_port` | 1-65535 | `80` `443` | 待ち受けるポート |
| `tls` | block | なし | `cert` `key` `min_version`。書けば HTTPS でも待ち受ける |
| `force_https` | bool | `true` | HTTP に来たら HTTPS へ転送する (308) |
| `hsts` `hsts_subdomains` | bool | `false` | `Strict-Transport-Security` を付ける (1 年) |
| `http2` `http3` | bool | `true` `false` | HTTPS で使うプロトコル |
| `websocket` | bool | `true` | WebSocket を中継する |
| `block_exploits` | bool | `false` | よくある攻撃の形をしたクエリを 403 にする。アプリ側の対策の代わりにはならない |
| `cache_assets` | bool | `false` | 画像、CSS、JavaScript などをキャッシュする |
| `access_list` | string | なし | 使う `access_list` の名前 |
| `max_body_size` | size | `global.max_body_size` | リクエストボディの上限 |
| `timeout` | duration >0 | `"30s"` | upstream のタイムアウト |
| `headers` `backend_headers` | block | なし | 応答に付けるヘッダー、upstream へ送るヘッダー |
| `backend_tls` | block | なし | `backend.tls` と同じ |
| `location "/path"` | block | なし | パスごとの `forward` `balance` `websocket` `headers` `access_list` |

- upstream には、届いた `Host` と、`X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`、`X-Forwarded-Host` を送る。
- `location` にも、書かなければ外側の `access_list` が効く。
- `redirect_host` は `domains` `to` `code` (`301`) `preserve_path` (`true`) と、上と同じ `port` 〜 `http3` を書ける。
- `access_list` は `allow` (IP / CIDR)、`users_file`、`realm`、`satisfy` (`all` / `any`)。
- 細かい設定が要るときは、`server` と `route` で書く。両方を混ぜてよい。

## nginx の設定を使う

```bash
myhttpserver check --config /etc/nginx/nginx.conf
myhttpserver serve --config /etc/nginx/nginx.conf
```

`nginx.conf` 全体も、`server` だけを書いた 1 ファイルも読める。HCL の `include` にも書ける。
名前が `.conf` `.nginx` `.vhost` のファイルと、`sites-enabled` / `sites-available` の中の拡張子の無いファイルを
nginx の設定とみなす。相対パスは、`nginx.conf` のあるディレクトリが起点。

**対応していない命令は、`ファイル:行` の付いたエラーになる。** 制限が黙って外れることを防ぐため、読み飛ばさない。
性能の調整やログのように、無視しても働きの変わらない命令だけは無視し、`check` と起動ログにまとめて表示する。

| 分類 | 対応する命令 |
| --- | --- |
| 構造 | `include` `http` `events` `server` `location` (入れ子、`=` `^~` `~` `~*` `@`) `map` `upstream` `user` `worker_processes` `worker_connections` |
| 待ち受け | `listen` (`ssl` `http2` `quic` `default_server`、IPv6) `server_name` (ワイルドカード、正規表現) `ssl_certificate` `ssl_certificate_key` `ssl_protocols` `ssl_reject_handshake` `http2` `http3` `keepalive_timeout` |
| ファイル | `root` (変数も可) `alias` `index` `autoindex` `try_files` `error_page` `types` `default_type` `charset` `charset_types` `expires` `add_header` `gzip` |
| 書き換え | `return` `rewrite` `set` `break` `if` (中に書けるのは `return` `rewrite` `set` `break`) |
| 制限 | `allow` `deny` `satisfy` `auth_basic` `auth_basic_user_file` `internal` `limit_except` (`deny all`) `limit_req` `limit_req_zone` `limit_req_status` `client_max_body_size` |
| 中継 | `proxy_pass` `proxy_set_header` `proxy_hide_header` `proxy_redirect` `proxy_buffering` `proxy_intercept_errors` `proxy_next_upstream` とその `_tries` `_timeout`、`proxy_connect_timeout` `proxy_read_timeout` `proxy_ssl_verify` `proxy_ssl_name` `proxy_ssl_trusted_certificate` |
| 振り分け | `least_conn` `least_time` `ip_hash` `hash` `random` `sticky cookie`、`server` の `weight` `max_fails` `fail_timeout` `max_conns` `backup` `down` |
| キャッシュ | `proxy_cache` `proxy_cache_path` `_key` `_valid` `_bypass` `_use_stale` `_background_update` `_methods` `proxy_no_cache` `proxy_ignore_headers`。`fastcgi_` でも同じ |
| FastCGI | `fastcgi_pass` `fastcgi_param` `fastcgi_index` `fastcgi_split_path_info` `fastcgi_keep_conn` `fastcgi_hide_header` とタイムアウト |

主な未対応: `stream` `mail` `auth_request` (`off` を除く) `ssl_verify_client` `limit_conn` `set_real_ip_from` `geo` `split_clients`
`sub_filter` `grpc_pass` `uwsgi_pass`、`proxy_pass` の中の変数 (値の決まった `set` と末尾の `$request_uri` を除く)、
`if` の中の `proxy_pass` や `add_header`。

### nginx の実行ファイルと置き換える

`nginx` という名前で起動すると、nginx と同じ引数で動く。起動スクリプトや Docker イメージの
`/usr/sbin/nginx` を、このサーバーの実行ファイルで置き換えられる。

- 引数: `-c` `-p` `-e` `-g` `-t` `-T` `-q` `-v` `-V` `-s stop|quit|reopen|reload`
- `daemon off;` が無ければバックグラウンドで動く。`pid` `error_log` `access_log` の場所も使う。
- アクセスログは全体で 1 つ。`http` の段の `access_log` を使い、`server` や `location` ごとの指定と
  `log_format` は使わない (起動ログに出る)。
- 合図: `SIGTERM` `SIGINT` `SIGQUIT` は処理中の応答を終えてから停止、`SIGHUP` は読み直し、`SIGUSR1` はログの開き直し。
  これらは `nginx` 以外の名前で起動しても同じ。`SIGUSR2` での実行ファイルの入れ替えはできない。
- 無修正のまま置き換えて動くことを確かめた Docker イメージ: `nginx` (Debian、Alpine)、`nginxinc/nginx-unprivileged`、
  `trafex/php-nginx`、`linuxserver/nginx`、`nginxproxy/nginx-proxy`。

Alpine や古いディストリビューションで動かすには、静的にリンクする。

```bash
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --locked --target x86_64-unknown-linux-gnu
```

### nginx と違うところ

- 応答キャッシュはディスクではなくメモリに置く。大きさは `global.response_cache` で決まり、`proxy_cache_path` の
  `max_size` は使わない。`Set-Cookie`、`private`、`no-store` の付いた応答は、`proxy_ignore_headers` があっても保存しない。
- Cookie の付いたリクエストへの応答は、origin が鮮度を明示したときだけ保存する。
- `.well-known` 以外の、`.` で始まるファイルは配信しない。
- `http` の外側が無いファイル (`server` だけのもの) に `types` が無いと、`Content-Type` は内蔵の表で決める。
- 一覧 (`autoindex`) は起動時と読み直しのときに作る。`root` に変数があると使えない。
- root で起動すると、リクエストを扱うスレッドを `user` の権限で動かす (書かなければ `nginx`、`www-data`、`nobody` の
  うち、あるもの)。設定を読み直すスレッドだけは root のままで、メモリを共有しているため、**プロセスを分ける nginx
  ほどの隔離にはならない**。隔離を強めたいときは、systemd の `User=` やコンテナの `--user` で、初めから別の利用者
  として動かす (80 番ポートには `AmbientCapabilities=CAP_NET_BIND_SERVICE`)。`user` の変更には再起動が要る。
- `user` は `/etc/passwd` と `/etc/group` で探す。HCL の設定には無い。
- 古い TLS (1.1 以前) は使わない。`server` の証明書は 1 組だけ。
- リクエストボディはディスクに書かず、メモリに置く。`client_max_body_size 0` は 1 GB とみなす。
- `stub_status` の `Reading` と `Waiting` は常に 0。
- upstream の証明書は、`proxy_ssl_verify on` と書かない限り nginx と同じく検証しない (起動ログに出る)。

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
