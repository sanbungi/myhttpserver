# アーキテクチャ設計 (0.3)

HTTP/1.1・HTTP/2・HTTP/3 を同じリクエスト処理に載せ、HCL2 設定、レスポンスキャッシュ、
FastCGI、管理 CLI を加えたサーバー。ここには設計と、モジュール間の契約をまとめる。

0.2 までは Python の asyncio で書いていた。0.3 で Rust (tokio) に移した。

## 全体像

```
   myhttpserver CLI --(Unix socket)--> admin.rs --> server.rs   設定の世代、待ち受け、reload、停止
                                                       |
                           +---------------------------+   世代と server ごとに Site を 1 つ作る
                           |
      TCP  http1.rs  HTTP/1.x --------------------+
      TLS  http2.rs  HTTP/2   --+                 +--> pipeline::process --> router::respond
      UDP  http3.rs  HTTP/3   --+-- multiplex.rs -+                             |
                                                       +------------------------+--------------+
                                                  static_files         response_cache     raw / redirect
                                                       |                     |            / status
                                                  file_cache          proxy / fastcgi_handler
                                                                       |
                                                                   balancer (upstream の組)
```

プロセスは 1 つで、`worker_processes` 本のスレッドが接続を分担する (`cores.rs`)。TCP の接続は、受け付けたときに
接続のいちばん少ないスレッドへ渡し、閉じるまでそのスレッドだけが処理する。HTTP/3、管理ソケット、ヘルスチェックは
別の実行環境で動く。キャッシュ、統計、IP ごとの接続数はすべてのスレッドで共有する。落ちたときの再起動は
systemd などに任せる。

### 設定の世代

- 設定を読み直すと、server ごとの `Site` (ルート、キャッシュ、証明書、接続プール) を新しく作る。
  全部作れてから、待ち受けソケットの行き先 (`Binding`) を差し替える。途中で失敗したら何も変えない。
- ポートが同じ待ち受けソケットは引き継ぐので、reload の間も接続を取りこぼさない。
- 古い世代は `Phase::Draining` になり、処理中のリクエストを終えた接続から閉じる。
  `graceful_timeout` を過ぎたら `Phase::Killed` にして打ち切る。期限は世代の全 server で共通。
- 閉じるときは、処理が済んだかではなく、相手が受け取り終えたかで判断する。HTTP/2 は送信待ちのデータと
  カーネルの未送信分、HTTP/3 は相手の確認を見て、進んでいる間は待つ。相手を待つ処理には必ず期限を付ける。
- 接続したばかりでまだ何も送っていない相手は、最初のリクエストを 1 秒だけ待つ。使い回している接続も、次の
  リクエストを 0.1 秒待ち、届いたら `Connection: close` を付けて答える。すぐ閉じると、次のリクエストと入れ違い、
  忙しい接続の半分ほどが reload のたびに失敗する。
- 統計だけは server 名ごとに引き継ぐ。応答キャッシュは空から始まる。

## モジュールの責務

| モジュール | 責務 |
| --- | --- |
| `config.rs` / `config_loader.rs` | 正規化済みの設定 / HCL2 と JSON の読み込み、`include`、スキーマ検証 |
| `config_loader/proxy_hosts.rs` | `proxy_host` `redirect_host` `access_list` を、`server` と `route` に展開する |
| `nginx.rs`, `nginx_import.rs` | nginx の設定の構文と `include` / 同じ `config.rs` の形への変換 |
| `nginx_command.rs` | `nginx` という名前で起動されたときの引数、pid ファイル、ログの場所 |
| `vars.rs`, `rules.rs` | `$変数`、正規表現、`map` / `rewrite` `return` `if` `try_files` の実行 |
| `names.rs` | `Host` と SNI の名前から `server` を選ぶ |
| `cli.rs`, `admin.rs`, `control.rs` | CLI、制御ソケットと Prometheus 形式、サーバーの操作の契約 |
| `server.rs`, `site.rs` | 待ち受けと世代の管理 / 1 つの server の共有状態 |
| `cores.rs` | 接続を処理するスレッド。それぞれが自分の epoll を持つ |
| `privileges.rs` | root で起動したときに、リクエストを扱うスレッドの権限を下げる |
| `limits.rs` | 接続の受け入れ判定。IP ごとの接続数、BAN リスト |
| `http1.rs`, `request.rs`, `transport.rs` | HTTP/1.x の接続、厳格な構文解析、平文と TLS の違いの吸収 |
| `http2.rs`, `http3.rs`, `multiplex.rs`, `qpack.rs` | HTTP/2 (h2 クレート)、HTTP/3 (quinn の上に自前)、その共通部分 |
| `http.rs` | `Request` / `Response` / `Headers` と、日付・ETag |
| `target.rs` | request-target の正規化。デコードするのはここだけ |
| `pipeline.rs` | プロトコル非依存の処理。検証→ルーティング→圧縮→ヘッダー→条件付き、アクセスログ |
| `router.rs` | ルート選択、アクセス制御、内部での移動、種別ごとの振り分け |
| `auth.rs` | Basic 認証と `htpasswd` のハッシュ |
| `static_files.rs`, `file_cache.rs`, `autoindex.rs` | 静的配信。stat 検証つき LRU と圧縮済みの版 |
| `sealed.rs` | 書き換えられないファイルの複製 (memfd)。`sendfile` で送る |
| `balancer.rs` | upstream の組。振り分け、失敗の記録、ヘルスチェック、sticky |
| `gate.rs` | upstream の同時実行枠を接続と IP で分け合う |
| `response_cache.rs` | proxy / fastcgi 用の共有キャッシュ (RFC 9111) |
| `proxy.rs`, `upstream.rs`, `ssrf.rs` | リバースプロキシ / HTTP/1.1 クライアント / 接続先の検証 |
| `fastcgi.rs`, `fastcgi_handler.rs` | FastCGI のレコード層と接続プール / CGI 変数と応答の変換 |
| `stats.rs`, `logging.rs`, `compress.rs`, `net.rs`, `tls.rs` | 統計、ログ、圧縮、IP アドレス、TLS の設定 |

単体テストは各ファイルの末尾に、外から見た動作のテストは `tests/` (pytest) に置く。

## 契約

### Response

- 本文は `Body` の 4 種類。`Bytes` だけが圧縮の対象になる。`Omitted` は HEAD への応答で、GET なら送る長さを持つ。
- `Body::Stream` は `next()` が `None` を返すまで読む。途中で捨てると取得元の処理も打ち切られる。
  `length` と届いた量が違えば、HTTP/1.1 は RST、HTTP/2・HTTP/3 はストリームのリセットで失敗を伝える。
- `Content-Length`、`Date`、`Connection` は、プロトコルごとの送信側が付ける。
- `permit` は upstream の枠。送り終えるまで `Response` と一緒に持つ。
- `variants` は、使い回せる圧縮済みの版の置き場所。
- 後始末はすべて `Drop` で行う。取り消されたタスクは、続きのコードを実行しない。

### ルートの選択と内部での移動

- 順番は nginx と同じ: 完全一致、最長の前方一致 (`^~` ならここで決まり)、書いた順の正規表現、前方一致。
  入れ子は階層ごとに選ぶ。内側の長い一致や `^~` は、外側の階層の選択に影響しない。
- `satisfy any` で認証を省けるのは、許可の規則に当たったときだけ。どの規則にも当たらないのは許可ではない。
- 1 つのルートの中では、書き換え (`rules`)、頻度の制限、IP と認証、`try_files`、本体の順に進む。
- `try_files`、`error_pages`、`rewrite ... last`、インデックスで別のパスに移ったら、ルートを選び直し、
  **移った先のアクセス制御も必ず通す**。移動は 10 回まで。
- 正規表現は PCRE の意味に直してから使う (`vars.rs` の `from_pcre`)。`\<` や `$` は Rust の regex と意味が違い、
  そのまま使うと拒否の規則をすり抜けられる。
- 正規表現には後戻りの上限があり、超えたら一致しなかったことにせず 500 にする。

### upstream の組

- 選んだサーバーは `Lease` で数える。応答を送り終えるか、取り消されたら `Drop` で返す。
- 接続できなかったときはメソッドによらず、送った後の失敗は冪等なメソッドだけ、次のサーバーでやり直す。
  応答を 1 バイトでもクライアントに送り始めたら、やり直さない。
- 101 の後の接続は、プールに戻さない。
- ヘルスチェックは世代に属し、世代が終わると止まる。

### nginx の設定の変換

- 対応していない命令は、必ずエラーにする。読み飛ばすと、制限が黙って外れる。
  無視してよいのは `nginx_import.rs` の `IGNORED` にある、応答の内容もアクセス制御も変えないものだけ。
- 期待する動作は `tests/advanced/test_nginx_config.py` の表に書く。nginx が入っていれば、本物の応答とも比べる。
- 静的配信の細かい違いは `Route::like_nginx` で切り替える: `/` の無いディレクトリは必ず 301、一覧の無いディレクトリは
  403、文字コードを勝手に付けない (中身と違うと文字化けする)。
- `try_files` の候補がディレクトリを指すかは、設定に書かれた文字列の末尾だけで決める。展開した値の末尾で決めると、
  `/docs/` に対する `$uri` までディレクトリ扱いになり、転送が終わらなくなる。
- 変数の入った `root` (`Root::Computed`) は、リクエストごとに `is_usable_root` で確かめる。値にはクライアントの送った
  文字が入りうる。応答キャッシュのキーにも足す。

### 権限

- Linux の権限はスレッドごと。`user` があれば、`Cores` と HTTP/3 のスレッドはすべて権限を下げ、下げられなければ
  プロセスを終える。そこから作られるスレッドは引き継ぐ。
- root のままなのは、`serve` を動かすメインスレッド、ログを書くスレッド、`Keeper` だけ。証明書の鍵、ポート、ログを開く
  処理は `Keeper` で行い、リクエストに由来する処理は決して渡さない。
- 起動時に作るものでも、クライアントに見せるもの (`autoindex` の一覧) は、下げた権限で読む。

### origin の取得

`response_cache::Fetch::fetch(Request) -> Response`。proxy と fastcgi はこの形でキャッシュに渡す。
キャッシュは、条件付きヘッダーを差し替えた `Request` を渡して再検証する。

## 資源の上限

1 人のクライアントが他の利用者を止められないよう、次の上限を守る。変えるときは
`tests/advanced/test_security.py` と `test_review_findings.py` を必ず実行する。

| 対象 | 上限 | 場所 |
| --- | --- | --- |
| upstream の同時実行 | 接続あたり 16、IP あたり 64 (プールの 1/4、1/2 を超えない)。応答を送り終えるまで返さない | `gate.rs` |
| upstream への接続 | server ごとに同時に 256。待機中のものは upstream ごとに 64 まで | `proxy.rs`, `upstream.rs` |
| 静的ファイルの複製が使う記述子 | 全体で 1024。超えた分は普通のメモリに置く | `sealed.rs` |
| HTTP/2・HTTP/3 で同時に処理するストリーム | 接続あたり 50 | `multiplex.rs` |
| HTTP/2・HTTP/3 の受信ボディ | 接続あたり 16MB か `max_body_size` の 2 倍。処理が終わるまで数える | `multiplex.rs` |
| 応答前の取り消し | 連続 200 回、毎秒 50 回まで回復 | `multiplex.rs` |
| 受信しない相手 | 30 秒で 16KB も受け取らなければ切断。遅いだけなら待つ | `transport.rs`, `multiplex.rs` |
| 窓を開けない HTTP/2 ストリーム | ほかのストリームが進んでいても 120 秒 | `http2.rs` |
| HTTP/2・HTTP/3 で送信を待つデータ | ストリームあたり 64KB ずつ読む | `multiplex.rs`, `http2.rs` |
| HTTP/2 でまとめて送るために溜めるデータ | 接続あたり 32KB。送り終えると手放す | `transport.rs` |
| FastCGI の応答ヘッダー | 64KB、255 個。超えたら 502 | `fastcgi_handler.rs` |
| IP ごとの数え方 | IPv6 は /64 を 1 つとみなす | `net.rs` (`client_group`) |
| WebSocket のトンネル | 普通のリクエストの枠は使わない。クライアントの接続数の上限で決まる | `http1.rs` |
| パスワードの照合 | 同時に 4 つ。切断されても、計算が終わるまで数える | `auth.rs` |
| 頻度の制限の記録 | zone ごとに 10 万キー。溢れたら古いものから捨て、新しいキーも必ず数える | `limits.rs` |
| 書き込みを待つエラーログ | 4096 行。端末やファイルが止まっても応答は待たせず、超えた行を捨てる | `logging.rs` |
| TLS ハンドシェイク前の接続 | `max_connections` と `max_connections_per_ip` に数える | `server.rs` |
| QUIC のハンドシェイク途中の接続 | 64 を超えたら Retry、1024 を超えたら無視。Retry で送信元を確かめた後は `max_connections_per_ip` に数える | `http3.rs` |
| upstream の圧縮データ | 小分けに展開する | `upstream.rs` |
| ヘッダー | 255 行、64KB | `request.rs`, `multiplex.rs` |

- 相手が名乗る長さ (Content-Length、フレーム長) だけを根拠にメモリを確保しない。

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
- 管理者は、`ignore_cache_control` や `strip_cookies` で保存する範囲を広げられる。それでも `private` と `no-store` の
  応答は保存しない。`strip_cookies` は origin に Cookie を渡さないので、利用者ごとの内容は返ってこない。
- 取得中にそのキーが消されたら、届いた応答は保存しない。タグは届くまで分からないので、タグで消したときは
  取得中のものをすべて保存しない。

キャッシュは server ごとに 1 つで、すべてのスレッドが共有する。

## 性能

1 リクエストの時間の 7 割以上はカーネルの送受信で、サーバー側で減らせるのは命令、メモリの確保、複製、時計の参照。
次の形は、測って効果のあったもの。崩すときは測り直す。

- ヘッダーの名前と値は、受信した領域を `Bytes` で共有する。`Headers` は名前の有無を示すビット (`marks`) を持ち、
  無い名前は探さずに分かる。誤って「無い」とは答えないよう、足すときは必ず `mark` を通す。
- 制御文字の検査は、届いたときに構文解析 (`request.rs`、`multiplex.rs`、`upstream.rs`) で 1 度だけ行う。
  `push_clean` と `into_clean` に渡してよいのは、検査済みの値だけ。それ以外は `push` と `set` が取り除く。
- `target.rs` は、すでに正規化されたパスを複製せずに使う。近道と通常の処理が一致することは、単体テストで総当たりしている。
- 待たずに終わる処理には、タイマーを作らない (`within`)。延び続ける期限は、鳴ったときに掛け直す (`Alarm`)。
  停止の合図は、接続ごとに 1 度だけ登録する (`Reach`)。
- 大きな Future は `Box::pin` に入れる。入れないと、移すたびに数 KB を複製する。
  接続の Future を別の `async` で包まない。包むたびに大きさが倍になり、接続あたり 30KB 増えたことがある。
- キャッシュのキーはハッシュを 1 度だけ計算する。リクエストの領域を指しているので、保存するときは
  `Key::detached` で切り離す。忘れると、小さなキーが受信バッファ全体を抱え続ける。
- 使った順の記録は近似。静的ファイルは粗い時計 (1〜10ms) で覚え、応答のキャッシュは、最近使ったものを動かさない。
- 1 つの接続に関わる処理は、1 つのスレッドで済ませる。スレッドをまたぐと、相手が眠っていれば起きるまでに約 50µs
  かかる。upstream への待機中の接続も、つないだスレッドのものを使う (`cores::current`)。
- リクエストごとに通る所で、tokio の `Mutex` や `Semaphore` を取り合わない。待ち手に順に渡すので、渡した相手が起きるまで
  全員が待つ。`ssrf.rs` で使っていたときは、中継が毎秒 2 万件で頭打ちになった。upstream の枠 (`gate.rs`) は、空いたら
  同じスレッドの待ち手に先に渡す。ただし 10ms より長く待っているものがあれば、そちらを優先する。
- 32KB 以上の静的ファイルは、封をした memfd に写しておき、平文の HTTP/1.x なら `sendfile` で送る。元のファイルを直接
  送らないのは、送っている途中で書き換えられると、新旧が混ざった内容が届くため。
- `max_file_size` を超えるファイルは、ディスクを待つことがあるので、別スレッドの `sendfile` で 4MB ずつ送る。
  リクエストが取り消されてもそのスレッドは止まらないので、必ず複製した記述子を使う。元の番号を使うと、
  同じ番号を引き継いだ別の接続に書いてしまう。
- `sendfile` で送ると、同じマシンにいて間隔を空けて読む相手には、`write` より遅くなることがある (受信バッファの数え方
  による)。nginx の `sendfile on` でも同じ。
- HTTP/2 の送信は `transport::Batched` に溜め、届いているリクエストをすべて処理してから 1 度に暗号化して送る。
  h2 は 1 フレームごとに flush するので、`Batched` の `poll_flush` は何もしない。代わりに `http2::serve` が、
  待ちに入る前に必ず `Batch::flush` を呼ぶ。待つ所を足すときに忘れると、応答が届かないまま止まる。
- HTTP/2 のストリームは、まず接続のタスクの中で 1 度だけ poll し (`http2::start`)、終わらなかったものだけを
  別のタスクにする。静的ファイルやキャッシュは、タスクを作らずに終わる。
- FastCGI は、変数と 16KB までの本文を 1 度に送る。分けると PHP-FPM をその回数だけ起こす。
  UNIX ソケットへの接続と最初の送信は、書けるという通知を待たない。

測っても差が出なかったので、採用していないもの: mimalloc、`target-cpu=x86-64-v3`、ヘッダーと本文を 1 つの領域に
まとめる送信、スレッドごとの統計、スレッドを CPU に固定すること、待機中の upstream の接続を使う前の `peek` を省くこと。

## HTTP/3

- QUIC と TLS 1.3 は quinn を使う。HTTP/3 のフレームと QPACK は自前で処理する。既存の h3 クレートは、
  相手が名乗った長さのフレームが揃うまで際限なく溜めるため使わない。
- QPACK は動的表を使わない (大きさ 0 と伝える)。
- TCP 側の応答に `Alt-Svc` を付けて HTTP/3 を広告する。
- 0-RTT は有効にしない (リプレイ対策)。
