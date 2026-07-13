# VM deployment

Debian/Ubuntu VM上で、CapRoverを使わずmyhttpserverとDokuWikiを直接運用する構成です。
Dockerコンテナはsystemdが管理し、VM再起動時にも自動起動します。

## 初回導入

DNSのAレコードをVMのグローバルIPに向け、TCP/80とTCP/8000を許可してから実行します。

```bash
git clone https://github.com/sanbungi/myhttpserver.git
cd myhttpserver
make install LETSENCRYPT_EMAIL=admin@example.com
```

既定値は `myhttp.nanora.work`、HTTPSポート8000です。変更する場合:

```bash
make install \
  DOMAIN=wiki.example.com \
  HTTPS_PORT=8000 \
  LETSENCRYPT_EMAIL=admin@example.com
```

導入後に次を開きます。

```text
https://myhttp.nanora.work:8000/install.php
```

Let's EncryptのHTTP-01認証はTCP/80を使用します。証明書は `/etc/letsencrypt`に保存され、
Certbotのタイマーで自動更新されます。更新後はdeploy hookがmyhttpserverを再起動します。

## 更新

```bash
make update
```

`make update`は次の順序で処理します。

1. 未コミット変更がないことを確認
2. `git pull --ff-only`
3. `/var/backups/myhttpserver-dokuwiki` にDokuWikiデータを保存
4. 最新イメージをビルド
5. systemdサービスを再起動
6. HTTPSヘルスチェック失敗時は直前イメージへ戻す

ローカルのソースをpullせずにビルドする場合:

```bash
sudo env SKIP_GIT_PULL=1 ./deploy/vm/update.sh
```

## 運用

```bash
make status
make logs
make backup
sudo certbot renew --dry-run
```

永続データは `/var/lib/myhttpserver/dokuwiki`、バックアップは
`/var/backups/myhttpserver-dokuwiki` に保存されます。

## 削除

```bash
make uninstall
```

サービスとコンテナだけを削除し、Wikiデータ、バックアップ、証明書は保持します。

## 注意

- VMのTCP/80（証明書認証）とTCP/8000（HTTPS本体）をファイアウォールで許可してください。
- HTTP-01の認証中は、他のプロセスがホストのTCP/80を使用できません。
- `Server` ヘッダーは外側のNginxを経由しないため `MyHTTPServer` になります。
