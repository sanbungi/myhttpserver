# CapRover + DokuWiki

この構成は、リポジトリ内の `myhttpserver` をポート80で起動し、同一コンテナ内の
Apache/PHP（ポート8080）で動くDokuWikiへリバースプロキシします。

## デプロイ

1. CapRoverでアプリを作成します。
2. **App Configs > Persistent Directories** に次を追加します。
   - Path in App: `/var/lib/dokuwiki`
   - Label: `dokuwiki-data`（任意の一意な名前）
3. HTTP Settingsでドメインを割り当て、HTTPSを有効化します。
4. リポジトリのルートで `caprover deploy` を実行し、作成したアプリを選びます。
5. `https://<割り当てたドメイン>/install.php` を開いて初期設定します。

`conf/local.php` が作成されると、Apacheは `install.php` へのアクセスを自動的に拒否します。

## 永続化と更新

ページ、設定、プラグイン、テンプレートは `/var/lib/dokuwiki` に保存されます。
ローカルボリュームを使うため、CapRoverのInstance Countは `1` のまま運用してください。

再デプロイ時には `myhttpserver` とDokuWiki本体が再ビルドされますが、永続データは維持されます。
DokuWikiの取得元を固定したい場合は、Dockerfileの `DOKUWIKI_DOWNLOAD_URL` をバージョン付き
tarball URLへ変更してください。既定値はDokuWiki公式のstable tarballです。
