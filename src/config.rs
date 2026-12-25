//! 検証済みの設定。読み込みと検証は `config_loader` が行う。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::compress::Encoding;
use crate::net::Network;
use crate::privileges::Identity;
use crate::vars::{Pattern, Template};

const KB: u64 = 1024;
const MB: u64 = 1024 * KB;

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub global: Global,
    pub servers: Vec<Server>,
    pub pools: Vec<Pool>,
    /// 読み込みは成功したが、利用者に知らせること
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Global {
    /// リクエストを扱うスレッドの権限。None なら起動したときのまま
    pub user: Option<Identity>,
    /// リクエストを処理するスレッド数
    pub worker_processes: usize,
    /// server ごとの同時接続数
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub timeout: Duration,
    pub timeout_keepalive: Duration,
    pub graceful_timeout: Duration,
    pub max_body_size: u64,
    /// 優先順
    pub compression_methods: Vec<Encoding>,
    pub ban_list_file: Option<String>,
    pub logging: Logging,
    pub file_cache: FileCache,
    pub response_cache: ResponseCache,
    pub admin: Admin,
}

impl Default for Global {
    fn default() -> Self {
        Self {
            user: None,
            worker_processes: 1,
            max_connections: 1024,
            max_connections_per_ip: 20,
            timeout: Duration::from_secs(30),
            timeout_keepalive: Duration::from_secs(65),
            graceful_timeout: Duration::from_secs(30),
            max_body_size: 2 * MB,
            compression_methods: vec![Encoding::Gzip, Encoding::Zstd],
            ban_list_file: None,
            logging: Logging::default(),
            file_cache: FileCache::default(),
            response_cache: ResponseCache::default(),
            admin: Admin::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Logging {
    /// 小文字の debug / info / warning / error / critical
    pub level: String,
    pub app_name: String,
    pub log_dir: String,
    pub error_log_file: Option<String>,
    pub access_log_file: Option<String>,
    pub max_bytes: u64,
    pub backup_count: u32,
    /// `%(remote_addr)s` などを含む書式
    pub access_format: String,
    pub access_datefmt: String,
    pub access_logger_name: String,
    /// 互換用。使わない
    pub output: String,
    pub format: String,
}

impl Default for Logging {
    fn default() -> Self {
        Self {
            level: "info".into(),
            app_name: "myhttpserver".into(),
            log_dir: "logs".into(),
            error_log_file: None,
            access_log_file: None,
            max_bytes: 5 * MB,
            backup_count: 5,
            access_format: "%(remote_addr)s - - [%(asctime)s] \"%(method)s %(url)s \
                            %(http_version)s\" %(status_code)s %(response_size)s \
                            \"%(user_agent)s\""
                .into(),
            access_datefmt: "%d/%b/%Y:%H:%M:%S %z".into(),
            access_logger_name: "access".into(),
            output: "stdout".into(),
            format: "text".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FileCache {
    pub max_size: u64,
    /// 超えるファイルはキャッシュせず、都度ディスクから流す
    pub max_file_size: u64,
    /// この間は stat を省く
    pub revalidate: Duration,
}

impl Default for FileCache {
    fn default() -> Self {
        Self {
            max_size: 256 * MB,
            max_file_size: 8 * MB,
            revalidate: Duration::from_secs(1),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResponseCache {
    pub max_size: u64,
    pub max_object_size: u64,
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self {
            max_size: 128 * MB,
            max_object_size: 4 * MB,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Admin {
    pub enabled: bool,
    pub socket: String,
}

impl Default for Admin {
    fn default() -> Self {
        Self {
            enabled: true,
            socket: "run/myhttpserver.sock".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub name: String,
    /// ホスト名。待ち受けるアドレスではない
    pub host: String,
    /// 空なら `--host` のアドレスで待ち受ける
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    /// 同じ待ち受けを分け合うとき、Host をこれと照合する
    pub names: Vec<HostPattern>,
    /// どの server の names にも当たらないリクエストを受ける
    pub default: bool,
    pub root: Option<String>,
    pub http2: bool,
    pub tls: Option<Tls>,
    /// 有効な場合だけ Some。`tls` も必ず Some
    pub http3: Option<Http3>,
    pub headers: HeaderRules,
    /// X-Frame-Options などの既定のヘッダーを付ける
    pub default_headers: bool,
    pub compress: bool,
    /// ルートを選ぶ前に実行する
    pub rules: Vec<Rule>,
    pub routes: Vec<Route>,
    /// ルートを選ぶ前に決まった応答に使う、ヘッダーと error_pages
    pub base: Option<Box<Route>>,
}

/// server 名の照合。小文字で持つ。
#[derive(Clone, Debug, PartialEq)]
pub enum HostPattern {
    Exact(String),
    /// "*.example.com" の ".example.com"
    Suffix(String),
    /// "www.example.*" の "www.example."
    Prefix(String),
    Regex(Pattern),
}

impl std::fmt::Display for HostPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exact(name) => write!(f, "{name}"),
            Self::Suffix(name) => write!(f, "*{name}"),
            Self::Prefix(name) => write!(f, "{name}*"),
            Self::Regex(pattern) => write!(f, "{pattern:?}"),
        }
    }
}

impl Default for Server {
    fn default() -> Self {
        Self {
            name: "default".into(),
            host: "localhost".into(),
            addresses: Vec::new(),
            port: 80,
            names: Vec::new(),
            default: false,
            root: None,
            http2: true,
            tls: None,
            http3: None,
            headers: HeaderRules::default(),
            default_headers: true,
            compress: true,
            rules: Vec::new(),
            routes: Vec::new(),
            base: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Tls {
    pub cert: String,
    pub key: String,
    /// 証明書を示さず、ハンドシェイクを断る。cert と key は使わない
    pub reject: bool,
    /// false なら TLS 1.2 から
    pub tls13_only: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Http3 {
    pub port: u16,
    pub advertise: bool,
    pub alt_svc_max_age: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct HeaderRules {
    pub remove: Vec<String>,
    /// 同名のヘッダーを置き換える。`add` と `set` を統合したもの
    pub set: Vec<(Bytes, Bytes)>,
    /// nginx の add_header。同名があっても足す
    pub add: Vec<AddHeader>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AddHeader {
    pub name: Bytes,
    pub value: Template,
    /// false なら成功とリダイレクトの応答にだけ付ける
    pub always: bool,
    /// 同名のものを置き換える
    pub replace: bool,
}

/// リクエストのパスとの照合方法。
#[derive(Clone, Debug, PartialEq)]
pub enum Matcher {
    /// "/" で区切った単位で前方一致する。"/a" は "/a/b" に当たり、"/ab" には当たらない
    Segments,
    /// 文字列として前方一致する (nginx の location)。"/a" は "/ab" にも当たる
    Prefix,
    Exact,
    Regex(Pattern),
    /// 内部からの転送だけが届く (nginx の "@name")
    Named,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Route {
    /// `Matcher::Segments` では、"/" 以外は末尾の "/" を持たない
    pub path: String,
    pub matcher: Matcher,
    /// 前方一致のうちこれが選ばれたら、正規表現のルートを試さない
    pub before_regex: bool,
    /// 囲んでいる前方一致のルートのパス。正規表現は、そこが選ばれたときだけ試す
    pub within: Option<String>,
    pub action: Action,
    /// None なら server.root
    pub root: Option<Root>,
    pub rules: Vec<Rule>,
    pub try_files: Option<TryFiles>,
    pub error_pages: Vec<ErrorPage>,
    /// クライアントからは直接届かない
    pub internal: bool,
    /// None なら global.max_body_size だけに従う
    pub max_body_size: Option<u64>,
    pub limits: Vec<RateLimit>,
    /// 空なら制限なし
    pub methods: Vec<String>,
    /// methods に無いものは、OPTIONS も含めて 403 にする (nginx の limit_except)
    pub methods_strict: bool,
    pub index: Vec<String>,
    pub autoindex: bool,
    /// 空なら付けない
    pub cache_control: Bytes,
    /// 拡張子から種類が分からないファイルの Content-Type
    pub default_type: Option<String>,
    /// 拡張子ごとの Content-Type。None なら内蔵の表
    pub types: Option<Arc<Types>>,
    /// 文字コードの書かれていない Content-Type に足す
    pub charset: Option<Charset>,
    /// 静的配信の細かい働きを nginx に合わせる。"/" の無いディレクトリはいつも "/" 付きへ
    /// 転送し、一覧の無いディレクトリは 403 にし、文字コードを勝手に付けない
    pub like_nginx: bool,
    pub allow_dotfiles: bool,
    pub headers: HeaderRules,
    /// 先に当たったものに従う。どれにも当たらなければ許可する
    pub access: Vec<AccessRule>,
    pub auth: Option<Auth>,
    /// true なら、アドレスと認証のどちらかを満たせばよい
    pub satisfy_any: bool,
    /// 有効な場合だけ Some。proxy と fastcgi だけが持つ
    pub cache: Option<Cache>,
}

impl Default for Route {
    fn default() -> Self {
        Self {
            path: "/".into(),
            matcher: Matcher::Segments,
            before_regex: false,
            within: None,
            action: Action::Static,
            root: None,
            rules: Vec::new(),
            try_files: None,
            error_pages: Vec::new(),
            internal: false,
            max_body_size: None,
            limits: Vec::new(),
            methods: Vec::new(),
            methods_strict: false,
            index: vec!["index.html".into()],
            autoindex: false,
            cache_control: "max-age=3600".into(),
            default_type: None,
            types: None,
            charset: None,
            like_nginx: false,
            allow_dotfiles: false,
            headers: HeaderRules::default(),
            access: Vec::new(),
            auth: None,
            satisfy_any: false,
            cache: None,
        }
    }
}

impl Route {
    /// 許可か拒否。どの規則にも当たらなければ None。
    pub fn verdict(&self, ip: IpAddr) -> Option<bool> {
        let found = self.access.iter().find(|rule| rule.covers(ip));
        found.map(|rule| rule.allow)
    }

    pub fn error_page(&self, status: u16) -> Option<&ErrorPage> {
        let mut pages = self.error_pages.iter();
        pages.find(|page| page.statuses.contains(&status))
    }

    /// 誰でも使えるわけではない。
    pub fn is_restricted(&self) -> bool {
        !self.access.is_empty() || self.auth.is_some()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AccessRule {
    pub allow: bool,
    /// None ならすべて
    pub network: Option<Network>,
}

impl AccessRule {
    fn covers(&self, ip: IpAddr) -> bool {
        self.network.is_none_or(|network| network.contains(ip))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Charset {
    pub name: String,
    /// 足す対象の種類。"*" はすべて
    pub types: Vec<String>,
}

/// 静的ファイルの置き場所。
#[derive(Clone, Debug, PartialEq)]
pub enum Root {
    /// この下に、リクエストのパス全体を足す
    Under(String),
    /// Under と同じ。場所はリクエストごとに決まる
    Computed(Template),
    /// path に当たった部分を、directory で置き換える
    Alias { directory: String, path: String },
}

/// Basic 認証。
#[derive(Clone, Debug, PartialEq)]
pub struct Auth {
    pub realm: String,
    /// htpasswd 形式
    pub users_file: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RateLimit {
    /// 同じ名前のものは数を共有する
    pub zone: String,
    /// None ならクライアントのアドレス
    pub key: Option<Template>,
    pub per_second: f64,
    pub burst: u32,
    /// 待たせずに受ける数。burst と同じなら待たせない
    pub nodelay: u32,
    pub status: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TryFiles {
    /// 末尾が "/" ならディレクトリを探す
    pub candidates: Vec<Template>,
    pub fallback: Fallback,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Fallback {
    Status(u16),
    Named(String),
    Uri(Template),
}

#[derive(Clone, Debug, PartialEq)]
pub struct ErrorPage {
    pub statuses: Vec<u16>,
    /// 応答のステータス。None なら元のまま、Some(0) なら転送先に任せる
    pub replace: Option<u16>,
    pub to: Fallback,
}

/// nginx の rewrite モジュールに相当する命令。
#[derive(Clone, Debug, PartialEq)]
pub enum Rule {
    If(Condition, Vec<Rule>),
    Set(String, Template),
    Return {
        status: u16,
        /// リダイレクトなら Location、それ以外は本文
        text: Option<Template>,
        /// 本文の種類が、パスの拡張子から分からないとき
        content_type: Option<String>,
    },
    Rewrite {
        pattern: Pattern,
        to: Template,
        /// 新しいクエリの後ろに、元のクエリを足す
        keep_query: bool,
        flag: Flag,
    },
    Break,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Flag {
    /// 次の命令へ進む
    Continue,
    /// ルートを選び直す
    Last,
    /// 今のルートのまま続ける
    Break,
    Redirect(u16),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Condition {
    pub value: Template,
    pub test: Test,
    pub negate: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Test {
    /// 空でも "0" でもない
    True,
    Equals(String),
    Matches(Pattern),
    IsFile,
    IsDirectory,
    Exists,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Static,
    Proxy(Box<Backend>),
    FastCgi(FastCgi),
    Raw {
        status: u16,
        body: String,
    },
    Redirect {
        url: String,
        code: u16,
    },
    /// 統計
    Status,
    /// 接続の数だけの、nginx の stub_status と同じ形の統計
    StubStatus,
}

/// 小文字の拡張子ごとの Content-Type。
pub type Types = HashMap<Vec<u8>, String>;

#[derive(Clone, Debug, PartialEq)]
pub struct Backend {
    /// 検証済みの http:// または https:// の URL。ホストが `Pool` の名前なら、そのどれかへ送る
    pub upstream: String,
    pub path: PathMapping,
    pub connect_timeout: Duration,
    /// 読み書きが進まないまま待つ時間
    pub timeout: Duration,
    pub remove_headers: Vec<String>,
    pub set_headers: Vec<(String, Template)>,
    /// 応答から除くヘッダー
    pub hide_headers: Vec<String>,
    pub rewrite_url: Option<String>,
    /// Location の先頭の置き換え (置き換える文字列, 新しい値)
    pub redirects: Vec<(String, Template)>,
    /// IP、CIDR、ホスト名
    pub ssrf_allow: Vec<String>,
    pub tls: UpstreamTls,
    pub retry: Retry,
    /// false なら、届いた分からすぐ送る
    pub buffering: bool,
    pub websocket: bool,
    /// WebSocket で、どちらからもデータが届かないまま待つ時間
    pub tunnel_timeout: Duration,
    /// upstream のエラー応答も error_pages で置き換える
    pub intercept_errors: bool,
}

impl Default for Backend {
    fn default() -> Self {
        Self {
            upstream: String::new(),
            path: PathMapping::Strip,
            connect_timeout: Duration::from_secs(10),
            timeout: Duration::from_secs(30),
            remove_headers: Vec::new(),
            set_headers: Vec::new(),
            hide_headers: Vec::new(),
            rewrite_url: None,
            redirects: Vec::new(),
            ssrf_allow: Vec::new(),
            tls: UpstreamTls::default(),
            retry: Retry::default(),
            buffering: true,
            websocket: false,
            tunnel_timeout: Duration::from_secs(3600),
            intercept_errors: false,
        }
    }
}

/// upstream に送るパスの作り方。
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PathMapping {
    /// ルートのパスを除き、upstream の URL のパスに足す
    Strip,
    /// 届いたパスのまま送る
    Keep,
    /// ルートのパスに当たった部分を、upstream の URL のパスで置き換える (nginx)
    Replace,
}

/// https の upstream の確かめ方。
#[derive(Clone, Debug, PartialEq)]
pub struct UpstreamTls {
    pub verify: bool,
    /// SNI と証明書の名前。None なら接続先のホスト名
    pub name: Option<String>,
    /// PEM。None なら公開の認証局
    pub ca: Option<String>,
}

impl Default for UpstreamTls {
    fn default() -> Self {
        Self {
            verify: true,
            name: None,
            ca: None,
        }
    }
}

/// 別の upstream でやり直す条件。
#[derive(Clone, Debug, PartialEq)]
pub struct Retry {
    /// 接続や通信の失敗
    pub on_error: bool,
    pub on_timeout: bool,
    pub statuses: Vec<u16>,
    /// 更新系のメソッドも、送った後でやり直す
    pub non_idempotent: bool,
    /// 最初の 1 回を含む上限。0 なら台数だけ
    pub tries: usize,
    /// これを過ぎたらやり直さない。0 なら制限なし
    pub timeout: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            on_error: true,
            on_timeout: true,
            statuses: Vec::new(),
            non_idempotent: false,
            tries: 0,
            timeout: Duration::ZERO,
        }
    }
}

/// 負荷を分け合う upstream の組。
#[derive(Clone, Debug, PartialEq)]
pub struct Pool {
    pub name: String,
    pub balance: Balance,
    pub members: Vec<Member>,
    pub sticky: Option<Sticky>,
    pub health_check: Option<HealthCheck>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Balance {
    RoundRobin,
    LeastConn,
    /// 応答までの時間と処理中の数の積が最も小さいもの
    LeastTime,
    /// 無作為に選んだ 2 台のうち、処理中の少ない方
    Random,
    /// 空きのある最初の 1 台
    First,
    ClientIp,
    Hash(Template),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub address: Address,
    pub weight: u32,
    /// fail_timeout の間にこれだけ失敗したら外す。0 なら外さない
    pub max_fails: u32,
    pub fail_timeout: Duration,
    /// 0 なら制限なし
    pub max_connections: usize,
    /// ほかが全部使えないときだけ使う
    pub backup: bool,
    pub down: bool,
}

/// 同じ利用者を同じ 1 台に送るための Cookie。
#[derive(Clone, Debug, PartialEq)]
pub struct Sticky {
    pub cookie: String,
    /// None ならブラウザを閉じるまで
    pub max_age: Option<Duration>,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HealthCheck {
    /// None なら TCP で接続できるかだけを見る
    pub path: Option<String>,
    pub host: Option<String>,
    pub interval: Duration,
    pub timeout: Duration,
    /// 続けて成功したら戻す
    pub rise: u32,
    /// 続けて失敗したら外す
    pub fall: u32,
    /// 正常とみなすステータスの範囲
    pub statuses: Vec<(u16, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    Unix(String),
    /// IPv6 の角括弧は外してある
    Tcp(String, u16),
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unix(path) => write!(f, "unix:{path}"),
            Self::Tcp(host, port) if host.contains(':') => write!(f, "[{host}]:{port}"),
            Self::Tcp(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FastCgi {
    pub address: Address,
    /// FastCGI サーバーから見たドキュメントルート
    pub root: Option<String>,
    /// 先頭の "/" は外してある
    pub index: String,
    pub front_controller: Option<String>,
    pub script_extensions: Vec<String>,
    pub params: Vec<(String, Template)>,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    pub max_connections: usize,
    /// 待機中の接続は PHP-FPM の子プロセスを占有するので、明示したときだけ使い回す
    pub keep_alive: bool,
    /// true ならスクリプトの実在をこのホストの root で確認する
    pub check_script: bool,
    /// アプリケーションのエラー応答も error_pages で置き換える
    pub intercept_errors: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cache {
    /// 鮮度指定も Last-Modified も無い 200 応答に使う TTL
    pub default_ttl: Duration,
    /// 鮮度指定の無い応答の TTL をステータスごとに決める。`default_ttl` と経験則より優先する
    pub status_ttl: Vec<(u16, Duration)>,
    pub max_ttl: Duration,
    pub stale_while_revalidate: Duration,
    pub stale_if_error: Duration,
    pub include_query: bool,
    /// キーに含めず origin にも渡さないクエリの名前。末尾の "*" は前方一致
    pub ignore_query: Vec<String>,
    /// クエリを名前順に並べ、順序だけが違う URL を 1 つにまとめる
    pub sort_query: bool,
    /// キーに足す値
    pub key: Vec<Template>,
    /// 前方一致
    pub bypass_cookies: Vec<String>,
    /// どれかが空でも "0" でもなければキャッシュを使わない
    pub bypass: Vec<Template>,
    /// Cookie を origin に渡さず、無いものとして扱う
    pub strip_cookies: bool,
    /// 応答の Set-Cookie を捨てて保存する。strip_cookies が必要
    pub strip_set_cookie: bool,
    /// origin の Cache-Control と Expires に従わず、設定の TTL だけを使う
    pub ignore_cache_control: bool,
    /// PURGE メソッドを受け付けるアドレス
    pub purge_allow: Vec<Network>,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            default_ttl: Duration::ZERO,
            status_ttl: Vec::new(),
            max_ttl: Duration::from_secs(86400),
            stale_while_revalidate: Duration::ZERO,
            stale_if_error: Duration::ZERO,
            include_query: true,
            ignore_query: Vec::new(),
            sort_query: false,
            key: Vec::new(),
            bypass_cookies: Vec::new(),
            bypass: Vec::new(),
            strip_cookies: false,
            strip_set_cookie: false,
            ignore_cache_control: false,
            purge_allow: Vec::new(),
        }
    }
}
