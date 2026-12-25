//! nginx の設定を `Config` に変える。
//!
//! 同じ働きにできない命令は、黙って落とさず誤りにする。アクセス制限のつもりで書かれた
//! 命令が効かないまま動くのが、最も危ない。性能の調整だけの命令は無視して知らせる。

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::config::{
    AccessRule, Action, AddHeader, Address, Auth, Backend, Balance, Cache, Charset, Condition,
    Config, ErrorPage, Fallback, FastCgi, Flag, Global, HeaderRules, HostPattern, Http3, Matcher,
    Member, PathMapping, Pool, RateLimit, Retry, Root, Route, Rule, Server, Sticky, Test, Tls,
    TryFiles, Types, UpstreamTls,
};
use crate::config_loader::{check_config, host_pattern, is_hostname, parse_address, parse_rate};
use crate::http::{is_control, is_plain_name};
use crate::net::Network;
use crate::nginx::{self, Directive};
use crate::privileges::{self, Identity};
use crate::response_cache::ERROR_STATUSES;
use crate::vars::{Map, Pattern, Template, Var};

const MB: u64 = 1024 * 1024;
/// 本文はメモリに溜めるので、nginx の「無制限」もここで止める
const MAX_BODY_SIZE: u64 = 1024 * MB;
/// 応答キャッシュはメモリに置くので、ディスクのつもりの大きさをそのまま使わない
const MAX_CACHE_SIZE: u64 = 1024 * MB;
const YEAR: Duration = Duration::from_secs(365 * 86400);
/// `types` を書かないときの表
const DEFAULT_TYPES: [(&str, &str); 3] = [
    ("html", "text/html"),
    ("gif", "image/gif"),
    ("jpg", "image/jpeg"),
];
/// `charset_types` を書かないときの、charset を足す種類
const CHARSET_TYPES: [&str; 6] = [
    "text/html",
    "text/xml",
    "text/plain",
    "text/vnd.wap.wml",
    "application/javascript",
    "application/rss+xml",
];

/// 設定ファイル全体。global の設定も使う。
pub fn load(path: &Path) -> Result<Config, Vec<String>> {
    load_directives(path, &nginx::read(path)?, &[])
}

/// `handled` は、呼び出し側が扱うので「効果がない」と知らせない命令。
pub fn load_directives(
    path: &Path,
    directives: &[Directive],
    handled: &[&str],
) -> Result<Config, Vec<String>> {
    let mut config = import(path, directives, true, handled)?;
    let errors = check_config(&mut config);
    if errors.is_empty() {
        Ok(config)
    } else {
        Err(errors)
    }
}

/// HCL の設定に加える一部分。
pub fn load_part(path: &Path) -> Result<Config, Vec<String>> {
    import(path, &nginx::read(path)?, false, &[])
}

fn import(
    path: &Path,
    directives: &[Directive],
    whole: bool,
    handled: &[&str],
) -> Result<Config, Vec<String>> {
    let mut importer = Importer {
        directory: nginx::base_directory(path),
        config: Config {
            global: Global::default(),
            servers: Vec::new(),
            pools: Vec::new(),
            notes: Vec::new(),
        },
        errors: Vec::new(),
        ignored: BTreeSet::new(),
        names: HashSet::new(),
        constants: HashMap::new(),
        maps: HashMap::new(),
        built_maps: HashMap::new(),
        building: Vec::new(),
        zones: HashMap::new(),
        caches: HashMap::new(),
        types: None,
        has_user: false,
    };
    importer.config.global.max_body_size = MB;
    importer.run(directives);
    if whole && !importer.has_user && privileges::is_root() {
        // nginx では組み立てるときに決まる。配布されているものは、このどれか
        let usual = ["nginx", "www-data", "nobody"].iter();
        let found = usual
            .filter_map(|name| Identity::find(name, None).ok())
            .next();
        if found.is_none() {
            let note = format!("{}: requests are handled as root", path.display());
            importer.config.notes.push(note);
        }
        importer.config.global.user = found;
    }
    importer
        .ignored
        .retain(|name| !handled.contains(&&name[..]));
    if importer.config.servers.is_empty() && whole && importer.errors.is_empty() {
        let message = format!("{}: no server block", path.display());
        importer.errors.push(message);
    }
    if !importer.errors.is_empty() {
        return Err(importer.errors);
    }
    if !importer.ignored.is_empty() {
        let names: Vec<_> = importer.ignored.into_iter().collect();
        let note = format!(
            "{}: these nginx directives have no effect here: {}",
            path.display(),
            names.join(", ")
        );
        importer.config.notes.push(note);
    }
    Ok(importer.config)
}

/// ほかの server と重ならない名前。
pub fn unique_name(servers: &[Server], wanted: &str, port: u16) -> String {
    let taken = |name: &str| servers.iter().any(|s| s.name == name);
    if !taken(wanted) {
        return wanted.to_owned();
    }
    let with_port = format!("{wanted}:{port}");
    if !taken(&with_port) {
        return with_port;
    }
    let mut numbered = (2..).map(|n| format!("{with_port}-{n}"));
    numbered.find(|name| !taken(name)).unwrap_or(with_port)
}

/// 働きを変えない、性能や記録の調整。
const IGNORED: &str = " user pid daemon master_process lock_file env load_module pcre_jit \
    thread_pool timer_resolution working_directory ssl_engine debug_connection \
    worker_rlimit_nofile worker_rlimit_core worker_cpu_affinity worker_priority \
    multi_accept use accept_mutex accept_mutex_delay \
    error_log access_log log_format log_not_found log_subrequest open_log_file_cache \
    sendfile sendfile_max_chunk tcp_nopush tcp_nodelay aio aio_write directio \
    directio_alignment output_buffers postpone_output read_ahead \
    types_hash_max_size types_hash_bucket_size server_names_hash_max_size \
    server_names_hash_bucket_size variables_hash_max_size variables_hash_bucket_size \
    map_hash_max_size map_hash_bucket_size proxy_headers_hash_max_size \
    proxy_headers_hash_bucket_size fastcgi_headers_hash_max_size \
    uwsgi_temp_path scgi_temp_path uwsgi_cache_path scgi_cache_path client_body_buffer_size client_body_temp_path client_body_in_file_only \
    client_body_in_single_buffer client_header_buffer_size large_client_header_buffers \
    connection_pool_size request_pool_size reset_timedout_connection \
    lingering_close lingering_time lingering_timeout \
    keepalive_requests keepalive_time keepalive_disable \
    server_tokens port_in_redirect absolute_redirect server_name_in_redirect \
    recursive_error_pages if_modified_since etag \
    open_file_cache open_file_cache_valid open_file_cache_min_uses open_file_cache_errors \
    gzip_types gzip_comp_level gzip_min_length gzip_buffers gzip_vary gzip_proxied \
    gzip_disable gzip_http_version gzip_static gzip_window gzip_hash \
    resolver resolver_timeout msie_padding msie_refresh chunked_transfer_encoding \
    ssl_ciphers ssl_prefer_server_ciphers ssl_session_cache ssl_session_timeout \
    ssl_session_tickets ssl_session_ticket_key ssl_dhparam ssl_ecdh_curve ssl_stapling \
    ssl_stapling_verify ssl_stapling_file ssl_stapling_responder ssl_trusted_certificate \
    ssl_buffer_size ssl_early_data \
    http2_max_concurrent_streams http2_recv_timeout http2_idle_timeout http2_chunk_size \
    http2_body_preread_size http2_max_field_size http2_max_header_size http2_max_requests \
    http2_recv_buffer_size http3_hq http3_max_concurrent_streams http3_stream_buffer_size \
    quic_retry quic_gso quic_host_key quic_active_connection_id_limit \
    autoindex_exact_size autoindex_format autoindex_localtime ";

/// proxy_ と fastcgi_ で始まる、同じく働きを変えない調整。
const IGNORED_ORIGIN: &str = " http_version buffers buffer_size busy_buffers_size \
    temp_file_write_size temp_path max_temp_file_size request_buffering pass_header \
    socket_keepalive ignore_client_abort force_ranges send_lowat catch_stderr \
    ssl_protocols ssl_ciphers ssl_session_reuse ssl_server_name ssl_verify_depth \
    cache_lock cache_lock_timeout cache_lock_age cache_revalidate cache_min_uses \
    cache_max_range_offset cache_convert_head ";

fn listed(list: &str, name: &str) -> bool {
    !name.contains(' ') && list.contains(&format!(" {name} "))
}

struct Importer {
    /// nginx の設定ディレクトリ。相対パスの起点
    directory: PathBuf,
    config: Config,
    errors: Vec<String>,
    ignored: BTreeSet<String>,
    /// `set` と、正規表現の名前つきグループが作る変数
    names: HashSet<String>,
    /// 今の server の中で、1 つの値にしかならない `set`
    constants: HashMap<String, Option<String>>,
    maps: HashMap<String, Directive>,
    built_maps: HashMap<String, Arc<Map>>,
    building: Vec<String>,
    /// limit_req_zone のキーと、1 秒あたりの数
    zones: HashMap<String, (Option<Template>, f64)>,
    /// proxy_cache_path の inactive
    caches: HashMap<String, Duration>,
    /// `types` を書かないときの表。http の中身だけのファイルでは、外に何が書いてあるか分からない
    types: Option<Arc<Types>>,
    /// `user` が書いてある
    has_user: bool,
}

/// proxy と fastcgi に共通の設定。
#[derive(Clone)]
struct Origin {
    connect: Duration,
    read: Duration,
    hidden: Vec<String>,
    intercept: bool,
    buffering: bool,
    retry: Retry,
    zone: Option<String>,
    key: Option<Template>,
    valid: Vec<(u16, Duration)>,
    bypass: Vec<Template>,
    no_cache: Vec<Template>,
    use_stale: bool,
    use_updating: bool,
    background_update: bool,
    ignore_cache_control: bool,
}

impl Default for Origin {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(60),
            read: Duration::from_secs(60),
            hidden: Vec::new(),
            intercept: false,
            buffering: true,
            retry: Retry::default(),
            zone: None,
            key: None,
            valid: Vec::new(),
            bypass: Vec::new(),
            no_cache: Vec::new(),
            use_stale: false,
            use_updating: false,
            background_update: false,
            ignore_cache_control: false,
        }
    }
}

/// http、server、location の順に引き継がれる設定。
#[derive(Clone)]
struct Level {
    /// この階層で書かれた命令。リスト型の命令は、書かれたら外側の分を引き継がない
    own: HashSet<String>,
    root: Option<Root>,
    index: Vec<String>,
    autoindex: bool,
    default_type: String,
    types: Option<Arc<Types>>,
    charset: Option<String>,
    source_charset: Option<String>,
    charset_types: Vec<String>,
    gzip: bool,
    http2: bool,
    http3: bool,
    cert: Option<String>,
    key: Option<String>,
    tls13_only: bool,
    reject_handshake: bool,
    max_body: u64,
    error_pages: Vec<ErrorPage>,
    add_headers: Vec<AddHeader>,
    expires: Vec<AddHeader>,
    access: Vec<AccessRule>,
    realm: Option<String>,
    users_file: Option<String>,
    satisfy_any: bool,
    limits: Vec<RateLimit>,
    limit_status: u16,
    proxy: Origin,
    fastcgi: Origin,
    set_headers: Vec<(String, Template)>,
    remove_headers: Vec<String>,
    websocket: bool,
    /// None なら proxy_pass から決める
    redirects: Option<Vec<(String, Template)>>,
    tls: UpstreamTls,
    params: Vec<Directive>,
    script_index: String,
    split_path: bool,
    keep_conn: bool,
}

impl Default for Level {
    fn default() -> Self {
        Self {
            own: HashSet::new(),
            root: None,
            index: vec!["index.html".into()],
            autoindex: false,
            default_type: "text/plain".into(),
            types: None,
            charset: None,
            source_charset: None,
            charset_types: CHARSET_TYPES.map(str::to_owned).to_vec(),
            gzip: false,
            http2: false,
            http3: true,
            cert: None,
            key: None,
            tls13_only: false,
            reject_handshake: false,
            max_body: MB,
            error_pages: Vec::new(),
            add_headers: Vec::new(),
            expires: Vec::new(),
            access: Vec::new(),
            realm: None,
            users_file: None,
            satisfy_any: false,
            limits: Vec::new(),
            limit_status: 503,
            proxy: Origin::default(),
            fastcgi: Origin::default(),
            set_headers: Vec::new(),
            remove_headers: Vec::new(),
            websocket: false,
            redirects: None,
            tls: UpstreamTls {
                verify: false,
                ..UpstreamTls::default()
            },
            params: Vec::new(),
            script_index: String::new(),
            split_path: false,
            keep_conn: false,
        }
    }
}

impl Level {
    fn inner(&self) -> Self {
        Self {
            own: HashSet::new(),
            ..self.clone()
        }
    }

    /// この階層で初めて書かれたか。
    fn first(&mut self, name: &str) -> bool {
        self.own.insert(name.to_owned())
    }
}

/// listen の 1 行。
struct Listen {
    address: IpAddr,
    port: u16,
    default: bool,
    ssl: bool,
    http2: bool,
    quic: bool,
}

type Outcome<T> = Result<T, String>;

impl Importer {
    fn run(&mut self, directives: &[Directive]) {
        // conf.d の下のファイルのように、http の中身だけのもの
        let parts = [
            "server",
            "upstream",
            "map",
            "limit_req_zone",
            "proxy_cache_path",
        ];
        let is_part = directives.iter().any(|d| parts.contains(&&d.name[..]));
        if is_part {
            return self.http(directives);
        }
        let mut found = false;
        for d in directives {
            match &d.name[..] {
                "http" if found => self.errors.push(d.error("\"http\" is duplicate")),
                "http" => {
                    found = true;
                    let types = DEFAULT_TYPES
                        .map(|(extension, kind)| (extension.as_bytes().to_vec(), kind.to_owned()));
                    self.types = Some(Arc::new(types.into_iter().collect()));
                    self.http(d.block.as_deref().unwrap_or_default());
                }
                "events" => {
                    for d in d.block.iter().flatten() {
                        self.main(d);
                    }
                }
                "stream" | "mail" => {
                    let message = format!("\"{}\" is not supported; only http is", d.name);
                    self.errors.push(d.error(message));
                }
                _ => self.main(d),
            }
        }
        let global = &mut self.config.global;
        global.max_connections = global
            .max_connections
            .saturating_mul(global.worker_processes);
        // nginx には、クライアントごとの上限が無い
        global.max_connections_per_ip = global.max_connections;
    }

    fn main(&mut self, d: &Directive) {
        let result = match &d.name[..] {
            "user" if privileges::is_root() => self.user(d),
            "worker_processes" => one(d).and_then(|text| {
                self.config.global.worker_processes = match text {
                    "auto" => std::thread::available_parallelism().map_or(1, |n| n.get()),
                    _ => number(d, text)?,
                };
                Ok(())
            }),
            "worker_connections" => one(d).and_then(|text| {
                self.config.global.max_connections = number(d, text)?;
                Ok(())
            }),
            "worker_shutdown_timeout" => one(d).and_then(|text| {
                self.config.global.graceful_timeout = time(d, text)?;
                Ok(())
            }),
            _ => self.other(d),
        };
        self.check(result);
    }

    fn user(&mut self, d: &Directive) -> Outcome<()> {
        let (user, group) = match &d.args[..] {
            [user] => (user, None),
            [user, group] => (user, Some(&group[..])),
            _ => return Err(d.error("needs a user and optionally a group")),
        };
        let found = Identity::find(user, group).map_err(|e| d.error(e))?;
        if found.is_root() {
            self.note(d, "requests are handled as root");
        }
        self.has_user = true;
        self.config.global.user = Some(found).filter(|user| !user.is_root());
        Ok(())
    }

    /// 誤りを記録する。
    fn check<T>(&mut self, result: Outcome<T>) -> Option<T> {
        result.map_err(|e| self.errors.push(e)).ok()
    }

    fn note(&mut self, d: &Directive, message: &str) {
        let note = d.error(message);
        if !self.config.notes.contains(&note) {
            self.config.notes.push(note);
        }
    }

    /// 無視してよい命令でなければ誤り。
    fn other(&mut self, d: &Directive) -> Outcome<()> {
        let origin = ["proxy_", "fastcgi_"];
        let rest = origin.iter().find_map(|p| d.name.strip_prefix(p));
        if listed(IGNORED, &d.name) || rest.is_some_and(|rest| listed(IGNORED_ORIGIN, rest)) {
            self.ignored.insert(d.name.clone());
            return Ok(());
        }
        Err(d.error(format!("\"{}\" is unknown or not supported here", d.name)))
    }

    fn path(&self, text: &str) -> String {
        self.directory.join(text).to_string_lossy().into_owned()
    }

    // --- 変数 ----------------------------------------------------------------

    /// 変数の定義は、使う場所より後ろにあってもよい。先に集めておく。
    fn collect(&mut self, directives: &[Directive]) {
        for d in directives {
            match &d.name[..] {
                "map" => {
                    let name = d.arg(1).trim_start_matches('$').to_owned();
                    self.maps.insert(name, d.clone());
                    continue;
                }
                "set" => {
                    let name = d.arg(0).trim_start_matches('$');
                    self.names.insert(name.to_owned());
                }
                "location" | "rewrite" | "if" => {
                    for arg in &d.args {
                        for part in arg.split("(?").skip(1) {
                            let part = part.strip_prefix('P').unwrap_or(part);
                            let name = part.strip_prefix('<').and_then(|n| n.split_once('>'));
                            if let Some((name, _)) =
                                name.filter(|(n, _)| !n.starts_with(['=', '!']))
                            {
                                self.names.insert(name.to_owned());
                            }
                        }
                    }
                }
                _ => {}
            }
            self.collect(d.block.as_deref().unwrap_or_default());
        }
    }

    fn var(&mut self, d: &Directive, name: &str) -> Outcome<Var> {
        if self.maps.contains_key(name) {
            let map = self.map(name)?;
            return Ok(match self.names.contains(name) {
                true => Var::NamedOrMap(name.to_owned(), map),
                false => Var::Map(map),
            });
        }
        if self.names.contains(name) {
            return Ok(Var::Named(name.to_owned()));
        }
        let unknown = || d.error(format!("the variable \"${name}\" is not supported"));
        Var::builtin(name).ok_or_else(unknown)
    }

    fn template(&mut self, d: &Directive, text: &str) -> Outcome<Template> {
        Template::parse(text, |name| self.var(d, name).map(Some))
    }

    fn templates(&mut self, d: &Directive) -> Outcome<Vec<Template>> {
        d.args.iter().map(|text| self.template(d, text)).collect()
    }

    fn map(&mut self, name: &str) -> Outcome<Arc<Map>> {
        if let Some(done) = self.built_maps.get(name) {
            return Ok(done.clone());
        }
        let d = self.maps[name].clone();
        if self.building.iter().any(|n| n == name) {
            return Err(d.error("the map refers to itself"));
        }
        self.building.push(name.to_owned());
        let map = self.build_map(&d);
        self.building.pop();
        let map = Arc::new(map?);
        self.built_maps.insert(name.to_owned(), map.clone());
        Ok(map)
    }

    fn build_map(&mut self, d: &Directive) -> Outcome<Map> {
        let mut map = Map {
            source: self.template(d, d.arg(0))?,
            exact: Vec::new(),
            patterns: Vec::new(),
            default: Template::default(),
        };
        for entry in d.block.iter().flatten() {
            match (&entry.name[..], &entry.args[..]) {
                ("volatile", []) => continue,
                (_, [_]) => {}
                _ => return Err(entry.error("a map entry needs exactly one value")),
            }
            let value = self.template(entry, entry.arg(0))?;
            if value.vars().any(|var| matches!(var, Var::Group(_))) {
                return Err(entry.error("captures in map values are not supported"));
            }
            let name = &entry.name[..];
            let (regex, ignore_case) = match name.strip_prefix("~*") {
                Some(regex) => (Some(regex), true),
                None => (name.strip_prefix('~'), false),
            };
            if name == "default" {
                map.default = value;
            } else if let Some(regex) = regex {
                map.patterns
                    .push((pattern(entry, regex, ignore_case)?, value));
            } else {
                let name = name.strip_prefix('\\').unwrap_or(name);
                map.exact.push((name.to_owned(), value));
            }
        }
        Ok(map)
    }

    /// 値が 1 つに決まる `set` の変数を置き換える。
    fn substitute(&self, text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(start) = rest.find('$') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
            let (name, tail) = match after.strip_prefix('{').and_then(|t| t.split_once('}')) {
                Some(found) => found,
                None => after.split_at(after.find(|c| !word(c)).unwrap_or(after.len())),
            };
            match self.constants.get(name) {
                Some(Some(value)) => out.push_str(value),
                _ => out.push_str(&rest[start..rest.len() - tail.len()]),
            }
            rest = tail;
        }
        out.push_str(rest);
        out
    }

    fn collect_constants(&mut self, block: &[Directive], conditional: bool) {
        for d in block {
            if d.name == "set" {
                let name = d.arg(0).trim_start_matches('$').to_owned();
                let value = d.arg(1);
                let fixed = !conditional && !value.contains('$');
                let again = self.constants.contains_key(&name);
                let value = (fixed && !again).then(|| value.to_owned());
                self.constants.insert(name, value);
            }
            let inner = d.block.as_deref().unwrap_or_default();
            self.collect_constants(inner, conditional || d.name == "if");
        }
    }

    // --- http ----------------------------------------------------------------

    fn http(&mut self, block: &[Directive]) {
        self.collect(block);
        for d in block {
            let result = match &d.name[..] {
                "limit_req_zone" => self.limit_zone(d),
                "proxy_cache_path" | "fastcgi_cache_path" => self.cache_path(d),
                "upstream" => self.pool(d),
                _ => continue,
            };
            self.check(result);
        }
        let outer = Level {
            types: self.types.clone(),
            ..Level::default()
        };
        let (level, rest) = self.level(&outer, block);
        let mut servers = Vec::new();
        for d in rest {
            let result = match &d.name[..] {
                "server" => {
                    servers.push(d);
                    continue;
                }
                // 先に読んだもの
                "map" | "upstream" | "limit_req_zone" | "proxy_cache_path"
                | "fastcgi_cache_path" => continue,
                "keepalive_timeout" => time(d, d.arg(0)).map(|limit| {
                    // 0 は使い回さないこと。ここでは最も短くする
                    let limit = limit.max(Duration::from_secs(1));
                    self.config.global.timeout_keepalive = limit;
                }),
                "client_header_timeout" | "client_body_timeout" | "send_timeout" => {
                    self.client_timeout(d)
                }
                _ => self.other(d),
            };
            self.check(result);
        }
        for map in self.maps.keys().cloned().collect::<Vec<_>>() {
            let result = self.map(&map);
            self.check(result);
        }
        for d in servers {
            self.server(&level, d);
        }
    }

    fn client_timeout(&mut self, d: &Directive) -> Outcome<()> {
        let limit = time(d, one(d)?)?;
        let timeout = &mut self.config.global.timeout;
        *timeout = (*timeout).max(limit);
        Ok(())
    }

    fn limit_zone(&mut self, d: &Directive) -> Outcome<()> {
        let key = match d.arg(0) {
            "$binary_remote_addr" | "$remote_addr" => None,
            text => Some(self.template(d, text)?),
        };
        let zone = option(d, "zone=").and_then(|z| z.split(':').next());
        let rate = option(d, "rate=").and_then(parse_rate);
        let (Some(zone), Some(rate)) = (zone, rate) else {
            return Err(d.error("needs \"zone=name:size\" and \"rate=10r/s\""));
        };
        self.zones.insert(zone.to_owned(), (key, rate));
        Ok(())
    }

    fn cache_path(&mut self, d: &Directive) -> Outcome<()> {
        let zone = option(d, "keys_zone=").and_then(|z| z.split(':').next());
        let Some(zone) = zone else {
            return Err(d.error("needs \"keys_zone=name:size\""));
        };
        let inactive = match option(d, "inactive=") {
            Some(text) => time(d, text)?,
            None => Duration::from_secs(600),
        };
        let size = match option(d, "max_size=") {
            Some(text) => size(d, text)?,
            None => 0,
        };
        self.caches.insert(zone.to_owned(), inactive);
        let limit = &mut self.config.global.response_cache.max_size;
        *limit = (*limit).max(size.min(MAX_CACHE_SIZE));
        let message = format!(
            "responses are cached in memory (up to {} MB for each server), not in {}",
            *limit / MB,
            d.arg(0)
        );
        self.note(d, &message);
        Ok(())
    }

    fn pool(&mut self, d: &Directive) -> Outcome<()> {
        let name = one(d)?.to_owned();
        if !is_pool_name(&name) {
            return Err(d.error("invalid upstream name"));
        }
        let mut pool = Pool {
            name: name.clone(),
            balance: Balance::RoundRobin,
            members: Vec::new(),
            sticky: None,
            health_check: None,
        };
        for d in d.block.iter().flatten() {
            match &d.name[..] {
                "server" => pool.members.push(self.member(d)?),
                "least_conn" => pool.balance = Balance::LeastConn,
                "least_time" => pool.balance = Balance::LeastTime,
                "ip_hash" => pool.balance = Balance::ClientIp,
                "random" => pool.balance = Balance::Random,
                "hash" => pool.balance = Balance::Hash(self.template(d, d.arg(0))?),
                "sticky" if d.arg(0) == "cookie" => {
                    let max_age = match option(d, "expires=") {
                        None => None,
                        Some("max") => Some(YEAR),
                        Some(text) => Some(time(d, text)?),
                    };
                    if !is_plain_name(d.arg(1).replace('_', "-").as_bytes()) {
                        return Err(d.error("invalid cookie name"));
                    }
                    pool.sticky = Some(Sticky {
                        cookie: d.arg(1).to_owned(),
                        max_age,
                        path: option(d, "path=").unwrap_or("/").to_owned(),
                    });
                }
                "zone" | "keepalive" | "keepalive_requests" | "keepalive_timeout"
                | "keepalive_time" | "resolver" | "resolver_timeout" => {
                    self.ignored.insert(d.name.clone());
                }
                _ => {
                    let message = format!("\"{}\" is not supported in \"upstream\"", d.name);
                    return Err(d.error(message));
                }
            }
        }
        if pool.members.iter().all(|m| m.backup) {
            return Err(d.error("the upstream has no server"));
        }
        let mut pools = self.config.pools.iter();
        if pools.any(|p| p.name.eq_ignore_ascii_case(&name)) {
            return Err(d.error(format!("duplicate upstream \"{name}\"")));
        }
        self.config.pools.push(pool);
        Ok(())
    }

    fn member(&mut self, d: &Directive) -> Outcome<Member> {
        let mut member = Member {
            address: address(d, d.arg(0), 80)?,
            weight: 1,
            max_fails: 1,
            fail_timeout: Duration::from_secs(10),
            max_connections: 0,
            backup: false,
            down: false,
        };
        for option in d.args.iter().skip(1) {
            match option.split_once('=').unwrap_or((option, "")) {
                ("weight", n) => member.weight = number::<u32>(d, n)?.clamp(1, 1000),
                ("max_fails", n) => member.max_fails = number(d, n)?,
                ("fail_timeout", t) => member.fail_timeout = time(d, t)?,
                ("max_conns", n) => member.max_connections = number(d, n)?,
                ("backup", _) => member.backup = true,
                ("down", _) => member.down = true,
                // 名前は接続のたびに引く
                ("resolve", _) => {}
                ("slow_start", _) => self.note(d, "slow_start has no effect"),
                _ => return Err(d.error(format!("the parameter \"{option}\" is not supported"))),
            }
        }
        Ok(member)
    }

    // --- 引き継がれる設定 ------------------------------------------------------

    /// block の、どの階層にも書ける命令を読む。残りも返す。
    fn level<'a>(&mut self, outer: &Level, block: &'a [Directive]) -> (Level, Vec<&'a Directive>) {
        let mut level = outer.inner();
        let mut rest = Vec::new();
        for d in block {
            match self.common(&mut level, d) {
                Ok(true) => {}
                Ok(false) => rest.push(d),
                Err(e) => self.errors.push(e),
            }
        }
        (level, rest)
    }

    /// 知らない命令なら false。
    fn common(&mut self, level: &mut Level, d: &Directive) -> Outcome<bool> {
        if let Some(name) = d.name.strip_prefix("proxy_") {
            let is_first = level.first(&d.name);
            if self.origin(&mut level.proxy, name, d, is_first)? {
                return Ok(true);
            }
            return self.proxy(level, name, d, is_first);
        }
        if let Some(name) = d.name.strip_prefix("fastcgi_") {
            let is_first = level.first(&d.name);
            if self.origin(&mut level.fastcgi, name, d, is_first)? {
                return Ok(true);
            }
            return self.fastcgi(level, name, d, is_first);
        }
        match &d.name[..] {
            "root" => {
                let root = self.substitute(one(d)?);
                if root.contains('$') {
                    let root = match root.starts_with('$') {
                        true => root,
                        false => self.path(&root),
                    };
                    let root = self.template(d, &root)?;
                    if uses_root(&root) {
                        return Err(d.error("\"root\" refers to itself"));
                    }
                    level.root = Some(Root::Computed(root));
                    return Ok(true);
                }
                let root = self.path(&root);
                if !Path::new(&root).is_dir() {
                    self.note(d, &format!("{root} is not a directory"));
                }
                level.root = Some(Root::Under(root));
            }
            "index" => {
                level.index = d.args.clone();
                if d.args.iter().any(|name| name.contains('$')) {
                    return Err(d.error("variables in \"index\" are not supported"));
                }
            }
            "autoindex" => level.autoindex = flag(d)?,
            "default_type" => level.default_type = self.header_text(d, one(d)?)?,
            "types" => {
                if level.first(&d.name) {
                    level.types = None;
                }
                let types = Arc::make_mut(level.types.get_or_insert_default());
                for d in d.block.iter().flatten() {
                    let kind = self.header_text(d, &d.name)?;
                    let extensions = d.args.iter().map(|e| e.to_ascii_lowercase().into_bytes());
                    types.extend(extensions.map(|extension| (extension, kind.clone())));
                }
            }
            "charset" | "source_charset" => {
                let name = Some(self.header_text(d, one(d)?)?).filter(|name| name != "off");
                match &d.name[..] {
                    "charset" => level.charset = name,
                    _ => level.source_charset = name,
                }
                // 変換しないまま、変換後の名前を付けると文字化けする
                if let (Some(to), Some(from)) = (&level.charset, &level.source_charset)
                    && !to.eq_ignore_ascii_case(from)
                {
                    return Err(d.error("converting between character sets is not supported"));
                }
            }
            "charset_types" => {
                level.charset_types = d.args.clone();
                // nginx でも、書かなくても入る
                level.charset_types.push("text/html".into());
            }
            "gzip" => level.gzip = flag(d)?,
            "http2" => level.http2 = flag(d)?,
            "http3" => level.http3 = flag(d)?,
            "merge_slashes" | "underscores_in_headers" | "ignore_invalid_headers" => {
                let default = d.name != "underscores_in_headers";
                if flag(d)? != default {
                    let message = format!("\"{} {}\" has no effect here", d.name, d.arg(0));
                    self.note(d, &message);
                }
            }
            "ssl_certificate" | "ssl_certificate_key" => {
                let path = one(d)?;
                if path.contains('$') || path.starts_with("data:") || path.starts_with("engine:") {
                    return Err(d.error("only a file path is supported"));
                }
                let path = Some(self.path(path));
                let is_first = level.first(&d.name);
                let slot = match &d.name[..] {
                    "ssl_certificate" => &mut level.cert,
                    _ => &mut level.key,
                };
                if is_first {
                    *slot = path;
                } else {
                    self.note(d, "only the first certificate of a server is used");
                }
            }
            "ssl_reject_handshake" => level.reject_handshake = flag(d)?,
            // 確かめないという指定だけを受け入れる
            "auth_request" if one(d)? == "off" => {}
            "ssl_protocols" => {
                let has = |name: &str| d.args.iter().any(|a| a == name);
                if !has("TLSv1.2") && !has("TLSv1.3") {
                    return Err(d.error("only TLSv1.2 and TLSv1.3 are supported"));
                }
                level.tls13_only = !has("TLSv1.2");
                if ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]
                    .iter()
                    .any(|v| has(v))
                {
                    self.note(d, "protocols older than TLSv1.2 are not offered");
                }
            }
            "client_max_body_size" => {
                let limit = size(d, one(d)?)?;
                if limit == 0 || limit > MAX_BODY_SIZE {
                    self.note(d, "request bodies are kept in memory; limited to 1 GB");
                }
                level.max_body = match limit {
                    0 => MAX_BODY_SIZE,
                    limit => limit.min(MAX_BODY_SIZE),
                };
                let global = &mut self.config.global.max_body_size;
                *global = (*global).max(level.max_body);
            }
            "error_page" => {
                if level.first(&d.name) {
                    level.error_pages.clear();
                }
                level.error_pages.push(self.error_page(d)?);
            }
            "add_header" => {
                if level.first(&d.name) {
                    level.add_headers.clear();
                }
                let (name, always) = match &d.args[..] {
                    [name, _] => (name, false),
                    [name, _, last] if last == "always" => (name, true),
                    _ => return Err(d.error("needs a name, a value and optionally \"always\"")),
                };
                level.add_headers.push(AddHeader {
                    name: header_name(d, name)?.into(),
                    value: self.header_value(d, d.arg(1))?,
                    always,
                    // nginx では二重になる。Content-Type を変えるつもりで書かれている
                    replace: name.eq_ignore_ascii_case("content-type"),
                });
            }
            "expires" => {
                let header = |name: &'static str, value| AddHeader {
                    name: name.into(),
                    value,
                    always: false,
                    replace: true,
                };
                level.expires = match expires(d)? {
                    Some((date, control)) => vec![
                        header("Expires", date),
                        header("Cache-Control", Template::text(control)),
                    ],
                    None => Vec::new(),
                };
            }
            "allow" | "deny" => {
                if level.first("access") {
                    level.access.clear();
                }
                let network = match one(d)? {
                    "all" => None,
                    "unix:" => return Ok(true),
                    text => Some(
                        Network::parse(text)
                            .ok_or_else(|| d.error(format!("invalid address \"{text}\"")))?,
                    ),
                };
                level.access.push(AccessRule {
                    allow: d.name == "allow",
                    network,
                });
            }
            "auth_basic" => {
                level.realm = match one(d)? {
                    "off" => None,
                    text => Some(self.header_text(d, text)?),
                };
            }
            "auth_basic_user_file" => {
                let path = one(d)?;
                if path.contains('$') {
                    return Err(d.error("variables in the path are not supported"));
                }
                level.users_file = Some(self.path(path));
            }
            "satisfy" => {
                level.satisfy_any = match one(d)? {
                    "any" => true,
                    "all" => false,
                    _ => return Err(d.error("must be \"all\" or \"any\"")),
                };
            }
            "limit_req" => {
                if level.first(&d.name) {
                    level.limits.clear();
                }
                level.limits.push(self.limit(d)?);
            }
            "limit_req_status" => level.limit_status = number(d, one(d)?)?,
            "limit_req_log_level" => {
                self.ignored.insert(d.name.clone());
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn header_text(&mut self, d: &Directive, text: &str) -> Outcome<String> {
        let value = self.header_value(d, text)?;
        let constant = value.constant().map(str::to_owned);
        constant.ok_or_else(|| d.error("variables are not supported here"))
    }

    fn header_value(&mut self, d: &Directive, text: &str) -> Outcome<Template> {
        if text.bytes().any(is_control) {
            return Err(d.error("the value contains a control character"));
        }
        self.template(d, text)
    }

    fn limit(&mut self, d: &Directive) -> Outcome<RateLimit> {
        let name = option(d, "zone=").unwrap_or_default();
        let Some((key, per_second)) = self.zones.get(name).cloned() else {
            return Err(d.error(format!("unknown limit_req_zone \"{name}\"")));
        };
        let burst = match option(d, "burst=") {
            Some(text) => number(d, text)?,
            None => 0,
        };
        let nodelay = match option(d, "delay=") {
            Some(text) => number(d, text)?,
            None if d.args.iter().any(|a| a == "nodelay") => burst,
            None => 0,
        };
        Ok(RateLimit {
            zone: name.to_owned(),
            key,
            per_second,
            burst,
            nodelay,
            status: 503,
        })
    }

    /// `error_page 500 502 =200 /page` など。
    fn error_page(&mut self, d: &Directive) -> Outcome<ErrorPage> {
        let Some((to, codes)) = d.args.split_last() else {
            return Err(d.error("needs status codes and a page"));
        };
        let mut page = ErrorPage {
            statuses: Vec::new(),
            replace: None,
            to: match to.strip_prefix('@') {
                Some(name) => Fallback::Named(name.to_owned()),
                None => Fallback::Uri(self.template(d, to)?),
            },
        };
        for code in codes {
            match code.strip_prefix('=') {
                Some("") => page.replace = Some(0),
                Some(code) => page.replace = Some(status(d, code)?),
                None => page.statuses.push(status(d, code)?),
            }
        }
        if page.statuses.is_empty() {
            return Err(d.error("needs status codes and a page"));
        }
        Ok(page)
    }

    fn origin(
        &mut self,
        origin: &mut Origin,
        name: &str,
        d: &Directive,
        is_first: bool,
    ) -> Outcome<bool> {
        match name {
            "connect_timeout" => origin.connect = time(d, one(d)?)?,
            "read_timeout" => origin.read = time(d, one(d)?)?,
            "send_timeout" => {
                self.ignored.insert(d.name.clone());
            }
            "hide_header" => {
                if is_first {
                    origin.hidden.clear();
                }
                origin.hidden.push(header_name(d, one(d)?)?);
            }
            "intercept_errors" => origin.intercept = flag(d)?,
            "buffering" => origin.buffering = flag(d)?,
            "next_upstream" => {
                origin.retry = Retry {
                    on_error: false,
                    on_timeout: false,
                    tries: origin.retry.tries,
                    timeout: origin.retry.timeout,
                    ..Retry::default()
                };
                for condition in &d.args {
                    match &condition[..] {
                        "error" | "invalid_header" => origin.retry.on_error = true,
                        "timeout" => origin.retry.on_timeout = true,
                        "non_idempotent" => origin.retry.non_idempotent = true,
                        "off" | "updating" => {}
                        text => match text.strip_prefix("http_") {
                            Some(code) => origin.retry.statuses.push(status(d, code)?),
                            None => return Err(d.error(format!("unknown condition \"{text}\""))),
                        },
                    }
                }
            }
            "next_upstream_tries" => origin.retry.tries = number(d, one(d)?)?,
            "next_upstream_timeout" => origin.retry.timeout = time(d, one(d)?)?,
            "cache" => {
                origin.zone = match one(d)? {
                    "off" => None,
                    zone if self.caches.contains_key(zone) => Some(zone.to_owned()),
                    zone => return Err(d.error(format!("unknown cache zone \"{zone}\""))),
                };
            }
            "cache_key" => origin.key = Some(self.template(d, one(d)?)?),
            "cache_valid" => {
                if is_first {
                    origin.valid.clear();
                }
                let Some((ttl, codes)) = d.args.split_last() else {
                    return Err(d.error("needs a time"));
                };
                let ttl = time(d, ttl)?;
                if codes.is_empty() {
                    origin.valid.extend([200, 301, 302].map(|code| (code, ttl)));
                }
                for code in codes {
                    let code = if code == "any" { 0 } else { status(d, code)? };
                    if ERROR_STATUSES.contains(&code) {
                        self.note(d, "500, 502, 503 and 504 are never cached");
                    }
                    origin.valid.push((code, ttl));
                }
            }
            "cache_bypass" => origin.bypass = self.templates(d)?,
            "no_cache" => origin.no_cache = self.templates(d)?,
            "cache_use_stale" => {
                origin.use_updating = d.args.iter().any(|a| a == "updating");
                origin.use_stale = d.args.iter().any(|a| a != "updating" && a != "off");
            }
            "cache_background_update" => origin.background_update = flag(d)?,
            "cache_methods" => {
                if d.args.iter().any(|a| a != "GET" && a != "HEAD") {
                    self.note(d, "only GET and HEAD are cached");
                }
            }
            "ignore_headers" => {
                let has = |name: &str| d.args.iter().any(|a| a.eq_ignore_ascii_case(name));
                origin.ignore_cache_control = has("Cache-Control") || has("Expires");
                if origin.ignore_cache_control {
                    self.note(d, "\"private\" and \"no-store\" are followed all the same");
                }
                if has("Set-Cookie") {
                    self.note(d, "responses with Set-Cookie are never cached");
                }
                if has("Vary") {
                    self.note(d, "Vary is always followed");
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn proxy(
        &mut self,
        level: &mut Level,
        name: &str,
        d: &Directive,
        is_first: bool,
    ) -> Outcome<bool> {
        match name {
            "set_header" => {
                if is_first {
                    level.set_headers.clear();
                    level.remove_headers.clear();
                    level.websocket = false;
                }
                let [header, value] = &d.args[..] else {
                    return Err(d.error("needs a name and a value"));
                };
                let header = header_name(d, header)?;
                let value = self.header_value(d, value)?;
                let is = |name: &str| header.eq_ignore_ascii_case(name);
                if is("upgrade") {
                    level.websocket = value.constant() != Some("");
                } else if is("connection") || is("accept-encoding") {
                    // 接続の管理と圧縮は、このサーバーが受け持つ
                } else if value.constant() == Some("") {
                    level.remove_headers.push(header);
                } else if ["content-length", "transfer-encoding", "te", "trailer"]
                    .iter()
                    .any(|name| is(name))
                {
                    return Err(d.error(format!("\"{header}\" cannot be changed")));
                } else {
                    level.set_headers.push((header, value));
                }
            }
            "redirect" => {
                if is_first {
                    level.redirects = Some(Vec::new());
                }
                match &d.args[..] {
                    [word] if word == "default" => level.redirects = None,
                    [word] if word == "off" => level.redirects = Some(Vec::new()),
                    [from, to] => {
                        if from.starts_with('~') || from.contains('$') {
                            let message = "only a fixed URL can be replaced";
                            return Err(d.error(message));
                        }
                        let to = self.header_value(d, to)?;
                        let list = level.redirects.get_or_insert_default();
                        list.push((from.clone(), to));
                    }
                    _ => return Err(d.error("needs a URL and its replacement")),
                }
            }
            "ssl_verify" => level.tls.verify = flag(d)?,
            "ssl_name" => {
                let name = self.substitute(one(d)?);
                if !is_hostname(&name) {
                    return Err(d.error("only a fixed host name is supported"));
                }
                level.tls.name = Some(name);
            }
            "ssl_trusted_certificate" => level.tls.ca = Some(self.path(one(d)?)),
            // server の外と location の外では意味を持たない
            "pass" | "cache_path" => return Ok(false),
            _ => self.other(d)?,
        }
        Ok(true)
    }

    fn fastcgi(
        &mut self,
        level: &mut Level,
        name: &str,
        d: &Directive,
        is_first: bool,
    ) -> Outcome<bool> {
        match name {
            "param" => {
                if is_first {
                    level.params.clear();
                }
                if d.args.len() < 2 {
                    return Err(d.error("needs a name and a value"));
                }
                level.params.push(d.clone());
            }
            "index" => {
                let name = one(d)?.trim_start_matches('/');
                if name.contains('$') || name.contains("..") {
                    return Err(d.error("only a fixed file name is supported"));
                }
                level.script_index = name.to_owned();
            }
            "split_path_info" => {
                if !one(d)?.contains("\\.php") {
                    return Err(d.error("only splitting after \"\\.php\" is supported"));
                }
                level.split_path = true;
            }
            "keep_conn" => level.keep_conn = flag(d)?,
            "pass" | "cache_path" => return Ok(false),
            _ => self.other(d)?,
        }
        Ok(true)
    }

    // --- server --------------------------------------------------------------

    fn server(&mut self, outer: &Level, d: &Directive) {
        let block = d.block.as_deref().unwrap_or_default();
        self.constants.clear();
        self.collect_constants(block, false);
        let (level, rest) = self.level(outer, block);
        let mut listens = Vec::new();
        let mut patterns = Vec::new();
        let mut shown = None;
        let mut rules = Vec::new();
        let mut try_files = None;
        let mut routes = Vec::new();
        for d in rest {
            let result = match &d.name[..] {
                "listen" => listen(d).map(|found| listens.extend(found)),
                "server_name" => {
                    for name in &d.args {
                        let found = server_names(d, name);
                        for name in self.check(found).into_iter().flatten() {
                            if let HostPattern::Exact(name) = &name {
                                shown.get_or_insert_with(|| name.clone());
                            }
                            patterns.push(name);
                        }
                    }
                    Ok(())
                }
                "location" => {
                    self.location(&level, d, None, &mut routes);
                    Ok(())
                }
                "try_files" => self.try_files(d).map(|files| try_files = Some(files)),
                "return" | "rewrite" | "set" | "if" | "break" => {
                    self.rule(d, &level).map(|rule| rules.push(rule))
                }
                "keepalive_timeout" => {
                    self.note(d, "has an effect only at the http level");
                    Ok(())
                }
                "client_header_timeout" | "client_body_timeout" | "send_timeout" => {
                    self.client_timeout(d)
                }
                _ => self.other(d),
            };
            self.check(result);
        }
        let mut base = Route {
            matcher: Matcher::Prefix,
            ..Route::default()
        };
        self.finish(&level, &mut base);
        self.check(listable(d, &level));
        let is_root = |r: &Route| r.matcher == Matcher::Prefix && r.path == "/";
        if !routes.iter().any(is_root) {
            routes.push(Route {
                try_files,
                ..base.clone()
            });
        }
        if listens.is_empty() {
            listens.push(Listen {
                address: Ipv4Addr::UNSPECIFIED.into(),
                port: 80,
                default: false,
                ssl: false,
                http2: false,
                quic: false,
            });
        }
        let host = shown.unwrap_or_else(|| match patterns.first() {
            Some(HostPattern::Regex(_)) | None => "nginx".into(),
            Some(pattern) => pattern.to_string(),
        });
        let server = Server {
            host,
            names: patterns,
            default_headers: false,
            compress: level.gzip,
            rules,
            routes,
            base: Some(Box::new(base)),
            ..Server::default()
        };
        self.listen_on(&level, d, listens, &server);
    }

    /// 待ち受けるポートごとに 1 つの `Server` にする。
    fn listen_on(&mut self, level: &Level, d: &Directive, listens: Vec<Listen>, server: &Server) {
        let (quic, tcp): (Vec<_>, Vec<_>) = listens.into_iter().partition(|l| l.quic);
        let mut groups: Vec<Server> = Vec::new();
        for listen in tcp {
            let same = |s: &&mut Server| {
                (s.port, s.tls.is_some(), s.default) == (listen.port, listen.ssl, listen.default)
            };
            if let Some(group) = groups.iter_mut().find(same) {
                group.http2 |= listen.http2;
                if !group.addresses.contains(&listen.address) {
                    group.addresses.push(listen.address);
                }
                continue;
            }
            let tls = match (listen.ssl, &level.cert, &level.key) {
                (false, ..) => None,
                (true, ..) if level.reject_handshake => Some(Tls {
                    cert: String::new(),
                    key: String::new(),
                    reject: true,
                    tls13_only: level.tls13_only,
                }),
                (true, Some(cert), Some(key)) => Some(Tls {
                    cert: cert.clone(),
                    key: key.clone(),
                    reject: false,
                    tls13_only: level.tls13_only,
                }),
                _ => {
                    let message =
                        "\"listen ... ssl\" needs ssl_certificate and ssl_certificate_key";
                    self.errors.push(d.error(message));
                    return;
                }
            };
            groups.push(Server {
                port: listen.port,
                addresses: vec![listen.address],
                default: listen.default,
                http2: listen.http2 || level.http2,
                tls,
                ..server.clone()
            });
        }
        if let Some(quic) = quic.first().filter(|_| level.http3) {
            let secure = groups.iter_mut().filter(|s| s.tls.is_some());
            let Some(server) = secure.min_by_key(|s| s.port != quic.port) else {
                let message = "\"listen ... quic\" also needs \"listen ... ssl\"";
                self.errors.push(d.error(message));
                return;
            };
            server.http3 = Some(Http3 {
                port: quic.port,
                // nginx では add_header Alt-Svc で知らせる
                advertise: false,
                alt_svc_max_age: 86400,
            });
        }
        for mut server in groups {
            server.name = unique_name(&self.config.servers, &server.host, server.port);
            self.config.servers.push(server);
        }
    }

    /// 引き継いだ設定をルートに移す。
    fn finish(&mut self, level: &Level, route: &mut Route) {
        route.root = level.root.clone();
        route.index = level.index.clone();
        route.autoindex = level.autoindex;
        route.cache_control = Bytes::new();
        route.default_type = Some(level.default_type.clone());
        route.types = level.types.clone();
        route.charset = level.charset.clone().map(|name| Charset {
            name,
            types: level.charset_types.clone(),
        });
        route.like_nginx = true;
        route.error_pages = level.error_pages.clone();
        route.max_body_size = Some(level.max_body);
        route.access = level.access.clone();
        route.auth = level.realm.clone().map(|realm| Auth {
            realm,
            // 無ければ、起動時の確認で誤りになる
            users_file: level.users_file.clone().unwrap_or_default(),
        });
        route.satisfy_any = level.satisfy_any;
        route.limits = level.limits.clone();
        for limit in &mut route.limits {
            limit.status = level.limit_status;
        }
        let added = level.expires.iter().chain(&level.add_headers);
        route.headers = HeaderRules {
            add: added.cloned().collect(),
            ..HeaderRules::default()
        };
    }

    // --- location ------------------------------------------------------------

    fn location(
        &mut self,
        outer: &Level,
        d: &Directive,
        parent: Option<&Route>,
        routes: &mut Vec<Route>,
    ) {
        let Some(mut route) = self.check(matcher(d)) else {
            return;
        };
        if let Some(parent) = parent {
            let problem = match (&parent.matcher, &route.matcher) {
                (_, Matcher::Named) => Some("a named location must be at the server level"),
                (Matcher::Prefix, Matcher::Regex(_)) => None,
                (Matcher::Prefix, _) if route.path.starts_with(&parent.path) => None,
                (Matcher::Prefix, _) => Some("the location is outside of the enclosing one"),
                _ => Some("locations can be nested only in a prefix location"),
            };
            if let Some(problem) = problem {
                self.errors.push(d.error(problem));
                return;
            }
            route.within = Some(parent.path.clone());
        }
        let is_regex = matches!(route.matcher, Matcher::Regex(_));
        let same = |r: &Route| !is_regex && (&r.path, &r.matcher) == (&route.path, &route.matcher);
        if routes.iter().any(same) {
            let message = format!("duplicate location \"{}\"", route.path);
            self.errors.push(d.error(message));
            return;
        }
        let block = d.block.as_deref().unwrap_or_default();
        let (mut level, rest) = self.level(outer, block);
        for d in rest.iter().filter(|d| d.name == "alias") {
            let result = self.alias(d, &route);
            level.root = self.check(result);
        }
        self.finish(&level, &mut route);
        self.check(listable(d, &level));
        let mut nested = Vec::new();
        for d in rest {
            let result = match &d.name[..] {
                "location" => {
                    nested.push(d);
                    Ok(())
                }
                "alias" => Ok(()),
                "internal" => {
                    route.internal = true;
                    Ok(())
                }
                "try_files" => self.try_files(d).map(|files| route.try_files = Some(files)),
                "return" | "rewrite" | "set" | "if" | "break" => {
                    self.rule(d, &level).map(|rule| route.rules.push(rule))
                }
                "proxy_pass" => self.proxy_pass(d, &level, &mut route),
                "fastcgi_pass" => self.fastcgi_pass(d, &level, &mut route),
                "stub_status" => {
                    self.note(d, "Reading and Waiting are always 0");
                    route.action = Action::StubStatus;
                    Ok(())
                }
                "limit_except" => limit_except(d).map(|methods| {
                    route.methods = methods;
                    route.methods_strict = true;
                }),
                "client_body_timeout" | "send_timeout" => self.client_timeout(d),
                "keepalive_timeout" => {
                    self.note(d, "has an effect only at the http level");
                    Ok(())
                }
                _ => self.other(d),
            };
            self.check(result);
        }
        if level.gzip != outer.gzip {
            self.note(d, "gzip can be changed only for the whole server");
        }
        routes.push(route.clone());
        for d in nested {
            self.location(&level, d, Some(&route), routes);
        }
    }

    fn alias(&mut self, d: &Directive, route: &Route) -> Outcome<Root> {
        let directory = self.substitute(one(d)?);
        if directory.contains('$') || !matches!(route.matcher, Matcher::Prefix | Matcher::Exact) {
            return Err(d.error("\"alias\" works only with a fixed path in a prefix location"));
        }
        Ok(Root::Alias {
            directory: self.path(&directory),
            path: route.path.clone(),
        })
    }

    fn try_files(&mut self, d: &Directive) -> Outcome<TryFiles> {
        let Some((last, candidates)) = d.args.split_last().filter(|(_, c)| !c.is_empty()) else {
            return Err(d.error("needs at least two arguments"));
        };
        let fallback = if let Some(code) = last.strip_prefix('=') {
            Fallback::Status(status(d, code)?)
        } else if let Some(name) = last.strip_prefix('@') {
            Fallback::Named(name.to_owned())
        } else {
            Fallback::Uri(self.template(d, last)?)
        };
        let candidates = candidates.iter().map(|text| self.template(d, text));
        Ok(TryFiles {
            candidates: candidates.collect::<Outcome<_>>()?,
            fallback,
        })
    }

    // --- rewrite -------------------------------------------------------------

    fn rule(&mut self, d: &Directive, level: &Level) -> Outcome<Rule> {
        match &d.name[..] {
            "break" => Ok(Rule::Break),
            "set" => {
                let [name, value] = &d.args[..] else {
                    return Err(d.error("needs a variable and a value"));
                };
                let name = name
                    .strip_prefix('$')
                    .filter(|name| Var::builtin(name).is_none())
                    .ok_or_else(|| d.error(format!("\"{name}\" cannot be changed")))?;
                Ok(Rule::Set(name.to_owned(), self.template(d, value)?))
            }
            "return" => self.return_rule(d, level),
            "rewrite" => self.rewrite_rule(d),
            "if" => {
                let condition = self.condition(d)?;
                let mut inner = Vec::new();
                for d in d.block.iter().flatten() {
                    match &d.name[..] {
                        "return" | "rewrite" | "set" | "break" => inner.push(self.rule(d, level)?),
                        name if listed(IGNORED, name) => self.other(d)?,
                        name => {
                            let message = format!(
                                "\"{name}\" is not supported inside \"if\"; only return, rewrite, \
                                 set and break are"
                            );
                            return Err(d.error(message));
                        }
                    }
                }
                Ok(Rule::If(condition, inner))
            }
            _ => unreachable!("only called for the names above"),
        }
    }

    fn return_rule(&mut self, d: &Directive, level: &Level) -> Outcome<Rule> {
        let (code, text) = match &d.args[..] {
            [only]
                if ["http://", "https://", "$scheme"]
                    .iter()
                    .any(|p| only.starts_with(p)) =>
            {
                (302, Some(only))
            }
            [code] => (code_of(d, code)?, None),
            [code, text] => (code_of(d, code)?, Some(text)),
            _ => return Err(d.error("needs a status code and optionally a text")),
        };
        let is_redirect = matches!(code, 301 | 302 | 303 | 307 | 308);
        let text = match text {
            Some(text) if is_redirect => Some(self.header_value(d, text)?),
            Some(text) => Some(self.template(d, text)?),
            None => None,
        };
        Ok(Rule::Return {
            status: code,
            text,
            content_type: Some(level.default_type.clone()),
        })
    }

    fn rewrite_rule(&mut self, d: &Directive) -> Outcome<Rule> {
        let (regex, to, flag) = match &d.args[..] {
            [regex, to] => (regex, to, ""),
            [regex, to, flag] => (regex, to, &flag[..]),
            _ => return Err(d.error("needs a regular expression and a replacement")),
        };
        let absolute = ["http://", "https://", "$scheme"];
        let flag = match flag {
            "redirect" => Flag::Redirect(302),
            "permanent" => Flag::Redirect(301),
            _ if absolute.iter().any(|p| to.starts_with(p)) => Flag::Redirect(302),
            "" => Flag::Continue,
            "last" => Flag::Last,
            "break" => Flag::Break,
            other => return Err(d.error(format!("unknown flag \"{other}\""))),
        };
        let kept = to.strip_suffix('?');
        Ok(Rule::Rewrite {
            pattern: pattern(d, regex, false)?,
            to: self.header_value(d, kept.unwrap_or(to))?,
            keep_query: kept.is_none(),
            flag,
        })
    }

    /// `if (…)` の条件。
    fn condition(&mut self, d: &Directive) -> Outcome<Condition> {
        let mut words = d.args.clone();
        let is_open = words.first().is_some_and(|w| w.starts_with('('));
        let is_closed = words.last().is_some_and(|w| w.ends_with(')'));
        if !is_open || !is_closed {
            return Err(d.error("the condition must be in parentheses"));
        }
        if let Some(first) = words.first_mut() {
            first.remove(0);
        }
        if let Some(last) = words.last_mut() {
            last.pop();
        }
        words.retain(|w| !w.is_empty());
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let invalid = || d.error("invalid condition");
        let (value, test, negate) = match words[..] {
            [value] if value.starts_with('$') => (value, Test::True, false),
            [operator, value] if operator.trim_start_matches('!').starts_with('-') => {
                let negate = operator.starts_with('!');
                let test = match operator.trim_start_matches('!') {
                    "-f" => Test::IsFile,
                    "-d" => Test::IsDirectory,
                    "-e" => Test::Exists,
                    _ => return Err(invalid()),
                };
                (value, test, negate)
            }
            // 比べる相手が空文字列
            [value, "="] => (value, Test::Equals(String::new()), false),
            [value, "!="] => (value, Test::Equals(String::new()), true),
            [value, operator, other] => {
                let negate = operator.starts_with('!');
                let test = match operator.trim_start_matches('!') {
                    "=" => Test::Equals(other.to_owned()),
                    "~" => Test::Matches(pattern(d, other, false)?),
                    "~*" => Test::Matches(pattern(d, other, true)?),
                    _ => return Err(invalid()),
                };
                (value, test, negate)
            }
            _ => return Err(invalid()),
        };
        Ok(Condition {
            value: self.template(d, value)?,
            test,
            negate,
        })
    }

    // --- origin --------------------------------------------------------------

    fn proxy_pass(&mut self, d: &Directive, level: &Level, route: &mut Route) -> Outcome<()> {
        let written = one(d)?;
        let mut text = self.substitute(written);
        let is_fixed = text == written;
        let keep = text.strip_suffix("$request_uri").map(str::to_owned);
        let keeps_uri = keep.is_some();
        text = keep.unwrap_or(text);
        if text.contains('$') {
            let message = "variables in proxy_pass are supported only when \"set\" gives them \
                           one fixed value, or as a trailing $request_uri";
            return Err(d.error(message));
        }
        let (scheme, rest) = text
            .split_once("://")
            .filter(|(scheme, _)| ["http", "https"].contains(scheme))
            .ok_or_else(|| d.error("needs an http:// or https:// URL"))?;
        let mut set_headers = level.set_headers.clone();
        let sets_host = set_headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("host"));
        let (authority, uri);
        if let Some(rest) = rest.strip_prefix("unix:") {
            let (socket, path) = rest.split_once(':').unwrap_or((rest, ""));
            if !socket.starts_with('/') {
                return Err(d.error("needs an absolute path of a socket"));
            }
            authority = self.socket_pool(socket);
            uri = path;
            if !sets_host {
                set_headers.push(("Host".into(), Template::text("localhost")));
            }
        } else {
            let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
            authority = host.to_owned();
            uri = path;
        }
        let name = authority.to_ascii_lowercase();
        let is_pool = |name: &str| {
            let mut pools = self.config.pools.iter();
            pools.any(|p| p.name.eq_ignore_ascii_case(name))
        };
        if !is_pool(&name) {
            let host = match address(d, &authority, 80)? {
                Address::Tcp(host, _) => host,
                Address::Unix(_) => return Err(d.error("invalid host")),
            };
            if is_pool(&host) {
                let message = format!("the upstream \"{host}\" may not have a port here");
                return Err(d.error(message));
            }
        }
        if uri.contains(['?', '#']) {
            return Err(d.error("a query string in proxy_pass is not supported"));
        }
        if !uri.is_empty() {
            if matches!(route.matcher, Matcher::Regex(_) | Matcher::Named) {
                let message = "proxy_pass cannot have a path in a regex or named location";
                return Err(d.error(message));
            }
            if !is_fixed || keeps_uri {
                return Err(d.error("a path cannot be combined with variables"));
            }
        }
        let url = format!("{scheme}://{authority}{uri}");
        let redirects = level.redirects.clone().unwrap_or_else(|| {
            vec![match uri {
                "" => (format!("{url}/"), Template::text("/")),
                _ => (url.clone(), Template::text(route.path.clone())),
            }]
        });
        let origin = &level.proxy;
        route.cache = self.cache(d, origin)?;
        route.action = Action::Proxy(Box::new(Backend {
            upstream: url,
            path: match uri {
                "" => PathMapping::Keep,
                _ => PathMapping::Replace,
            },
            connect_timeout: origin.connect,
            timeout: origin.read,
            remove_headers: level.remove_headers.clone(),
            set_headers,
            hide_headers: origin.hidden.clone(),
            redirects,
            tls: level.tls.clone(),
            retry: origin.retry.clone(),
            buffering: origin.buffering,
            websocket: level.websocket,
            tunnel_timeout: origin.read,
            intercept_errors: origin.intercept,
            ..Backend::default()
        }));
        if scheme == "https" && !level.tls.verify {
            self.note(
                d,
                "the certificate of the upstream is not verified (proxy_ssl_verify off)",
            );
        }
        Ok(())
    }

    /// Unix ソケット 1 つだけの組。
    fn socket_pool(&mut self, path: &str) -> String {
        let address = Address::Unix(path.to_owned());
        let same = |p: &&Pool| matches!(&p.members[..], [m] if m.address == address);
        if let Some(pool) = self.config.pools.iter().find(same) {
            return pool.name.clone();
        }
        let word = |c: char| if c.is_ascii_alphanumeric() { c } else { '-' };
        let name = format!("unix{}", path.chars().map(word).collect::<String>());
        let name = name.trim_end_matches('-').to_owned();
        let taken = |name: &str| self.config.pools.iter().any(|p| p.name == name);
        let mut names = std::iter::once(name.clone()).chain((2..).map(|n| format!("{name}-{n}")));
        let name = names.find(|name| !taken(name)).unwrap_or(name.clone());
        self.config.pools.push(Pool {
            name: name.clone(),
            balance: Balance::RoundRobin,
            members: vec![Member {
                address,
                weight: 1,
                max_fails: 0,
                fail_timeout: Duration::from_secs(10),
                max_connections: 0,
                backup: false,
                down: false,
            }],
            sticky: None,
            health_check: None,
        });
        name
    }

    fn cache(&mut self, d: &Directive, origin: &Origin) -> Outcome<Option<Cache>> {
        let Some(zone) = &origin.zone else {
            return Ok(None);
        };
        let inactive = self.caches[zone];
        let mut cache = Cache {
            max_ttl: YEAR,
            status_ttl: origin.valid.clone(),
            stale_if_error: if origin.use_stale {
                inactive
            } else {
                Duration::ZERO
            },
            stale_while_revalidate: match origin.use_updating && origin.background_update {
                true => inactive,
                false => Duration::ZERO,
            },
            bypass: [&origin.bypass[..], &origin.no_cache].concat(),
            ignore_cache_control: origin.ignore_cache_control,
            ..Cache::default()
        };
        // nginx は Last-Modified から鮮度を推し量らない
        if !cache.status_ttl.iter().any(|(status, _)| *status == 0) {
            for status in [200, 203, 204, 300, 301, 308, 404, 405, 410, 414] {
                if !cache.status_ttl.iter().any(|(known, _)| *known == status) {
                    cache.status_ttl.push((status, Duration::ZERO));
                }
            }
        }
        if let Some(key) = &origin.key {
            let mut has_path = false;
            cache.include_query = false;
            for var in key.vars() {
                match var {
                    Var::RequestUri => {
                        has_path = true;
                        cache.include_query = true;
                    }
                    Var::Uri | Var::DocumentRoot | Var::ScriptName => has_path = true,
                    Var::Args => cache.include_query = true,
                    // もともとキーに入っている
                    Var::Scheme
                    | Var::Host
                    | Var::ProxyHost
                    | Var::Method
                    | Var::IsArgs
                    | Var::ServerName
                    | Var::Https => {}
                    Var::Header(name) if name == "host" => {}
                    other => cache.key.push(Template::var(other.clone())),
                }
            }
            if !has_path {
                return Err(d.error("the cache key does not contain $request_uri or $uri"));
            }
        }
        Ok(Some(cache))
    }

    fn fastcgi_pass(&mut self, d: &Directive, level: &Level, route: &mut Route) -> Outcome<()> {
        let text = self.substitute(one(d)?);
        let mut pools = self.config.pools.iter();
        let address = match pools.find(|p| p.name.eq_ignore_ascii_case(&text)) {
            Some(pool) => match &pool.members[..] {
                [member] => member.address.clone(),
                _ => {
                    let message = "an upstream with several servers is not supported for FastCGI";
                    return Err(d.error(message));
                }
            },
            None => parse_address(&text)
                .ok_or_else(|| d.error("needs \"host:port\", \"unix:/path\" or an upstream"))?,
        };
        let origin = &level.fastcgi;
        let mut fastcgi = FastCgi {
            address,
            root: None,
            index: level.script_index.clone(),
            front_controller: None,
            // "" は、パス全体がスクリプト
            script_extensions: vec![if level.split_path { ".php" } else { "" }.into()],
            params: Vec::new(),
            connect_timeout: origin.connect,
            timeout: origin.read,
            max_connections: 256,
            keep_alive: level.keep_conn,
            check_script: false,
            intercept_errors: origin.intercept,
        };
        for d in &level.params {
            self.param(d, &mut fastcgi)?;
        }
        // "try_files $fastcgi_script_name =404" は、分けた後の名前を調べる
        if level.split_path
            && let Some(TryFiles {
                candidates,
                fallback: Fallback::Status(404),
            }) = &route.try_files
            && candidates[..] == [Template::var(Var::ScriptName)]
        {
            route.try_files = None;
            fastcgi.check_script = true;
        }
        route.headers.remove = origin.hidden.clone();
        route.cache = self.cache(d, origin)?;
        // 同じパスでも、ルートが違えば別のスクリプト
        if let (Some(cache), Some(Root::Computed(root))) = (&mut route.cache, &level.root) {
            cache.key.push(root.clone());
        }
        route.action = Action::FastCgi(fastcgi);
        Ok(())
    }

    fn param(&mut self, d: &Directive, fastcgi: &mut FastCgi) -> Outcome<()> {
        let (name, value) = (d.arg(0), self.substitute(d.arg(1)));
        let is_name = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        if name.is_empty() || !name.bytes().all(is_name) {
            return Err(d.error(format!("invalid parameter name \"{name}\"")));
        }
        // このサーバーが同じ値を渡すもの
        let usual: &[&str] = match name {
            "GATEWAY_INTERFACE" | "SERVER_SOFTWARE" | "REDIRECT_STATUS" | "PATH_INFO"
            | "PATH_TRANSLATED" => return Ok(()),
            "SCRIPT_FILENAME" => return self.script_filename(d, &value, fastcgi),
            "QUERY_STRING" => &["$query_string", "$args"],
            "REQUEST_METHOD" => &["$request_method"],
            "CONTENT_TYPE" => &["$content_type"],
            "CONTENT_LENGTH" => &["$content_length"],
            "SCRIPT_NAME" => &["$fastcgi_script_name"],
            "REQUEST_URI" => &["$request_uri"],
            "DOCUMENT_URI" => &["$document_uri", "$uri"],
            "DOCUMENT_ROOT" => &["$document_root", "$realpath_root"],
            "SERVER_PROTOCOL" => &["$server_protocol"],
            "REQUEST_SCHEME" => &["$scheme", "$request_scheme"],
            "HTTPS" => &["$https"],
            "REMOTE_ADDR" => &["$remote_addr"],
            "REMOTE_PORT" => &["$remote_port"],
            "SERVER_ADDR" => &["$server_addr"],
            "SERVER_PORT" => &["$server_port"],
            _ => &[],
        };
        if !usual.contains(&&value[..]) {
            let value = self.template(d, &value)?;
            fastcgi.params.push((name.to_owned(), value));
        }
        Ok(())
    }

    fn script_filename(&mut self, d: &Directive, text: &str, to: &mut FastCgi) -> Outcome<()> {
        let is_root = |text: &str| {
            let text = text.trim_end_matches('/');
            text == "$document_root" || text == "$realpath_root"
        };
        if text == "$request_filename" {
            return Ok(());
        }
        let names = ["$fastcgi_script_name", "${fastcgi_script_name}", "$uri"];
        if let Some(root) = names.iter().find_map(|name| text.strip_suffix(name)) {
            if !is_root(root) {
                if root.contains('$') || !root.starts_with('/') {
                    return Err(d.error("unsupported SCRIPT_FILENAME"));
                }
                to.root = Some(root.to_owned());
            }
            return Ok(());
        }
        // どのパスでも同じスクリプトを実行する
        let Some((root, script)) = text.rsplit_once('/').filter(|(_, s)| !s.contains('$')) else {
            return Err(d.error("unsupported SCRIPT_FILENAME"));
        };
        let mut script = script.to_owned();
        let known = ["$document_root", "$realpath_root"];
        if let Some(rest) = known.iter().find_map(|name| root.strip_prefix(name)) {
            script = format!("{rest}/{script}");
        } else {
            to.root = Some(root.to_owned());
        }
        if script.contains('$')
            || root.trim_start_matches(known[0]).contains('$') && to.root.is_some()
        {
            return Err(d.error("unsupported SCRIPT_FILENAME"));
        }
        to.front_controller = Some(script);
        to.script_extensions = Vec::new();
        Ok(())
    }
}

// --- 引数の読み方 --------------------------------------------------------------

fn one(d: &Directive) -> Outcome<&str> {
    match &d.args[..] {
        [only] => Ok(only),
        args => Err(d.error(format!(
            "\"{}\" takes exactly one argument, got {}",
            d.name,
            args.len()
        ))),
    }
}

/// "key=value" の value。
fn option<'a>(d: &'a Directive, key: &str) -> Option<&'a str> {
    d.args.iter().find_map(|arg| arg.strip_prefix(key))
}

/// 一覧は起動時に作るので、場所が決まっていないと作れない。
fn listable(d: &Directive, level: &Level) -> Outcome<()> {
    match (level.autoindex, &level.root) {
        (true, Some(Root::Computed(_))) => {
            Err(d.error("\"autoindex\" does not work with variables in \"root\""))
        }
        _ => Ok(()),
    }
}

fn flag(d: &Directive) -> Outcome<bool> {
    match one(d)? {
        "on" => Ok(true),
        "off" => Ok(false),
        text => Err(d.error(format!("must be \"on\" or \"off\", got \"{text}\""))),
    }
}

fn number<T: std::str::FromStr>(d: &Directive, text: &str) -> Outcome<T> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let value = digits.then(|| text.parse().ok()).flatten();
    value.ok_or_else(|| d.error(format!("invalid number \"{text}\"")))
}

/// エラーや try_files のステータス。
fn status(d: &Directive, text: &str) -> Outcome<u16> {
    let code = number(d, text)?;
    match code {
        200..=599 => Ok(code),
        _ => Err(d.error(format!("invalid status code \"{text}\""))),
    }
}

fn code_of(d: &Directive, text: &str) -> Outcome<u16> {
    status(d, text).map_err(|_| d.error(format!("invalid return code \"{text}\"")))
}

/// "1h30m"、"500ms"、"30"。
fn time(d: &Directive, text: &str) -> Outcome<Duration> {
    let invalid = || d.error(format!("invalid time \"{text}\""));
    let mut total = 0u64;
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let count: u64 = rest[..end].parse().map_err(|_| invalid())?;
        rest = &rest[end..];
        let next = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit = match &rest[..next] {
            "ms" => 1,
            "" | "s" => 1000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "w" => 7 * 86_400_000,
            "M" => 30 * 86_400_000,
            "y" => 365 * 86_400_000,
            _ => return Err(invalid()),
        };
        rest = &rest[next..];
        total = total.saturating_add(count.saturating_mul(unit));
    }
    if text.is_empty() {
        return Err(invalid());
    }
    // 大きすぎる値は Instant への加算で panic する
    Ok(Duration::from_millis(total).min(Duration::from_secs(u64::from(u32::MAX))))
}

fn size(d: &Directive, text: &str) -> Outcome<u64> {
    let lowered = text.to_ascii_lowercase();
    let units = [("k", 1024), ("m", MB), ("g", 1024 * MB)];
    let unit = units.iter().find(|(name, _)| lowered.ends_with(name));
    let count: u64 = number(d, lowered.trim_end_matches(['k', 'm', 'g']))
        .map_err(|_| d.error(format!("invalid size \"{text}\"")))?;
    Ok(count.saturating_mul(unit.map_or(1, |(_, size)| *size)))
}

fn pattern(d: &Directive, regex: &str, ignore_case: bool) -> Outcome<Pattern> {
    Pattern::new(regex, ignore_case).map_err(|e| d.error(e))
}

fn header_name(d: &Directive, name: &str) -> Outcome<String> {
    match is_plain_name(name.as_bytes()) {
        true => Ok(name.to_owned()),
        false => Err(d.error(format!("invalid header name \"{name}\""))),
    }
}

fn address(d: &Directive, text: &str, port: u16) -> Outcome<Address> {
    let invalid = || d.error(format!("invalid address \"{text}\""));
    let has_port = text
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.contains(']'));
    let found = match has_port {
        true => parse_address(text),
        false => parse_address(&format!("{text}:{port}")),
    };
    match found.ok_or_else(invalid)? {
        Address::Tcp(host, _) if !is_hostname(&host) && host.parse::<Ipv6Addr>().is_err() => {
            Err(invalid())
        }
        address => Ok(address),
    }
}

/// Expires と Cache-Control の値。
fn expires(d: &Directive) -> Outcome<Option<(Template, String)>> {
    let text = one(d)?;
    let fixed = |date: &str, control: &str| Some((Template::text(date), control.to_owned()));
    let after = |seconds: u64| {
        let seconds = i64::try_from(seconds).unwrap_or(i64::MAX);
        move |sign: i64| Template::var(Var::DateAfter(sign * seconds))
    };
    Ok(match text {
        "off" => None,
        "epoch" => fixed("Thu, 01 Jan 1970 00:00:01 GMT", "no-cache"),
        "max" => fixed("Thu, 31 Dec 2037 23:55:55 GMT", "max-age=315360000"),
        _ if text.starts_with('-') => {
            let age = time(d, &text[1..])?.as_secs();
            Some((after(age)(-1), "no-cache".into()))
        }
        _ => {
            let age = time(d, text.trim_start_matches('+'))?.as_secs();
            Some((after(age)(1), format!("max-age={age}")))
        }
    })
}

/// 値を求めるのに、ドキュメントルートが要るか。
fn uses_root(template: &Template) -> bool {
    let in_map = |map: &Map| {
        let values = map.exact.iter().map(|(_, value)| value);
        let values = values.chain(map.patterns.iter().map(|(_, value)| value));
        let mut all = values.chain([&map.source, &map.default]);
        all.any(uses_root)
    };
    template.vars().any(|var| match var {
        Var::DocumentRoot | Var::RequestFilename => true,
        Var::Map(map) | Var::NamedOrMap(_, map) => in_map(map),
        _ => false,
    })
}

/// upstream の名前。設定の中で呼び合うだけなので、ホスト名でなくてよい。
fn is_pool_name(name: &str) -> bool {
    let odd = "/:[]{}@?#$%\\\"'`;";
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_graphic())
        && !name.contains(|c| odd.contains(c))
}

fn listen(d: &Directive) -> Outcome<Vec<Listen>> {
    let text = d.arg(0);
    let invalid = || d.error(format!("cannot listen on \"{text}\""));
    let port = |text: &str| number::<u16>(d, text).ok().filter(|&p| p != 0);
    let any: IpAddr = Ipv4Addr::UNSPECIFIED.into();
    let (host, port) = match text.rsplit_once(':') {
        Some((host, p)) if !p.contains(']') => (host, port(p).ok_or_else(invalid)?),
        _ => match port(text) {
            Some(port) => ("*", port),
            None => (text, 80),
        },
    };
    let address = match host {
        "*" => any,
        "localhost" => Ipv4Addr::LOCALHOST.into(),
        host => {
            let host = host.trim_matches(['[', ']']);
            host.parse().map_err(|_| invalid())?
        }
    };
    let mut listen = Listen {
        address,
        port,
        default: false,
        ssl: false,
        http2: false,
        quic: false,
    };
    let mut both = false;
    for option in d.args.iter().skip(1) {
        match option.split('=').next().unwrap_or_default() {
            "default_server" | "default" => listen.default = true,
            "ssl" => listen.ssl = true,
            "http2" => listen.http2 = true,
            "quic" => listen.quic = true,
            "ipv6only" => both = option.ends_with("off") && address == Ipv6Addr::UNSPECIFIED,
            "reuseport" | "backlog" | "rcvbuf" | "sndbuf" | "deferred" | "bind" | "fastopen"
            | "so_keepalive" | "setfib" | "accept_filter" => {}
            _ => return Err(d.error(format!("the parameter \"{option}\" is not supported"))),
        }
    }
    let other = both.then_some(Listen {
        address: any,
        ..listen
    });
    Ok(std::iter::once(listen).chain(other).collect())
}

fn server_names(d: &Directive, name: &str) -> Outcome<Vec<HostPattern>> {
    if name.is_empty() {
        // Host の無いリクエストは、既定の server が受ける
        return Ok(Vec::new());
    }
    if name == "$hostname" {
        return Err(d.error("$hostname is not supported; write the name"));
    }
    if let Some(regex) = name.strip_prefix('~') {
        let pattern = pattern(d, regex, true)?;
        if pattern.names().iter().any(Option::is_some) {
            return Err(d.error("named captures in server_name are not supported"));
        }
        return Ok(vec![HostPattern::Regex(pattern)]);
    }
    let parse = |name: &str| host_pattern(name).map_err(|e| d.error(e));
    match name.strip_prefix('.') {
        Some(rest) => Ok(vec![parse(rest)?, parse(&format!("*{name}"))?]),
        None => Ok(vec![parse(name)?]),
    }
}

/// location の引数だけを写したルート。
fn matcher(d: &Directive) -> Outcome<Route> {
    let (modifier, path) = match &d.args[..] {
        [path] => {
            let modifiers = ["~*", "^~", "~", "="];
            let found = modifiers.iter().find(|m| path.starts_with(**m));
            found.map_or(("", &path[..]), |m| (*m, &path[m.len()..]))
        }
        [modifier, path] => (&modifier[..], &path[..]),
        _ => return Err(d.error("invalid number of arguments in \"location\"")),
    };
    let mut route = Route {
        path: path.to_owned(),
        matcher: Matcher::Prefix,
        ..Route::default()
    };
    match modifier {
        "" if path.starts_with('@') => {
            route.path = path[1..].to_owned();
            route.matcher = Matcher::Named;
            return Ok(route);
        }
        "" => {}
        "=" => route.matcher = Matcher::Exact,
        "^~" => route.before_regex = true,
        "~" | "~*" => {
            route.matcher = Matcher::Regex(pattern(d, path, modifier == "~*")?);
            return Ok(route);
        }
        _ => return Err(d.error(format!("invalid location modifier \"{modifier}\""))),
    }
    match path.starts_with('/') {
        true => Ok(route),
        false => Err(d.error("the location must start with \"/\"")),
    }
}

/// 許すメソッド。
fn limit_except(d: &Directive) -> Outcome<Vec<String>> {
    let block = d.block.as_deref().unwrap_or_default();
    if !matches!(block, [only] if only.name == "deny" && only.args == ["all"]) {
        return Err(d.error("limit_except supports only \"deny all;\""));
    }
    let mut methods = d.args.clone();
    if methods.iter().any(|m| m == "GET") && !methods.iter().any(|m| m == "HEAD") {
        methods.push("HEAD".into());
    }
    Ok(methods)
}
