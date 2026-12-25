//! proxy / fastcgi の前段に置くメモリ上の共有キャッシュ (RFC 9111)。
//!
//! 利用者をまたいだ使い回しが最悪の事故なので、判断に迷う応答は保存しない。
//!
//! 索引、使用量、進行中の取得は 1 つの `State` にまとめ、「調べて決める」「保存する」を
//! それぞれ 1 回のロックの中で済ませる。origin を待つ間はロックを持たない。

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState};
use std::mem;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, Weak};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Map, Value, json};
use tokio::sync::{OnceCell, OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant, timeout};

use crate::compress::{Encoding, Level, compress};
use crate::config;
use crate::control::Purge;
use crate::http::{
    self, Body, BoxFuture, Headers, Request, Response, any_byte, byte_table, is_token, parse_date,
    unix_time, weak_etag_equal,
};
use crate::target::{self, Target};
use crate::vars::Var;

const WAIT: Duration = Duration::from_secs(10);
const HIT_FOR_PASS_TTL: Duration = Duration::from_secs(5);
const MAX_HIT_FOR_PASS: usize = 1024;
const MAX_VARIANTS: usize = 16;
const MAX_BACKGROUND_TASKS: usize = 256;
const MAX_LEADER_RETRIES: u32 = 3;
const ENTRY_OVERHEAD: usize = 512;
const HEURISTIC_MAX: f64 = 86400.0;
/// 巨大な delta-seconds は RFC 9111 §1.2.2 の上限に丸める
const MAX_DELTA: u64 = 1 << 31;

const UNSAFE_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];
const CACHEABLE_STATUSES: [u16; 10] = [200, 203, 204, 300, 301, 302, 307, 308, 404, 410];
const EXPLICIT_ONLY_STATUSES: [u16; 2] = [302, 307];
const HEURISTIC_STATUSES: [u16; 4] = [200, 203, 301, 308];
/// 保存しない。古い entry があれば、代わりにそれを返す
pub const ERROR_STATUSES: [u16; 4] = [500, 502, 503, 504];

/// 保存しうる取得で origin に渡さないもの (X-Forwarded-* も渡さない)。
///
/// 条件付きと Range は応答を部分的にし、転送系はキーに含まれないまま応答へ反映されうる
/// (キャッシュ汚染)。必要な X-Forwarded-* はルートの backend.headers で付け直せる。
const STRIPPED_FROM_ORIGIN: [&str; 25] = [
    "if-none-match",
    "if-modified-since",
    "if-match",
    "if-unmodified-since",
    "if-range",
    "range",
    "accept-encoding",
    "forwarded",
    "x-host",
    "x-original-host",
    "x-real-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-url-scheme",
    "x-scheme",
    "x-http-host-override",
    "client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "front-end-https",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];
/// 304 の値で上書きしないもの。fetcher は 304 にも既定の Content-Type を付ける
const NOT_UPDATED_BY_304: [&str; 4] = [
    "content-type",
    "content-length",
    "content-encoding",
    "content-range",
];

/// origin への取得。失敗は 5xx の応答として返る。
pub trait Fetch: Clone + Send + Sync + 'static {
    fn fetch(&self, request: Request) -> BoxFuture<'static, Response>;
}

#[derive(Clone, Copy)]
enum Count {
    Hits,
    Misses,
    Stale,
    Bypasses,
    Stores,
    Evictions,
    Coalesced,
    Revalidations,
    Invalidations,
}

const COUNT_NAMES: [&str; 9] = [
    "hits",
    "misses",
    "stale",
    "bypasses",
    "stores",
    "evictions",
    "coalesced",
    "revalidations",
    "invalidations",
];

/// 設定を読み直しても引き継ぐ累計。
#[derive(Default)]
pub struct Counters([AtomicU64; COUNT_NAMES.len()]);

impl Counters {
    fn add(&self, count: Count, amount: usize) {
        self.0[count as usize].fetch_add(amount as u64, Relaxed);
    }
}

// --- 保存する応答 ----------------------------------------------------------

/// キーのハッシュ。表を引くたびに計算し直さない。
#[derive(Clone, Copy, PartialEq, Eq)]
struct Digest(u64);

impl Digest {
    /// 衝突するキーを外から作れないよう、起動ごとの乱数を混ぜる。
    fn of(parts: impl Hash) -> Self {
        static SEED: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        Self(SEED.hash_one(parts))
    }
}

impl Hash for Digest {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.0);
    }
}

/// `Digest` をそのまま使う。
#[derive(Default)]
struct AsIs(u64);

impl Hasher for AsIs {
    fn write(&mut self, _: &[u8]) {
        unreachable!("only digests are hashed");
    }

    fn write_u64(&mut self, digest: u64) {
        self.0 = digest;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

type ByDigest<K, V> = HashMap<K, V, BuildHasherDefault<AsIs>>;

/// `new` で作り、後から書き換えない。
#[derive(Clone, PartialEq, Eq)]
struct Path {
    digest: Digest,
    server: Arc<str>,
    path: Bytes,
}

impl Path {
    fn new(server: Arc<str>, path: Bytes) -> Self {
        Self {
            digest: Digest::of((&server, &path)),
            server,
            path,
        }
    }
}

impl Hash for Path {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.digest.hash(state);
    }
}

/// `new` で作り、後から書き換えない。
#[derive(Clone, PartialEq, Eq)]
struct Key {
    digest: Digest,
    path: Path,
    https: bool,
    host: Bytes,
    query: Bytes,
    /// 設定で足した値と、内部で書き換えた後のパス
    extra: Vec<u8>,
}

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.digest.hash(state);
    }
}

/// 応答を分ける、パスとクエリ以外の条件。
#[derive(Clone, Default)]
pub struct Conditions {
    /// `cache.key` の値
    pub key: Vec<Vec<u8>>,
    /// `cache.bypass` のどれかが真
    pub bypass: bool,
}

/// キーに含め、origin にも渡すクエリ。
pub fn effective_query(config: &config::Cache, query: &Bytes) -> Bytes {
    if !config.include_query {
        return Bytes::new();
    }
    if config.ignore_query.is_empty() && !config.sort_query || query.is_empty() {
        return query.clone();
    }
    let name = |pair: &[u8]| {
        pair.split(|&b| b == b'=')
            .next()
            .unwrap_or_default()
            .to_vec()
    };
    let ignored = |pair: &&[u8]| {
        let name = name(pair);
        config.ignore_query.iter().any(|ignored| {
            let ignored = ignored.as_bytes();
            match ignored.strip_suffix(b"*") {
                Some(prefix) => name.starts_with(prefix),
                None => name == ignored,
            }
        })
    };
    let mut pairs: Vec<&[u8]> = query
        .split(|&b| b == b'&')
        .filter(|pair| !ignored(pair))
        .collect();
    if config.sort_query {
        // 同じ名前の順序には意味があるので、名前だけで比べる (安定ソート)
        pairs.sort_by_key(|pair| name(pair));
    }
    pairs.join(&b'&').into()
}

impl Key {
    /// 解釈が分かれうるリクエストは None。
    fn new(
        request: &Request,
        target: &Target,
        config: &config::Cache,
        conditions: &Conditions,
        server: &Arc<str>,
    ) -> Option<Self> {
        let mut hosts = request.headers.all("host");
        let host = match (hosts.next(), hosts.next()) {
            (Some(host), None) if !any_byte(host, |b| b.is_ascii_uppercase()) => host.clone(),
            _ => request.header("host").to_ascii_lowercase().into(),
        };
        let mut query = effective_query(config, &target.query);
        let mut extra = Vec::new();
        let mut separate = |value: &[u8]| {
            // 長さを添えて、区切りの位置だけが違う値を同じにしない
            extra.extend_from_slice(&value.len().to_be_bytes());
            extra.extend_from_slice(value);
        };
        for value in &conditions.key {
            separate(value);
        }
        // 正規化で変わるリクエストは、origin が別の解釈をしうる (FastCGI の REQUEST_URI など)
        let end = memchr::memchr(b'?', &request.target);
        let sent = request.target.slice(..end.unwrap_or(request.target.len()));
        if !target.raw_path_is(&sent) {
            // 設定がパスを書き換えたのなら、届いたパスと書き換えた後の両方で分ける
            let original = target::parse(&request.target)?;
            if !original.raw_path_is(&sent) {
                return None;
            }
            separate(&target.raw_path());
            separate(&query);
            query = effective_query(config, &original.query);
        }
        if !is_plain_host(&host) || request.target.contains(&b'#') {
            return None;
        }
        let path = Path::new(server.clone(), sent);
        let https = request.peer.https;
        Some(Self {
            digest: Digest::of((path.digest, https, &host, &query, &extra)),
            path,
            https,
            host,
            query,
            extra,
        })
    }

    /// 受信バッファを指さない複製。残しておくキーに使う。
    fn detached(&self) -> Self {
        let copy = |text: &Bytes| Bytes::copy_from_slice(text);
        Self {
            digest: self.digest,
            path: Path {
                path: copy(&self.path.path),
                ..self.path.clone()
            },
            https: self.https,
            host: copy(&self.host),
            query: copy(&self.query),
            extra: self.extra.clone(),
        }
    }

    fn size(&self) -> usize {
        self.path.server.len()
            + self.path.path.len()
            + self.host.len()
            + self.query.len()
            + self.extra.len()
    }
}

fn is_plain_host(host: &[u8]) -> bool {
    let (valid, port) = match host.strip_prefix(b"[") {
        Some(rest) => {
            let end = rest.iter().position(|&b| b == b']').unwrap_or(0);
            let mut address = rest[..end].iter();
            let ok = |b: &u8| b.is_ascii_hexdigit() || matches!(b, b':' | b'.');
            (end > 0 && address.all(ok), rest.get(end + 1..))
        }
        None => {
            let end = host.iter().position(|&b| b == b':').unwrap_or(host.len());
            static NAME: [bool; 256] = byte_table(b"._-");
            let mut name = host[..end].iter();
            (
                end > 0 && name.all(|&b| NAME[usize::from(b)]),
                host.get(end..),
            )
        }
    };
    valid
        && match port {
            None | Some([]) => true,
            Some([b':', digits @ ..]) => {
                matches!(digits.len(), 1..=5) && digits.iter().all(u8::is_ascii_digit)
            }
            Some(_) => false,
        }
}

/// Vary に挙がったヘッダー名と、保存時のリクエストの値
type Vary = Vec<(String, Option<Vec<u8>>)>;
/// 取得をまとめる単位
type FlightKey = (Arc<Key>, Vary);

/// 応答ヘッダーから決めた、使い回してよい範囲。
struct Policy {
    vary: Vary,
    initial_age: f64,
    lifetime: f64,
    stale_while_revalidate: f64,
    stale_if_error: f64,
    no_cache: bool,
    /// Authorization つきのリクエストにも使ってよい
    auth_ok: bool,
    /// 正の有効期間が明示されている
    explicit: bool,
    etag: Vec<u8>,
    last_modified: Vec<u8>,
}

struct Entry {
    key: Arc<Key>,
    policy: Policy,
    status: u16,
    headers: Headers,
    body: Bytes,
    compressible: bool,
    stored_at: Instant,
    variants: Arc<Variants>,
    tags: Vec<String>,
    used: AtomicU64,
    /// 期限切れにするよう頼まれた時刻
    expired_at: OnceLock<Instant>,
}

impl Entry {
    fn age(&self, now: Instant) -> f64 {
        self.policy.initial_age + now.duration_since(self.stored_at).as_secs_f64()
    }

    fn is_fresh(&self, now: Instant) -> bool {
        !self.policy.no_cache
            && self.age(now) < self.policy.lifetime
            && self.expired_at.get().is_none()
    }

    /// 期限切れになってからの時間が window より短いか。
    fn within(&self, window: f64, now: Instant) -> bool {
        let expired = self.age(now) - self.policy.lifetime;
        let asked = self.expired_at.get().map(|&at| now.duration_since(at));
        let expired = expired.max(asked.map_or(f64::MIN, |asked| asked.as_secs_f64()));
        !self.policy.no_cache && expired < window
    }

    fn size(&self) -> usize {
        let headers = self.headers.iter().map(|(n, v)| n.len() + v.len());
        let vary = self.policy.vary.iter();
        ENTRY_OVERHEAD
            + self.body.len()
            + self.variants.size()
            + headers.sum::<usize>()
            + self.key.size()
            + self.tags.iter().map(String::len).sum::<usize>()
            + vary
                .map(|(n, v)| n.len() + v.as_ref().map_or(0, Vec::len))
                .sum::<usize>()
    }

    fn respond(&self, status: &'static str, now: Instant) -> Response {
        // 後で足されるヘッダーの分も空けておく
        let mut headers = self.headers.copied(8);
        let age = match self.age(now).max(0.0) as u64 {
            0 => Bytes::from_static(b"0"),
            age => age.to_string().into(),
        };
        headers.push_clean(Bytes::from_static(b"Age"), age);
        Response {
            status: self.status,
            headers,
            body: Body::Bytes(self.body.clone()),
            compressible: self.compressible,
            variants: http::Variants::Cached(self.variants.clone()),
            cache_status: Some(status),
            permit: None,
            relayed: true,
        }
    }
}

/// 保存した応答の圧縮版。
pub struct Variants {
    made: [OnceCell<Bytes>; 2],
    cache: Weak<ResponseCache>,
    key: Arc<Key>,
}

impl Variants {
    fn new(cache: &Arc<ResponseCache>, key: &Arc<Key>) -> Arc<Self> {
        Arc::new(Self {
            made: Default::default(),
            cache: Arc::downgrade(cache),
            key: key.clone(),
        })
    }

    /// 圧縮版を返す。同時に求められても 1 回だけ作り、キャッシュの使用量に数える。
    pub async fn get(&self, body: &Bytes, encoding: Encoding) -> Bytes {
        let mut made_here = false;
        let make = || {
            made_here = true;
            compress(body.clone(), encoding, Level::Cached)
        };
        let variant = self.made[encoding as usize].get_or_init(make).await.clone();
        if made_here && let Some(cache) = self.cache.upgrade() {
            cache.lock().recharge(self);
        }
        variant
    }

    fn size(&self) -> usize {
        let made = self.made.iter().filter_map(OnceCell::get);
        made.map(Bytes::len).sum()
    }
}

// --- 保存してよいかの判断 --------------------------------------------------

type Directive<'a> = (&'a [u8], Option<&'a [u8]>);

/// Cache-Control の中身。構文が壊れていれば、その手前までを持つ。
struct Directives<'a> {
    items: Vec<Directive<'a>>,
    well_formed: bool,
}

impl<'a> Directives<'a> {
    fn parse(mut rest: &'a [u8]) -> Self {
        let mut items = Vec::new();
        while !rest.is_empty() {
            let Some((directive, tail)) = parse_directive(rest) else {
                return Self {
                    items,
                    well_formed: false,
                };
            };
            items.extend(directive);
            rest = tail;
        }
        Self {
            items,
            well_formed: true,
        }
    }

    fn all(&self, name: &str) -> impl Iterator<Item = Option<&'a [u8]>> {
        let same = move |d: &&Directive| d.0.eq_ignore_ascii_case(name.as_bytes());
        self.items.iter().filter(same).map(|d| d.1)
    }

    fn has(&self, name: &str) -> bool {
        self.all(name).next().is_some()
    }

    fn seconds(&self, name: &str) -> Option<f64> {
        delta(self.all(name).last()??)
    }

    fn has_conflict(&self, name: &str) -> bool {
        let mut values = self.all(name);
        let first = values.next();
        values.any(|value| Some(value) != first)
    }
}

fn skip_space(text: &[u8]) -> &[u8] {
    let end = text.iter().position(|b| !matches!(b, b' ' | b'\t'));
    &text[end.unwrap_or(text.len())..]
}

/// 先頭の 1 件 (空の要素なら None) と、カンマより後ろ。
fn parse_directive(text: &[u8]) -> Option<(Option<Directive<'_>>, &[u8])> {
    let text = skip_space(text);
    let end = text.iter().position(|&b| !is_token(&[b]));
    let (name, mut rest) = text.split_at(end.unwrap_or(text.len()));
    let mut argument = None;
    if !name.is_empty() {
        rest = skip_space(rest);
        if let Some(value) = rest.strip_prefix(b"=") {
            let (value, tail) = parse_argument(skip_space(value))?;
            argument = Some(value);
            rest = skip_space(tail);
        }
    }
    let rest = match rest {
        [] => rest,
        [b',', tail @ ..] => tail,
        _ => return None,
    };
    Some(((!name.is_empty()).then_some((name, argument)), rest))
}

fn parse_argument(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let Some(quoted) = text.strip_prefix(b"\"") else {
        let ends = |b: &u8| !b.is_ascii_graphic() || matches!(b, b',' | b'"');
        return Some(text.split_at(text.iter().position(ends).unwrap_or(text.len())));
    };
    let mut i = 0;
    loop {
        match quoted.get(i)? {
            b'"' => return Some((&quoted[..i], &quoted[i + 1..])),
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
}

fn delta(value: &[u8]) -> Option<f64> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let add = |n: u64, b: &u8| (n * 10 + u64::from(b - b'0')).min(MAX_DELTA);
    Some(value.iter().fold(0, add) as f64)
}

/// 二次キーにするヘッダー名。保存してはいけない Vary なら None。
fn vary_names(headers: &Headers) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for item in headers.joined("vary").split(|&b| b == b',') {
        let name = item.trim_ascii().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if name == b"*" || !is_token(&name) {
            return None;
        }
        // origin への要求では固定し、圧縮は配信時にクライアントごとに行う
        if name != b"accept-encoding" {
            names.push(String::from_utf8(name).ok()?);
        }
    }
    names.sort_unstable();
    names.dedup();
    Some(names)
}

fn request_value(request: &Request, name: &str) -> Option<Vec<u8>> {
    let present = request.headers.contains(name);
    present.then(|| request.header(name).trim_ascii().to_vec())
}

/// origin が応答に付ける、まとめて消すための名前。クライアントには見せない
const TAG_HEADERS: [&str; 3] = ["surrogate-key", "cache-tag", "xkey"];
const MAX_TAGS: usize = 256;
/// origin が、このキャッシュだけに伝える鮮度。クライアントには見せない
const ACCEL_EXPIRES: &str = "x-accel-expires";

fn tags(headers: &Headers) -> Vec<String> {
    let mut tags = Vec::new();
    for name in TAG_HEADERS {
        for value in headers.all(name) {
            let words = value.split(|&b| b == b',' || b.is_ascii_whitespace());
            let words = words.filter(|word| !word.is_empty());
            tags.extend(words.map(|word| String::from_utf8_lossy(word).into_owned()));
        }
    }
    tags.sort_unstable();
    tags.dedup();
    tags
}

fn storable_headers(headers: &Headers) -> Headers {
    let mut kept = headers.clone();
    kept.strip_hop_by_hop();
    for name in ["age", "set-cookie", "content-length"] {
        kept.remove(name);
    }
    kept
}

/// 1 つの領域に詰め直す。受信バッファの一部を指したまま保存すると、数えた量より多く占有する。
fn compact(headers: &Headers) -> Headers {
    let fields = headers.iter().flat_map(|(name, value)| [name, value]);
    let mut buffer: Bytes = fields.flatten().copied().collect();
    let mut packed = Headers::with_capacity(headers.len());
    for (name, value) in headers.iter() {
        let name = buffer.split_to(name.len());
        packed.push(name, buffer.split_to(value.len()));
    }
    packed
}

#[derive(Clone, Copy)]
struct Info {
    authorization: bool,
    cookie: bool,
    no_store: bool,
    only_if_cached: bool,
}

impl Info {
    fn new(request: &Request) -> Self {
        let raw = request.header("cache-control");
        let directives = Directives::parse(&raw);
        Self {
            authorization: request.headers.contains("authorization"),
            cookie: request.headers.contains("cookie"),
            no_store: directives.has("no-store"),
            only_if_cached: directives.has("only-if-cached"),
        }
    }

    fn may_use(self, policy: &Policy) -> bool {
        (policy.auth_ok || !self.authorization) && (policy.explicit || !self.cookie)
    }
}

/// 1 つのリクエストと、その扱いを決める材料。
struct Call<'a> {
    request: &'a Request,
    config: &'a config::Cache,
    key: Key,
    info: Info,
}

impl Call<'_> {
    /// 保存してよい応答なら、その範囲を返す。
    fn judge(&self, status: u16, headers: &Headers, delay: Duration) -> Option<Policy> {
        let Self { config, info, .. } = self;
        let status_ttl = || {
            let mut rules = config.status_ttl.iter();
            let exact = rules.find(|(wanted, _)| *wanted == status);
            // 0 はすべてのステータス
            exact.or_else(|| config.status_ttl.iter().find(|(wanted, _)| *wanted == 0))
        };
        if info.no_store
            || !CACHEABLE_STATUSES.contains(&status) && status_ttl().is_none()
            || status == 206
            || headers.contains("set-cookie") && !config.strip_set_cookie
            || headers.contains("content-range")
        {
            return None;
        }
        let encoding = headers.joined("content-encoding");
        let encoding = encoding.trim_ascii();
        if !encoding.is_empty() && !encoding.eq_ignore_ascii_case(b"identity") {
            return None;
        }
        let names = vary_names(headers)?;
        // 壊れた値は private などを隠している可能性があるので保存しない。
        // ignore_cache_control でも、ほかの利用者に見せないという指示には従う
        let raw = headers.joined("cache-control");
        let directives = Directives::parse(&raw);
        if !directives.well_formed || directives.has("no-store") || directives.has("private") {
            return None;
        }
        let mut stripped;
        let headers = match config.ignore_cache_control {
            false => headers,
            true => {
                stripped = headers.clone();
                for name in ["cache-control", "expires", "pragma"] {
                    stripped.remove(name);
                }
                &stripped
            }
        };

        let raw = headers.joined("cache-control");
        let directives = Directives::parse(&raw);
        let no_cache = if headers.contains("cache-control") {
            directives.has("no-cache")
        } else {
            let pragma = headers.joined("pragma").to_ascii_lowercase();
            memchr::memmem::find(&pragma, b"no-cache").is_some()
        };
        // RFC 9111 §3.5 は must-revalidate でも共有を許すが、共有の意図とは限らないので従わない
        let auth_ok = directives.has("public") || directives.has("s-maxage");
        if info.authorization && !auth_ok {
            return None;
        }

        let wall = unix_time();
        let date = parse_date(&headers.joined("date")).map(|d| d as f64);
        let last_modified = headers.joined("last-modified").into_owned();
        let mut malformed = false;
        let mut explicit = true;
        let mut lifetime = 0.0;
        let freshness = ["s-maxage", "max-age"];
        if let Some(name) = freshness.into_iter().find(|n| directives.has(n)) {
            match directives.seconds(name) {
                Some(seconds) if !freshness.iter().any(|n| directives.has_conflict(n)) => {
                    lifetime = seconds;
                }
                _ => malformed = true,
            }
        } else if headers.contains("expires") {
            match parse_date(&headers.joined("expires")) {
                Some(expires) => lifetime = expires as f64 - date.unwrap_or(wall),
                None => malformed = true,
            }
        } else {
            explicit = false;
            if let Some((_, ttl)) = status_ttl() {
                lifetime = ttl.as_secs_f64();
            } else if HEURISTIC_STATUSES.contains(&status) {
                if last_modified.is_empty() {
                    lifetime = config.default_ttl.as_secs_f64();
                } else if let Some(modified) = parse_date(&last_modified) {
                    let unchanged = date.unwrap_or(wall) - modified as f64;
                    lifetime = (unchanged * 0.1).min(HEURISTIC_MAX);
                }
            }
        }
        // nginx と同じく、ほかの指定より優先する。0 は、保存しないという指示
        if headers.contains(ACCEL_EXPIRES) {
            let value = headers.joined(ACCEL_EXPIRES);
            let seconds = match value.trim_ascii() {
                [b'@', at @ ..] => {
                    let at = std::str::from_utf8(at)
                        .ok()
                        .and_then(|at| at.parse::<u64>().ok());
                    at.map(|at| at as f64 - wall)
                }
                seconds => delta(seconds),
            };
            lifetime = seconds.filter(|&seconds| seconds > 0.0)?;
            (explicit, malformed) = (true, false);
        }
        if EXPLICIT_ONLY_STATUSES.contains(&status) && !explicit && status_ttl().is_none() {
            return None;
        }
        lifetime = lifetime.min(config.max_ttl.as_secs_f64()).max(0.0);
        if info.cookie && !(explicit && lifetime > 0.0) {
            return None;
        }

        let mut initial_age: f64 = 0.0;
        if headers.contains("age") {
            match delta(headers.joined("age").trim_ascii()) {
                Some(seconds) => initial_age = seconds,
                None => malformed = true,
            }
        }
        if let Some(date) = date {
            initial_age = initial_age.max(wall - date);
        }
        initial_age += delay.as_secs_f64();
        if malformed {
            lifetime = 0.0;
        }

        let stale_forbidden = malformed
            || no_cache
            || ["must-revalidate", "proxy-revalidate", "s-maxage"]
                .iter()
                .any(|name| directives.has(name));
        let window = |configured: Duration, name: &str| match stale_forbidden {
            true => 0.0,
            false => directives
                .seconds(name)
                .unwrap_or(0.0)
                .max(configured.as_secs_f64()),
        };
        let stale_while_revalidate =
            window(config.stale_while_revalidate, "stale-while-revalidate");
        let stale_if_error = window(config.stale_if_error, "stale-if-error");

        let etag = headers.joined("etag").into_owned();
        let longest = lifetime + stale_while_revalidate.max(stale_if_error);
        let usable_later = !no_cache && longest > initial_age;
        if !usable_later && etag.is_empty() && last_modified.is_empty() {
            return None;
        }
        Some(Policy {
            vary: names
                .into_iter()
                .map(|name| {
                    let value = request_value(self.request, &name);
                    (name, value)
                })
                .collect(),
            initial_age,
            lifetime,
            stale_while_revalidate,
            stale_if_error,
            no_cache,
            auth_ok,
            explicit: explicit && lifetime > 0.0,
            etag,
            last_modified,
        })
    }

    /// 保存しうる取得。validator があれば条件付きにする。
    fn origin_request(&self, validator: Option<&Policy>) -> Request {
        let mut request = self.request.clone();
        request.method = Bytes::from_static(b"GET");
        // キーに入れないものが応答を変えると、他の利用者に届いてしまう
        if let Some(start) = memchr::memchr(b'?', &request.target) {
            let query = effective_query(self.config, &request.target.slice(start + 1..));
            if query != request.target[start + 1..] {
                let mut target = request.target[..start].to_vec();
                if !query.is_empty() {
                    target.push(b'?');
                    target.extend_from_slice(&query);
                }
                request.target = target.into();
            }
        }
        if self.config.strip_cookies {
            keep_key_cookies(&mut request.headers, self.config);
        }
        request.headers.retain(|name, _| {
            let forwarded = name
                .get(..11)
                .is_some_and(|head| head.eq_ignore_ascii_case(b"x-forwarded"));
            let mut stripped = STRIPPED_FROM_ORIGIN.iter();
            !forwarded && !stripped.any(|s| name.eq_ignore_ascii_case(s.as_bytes()))
        });
        if let Some(policy) = validator {
            for (name, value) in [
                ("If-None-Match", &policy.etag),
                ("If-Modified-Since", &policy.last_modified),
            ] {
                if !value.is_empty() {
                    request.headers.push(name, value.clone());
                }
            }
        }
        request
    }
}

/// キーに含めた Cookie だけを残す。
fn keep_key_cookies(headers: &mut Headers, config: &config::Cache) {
    let raw = headers.joined("cookie").into_owned();
    if raw.is_empty() {
        return;
    }
    let vars = config.key.iter().flat_map(|template| template.vars());
    let names: Vec<_> = vars
        .filter_map(|var| match var {
            Var::Cookie(name) => Some(name.as_bytes()),
            _ => None,
        })
        .collect();
    let kept: Vec<&[u8]> = raw
        .split(|&b| b == b';')
        .map(<[u8]>::trim_ascii)
        .filter(|pair| {
            let name = pair.split(|&b| b == b'=').next().unwrap_or_default();
            names.contains(&name.trim_ascii())
        })
        .collect();
    headers.remove("cookie");
    if !kept.is_empty() {
        headers.push("Cookie", kept.join(&b"; "[..]));
    }
}

fn has_bypass_cookie(request: &Request, prefixes: &[String]) -> bool {
    !prefixes.is_empty()
        && request
            .header("cookie")
            .split(|b| matches!(b, b';' | b','))
            .any(|pair| {
                let name = pair.split(|&b| b == b'=').next().unwrap_or_default();
                let name = name.trim_ascii();
                prefixes.iter().any(|p| name.starts_with(p.as_bytes()))
            })
}

// --- 共有する状態 ----------------------------------------------------------

struct Stored {
    entry: Arc<Entry>,
    /// `State::order` での位置
    order: u64,
    charged: usize,
}

/// 進行中の取得。途中で無効化されたら結果を保存しない。
struct Fetching {
    key: Arc<Key>,
    dirty: bool,
}

/// 先頭の取得を待っていた側に伝える結果。伝える前に捨てられたら、中断とみなす。
#[derive(Clone, Copy, PartialEq)]
enum Outcome {
    Done,
    Error,
}

struct State {
    max_size: usize,
    counters: Arc<Counters>,
    /// 使用量に数えているのは、ここから辿れる entry だけ
    index: ByDigest<Path, ByDigest<Arc<Key>, Vec<Stored>>>,
    /// およそ使われた順。先頭が最も古い
    order: BTreeMap<u64, Arc<Entry>>,
    used: usize,
    next_id: u64,
    fetching: HashMap<u64, Fetching>,
    flights: HashMap<FlightKey, watch::Receiver<Option<Outcome>>>,
    /// 保存できないと分かっていて、しばらく待ち合わせをしないもの
    hit_for_pass: HashMap<FlightKey, Instant>,
}

impl State {
    fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn stored(&self, key: &Key) -> &[Stored] {
        let group = self.index.get(&key.path);
        group.and_then(|g| g.get(key)).map_or(&[], Vec::as_slice)
    }

    fn stored_mut(&mut self, key: &Key) -> &mut [Stored] {
        let group = self.index.get_mut(&key.path);
        group.and_then(|g| g.get_mut(key)).map_or(&mut [], |s| s)
    }

    /// (使える entry, 該当はあるがこのリクエストには使えない)
    fn lookup(&self, call: &Call) -> (Option<Arc<Entry>>, bool) {
        let matches = |stored: &&Stored| {
            let mut vary = stored.entry.policy.vary.iter();
            vary.all(|(name, value)| request_value(call.request, name) == *value)
        };
        match self.stored(&call.key).iter().rev().find(matches) {
            Some(s) if call.info.may_use(&s.entry.policy) => (Some(s.entry.clone()), false),
            found => (None, found.is_some()),
        }
    }

    fn flight_key(&self, call: &Call) -> FlightKey {
        let newest = self.stored(&call.key).last();
        let vary = newest.map_or(&[][..], |s| &s.entry.policy.vary);
        let current = vary
            .iter()
            .map(|(name, _)| (name.clone(), request_value(call.request, name)));
        (Arc::new(call.key.detached()), current.collect())
    }

    fn touch(&mut self, entry: &Arc<Entry>) {
        let newest = self.next_id;
        // よく使うものは末尾の近くにあり続けるので、使うたびに並べ直さなくても捨てられない
        let recent = self.order.len() as u64 / 4;
        let mut stored = self.stored_mut(&entry.key).iter_mut();
        if let Some(stored) = stored.find(|s| Arc::ptr_eq(&s.entry, entry))
            && newest - stored.order > recent
        {
            let id = newest + 1;
            let old = mem::replace(&mut stored.order, id);
            self.next_id = id;
            self.order.remove(&old);
            self.order.insert(id, entry.clone());
        }
    }

    fn insert(&mut self, entry: &Arc<Entry>) -> bool {
        let charged = entry.size();
        if charged > self.max_size {
            return false;
        }
        let vary = &entry.policy.vary;
        self.remove_where(&entry.key, |old| {
            let old = &old.policy.vary;
            // Vary の構成が変わったら、古い組は照合できないので捨てる
            old == vary || !old.iter().map(|v| &v.0).eq(vary.iter().map(|v| &v.0))
        });
        let stored = self.stored(&entry.key);
        if stored.len() >= MAX_VARIANTS {
            let oldest = stored[0].entry.clone();
            self.remove(&oldest);
            self.counters.add(Count::Evictions, 1);
        }
        let order = self.next_id();
        let group = self.index.entry(entry.key.path.clone()).or_default();
        group.entry(entry.key.clone()).or_default().push(Stored {
            entry: entry.clone(),
            order,
            charged,
        });
        self.order.insert(order, entry.clone());
        self.used += charged;
        self.counters.add(Count::Stores, 1);
        self.evict();
        true
    }

    /// 増えた圧縮版を計上し直す。外された entry の分は数えない。
    fn recharge(&mut self, variants: &Variants) {
        let mut added = 0;
        let mut removed = 0;
        // 304 で更新した entry は、元の entry と圧縮版を共有する
        for stored in self.stored_mut(&variants.key) {
            if std::ptr::eq(&*stored.entry.variants, variants) {
                removed += stored.charged;
                stored.charged = stored.entry.size();
                added += stored.charged;
            }
        }
        self.used = self.used - removed + added;
        self.evict();
    }

    fn evict(&mut self) {
        while self.used > self.max_size
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.remove(&oldest);
            self.counters.add(Count::Evictions, 1);
        }
    }

    fn remove(&mut self, entry: &Arc<Entry>) {
        self.remove_where(&entry.key, |e| std::ptr::eq(e, &**entry));
    }

    fn remove_where(&mut self, key: &Key, doomed: impl Fn(&Entry) -> bool) -> usize {
        let Some(group) = self.index.get_mut(&key.path) else {
            return 0;
        };
        let Some(entries) = group.get_mut(key) else {
            return 0;
        };
        let before = entries.len();
        entries.retain(|stored| {
            let keep = !doomed(&stored.entry);
            if !keep {
                self.order.remove(&stored.order);
                self.used -= stored.charged;
            }
            keep
        });
        let removed = before - entries.len();
        if entries.is_empty() {
            group.remove(key);
            if group.is_empty() {
                self.index.remove(&key.path);
            }
        }
        removed
    }

    /// すぐ使える形で保存できなかったキーは、しばらく待ち合わせをしない。
    fn mark(&mut self, key: FlightKey, stored: Option<&Entry>) {
        let now = Instant::now();
        if stored.is_some_and(|entry| entry.is_fresh(now)) {
            self.hit_for_pass.remove(&key);
            return;
        }
        self.hit_for_pass.insert(key, now + HIT_FOR_PASS_TTL);
        if self.hit_for_pass.len() > MAX_HIT_FOR_PASS {
            let oldest = self
                .hit_for_pass
                .iter()
                .min_by_key(|(_, expires)| **expires);
            if let Some(key) = oldest.map(|(key, _)| key.clone()) {
                self.hit_for_pass.remove(&key);
            }
        }
    }

    fn is_hit_for_pass(&mut self, key: &FlightKey, now: Instant) -> bool {
        match self.hit_for_pass.get(key) {
            Some(expires) if now < *expires => true,
            Some(_) => {
                self.hit_for_pass.remove(key);
                false
            }
            None => false,
        }
    }

    fn is_dirty(&self, id: u64) -> bool {
        self.fetching.get(&id).is_none_or(|f| f.dirty)
    }

    fn invalidate(&mut self, path: &Path) {
        for fetching in self.fetching.values_mut() {
            fetching.dirty |= fetching.key.path == *path;
        }
        let group = self.index.get(path);
        let keys: Vec<_> = group.map_or(Vec::new(), |g| g.keys().cloned().collect());
        for key in keys {
            let removed = self.remove_where(&key, |_| true);
            self.counters.add(Count::Invalidations, removed);
        }
    }
}

/// 進行中の取得の登録。どこで捨てられても、待っている側を起こして登録を消す。
struct Landing {
    cache: Arc<ResponseCache>,
    id: u64,
    key: FlightKey,
    /// 先頭の取得だけが持つ
    waiters: Option<watch::Sender<Option<Outcome>>>,
    outcome: Option<Outcome>,
}

impl Drop for Landing {
    fn drop(&mut self) {
        let mut state = self.cache.lock();
        state.fetching.remove(&self.id);
        if let Some(waiters) = &self.waiters {
            state.flights.remove(&self.key);
            // 起きた側が終わった取得を待ち直さないよう、登録を消してから知らせる
            drop(state);
            waiters.send_replace(self.outcome);
        }
    }
}

/// 途中で切れた場合も origin では反映済みかもしれないので、失敗と分かるまでは無効化する。
struct Invalidation<'a> {
    cache: &'a ResponseCache,
    path: Path,
    needed: bool,
}

impl Drop for Invalidation<'_> {
    fn drop(&mut self) {
        if self.needed {
            self.cache.lock().invalidate(&self.path);
        }
    }
}

// 一番多いのは Serve なので、箱に入れて確保を増やさない
#[allow(clippy::large_enum_variant)]
enum Step {
    Serve(Response, Option<Refresh>),
    OnlyIfCached,
    Bypass,
    /// 保存しない取得。失敗したら期限切れの entry を使える
    Direct(Option<Arc<Entry>>),
    Wait(watch::Receiver<Option<Outcome>>),
    Fetch(Option<Arc<Entry>>, Landing),
}

struct Refresh {
    entry: Arc<Entry>,
    landing: Landing,
    permit: OwnedSemaphorePermit,
}

/// 操作の対象にする entry の条件。
struct Filter<'a> {
    purge: &'a Purge,
    /// (ホスト, パスとクエリ, 完全一致か)
    url: Option<(String, &'a str, bool)>,
}

impl<'a> Filter<'a> {
    fn new(purge: &'a Purge) -> Self {
        let exact = purge.url.as_deref().map(|url| (url, true));
        let given = exact.or_else(|| purge.prefix.as_deref().map(|prefix| (prefix, false)));
        let url = given.map(|(pattern, exact)| {
            let scheme = pattern.find("://").filter(|&i| i <= 5);
            let pattern = scheme.map_or(pattern, |i| &pattern[i + 3..]);
            let (host, path) = pattern.split_at(pattern.find('/').unwrap_or(pattern.len()));
            (host.to_ascii_lowercase(), path, exact)
        });
        Self { purge, url }
    }

    /// タグ以外の条件。
    fn covers(&self, key: &Key) -> bool {
        let mark: &[u8] = if key.query.is_empty() { b"" } else { b"?" };
        let url_ok = self.url.as_ref().is_none_or(|(host, wanted, exact)| {
            let mut url = key.path.path.iter().chain(mark).chain(&key.query);
            (host.is_empty() || host.as_bytes() == key.host)
                && wanted.bytes().all(|b| url.next() == Some(&b))
                && (!exact || url.next().is_none())
        });
        // 判断できないほど複雑な照合では、残すより消す
        let regex_ok = self.purge.regex.as_ref().is_none_or(|regex| {
            let url = [&key.path.path[..], mark, &key.query].concat();
            regex.is_match(&url).unwrap_or(true)
        });
        url_ok && regex_ok
    }

    fn matches(&self, entry: &Entry) -> bool {
        let tag = self.purge.tag.as_ref();
        tag.is_none_or(|tag| entry.tags.contains(tag)) && self.covers(&entry.key)
    }
}

// --- キャッシュ ------------------------------------------------------------

pub struct ResponseCache {
    state: Mutex<State>,
    counters: Arc<Counters>,
    max_object_size: usize,
    background: Arc<Semaphore>,
}

impl ResponseCache {
    pub fn new(config: &config::ResponseCache, counters: Arc<Counters>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                max_size: config.max_size as usize,
                counters: counters.clone(),
                index: HashMap::default(),
                order: BTreeMap::new(),
                used: 0,
                next_id: 0,
                fetching: HashMap::new(),
                flights: HashMap::new(),
                hit_for_pass: HashMap::new(),
            }),
            counters,
            max_object_size: config.max_object_size.min(config.max_size) as usize,
            background: Arc::new(Semaphore::new(MAX_BACKGROUND_TASKS)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub async fn handle<F: Fetch>(
        self: &Arc<Self>,
        request: &Request,
        target: &Target,
        config: &config::Cache,
        conditions: &Conditions,
        server_name: &Arc<str>,
        origin: impl Fn() -> F,
    ) -> Response {
        let handling = self.answer(request, target, config, conditions, server_name, origin);
        let mut response = handling.await;
        for name in TAG_HEADERS.into_iter().chain([ACCEL_EXPIRES]) {
            response.headers.remove(name);
        }
        response
    }

    async fn answer<F: Fetch>(
        self: &Arc<Self>,
        request: &Request,
        target: &Target,
        config: &config::Cache,
        conditions: &Conditions,
        server_name: &Arc<str>,
        // 保存した応答で済むときは作らない
        origin: impl Fn() -> F,
    ) -> Response {
        if !request.is("GET") && !request.is("HEAD") {
            let mut invalidation = Invalidation {
                cache: self,
                path: Path::new(
                    server_name.clone(),
                    // キーと同じく、書き換える前のパス
                    target::parse(&request.target)
                        .unwrap_or_else(|| target.clone())
                        .raw_path()
                        .into(),
                ),
                needed: UNSAFE_METHODS.iter().any(|m| request.is(m)),
            };
            let response = self.bypass(request, &origin()).await;
            invalidation.needed &= (200..400).contains(&response.status);
            return response;
        }

        // クライアントの no-cache / max-age=0 は意図的に無視する
        // (積極的な共有キャッシュであり、利用者に破らせない)
        let mut info = Info::new(request);
        info.cookie &= !config.strip_cookies;
        let key = Key::new(request, target, config, conditions, server_name).filter(|_| {
            !conditions.bypass
                && request.body.is_empty()
                && !request.headers.contains("range")
                && !has_bypass_cookie(request, &config.bypass_cookies)
        });
        let Some(key) = key else {
            if info.only_if_cached {
                return only_if_cached();
            }
            return self.bypass(request, &origin()).await;
        };
        let call = Call {
            request,
            config,
            key,
            info,
        };

        let (mut waited, mut leader_failed, mut retries) = (false, false, 0);
        loop {
            match self.decide(&call, waited, leader_failed) {
                Step::Serve(response, refresh) => {
                    if let Some(refresh) = refresh {
                        self.refresh_later(&call, refresh, origin());
                    }
                    return response;
                }
                Step::OnlyIfCached => return only_if_cached(),
                Step::Bypass => return self.bypass(request, &origin()).await,
                Step::Direct(entry) => {
                    return Box::pin(self.direct(&call, entry, &origin())).await;
                }
                Step::Fetch(stale, landing) => {
                    let fetch = origin();
                    return Box::pin(self.fetch_and_store(&call, stale, &fetch, landing)).await;
                }
                Step::Wait(mut flight) => {
                    let landed = timeout(WAIT, flight.wait_for(Option::is_some)).await;
                    let outcome = landed.map(|seen| seen.ok().and_then(|outcome| *outcome));
                    if outcome == Ok(None) && retries < MAX_LEADER_RETRIES {
                        // 先頭が切断された。次の 1 本を改めて先頭にする
                        retries += 1;
                        continue;
                    }
                    waited = true;
                    leader_failed = outcome == Ok(Some(Outcome::Error));
                }
            }
        }
    }

    /// 消した件数。`purge.server` は見ない。
    pub fn purge(&self, purge: &Purge) -> usize {
        let mut state = self.lock();
        if purge.all && !purge.soft {
            for fetching in state.fetching.values_mut() {
                fetching.dirty = true;
            }
            state.used = 0;
            state.hit_for_pass.clear();
            let removed = (mem::take(&mut state.index), mem::take(&mut state.order));
            // 大量の解放でほかのリクエストを待たせない
            drop(state);
            return removed.1.len();
        }

        let filter = Filter::new(purge);
        // 取得中の応答に付くタグはまだ分からないので、どれも保存しない
        let any_tag = purge.tag.is_some();
        for fetching in state.fetching.values_mut() {
            fetching.dirty |= any_tag || filter.covers(&fetching.key);
        }
        if purge.soft {
            let now = Instant::now();
            let found = state.order.values().filter(|entry| filter.matches(entry));
            return found.filter(|e| e.expired_at.set(now).is_ok()).count();
        }
        let found = state.order.values().filter(|entry| filter.matches(entry));
        let doomed: Vec<_> = found.cloned().collect();
        for entry in &doomed {
            state.remove(entry);
        }
        doomed.len()
    }

    /// (使われた回数, 内容)。
    pub fn entries(&self, purge: &Purge) -> Vec<(u64, Value)> {
        let filter = Filter::new(purge);
        let entries: Vec<_> = {
            let state = self.lock();
            let found = state.order.values().filter(|entry| filter.matches(entry));
            found.cloned().collect()
        };
        let now = Instant::now();
        let describe = |entry: Arc<Entry>| {
            let key = &entry.key;
            let mut url = Vec::new();
            url.extend_from_slice(if key.https { b"https://" } else { b"http://" });
            url.extend_from_slice(&key.host);
            url.extend_from_slice(&key.path.path);
            if !key.query.is_empty() {
                url.push(b'?');
                url.extend_from_slice(&key.query);
            }
            let used = entry.used.load(Relaxed);
            let left = match entry.is_fresh(now) {
                true => entry.policy.lifetime - entry.age(now),
                false => 0.0,
            };
            let vary = entry.policy.vary.iter().map(|(name, _)| name.as_str());
            let value = json!({
                "url": String::from_utf8_lossy(&url),
                "server": &*key.path.server,
                "status": entry.status,
                "bytes": entry.size(),
                "age": entry.age(now) as u64,
                "ttl": left as u64,
                "hits": used,
                "tags": entry.tags,
                "vary": vary.collect::<Vec<_>>(),
            });
            (used, value)
        };
        entries.into_iter().map(describe).collect()
    }

    /// {hits, misses, …, entries, bytes}
    pub fn snapshot(&self) -> Map<String, Value> {
        let (entries, bytes) = {
            let state = self.lock();
            (state.order.len(), state.used)
        };
        let counts = COUNT_NAMES.iter().zip(&self.counters.0);
        let counts = counts.map(|(&name, count)| (name, count.load(Relaxed)));
        let usage = [("entries", entries as u64), ("bytes", bytes as u64)];
        counts
            .chain(usage)
            .map(|(name, value)| (name.to_owned(), value.into()))
            .collect()
    }

    /// 保存の有無を調べて、次にすることを決める。取得の登録まで 1 回のロックで行う。
    fn decide(self: &Arc<Self>, call: &Call, waited: bool, leader_failed: bool) -> Step {
        let info = call.info;
        let mut state = self.lock();
        let now = Instant::now();
        let (entry, blocked) = state.lookup(call);
        if let Some(entry) = &entry {
            let policy = &entry.policy;
            if entry.is_fresh(now) {
                state.touch(entry);
                drop(state);
                if waited {
                    self.counters.add(Count::Coalesced, 1);
                }
                return Step::Serve(self.serve(entry, "HIT", now), None);
            }
            let failed = leader_failed && entry.within(policy.stale_if_error, now);
            if failed || entry.within(policy.stale_while_revalidate, now) {
                state.touch(entry);
                let refresh = match failed || info.no_store || info.only_if_cached {
                    true => None,
                    false => self.begin_refresh(&mut state, entry),
                };
                drop(state);
                return Step::Serve(self.serve(entry, "STALE", now), refresh);
            }
        }
        if info.only_if_cached {
            return Step::OnlyIfCached;
        }
        if blocked {
            return Step::Bypass;
        }
        if call.request.is("HEAD") || info.no_store {
            return Step::Direct(entry);
        }
        let key = state.flight_key(call);
        let alone = waited || state.is_hit_for_pass(&key, now);
        if !alone && let Some(flight) = state.flights.get(&key) {
            return Step::Wait(flight.clone());
        }
        let landing = self.begin(&mut state, key, !alone);
        Step::Fetch(entry, landing)
    }

    fn begin(self: &Arc<Self>, state: &mut State, key: FlightKey, lead: bool) -> Landing {
        let id = state.next_id();
        let fetching = Fetching {
            key: key.0.clone(),
            dirty: false,
        };
        state.fetching.insert(id, fetching);
        let waiters = lead.then(|| {
            let (waiters, flight) = watch::channel(None);
            state.flights.insert(key.clone(), flight);
            waiters
        });
        Landing {
            cache: self.clone(),
            id,
            key,
            waiters,
            outcome: None,
        }
    }

    fn begin_refresh(self: &Arc<Self>, state: &mut State, entry: &Arc<Entry>) -> Option<Refresh> {
        let key = (entry.key.clone(), entry.policy.vary.clone());
        if state.flights.contains_key(&key) {
            return None;
        }
        let permit = self.background.clone().try_acquire_owned().ok()?;
        Some(Refresh {
            entry: entry.clone(),
            landing: self.begin(state, key, true),
            permit,
        })
    }

    fn refresh_later<F: Fetch>(self: &Arc<Self>, call: &Call, refresh: Refresh, fetch: F) {
        let cache = self.clone();
        let (request, config) = (call.request.clone(), call.config.clone());
        let (key, info) = (call.key.clone(), call.info);
        tokio::spawn(async move {
            let Refresh {
                entry,
                landing,
                permit: _permit,
            } = refresh;
            let call = Call {
                request: &request,
                config: &config,
                key,
                info,
            };
            let response = cache
                .fetch_and_store(&call, Some(entry), &fetch, landing)
                .await;
            if ERROR_STATUSES.contains(&response.status) {
                log::warn!(
                    "Background revalidation got {}: {}",
                    response.status,
                    request.shown_target()
                );
            }
        });
    }

    fn serve(&self, entry: &Entry, status: &'static str, now: Instant) -> Response {
        let count = match status {
            "HIT" => Count::Hits,
            _ => Count::Stale,
        };
        self.counters.add(count, 1);
        entry.used.fetch_add(1, Relaxed);
        entry.respond(status, now)
    }

    async fn bypass<F: Fetch>(&self, request: &Request, fetch: &F) -> Response {
        self.counters.add(Count::Bypasses, 1);
        let mut response = fetch.fetch(request.clone()).await;
        response.cache_status = Some("BYPASS");
        response
    }

    async fn direct<F: Fetch>(
        &self,
        call: &Call<'_>,
        entry: Option<Arc<Entry>>,
        fetch: &F,
    ) -> Response {
        let mut response = fetch.fetch(call.request.clone()).await;
        let now = Instant::now();
        if ERROR_STATUSES.contains(&response.status)
            && let Some(entry) = entry
            && entry.within(entry.policy.stale_if_error, now)
        {
            self.lock().touch(&entry);
            return self.serve(&entry, "STALE", now);
        }
        self.counters.add(Count::Misses, 1);
        response.cache_status = Some(match call.request.is("HEAD") {
            true => "MISS",
            false => "BYPASS",
        });
        response
    }

    async fn fetch_and_store<F: Fetch>(
        self: &Arc<Self>,
        call: &Call<'_>,
        mut stale: Option<Arc<Entry>>,
        fetch: &F,
        mut landing: Landing,
    ) -> Response {
        let has_validator =
            |e: &&Arc<Entry>| !e.policy.etag.is_empty() || !e.policy.last_modified.is_empty();
        let mut validated = stale.as_ref().filter(has_validator).cloned();
        let started = Instant::now();
        let request = call.origin_request(validated.as_ref().map(|e| &e.policy));
        let mut response = fetch.fetch(request).await;
        if response.status == 304
            && let Some(entry) = &validated
            && names_another_etag(&response.headers, &entry.policy.etag)
        {
            // 別の表現を指す 304 は信用できないので取り直す
            self.lock().remove(entry);
            (stale, validated) = (None, None);
            // 応答が持つ upstream の枠を先に返さないと、次の取得が自分の枠を待つ
            drop(response);
            response = fetch.fetch(call.origin_request(None)).await;
        }

        if ERROR_STATUSES.contains(&response.status) {
            landing.outcome = Some(Outcome::Error);
            let now = Instant::now();
            if let Some(entry) = &stale
                && entry.within(entry.policy.stale_if_error, now)
            {
                let mut state = self.lock();
                if !state.is_dirty(landing.id) {
                    state.touch(entry);
                    drop(state);
                    return self.serve(entry, "STALE", now);
                }
            }
            return self.missed(response, stale.is_some());
        }

        let delay = started.elapsed();
        let response = match validated {
            Some(entry) if response.status == 304 => {
                self.revalidated(call, &entry, &response, delay, &landing)
            }
            _ => {
                let response = self.missed(response, stale.is_some());
                self.store(call, stale, response, delay, &landing)
            }
        };
        landing.outcome = Some(Outcome::Done);
        response
    }

    fn missed(&self, mut response: Response, expired: bool) -> Response {
        self.counters.add(Count::Misses, 1);
        response.cache_status = Some(if expired { "EXPIRED" } else { "MISS" });
        response
    }

    /// 保存できる応答なら保存する。できなければ古い entry を捨てる。
    fn store(
        self: &Arc<Self>,
        call: &Call,
        stale: Option<Arc<Entry>>,
        mut response: Response,
        delay: Duration,
        landing: &Landing,
    ) -> Response {
        let entry = match &mut response.body {
            Body::Bytes(body) if body.len() <= self.max_object_size => call
                .judge(response.status, &response.headers, delay)
                // 名前を捨てて保存すると、その名前で消せなくなる
                .filter(|_| tags(&response.headers).len() <= MAX_TAGS)
                .map(|policy| {
                    // 受信バッファの余りを抱えたまま保存しない
                    *body = Vec::from(mem::take(body)).into_boxed_slice().into();
                    Arc::new(Entry {
                        key: landing.key.0.clone(),
                        policy,
                        status: response.status,
                        headers: compact(&storable_headers(&response.headers)),
                        body: body.clone(),
                        compressible: response.compressible,
                        stored_at: Instant::now(),
                        variants: Variants::new(self, &landing.key.0),
                        tags: tags(&response.headers),
                        used: AtomicU64::new(0),
                        expired_at: OnceLock::new(),
                    })
                }),
            _ => None,
        };
        if let Some(entry) = self.replace(stale.as_ref(), entry, landing) {
            response.variants = http::Variants::Cached(entry.variants.clone());
            // 保存しなかった応答 (ログインなど) の Cookie は、本人に届ける
            if call.config.strip_set_cookie {
                response.headers.remove("set-cookie");
            }
        }
        response
    }

    /// 304 で古い entry を更新し、その内容を返す。
    fn revalidated(
        self: &Arc<Self>,
        call: &Call,
        stale: &Arc<Entry>,
        not_modified: &Response,
        delay: Duration,
        landing: &Landing,
    ) -> Response {
        self.counters.add(Count::Revalidations, 1);
        let mut updates = storable_headers(&not_modified.headers);
        for name in NOT_UPDATED_BY_304 {
            updates.remove(name);
        }
        let mut headers = stale.headers.clone();
        // 古い Date を残すと、更新直後でも経過時間が大きく見える
        headers.remove("date");
        headers.retain(|name, _| !updates.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)));
        for (name, value) in updates.iter() {
            headers.push(name.clone(), value.clone());
        }

        let mut judged = headers.clone();
        for name in ["Age", "Set-Cookie"] {
            for value in not_modified.headers.all(name) {
                judged.push(name, value.clone());
            }
        }
        let entry = call.judge(stale.status, &judged, delay).map(|policy| {
            Arc::new(Entry {
                key: landing.key.0.clone(),
                policy,
                status: stale.status,
                headers: compact(&headers),
                body: stale.body.clone(),
                compressible: stale.compressible,
                stored_at: Instant::now(),
                variants: stale.variants.clone(),
                tags: match tags(&judged) {
                    fresh if !fresh.is_empty() => fresh,
                    _ => stale.tags.clone(),
                },
                used: AtomicU64::new(stale.used.load(Relaxed)),
                expired_at: OnceLock::new(),
            })
        });
        let stored = self.replace(Some(stale), entry, landing).is_some();
        for value in not_modified
            .headers
            .all("set-cookie")
            .filter(|_| !(stored && call.config.strip_set_cookie))
        {
            headers.push("Set-Cookie", value.clone());
        }
        Response {
            status: stale.status,
            headers,
            body: Body::Bytes(stale.body.clone()),
            compressible: stale.compressible,
            variants: http::Variants::Cached(stale.variants.clone()),
            cache_status: Some("REVALIDATED"),
            permit: None,
            relayed: true,
        }
    }

    /// 古い entry を外し、取得中に無効化されていなければ新しい entry を置く。
    fn replace(
        &self,
        stale: Option<&Arc<Entry>>,
        entry: Option<Arc<Entry>>,
        landing: &Landing,
    ) -> Option<Arc<Entry>> {
        let mut state = self.lock();
        if let Some(stale) = stale {
            state.remove(stale);
        }
        let entry = entry.filter(|entry| !state.is_dirty(landing.id) && state.insert(entry));
        state.mark(landing.key.clone(), entry.as_deref());
        entry
    }
}

fn only_if_cached() -> Response {
    let mut response = Response::new(504);
    response.cache_status = Some("MISS");
    response
}

fn names_another_etag(headers: &Headers, stored: &[u8]) -> bool {
    let etag = headers.joined("etag");
    !etag.is_empty() && !stored.is_empty() && !weak_etag_equal(&etag, stored)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;

    use tokio::task::{JoinHandle, yield_now};
    use tokio::time::advance;

    use super::*;
    use crate::http::{Peer, Source, Version};

    // 時計は start_paused で止め、advance で進める。

    type Reply = Arc<dyn Fn(&Request) -> Response + Send + Sync>;
    type Fields<'a> = &'a [(&'static str, &'a str)];

    fn reply(status: u16, body: &str, fields: Fields) -> Reply {
        let body = Bytes::copy_from_slice(body.as_bytes());
        let mut headers = Headers::default();
        for (name, value) in fields {
            headers.push(*name, value.to_string());
        }
        Arc::new(move |_| {
            let mut response = Response::typed(status, "text/plain").with_body(body.clone());
            for (name, value) in headers.iter() {
                response.headers.push(name.clone(), value.clone());
            }
            response
        })
    }

    fn cc(value: &str) -> Reply {
        reply(200, "body", &[("Cache-Control", value)])
    }

    /// 応答を順に返し、最後の 1 件は繰り返す origin。
    static SRV: LazyLock<Arc<str>> = LazyLock::new(|| "srv".into());
    static OTHER: LazyLock<Arc<str>> = LazyLock::new(|| "other".into());

    #[derive(Clone)]
    struct Origin(Arc<Inner>);

    struct Inner {
        replies: Mutex<VecDeque<Reply>>,
        requests: Mutex<Vec<Request>>,
        gate: Mutex<Arc<Semaphore>>,
    }

    impl Origin {
        fn new(replies: impl IntoIterator<Item = Reply>) -> Self {
            Self(Arc::new(Inner {
                replies: Mutex::new(replies.into_iter().collect()),
                requests: Mutex::default(),
                gate: Mutex::new(Arc::new(Semaphore::new(1 << 20))),
            }))
        }

        fn calls(&self) -> usize {
            self.0.requests.lock().unwrap().len()
        }

        fn request(&self, index: usize) -> Request {
            self.0.requests.lock().unwrap()[index].clone()
        }

        /// 以後の取得を止める。返した Semaphore に枠を足すと進む。
        fn close(&self) -> Arc<Semaphore> {
            let gate = Arc::new(Semaphore::new(0));
            *self.0.gate.lock().unwrap() = gate.clone();
            gate
        }
    }

    impl Fetch for Origin {
        fn fetch(&self, request: Request) -> BoxFuture<'static, Response> {
            let make = {
                let mut replies = self.0.replies.lock().unwrap();
                match replies.len() {
                    1 => replies[0].clone(),
                    _ => replies.pop_front().unwrap(),
                }
            };
            self.0.requests.lock().unwrap().push(request.clone());
            let gate = self.0.gate.lock().unwrap().clone();
            Box::pin(async move {
                let _open = gate.acquire().await.unwrap();
                make(&request)
            })
        }
    }

    const OPEN: usize = 1000;

    fn request(method: &str, target: &str, fields: Fields) -> Request {
        let mut headers = Headers::default();
        if !fields.iter().any(|(name, _)| *name == "Host") {
            headers.push("Host", "example.com");
        }
        for (name, value) in fields {
            headers.push(*name, value.to_string());
        }
        Request {
            method: method.to_owned().into(),
            target: target.to_owned().into(),
            version: Version::Http11,
            headers,
            body: Bytes::new(),
            peer: Peer {
                ip: "127.0.0.1".parse().unwrap(),
                port: 1,
                https: false,
                connection: None,
            },
            upgrade: None,
        }
    }

    fn get(target: &str, fields: Fields) -> Request {
        request("GET", target, fields)
    }

    fn sized(max_size: u64, max_object_size: u64) -> Arc<ResponseCache> {
        let config = config::ResponseCache {
            max_size,
            max_object_size,
        };
        ResponseCache::new(&config, Arc::default())
    }

    fn new_cache() -> Arc<ResponseCache> {
        sized(1 << 20, 1 << 16)
    }

    async fn send(
        cache: &Arc<ResponseCache>,
        origin: &Origin,
        request: &Request,
        config: &config::Cache,
    ) -> Response {
        let target = crate::target::parse(&request.target).unwrap();
        cache
            .handle(
                request,
                &target,
                config,
                &Conditions::default(),
                &SRV,
                || origin.clone(),
            )
            .await
    }

    async fn fetch(cache: &Arc<ResponseCache>, origin: &Origin) -> Response {
        send(cache, origin, &get("/a", &[]), &config::Cache::default()).await
    }

    fn start(
        cache: &Arc<ResponseCache>,
        origin: &Origin,
        request: Request,
        config: &config::Cache,
    ) -> JoinHandle<Response> {
        let (cache, origin, config) = (cache.clone(), origin.clone(), config.clone());
        tokio::spawn(async move { send(&cache, &origin, &request, &config).await })
    }

    /// 止まっている時計を進めずに、ほかのタスクを進める。
    async fn settle() {
        for _ in 0..50 {
            yield_now().await;
        }
    }

    fn body(response: &Response) -> &[u8] {
        match &response.body {
            Body::Bytes(bytes) => bytes,
            _ => panic!("not buffered"),
        }
    }

    fn status(response: &Response) -> &'static str {
        response.cache_status.unwrap()
    }

    fn stat(cache: &ResponseCache, name: &str) -> u64 {
        cache.snapshot()[name].as_u64().unwrap()
    }

    fn date(offset: i64) -> String {
        let seconds = (unix_time() as i64 + offset) as u64;
        httpdate::fmt_http_date(std::time::UNIX_EPOCH + Duration::from_secs(seconds))
    }

    fn seconds(value: u64) -> Duration {
        Duration::from_secs(value)
    }

    fn stale_config(revalidate: u64, error: u64) -> config::Cache {
        config::Cache {
            stale_while_revalidate: seconds(revalidate),
            stale_if_error: seconds(error),
            ..Default::default()
        }
    }

    /// 使用量と索引が、残っている entry とちょうど合う。
    fn assert_consistent(cache: &ResponseCache) {
        let state = cache.lock();
        let stored: Vec<_> = state.index.values().flat_map(|g| g.values()).collect();
        assert!(stored.iter().all(|entries| !entries.is_empty()));
        let stored: Vec<_> = stored.into_iter().flatten().collect();
        assert_eq!(stored.len(), state.order.len());
        for s in &stored {
            assert!(Arc::ptr_eq(&state.order[&s.order], &s.entry));
            assert_eq!(s.charged, s.entry.size());
        }
        assert_eq!(state.used, stored.iter().map(|s| s.charged).sum::<usize>());
        assert!(state.used <= state.max_size);
        assert!(state.fetching.is_empty() && state.flights.is_empty());
    }

    // --- 鮮度 --------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn freshness() {
        let long = config::Cache {
            max_ttl: seconds(1_000_000_000),
            ..Default::default()
        };
        let default_ttl = config::Cache {
            default_ttl: seconds(40),
            ..long.clone()
        };
        let capped = config::Cache {
            max_ttl: seconds(50),
            ..Default::default()
        };
        let (now, soon, later) = (date(0), date(30), date(500));
        let (recent, old, minute_ago) = (date(-1000), date(-10_000_000), date(-60));
        let cases: [(Fields, &config::Cache, u64); 11] = [
            (&[("Cache-Control", "s-maxage=10, max-age=100")], &long, 10),
            (
                &[("Cache-Control", "max-age=20"), ("Expires", &later)],
                &long,
                20,
            ),
            (&[("Cache-Control", "MAX-AGE=\"20\"")], &long, 20),
            (
                &[("Cache-Control", "ext=\"a, max-age=999\", max-age=20")],
                &long,
                20,
            ),
            (&[("Expires", &soon), ("Date", &now)], &long, 30),
            (&[("Last-Modified", &recent), ("Date", &now)], &long, 100),
            (&[("Last-Modified", &old)], &long, 86400),
            (&[], &default_ttl, 40),
            (&[("Cache-Control", "max-age=100000")], &capped, 50),
            (
                &[("Cache-Control", "max-age=100"), ("Age", "70")],
                &long,
                30,
            ),
            (
                &[("Cache-Control", "max-age=100"), ("Date", &minute_ago)],
                &long,
                40,
            ),
        ];
        for (fields, config, fresh_for) in cases {
            let cache = new_cache();
            let origin = Origin::new([reply(200, "body", fields)]);
            let request = get("/a", &[]);
            send(&cache, &origin, &request, config).await;
            // 実時刻の端数で境界が 1 秒ずれうる
            advance(seconds(fresh_for - 2)).await;
            let hit = send(&cache, &origin, &request, config).await;
            assert_eq!(status(&hit), "HIT", "{fields:?}");
            advance(seconds(3)).await;
            let expired = send(&cache, &origin, &request, config).await;
            assert_ne!(status(&expired), "HIT", "{fields:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_freshness_is_already_stale() {
        let config = config::Cache {
            default_ttl: seconds(100),
            ..stale_config(100, 0)
        };
        for (name, value) in [
            ("Cache-Control", "max-age=abc"),
            ("Cache-Control", "max-age=-1"),
            ("Cache-Control", "max-age"),
            ("Cache-Control", "max-age=10, max-age=20"),
            ("Cache-Control", "s-maxage=x, max-age=100"),
            ("Expires", "0"),
            ("Expires", "tomorrow"),
            ("Age", "10, 20"),
        ] {
            let cache = new_cache();
            let origin = Origin::new([reply(200, "", &[(name, value), ("ETag", "\"v\"")])]);
            send(&cache, &origin, &get("/a", &[]), &config).await;
            let second = send(&cache, &origin, &get("/a", &[]), &config).await;
            assert_eq!((status(&second), origin.calls()), ("EXPIRED", 2), "{value}");
        }
    }

    #[test]
    fn directives() {
        for (text, well_formed, expected) in [
            ("", true, None),
            (" , ,max-age = 5 ,", true, Some(5.0)),
            ("max-age=1, MAX-AGE=5", true, Some(5.0)),
            (
                "max-age=99999999999999999999999",
                true,
                Some(MAX_DELTA as f64),
            ),
            ("max-age=5, x=\"a\\\"b\"", true, Some(5.0)),
            ("max-age=5, x=\"a", false, Some(5.0)),
            ("max-age=5, x=\"a\\", false, Some(5.0)),
            ("max-age=5 private", false, None),
            ("max-age=5;private", true, None),
            ("=5", false, None),
            ("max-age=\"5\"x", false, None),
        ] {
            let parsed = Directives::parse(text.as_bytes());
            assert_eq!(parsed.well_formed, well_formed, "{text}");
            assert_eq!(parsed.seconds("max-age"), expected, "{text}");
        }
    }

    // --- 保存の条件 --------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn storage_by_response() {
        let modified = date(-1000);
        let big = "x".repeat((1 << 16) + 1);
        let fresh = ("Cache-Control", "max-age=60");
        let refused = [
            cc("no-store, max-age=60"),
            cc("private, max-age=60"),
            cc("private=\"x-user\", max-age=60"),
            cc("PRIVATE"),
            cc("max-age=60, x=\"unterminated"),
            cc("max-age=0"),
            cc("no-cache"),
            reply(200, "", &[]),
            reply(
                200,
                "",
                &[fresh, ("Pragma", ""), ("Cache-Control", "private")],
            ),
            reply(200, "", &[fresh, ("Set-Cookie", "s=1")]),
            reply(200, "", &[fresh, ("set-cookie", "")]),
            reply(200, "", &[fresh, ("Vary", "*")]),
            reply(200, "", &[fresh, ("Vary", "Cookie"), ("Vary", "*")]),
            reply(200, "", &[fresh, ("Vary", "a b")]),
            reply(200, "", &[fresh, ("Content-Encoding", "br")]),
            reply(200, "", &[fresh, ("Content-Range", "bytes 0-1/5")]),
            reply(200, &big, &[fresh]),
            reply(500, "", &[fresh]),
            reply(206, "", &[fresh]),
            reply(401, "", &[fresh]),
            reply(302, "", &[("Last-Modified", &modified)]),
            reply(404, "", &[("Last-Modified", "")]),
        ];
        for (i, origin) in refused.into_iter().enumerate() {
            let (cache, origin) = (new_cache(), Origin::new([origin]));
            fetch(&cache, &origin).await;
            fetch(&cache, &origin).await;
            assert_eq!((origin.calls(), stat(&cache, "entries")), (2, 0), "{i}");
        }
        for code in [203, 204, 301, 302, 307, 404, 410] {
            let (cache, origin) = (new_cache(), Origin::new([reply(code, "", &[fresh])]));
            fetch(&cache, &origin).await;
            assert_eq!(status(&fetch(&cache, &origin).await), "HIT", "{code}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn storage_by_request() {
        let config = config::Cache {
            default_ttl: seconds(60),
            ..Default::default()
        };
        let (auth, cookie) = (("Authorization", "Bearer a"), ("Cookie", "a=1"));
        for (field, value, stored) in [
            (auth, Some("max-age=60"), 0),
            (("authorization", ""), Some("max-age=60"), 0),
            (auth, Some("public, max-age=60"), 1),
            (auth, Some("s-maxage=60"), 1),
            (auth, Some("max-age=60, must-revalidate"), 0),
            (cookie, None, 0),
            (cookie, Some("max-age=60"), 1),
            (cookie, Some("max-age=0"), 0),
            (("Cache-Control", "no-store"), Some("max-age=60"), 0),
        ] {
            let mut fields = vec![("ETag", "\"v\"")];
            fields.extend(value.map(|v| ("Cache-Control", v)));
            let (cache, origin) = (new_cache(), Origin::new([reply(200, "", &fields)]));
            send(&cache, &origin, &get("/a", &[field]), &config).await;
            assert_eq!(stat(&cache, "entries"), stored, "{field:?} {value:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn credentials_do_not_use_or_replace_implicit_entries() {
        let implicit = config::Cache {
            default_ttl: seconds(60),
            ..Default::default()
        };
        let bypassing = config::Cache {
            bypass_cookies: vec!["sess".into()],
            ..implicit.clone()
        };
        for (field, config, max_age) in [
            (("Authorization", "x"), &implicit, None),
            (("Cookie", "u=1"), &implicit, None),
            (
                ("Cookie", "x=1; session_id=2"),
                &bypassing,
                Some("max-age=60"),
            ),
        ] {
            let fields: Vec<_> = max_age.map(|v| ("Cache-Control", v)).into_iter().collect();
            let replies = ["anon", "mine"].map(|body| reply(200, body, &fields));
            let (cache, origin) = (new_cache(), Origin::new(replies));
            send(&cache, &origin, &get("/a", &[]), config).await;
            let own = get("/a", &[field, ("If-None-Match", "\"q\"")]);
            let mine = send(&cache, &origin, &own, config).await;
            assert_eq!((body(&mine), status(&mine)), (&b"mine"[..], "BYPASS"));
            assert_eq!(origin.request(1).headers, own.headers);
            let anon = send(&cache, &origin, &get("/a", &[]), config).await;
            assert_eq!((body(&anon), status(&anon)), (&b"anon"[..], "HIT"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ambiguous_requests_bypass() {
        let mut with_body = get("/a", &[]);
        with_body.body = "payload".into();
        let mut no_host = get("/a", &[]);
        no_host.headers.remove("Host");
        for request in [
            with_body,
            no_host,
            get("/a", &[("Host", "a.com, b.com")]),
            get("/a", &[("Host", "a.com"), ("host", "b.com")]),
            get("/a", &[("Host", "a.com/x")]),
            get("/a", &[("Host", "a.com:")]),
            get("/a", &[("Host", "[::1")]),
            get("/a", &[("Range", "bytes=0-1")]),
            get("/x/../a", &[]),
            get("/x/%2e%2e/a", &[]),
            get("//a", &[]),
            get("/a#b", &[]),
            get("http://other/a", &[]),
        ] {
            let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
            for _ in 0..2 {
                let response = send(&cache, &origin, &request, &config::Cache::default()).await;
                assert_eq!(status(&response), "BYPASS", "{request:?}");
            }
            assert_eq!(stat(&cache, "entries"), 0);
        }
        for host in ["a.com:8080", "[::1]:8080", "[::1]", "a_b-c.d"] {
            assert!(is_plain_host(host.as_bytes()), "{host}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn streams_and_omitted_bodies_are_not_stored() {
        struct Empty;
        impl Source for Empty {
            fn next(&mut self) -> BoxFuture<'_, std::io::Result<Option<Bytes>>> {
                Box::pin(async { Ok(None) })
            }
        }
        let bodies: [fn() -> Body; 2] = [
            || Body::Stream {
                source: Box::new(Empty),
                length: None,
            },
            || Body::Omitted(Some(5)),
        ];
        for make in bodies {
            let plain = cc("max-age=60");
            let origin = Origin::new([Arc::new(move |request: &Request| Response {
                body: make(),
                ..plain(request)
            }) as Reply]);
            let cache = new_cache();
            let response = fetch(&cache, &origin).await;
            assert!(!matches!(response.body, Body::Bytes(_)));
            assert_eq!(stat(&cache, "entries"), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn key_components() {
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
        let config = config::Cache::default();
        let mut secure = get("/a", &[]);
        secure.peer.https = true;
        for request in [
            get("/a", &[]),
            get("/a", &[("Host", "other.com")]),
            secure,
            get("/b", &[]),
            get("/a?x=1", &[]),
            get("/a/", &[]),
        ] {
            let response = send(&cache, &origin, &request, &config).await;
            assert_eq!(status(&response), "MISS", "{request:?}");
        }
        let upper = get("/a", &[("Host", "EXAMPLE.com")]);
        assert_eq!(status(&send(&cache, &origin, &upper, &config).await), "HIT");
        let target = crate::target::parse(&Bytes::from_static(b"/a")).unwrap();
        let plain = Conditions::default();
        let other = cache.handle(&upper, &target, &config, &plain, &OTHER, || origin.clone());
        assert_eq!(status(&other.await), "MISS");
        let ignoring = config::Cache {
            include_query: false,
            ..config
        };
        let response = send(&cache, &origin, &get("/a?utm=1", &[]), &ignoring).await;
        assert_eq!(status(&response), "HIT");
    }

    #[tokio::test(start_paused = true)]
    async fn origin_request_is_sanitised() {
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
        let fields = [
            ("If-None-Match", "\"c\""),
            ("If-Match", "\"c\""),
            ("If-Range", "\"c\""),
            ("Accept-Encoding", "br"),
            ("X-Forwarded-Host", "evil.example"),
            ("x-forwarded-proto", "https"),
            ("X-Http-Method-Override", "DELETE"),
            ("User-Agent", "t"),
        ];
        let request = get("/a", &fields);
        send(&cache, &origin, &request, &config::Cache::default()).await;
        let expected = get("/a", &[("User-Agent", "t")]).headers;
        assert_eq!(origin.request(0).headers, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn head_client_directives_and_only_if_cached() {
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
        let config = config::Cache::default();
        let head = request("HEAD", "/a", &[]);
        let only = get("/a", &[("Cache-Control", "only-if-cached")]);
        assert_eq!(send(&cache, &origin, &only, &config).await.status, 504);
        assert_eq!(origin.calls(), 0);
        assert_eq!(status(&send(&cache, &origin, &head, &config).await), "MISS");
        assert_eq!((origin.calls(), stat(&cache, "entries")), (1, 0));
        fetch(&cache, &origin).await;
        let busting = get("/a", &[("Cache-Control", "no-cache, max-age=0")]);
        for request in [&head, &only, &busting] {
            let response = send(&cache, &origin, request, &config).await;
            assert_eq!((status(&response), body(&response)), ("HIT", &b"body"[..]));
        }
        assert_eq!(origin.calls(), 2);
        advance(seconds(61)).await;
        assert_eq!(send(&cache, &origin, &only, &config).await.status, 504);
    }

    #[tokio::test(start_paused = true)]
    async fn hits_drop_hop_by_hop_and_carry_age() {
        let fields = [
            ("Cache-Control", "max-age=60"),
            ("Connection", "X-Hop"),
            ("X-Hop", "1"),
            ("Keep-Alive", "5"),
            ("Age", "5"),
            ("X-Keep", "1"),
            ("x-keep", "2"),
        ];
        let (cache, origin) = (new_cache(), Origin::new([reply(200, "body", &fields)]));
        fetch(&cache, &origin).await;
        advance(seconds(7)).await;
        let hit = fetch(&cache, &origin).await;
        let names: Vec<_> = hit.headers.iter().map(|(name, _)| &name[..]).collect();
        let expected: [&[u8]; 5] = [
            b"Content-Type",
            b"Cache-Control",
            b"X-Keep",
            b"x-keep",
            b"Age",
        ];
        assert_eq!(names, expected);
        assert_eq!(hit.headers.get("age").unwrap(), "12");
        assert_eq!(&hit.headers.joined("x-keep")[..], b"1, 2");
    }

    // --- Vary --------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn vary() {
        let echo: Reply = Arc::new(|request| {
            let language = request.header("accept-language").into_owned();
            let response = Response::new(200).with_body(language);
            response
                .with("Cache-Control", "max-age=60")
                .with("Vary", "Accept-Language, accept-encoding")
        });
        let (cache, origin) = (new_cache(), Origin::new([echo]));
        let config = config::Cache::default();
        for (i, (language, encoding, expected)) in [
            ("ja", "gzip", "MISS"),
            ("en", "gzip", "MISS"),
            ("ja", "identity", "HIT"),
            (" en", "br", "HIT"),
        ]
        .into_iter()
        .enumerate()
        {
            let fields = [("Accept-Language", language), ("Accept-Encoding", encoding)];
            let response = send(&cache, &origin, &get("/a", &fields), &config).await;
            assert_eq!(status(&response), expected, "{i}");
            assert_eq!(body(&response), language.trim().as_bytes());
        }
        for i in 0..40 {
            let language = i.to_string();
            let request = get("/a", &[("Accept-Language", &language)]);
            send(&cache, &origin, &request, &config).await;
        }
        assert_eq!(stat(&cache, "entries"), MAX_VARIANTS as u64);
        assert_consistent(&cache);
    }

    // --- 再検証 ------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn revalidation_refreshes_the_entry() {
        let (old, modified) = (date(-30), date(-500));
        let first = [
            ("Cache-Control", "max-age=60"),
            ("Date", &old),
            ("ETag", "\"v1\""),
            ("Last-Modified", &modified),
            ("X-Multi", "old"),
        ];
        let update = [
            ("Cache-Control", "max-age=30"),
            ("X-Multi", "1"),
            ("X-Multi", "2"),
        ];
        let not_modified: Reply = reply(304, "", &update);
        let (cache, origin) = (
            new_cache(),
            Origin::new([reply(200, "body", &first), not_modified]),
        );
        let first = fetch(&cache, &origin).await;
        let http::Variants::Cached(variants) = &first.variants else {
            panic!("not stored");
        };
        let packed = variants.get(&"body".into(), Encoding::Gzip).await;
        advance(seconds(32)).await;
        let client = get("/a", &[("If-None-Match", "\"zz\"")]);
        let response = send(&cache, &origin, &client, &config::Cache::default()).await;
        assert_eq!((response.status, status(&response)), (200, "REVALIDATED"));
        assert_eq!(body(&response), b"body");
        assert_eq!(&response.headers.joined("x-multi")[..], b"1, 2");
        assert_eq!(response.headers.get("content-type").unwrap(), "text/plain");
        let sent = origin.request(1).headers;
        assert_eq!(&sent.joined("if-none-match")[..], b"\"v1\"");
        assert_eq!(&sent.joined("if-modified-since")[..], modified.as_bytes());
        // 古い Date を引き継いでいれば、もう期限切れになっている
        advance(seconds(29)).await;
        let hit = fetch(&cache, &origin).await;
        assert_eq!(status(&hit), "HIT");
        let http::Variants::Cached(shared) = &hit.variants else {
            panic!("no variants");
        };
        assert_eq!(shared.made[Encoding::Gzip as usize].get(), Some(&packed));
        assert_eq!(stat(&cache, "revalidations"), 1);
        assert_consistent(&cache);
    }

    #[tokio::test(start_paused = true)]
    async fn a_304_can_forbid_storage_or_name_another_representation() {
        let first = [("Cache-Control", "max-age=60"), ("ETag", "\"v1\"")];
        for field in [("Set-Cookie", "s=1"), ("Cache-Control", "private")] {
            let replies = [reply(200, "body", &first), reply(304, "", &[field])];
            let (cache, origin) = (new_cache(), Origin::new(replies));
            fetch(&cache, &origin).await;
            advance(seconds(61)).await;
            let response = fetch(&cache, &origin).await;
            assert_eq!(body(&response), b"body");
            assert_eq!(response.headers.get(field.0).unwrap(), field.1);
            assert_eq!(stat(&cache, "entries"), 0, "{field:?}");
        }
        let (cache, origin) = (
            new_cache(),
            Origin::new([
                reply(200, "body", &first),
                reply(304, "", &[("ETag", "\"v2\"")]),
                reply(200, "new", &[("ETag", "\"v2\"")]),
            ]),
        );
        fetch(&cache, &origin).await;
        advance(seconds(61)).await;
        assert_eq!(body(&fetch(&cache, &origin).await), b"new");
        assert!(!origin.request(2).headers.contains("If-None-Match"));
    }

    #[tokio::test(start_paused = true)]
    async fn no_cache_always_revalidates() {
        let reply = |body, etag| reply(200, body, &[("Cache-Control", "no-cache"), ("ETag", etag)]);
        let origin = Origin::new([reply("old", "\"1\""), reply("new", "\"2\"")]);
        let (cache, config) = (new_cache(), stale_config(100, 100));
        send(&cache, &origin, &get("/a", &[]), &config).await;
        let second = send(&cache, &origin, &get("/a", &[]), &config).await;
        assert_eq!((status(&second), body(&second)), ("EXPIRED", &b"new"[..]));
    }

    // --- 期限切れの利用 ----------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn stale_while_revalidate() {
        for (value, window) in [
            ("max-age=10", 100),
            ("max-age=10, stale-while-revalidate=100", 0),
        ] {
            let config = stale_config(window, 0);
            let replies = ["old", "new"].map(|b| reply(200, b, &[("Cache-Control", value)]));
            let (cache, origin) = (new_cache(), Origin::new(replies));
            send(&cache, &origin, &get("/a", &[]), &config).await;
            advance(seconds(11)).await;
            let gate = origin.close();
            for _ in 0..5 {
                let stale = send(&cache, &origin, &get("/a", &[]), &config).await;
                assert_eq!((status(&stale), body(&stale)), ("STALE", &b"old"[..]));
            }
            gate.add_permits(OPEN);
            settle().await;
            assert_eq!(origin.calls(), 2);
            let fresh = send(&cache, &origin, &get("/a", &[]), &config).await;
            assert_eq!((status(&fresh), body(&fresh)), ("HIT", &b"new"[..]));
            assert_consistent(&cache);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn background_refresh_uses_the_requesters_credentials_only_for_judging() {
        // Cookie つきの再検証で得た暗黙の鮮度の応答は、ほかの人に渡さない
        let config = config::Cache {
            default_ttl: seconds(10),
            ..stale_config(100, 0)
        };
        let echo: Reply = Arc::new(|request| {
            let who = request.header("cookie").into_owned();
            Response::new(200).with_body(who)
        });
        let explicit = reply(200, "shared", &[("Cache-Control", "max-age=10")]);
        let (cache, origin) = (new_cache(), Origin::new([explicit, echo]));
        send(&cache, &origin, &get("/a", &[]), &config).await;
        advance(seconds(11)).await;
        let alice = get("/a", &[("Cookie", "u=alice")]);
        let stale = send(&cache, &origin, &alice, &config).await;
        assert_eq!(body(&stale), b"shared");
        settle().await;
        assert_eq!(origin.calls(), 2);
        let anonymous = send(&cache, &origin, &get("/a", &[]), &config).await;
        assert_eq!(body(&anonymous), b"");
    }

    #[tokio::test(start_paused = true)]
    async fn stale_if_error() {
        for code in ERROR_STATUSES {
            let replies = [
                reply(200, "old", &[("Cache-Control", "max-age=10")]),
                reply(code, "", &[]),
            ];
            let (cache, origin) = (new_cache(), Origin::new(replies));
            let config = stale_config(0, 100);
            send(&cache, &origin, &get("/a", &[]), &config).await;
            advance(seconds(11)).await;
            for request in [
                get("/a", &[]),
                request("HEAD", "/a", &[]),
                get("/a", &[("Cache-Control", "no-store")]),
            ] {
                let response = send(&cache, &origin, &request, &config).await;
                assert_eq!((status(&response), body(&response)), ("STALE", &b"old"[..]));
            }
            advance(seconds(200)).await;
            let failed = send(&cache, &origin, &get("/a", &[]), &config).await;
            assert_eq!((failed.status, status(&failed)), (code, "EXPIRED"));
        }
        for value in [
            "max-age=10, must-revalidate",
            "max-age=10, proxy-revalidate",
            "s-maxage=10",
            "max-age=10, no-cache",
        ] {
            let fields = [("Cache-Control", value), ("ETag", "\"1\"")];
            let origin = Origin::new([reply(200, "", &fields), reply(503, "", &[])]);
            let (cache, config) = (new_cache(), stale_config(100, 100));
            send(&cache, &origin, &get("/a", &[]), &config).await;
            advance(seconds(11)).await;
            let response = send(&cache, &origin, &get("/a", &[]), &config).await;
            assert_eq!(response.status, 503, "{value}");
        }
    }

    // --- 取得の集約 --------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn concurrent_misses_share_one_fetch() {
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
        let gate = origin.close();
        let config = config::Cache::default();
        let start = || start(&cache, &origin, get("/a", &[]), &config);
        let tasks: Vec<_> = (0..50).map(|_| start()).collect();
        settle().await;
        assert_eq!(origin.calls(), 1);
        gate.add_permits(OPEN);
        for task in tasks {
            assert_eq!(body(&task.await.unwrap()), b"body");
        }
        assert_eq!((origin.calls(), stat(&cache, "coalesced")), (1, 49));
        assert_consistent(&cache);
    }

    #[tokio::test(start_paused = true)]
    async fn unstorable_responses_are_fetched_in_parallel() {
        let (cache, origin) = (new_cache(), Origin::new([cc("private")]));
        let config = config::Cache::default();
        let batch = |count: usize| -> Vec<_> {
            let one = |_| start(&cache, &origin, get("/a", &[]), &config);
            (0..count).map(one).collect()
        };
        let first = origin.close();
        let mut tasks = batch(20);
        settle().await;
        assert_eq!(origin.calls(), 1);
        let second = origin.close();
        first.add_permits(OPEN);
        settle().await;
        assert_eq!(origin.calls(), 20);
        // 以降はしばらく待ち合わせをしない
        tasks.extend(batch(5));
        settle().await;
        assert_eq!(origin.calls(), 25);
        second.add_permits(OPEN);
        for task in tasks {
            task.await.unwrap();
        }
        advance(HIT_FOR_PASS_TTL + seconds(1)).await;
        let third = origin.close();
        let tasks = batch(5);
        settle().await;
        assert_eq!(origin.calls(), 26);
        third.add_permits(OPEN);
        for task in tasks {
            task.await.unwrap();
        }
        assert_consistent(&cache);
    }

    #[tokio::test(start_paused = true)]
    async fn waiters_recheck_vary_and_credentials() {
        let personal: Reply = Arc::new(|request| {
            let who = [request.header("authorization"), request.header("x-user")].concat();
            let response = Response::new(200).with_body(who);
            response
                .with("Cache-Control", "max-age=60")
                .with("Vary", "X-User")
        });
        let (cache, origin) = (new_cache(), Origin::new([personal]));
        let gate = origin.close();
        let config = config::Cache::default();
        let users = ["0", "1", "2", "3", "4"].map(|user| ("X-User", user));
        let fields = users.into_iter().chain([("Authorization", "secret")]);
        let tasks: Vec<_> = fields
            .map(|f| (f.1, start(&cache, &origin, get("/a", &[f]), &config)))
            .collect();
        settle().await;
        assert_eq!(origin.calls(), 1);
        gate.add_permits(OPEN);
        for (who, task) in tasks {
            assert_eq!(body(&task.await.unwrap()), who.as_bytes());
        }
        assert_consistent(&cache);
    }

    #[tokio::test(start_paused = true)]
    async fn an_aborted_leader_is_replaced() {
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
        let gate = origin.close();
        let config = config::Cache::default();
        let start = || start(&cache, &origin, get("/a", &[]), &config);
        let mut tasks: VecDeque<_> = (0..10).map(|_| start()).collect();
        settle().await;
        tasks.pop_front().unwrap().abort();
        settle().await;
        assert_eq!(origin.calls(), 2);
        gate.add_permits(OPEN);
        let began = Instant::now();
        for task in tasks {
            assert_eq!(body(&task.await.unwrap()), b"body");
        }
        assert_eq!((origin.calls(), began.elapsed()), (2, Duration::ZERO));
        assert_consistent(&cache);
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_is_bounded() {
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
        let gate = origin.close();
        let config = config::Cache::default();
        let tasks = [(); 2].map(|_| start(&cache, &origin, get("/a", &[]), &config));
        settle().await;
        advance(WAIT - seconds(1)).await;
        settle().await;
        assert_eq!(origin.calls(), 1);
        advance(seconds(2)).await;
        settle().await;
        assert_eq!(origin.calls(), 2);
        gate.add_permits(OPEN);
        for task in tasks {
            task.await.unwrap();
        }
        assert_consistent(&cache);
    }

    #[tokio::test(start_paused = true)]
    async fn waiters_get_stale_when_the_leader_fails() {
        let replies = [
            reply(200, "old", &[("Cache-Control", "max-age=10")]),
            reply(503, "", &[]),
        ];
        let (cache, origin) = (new_cache(), Origin::new(replies));
        let config = stale_config(0, 100);
        send(&cache, &origin, &get("/a", &[]), &config).await;
        advance(seconds(11)).await;
        let gate = origin.close();
        let tasks = [(); 10].map(|_| start(&cache, &origin, get("/a", &[]), &config));
        settle().await;
        gate.add_permits(OPEN);
        for task in tasks {
            assert_eq!(body(&task.await.unwrap()), b"old");
        }
        assert_eq!(origin.calls(), 2);
        assert_consistent(&cache);
    }

    // --- 無効化と purge ----------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn unsafe_methods_invalidate_every_variant_of_the_path() {
        for (method, code, left) in [
            ("POST", 200, 1),
            ("PUT", 204, 1),
            ("DELETE", 303, 1),
            ("PATCH", 403, 3),
            ("POST", 502, 3),
            ("OPTIONS", 204, 3),
        ] {
            let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
            let config = config::Cache::default();
            for target in ["/a", "/a?q=1", "/b"] {
                send(&cache, &origin, &get(target, &[]), &config).await;
            }
            let answer = Origin::new([reply(code, "", &[])]);
            let response = send(&cache, &answer, &request(method, "/a", &[]), &config).await;
            assert_eq!(status(&response), "BYPASS");
            assert_eq!(stat(&cache, "entries"), left, "{method} {code}");
            assert_eq!(stat(&cache, "invalidations"), 3 - left);
            assert_consistent(&cache);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn inflight_fetches_are_not_stored_after_invalidation() {
        for action in ["post", "aborted post", "url", "prefix", "all"] {
            let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
            let config = config::Cache::default();
            let gate = origin.close();
            let task = start(&cache, &origin, get("/a", &[]), &config);
            settle().await;
            let text = Some("/a".to_owned());
            let purge = match action {
                "url" => Purge {
                    url: text,
                    ..Default::default()
                },
                "prefix" => Purge {
                    prefix: text,
                    ..Default::default()
                },
                _ => Purge {
                    all: true,
                    ..Default::default()
                },
            };
            let post = request("POST", "/a", &[]);
            match action {
                "post" => {
                    let other = Origin::new([cc("")]);
                    send(&cache, &other, &post, &config).await;
                }
                "aborted post" => {
                    let post = start(&cache, &origin, post, &config);
                    settle().await;
                    post.abort();
                    settle().await;
                }
                _ => assert_eq!(cache.purge(&purge), 0),
            }
            gate.add_permits(OPEN);
            assert_eq!(body(&task.await.unwrap()), b"body");
            assert_eq!(stat(&cache, "entries"), 0, "{action}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn purge_selects_entries() {
        for (url, prefix, removed) in [
            (None, None, 5),
            (Some("/a"), None, 2),
            (Some("/a?x=1"), None, 1),
            (Some("example.com/a"), None, 1),
            (Some("http://EXAMPLE.com/a"), None, 1),
            (None, Some("/a"), 4),
            (None, Some("other.com/"), 1),
            (None, Some("other.com"), 1),
            (Some("/nothing"), None, 0),
        ] {
            let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
            for (host, target) in [
                ("example.com", "/a"),
                ("other.com", "/a"),
                ("example.com", "/a?x=1"),
                ("example.com", "/ab"),
                ("example.com", "/b"),
            ] {
                let request = get(target, &[("Host", host)]);
                send(&cache, &origin, &request, &config::Cache::default()).await;
            }
            let purge = Purge {
                url: url.map(str::to_owned),
                prefix: prefix.map(str::to_owned),
                ..Default::default()
            };
            assert_eq!(cache.purge(&purge), removed, "{purge:?}");
            assert_eq!(stat(&cache, "entries"), 5 - removed as u64);
            assert_consistent(&cache);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn purges_by_tag_and_regex() {
        let tagged = |tags| reply(200, "x", &[("Cache-Control", "max-age=60"), tags]);
        let cases: [(Purge, usize); 5] = [
            (tag("post-1"), 2),
            (tag("post"), 0),
            (regex("^/b"), 1),
            (regex("x=1$"), 1),
            (regex("."), 3),
        ];
        for (purge, removed) in cases {
            let (cache, origin) = (
                new_cache(),
                Origin::new([
                    tagged(("Surrogate-Key", "post-1 all")),
                    tagged(("Cache-Tag", "post-1,news")),
                    tagged(("xkey", "post-2")),
                ]),
            );
            for target in ["/a", "/b", "/c?x=1"] {
                let response = send(
                    &cache,
                    &origin,
                    &get(target, &[]),
                    &config::Cache::default(),
                )
                .await;
                for name in ["surrogate-key", "cache-tag", "xkey"] {
                    assert!(!response.headers.contains(name), "{name}");
                }
            }
            assert_eq!(cache.entries(&Purge::default()).len(), 3);
            assert_eq!(cache.entries(&purge).len(), removed, "{purge:?}");
            assert_eq!(cache.purge(&purge), removed, "{purge:?}");
            assert_consistent(&cache);
        }
    }

    fn tag(name: &str) -> Purge {
        Purge {
            tag: Some(name.into()),
            ..Purge::default()
        }
    }

    fn regex(text: &str) -> Purge {
        Purge {
            regex: Some(crate::vars::Pattern::new(text, false).unwrap()),
            ..Purge::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_tag_purge_during_a_fetch_prevents_storing() {
        let fields = &[("Cache-Control", "max-age=60"), ("Surrogate-Key", "t")];
        let (cache, origin) = (new_cache(), Origin::new([reply(200, "x", fields)]));
        let gate = origin.close();
        let task = start(&cache, &origin, get("/a", &[]), &config::Cache::default());
        settle().await;
        cache.purge(&tag("t"));
        gate.add_permits(OPEN);
        assert_eq!(status(&task.await.unwrap()), "MISS");
        assert_eq!(stat(&cache, "entries"), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn soft_purge_keeps_a_stale_copy() {
        let config = stale_config(0, 600);
        let replies = [cc("max-age=60"), reply(503, "down", &[]), cc("max-age=60")];
        let (cache, origin) = (new_cache(), Origin::new(replies));
        let go = || async { send(&cache, &origin, &get("/a", &[]), &config).await };
        assert_eq!(status(&go().await), "MISS");
        let soft = Purge {
            all: true,
            soft: true,
            ..Purge::default()
        };
        assert_eq!((cache.purge(&soft), cache.purge(&soft)), (1, 0));
        let stale = go().await;
        assert_eq!((status(&stale), stale.status), ("STALE", 200));
        assert_eq!(origin.calls(), 2);
        assert_ne!(status(&go().await), "HIT");
        assert_eq!(status(&go().await), "HIT");
        assert_consistent(&cache);
    }

    #[tokio::test(start_paused = true)]
    async fn normalizes_the_query() {
        let config = config::Cache {
            ignore_query: vec!["utm_*".into(), "fbclid".into()],
            sort_query: true,
            ..Default::default()
        };
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
        for (target, expected) in [
            ("/a?b=2&a=1&utm_source=x", "MISS"),
            ("/a?a=1&b=2", "HIT"),
            ("/a?fbclid=1&b=2&a=1", "HIT"),
            ("/a?a=1&b=3", "MISS"),
            ("/a?a=1&b=2&utm=1", "MISS"),
        ] {
            let response = send(&cache, &origin, &get(target, &[]), &config).await;
            assert_eq!(status(&response), expected, "{target}");
        }
        assert_eq!(&origin.request(0).target[..], b"/a?a=1&b=2");
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_by_status() {
        let config = config::Cache {
            status_ttl: vec![(200, seconds(100)), (404, seconds(5)), (451, seconds(3))],
            ..Default::default()
        };
        for (code, fields, ttl) in [
            (200, &[][..], 100),
            (404, &[][..], 5),
            (451, &[][..], 3),
            (200, &[("Cache-Control", "max-age=7")][..], 7),
        ] {
            let (cache, origin) = (new_cache(), Origin::new([reply(code, "x", fields)]));
            let go = || async { status(&send(&cache, &origin, &get("/a", &[]), &config).await) };
            go().await;
            advance(seconds(ttl - 1)).await;
            assert_eq!(go().await, "HIT", "{code}");
            advance(seconds(2)).await;
            assert_ne!(go().await, "HIT", "{code}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn accel_expires_overrides_the_rest() {
        let config = config::Cache {
            default_ttl: seconds(100),
            ignore_cache_control: true,
            ..Default::default()
        };
        let soon = format!("@{}", unix_time() as u64 + 6);
        for (value, ttl) in [
            ("0", None),
            ("5", Some(5)),
            ("x", None),
            ("@1", None),
            (&soon, Some(5)),
        ] {
            let fields = &[("X-Accel-Expires", value), ("Cache-Control", "max-age=50")];
            let (cache, origin) = (new_cache(), Origin::new([reply(200, "x", fields)]));
            let go = || async { send(&cache, &origin, &get("/a", &[]), &config).await };
            assert!(!go().await.headers.contains("x-accel-expires"));
            advance(seconds(ttl.unwrap_or(1) - 1)).await;
            assert_eq!(status(&go().await) == "HIT", ttl.is_some(), "{value}");
            advance(seconds(2)).await;
            assert_ne!(status(&go().await), "HIT", "{value}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ignores_what_the_origin_says_about_freshness() {
        let config = config::Cache {
            ignore_cache_control: true,
            default_ttl: seconds(60),
            ..Default::default()
        };
        let (cache, origin) = (new_cache(), Origin::new([cc("no-cache, max-age=0")]));
        for expected in ["MISS", "HIT"] {
            let response = send(&cache, &origin, &get("/a", &[]), &config).await;
            assert_eq!(status(&response), expected);
        }
        // それでも、ほかの利用者に見せてはならないものは保存しない
        let private = reply(200, "x", &[("Cache-Control", "private")]);
        let (cache, origin) = (new_cache(), Origin::new([private]));
        for _ in 0..2 {
            let response = send(&cache, &origin, &get("/a", &[]), &config).await;
            assert_ne!(status(&response), "HIT");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cookies_can_be_kept_from_the_origin() {
        let config = config::Cache {
            strip_cookies: true,
            strip_set_cookie: true,
            default_ttl: seconds(60),
            ..Default::default()
        };
        let fields = &[("Set-Cookie", "sid=1")];
        let login = &[("Set-Cookie", "sid=2"), ("Cache-Control", "no-store")];
        let replies = [reply(200, "x", fields), reply(200, "x", login)];
        let (cache, origin) = (new_cache(), Origin::new(replies));
        for expected in ["MISS", "HIT"] {
            let request = get("/a", &[("Cookie", "who=alice")]);
            let response = send(&cache, &origin, &request, &config).await;
            assert_eq!(status(&response), expected);
            assert!(!response.headers.contains("set-cookie"));
        }
        assert!(!origin.request(0).headers.contains("cookie"));
        let response = send(&cache, &origin, &get("/login", &[]), &config).await;
        assert_eq!(response.headers.joined("set-cookie"), &b"sid=2"[..]);
    }

    #[tokio::test(start_paused = true)]
    async fn extra_key_and_bypass() {
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
        let request = get("/a", &[]);
        let target = crate::target::parse(&Bytes::from_static(b"/a")).unwrap();
        let config = config::Cache::default();
        for (key, bypass, expected) in [
            ("mobile", false, "MISS"),
            ("desktop", false, "MISS"),
            ("mobile", false, "HIT"),
            ("mobile", true, "BYPASS"),
        ] {
            let conditions = Conditions {
                key: vec![key.into()],
                bypass,
            };
            let origin = origin.clone();
            let handling = cache.handle(&request, &target, &config, &conditions, &SRV, || {
                origin.clone()
            });
            assert_eq!(status(&handling.await), expected, "{key}");
        }
    }

    // --- 上限 ------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn evicts_the_least_recently_used() {
        let large = "x".repeat(1000);
        let origin = Origin::new([reply(200, &large, &[("Cache-Control", "max-age=60")])]);
        let cache = sized(5000, 2000);
        let config = config::Cache::default();
        for target in ["/0", "/1", "/2", "/0", "/3"] {
            send(&cache, &origin, &get(target, &[]), &config).await;
        }
        assert_eq!(stat(&cache, "evictions"), 1);
        let kept = send(&cache, &origin, &get("/0", &[]), &config).await;
        assert_eq!(status(&kept), "HIT");
        assert_consistent(&cache);
        let names = COUNT_NAMES.into_iter().chain(["entries", "bytes"]);
        assert!(cache.snapshot().keys().eq(names));
        assert_eq!(cache.purge(&Purge::default()), 3);
        assert_eq!(stat(&cache, "bytes"), 0);
        assert_consistent(&cache);
    }

    #[tokio::test(start_paused = true)]
    async fn variants_are_made_once_and_charged_while_stored() {
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=60")]));
        let response = fetch(&cache, &origin).await;
        let http::Variants::Cached(variants) = response.variants else {
            panic!("not stored");
        };
        let before = stat(&cache, "bytes");
        let text = Bytes::from("body");
        let both = tokio::join!(
            variants.get(&text, Encoding::Gzip),
            variants.get(&text, Encoding::Gzip)
        );
        assert_eq!(both.0.as_ptr(), both.1.as_ptr());
        assert_eq!(stat(&cache, "bytes"), before + both.0.len() as u64);
        assert_consistent(&cache);
        cache.purge(&Purge::default());
        assert!(!variants.get(&text, Encoding::Zstd).await.is_empty());
        assert_eq!(stat(&cache, "bytes"), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn background_refreshes_and_hit_for_pass_are_bounded() {
        let (cache, origin) = (new_cache(), Origin::new([cc("max-age=10")]));
        let config = stale_config(100, 0);
        let paths: Vec<_> = (0..MAX_BACKGROUND_TASKS + 20)
            .map(|i| get(&format!("/{i}"), &[]))
            .collect();
        for request in &paths {
            send(&cache, &origin, request, &config).await;
        }
        advance(seconds(11)).await;
        let gate = origin.close();
        for request in &paths {
            assert_eq!(
                status(&send(&cache, &origin, request, &config).await),
                "STALE"
            );
        }
        settle().await;
        assert_eq!(origin.calls(), paths.len() + MAX_BACKGROUND_TASKS);
        gate.add_permits(OPEN);
        settle().await;
        assert_consistent(&cache);

        let private = Origin::new([cc("private")]);
        for i in 0..MAX_HIT_FOR_PASS + 20 {
            send(&cache, &private, &get(&format!("/p{i}"), &[]), &config).await;
        }
        assert_eq!(cache.lock().hit_for_pass.len(), MAX_HIT_FOR_PASS);
    }

    #[tokio::test(start_paused = true)]
    async fn refetching_returns_the_upstream_slot_first() {
        #[derive(Clone)]
        struct Gated(Arc<crate::gate::Gate>, Origin);
        impl Fetch for Gated {
            fn fetch(&self, request: Request) -> BoxFuture<'static, Response> {
                let (gate, origin) = (self.0.clone(), self.1.clone());
                Box::pin(async move {
                    let permit = gate.acquire(&request.peer).await;
                    assert!(permit.is_some());
                    let mut response = origin.fetch(request).await;
                    response.permit = permit.map(Box::new);
                    response
                })
            }
        }
        let origin = Origin::new([
            reply(200, "", &[("Cache-Control", "no-cache"), ("ETag", "1")]),
            reply(304, "", &[("ETag", "2")]),
            reply(200, "new", &[]),
        ]);
        // 1 接続あたり 1 枠
        let fetch = Gated(Arc::new(crate::gate::Gate::new(4)), origin);
        let mut request = get("/a", &[]);
        request.peer.connection = Some(1);
        let target = crate::target::parse(&Bytes::from_static(b"/a")).unwrap();
        let (cache, config) = (new_cache(), config::Cache::default());
        let plain = Conditions::default();
        for expected in [&b""[..], b"new"] {
            let response = cache.handle(&request, &target, &config, &plain, &SRV, || fetch.clone());
            assert_eq!(body(&response.await), expected);
        }
    }

    /// パスごとの版を本文にする origin。POST で版が上がる。
    #[derive(Clone)]
    struct Versioned(Arc<Vec<AtomicUsize>>);

    impl Fetch for Versioned {
        fn fetch(&self, request: Request) -> BoxFuture<'static, Response> {
            let versions = self.0.clone();
            Box::pin(async move {
                let path = std::str::from_utf8(&request.target[1..]).unwrap();
                let index: usize = path.parse().unwrap();
                if request.is("POST") {
                    versions[index].fetch_add(1, Relaxed);
                    yield_now().await;
                    return Response::new(204);
                }
                let version = versions[index].load(Relaxed);
                yield_now().await;
                let user = String::from_utf8(request.header("x-user").into_owned()).unwrap();
                let padding = "x".repeat(200 + index * 40);
                Response::new(200)
                    .with_body(format!("{version} {user} {padding}"))
                    .with("Cache-Control", "max-age=60")
                    .with("Vary", "X-User")
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_use_keeps_the_accounts() {
        const PATHS: usize = 12;
        let cache = sized(20_000, 5_000);
        let origin = Versioned(Arc::new((0..PATHS).map(|_| AtomicUsize::new(0)).collect()));
        let config = config::Cache::default();
        let tasks: Vec<_> = (0..16_usize)
            .map(|seed| {
                let (cache, origin, config) = (cache.clone(), origin.clone(), config.clone());
                tokio::spawn(async move {
                    let mut random = seed * 7919 + 1;
                    for _ in 0..1500 {
                        random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                        let pick = random >> 33;
                        let (path, action) = (pick % PATHS, pick / PATHS % 40);
                        let text = format!("/{path}");
                        let target = crate::target::parse(&Bytes::from(text.clone())).unwrap();
                        let user = (pick / 1000 % 3).to_string();
                        let call = |method| {
                            let request = request(method, &text, &[("X-User", &user)]);
                            let (cache, origin) = (cache.clone(), origin.clone());
                            let (target, config) = (target.clone(), config.clone());
                            async move {
                                cache
                                    .handle(
                                        &request,
                                        &target,
                                        &config,
                                        &Conditions::default(),
                                        &SRV,
                                        || origin.clone(),
                                    )
                                    .await
                            }
                        };
                        match action {
                            0 => {
                                cache.purge(&Purge {
                                    all: true,
                                    ..Default::default()
                                });
                            }
                            1 | 2 => {
                                cache.purge(&Purge {
                                    prefix: Some(text.clone()),
                                    ..Default::default()
                                });
                            }
                            3..6 => {
                                call("POST").await;
                            }
                            6..10 => {
                                // 途中で切断するクライアント
                                let mut call = Box::pin(call("GET"));
                                tokio::select! {
                                    biased;
                                    _ = &mut call => {}
                                    _ = yield_now() => {}
                                }
                            }
                            _ => {
                                let response = call("GET").await;
                                let Body::Bytes(bytes) = &response.body else {
                                    panic!("not buffered");
                                };
                                let text = std::str::from_utf8(bytes).unwrap();
                                assert_eq!(text.split(' ').nth(1), Some(&user[..]));
                                if let http::Variants::Cached(variants) = &response.variants {
                                    let encoding = match pick % 2 {
                                        0 => Encoding::Gzip,
                                        _ => Encoding::Zstd,
                                    };
                                    variants.get(bytes, encoding).await;
                                }
                            }
                        }
                    }
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        assert_consistent(&cache);
        for count in ["hits", "evictions", "invalidations", "coalesced"] {
            assert!(stat(&cache, count) > 0, "{count}");
        }
        cache.purge(&Purge {
            all: true,
            ..Default::default()
        });
        assert_eq!(stat(&cache, "bytes"), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_finished_post_is_visible_to_later_requests() {
        let cache = new_cache();
        let origin = Versioned(Arc::new(vec![AtomicUsize::new(0)]));
        let finished = Arc::new(AtomicUsize::new(0));
        let tasks: Vec<_> = (0..8)
            .map(|i| {
                let (cache, origin) = (cache.clone(), origin.clone());
                let finished = finished.clone();
                tokio::spawn(async move {
                    let target = crate::target::parse(&Bytes::from_static(b"/0")).unwrap();
                    let config = config::Cache::default();
                    let plain = Conditions::default();
                    for _ in 0..3000 {
                        if i == 0 {
                            // 書き手は 1 つなので、終わった POST の数がそのまま版になる
                            let post = request("POST", "/0", &[]);
                            let fetch = origin.clone();
                            cache
                                .handle(&post, &target, &config, &plain, &SRV, || fetch.clone())
                                .await;
                            finished.fetch_add(1, Relaxed);
                            continue;
                        }
                        let least = finished.load(Relaxed);
                        let fetch = origin.clone();
                        let request = get("/0", &[]);
                        let response =
                            cache
                                .handle(&request, &target, &config, &plain, &SRV, || fetch.clone());
                        let response = response.await;
                        let text = std::str::from_utf8(body(&response)).unwrap();
                        let version: usize = text.split(' ').next().unwrap().parse().unwrap();
                        assert!(version >= least, "{version} < {least}");
                    }
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        assert_consistent(&cache);
    }
}
