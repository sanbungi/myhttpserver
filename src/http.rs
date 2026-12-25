//! プロトコルに依存しないリクエストと応答。

use std::borrow::Cow;
use std::cell::RefCell;
use std::fs::File;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::os::fd::BorrowedFd;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;

use crate::file_cache::{Entry, SEALED_SIZE};
use crate::gate::Permit;
use crate::upstream::Tunnel;

pub const HTML: &str = "text/html; charset=utf-8";
pub const TEXT: &str = "text/plain; charset=utf-8";
pub const MAX_HEADER_COUNT: usize = 255;

/// RFC 9110 §7.6.1 の、次の接続へ転送してはならないヘッダー。
pub const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

// --- ヘッダー --------------------------------------------------------------

/// 届いた順のヘッダー。名前は大文字小文字を区別せずに探す。
#[derive(Clone, Default, Debug)]
pub struct Headers {
    fields: Vec<(Bytes, Bytes)>,
    /// 足したことのある名前の印。1 リクエストの間に 40 回ほど探すが、ほとんどは無い名前なので、
    /// 印が無ければ全体を見ずに済ませる
    marks: u64,
}

impl PartialEq for Headers {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields
    }
}

/// 大文字小文字だけが違う名前には、同じ印を返す。係数は、よくある名前が重ならないもの。
#[inline]
fn mark(name: &[u8]) -> u64 {
    let (Some(first), Some(last)) = (name.first(), name.last()) else {
        return 1;
    };
    let hash = usize::from(first | 0x20) + usize::from(last | 0x20) * 35 + name.len() * 38;
    1 << (hash & 63)
}

/// Connection に列挙できる数。1 つごとに全ヘッダーと照合する
pub const MAX_CONNECTION_OPTIONS: usize = 32;

impl Headers {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            fields: Vec::with_capacity(capacity),
            marks: 0,
        }
    }

    /// 後から extra 個を足せる複製。
    pub fn copied(&self, extra: usize) -> Self {
        let mut fields = Vec::with_capacity(self.fields.len() + extra);
        fields.extend_from_slice(&self.fields);
        Self {
            fields,
            marks: self.marks,
        }
    }

    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// false なら、その名前のヘッダーは無い。
    #[inline]
    fn may_have(&self, name: &[u8]) -> bool {
        self.marks & mark(name) != 0
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Bytes, &Bytes)> {
        self.fields.iter().map(|(name, value)| (name, value))
    }

    #[inline]
    pub fn all(&self, name: &str) -> impl Iterator<Item = &Bytes> {
        let fields = match self.may_have(name.as_bytes()) {
            true => &self.fields[..],
            false => &[],
        };
        let matches = move |f: &&(Bytes, Bytes)| f.0.eq_ignore_ascii_case(name.as_bytes());
        fields.iter().filter(matches).map(|f| &f.1)
    }

    #[inline]
    pub fn get(&self, name: &str) -> Option<&Bytes> {
        self.all(name).next()
    }

    #[inline]
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// 同名ヘッダーを結合した値。無ければ空。Cookie は "; "、ほかは ", " でつなぐ。
    #[inline]
    pub fn joined(&self, name: &str) -> Cow<'_, [u8]> {
        if !self.may_have(name.as_bytes()) {
            return Cow::Borrowed(b"");
        }
        self.join(name)
    }

    fn join(&self, name: &str) -> Cow<'_, [u8]> {
        let mut values = self.all(name);
        let Some(first) = values.next() else {
            return Cow::Borrowed(b"");
        };
        let separator = if name.eq_ignore_ascii_case("cookie") {
            b"; "
        } else {
            b", "
        };
        values.fold(Cow::Borrowed(&first[..]), |joined, value| {
            Cow::Owned([&joined[..], separator, value].concat())
        })
    }

    /// カンマ区切りのリストに token があるか。
    pub fn lists(&self, name: &str, token: &str) -> bool {
        self.all(name).any(|value| {
            value
                .split(|&b| b == b',')
                .any(|item| item.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
        })
    }

    pub fn push(&mut self, name: impl IntoBytes, value: impl IntoBytes) {
        self.push_clean(name.into_bytes(), value.into_clean());
    }

    /// value に改行や NUL が無いと分かっているときの push。
    pub fn push_clean(&mut self, name: Bytes, value: Bytes) {
        self.marks |= mark(&name);
        self.fields.push((name, value));
    }

    /// 同名のものをすべて置き換える。
    pub fn set(&mut self, name: impl IntoBytes, value: impl IntoBytes) {
        let name = name.into_bytes();
        if self.may_have(&name) {
            self.fields.retain(|(n, _)| !n.eq_ignore_ascii_case(&name));
        }
        self.push(name, value);
    }

    #[inline]
    pub fn remove(&mut self, name: &str) {
        if self.may_have(name.as_bytes()) {
            self.fields
                .retain(|(n, _)| !n.eq_ignore_ascii_case(name.as_bytes()));
        }
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&[u8], &[u8]) -> bool) {
        self.fields.retain(|(name, value)| keep(name, value));
    }

    /// Connection の列挙が、照合に手間がかかるほど多いか。
    pub fn has_too_many_options(&self) -> bool {
        let options = self
            .all("connection")
            .map(|v| memchr::memchr_iter(b',', v).count() + 1);
        options.sum::<usize>() > MAX_CONNECTION_OPTIONS
    }

    /// RFC 9110 §7.6.1: Connection に挙がったものと、固定の hop-by-hop ヘッダーを除く。
    pub fn strip_hop_by_hop(&mut self) {
        let listed = self.joined("connection").to_ascii_lowercase();
        for option in listed.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
            if self.may_have(option) {
                self.fields
                    .retain(|(name, _)| !name.eq_ignore_ascii_case(option));
            }
        }
        for name in HOP_BY_HOP {
            self.remove(name);
        }
    }
}

/// ヘッダーの名前の集まり。大文字小文字を区別しない。
pub struct NameSet {
    names: Vec<Bytes>,
    marks: u64,
}

impl NameSet {
    pub fn new<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let names: Vec<_> = names
            .into_iter()
            .map(|name| Bytes::copy_from_slice(name.as_bytes()))
            .collect();
        let marks = names.iter().fold(0, |marks, name| marks | mark(name));
        Self { names, marks }
    }

    #[inline]
    pub fn contains(&self, name: &[u8]) -> bool {
        self.marks & mark(name) != 0 && self.names.iter().any(|n| n.eq_ignore_ascii_case(name))
    }
}

/// 値に改行が混じると応答が分割される。
fn clean(value: Bytes) -> Bytes {
    let unsafe_byte = |b: u8| (b == b'\r') | (b == b'\n') | (b == 0);
    if !any_byte(&value, unsafe_byte) {
        return value;
    }
    value.iter().copied().filter(|&b| !unsafe_byte(b)).collect()
}

/// 条件に合うバイトがあるか。見つけても止まらない代わりに、SIMD 命令になる。
///
/// ほとんどの場合に最後まで調べる検査に使う。test には、分岐しない式を渡すこと。
#[inline]
pub fn any_byte(text: &[u8], test: impl Fn(u8) -> bool) -> bool {
    const LANES: usize = 16;
    let any = |part: &[u8]| part.iter().fold(false, |found, &b| found | test(b));
    let Some(tail) = text.last_chunk::<LANES>() else {
        return any(text);
    };
    // 端数は、直前の 16 バイトと重ねて調べる
    let (chunks, _) = text.as_chunks::<LANES>();
    any(tail) | chunks.iter().fold(false, |found, chunk| found | any(chunk))
}

/// 静的な文字列は複製せずに持つ。
pub trait IntoBytes {
    fn into_bytes(self) -> Bytes;

    /// 改行と NUL を除いた値。
    fn into_clean(self) -> Bytes
    where
        Self: Sized,
    {
        clean(self.into_bytes())
    }
}

impl IntoBytes for Bytes {
    fn into_bytes(self) -> Bytes {
        self
    }
}

impl IntoBytes for &'static str {
    fn into_bytes(self) -> Bytes {
        Bytes::from_static(self.as_bytes())
    }

    /// コードに書いた値は調べない。
    fn into_clean(self) -> Bytes {
        debug_assert_eq!(clean(self.into_bytes()), self);
        self.into_bytes()
    }
}

impl IntoBytes for String {
    fn into_bytes(self) -> Bytes {
        self.into()
    }
}

impl IntoBytes for Vec<u8> {
    fn into_bytes(self) -> Bytes {
        self.into()
    }
}

/// proxy や FastCGI の先に送ってよい名前。CGI / WSGI は "X_Real_IP" を、PHP は "X.Real.IP" も
/// "X-Real-IP" と区別しないので、上書きやキャッシュの除外をすり抜ける。
pub fn is_plain_name(name: &[u8]) -> bool {
    static PLAIN: [bool; 256] = byte_table(b"-");
    !name.is_empty() && name.iter().all(|&b| PLAIN[usize::from(b)])
}

/// 1 バイトごとの判定を、分岐の無い表引きにする。
pub const fn byte_table(allowed: &[u8]) -> [bool; 256] {
    let mut table = [false; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = (i as u8).is_ascii_alphanumeric();
        i += 1;
    }
    i = 0;
    while i < allowed.len() {
        table[allowed[i] as usize] = true;
        i += 1;
    }
    table
}

/// ヘッダーの名前に使える文字。
pub static TOKEN: [bool; 256] = byte_table(b"!#$%&'*+-.^_`|~");

pub fn is_token(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| TOKEN[usize::from(b)])
}

/// ヘッダーの値に使えない文字。HTAB だけは許す。
#[inline]
pub fn is_control(byte: u8) -> bool {
    (byte < 0x20) & (byte != b'\t') | (byte == 0x7f)
}

/// Content-Length の値。空や符号つき、18 桁を超えるものは None。
pub fn parse_length(value: &[u8]) -> Option<u64> {
    let valid = (1..=18).contains(&value.len()) && value.iter().all(u8::is_ascii_digit);
    valid.then(|| value.iter().fold(0, |n, b| n * 10 + u64::from(b - b'0')))
}

// --- リクエスト ------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    Http10,
    Http11,
    /// HTTP/1.x のうち対応していないもの。数字はマイナー番号
    Http1Other(u8),
    Http2,
    Http3,
}

impl Version {
    pub fn name(self) -> Cow<'static, str> {
        Cow::Borrowed(match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
            Self::Http3 => "HTTP/3",
            Self::Http1Other(minor) => return Cow::Owned(format!("HTTP/1.{minor}")),
        })
    }
}

/// 接続の相手。
#[derive(Clone, Copy, Debug)]
pub struct Peer {
    /// IPv4-mapped IPv6 は IPv4 に直してある
    pub ip: IpAddr,
    pub port: u16,
    pub https: bool,
    /// HTTP/2・HTTP/3 で、同じ接続のリクエストを見分ける番号
    pub connection: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Request {
    pub method: Bytes,
    /// 届いたままの request-target。非 ASCII のバイトは percent-encode 済み
    pub target: Bytes,
    pub version: Version,
    pub headers: Headers,
    pub body: Bytes,
    pub peer: Peer,
    /// クライアントが切り替えを求めたプロトコル。HTTP/1.1 だけ
    pub upgrade: Option<Bytes>,
}

impl Request {
    pub fn is(&self, method: &str) -> bool {
        self.method == method.as_bytes()
    }

    /// 同名ヘッダーを結合した値。無ければ空。
    pub fn header(&self, name: &str) -> Cow<'_, [u8]> {
        self.headers.joined(name)
    }

    pub fn scheme(&self) -> &'static str {
        if self.peer.https { "https" } else { "http" }
    }

    /// ログに載せるための target。制御文字を無害にする。
    pub fn shown_target(&self) -> impl std::fmt::Display {
        self.target.escape_ascii()
    }
}

// --- 応答 ------------------------------------------------------------------

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 逐次届く本文。途中で捨てると、取得元の処理も打ち切る。
pub trait Source: Send {
    /// 届いた順の本文。終端は None。空の Bytes は返さない。
    ///
    /// 返した future は、完了するか source ごと捨てるまで使い続けること。
    fn next(&mut self) -> BoxFuture<'_, io::Result<Option<Bytes>>>;
}

pub enum Body {
    Bytes(Bytes),
    File {
        file: File,
        offset: u64,
        length: u64,
    },
    Stream {
        source: Box<dyn Source>,
        /// 分かっている場合の全長。届いた量と違えば接続ごと失敗させる
        length: Option<u64>,
    },
    /// 本文を取得していない HEAD への応答。GET なら送る長さ
    Omitted(Option<u64>),
    /// 101 の後の接続。HTTP/1.1 のリクエストにだけ返す
    Tunnel(Box<Tunnel>),
}

impl Body {
    /// Content-Length にする値。分からなければ None。
    pub fn length(&self) -> Option<u64> {
        match self {
            Self::Bytes(bytes) => Some(bytes.len() as u64),
            Self::File { length, .. } => Some(*length),
            Self::Stream { length, .. } | Self::Omitted(length) => *length,
            Self::Tunnel(_) => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Bytes(bytes) if bytes.is_empty())
    }
}

/// 使い回せる圧縮版の置き場所。
#[derive(Clone)]
pub enum Variants {
    /// 毎回圧縮する
    None,
    File(Arc<Entry>),
    Cached(Arc<crate::response_cache::Variants>),
}

impl Variants {
    /// 送る本文が、写さずに送れるファイルの中にあるなら、その場所。
    pub fn locate(&self, body: &Bytes) -> Option<(BorrowedFd<'_>, u64)> {
        let Self::File(entry) = self else {
            return None;
        };
        let sealed = entry.sealed.as_ref()?;
        sealed
            .locate(body)
            .filter(|_| body.len() as u64 >= SEALED_SIZE)
    }
}

pub struct Response {
    pub status: u16,
    /// Content-Length・Date・Connection は送信時に付ける
    pub headers: Headers,
    pub body: Body,
    pub compressible: bool,
    pub variants: Variants,
    /// X-Cache の値
    pub cache_status: Option<&'static str>,
    /// 送り終えるまで持つ upstream の枠
    pub permit: Option<Box<Permit>>,
    /// upstream やアプリケーションが返したもの。このサーバーが作ったエラーではない
    pub relayed: bool,
}

impl Response {
    pub fn new(status: u16) -> Self {
        Self::typed(status, HTML)
    }

    pub fn typed(status: u16, content_type: impl IntoBytes) -> Self {
        let mut headers = Headers::with_capacity(12);
        headers.push("Content-Type", content_type);
        Self {
            status,
            headers,
            body: Body::Bytes(Bytes::new()),
            compressible: true,
            variants: Variants::None,
            cache_status: None,
            permit: None,
            relayed: false,
        }
    }

    pub fn with(mut self, name: impl IntoBytes, value: impl IntoBytes) -> Self {
        self.headers.push(name, value);
        self
    }

    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Body::Bytes(body.into());
        self
    }

    /// 本文を送らない状態コード。
    pub fn is_bodyless(&self) -> bool {
        self.status < 200 || matches!(self.status, 204 | 304)
    }
}

pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        306 => "(Unused)",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        // 表に無い 499 や 520 なども upstream が使う
        _ => match status / 100 {
            2 => "Success",
            3 => "Redirection",
            4 => "Client Error",
            _ => "Server Error",
        },
    }
}

// --- 日時 ------------------------------------------------------------------

pub fn unix_time() -> f64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0.0, |d| d.as_secs_f64())
}

/// 秒単位の現在時刻。タイマー割り込みごとの時刻を読むので、数ミリ秒遅れるが速い。
pub fn unix_seconds() -> i64 {
    coarse_clock(libc::CLOCK_REALTIME_COARSE).0
}

/// (秒, ナノ秒)。clock は CLOCK_*_COARSE のどれか。
pub fn coarse_clock(clock: libc::clockid_t) -> (i64, i64) {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: now に書くだけ。Linux 2.6.32 以降では失敗しない
    unsafe { libc::clock_gettime(clock, &raw mut now) };
    (now.tv_sec, now.tv_nsec)
}

pub fn parse_date(value: &[u8]) -> Option<i64> {
    if value.is_empty() {
        return None;
    }
    let date = httpdate::parse_http_date(std::str::from_utf8(value).ok()?.trim()).ok()?;
    match date.duration_since(UNIX_EPOCH) {
        Ok(since) => Some(since.as_secs() as i64),
        Err(before) => Some(-(before.duration().as_secs() as i64)),
    }
}

/// 今の時刻の HTTP-date を渡す。同じ秒の間は使い回す。
pub fn with_date<T>(work: impl FnOnce(&Bytes) -> T) -> T {
    thread_local! {
        static NOW: RefCell<(i64, Bytes)> = const { RefCell::new((-1, Bytes::new())) };
    }
    let second = unix_seconds();
    NOW.with_borrow_mut(|(cached, text)| {
        if *cached != second {
            *cached = second;
            let now = UNIX_EPOCH + Duration::from_secs(second.max(0) as u64);
            *text = httpdate::fmt_http_date(now).into();
        }
        work(text)
    })
}

/// 10 進数で書き足す。書式の機能を通すより速い。
pub fn push_number(out: &mut Vec<u8>, mut number: u64) {
    let mut digits = [0; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[start..]);
}

// --- ETag ------------------------------------------------------------------

/// 引用符と W/ を外した中身と、弱い ETag かどうか。
pub fn etag_opaque(tag: &[u8]) -> (&[u8], bool) {
    let mut raw = tag.trim_ascii();
    let weak = raw.len() >= 2 && raw[..2].eq_ignore_ascii_case(b"W/");
    if weak {
        raw = raw[2..].trim_ascii_start();
    }
    if raw.len() >= 2 && raw.starts_with(b"\"") && raw.ends_with(b"\"") {
        raw = &raw[1..raw.len() - 1];
    }
    (raw, weak)
}

pub fn weak_etag_equal(a: &[u8], b: &[u8]) -> bool {
    etag_opaque(a).0 == etag_opaque(b).0
}

pub fn strong_etag_equal(a: &[u8], b: &[u8]) -> bool {
    let (a, b) = (etag_opaque(a), etag_opaque(b));
    !a.1 && !b.1 && a.0 == b.0
}

/// "*" は呼び出し側で扱う。
pub fn any_etag_matches(list: &[u8], etag: &[u8], strong: bool) -> bool {
    let equal = if strong {
        strong_etag_equal
    } else {
        weak_etag_equal
    };
    !list.is_empty() && list.split(|&b| b == b',').any(|tag| equal(tag, etag))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_ignore_case_and_drop_line_breaks() {
        let mut headers = Headers::default();
        headers.push("A", "1");
        headers.push("a", "2\r\nX: 3".to_owned());
        headers.push("Cookie", "x=1");
        headers.push("cookie", "y=2");
        assert_eq!(&headers.joined("a")[..], b"1, 2X: 3");
        assert_eq!(&headers.joined("COOKIE")[..], b"x=1; y=2");
        headers.set("A", "4");
        assert_eq!(headers.all("a").count(), 1);
        headers.remove("a");
        assert!(!headers.contains("A") && headers.contains("Cookie"));
    }

    #[test]
    fn scans_every_byte() {
        for length in 0..70 {
            let mut text = vec![b'a'; length];
            assert!(!any_byte(&text, is_control));
            for i in 0..length {
                text[i] = b'\n';
                assert!(any_byte(&text, is_control), "{i} of {length}");
                text[i] = b'\t';
                assert!(!any_byte(&text, is_control), "{i} of {length}");
            }
        }
        for byte in 0..=255u8 {
            let expected = byte < 32 && byte != 9 || byte == 127;
            assert_eq!(is_control(byte), expected, "{byte}");
        }
    }

    #[test]
    fn numbers() {
        for number in [0, 7, 10, 12345, u64::MAX] {
            let mut out = Vec::new();
            push_number(&mut out, number);
            assert_eq!(out, number.to_string().as_bytes());
        }
    }

    #[test]
    fn hop_by_hop_includes_listed_names() {
        let mut headers = Headers::default();
        for (name, value) in [
            ("Connection", "X-Secret, close"),
            ("TE", "x"),
            ("X-secret", "1"),
            ("B", "2"),
        ] {
            headers.push(name, value);
        }
        headers.strip_hop_by_hop();
        assert_eq!(headers.iter().count(), 1);
    }

    #[test]
    fn etags() {
        assert!(weak_etag_equal(b"W/\"a\"", b"\"a\""));
        assert!(!strong_etag_equal(b"W/\"a\"", b"\"a\""));
        assert!(any_etag_matches(b"\"x\", a", b"\"a\"", true));
        assert_eq!(parse_length(b"+1"), None);
        assert_eq!(parse_length(b"012"), Some(12));
    }
}
