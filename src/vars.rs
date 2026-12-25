//! 設定に書く `$変数` の展開と、正規表現。

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use regex::bytes::{Regex, RegexBuilder};

use crate::auth::user_name;
use crate::config::Server;
use crate::http::Request;
use crate::target::{Target, encode, encode_unsafe, strip_authority};

/// 正規表現。復号したパスは UTF-8 とは限らないので、バイト列と照合する。
#[derive(Clone)]
pub struct Pattern {
    source: String,
    ignore_case: bool,
    engine: Engine,
}

#[derive(Clone)]
enum Engine {
    /// 手間は入力の長さに比例する
    Linear(Regex),
    /// 先読みや後方参照を使うもの。やり直しの回数に上限がある
    Backtracking(Arc<fancy_regex::Regex>),
}

/// 上限まで試しても、一致するかどうかが決まらなかった。
#[derive(Debug, PartialEq)]
pub struct TooComplex;

const MAX_BACKTRACKS: usize = 200_000;

/// 一致した範囲。0 番目は全体。
type Groups = Vec<Option<Range<usize>>>;

/// 1 バイトを 1 文字にする。文字列しか扱えない照合器に、バイト列のまま渡すため。
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// PCRE と書き方が同じで意味の違うところを、PCRE の意味に直す。
///
/// nginx で拒否に使っていた式が、当たらなくなるのを防ぐ。
fn from_pcre(pattern: &str) -> Result<String, String> {
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut chars = pattern.chars().peekable();
    // (?m) の "$" は、行ごとの末尾に当たる
    let multiline = pattern.match_indices("(?").any(|(i, _)| {
        let flags = pattern[i + 2..].split(|c: char| !c.is_ascii_alphabetic());
        flags
            .into_iter()
            .next()
            .is_some_and(|flags| flags.contains('m'))
    });
    let mut in_class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                // "\<" は単語の境界ではなく、ただの "<"
                Some(c @ ('<' | '>')) => out.push(c),
                Some('h') if in_class => out.push_str(" \\t"),
                Some('h') => out.push_str("[ \\t]"),
                Some(c) => out.extend(['\\', c]),
                None => out.push('\\'),
            },
            '[' if !in_class => {
                in_class = true;
                out.push('[');
                if chars.next_if_eq(&'^').is_some() {
                    out.push('^');
                }
                // 先頭の "]" は文字
                if chars.next_if_eq(&']').is_some() {
                    out.push_str("\\]");
                }
            }
            '[' if chars.peek() == Some(&':') => {
                out.push('[');
                for c in chars.by_ref() {
                    out.push(c);
                    if c == ']' {
                        break;
                    }
                }
            }
            // 入れ子の集合や "&&" は、PCRE には無い
            '[' | '&' | '~' if in_class => out.extend(['\\', c]),
            '-' if in_class && chars.peek() == Some(&'-') => {
                return Err("invalid regular expression: \"--\" in a character class".into());
            }
            ']' => {
                in_class = false;
                out.push(']');
            }
            // 末尾の改行の前にも当たる
            '$' if !in_class && !multiline => out.push_str("(?:\\n?\\z)"),
            c => out.push(c),
        }
    }
    Ok(out)
}

impl Pattern {
    pub fn new(source: &str, ignore_case: bool) -> Result<Self, String> {
        let pattern = &from_pcre(source)?;
        let linear = RegexBuilder::new(pattern)
            .case_insensitive(ignore_case)
            .unicode(false)
            .build();
        let engine = match linear {
            Ok(regex) => Engine::Linear(regex),
            Err(e) => {
                let mut builder = fancy_regex::RegexBuilder::new(&latin1(pattern.as_bytes()));
                builder
                    .case_insensitive(ignore_case)
                    .backtrack_limit(MAX_BACKTRACKS);
                match builder.build() {
                    Ok(regex) => Engine::Backtracking(Arc::new(regex)),
                    Err(_) => {
                        let text = e.to_string();
                        let reason = text.lines().last().unwrap_or_default();
                        let reason = reason.trim_start_matches("error: ");
                        return Err(format!("invalid regular expression: {reason}"));
                    }
                }
            }
        };
        Ok(Self {
            source: source.to_owned(),
            ignore_case,
            engine,
        })
    }

    pub fn is_match(&self, text: &[u8]) -> Result<bool, TooComplex> {
        match &self.engine {
            Engine::Linear(regex) => Ok(regex.is_match(text)),
            Engine::Backtracking(regex) => regex.is_match(&latin1(text)).map_err(|_| TooComplex),
        }
    }

    pub fn captures(&self, text: &[u8]) -> Result<Option<Groups>, TooComplex> {
        match &self.engine {
            Engine::Linear(regex) => Ok(regex
                .captures(text)
                .map(|found| found.iter().map(|m| m.map(|m| m.range())).collect())),
            Engine::Backtracking(regex) => {
                let text = latin1(text);
                let found = regex.captures(&text).map_err(|_| TooComplex)?;
                // 文字の番号が、元のバイトの位置になる
                let index = |at: usize| text[..at].chars().count();
                let range = |m: fancy_regex::Match| index(m.start())..index(m.end());
                Ok(found.map(|found| found.iter().map(|m| m.map(range)).collect()))
            }
        }
    }

    /// グループの名前。名前の無いものは None。
    pub fn names(&self) -> Vec<Option<&str>> {
        match &self.engine {
            Engine::Linear(regex) => regex.capture_names().collect(),
            Engine::Backtracking(regex) => regex.capture_names().collect(),
        }
    }
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        (&self.source, self.ignore_case) == (&other.source, other.ignore_case)
    }
}

impl fmt::Debug for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "/{}/", self.source)
    }
}

/// リクエストの処理中に決まる変数。
#[derive(Clone, Default, Debug)]
pub struct Variables {
    named: Vec<Named>,
    /// 最後に一致した正規表現のグループ。0 番目は全体
    groups: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct Named {
    name: String,
    value: Vec<u8>,
    /// 復号したパスから切り出した値。URL に入れるときは encode し直す
    decoded: bool,
}

impl Variables {
    /// `set` の値。URL の部品としてそのまま使える。
    pub fn set(&mut self, name: &str, value: Vec<u8>) {
        self.put(name, value, false);
    }

    fn put(&mut self, name: &str, value: Vec<u8>, decoded: bool) {
        self.named.retain(|n| n.name != name);
        self.named.push(Named {
            name: name.to_owned(),
            value,
            decoded,
        });
    }

    /// 一致したら、グループを覚えて true。
    pub fn capture(&mut self, pattern: &Pattern, text: &[u8]) -> Result<bool, TooComplex> {
        let Some(found) = pattern.captures(text)? else {
            return Ok(false);
        };
        let group = |range: Option<Range<usize>>| range.map_or(Vec::new(), |r| text[r].to_vec());
        self.groups = found.into_iter().map(group).collect();
        for (i, name) in pattern.names().into_iter().enumerate() {
            if let Some(name) = name {
                let value = self.groups.get(i).cloned().unwrap_or_default();
                self.put(name, value, true);
            }
        }
        Ok(true)
    }

    fn get(&self, name: &str) -> Option<&Named> {
        self.named.iter().find(|n| n.name == name)
    }
}

/// nginx の map。ほかの値から決まる変数。
#[derive(Clone, Debug, PartialEq)]
pub struct Map {
    pub source: Template,
    /// 大文字と小文字を区別しない
    pub exact: Vec<(String, Template)>,
    pub patterns: Vec<(Pattern, Template)>,
    pub default: Template,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Var {
    RemoteAddr,
    RemotePort,
    RemoteUser,
    /// ポートを除いた小文字のホスト名。無ければ server の名前
    Host,
    /// Host ヘッダーに書かれたポート。無ければ空
    RequestPort,
    /// RequestPort があれば ":"
    IsRequestPort,
    Scheme,
    /// "on" か空
    Https,
    Method,
    Protocol,
    /// 届いたままのパスとクエリ
    RequestUri,
    /// 復号して正規化した、今のパス
    Uri,
    Args,
    /// クエリがあれば "?"
    IsArgs,
    ServerName,
    ServerPort,
    ServerAddr,
    DocumentRoot,
    /// 今のパスに対応するファイル
    RequestFilename,
    ProxyHost,
    ProxyPort,
    ForwardedFor,
    ScriptName,
    PathInfo,
    CacheStatus,
    Header(String),
    Arg(String),
    Cookie(String),
    Group(usize),
    Named(String),
    Map(Arc<Map>),
    /// `set` などが値を決めていればそれ。なければ map の値
    NamedOrMap(String, Arc<Map>),
    /// 今からこの秒数だけ後の、HTTP の日付
    DateAfter(i64),
}

impl Var {
    /// 設定に依存しない変数。
    pub fn builtin(name: &str) -> Option<Self> {
        if let Some(header) = name.strip_prefix("http_").filter(|n| !n.is_empty()) {
            return Some(Self::Header(header.replace('_', "-")));
        }
        if let Some(arg) = name.strip_prefix("arg_").filter(|n| !n.is_empty()) {
            return Some(Self::Arg(arg.to_owned()));
        }
        if let Some(cookie) = name.strip_prefix("cookie_").filter(|n| !n.is_empty()) {
            return Some(Self::Cookie(cookie.to_owned()));
        }
        if let [digit @ b'0'..=b'9'] = name.as_bytes() {
            return Some(Self::Group(usize::from(digit - b'0')));
        }
        Some(match name {
            "remote_addr" | "binary_remote_addr" | "realip_remote_addr" => Self::RemoteAddr,
            "remote_port" => Self::RemotePort,
            "remote_user" => Self::RemoteUser,
            "host" => Self::Host,
            "request_port" => Self::RequestPort,
            "is_request_port" => Self::IsRequestPort,
            "scheme" | "request_scheme" => Self::Scheme,
            "https" => Self::Https,
            "request_method" => Self::Method,
            "server_protocol" => Self::Protocol,
            "request_uri" => Self::RequestUri,
            "uri" | "document_uri" => Self::Uri,
            "args" | "query_string" => Self::Args,
            "is_args" => Self::IsArgs,
            "server_name" => Self::ServerName,
            "server_port" => Self::ServerPort,
            "server_addr" => Self::ServerAddr,
            "document_root" | "realpath_root" => Self::DocumentRoot,
            "request_filename" => Self::RequestFilename,
            "proxy_host" => Self::ProxyHost,
            "proxy_port" => Self::ProxyPort,
            "proxy_add_x_forwarded_for" => Self::ForwardedFor,
            "fastcgi_script_name" => Self::ScriptName,
            "fastcgi_path_info" => Self::PathInfo,
            "upstream_cache_status" => Self::CacheStatus,
            "content_type" => Self::Header("content-type".into()),
            "content_length" => Self::Header("content-length".into()),
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Part {
    Text(String),
    Var(Var),
}

/// 変数の混じった文字列。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Template(Vec<Part>);

/// `$document_root` の決まり方。末尾の "/" はあってもよい。
#[derive(Clone, Copy)]
pub enum DocumentRoot<'a> {
    /// 決まっていなければ空
    Fixed(&'a [u8]),
    /// リクエストごとに決まる。自分自身を参照してはならない
    Computed(&'a Template),
}

/// 変数の値を求める材料。
pub struct Scope<'a> {
    pub request: &'a Request,
    pub target: &'a Target,
    pub server: &'a Server,
    pub root: DocumentRoot<'a>,
    /// root に置き換わる、パスの先頭の部分 (nginx の alias)
    pub replaced: &'a [u8],
    /// upstream の (Host ヘッダーに書く名前, ポート)
    pub proxy: (&'a str, u16),
    /// FastCGI の (SCRIPT_NAME, PATH_INFO)
    pub script: (&'a [u8], &'a [u8]),
    pub cache_status: Option<&'static str>,
}

impl Template {
    pub fn text(text: impl Into<String>) -> Self {
        let text = text.into();
        Self(match text.is_empty() {
            true => Vec::new(),
            false => vec![Part::Text(text)],
        })
    }

    pub fn var(var: Var) -> Self {
        Self(vec![Part::Var(var)])
    }

    /// `$name` と `${name}` を resolve で変数にする。None なら文字のまま残す。
    pub fn parse<E>(
        text: &str,
        mut resolve: impl FnMut(&str) -> Result<Option<Var>, E>,
    ) -> Result<Self, E> {
        let mut parts = Vec::new();
        let mut literal = String::new();
        let mut rest = text;
        while let Some(start) = rest.find('$') {
            literal.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let (name, tail) = match after.strip_prefix('{').and_then(|t| t.split_once('}')) {
                Some((name, tail)) => (name, tail),
                None => {
                    let digit = after.starts_with(|c: char| c.is_ascii_digit());
                    let end = after
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(after.len());
                    after.split_at(if digit { 1 } else { end })
                }
            };
            let var = match name.is_empty() {
                true => None,
                false => resolve(name)?,
            };
            match var {
                Some(var) => {
                    if !literal.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut literal)));
                    }
                    parts.push(Part::Var(var));
                }
                None => literal.push_str(&rest[start..rest.len() - tail.len()]),
            }
            rest = tail;
        }
        literal.push_str(rest);
        if !literal.is_empty() {
            parts.push(Part::Text(literal));
        }
        Ok(Self(parts))
    }

    /// HCL に書いた文字列。知らない変数は文字のまま残す。
    ///
    /// `$host` は、nginx と違って Host ヘッダーの値そのもの。
    pub fn lenient(text: &str) -> Self {
        let resolve = |name: &str| {
            Ok::<_, std::convert::Infallible>(match name {
                "host" => Some(Var::Header("host".into())),
                _ => Var::builtin(name),
            })
        };
        match Self::parse(text, resolve) {
            Ok(template) => template,
            Err(never) => match never {},
        }
    }

    /// 変数を含まなければ、その文字列。
    pub fn constant(&self) -> Option<&str> {
        match &self.0[..] {
            [] => Some(""),
            [Part::Text(text)] => Some(text),
            _ => None,
        }
    }

    pub fn vars(&self) -> impl Iterator<Item = &Var> {
        self.0.iter().filter_map(|part| match part {
            Part::Var(var) => Some(var),
            Part::Text(_) => None,
        })
    }

    /// 先頭の、変数より前の文字列。
    pub fn literal_prefix(&self) -> &str {
        match self.0.first() {
            Some(Part::Text(text)) => text,
            _ => "",
        }
    }

    /// 最後が、変数の値ではなく文字の "/" か。
    pub fn ends_with_slash(&self) -> bool {
        matches!(self.0.last(), Some(Part::Text(text)) if text.ends_with('/'))
    }

    /// このサーバーの外を指す URL。
    pub fn is_absolute_url(&self) -> bool {
        let prefix = self.literal_prefix();
        ["http://", "https://"]
            .iter()
            .any(|s| prefix.starts_with(s))
            || matches!(self.0.first(), Some(Part::Var(Var::Scheme)))
    }

    /// 最初の "?" で分ける。
    pub fn split_query(&self) -> (Self, Option<Self>) {
        for (i, part) in self.0.iter().enumerate() {
            if let Part::Text(text) = part
                && let Some((before, after)) = text.split_once('?')
            {
                let mut path = self.0[..i].to_vec();
                if !before.is_empty() {
                    path.push(Part::Text(before.to_owned()));
                }
                let mut query = Vec::new();
                if !after.is_empty() {
                    query.push(Part::Text(after.to_owned()));
                }
                query.extend_from_slice(&self.0[i + 1..]);
                return (Self(path), Some(Self(query)));
            }
        }
        (self.clone(), None)
    }

    pub fn eval(&self, scope: &Scope) -> Vec<u8> {
        let mut out = Vec::new();
        self.render(scope, false, &mut out);
        out
    }

    /// `eval` の値を out に書き足す。
    pub fn eval_into(&self, scope: &Scope, out: &mut Vec<u8>) {
        self.render(scope, false, out);
    }

    /// URL に埋め込む値。復号済みの変数は encode し直す。
    pub fn eval_url(&self, scope: &Scope) -> Vec<u8> {
        let mut out = Vec::new();
        self.render(scope, true, &mut out);
        out
    }

    /// 空でも "0" でもないか。
    pub fn is_true(&self, scope: &Scope) -> bool {
        !matches!(&self.eval(scope)[..], b"" | b"0")
    }

    fn render(&self, scope: &Scope, url: bool, out: &mut Vec<u8>) {
        for part in &self.0 {
            match part {
                Part::Text(text) => out.extend_from_slice(text.as_bytes()),
                Part::Var(var) => {
                    let value = scope.value(var);
                    let decoded = match var {
                        Var::Uri | Var::ScriptName | Var::PathInfo | Var::Group(_) => true,
                        Var::Named(name) | Var::NamedOrMap(name, _) => {
                            scope.named(name).is_some_and(|n| n.decoded)
                        }
                        _ => false,
                    };
                    match (url, decoded) {
                        (true, true) => encode(&value, out),
                        (true, false) => encode_unsafe(&value, out),
                        (false, _) => out.extend_from_slice(&value),
                    }
                }
            }
        }
    }
}

/// ポートを除いた小文字のホスト名。
pub fn host_name(host: &[u8]) -> Vec<u8> {
    // IPv6 は角括弧の中にもコロンがある
    let end = match host.first() {
        Some(b'[') => host.iter().position(|&b| b == b']').map(|i| i + 1),
        _ => host.iter().position(|&b| b == b':'),
    };
    let name = &host[..end.unwrap_or(host.len())];
    name.strip_suffix(b".").unwrap_or(name).to_ascii_lowercase()
}

impl<'a> Scope<'a> {
    pub fn new(request: &'a Request, target: &'a Target, server: &'a Server) -> Self {
        Self {
            request,
            target,
            server,
            root: DocumentRoot::Fixed(server.root.as_deref().unwrap_or_default().as_bytes()),
            replaced: b"",
            proxy: ("", 0),
            script: (b"", b""),
            cache_status: None,
        }
    }

    pub fn root(&self) -> Cow<'a, [u8]> {
        match self.root {
            DocumentRoot::Fixed(root) => Cow::Borrowed(root),
            DocumentRoot::Computed(template) => Cow::Owned(template.eval(self)),
        }
    }

    fn named(&self, name: &str) -> Option<&Named> {
        self.target.variables.as_ref()?.get(name)
    }

    fn value(&self, var: &Var) -> Cow<'_, [u8]> {
        let Self {
            request,
            target,
            server,
            ..
        } = self;
        let variables = target.variables.as_deref();
        Cow::Borrowed(match var {
            Var::RemoteAddr => return Cow::Owned(request.peer.ip.to_string().into_bytes()),
            Var::RemoteUser => return Cow::Owned(user_name(request)),
            Var::RemotePort => return Cow::Owned(request.peer.port.to_string().into_bytes()),
            Var::Host => match &request.header("host")[..] {
                b"" => server.host.as_bytes(),
                host => return Cow::Owned(host_name(host)),
            },
            Var::RequestPort | Var::IsRequestPort => {
                let host = request.header("host");
                let port = &host[host_name(&host).len()..];
                match (port.strip_prefix(b":"), var) {
                    (None | Some(b""), _) => b"",
                    (Some(_), Var::IsRequestPort) => b":",
                    (Some(port), _) => return Cow::Owned(port.to_vec()),
                }
            }
            Var::Scheme => request.scheme().as_bytes(),
            Var::Https => {
                if request.peer.https {
                    b"on"
                } else {
                    b""
                }
            }
            Var::Method => &request.method,
            Var::Protocol => return Cow::Owned(request.version.name().as_bytes().to_vec()),
            Var::RequestUri => return Cow::Owned(request_uri(request)),
            Var::Uri => return target.uri(),
            Var::Args => &target.query,
            Var::IsArgs => {
                if target.query.is_empty() {
                    b""
                } else {
                    b"?"
                }
            }
            Var::ServerName => server.host.as_bytes(),
            Var::ServerPort => return Cow::Owned(server.port.to_string().into_bytes()),
            Var::ServerAddr => match server.addresses.first() {
                Some(address) => return Cow::Owned(address.to_string().into_bytes()),
                None => server.host.as_bytes(),
            },
            Var::DocumentRoot => {
                let root = self.root();
                return Cow::Owned(root.strip_suffix(b"/").unwrap_or(&root).to_vec());
            }
            Var::RequestFilename => {
                let uri = target.uri();
                let rest = uri.strip_prefix(self.replaced).unwrap_or(&uri);
                let root = &self.root()[..];
                let root = match self.replaced {
                    b"" => root.strip_suffix(b"/").unwrap_or(root),
                    _ => root,
                };
                return Cow::Owned([root, rest].concat());
            }
            Var::ProxyHost => self.proxy.0.as_bytes(),
            Var::ProxyPort => return Cow::Owned(self.proxy.1.to_string().into_bytes()),
            Var::ForwardedFor => {
                let mut value = request.header("x-forwarded-for").into_owned();
                if !value.is_empty() {
                    value.extend_from_slice(b", ");
                }
                value.extend_from_slice(request.peer.ip.to_string().as_bytes());
                return Cow::Owned(value);
            }
            Var::ScriptName => match self.script.0 {
                b"" => return target.uri(),
                name => name,
            },
            Var::PathInfo => self.script.1,
            Var::CacheStatus => self.cache_status.unwrap_or_default().as_bytes(),
            Var::Header(name) => return request.header(name),
            Var::Arg(name) => argument(&target.query, name.as_bytes()),
            Var::Cookie(name) => {
                return Cow::Owned(cookie(&request.header("cookie"), name).to_vec());
            }
            Var::Group(i) => {
                let group = variables.and_then(|v| v.groups.get(*i));
                group.map_or(b"", Vec::as_slice)
            }
            Var::Named(name) => self.named(name).map_or(b"", |n| &n.value),
            Var::Map(map) => return Cow::Owned(self.look_up(map)),
            Var::NamedOrMap(name, map) => match self.named(name) {
                Some(named) => &named.value,
                None => return Cow::Owned(self.look_up(map)),
            },
            Var::DateAfter(seconds) => {
                let (now, distance) = (SystemTime::now(), seconds.unsigned_abs());
                let distance = Duration::from_secs(distance);
                let date = match *seconds < 0 {
                    true => now.checked_sub(distance),
                    false => now.checked_add(distance),
                };
                let date = httpdate::fmt_http_date(date.unwrap_or(now));
                return Cow::Owned(date.into_bytes());
            }
        })
    }

    fn look_up(&self, map: &Map) -> Vec<u8> {
        let source = map.source.eval(self);
        let same = |(key, _): &&(String, Template)| source.eq_ignore_ascii_case(key.as_bytes());
        let exact = map.exact.iter().find(same).map(|(_, value)| value);
        let matching = || {
            let mut patterns = map.patterns.iter();
            let found = patterns.find(|(pattern, _)| pattern.is_match(&source) == Ok(true));
            found.map(|(_, value)| value)
        };
        let value = exact.or_else(matching).unwrap_or(&map.default);
        value.eval(self)
    }
}

/// 届いたままのパスとクエリ。
pub fn request_uri(request: &Request) -> Vec<u8> {
    strip_authority(&request.target).unwrap_or_else(|| request.target.to_vec())
}

fn argument<'a>(query: &'a [u8], name: &[u8]) -> &'a [u8] {
    for pair in query.split(|&b| b == b'&') {
        let (key, value) = match memchr::memchr(b'=', pair) {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &b""[..]),
        };
        if key.eq_ignore_ascii_case(name) {
            return value;
        }
    }
    b""
}

pub fn cookie<'a>(header: &'a [u8], name: &str) -> &'a [u8] {
    for pair in header.split(|&b| b == b';') {
        if let Some(i) = memchr::memchr(b'=', pair)
            && pair[..i].trim_ascii() == name.as_bytes()
        {
            return pair[i + 1..].trim_ascii();
        }
    }
    b""
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;
    use crate::http::{Headers, Peer, Version};
    use crate::target;

    fn eval(template: &Template, path: &str, variables: Variables) -> (String, String) {
        let mut headers = Headers::default();
        headers.push("Host", "Example.COM:81");
        headers.push("Cookie", "a=1; lang=ja");
        headers.push("X-Forwarded-For", "9.9.9.9");
        let request = Request {
            method: Bytes::from_static(b"GET"),
            target: Bytes::copy_from_slice(path.as_bytes()),
            version: Version::Http11,
            headers,
            body: Bytes::new(),
            peer: Peer {
                ip: [10, 0, 0, 1].into(),
                port: 5,
                https: true,
                connection: None,
            },
            upgrade: None,
        };
        let mut target = target::parse(&Bytes::copy_from_slice(path.as_bytes())).unwrap();
        target.variables = Some(Arc::new(variables));
        let server = Server::default();
        let scope = Scope {
            root: DocumentRoot::Fixed(b"/srv/"),
            proxy: ("up", 80),
            ..Scope::new(&request, &target, &server)
        };
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
        (text(template.eval(&scope)), text(template.eval_url(&scope)))
    }

    #[test]
    fn expands_variables() {
        for (text, expected) in [
            (
                "$scheme://$host$request_uri",
                "https://Example.COM:81/a%20b/?x=1&Y=2",
            ),
            ("${uri}|$args|$is_args", "/a b/|x=1&Y=2|?"),
            ("$arg_y$cookie_lang$cookie_none", "2ja"),
            ("$proxy_add_x_forwarded_for", "9.9.9.9, 10.0.0.1"),
            ("$document_root$fastcgi_script_name", "/srv/a b/"),
            ("$unknown $$ ${x 5$", "$unknown $$ ${x 5$"),
            ("$http_x_none", ""),
        ] {
            let (value, _) = eval(
                &Template::lenient(text),
                "/a%20b/?x=1&Y=2",
                Variables::default(),
            );
            assert_eq!(value, expected, "{text}");
        }
        let host = Template::var(Var::Host);
        assert_eq!(eval(&host, "/", Variables::default()).0, "example.com");
    }

    #[test]
    fn groups_and_maps() {
        let mut variables = Variables::default();
        let pattern = Pattern::new("(?s)^/(?<app>[a-z]+)/(.*)$", false).unwrap();
        assert_eq!(variables.capture(&pattern, b"/1"), Ok(false));
        assert_eq!(variables.capture(&pattern, b"/ab/c d\r\n%"), Ok(true));
        let template = Template::parse("/$2/$app", |name| {
            Ok::<_, ()>(Some(
                Var::builtin(name).unwrap_or_else(|| Var::Named(name.into())),
            ))
        });
        let (raw, url) = eval(&template.unwrap(), "/", variables.clone());
        assert_eq!(raw, "/c d\r\n%/ab");
        assert_eq!(url, "/c%20d%0D%0A%25/ab");

        let map = Map {
            source: Template::lenient("$cookie_lang"),
            exact: vec![("JA".into(), Template::text("exact"))],
            patterns: vec![(
                Pattern::new("^j", false).unwrap(),
                Template::text("pattern"),
            )],
            default: Template::text("default"),
        };
        let value = |map: Map| {
            eval(
                &Template::var(Var::Map(Arc::new(map))),
                "/",
                variables.clone(),
            )
        };
        assert_eq!(value(map.clone()).0, "exact");
        let without = Map {
            exact: Vec::new(),
            ..map
        };
        assert_eq!(value(without.clone()).0, "pattern");
        let none = Map {
            patterns: Vec::new(),
            ..without
        };
        assert_eq!(value(none).0, "default");
    }

    #[test]
    fn patterns_see_bytes() {
        let dots = Pattern::new(r"/\.(?!well-known)", false).unwrap();
        assert!(matches!(dots.engine, Engine::Backtracking(_)));
        assert_eq!(dots.is_match(b"/\xff/.git"), Ok(true));
        assert_eq!(dots.is_match(b"/.well-known/x"), Ok(false));

        for source in ["é(?<x>.)(?=z)", "é(?<x>.)z"] {
            let pattern = Pattern::new(source, false).unwrap();
            let mut variables = Variables::default();
            let text = "é\u{e9}".as_bytes()[..3].to_vec();
            let text = [&text, &b"z"[..]].concat();
            assert_eq!(variables.capture(&pattern, &text), Ok(true), "{source}");
            assert_eq!(variables.groups[1], b"\xc3", "{source}");
        }

        // 終わらない照合は、一致とも不一致とも決めない
        let slow = Pattern::new(r"^(a|a)*(?=b)$", false).unwrap();
        assert_eq!(slow.is_match(&[b'a'; 64]), Err(TooComplex));
        assert!(Pattern::new("(", false).unwrap_err().contains("unclosed"));
    }

    #[test]
    fn splits_queries() {
        let (path, query) = Template::lenient("/index.php?q=$uri&$args").split_query();
        assert_eq!(path, Template::text("/index.php"));
        assert_eq!(query, Some(Template::lenient("q=$uri&$args")));
        assert_eq!(Template::lenient("$uri").split_query().1, None);
        assert_eq!(
            Template::text("/x?").split_query().1,
            Some(Template::default())
        );
    }

    #[test]
    fn patterns_mean_the_same_as_in_pcre() {
        for (pattern, text, expected) in [
            (r"\<script\>", "a<script>b", true),
            (r"\<script\>", "script", false),
            ("^/admin$", "/admin", true),
            ("^/admin$", "/admin\n", true),
            ("^/admin$", "/admin\n\n", false),
            ("^/a(/|$)", "/a/b", true),
            ("^/a(/|$)", "/ab", false),
            (r"^\$a[$]$", "$a$", true),
            (r"^[[a]$", "[", true),
            (r"^[]a]+$", "a]", true),
            (r"^[^]a]$", "b", true),
            (r"^[a&&b]$", "&", true),
            (r"^[[:digit:]]+$", "12", true),
            (r"^a\hb$", "a\tb", true),
            (r"^/(?!x$)", "/x", false),
            (r"^/(?!x$)", "/xy", true),
        ] {
            let found = Pattern::new(pattern, false)
                .unwrap()
                .is_match(text.as_bytes());
            assert_eq!(found, Ok(expected), "{pattern} {text:?}");
        }
        assert!(Pattern::new("[a--b]", false).is_err());
    }

    #[test]
    fn host_names() {
        for (host, name) in [
            ("A.example:80", "a.example"),
            ("a.example.", "a.example"),
            ("[::1]:80", "[::1]"),
            ("a", "a"),
        ] {
            assert_eq!(host_name(host.as_bytes()), name.as_bytes());
        }
    }
}
