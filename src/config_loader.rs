//! HCL2 / JSON の設定を読み、検証する。
//!
//! どちらの書式も値の木 (`Value`) にしてから、同じスキーマで検証する。
//! 誤りは全部集めて `path > path: message` の形で返す。

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use hcl_edit::Span;
use hcl_edit::expr::{Expression, ObjectKey};
use hcl_edit::structure::{BlockLabel, Body, Structure};
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::compress::Encoding;
use crate::config::{
    AccessRule, Action, Address, Admin, Auth, Backend, Balance, Cache, Config, ErrorPage, Fallback,
    FastCgi, FileCache, Global, HeaderRules, HealthCheck, HostPattern, Http3, Logging, Matcher,
    Member, PathMapping, Pool, RateLimit, ResponseCache, Retry, Root, Route, Server, Sticky, Tls,
    TryFiles, UpstreamTls,
};
use crate::net::Network;
use crate::response_cache::ERROR_STATUSES;
use crate::vars::{Pattern, Template};
use crate::{auth, nginx, nginx_import, tls};

mod proxy_hosts;

/// 1 行ずつの誤り。必ず 1 つ以上ある。
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigError(pub Vec<String>);

/// 環境変数を引く関数。
type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

/// include の入れ子と、読むファイルの数の上限
const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_INCLUDED_FILES: usize = 1000;

pub fn load(path: &Path) -> Result<Config, ConfigError> {
    if nginx::is_nginx_path(path) {
        return nginx_import::load(path).map_err(ConfigError);
    }
    let source = path.display().to_string();
    let text = read(path)?;
    let directory = path.parent().unwrap_or(Path::new("")).to_owned();
    parse_with(&text, &source, Some(directory), &environment)
}

fn environment(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn read(path: &Path) -> Result<String, ConfigError> {
    fs::read_to_string(path).map_err(|e| {
        ConfigError(vec![format!(
            "{}: cannot read config file: {}",
            path.display(),
            reason(&e)
        )])
    })
}

fn parse_with(
    text: &str,
    source: &str,
    directory: Option<PathBuf>,
    env: Env,
) -> Result<Config, ConfigError> {
    let mut reader = Reader {
        env,
        directory: directory.unwrap_or_default(),
        nginx: Vec::new(),
        files: 0,
        errors: Vec::new(),
    };
    let data = reader.tree(text, source, 0)?;
    let mut errors = reader.errors;
    let imported = !reader.nginx.is_empty();
    let checked = validate(&data, imported, &mut errors);
    if !errors.is_empty() {
        return Err(ConfigError(errors));
    }
    let mut config = build(&checked);
    for part in reader.nginx {
        merge(&mut config, part);
    }
    let problems = check_config(&mut config);
    if problems.is_empty() {
        Ok(config)
    } else {
        Err(ConfigError(problems))
    }
}

/// nginx の設定から読んだ server を加える。global は HCL のものを使う。
fn merge(config: &mut Config, part: Config) {
    let limit = &mut config.global.max_body_size;
    if part.global.max_body_size > *limit {
        for route in config.servers.iter_mut().flat_map(|s| &mut s.routes) {
            route.max_body_size.get_or_insert(*limit);
        }
        *limit = part.global.max_body_size;
    }
    for mut server in part.servers {
        server.name = nginx_import::unique_name(&config.servers, &server.name, server.port);
        config.servers.push(server);
    }
    for pool in part.pools {
        // 同じソケットへの組は、ファイルごとに作られる
        if !config.pools.contains(&pool) {
            config.pools.push(pool);
        }
    }
    config.notes.extend(part.notes);
}

/// include を辿りながら、1 つの値の木にまとめる。
struct Reader<'a> {
    env: Env<'a>,
    /// 相対パスの起点。最初のファイルのあるディレクトリ
    directory: PathBuf,
    nginx: Vec<Config>,
    files: usize,
    errors: Vec<String>,
}

impl Reader<'_> {
    fn tree(&mut self, text: &str, source: &str, depth: usize) -> Result<Value, ConfigError> {
        let text = text
            .strip_prefix('\u{feff}')
            .unwrap_or(text)
            .replace("\r\n", "\n");
        let mut data = if text.trim_start().starts_with('{') {
            parse_json(&text, source, &mut self.errors)?
        } else {
            parse_hcl(&text, source, self.env)?
        };
        let Value::Map(entries, _) = &mut data else {
            return Ok(data);
        };
        let Some(at) = entries.iter().position(|(key, _)| key == "include") else {
            return Ok(data);
        };
        let (_, include) = entries.remove(at);
        let patterns = match check_list(name, &include, &["include".to_owned()], &mut self.errors) {
            Value::List(items) => items,
            _ => return Ok(data),
        };
        for pattern in &patterns {
            let Value::Str(pattern) = pattern else {
                continue;
            };
            let files = nginx::expand(&self.directory, pattern).map_err(|e| {
                ConfigError(vec![format!(
                    "{source}: include \"{}\": {e}",
                    short(pattern)
                )])
            })?;
            for file in files {
                self.include(&mut data, &file, source, depth + 1)?;
            }
        }
        Ok(data)
    }

    fn include(
        &mut self,
        data: &mut Value,
        file: &Path,
        source: &str,
        depth: usize,
    ) -> Result<(), ConfigError> {
        self.files += 1;
        if depth > MAX_INCLUDE_DEPTH || self.files > MAX_INCLUDED_FILES {
            let message =
                format!("{source}: too many nested includes (does a file include itself?)");
            return Err(ConfigError(vec![message]));
        }
        if nginx::is_nginx_path(file) {
            let config = nginx_import::load_part(file).map_err(ConfigError)?;
            self.nginx.push(config);
            return Ok(());
        }
        let more = self.tree(&read(file)?, &file.display().to_string(), depth)?;
        let (Value::Map(all, _), Value::Map(more, _)) = (data, more) else {
            return Ok(());
        };
        for (key, value) in more {
            match all.iter_mut().find(|(k, _)| *k == key) {
                None => all.push((key, value)),
                Some((_, old)) => {
                    let list = |value: Value| match value {
                        Value::List(items) => items,
                        other => vec![other],
                    };
                    let mut items = list(std::mem::replace(old, Value::Null));
                    items.extend(list(value));
                    *old = Value::List(items);
                }
            }
        }
        Ok(())
    }
}

/// 待ち受けと名前の、server をまたぐ矛盾。
pub fn check_config(config: &mut Config) -> Vec<String> {
    let mut errors = Vec::new();
    let mut names = HashSet::new();
    for server in &config.servers {
        if !names.insert(&server.name) {
            errors.push(format!(
                "server \"{}\": duplicate server name",
                short(&server.name)
            ));
        }
    }
    // 減り方が違うと、緩い方へのリクエストで、厳しい方の数を減らせてしまう
    let mut rates: HashMap<&str, f64> = HashMap::new();
    for server in &config.servers {
        for limit in server.routes.iter().flat_map(|route| &route.limits) {
            if *rates.entry(&limit.zone).or_insert(limit.per_second) != limit.per_second {
                errors.push(format!(
                    "server \"{}\": the rate_limit zone \"{}\" is used with different rates",
                    short(&server.name),
                    short(&limit.zone)
                ));
            }
        }
    }
    let mut pools = HashSet::new();
    for pool in &config.pools {
        if !pools.insert(pool.name.to_ascii_lowercase()) {
            errors.push(format!(
                "upstream \"{}\": duplicate name",
                short(&pool.name)
            ));
        }
    }

    // (udp か, アドレス, ポート) ごとに、分け合う server をまとめる
    type Endpoint = (bool, Option<IpAddr>, u16);
    type Sharing<'a> = Vec<&'a Server>;
    let mut endpoints: Vec<(Endpoint, Sharing)> = Vec::new();
    for server in &config.servers {
        let mut ports = vec![(false, server.port)];
        ports.extend(server.http3.as_ref().map(|h| (true, h.port)));
        let addresses: Vec<_> = match &server.addresses[..] {
            [] => vec![None],
            addresses => addresses.iter().copied().map(Some).collect(),
        };
        for (udp, port) in ports {
            for address in &addresses {
                let key = (udp, *address, port);
                match endpoints.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, sharing)) => sharing.push(server),
                    None => endpoints.push((key, vec![server])),
                }
            }
        }
    }
    let mut notes = Vec::new();
    for ((udp, address, port), sharing) in &endpoints {
        let place = format!("server \"{}\"", short(&sharing[0].name));
        let shown = address.map_or_else(
            || port.to_string(),
            |a| Address::Tcp(a.to_string(), *port).to_string(),
        );
        if !udp
            && sharing
                .iter()
                .any(|s| s.tls.is_some() != sharing[0].tls.is_some())
        {
            errors.push(format!(
                "{place}: port {shown} is used both with and without TLS"
            ));
        }
        let defaults: Vec<_> = sharing.iter().filter(|s| s.default).collect();
        if let [_, second, ..] = defaults[..] {
            errors.push(format!(
                "server \"{}\": port {shown} already has a default server, \"{}\"",
                short(&second.name),
                short(&defaults[0].name)
            ));
        }
        let mut seen: HashMap<String, &str> = HashMap::new();
        for server in sharing {
            for name in &server.names {
                let first = seen.entry(format!("{name:?}")).or_insert(&server.name);
                if *first != server.name && !udp {
                    notes.push(format!(
                        "server \"{}\": {} on port {shown} is already served by \"{}\"; ignored",
                        short(&server.name),
                        name,
                        short(first)
                    ));
                }
            }
        }
        // すべてのアドレスでの待ち受けは、個別のアドレスの分も占有する
        let wildcard = |a: &Option<IpAddr>| a.is_none_or(|a| a.is_unspecified());
        let family = |a: &Option<IpAddr>| a.map(|a| a.is_ipv6());
        let overlaps = |((u, a, p), _): &&(Endpoint, Sharing)| {
            (*u, *p) == (*udp, *port)
                && a != address
                && wildcard(address)
                && (a.is_none() || address.is_none() || family(a) == family(address))
        };
        if let Some((_, other)) = endpoints.iter().find(overlaps) {
            errors.push(format!(
                "server \"{}\": port {port} is used both on all addresses and on a specific one \
                 (server \"{}\")",
                short(&other[0].name),
                short(&sharing[0].name)
            ));
        }
    }
    config.notes.extend(notes);
    errors
}

// ---------------------------------------------------------------------------
// 値の木
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Value {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    List(Vec<Value>),
    /// 第 2 要素が true ならブロックの本体
    Map(Vec<(String, Value)>, bool),
    /// 解決できなかった値。検証時にその位置のパスつきで報告する
    Bad(String),
    /// 検証で報告済みの値
    Skip,
}

impl Value {
    fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(entries, _) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn entries(&self) -> &[(String, Value)] {
        match self {
            Value::Map(entries, _) => entries,
            _ => &[],
        }
    }

    fn items(&self) -> &[Value] {
        match self {
            Value::List(items) => items,
            _ => &[],
        }
    }

    fn text(&self, key: &str) -> Option<String> {
        match self.get(key) {
            Some(Value::Str(s)) => Some(s.clone()),
            _ => None,
        }
    }

    fn strings(&self, key: &str) -> Vec<String> {
        let items = self.get(key).map(Value::items).unwrap_or_default();
        items
            .iter()
            .filter_map(|v| match v {
                Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .collect()
    }

    fn flag(&self, key: &str, default: bool) -> bool {
        match self.get(key) {
            Some(Value::Bool(b)) => *b,
            _ => default,
        }
    }

    /// 省略時は true のキー。不正な値は false。
    fn flag_or_default(&self, key: &str) -> bool {
        matches!(self.get(key), None | Some(Value::Bool(true)))
    }

    fn number<T: TryFrom<i128>>(&self, key: &str, default: T) -> T {
        match self.get(key) {
            Some(Value::Int(n)) => T::try_from(*n).unwrap_or(default),
            _ => default,
        }
    }

    fn duration(&self, key: &str, default: Duration) -> Duration {
        // 大きすぎる値は Instant への加算で panic しない範囲に丸める
        let limit = Duration::from_secs(u64::from(u32::MAX));
        match self.get(key) {
            Some(Value::Float(secs)) => {
                let duration = Duration::try_from_secs_f64(secs.abs()).unwrap_or(limit);
                if *secs > 0.0 && duration.is_zero() {
                    Duration::from_nanos(1)
                } else {
                    duration.min(limit)
                }
            }
            _ => default,
        }
    }
}

/// Python の repr と同じ見た目にする (エラー文に使う)。
fn repr_str(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() || (c.is_whitespace() && c != ' ') || c == '\u{feff}' => {
                let code = u32::from(c);
                out += &match code {
                    0..=0xff => format!("\\x{code:02x}"),
                    0x100..=0xffff => format!("\\u{code:04x}"),
                    _ => format!("\\U{code:08x}"),
                };
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn repr(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("None"),
        Value::Bool(true) => out.push_str("True"),
        Value::Bool(false) => out.push_str("False"),
        Value::Int(n) => *out += &n.to_string(),
        Value::Float(f) if f.is_finite() && *f != 0.0 && !(1e-4..1e16).contains(&f.abs()) => {
            let text = format!("{f:e}");
            let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
            let exponent: i32 = exponent.parse().unwrap_or(0);
            *out += &format!("{mantissa}e{exponent:+03}");
        }
        Value::Float(f) => *out += &format!("{f:?}"),
        Value::Str(s) => *out += &repr_str(s),
        Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                repr(item, out);
            }
            out.push(']');
        }
        Value::Map(entries, block) => {
            out.push('{');
            for (i, (key, item)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                *out += &repr_str(key);
                out.push_str(": ");
                repr(item, out);
            }
            if *block {
                if !entries.is_empty() {
                    out.push_str(", ");
                }
                out.push_str("'__is_block__': True");
            }
            out.push('}');
        }
        Value::Bad(message) => *out += &format!("<{message}>"),
        Value::Skip => out.push_str("<invalid>"),
    }
}

fn shorten(text: &str, limit: usize) -> String {
    let text = text.replace('\r', "\\r").replace('\n', "\\n");
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text,
    }
}

fn short(text: &str) -> String {
    shorten(text, 60)
}

fn shown(value: &Value) -> String {
    let mut out = String::new();
    repr(value, &mut out);
    short(&out)
}

// ---------------------------------------------------------------------------
// HCL
// ---------------------------------------------------------------------------

/// `[`、`(`、`{` の入れ子の上限。hcl-edit 自身の上限 (64) と揃える
const MAX_DEPTH: usize = 64;

/// hcl-edit に渡すために書き換えたソース。
///
/// 文字列と heredoc は `"番号"`、属性名とキーは `_番号` に置き換え、元の綴りは `atoms` から引く。
/// こうすると、エスケープと `${}` を Python 版と同じ規則で解釈でき、重複した名前も全部数えられる。
/// また python-hcl2 が受け付ける 1 行の書き方 (`a { b {} }`) を改行を補って通す。
struct Source<'a> {
    original: &'a str,
    rewritten: String,
    /// (書き換え後の位置, 元の位置)。次の印までは 1 対 1 で対応する
    marks: Vec<(usize, usize)>,
    atoms: Vec<Range<usize>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Context {
    Block,
    Object,
    Other,
}

#[derive(Clone, Copy, PartialEq)]
enum Previous {
    Start,
    /// 識別子、文字列、閉じ括弧
    Value,
    /// `{` か `,`
    Separator,
    Operator,
}

enum ScanError {
    Syntax(usize, &'static str),
    TooDeep,
}

/// `start` の `"` に対応する閉じ引用符の次の位置。`${ ... }` の中の引用符も追う。
fn string_end(text: &[u8], start: usize) -> Option<usize> {
    // None は文字列の中、Some(n) は `${` の中で `{` が n 段
    let mut stack: Vec<Option<usize>> = vec![None];
    let mut i = start + 1;
    while let Some(&byte) = text.get(i) {
        let rest = &text[i..];
        let mut step = 1;
        match stack.last_mut()? {
            None => {
                if byte == b'\\' {
                    step = 2;
                } else if byte == b'"' {
                    stack.pop();
                    if stack.is_empty() {
                        return Some(i + 1);
                    }
                } else if rest.starts_with(b"$${") || rest.starts_with(b"%%{") {
                    step = 3;
                } else if rest.starts_with(b"${") || rest.starts_with(b"%{") {
                    stack.push(Some(0));
                    step = 2;
                }
            }
            Some(depth) => match byte {
                b'"' => stack.push(None),
                b'{' => *depth += 1,
                b'}' if *depth == 0 => {
                    stack.pop();
                }
                b'}' => *depth -= 1,
                _ => {}
            },
        }
        i += step;
    }
    None
}

/// `<<NAME` で始まる heredoc の終端行までの長さ。heredoc の形でなければ Ok(None)。
fn heredoc_len(text: &str) -> Result<Option<usize>, ()> {
    let Some(rest) = text.strip_prefix("<<") else {
        return Ok(None);
    };
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    let Some((name, body)) = rest.split_once('\n') else {
        return Ok(None);
    };
    let valid = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-".contains(c));
    if !valid {
        return Ok(None);
    }
    let mut offset = text.len() - body.len();
    for line in body.split_inclusive('\n') {
        let content = line.strip_suffix('\n').unwrap_or(line);
        if content.trim() == name {
            return Ok(Some(offset + content.len()));
        }
        offset += line.len();
    }
    Err(())
}

/// `rest` が属性やキーの区切り (`=`、オブジェクトでは `:` も) で始まるか。
fn is_assignment(rest: &str, object: bool) -> bool {
    let mut rest = rest.trim_start_matches([' ', '\t']);
    while let Some(comment) = rest.strip_prefix("/*") {
        let Some((_, after)) = comment.split_once("*/") else {
            return false;
        };
        rest = after.trim_start_matches([' ', '\t']);
    }
    if let Some(after) = rest.strip_prefix('=') {
        return !after.starts_with(['=', '>']);
    }
    object && rest.starts_with(':') && !rest.starts_with("::")
}

impl<'a> Source<'a> {
    fn new(original: &'a str) -> Result<Self, ScanError> {
        let mut source = Self {
            original,
            rewritten: String::with_capacity(original.len()),
            marks: vec![(0, 0)],
            atoms: Vec::new(),
        };
        source.scan()?;
        // hcl-edit は改行で終わらないコメントを受け付けない
        source.insert_newline(original.len());
        Ok(source)
    }

    fn scan(&mut self) -> Result<(), ScanError> {
        let text = self.original;
        let mut stack: Vec<Context> = Vec::new();
        let mut previous = Previous::Start;
        let mut i = 0;
        while let Some(c) = text[i..].chars().next() {
            let rest = &text[i..];
            if c == '#' || rest.starts_with("//") {
                i += self.copy(i, rest.find('\n').unwrap_or(rest.len()));
                continue;
            }
            if let Some(comment) = rest.strip_prefix("/*") {
                let len = comment.find("*/").map_or(rest.len(), |end| end + 4);
                i += self.copy(i, len);
                continue;
            }
            if c.is_whitespace() {
                i += self.copy(i, c.len_utf8());
                continue;
            }

            let is_word = c.is_alphanumeric() || c == '_';
            let string_len = if c == '"' {
                let end = string_end(text.as_bytes(), i)
                    .ok_or(ScanError::Syntax(i + 1, "unterminated string"))?;
                Some(end - i)
            } else {
                heredoc_len(rest).map_err(|()| ScanError::Syntax(i, "unterminated heredoc"))?
            };
            if string_len.is_some() || is_word {
                let len = string_len.unwrap_or_else(|| {
                    rest.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'))
                        .unwrap_or(rest.len())
                });
                let context = stack.last().copied().unwrap_or(Context::Block);
                let key = previous != Previous::Operator
                    && match context {
                        Context::Block => {
                            string_len.is_none()
                                && !c.is_numeric()
                                && is_assignment(&rest[len..], false)
                        }
                        Context::Object => is_assignment(&rest[len..], true),
                        Context::Other => false,
                    };
                if key {
                    self.insert_newline(i);
                    let placeholder = format!("_{}", self.atoms.len());
                    self.replace(i..i + len, &placeholder);
                } else if string_len.is_some() {
                    let placeholder = format!("\"{}\"", self.atoms.len());
                    self.replace(i..i + len, &placeholder);
                } else {
                    self.copy(i, len);
                }
                previous = Previous::Value;
                i += len;
                continue;
            }

            match c {
                '{' | '[' | '(' => {
                    let in_body = matches!(stack.last(), None | Some(Context::Block));
                    let context = match c {
                        '{' if in_body && previous == Previous::Value => Context::Block,
                        '{' => Context::Object,
                        _ => Context::Other,
                    };
                    stack.push(context);
                    if stack.len() > MAX_DEPTH {
                        return Err(ScanError::TooDeep);
                    }
                    self.copy(i, 1);
                    if context == Context::Block {
                        self.insert_newline(i + 1);
                    }
                    previous = if c == '{' {
                        Previous::Separator
                    } else {
                        Previous::Operator
                    };
                }
                '}' | ']' | ')' => {
                    let block = stack.pop() == Some(Context::Block) && c == '}';
                    if block {
                        self.insert_newline(i);
                    }
                    self.copy(i, 1);
                    if block {
                        self.insert_newline(i + 1);
                    }
                    previous = Previous::Value;
                }
                _ => {
                    self.copy(i, c.len_utf8());
                    previous = if c == ',' {
                        Previous::Separator
                    } else {
                        Previous::Operator
                    };
                }
            }
            i += c.len_utf8();
        }
        Ok(())
    }

    fn copy(&mut self, start: usize, len: usize) -> usize {
        self.rewritten.push_str(&self.original[start..start + len]);
        len
    }

    fn insert_newline(&mut self, at: usize) {
        self.marks.push((self.rewritten.len(), at));
        self.rewritten.push('\n');
        self.marks.push((self.rewritten.len(), at));
    }

    fn replace(&mut self, range: Range<usize>, placeholder: &str) {
        self.marks.push((self.rewritten.len(), range.start));
        self.rewritten.push_str(placeholder);
        self.marks.push((self.rewritten.len(), range.end));
        self.atoms.push(range);
    }

    fn original_offset(&self, rewritten: usize) -> usize {
        let next = self.marks.partition_point(|mark| mark.0 <= rewritten);
        let (from, to) = self.marks[next.saturating_sub(1)];
        let offset = to + rewritten.saturating_sub(from);
        let limit = self.marks.get(next).map_or(self.original.len(), |m| m.1);
        offset.min(limit)
    }

    /// 書き換え後の範囲に対応する元のソース。
    fn slice(&self, span: Option<Range<usize>>) -> &'a str {
        let range = span.unwrap_or(0..0);
        let start = self.original_offset(range.start);
        let end = self.original_offset(range.end).max(start);
        self.original.get(start..end).unwrap_or("").trim()
    }

    fn atom(&self, placeholder: &str) -> Option<&'a str> {
        let range = self.atoms.get(placeholder.parse::<usize>().ok()?)?;
        Some(&self.original[range.clone()])
    }

    /// 属性名やキーの元の綴り。
    fn name<'b>(&self, ident: &'b str) -> &'b str
    where
        'a: 'b,
    {
        ident
            .strip_prefix('_')
            .and_then(|n| self.atom(n))
            .unwrap_or(ident)
    }

    fn position(&self, offset: usize) -> (usize, usize) {
        let before = &self.original[..self.original.floor_char_boundary(offset)];
        let line_start = before.rfind('\n').map_or(0, |i| i + 1);
        let line = before.matches('\n').count() + 1;
        (line, before[line_start..].chars().count() + 1)
    }

    fn syntax_error(&self, offset: usize, message: &str, name: &str) -> ConfigError {
        let (line, column) = self.position(offset);
        let message = message.replace('\n', " ");
        ConfigError(vec![format!(
            "{name}:{line}:{column}: syntax error: {message}"
        )])
    }
}

fn too_deep(source: &str) -> ConfigError {
    ConfigError(vec![format!(
        "{source}: configuration is nested too deeply"
    )])
}

fn parse_hcl(text: &str, name: &str, env: Env) -> Result<Value, ConfigError> {
    let source = match Source::new(text) {
        Ok(source) => source,
        Err(ScanError::TooDeep) => return Err(too_deep(name)),
        Err(ScanError::Syntax(offset, message)) => {
            let unscanned = Source {
                original: text,
                rewritten: String::new(),
                marks: Vec::new(),
                atoms: Vec::new(),
            };
            return Err(unscanned.syntax_error(offset, message, name));
        }
    };
    let body = hcl_edit::parser::parse_body(&source.rewritten).map_err(|e| {
        let (line, column) = (e.location().line(), e.location().column());
        let mut lines = source.rewritten.split_inclusive('\n');
        let start: usize = lines
            .by_ref()
            .take(line.saturating_sub(1))
            .map(str::len)
            .sum();
        let current = lines.next().unwrap_or("");
        let within = current
            .char_indices()
            .nth(column.saturating_sub(1))
            .map_or(current.len(), |(i, _)| i);
        source.syntax_error(source.original_offset(start + within), e.message(), name)
    })?;
    let mut converter = Converter {
        source: &source,
        name,
        env,
        duplicates: Vec::new(),
    };
    let data = converter.body(&body, false);
    if converter.duplicates.is_empty() {
        Ok(data)
    } else {
        Err(ConfigError(converter.duplicates))
    }
}

struct Converter<'a> {
    source: &'a Source<'a>,
    name: &'a str,
    env: Env<'a>,
    duplicates: Vec<String>,
}

/// 順序を保ちながら名前で引ける入れ物。
#[derive(Default)]
struct Entries {
    list: Vec<(String, Value)>,
    index: HashMap<String, usize>,
}

impl Entries {
    fn slot(&mut self, key: &str) -> Option<&mut Value> {
        let &i = self.index.get(key)?;
        Some(&mut self.list[i].1)
    }

    fn push(&mut self, key: String, value: Value) {
        self.index.insert(key.clone(), self.list.len());
        self.list.push((key, value));
    }
}

impl Converter<'_> {
    fn line(&self, span: Option<Range<usize>>) -> usize {
        let offset = self.source.original_offset(span.map_or(0, |s| s.start));
        self.source.position(offset).0
    }

    fn duplicate(&mut self, span: Option<Range<usize>>, message: &str) {
        let line = self.line(span);
        self.duplicates
            .push(format!("{}:{line}: {message}", self.name));
    }

    fn body(&mut self, body: &Body, block: bool) -> Value {
        // 同じ本体の中の重複を、中身より先に報告する
        let mut blocks = HashMap::new();
        for structure in body {
            if let Structure::Block(b) = structure {
                blocks.entry(b.ident.as_str()).or_insert(b.ident.span());
            }
        }
        let mut attributes = HashSet::new();
        let mut both = Vec::new();
        for structure in body {
            let Structure::Attribute(attr) = structure else {
                continue;
            };
            let name = self.source.name(attr.key.as_str());
            if !attributes.insert(name) {
                let message = format!("duplicate attribute \"{}\"", short(name));
                self.duplicate(attr.key.span(), &message);
            } else if let Some(span) = blocks.get(name) {
                both.push((name, span.clone()));
            }
        }
        for (name, span) in both {
            let message = format!(
                "\"{}\" is defined as both an attribute and a block",
                short(name)
            );
            self.duplicate(span, &message);
        }

        let mut out = Entries::default();
        for structure in body {
            match structure {
                Structure::Attribute(attr) => {
                    let name = self.source.name(attr.key.as_str()).to_owned();
                    let value = self.expression(&attr.value);
                    if out.slot(&name).is_none() {
                        out.push(name, value);
                    }
                }
                Structure::Block(b) => {
                    let mut value = self.body(&b.body, true);
                    for label in b.labels.iter().rev() {
                        let label = match label {
                            BlockLabel::Ident(ident) => ident.as_str().to_owned(),
                            BlockLabel::String(s) => {
                                let raw = self.source.atom(s.as_str()).unwrap_or(s.as_str());
                                self.key(raw)
                            }
                        };
                        value = Value::Map(vec![(label, value)], false);
                    }
                    let name = b.ident.as_str();
                    match out.slot(name) {
                        Some(Value::List(entries)) => entries.push(value),
                        Some(_) => {}
                        None => out.push(name.to_owned(), Value::List(vec![value])),
                    }
                }
            }
        }
        Value::Map(out.list, block)
    }

    /// 引用符つきのキーやラベル。解決できなければ理由をキー名に残して unknown key にする。
    fn key(&self, raw: &str) -> String {
        if !raw.starts_with('"') && !raw.starts_with("<<") {
            return raw.to_owned();
        }
        decode_string(raw, self.env).unwrap_or_else(|message| format!("<{message}>"))
    }

    fn expression(&mut self, expr: &Expression) -> Value {
        let source = self.source;
        let text = source.slice(expr.span());
        if let Some(number) = number(text) {
            return number;
        }
        let unsupported =
            |shown: String| Value::Bad(format!("expressions are not supported: {}", short(&shown)));
        match expr {
            Expression::Null(_) => Value::Null,
            Expression::Bool(b) => Value::Bool(*b.value()),
            Expression::String(s) => {
                let raw = self.source.atom(s.as_str()).unwrap_or(text);
                decode_string(raw, self.env).map_or_else(Value::Bad, Value::Str)
            }
            Expression::Array(array) => {
                Value::List(array.iter().map(|v| self.expression(v)).collect())
            }
            Expression::Object(object) => {
                let keys: Vec<(String, Option<Range<usize>>)> = object
                    .iter()
                    .map(|(key, _)| match key {
                        ObjectKey::Ident(i) => (self.source.name(i.as_str()).to_owned(), i.span()),
                        ObjectKey::Expression(e) => {
                            let raw = match e.as_str().and_then(|s| self.source.atom(s)) {
                                Some(quoted) => quoted.to_owned(),
                                None => {
                                    let text = self.source.slice(e.span());
                                    format!("<expressions are not supported: ${{{}}}>", short(text))
                                }
                            };
                            (raw, e.span())
                        }
                    })
                    .collect();
                let mut seen = HashSet::new();
                for (raw, span) in &keys {
                    let plain = raw.trim_matches('"');
                    if !seen.insert(plain) {
                        let message = format!("duplicate key \"{}\"", short(plain));
                        self.duplicate(span.clone(), &message);
                    }
                }
                let mut out = Entries::default();
                for ((raw, _), (_, value)) in keys.iter().zip(object.iter()) {
                    let key = self.key(raw);
                    let value = self.expression(value.expr());
                    let message = format!("duplicate key \"{}\"", short(&key));
                    match out.slot(&key) {
                        Some(slot) => *slot = Value::Bad(message),
                        None => out.push(key, value),
                    }
                }
                Value::Map(out.list, false)
            }
            Expression::Variable(_) => unsupported(text.to_owned()),
            _ => unsupported(format!("${{{text}}}")),
        }
    }
}

/// python-hcl2 が数値として扱う綴り (指数表記は式になる)。
fn number(text: &str) -> Option<Value> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    match unsigned.split_once('.') {
        None if digits(unsigned) => Some(
            text.parse()
                .map(Value::Int)
                .unwrap_or_else(|_| Value::Float(text.parse().unwrap_or(f64::INFINITY))),
        ),
        Some((a, b)) if digits(a) && digits(b) => text.parse().ok().map(Value::Float),
        _ => None,
    }
}

/// ソースのままの文字列 (引用符つき、または heredoc) を値にする。
fn decode_string(raw: &str, env: Env) -> Result<String, String> {
    if let Some(rest) = raw.strip_prefix("<<") {
        let indented = rest.starts_with('-');
        let after = rest.split_once('\n').map_or("", |(_, after)| after);
        let body = &after[..after.rfind('\n').map_or(0, |i| i + 1)];
        if !indented {
            return decode_template(body, false, Some(env));
        }
        let lines = || body.split_inclusive('\n');
        let blank = |line: &str| line.trim().is_empty();
        let indent = lines()
            .filter(|line| !blank(line))
            .map(|line| line.len() - line.trim_start_matches([' ', '\t']).len())
            .min()
            .unwrap_or(0);
        let body: String = lines()
            .map(|line| if blank(line) { "\n" } else { &line[indent..] })
            .collect();
        return decode_template(&body, false, Some(env));
    }
    let inner = raw
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .ok_or_else(|| format!("expressions are not supported: {}", short(raw)))?;
    if inner.contains('\n') {
        return Err("newline in quoted string (use \\n or a heredoc)".into());
    }
    decode_template(inner, true, Some(env))
}

/// エスケープと `${env...}` を解決する。`env` が None なら展開を許さない。
fn decode_template(text: &str, escapes: bool, env: Option<Env>) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(['\\', '$', '%']) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if rest.starts_with("$${") || rest.starts_with("%%{") {
            out.push_str(&rest[1..3]);
            rest = &rest[3..];
        } else if rest.starts_with('\\') {
            let (ch, len) = escape(rest);
            if !escapes {
                out.push_str(&rest[..len]);
            } else {
                out.push(ch?);
            }
            rest = &rest[len..];
        } else if rest.starts_with("${") || rest.starts_with("%{") {
            let found = env.and_then(|env| env_call(rest).map(|call| (env, call)));
            let Some((env, (name, default, len))) = found else {
                return Err(format!(
                    "unsupported interpolation \"{}\" (only ${{env.NAME}} and \
                     ${{env(\"NAME\", \"default\")}}; write $${{ for a literal ${{)",
                    shorten(rest, 30)
                ));
            };
            match (env(name), default) {
                (Some(value), _) => out.push_str(&value),
                (None, Some(default)) => out.push_str(&decode_template(default, true, None)?),
                (None, None) => {
                    return Err(format!(
                        "environment variable \"{}\" is not set",
                        short(name)
                    ));
                }
            }
            rest = &rest[len..];
        } else {
            out.push_str(&rest[..1]);
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// `\` で始まるエスケープの文字と長さ。
fn escape(text: &str) -> (Result<char, String>, usize) {
    let Some(c) = text[1..].chars().next() else {
        return (Err("invalid escape sequence '\\\\'".into()), 1);
    };
    let plain = |ch| (Ok(ch), 2);
    let width = match c {
        'n' => return plain('\n'),
        'r' => return plain('\r'),
        't' => return plain('\t'),
        '"' => return plain('"'),
        '\\' => return plain('\\'),
        'u' => 4,
        'U' => 8,
        _ => 0,
    };
    let hex = text
        .get(2..2 + width)
        .filter(|h| width > 0 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    if let Some(hex) = hex {
        let code = u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
        let token = &text[..2 + width];
        return (
            code.ok_or_else(|| format!("invalid unicode escape {token}")),
            2 + width,
        );
    }
    let len = 1 + c.len_utf8();
    let message = format!("invalid escape sequence {}", repr_str(&text[..len]));
    (Err(message), len)
}

/// `${env.NAME}` か `${env("NAME", "default")}` を読み、(名前, 既定値, 長さ) を返す。
fn env_call(text: &str) -> Option<(&str, Option<&str>, usize)> {
    let space = |s: &'_ str| -> usize { s.len() - s.trim_start().len() };
    let skip = |s: &mut &str| *s = &s[space(s)..];
    let mut rest = text.strip_prefix("${")?;
    skip(&mut rest);
    rest = rest.strip_prefix("env")?;
    let name;
    let mut default = None;
    if let Some(after) = rest.strip_prefix('.') {
        let end = after
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        name = &after[..end];
        if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return None;
        }
        rest = &after[end..];
    } else {
        rest = rest.strip_prefix('(')?;
        skip(&mut rest);
        rest = rest.strip_prefix('"')?;
        let end = rest.find(['"', '\\', '$', '}'])?;
        name = &rest[..end];
        rest = rest[end..].strip_prefix('"')?;
        if name.is_empty() {
            return None;
        }
        skip(&mut rest);
        if let Some(after) = rest.strip_prefix(',') {
            rest = after;
            skip(&mut rest);
            rest = rest.strip_prefix('"')?;
            let mut chars = rest.char_indices();
            let end = loop {
                match chars.next()? {
                    (i, '"') => break i,
                    (_, '\\') => {
                        chars.next()?;
                    }
                    _ => {}
                }
            };
            default = Some(&rest[..end]);
            rest = &rest[end + 1..];
            skip(&mut rest);
        }
        rest = rest.strip_prefix(')')?;
    }
    skip(&mut rest);
    rest = rest.strip_prefix('}')?;
    Some((name, default, text.len() - rest.len()))
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Json<'a> {
    source: &'a str,
    duplicates: &'a RefCell<Vec<String>>,
}

impl<'de> DeserializeSeed<'de> for Json<'_> {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Json<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Int(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Int(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Value::Float(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::Str(v.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self)? {
            items.push(item);
        }
        Ok(Value::List(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Entries::default();
        let mut duplicates = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(self)?;
            match out.slot(&key) {
                Some(slot) => {
                    *slot = value;
                    duplicates.push(format!(
                        "{}: duplicate key \"{}\"",
                        self.source,
                        short(&key)
                    ));
                }
                None => out.push(key, value),
            }
        }
        self.duplicates.borrow_mut().append(&mut duplicates);
        Ok(Value::Map(out.list, false))
    }
}

fn parse_json(text: &str, source: &str, errors: &mut Vec<String>) -> Result<Value, ConfigError> {
    let duplicates = RefCell::new(Vec::new());
    let seed = Json {
        source,
        duplicates: &duplicates,
    };
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let data = seed
        .deserialize(&mut deserializer)
        .and_then(|data| deserializer.end().map(|()| data))
        .map_err(|e| {
            let message = e.to_string();
            if message.starts_with("recursion limit") {
                return too_deep(source);
            }
            let message = message.split(" at line ").next().unwrap_or_default();
            ConfigError(vec![format!(
                "{source}:{}:{}: syntax error: {message}",
                e.line(),
                e.column()
            )])
        })?;
    errors.append(&mut duplicates.borrow_mut());
    Ok(data)
}

// ---------------------------------------------------------------------------
// スキーマ
// ---------------------------------------------------------------------------

/// 値を正規化して返すか、誤りの説明を返す。
type Convert = fn(&Value) -> Result<Value, String>;
type After = fn(&mut Value, &[String], &mut Vec<String>);
type Fields = &'static [(&'static str, Kind)];

#[derive(Clone, Copy)]
enum Kind {
    Scalar(Convert),
    /// 文字列 1 つは 1 要素のリストにする
    List(Convert),
    Compression,
    /// (キーの検査, キーの呼び名, 値)
    Map(fn(&str) -> bool, &'static str, Convert),
    Block(Fields, After),
    /// 空でも書いた以上は有効にするブロック
    Enabled(Fields),
    /// ラベルの付いた、繰り返せるブロック
    Labelled(Fields, After),
}

fn nothing(_: &mut Value, _: &[String], _: &mut Vec<String>) {}

fn report(errors: &mut Vec<String>, path: &[String], message: &str) -> Value {
    errors.push(if path.is_empty() {
        message.to_owned()
    } else {
        format!("{}: {message}", path.join(" > "))
    });
    Value::Skip
}

fn child(path: &[String], name: impl Into<String>) -> Vec<String> {
    let mut path = path.to_vec();
    path.push(name.into());
    path
}

fn to_str(value: &Value) -> Result<&str, String> {
    match value {
        Value::Str(s) if s.contains('\0') => Err("must not contain NUL".into()),
        Value::Str(s) => Ok(s),
        other => Err(format!("expected a string, got {}", shown(other))),
    }
}

/// 空でない 1 行の文字列。
fn to_name(value: &Value) -> Result<&str, String> {
    let text = to_str(value)?;
    if text.trim().is_empty() || text.contains(['\r', '\n']) {
        return Err(format!(
            "expected a non-empty single-line string, got {}",
            shown(value)
        ));
    }
    Ok(text)
}

fn string(value: &Value) -> Result<Value, String> {
    to_str(value).map(|s| Value::Str(s.to_owned()))
}

fn name(value: &Value) -> Result<Value, String> {
    to_name(value).map(|s| Value::Str(s.to_owned()))
}

fn boolean(value: &Value) -> Result<Value, String> {
    // 環境変数から来た値は文字列になる
    let parsed = match value {
        Value::Bool(b) => Some(*b),
        Value::Str(s) => match s.trim().to_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    };
    parsed
        .map(Value::Bool)
        .ok_or_else(|| format!("expected true or false, got {}", shown(value)))
}

fn parsed_int(value: &Value) -> Option<i128> {
    match value {
        Value::Int(n) => Some(*n),
        Value::Str(s) => {
            let text = s.trim();
            let digits = text.strip_prefix('-').unwrap_or(text);
            let valid =
                (1..=18).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
            valid.then(|| text.parse().ok()).flatten()
        }
        _ => None,
    }
}

fn integer(value: &Value, minimum: i128, maximum: Option<i128>) -> Result<Value, String> {
    let n =
        parsed_int(value).ok_or_else(|| format!("expected an integer, got {}", shown(value)))?;
    if n < minimum || maximum.is_some_and(|max| n > max) {
        let bounds = match maximum {
            Some(max) => format!("{minimum}-{max}"),
            None => format!(">= {minimum}"),
        };
        return Err(format!("must be {bounds}, got {n}"));
    }
    // usize などへ入らない値は上限に丸める
    Ok(Value::Int(n.min(i64::MAX.into())))
}

fn positive_int(value: &Value) -> Result<Value, String> {
    integer(value, 1, None)
}

fn non_negative_int(value: &Value) -> Result<Value, String> {
    integer(value, 0, None)
}

fn port(value: &Value) -> Result<Value, String> {
    integer(value, 1, Some(65535))
}

/// 数字の並びと単位に分ける。
fn split_unit(text: &str) -> (&str, &str) {
    let end = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    (&text[..end], text[end..].trim_start())
}

/// 秒数にする。
fn parse_duration(value: &Value) -> Option<f64> {
    match value {
        Value::Int(n) if *n >= 0 => Some(*n as f64),
        Value::Float(f) if *f >= 0.0 || f.is_nan() => Some(*f),
        Value::Str(s) => {
            let text = s.trim().to_lowercase();
            let (number, unit) = split_unit(&text);
            let mut parts = number.split('.');
            let well_formed = parts.clone().count() <= 2 && parts.all(|p| !p.is_empty());
            let unit = match unit {
                "ms" => 0.001,
                "" | "s" => 1.0,
                "m" => 60.0,
                "h" => 3600.0,
                "d" => 86400.0,
                _ => return None,
            };
            Some(number.parse::<f64>().ok().filter(|_| well_formed)? * unit)
        }
        _ => None,
    }
}

fn duration(value: &Value, positive: bool) -> Result<Value, String> {
    let invalid = || {
        let mut out = String::from("invalid duration: ");
        repr(value, &mut out);
        out.replace('\n', "\\n")
    };
    if !matches!(value, Value::Str(_) | Value::Int(_) | Value::Float(_)) {
        return Err(format!("invalid duration: {}", shown(value)));
    }
    let secs = parse_duration(value).ok_or_else(invalid)?;
    if !secs.is_finite() || (positive && secs <= 0.0) {
        let wanted = if positive { "positive" } else { "finite" };
        return Err(format!("duration must be {wanted}, got {}", shown(value)));
    }
    Ok(Value::Float(secs))
}

fn ttl(value: &Value) -> Result<Value, String> {
    duration(value, false)
}

fn timeout(value: &Value) -> Result<Value, String> {
    duration(value, true)
}

fn size(value: &Value, minimum: u64) -> Result<Value, String> {
    let invalid = || format!("invalid size: {}", shown(value));
    let bytes = match value {
        Value::Int(n) => u64::try_from((*n).min(u64::MAX.into())).map_err(|_| invalid())?,
        Value::Str(s) => {
            let text = s.trim().to_lowercase();
            let (number, unit) = split_unit(&text);
            let scale: u64 = match unit {
                "" | "b" => 1,
                "k" | "kb" => 1 << 10,
                "m" | "mb" => 1 << 20,
                "g" | "gb" => 1 << 30,
                _ => return Err(invalid()),
            };
            if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            number.parse().unwrap_or(u64::MAX).saturating_mul(scale)
        }
        _ => return Err(invalid()),
    };
    if bytes < minimum {
        return Err(format!("size must be >= {minimum}, got {}", shown(value)));
    }
    Ok(Value::Int(bytes.into()))
}

fn any_size(value: &Value) -> Result<Value, String> {
    size(value, 0)
}

fn positive_size(value: &Value) -> Result<Value, String> {
    size(value, 1)
}

fn choose(value: &Value, choices: &[&str], normalize: fn(&str) -> String) -> Result<Value, String> {
    let text = normalize(to_str(value)?);
    if !choices.contains(&text.as_str()) {
        return Err(format!(
            "must be one of {}; got {}",
            choices.join(", "),
            shown(value)
        ));
    }
    Ok(Value::Str(text))
}

fn log_level(value: &Value) -> Result<Value, String> {
    let levels = [
        "DEBUG", "INFO", "WARNING", "WARN", "ERROR", "CRITICAL", "FATAL",
    ];
    choose(value, &levels, str::to_uppercase)
}

fn tls_version(value: &Value) -> Result<Value, String> {
    let versions = [
        "TLS1", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3", "TLSV1", "TLSV1.0", "TLSV1.1", "TLSV1.2",
        "TLSV1.3",
    ];
    choose(value, &versions, |v| {
        v.trim().to_uppercase().replace(['_', '-'], ".")
    })
}

fn route_type(value: &Value) -> Result<Value, String> {
    let types = ["static", "proxy", "raw", "redirect", "fastcgi", "status"];
    choose(value, &types, str::to_owned)
}

fn method(value: &Value) -> Result<Value, String> {
    let methods = ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"];
    choose(value, &methods, str::to_uppercase)
}

fn compression_method(value: &Value) -> Result<Value, String> {
    let text = to_str(value)?.trim().to_lowercase();
    if text != "gzip" && text != "zstd" {
        return Err(format!("must be one of gzip, zstd; got {}", shown(value)));
    }
    Ok(Value::Str(text))
}

fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_param_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn header_value(value: &Value) -> Result<Value, String> {
    let text = match value {
        Value::Int(n) => n.to_string(),
        other => to_str(other)?.to_owned(),
    };
    if text.contains(['\r', '\n']) {
        return Err("header value must not contain CR or LF".into());
    }
    Ok(Value::Str(text))
}

fn header_name(value: &Value) -> Result<Value, String> {
    let text = to_str(value)?;
    if !is_token(text) {
        return Err(format!("invalid header name {}", shown(value)));
    }
    Ok(Value::Str(text.to_owned()))
}

/// IP か CIDR を `Network::parse` が読める形にする。IPv4 はネットマスク表記も受け付ける。
fn canonical_cidr(text: &str) -> Option<String> {
    if Network::parse(text).is_some() {
        return Some(text.to_owned());
    }
    let (ip, mask) = text.split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let mask = mask.parse::<Ipv4Addr>().ok()?.to_bits();
    let contiguous = |m: u32| m.leading_ones() + m.trailing_zeros() == 32;
    let prefix = if contiguous(mask) {
        mask.leading_ones()
    } else if contiguous(!mask) {
        mask.leading_zeros()
    } else {
        return None;
    };
    Some(format!("{ip}/{prefix}"))
}

fn cidr(value: &Value) -> Result<Value, String> {
    canonical_cidr(to_str(value)?.trim())
        .map(Value::Str)
        .ok_or_else(|| format!("invalid IP address or CIDR: {}", shown(value)))
}

pub fn is_hostname(text: &str) -> bool {
    let text = text.strip_suffix('.').unwrap_or(text);
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    text.len() <= 253
        && text.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.first().is_some_and(|&b| word(b))
                && bytes.last().is_some_and(|&b| word(b))
                && bytes.iter().all(|&b| word(b) || b == b'-')
        })
}

fn ssrf_entry(value: &Value) -> Result<Value, String> {
    let text = to_str(value)?.trim();
    // 数字とドットだけのものは、壊れた IPv4 をホスト名として通さない
    let numeric = text.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if is_hostname(text) && !numeric {
        return Ok(Value::Str(text.to_owned()));
    }
    canonical_cidr(text).map(Value::Str).ok_or_else(|| {
        format!(
            "expected an IP address, CIDR or hostname, got {}",
            shown(value)
        )
    })
}

fn is_upstream(url: &str) -> bool {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once(':') else {
        return false;
    };
    let Some(rest) = rest.strip_prefix("//") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let netloc = rest.split(['/', '?', '#']).next().unwrap_or("");
    if netloc.contains('[') != netloc.contains(']') {
        return false;
    }
    let host_port = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let (host, port) = if netloc.contains('[') {
        let Some((host, after)) = host_port.strip_prefix('[').and_then(|h| h.split_once(']'))
        else {
            return false;
        };
        let address = host.split('%').next().unwrap_or("");
        if address.parse::<Ipv6Addr>().is_err() || !(after.is_empty() || after.starts_with(':')) {
            return false;
        }
        (host, after.strip_prefix(':').unwrap_or(""))
    } else {
        host_port.split_once(':').unwrap_or((host_port, ""))
    };
    let port_ok = port.is_empty()
        || (port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p != 0));
    !host.is_empty() && port_ok
}

fn upstream(value: &Value) -> Result<Value, String> {
    let text = to_name(value)?;
    if !is_upstream(text) {
        return Err(format!(
            "must be an http(s) URL with a host, got {}",
            shown(value)
        ));
    }
    Ok(Value::Str(text.to_owned()))
}

pub fn parse_address(text: &str) -> Option<Address> {
    if let Some(path) = text.strip_prefix("unix:") {
        return path
            .starts_with('/')
            .then(|| Address::Unix(path.to_owned()));
    }
    let (host, port) = text.rsplit_once(':')?;
    let host = match host.strip_prefix('[') {
        Some(rest) => rest.strip_suffix(']').filter(|h| {
            !h.is_empty() && h.chars().all(|c| c.is_alphanumeric() || ":.%_".contains(c))
        })?,
        None => Some(host).filter(|h| {
            !h.is_empty() && !h.contains(|c: char| c.is_whitespace() || ":/[]".contains(c))
        })?,
    };
    let digits = (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit());
    let port = port.parse::<u16>().ok().filter(|&p| digits && p != 0)?;
    Some(Address::Tcp(host.to_owned(), port))
}

fn fastcgi_address(value: &Value) -> Result<Value, String> {
    let text = to_name(value)?;
    if parse_address(text).is_none() {
        return Err(format!(
            "must be \"unix:/path\" or \"host:port\", got {}",
            shown(value)
        ));
    }
    Ok(Value::Str(text.to_owned()))
}

fn front_controller(value: &Value) -> Result<Value, String> {
    let text = to_name(value)?;
    if !text.starts_with('/') {
        return Err(format!("must start with \"/\", got {}", shown(value)));
    }
    Ok(Value::Str(text.to_owned()))
}

fn extension(value: &Value) -> Result<Value, String> {
    let text = to_name(value)?.trim();
    if !text.starts_with('.') || text.contains('/') {
        return Err(format!(
            "must be an extension like \".php\", got {}",
            shown(value)
        ));
    }
    Ok(Value::Str(text.to_owned()))
}

/// 決まった形の文字列だけを通す。
fn shaped(value: &Value, wanted: &str, ok: impl Fn(&str) -> bool) -> Result<Value, String> {
    let text = to_str(value)?.trim();
    if !ok(text) {
        return Err(format!("must be {wanted}, got {}", shown(value)));
    }
    Ok(Value::Str(text.to_owned()))
}

/// 負荷分散の方式。HAProxy と nginx の名前でも書ける。
fn balance(value: &Value) -> Result<Value, String> {
    let text = to_str(value)?.trim().to_ascii_lowercase().replace('-', "_");
    let text = match text.as_str() {
        "roundrobin" | "static_rr" | "rr" => "round_robin",
        "leastconn" => "least_conn",
        "leasttime" => "least_time",
        "source" | "ip_hash" => "client_ip",
        "uri" => "hash",
        other => other,
    };
    let known = [
        "round_robin",
        "least_conn",
        "least_time",
        "random",
        "first",
        "client_ip",
        "hash",
    ];
    if !known.contains(&text) {
        let known = known.join(", ");
        return Err(format!("must be one of {known}; got {}", shown(value)));
    }
    Ok(Value::Str(text.to_owned()))
}

fn member_address(value: &Value) -> Result<Value, String> {
    shaped(value, "\"host:port\" or \"unix:/path\"", |text| {
        parse_address(text).is_some()
    })
}

fn cookie_name(value: &Value) -> Result<Value, String> {
    shaped(value, "a cookie name", is_token)
}

fn cookie_path(value: &Value) -> Result<Value, String> {
    shaped(value, "a path starting with \"/\"", |text| {
        text.starts_with('/') && !text.contains(|c: char| c == ';' || c.is_control())
    })
}

fn request_path(value: &Value) -> Result<Value, String> {
    shaped(value, "a path starting with \"/\"", |text| {
        text.starts_with('/') && text.bytes().all(|b| b.is_ascii_graphic())
    })
}

/// "200" か "200-399"。
fn parse_statuses(text: &str) -> Option<(u16, u16)> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let number = |t: &str| t.trim().parse().ok().filter(|n| (100..=599).contains(n));
    let range: (u16, u16) = (number(first)?, number(last)?);
    (range.0 <= range.1).then_some(range)
}

fn status_range(value: &Value) -> Result<Value, String> {
    let text = match value {
        Value::Int(n) => Value::Str(n.to_string()),
        other => other.clone(),
    };
    shaped(
        &text,
        "a status like 200 or a range like \"200-399\"",
        |t| parse_statuses(t).is_some(),
    )
}

fn error_status(value: &Value) -> Result<Value, String> {
    integer(value, 400, Some(599))
}

fn retry_condition(value: &Value) -> Result<Value, String> {
    let text = match value {
        Value::Int(n) => Value::Str(n.to_string()),
        other => other.clone(),
    };
    shaped(&text, "\"error\", \"timeout\" or a status like 502", |t| {
        matches!(t, "error" | "timeout") || t.len() == 3 && parse_statuses(t).is_some()
    })
}

/// "10r/s" か "30r/m"。1 秒あたりの数にする。
pub fn parse_rate(text: &str) -> Option<f64> {
    let (count, unit) = text.trim().split_once("r/")?;
    let seconds = match unit {
        "s" => 1.0,
        "m" => 60.0,
        _ => return None,
    };
    let count = count.parse::<u32>().ok().filter(|&n| n > 0)?;
    Some(f64::from(count) / seconds)
}

fn rate(value: &Value) -> Result<Value, String> {
    shaped(value, "a rate like \"10r/s\" or \"30r/m\"", |text| {
        parse_rate(text).is_some()
    })
}

fn satisfy(value: &Value) -> Result<Value, String> {
    choose(value, &["all", "any"], str::to_lowercase)
}

fn is_cached_status(text: &str) -> bool {
    let is_error = |code: u16| ERROR_STATUSES.contains(&code);
    text == "any"
        || text.len() == 3 && parse_statuses(text).is_some_and(|(code, _)| !is_error(code))
}

/// "404" か "500 502"。
fn is_error_statuses(text: &str) -> bool {
    let mut words = text.split_whitespace().peekable();
    let ok = |w: &str| w.len() == 3 && parse_statuses(w).is_some_and(|(n, _)| n >= 300);
    words.peek().is_some() && words.all(ok)
}

fn is_page_target(text: &str) -> bool {
    text.starts_with('/') || text.starts_with('@') || is_upstream(text)
}

/// "/404.html" か "=200 /empty.json"。
fn error_target(value: &Value) -> Result<Value, String> {
    let wanted = "a path, a named route, a URL, or \"=200 /path\"";
    shaped(value, wanted, |text| match text.strip_prefix('=') {
        Some(rest) => rest.split_once(' ').is_some_and(|(code, target)| {
            (code.is_empty() || parse_statuses(code).is_some()) && is_page_target(target.trim())
        }),
        None => is_page_target(text),
    })
}

fn address(value: &Value) -> Result<Value, String> {
    shaped(value, "an IP address", |text| {
        text.parse::<IpAddr>().is_ok()
    })
}

/// "example.com"、"*.example.com"、"www.example.*"、"~正規表現"。
pub fn host_pattern(text: &str) -> Result<HostPattern, String> {
    if let Some(regex) = text.strip_prefix('~') {
        return Pattern::new(regex, true).map(HostPattern::Regex);
    }
    let lowered = text.to_ascii_lowercase();
    if let Some(rest) = lowered.strip_prefix("*.").filter(|r| is_hostname(r)) {
        return Ok(HostPattern::Suffix(format!(".{rest}")));
    }
    if let Some(rest) = lowered.strip_suffix(".*").filter(|r| is_hostname(r)) {
        return Ok(HostPattern::Prefix(format!("{rest}.")));
    }
    let bare = lowered.trim_matches(['[', ']']);
    if is_hostname(&lowered) || bare.parse::<Ipv6Addr>().is_ok() {
        return Ok(HostPattern::Exact(lowered));
    }
    Err(format!("invalid server name \"{}\"", short(text)))
}

fn server_name(value: &Value) -> Result<Value, String> {
    let text = to_name(value)?.trim();
    host_pattern(text)?;
    Ok(Value::Str(text.to_owned()))
}

fn param_value(value: &Value) -> Result<Value, String> {
    match value {
        Value::Int(n) => Ok(Value::Str(n.to_string())),
        other => string(other),
    }
}

fn redirect_code(value: &Value) -> Result<Value, String> {
    let number = match value {
        Value::Str(s) => {
            let text = s.trim();
            let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| text.parse::<i128>().ok()).flatten()
        }
        Value::Int(n) => Some(*n),
        _ => None,
    };
    match number {
        Some(n) if [301, 302, 303, 307, 308].contains(&n) => Ok(Value::Int(n)),
        Some(n) => Err(format!("must be one of 301, 302, 303, 307, 308; got {n}")),
        None => Err(format!(
            "must be one of 301, 302, 303, 307, 308; got {}",
            shown(value)
        )),
    }
}

fn status_code(value: &Value) -> Result<Value, String> {
    integer(value, 200, Some(599))
}

fn require(out: &Value, keys: &[&str], path: &[String], errors: &mut Vec<String>) {
    for key in keys {
        if out.get(key).is_none() {
            report(errors, path, &format!("missing required key \"{key}\""));
        }
    }
}

fn backend_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    require(out, &["upstream"], path, errors);
}

fn fastcgi_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    require(out, &["address"], path, errors);
}

fn respond_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    require(out, &["status", "body"], path, errors);
}

fn redirect_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    require(out, &["url", "code"], path, errors);
}

fn security_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    // 制限したつもりの設定が、誰にでも公開されたまま動くのを防ぐ
    let restricts = matches!(out.get("ip_allow"), Some(Value::List(items))
        if !items.is_empty() && !items.iter().any(|v| matches!(v, Value::Skip)));
    if restricts && !out.flag("deny_all", false) {
        report(
            errors,
            &child(path, "ip_allow"),
            "has no effect without deny_all = true",
        );
    }
}

fn pool_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    let members = out.get("server").map(Value::entries).unwrap_or_default();
    if members.is_empty() && out.strings("servers").is_empty() {
        report(errors, path, "needs at least one server");
    }
    for (label, member) in members {
        if member.get("address").is_none() && parse_address(label).is_none() {
            let path = child(path, format!("server \"{}\"", short(label)));
            report(errors, &path, "missing required key \"address\"");
        }
    }
    if out.get("hash_key").is_some() && out.text("balance").as_deref() != Some("hash") {
        let path = child(path, "hash_key");
        report(errors, &path, "has no effect without balance = \"hash\"");
    }
}

fn auth_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    require(out, &["users_file"], path, errors);
}

fn rate_limit_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    require(out, &["rate"], path, errors);
}

fn tls_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    if out.flag("enabled", false) {
        require(out, &["cert", "key"], path, errors);
    }
}

fn route_after(out: &mut Value, path: &[String], errors: &mut Vec<String>) {
    let kind = match out.get("type") {
        None => "static",
        Some(Value::Str(s)) => s,
        Some(_) => return,
    };
    let needed = match kind {
        "proxy" => Some("backend"),
        "fastcgi" => Some("fastcgi"),
        "raw" => Some("respond"),
        "redirect" => Some("redirect"),
        _ => None,
    };
    if let Some(needed) = needed
        && out.get(needed).is_none()
    {
        let message = format!("route type \"{kind}\" requires a \"{needed}\" block");
        report(errors, path, &message);
    }
    if out.get("root").is_some() && out.get("alias").is_some() {
        report(
            errors,
            path,
            "\"root\" and \"alias\" cannot be used together",
        );
    }
    if let Some(cache) = out.get("cache")
        && cache.flag("strip_set_cookie", false)
        && !cache.flag("strip_cookies", false)
    {
        report(
            errors,
            &child(path, "cache"),
            "strip_set_cookie requires strip_cookies = true",
        );
    }
    if let Some(last) = out.strings("try_files").last()
        && !(last.starts_with('/')
            || last.starts_with('@')
            || parse_fallback_status(last).is_some())
    {
        let path = child(path, "try_files");
        report(
            errors,
            &path,
            "must end with a path, \"@name\" or a status like \"=404\"",
        );
    }
    if out.get("cache").is_some() && kind != "proxy" && kind != "fastcgi" {
        report(
            errors,
            path,
            "\"cache\" is only allowed on proxy and fastcgi routes",
        );
    }
}

const HEADERS: Kind = Kind::Block(
    &[
        ("add", Kind::Map(is_token, "header name", header_value)),
        ("set", Kind::Map(is_token, "header name", header_value)),
        ("remove", Kind::List(header_name)),
    ],
    nothing,
);

const LOGGING: Kind = Kind::Block(
    &[
        ("level", Kind::Scalar(log_level)),
        ("app_name", Kind::Scalar(name)),
        ("log_dir", Kind::Scalar(name)),
        ("error_log_file", Kind::Scalar(name)),
        ("access_log_file", Kind::Scalar(name)),
        ("max_bytes", Kind::Scalar(positive_size)),
        ("backup_count", Kind::Scalar(non_negative_int)),
        ("access_format", Kind::Scalar(string)),
        ("access_datefmt", Kind::Scalar(string)),
        ("access_logger_name", Kind::Scalar(name)),
        ("output", Kind::Scalar(string)),
        ("format", Kind::Scalar(string)),
    ],
    nothing,
);

const GLOBAL: Kind = Kind::Block(
    &[
        ("worker_processes", Kind::Scalar(positive_int)),
        ("max_connections", Kind::Scalar(positive_int)),
        ("max_connections_per_ip", Kind::Scalar(positive_int)),
        ("timeout", Kind::Scalar(timeout)),
        ("timeout_keepalive", Kind::Scalar(timeout)),
        ("graceful_timeout", Kind::Scalar(ttl)),
        ("ban_list_file", Kind::Scalar(name)),
        ("max_body_size", Kind::Scalar(positive_size)),
        ("compression_methods", Kind::Compression),
        ("logging", LOGGING),
        (
            "file_cache",
            Kind::Block(
                &[
                    ("max_size", Kind::Scalar(any_size)),
                    ("max_file_size", Kind::Scalar(any_size)),
                    ("revalidate", Kind::Scalar(ttl)),
                ],
                nothing,
            ),
        ),
        (
            "response_cache",
            Kind::Block(
                &[
                    ("max_size", Kind::Scalar(any_size)),
                    ("max_object_size", Kind::Scalar(any_size)),
                ],
                nothing,
            ),
        ),
        (
            "admin",
            Kind::Block(
                &[
                    ("enabled", Kind::Scalar(boolean)),
                    ("socket", Kind::Scalar(name)),
                ],
                nothing,
            ),
        ),
        (
            "global",
            Kind::Block(&[("ban_list_file", Kind::Scalar(name))], nothing),
        ),
    ],
    nothing,
);

const UPSTREAM_TLS: Kind = Kind::Block(
    &[
        ("verify", Kind::Scalar(boolean)),
        ("name", Kind::Scalar(name)),
        ("ca", Kind::Scalar(name)),
    ],
    nothing,
);

const RETRY: Kind = Kind::Block(
    &[
        ("on", Kind::List(retry_condition)),
        ("non_idempotent", Kind::Scalar(boolean)),
        ("tries", Kind::Scalar(non_negative_int)),
        ("timeout", Kind::Scalar(ttl)),
    ],
    nothing,
);

const POOL_FIELDS: Fields = &[
    ("balance", Kind::Scalar(balance)),
    ("hash_key", Kind::Scalar(name)),
    ("servers", Kind::List(member_address)),
    (
        "server",
        Kind::Labelled(
            &[
                ("address", Kind::Scalar(member_address)),
                ("weight", Kind::Scalar(positive_int)),
                ("max_fails", Kind::Scalar(non_negative_int)),
                ("fail_timeout", Kind::Scalar(timeout)),
                ("max_connections", Kind::Scalar(non_negative_int)),
                ("backup", Kind::Scalar(boolean)),
                ("down", Kind::Scalar(boolean)),
            ],
            nothing,
        ),
    ),
    (
        "sticky",
        Kind::Enabled(&[
            ("enabled", Kind::Scalar(boolean)),
            ("cookie", Kind::Scalar(cookie_name)),
            ("max_age", Kind::Scalar(ttl)),
            ("path", Kind::Scalar(cookie_path)),
        ]),
    ),
    (
        "health_check",
        Kind::Enabled(&[
            ("enabled", Kind::Scalar(boolean)),
            ("path", Kind::Scalar(request_path)),
            ("host", Kind::Scalar(header_value)),
            ("interval", Kind::Scalar(timeout)),
            ("timeout", Kind::Scalar(timeout)),
            ("rise", Kind::Scalar(positive_int)),
            ("fall", Kind::Scalar(positive_int)),
            ("status", Kind::List(status_range)),
        ]),
    ),
];

const POOL: Kind = Kind::Labelled(POOL_FIELDS, pool_after);

const BACKEND: Kind = Kind::Block(
    &[
        ("upstream", Kind::Scalar(upstream)),
        ("connect_timeout", Kind::Scalar(timeout)),
        ("timeout", Kind::Scalar(timeout)),
        ("preserve_path", Kind::Scalar(boolean)),
        ("hide_headers", Kind::List(header_name)),
        ("buffering", Kind::Scalar(boolean)),
        ("websocket", Kind::Scalar(boolean)),
        ("tunnel_timeout", Kind::Scalar(timeout)),
        ("intercept_errors", Kind::Scalar(boolean)),
        ("tls", UPSTREAM_TLS),
        ("retry", RETRY),
        ("headers", HEADERS),
        ("rewrite_url", Kind::Scalar(name)),
        ("ssrf_allow", Kind::List(ssrf_entry)),
    ],
    backend_after,
);

const FASTCGI: Kind = Kind::Block(
    &[
        ("address", Kind::Scalar(fastcgi_address)),
        ("root", Kind::Scalar(name)),
        ("index", Kind::Scalar(name)),
        ("front_controller", Kind::Scalar(front_controller)),
        ("script_extensions", Kind::List(extension)),
        (
            "params",
            Kind::Map(is_param_name, "parameter name", param_value),
        ),
        ("connect_timeout", Kind::Scalar(timeout)),
        ("timeout", Kind::Scalar(timeout)),
        ("max_connections", Kind::Scalar(positive_int)),
        ("keep_alive", Kind::Scalar(boolean)),
        ("check_script", Kind::Scalar(boolean)),
        ("intercept_errors", Kind::Scalar(boolean)),
    ],
    fastcgi_after,
);

const CACHE: Kind = Kind::Enabled(&[
    ("enabled", Kind::Scalar(boolean)),
    ("default_ttl", Kind::Scalar(ttl)),
    ("max_ttl", Kind::Scalar(ttl)),
    ("stale_while_revalidate", Kind::Scalar(ttl)),
    ("stale_if_error", Kind::Scalar(ttl)),
    ("include_query", Kind::Scalar(boolean)),
    ("bypass_cookies", Kind::List(name)),
    ("status_ttl", Kind::Map(is_cached_status, "status", ttl)),
    ("ignore_query", Kind::List(name)),
    ("sort_query", Kind::Scalar(boolean)),
    ("key", Kind::List(name)),
    ("bypass", Kind::List(name)),
    ("strip_cookies", Kind::Scalar(boolean)),
    ("strip_set_cookie", Kind::Scalar(boolean)),
    ("ignore_cache_control", Kind::Scalar(boolean)),
    ("purge_allow", Kind::List(cidr)),
]);

const AUTH: Kind = Kind::Block(
    &[
        ("realm", Kind::Scalar(header_value)),
        ("users_file", Kind::Scalar(name)),
    ],
    auth_after,
);

const RATE_LIMIT: Kind = Kind::Block(
    &[
        ("rate", Kind::Scalar(rate)),
        ("burst", Kind::Scalar(non_negative_int)),
        ("nodelay", Kind::Scalar(boolean)),
        ("key", Kind::Scalar(name)),
        ("zone", Kind::Scalar(name)),
        ("status", Kind::Scalar(error_status)),
    ],
    rate_limit_after,
);

const ROUTE_FIELDS: Fields = &[
    ("type", Kind::Scalar(route_type)),
    ("methods", Kind::List(method)),
    ("index", Kind::List(string)),
    ("autoindex", Kind::Scalar(boolean)),
    ("cache_control", Kind::Scalar(header_value)),
    ("headers", HEADERS),
    ("backend", BACKEND),
    (
        "respond",
        Kind::Block(
            &[
                ("status", Kind::Scalar(status_code)),
                ("body", Kind::Scalar(string)),
            ],
            respond_after,
        ),
    ),
    (
        "security",
        Kind::Block(
            &[
                ("deny_all", Kind::Scalar(boolean)),
                ("ip_allow", Kind::List(cidr)),
            ],
            security_after,
        ),
    ),
    (
        "redirect",
        Kind::Block(
            &[
                ("url", Kind::Scalar(name)),
                ("code", Kind::Scalar(redirect_code)),
            ],
            redirect_after,
        ),
    ),
    ("fastcgi", FASTCGI),
    ("cache", CACHE),
    ("allow_dotfiles", Kind::Scalar(boolean)),
    ("root", Kind::Scalar(name)),
    ("alias", Kind::Scalar(name)),
    ("try_files", Kind::List(name)),
    (
        "error_pages",
        Kind::Map(is_error_statuses, "status", error_target),
    ),
    ("internal", Kind::Scalar(boolean)),
    ("max_body_size", Kind::Scalar(positive_size)),
    ("auth", AUTH),
    ("satisfy", Kind::Scalar(satisfy)),
    ("rate_limit", RATE_LIMIT),
];

const SERVER_FIELDS: Fields = &[
    ("host", Kind::Scalar(name)),
    ("server_names", Kind::List(server_name)),
    ("default_server", Kind::Scalar(boolean)),
    ("listen", Kind::List(address)),
    ("compress", Kind::Scalar(boolean)),
    ("default_headers", Kind::Scalar(boolean)),
    ("port", Kind::Scalar(port)),
    ("root", Kind::Scalar(name)),
    (
        "tls",
        Kind::Block(
            &[
                ("enabled", Kind::Scalar(boolean)),
                ("cert", Kind::Scalar(name)),
                ("key", Kind::Scalar(name)),
                ("min_version", Kind::Scalar(tls_version)),
            ],
            tls_after,
        ),
    ),
    ("headers", HEADERS),
    ("http2", Kind::Scalar(boolean)),
    (
        "http3",
        Kind::Enabled(&[
            ("enabled", Kind::Scalar(boolean)),
            ("port", Kind::Scalar(port)),
            ("advertise", Kind::Scalar(boolean)),
            ("alt_svc_max_age", Kind::Scalar(non_negative_int)),
        ]),
    ),
];

/// ブロック (要素 1 つのリスト) とオブジェクトのどちらもキーの並びにする。
fn unwrap<'a>(
    value: &'a Value,
    path: &[String],
    errors: &mut Vec<String>,
) -> Option<&'a [(String, Value)]> {
    let mut value = value;
    if let Value::Bad(message) = value {
        report(errors, path, message);
        return None;
    }
    if let Value::List(items) = value
        && !items.is_empty()
        && items.iter().all(|v| matches!(v, Value::Map(..)))
    {
        if items.len() > 1 {
            let message = format!("may appear only once (found {})", items.len());
            report(errors, path, &message);
            return None;
        }
        value = &items[0];
        // HCL のブロックにラベルが付いていると、本体が 1 段深くなる
        if let Value::Map(entries, false) = value
            && let [(label, Value::Map(_, true))] = entries.as_slice()
        {
            let message = format!("takes no label, got \"{}\"", short(label));
            report(errors, path, &message);
            return None;
        }
    }
    match value {
        Value::Map(entries, _) => Some(entries),
        other => {
            report(
                errors,
                path,
                &format!("expected a block, got {}", shown(other)),
            );
            None
        }
    }
}

fn scalar(convert: Convert, value: &Value, path: &[String], errors: &mut Vec<String>) -> Value {
    if let Value::Bad(message) = value {
        return report(errors, path, message);
    }
    convert(value).unwrap_or_else(|message| report(errors, path, &message))
}

fn check(kind: Kind, value: &Value, path: &[String], errors: &mut Vec<String>) -> Value {
    match kind {
        Kind::Scalar(convert) => scalar(convert, value, path, errors),
        Kind::List(convert) => check_list(convert, value, path, errors),
        // 空リストは「圧縮なし」ではなく既定値に戻ってしまう
        Kind::Compression if matches!(value, Value::List(items) if items.is_empty()) => {
            report(errors, path, "must not be empty (omit it for the default)")
        }
        Kind::Compression => check_list(compression_method, value, path, errors),
        Kind::Map(valid, key_kind, convert) => {
            let Some(entries) = unwrap(value, path, errors) else {
                return Value::Skip;
            };
            let mut out = Vec::new();
            for (key, item) in entries {
                if !valid(key) {
                    let message = format!("invalid {key_kind} \"{}\"", short(key));
                    report(errors, path, &message);
                } else if !matches!(item, Value::Null) {
                    let path = child(path, format!("\"{key}\""));
                    out.push((key.clone(), scalar(convert, item, &path, errors)));
                }
            }
            Value::Map(out, false)
        }
        Kind::Block(fields, after) => match unwrap(value, path, errors) {
            Some(entries) => {
                let mut out = check_fields(fields, entries, path, errors);
                after(&mut out, path, errors);
                out
            }
            None => Value::Skip,
        },
        Kind::Labelled(fields, after) => {
            let (last, parent) = path
                .split_last()
                .map_or(("", path), |(l, p)| (l.as_str(), p));
            let mut out: Vec<(String, Value)> = Vec::new();
            for (label, body) in labelled(value, last, parent, errors) {
                let Some(label) = label.filter(|l| !l.trim().is_empty()) else {
                    report(errors, path, "a label is required");
                    continue;
                };
                let place = child(parent, format!("{last} \"{}\"", short(label)));
                if out.iter().any(|(known, _)| known == label) {
                    report(errors, &place, "duplicate label");
                }
                out.push((
                    label.to_owned(),
                    check(Kind::Block(fields, after), body, &place, errors),
                ));
            }
            Value::Map(out, false)
        }
        Kind::Enabled(fields) => match check(Kind::Block(fields, nothing), value, path, errors) {
            Value::Map(out, _) if out.is_empty() => {
                Value::Map(vec![("enabled".into(), Value::Bool(true))], false)
            }
            out => out,
        },
    }
}

fn check_list(convert: Convert, value: &Value, path: &[String], errors: &mut Vec<String>) -> Value {
    let items = match value {
        Value::Bad(message) => return report(errors, path, message),
        Value::Str(_) => std::slice::from_ref(value),
        Value::List(items) => items,
        other => {
            let message = format!("expected a list, got {}", shown(other));
            return report(errors, path, &message);
        }
    };
    let (last, parent) = path
        .split_last()
        .map_or(("", path), |(l, p)| (l.as_str(), p));
    let out = items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let path = child(parent, format!("{last}[{i}]"));
            scalar(convert, item, &path, errors)
        })
        .collect();
    Value::List(out)
}

fn check_fields(
    fields: Fields,
    entries: &[(String, Value)],
    path: &[String],
    errors: &mut Vec<String>,
) -> Value {
    let mut out = Vec::new();
    for (key, item) in entries {
        match fields.iter().find(|(name, _)| name == key) {
            None => unknown_key(key, fields.iter().map(|f| f.0), path, errors),
            // null は未指定と同じ
            Some(_) if matches!(item, Value::Null) => {}
            Some(&(name, kind)) => {
                let value = check(kind, item, &child(path, name), errors);
                out.push((key.clone(), value));
            }
        }
    }
    Value::Map(out, false)
}

/// Python の difflib.SequenceMatcher と同じ一致文字数。
fn matching(a: &[char], b: &[char]) -> usize {
    let mut best = (0, 0, 0);
    let mut lengths = vec![0; b.len() + 1];
    for (i, x) in a.iter().enumerate() {
        for j in (0..b.len()).rev() {
            lengths[j + 1] = if *x == b[j] { lengths[j] + 1 } else { 0 };
        }
        for j in 0..b.len() {
            let len = lengths[j + 1];
            if len > best.2 {
                best = (i + 1 - len, j + 1 - len, len);
            }
        }
    }
    let (i, j, len) = best;
    if len == 0 {
        return 0;
    }
    len + matching(&a[..i], &b[..j]) + matching(&a[i + len..], &b[j + len..])
}

fn close_match<'a>(word: &str, known: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    const CUTOFF: f64 = 0.6;
    let word: Vec<char> = word.chars().collect();
    known
        .filter_map(|candidate| {
            let other: Vec<char> = candidate.chars().collect();
            let total = (word.len() + other.len()) as f64;
            // 長さだけで届かないものは比べない (長いキーに時間を使わない)
            if 2.0 * (word.len().min(other.len()) as f64) / total < CUTOFF {
                return None;
            }
            let ratio = 2.0 * matching(&other, &word) as f64 / total;
            (ratio >= CUTOFF).then_some((ratio, candidate))
        })
        .max_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(b.1)))
        .map(|found| found.1)
}

fn unknown_key<'a>(
    key: &str,
    known: impl Iterator<Item = &'a str>,
    path: &[String],
    errors: &mut Vec<String>,
) {
    let hint = close_match(key, known)
        .map(|close| format!(" (did you mean \"{close}\"?)"))
        .unwrap_or_default();
    report(
        errors,
        path,
        &format!("unknown key \"{}\"{hint}", short(key)),
    );
}

/// server / route の並びを (ラベル, 本体) にする。ラベル無しブロックは None。
fn labelled<'a>(
    value: &'a Value,
    kind: &str,
    path: &[String],
    errors: &mut Vec<String>,
) -> Vec<(Option<&'a str>, &'a Value)> {
    let mut out = Vec::new();
    if let Value::Bad(message) = value {
        report(errors, &child(path, kind), message);
        return out;
    }
    let entries = match value {
        Value::List(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    for entry in entries {
        match entry {
            Value::Map(_, true) => out.push((None, entry)),
            Value::Map(labels, false) => {
                out.extend(
                    labels
                        .iter()
                        .map(|(label, body)| (Some(label.as_str()), body)),
                );
            }
            other => {
                let message = format!("expected a block, got {}", shown(other));
                report(errors, &child(path, kind), &message);
            }
        }
    }
    out
}

/// "=404" の 404。
pub fn parse_fallback_status(text: &str) -> Option<u16> {
    let code = text.strip_prefix('=')?;
    parse_statuses(code)
        .filter(|_| code.len() == 3)
        .map(|r| r.0)
}

/// ルートのラベルを、照合の方法とパスに分ける。
///
/// nginx の location と同じ記号を使える。記号が無ければ "/" 区切りの前方一致。
fn route_label(label: &str) -> Result<(Matcher, bool, String), String> {
    let label = label.trim();
    if label.starts_with('@') {
        return Ok((Matcher::Named, false, label.to_owned()));
    }
    for (mark, ignore_case) in [("~* ", true), ("~ ", false)] {
        if let Some(regex) = label.strip_prefix(mark) {
            let regex = regex.trim();
            let pattern = Pattern::new(regex, ignore_case)?;
            return Ok((Matcher::Regex(pattern), false, regex.to_owned()));
        }
    }
    if let Some(path) = label.strip_prefix("= ") {
        return Ok((Matcher::Exact, false, path.trim().to_owned()));
    }
    let (first, path) = match label.strip_prefix("^~ ") {
        Some(path) => (true, path),
        None => (false, label),
    };
    Ok((Matcher::Segments, first, normalize_route_path(path)))
}

fn normalize_route_path(path: &str) -> String {
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    match path.trim_end_matches('/') {
        "" => "/".to_owned(),
        trimmed => trimmed.to_owned(),
    }
}

fn check_routes(
    entries: &[(Option<&str>, &Value)],
    path: &[String],
    errors: &mut Vec<String>,
) -> Vec<(String, Value)> {
    let mut routes = Vec::new();
    let mut seen = HashSet::new();
    for &(label, body) in entries {
        let Some(label) = label.filter(|l| !l.trim().is_empty()) else {
            let message = "a path label is required: route \"/path\"";
            report(errors, &child(path, "route"), message);
            continue;
        };
        let route_path = child(path, format!("route \"{}\"", short(label)));
        let (matcher, _, normalized) = match route_label(label) {
            Ok(parts) => parts,
            Err(message) => {
                report(errors, &route_path, &message);
                continue;
            }
        };
        // 要求のパスは復号と正規化をしてから比べるので、次の書き方はどれにも一致しない
        if matches!(matcher, Matcher::Segments | Matcher::Exact)
            && (label.contains(['%', '?', '#', '\\'])
                || !normalized.starts_with('/')
                || normalized[1..].split('/').any(|s| matches!(s, "." | ".."))
                || normalized.contains("//"))
        {
            let message =
                "must be a decoded, normalized path (write \"/my docs\", not \"/my%20docs\")";
            report(errors, &route_path, message);
        }
        let kind = std::mem::discriminant(&matcher);
        if !seen.insert((kind, normalized.clone())) {
            let message = format!("duplicate route path \"{}\"", short(&normalized));
            report(errors, &route_path, &message);
        }
        // route "a" "b" {} は本体が 1 段深くなる
        if let [(key, Value::Map(_, true))] = body.entries()
            && !ROUTE_FIELDS.iter().any(|(name, _)| name == key)
        {
            report(errors, &route_path, "route takes exactly one label");
            continue;
        }
        let route = check(
            Kind::Block(ROUTE_FIELDS, route_after),
            body,
            &route_path,
            errors,
        );
        if matches!(route, Value::Map(..)) {
            // 記号は、組み立てるときにもう一度読む
            let label = match matcher {
                Matcher::Segments if !label.starts_with("^~") => normalized,
                _ => label.to_owned(),
            };
            routes.push((label, route));
        }
    }
    routes
}

fn check_server(
    server_name: &str,
    body: &Value,
    extra_routes: &[(Option<&str>, &Value)],
    errors: &mut Vec<String>,
) -> Option<Value> {
    let path = [format!("server \"{}\"", short(server_name))];
    let data = unwrap(body, &path, errors)?;

    let mut entries = extra_routes.to_vec();
    let mut out = Vec::new();
    for (key, item) in data {
        let field = SERVER_FIELDS.iter().find(|(name, _)| name == key);
        if matches!(item, Value::Null) && (field.is_some() || key == "route") {
            continue;
        }
        if key == "route" {
            entries.extend(labelled(item, "route", &path, errors));
        } else if let Some(&(name, kind)) = field {
            out.push((key.clone(), check(kind, item, &child(&path, name), errors)));
        } else {
            let known = SERVER_FIELDS.iter().map(|f| f.0).chain(["route"]);
            unknown_key(key, known, &path, errors);
        }
    }
    let routes = check_routes(&entries, &path, errors);
    let out = Value::Map(out, false);

    if let Some(http3) = out.get("http3")
        && matches!(http3, Value::Map(..))
        && http3.flag_or_default("enabled")
    {
        let tls_ok = match out.get("tls") {
            Some(tls @ Value::Map(..)) => tls.flag("enabled", false),
            Some(_) => true,
            None => false,
        };
        if !tls_ok {
            report(
                errors,
                &child(&path, "http3"),
                "requires tls.enabled = true",
            );
        }
    }
    if out.get("root").is_none() {
        for (route_path, route) in &routes {
            if route.get("root").is_some() || route.get("alias").is_some() {
                continue;
            }
            let kind = route.get("type").map_or(Some("static"), |v| match v {
                Value::Str(s) => Some(s.as_str()),
                _ => None,
            });
            let message = match kind {
                Some("static") => "static route requires \"root\" in the server block",
                // fastcgi.root があっても、スクリプトの解決には server.root を使う
                Some("fastcgi")
                    if route.get("fastcgi").is_some_and(|f| {
                        matches!(f, Value::Map(..)) && f.flag_or_default("check_script")
                    }) =>
                {
                    "requires \"root\" in the server block or check_script = false"
                }
                _ => continue,
            };
            let route_path = child(&path, format!("route \"{}\"", short(route_path)));
            report(errors, &route_path, message);
        }
    }
    let Value::Map(mut out, _) = out else {
        return None;
    };
    let routes = routes
        .into_iter()
        .map(|(path, route)| Value::Map(vec![(path, route)], false))
        .collect();
    out.push(("route".into(), Value::List(routes)));
    Some(Value::Map(out, false))
}

fn check_ports(servers: &[(String, Value)], errors: &mut Vec<String>) {
    let mut tcp: HashMap<i128, &str> = HashMap::new();
    let mut udp: HashMap<i128, &str> = HashMap::new();
    for (server_name, server) in servers {
        let port = match server.get("port") {
            None => 80,
            Some(Value::Int(n)) => *n,
            Some(_) => continue,
        };
        let mut claims = vec![(&mut tcp, "port", port)];
        if let Some(http3) = server.get("http3")
            && matches!(http3, Value::Map(..))
            && http3.flag_or_default("enabled")
        {
            match http3.get("port") {
                None => claims.push((&mut udp, "HTTP/3 UDP port", port)),
                Some(Value::Int(n)) => claims.push((&mut udp, "HTTP/3 UDP port", *n)),
                Some(_) => {}
            }
        }
        // 名前やアドレスで分け合うものは、組み立てた後に確かめる
        let shares = ["server_names", "default_server", "listen"];
        if shares.iter().any(|key| server.get(key).is_some()) {
            continue;
        }
        for (used, kind, number) in claims {
            let owner = *used.entry(number).or_insert(server_name);
            if !std::ptr::eq(owner, server_name.as_str()) {
                let message = format!(
                    "{kind} {number} is already used by server \"{}\"",
                    short(owner)
                );
                let path = [format!("server \"{}\"", short(server_name))];
                report(errors, &path, &message);
            }
        }
    }
}

/// 検証して正規化した {"global": ..., "server": {名前: ...}} を返す。
fn validate(data: &Value, imported: bool, errors: &mut Vec<String>) -> Value {
    let known = [
        "global",
        "server",
        "route",
        "upstream",
        "include",
        "proxy_host",
        "redirect_host",
        "access_list",
    ];
    for (key, _) in data.entries() {
        if !known.contains(&key.as_str()) {
            unknown_key(key, known.into_iter(), &[], errors);
        }
    }
    let present = |key: &str| data.get(key).filter(|v| !matches!(v, Value::Null));

    let global = present("global").map_or(Value::Null, |global| {
        check(GLOBAL, global, &["global".to_owned()], errors)
    });
    let top_routes = present("route")
        .map(|routes| labelled(routes, "route", &[], errors))
        .unwrap_or_default();
    let declared: Vec<(&str, &Value)> = present("server")
        .map(|servers| labelled(servers, "server", &[], errors))
        .unwrap_or_default()
        .into_iter()
        .map(|(name, body)| (name.unwrap_or("default"), body))
        .collect();

    let mut more = Vec::new();
    for (key, kind) in [("upstream", POOL)].into_iter().chain(proxy_hosts::BLOCKS) {
        if let Some(value) = present(key) {
            more.push((
                key.to_owned(),
                check(kind, value, &[key.to_owned()], errors),
            ));
        }
    }
    let hosts = proxy_hosts::check(&more, errors);
    if declared.is_empty() && !hosts && !imported {
        report(errors, &[], "at least one server block is required");
    }
    if !top_routes.is_empty() && declared.len() != 1 {
        let message = format!(
            "top-level route blocks require exactly one server (found {})",
            declared.len()
        );
        report(errors, &[], &message);
    }

    let mut servers = Entries::default();
    let mut seen = HashSet::new();
    for &(server_name, body) in &declared {
        if server_name.trim().is_empty() {
            report(
                errors,
                &["server".to_owned()],
                "server name must not be empty",
            );
        }
        if !seen.insert(server_name) {
            let path = [format!("server \"{}\"", short(server_name))];
            report(errors, &path, "duplicate server name");
        }
        let extra: &[_] = if declared.len() == 1 {
            &top_routes
        } else {
            &[]
        };
        if let Some(server) = check_server(server_name, body, extra, errors) {
            match servers.slot(server_name) {
                Some(slot) => *slot = server,
                None => servers.push(server_name.to_owned(), server),
            }
        }
    }
    check_ports(&servers.list, errors);
    more.push(("global".into(), global));
    more.push(("server".into(), Value::Map(servers.list, false)));
    Value::Map(more, false)
}

// ---------------------------------------------------------------------------
// 検証済みの木から Config を作る
// ---------------------------------------------------------------------------

fn build(data: &Value) -> Config {
    let global = data
        .get("global")
        .map_or_else(Global::default, build_global);
    let servers = data.get("server").map(Value::entries).unwrap_or_default();
    let pools = data.get("upstream").map(Value::entries).unwrap_or_default();
    let mut config = Config {
        global,
        servers: servers
            .iter()
            .map(|(name, server)| build_server(name, server))
            .collect(),
        pools: pools.iter().map(|(name, v)| build_pool(name, v)).collect(),
        notes: Vec::new(),
    };
    proxy_hosts::build(data, &mut config);
    config
}

fn build_pool(name: &str, v: &Value) -> Pool {
    let member = |address: &str, v: &Value| Member {
        address: parse_address(address).unwrap_or(Address::Unix(String::new())),
        weight: v.number("weight", 1),
        max_fails: v.number("max_fails", 1),
        fail_timeout: v.duration("fail_timeout", Duration::from_secs(10)),
        max_connections: v.number("max_connections", 0),
        backup: v.flag("backup", false),
        down: v.flag("down", false),
    };
    let listed = v.strings("servers");
    let mut members: Vec<_> = listed.iter().map(|a| member(a, &Value::Null)).collect();
    for (label, server) in v.get("server").map(Value::entries).unwrap_or_default() {
        let address = server.text("address").unwrap_or_else(|| label.clone());
        members.push(member(&address, server));
    }
    let enabled = |key: &str| v.get(key).filter(|b| b.flag_or_default("enabled"));
    Pool {
        name: name.to_owned(),
        balance: match v.text("balance").as_deref() {
            Some("least_conn") => Balance::LeastConn,
            Some("least_time") => Balance::LeastTime,
            Some("random") => Balance::Random,
            Some("first") => Balance::First,
            Some("client_ip") => Balance::ClientIp,
            Some("hash") => {
                let key = v.text("hash_key");
                Balance::Hash(Template::lenient(key.as_deref().unwrap_or("$request_uri")))
            }
            _ => Balance::RoundRobin,
        },
        members,
        sticky: enabled("sticky").map(|s| Sticky {
            cookie: s.text("cookie").unwrap_or_else(|| "lb".into()),
            max_age: s
                .get("max_age")
                .map(|_| s.duration("max_age", Duration::ZERO)),
            path: s.text("path").unwrap_or_else(|| "/".into()),
        }),
        health_check: enabled("health_check").map(|h| {
            let statuses = h.strings("status");
            let statuses: Vec<_> = statuses.iter().filter_map(|s| parse_statuses(s)).collect();
            HealthCheck {
                path: h.text("path"),
                host: h.text("host"),
                interval: h.duration("interval", Duration::from_secs(10)),
                timeout: h.duration("timeout", Duration::from_secs(5)),
                rise: h.number("rise", 2),
                fall: h.number("fall", 3),
                statuses: match statuses.is_empty() {
                    true => vec![(200, 399)],
                    false => statuses,
                },
            }
        }),
    }
}

fn build_global(v: &Value) -> Global {
    let d = Global::default();
    let empty = Value::Null;
    let section = |key: &str| v.get(key).unwrap_or(&empty);
    let (logging, files, responses, admin) = (
        section("logging"),
        section("file_cache"),
        section("response_cache"),
        section("admin"),
    );
    let mut compression = Vec::new();
    for method in v.strings("compression_methods") {
        let encoding = if method == "zstd" {
            Encoding::Zstd
        } else {
            Encoding::Gzip
        };
        if !compression.contains(&encoding) {
            compression.push(encoding);
        }
    }
    let dl = Logging::default();
    let df = FileCache::default();
    let dr = ResponseCache::default();
    let da = Admin::default();
    Global {
        user: None,
        worker_processes: v.number("worker_processes", d.worker_processes),
        max_connections: v.number("max_connections", d.max_connections),
        max_connections_per_ip: v.number("max_connections_per_ip", d.max_connections_per_ip),
        timeout: v.duration("timeout", d.timeout),
        timeout_keepalive: v.duration("timeout_keepalive", d.timeout_keepalive),
        graceful_timeout: v.duration("graceful_timeout", d.graceful_timeout),
        max_body_size: v.number("max_body_size", d.max_body_size),
        compression_methods: if compression.is_empty() {
            d.compression_methods
        } else {
            compression
        },
        ban_list_file: v
            .text("ban_list_file")
            .or_else(|| section("global").text("ban_list_file")),
        logging: Logging {
            level: logging
                .text("level")
                .map_or(dl.level, |level| match level.as_str() {
                    "WARN" => "warning".into(),
                    "FATAL" => "critical".into(),
                    other => other.to_lowercase(),
                }),
            app_name: logging.text("app_name").unwrap_or(dl.app_name),
            log_dir: logging.text("log_dir").unwrap_or(dl.log_dir),
            error_log_file: logging.text("error_log_file"),
            access_log_file: logging.text("access_log_file"),
            max_bytes: logging.number("max_bytes", dl.max_bytes),
            backup_count: match logging.get("backup_count") {
                Some(Value::Int(n)) => u32::try_from(*n).unwrap_or(u32::MAX),
                _ => dl.backup_count,
            },
            access_format: logging.text("access_format").unwrap_or(dl.access_format),
            access_datefmt: logging.text("access_datefmt").unwrap_or(dl.access_datefmt),
            access_logger_name: logging
                .text("access_logger_name")
                .unwrap_or(dl.access_logger_name),
            output: logging.text("output").unwrap_or(dl.output),
            format: logging.text("format").unwrap_or(dl.format),
        },
        file_cache: FileCache {
            max_size: files.number("max_size", df.max_size),
            max_file_size: files.number("max_file_size", df.max_file_size),
            revalidate: files.duration("revalidate", df.revalidate),
        },
        response_cache: ResponseCache {
            max_size: responses.number("max_size", dr.max_size),
            max_object_size: responses.number("max_object_size", dr.max_object_size),
        },
        admin: Admin {
            enabled: admin.flag("enabled", da.enabled),
            socket: admin.text("socket").unwrap_or(da.socket),
        },
    }
}

fn build_headers(v: Option<&Value>) -> HeaderRules {
    let (set, remove) = header_edits(v);
    let set = set
        .into_iter()
        .map(|(name, value)| (name.into(), value.into()));
    HeaderRules {
        remove,
        set: set.collect(),
        add: Vec::new(),
    }
}

/// (置き換えるヘッダー, 取り除くヘッダー)
fn header_edits(v: Option<&Value>) -> (Vec<(String, String)>, Vec<String>) {
    let Some(v) = v else {
        return Default::default();
    };
    let mut set = Vec::new();
    let mut index = HashMap::new();
    // add の後に set を重ね、同じ名前は set を優先する
    for key in ["add", "set"] {
        for (name, value) in v.get(key).map(Value::entries).unwrap_or_default() {
            let Value::Str(value) = value else { continue };
            let field = (name.clone(), value.clone());
            match index.get(name) {
                Some(&i) => set[i] = field,
                None => {
                    index.insert(name, set.len());
                    set.push(field);
                }
            }
        }
    }
    (set, v.strings("remove"))
}

fn build_server(name: &str, v: &Value) -> Server {
    let d = Server::default();
    let port = v.number("port", d.port);
    let tls = v
        .get("tls")
        .filter(|tls| tls.flag("enabled", false))
        .map(|tls| Tls {
            reject: false,
            cert: tls.text("cert").unwrap_or_default(),
            key: tls.text("key").unwrap_or_default(),
            tls13_only: tls.text("min_version").is_some_and(|m| m.ends_with("1.3")),
        });
    let http3 = v
        .get("http3")
        .filter(|h| h.flag_or_default("enabled"))
        .map(|h| Http3 {
            port: h.number("port", port),
            advertise: h.flag("advertise", true),
            alt_svc_max_age: h.number("alt_svc_max_age", 86400),
        });
    let mut routes: Vec<Route> = v
        .get("route")
        .map(Value::items)
        .unwrap_or_default()
        .iter()
        .flat_map(Value::entries)
        .map(|(path, route)| {
            let mut route = build_route(path, route);
            for limit in route
                .limits
                .iter_mut()
                .filter(|limit| limit.zone.is_empty())
            {
                limit.zone = format!("server \"{name}\" route \"{path}\"");
            }
            route
        })
        .collect();
    routes.sort_by_key(|r| std::cmp::Reverse(r.path.chars().count()));
    Server {
        name: name.to_owned(),
        host: v.text("host").unwrap_or(d.host),
        addresses: {
            let listen = v.strings("listen");
            listen.iter().filter_map(|a| a.parse().ok()).collect()
        },
        names: {
            let names = v.strings("server_names");
            names.iter().filter_map(|n| host_pattern(n).ok()).collect()
        },
        default: v.flag("default_server", false),
        port,
        root: v.text("root"),
        http2: v.flag("http2", true),
        tls,
        http3,
        headers: build_headers(v.get("headers")),
        default_headers: v.flag("default_headers", true),
        compress: v.flag("compress", true),
        rules: Vec::new(),
        routes,
        base: None,
    }
}

fn build_route(label: &str, v: &Value) -> Route {
    let d = Route::default();
    let empty = Value::Null;
    let section = |key: &str| v.get(key).unwrap_or(&empty);
    let action = match v.text("type").as_deref() {
        Some("proxy") => Action::Proxy(Box::new(build_backend(section("backend")))),
        Some("fastcgi") => Action::FastCgi(build_fastcgi(section("fastcgi"))),
        Some("raw") => {
            let r = section("respond");
            Action::Raw {
                status: r.number("status", 200),
                body: r.text("body").unwrap_or_default(),
            }
        }
        Some("redirect") => {
            let r = section("redirect");
            Action::Redirect {
                url: r.text("url").unwrap_or_default(),
                code: r.number("code", 302),
            }
        }
        Some("status") => Action::Status,
        _ => Action::Static,
    };
    let index = v.strings("index");
    let security = section("security");
    let mut access = Vec::new();
    if security.flag("deny_all", false) {
        let allowed = security.strings("ip_allow");
        access = allow_only(allowed.iter().filter_map(|net| Network::parse(net)));
    }
    let (matcher, before_regex, path) =
        route_label(label).unwrap_or((Matcher::Segments, false, label.to_owned()));
    let alias = |directory| Root::Alias {
        directory,
        path: path.clone(),
    };
    let root = v
        .text("root")
        .map(Root::Under)
        .or_else(|| v.text("alias").map(alias));
    let error_pages = v.get("error_pages").map(Value::entries).unwrap_or_default();
    Route {
        path,
        matcher,
        before_regex,
        within: None,
        action,
        root,
        rules: Vec::new(),
        try_files: build_try_files(&v.strings("try_files")),
        error_pages: error_pages.iter().filter_map(build_error_page).collect(),
        internal: v.flag("internal", false),
        max_body_size: v.get("max_body_size").map(|_| v.number("max_body_size", 0)),
        limits: v
            .get("rate_limit")
            .map(build_rate_limit)
            .into_iter()
            .collect(),
        methods: v.strings("methods"),
        index: if index.is_empty() { d.index } else { index },
        autoindex: v.flag("autoindex", false),
        default_type: None,
        types: None,
        charset: None,
        like_nginx: false,
        methods_strict: false,
        cache_control: v.text("cache_control").map_or(d.cache_control, Bytes::from),
        allow_dotfiles: v.flag("allow_dotfiles", false),
        headers: build_headers(v.get("headers")),
        access,
        auth: v.get("auth").map(|a| Auth {
            realm: a.text("realm").unwrap_or_else(|| "Restricted".into()),
            users_file: a.text("users_file").unwrap_or_default(),
        }),
        satisfy_any: v.text("satisfy").as_deref() == Some("any"),
        cache: v
            .get("cache")
            .filter(|c| c.flag_or_default("enabled"))
            .map(build_cache),
    }
}

/// 挙げたものだけを通す。
fn allow_only(networks: impl Iterator<Item = Network>) -> Vec<AccessRule> {
    let allowed = networks.map(|network| AccessRule {
        allow: true,
        network: Some(network),
    });
    let rest = AccessRule {
        allow: false,
        network: None,
    };
    allowed.chain([rest]).collect()
}

fn templates(texts: &[String]) -> Vec<Template> {
    texts.iter().map(|text| Template::lenient(text)).collect()
}

fn fallback(text: &str) -> Fallback {
    if let Some(status) = parse_fallback_status(text) {
        return Fallback::Status(status);
    }
    match text.starts_with('@') {
        true => Fallback::Named(text.to_owned()),
        false => Fallback::Uri(Template::lenient(text)),
    }
}

fn build_try_files(texts: &[String]) -> Option<TryFiles> {
    let (last, candidates) = texts.split_last()?;
    Some(TryFiles {
        candidates: templates(candidates),
        fallback: fallback(last),
    })
}

fn build_error_page((statuses, target): &(String, Value)) -> Option<ErrorPage> {
    let Value::Str(target) = target else {
        return None;
    };
    let (replace, target) = match target.strip_prefix('=').and_then(|t| t.split_once(' ')) {
        Some((code, target)) => (Some(code.parse().unwrap_or(0)), target.trim()),
        None => (None, &target[..]),
    };
    let statuses = statuses.split_whitespace();
    Some(ErrorPage {
        statuses: statuses.filter_map(|s| s.parse().ok()).collect(),
        replace,
        to: fallback(target),
    })
}

fn build_rate_limit(v: &Value) -> RateLimit {
    let burst = v.number("burst", 0);
    RateLimit {
        // 無ければ、呼び出し側がルートごとの名前を付ける
        zone: v.text("zone").unwrap_or_default(),
        key: v.text("key").map(|key| Template::lenient(&key)),
        per_second: v.text("rate").and_then(|r| parse_rate(&r)).unwrap_or(1.0),
        burst,
        nodelay: if v.flag("nodelay", true) { burst } else { 0 },
        status: v.number("status", 429),
    }
}

fn build_cache(v: &Value) -> Cache {
    let d = Cache::default();
    let ttls = v.get("status_ttl");
    let ttl = |(status, _): &(String, Value)| {
        let ttl = ttls?.duration(status, Duration::ZERO);
        Some((status.parse().unwrap_or(0), ttl))
    };
    let trimmed = v.strings("bypass_cookies");
    Cache {
        default_ttl: v.duration("default_ttl", d.default_ttl),
        status_ttl: {
            let entries = ttls.map(Value::entries).unwrap_or_default();
            entries.iter().filter_map(ttl).collect()
        },
        max_ttl: v.duration("max_ttl", d.max_ttl),
        stale_while_revalidate: v.duration("stale_while_revalidate", d.stale_while_revalidate),
        stale_if_error: v.duration("stale_if_error", d.stale_if_error),
        include_query: v.flag("include_query", true),
        ignore_query: v.strings("ignore_query"),
        sort_query: v.flag("sort_query", false),
        key: templates(&v.strings("key")),
        bypass_cookies: trimmed.iter().map(|s| s.trim().to_owned()).collect(),
        bypass: templates(&v.strings("bypass")),
        strip_cookies: v.flag("strip_cookies", false),
        strip_set_cookie: v.flag("strip_set_cookie", false),
        ignore_cache_control: v.flag("ignore_cache_control", false),
        purge_allow: {
            let allowed = v.strings("purge_allow");
            allowed.iter().filter_map(|n| Network::parse(n)).collect()
        },
    }
}

fn build_backend(v: &Value) -> Backend {
    let d = Backend::default();
    let empty = Value::Null;
    let (set_headers, remove_headers) = header_edits(v.get("headers"));
    let tls = v.get("tls").unwrap_or(&empty);
    let retry = v.get("retry").unwrap_or(&empty);
    let conditions = retry.strings("on");
    let on = |name: &str| conditions.is_empty() || conditions.iter().any(|c| c == name);
    Backend {
        upstream: v.text("upstream").unwrap_or_default(),
        path: match v.flag("preserve_path", false) {
            true => PathMapping::Keep,
            false => PathMapping::Strip,
        },
        connect_timeout: v.duration("connect_timeout", d.connect_timeout),
        timeout: v.duration("timeout", d.timeout),
        remove_headers,
        set_headers: set_headers
            .into_iter()
            .map(|(name, value)| (name, Template::lenient(&value)))
            .collect(),
        hide_headers: v.strings("hide_headers"),
        rewrite_url: v.text("rewrite_url"),
        redirects: Vec::new(),
        ssrf_allow: v.strings("ssrf_allow"),
        tls: UpstreamTls {
            verify: tls.flag("verify", true),
            name: tls.text("name"),
            ca: tls.text("ca"),
        },
        retry: Retry {
            on_error: on("error"),
            on_timeout: on("timeout"),
            statuses: conditions.iter().filter_map(|c| c.parse().ok()).collect(),
            non_idempotent: retry.flag("non_idempotent", false),
            tries: retry.number("tries", 0),
            timeout: retry.duration("timeout", Duration::ZERO),
        },
        buffering: v.flag("buffering", true),
        websocket: v.flag("websocket", false),
        tunnel_timeout: v.duration("tunnel_timeout", d.tunnel_timeout),
        intercept_errors: v.flag("intercept_errors", false),
    }
}

fn build_fastcgi(v: &Value) -> FastCgi {
    let extensions = v.strings("script_extensions");
    let params = v.get("params").map(Value::entries).unwrap_or_default();
    FastCgi {
        address: v
            .text("address")
            .and_then(|a| parse_address(&a))
            .unwrap_or(Address::Unix(String::new())),
        root: v.text("root"),
        index: v
            .text("index")
            .unwrap_or_else(|| "index.php".into())
            .trim_start_matches('/')
            .to_owned(),
        front_controller: v.text("front_controller"),
        script_extensions: if extensions.is_empty() {
            vec![".php".into()]
        } else {
            extensions
        },
        params: params
            .iter()
            .filter_map(|(k, v)| match v {
                Value::Str(s) => Some((k.clone(), Template::lenient(s))),
                _ => None,
            })
            .collect(),
        connect_timeout: v.duration("connect_timeout", Duration::from_secs(5)),
        timeout: v.duration("timeout", Duration::from_secs(60)),
        max_connections: v.number("max_connections", 32),
        keep_alive: v.flag("keep_alive", false),
        check_script: v.flag("check_script", true),
        intercept_errors: v.flag("intercept_errors", false),
    }
}

// ---------------------------------------------------------------------------
// ファイルに依存する確認
// ---------------------------------------------------------------------------

fn reason(error: &io::Error) -> String {
    let text = error.to_string();
    match text.split_once(" (os error ") {
        Some((message, _)) => message.to_owned(),
        None => text,
    }
}

fn unreadable(path: &str) -> Option<String> {
    let read = fs::File::open(path).and_then(|mut f| f.read(&mut [0]));
    read.err().map(|e| reason(&e))
}

/// 証明書と鍵を読み込んで対になるかを確かめる。
fn load_certificate(cert: &str, key: &str) -> Result<(), String> {
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("cannot load certificate: {e}"))?;
    let key =
        PrivateKeyDer::from_pem_file(key).map_err(|e| format!("cannot load private key: {e}"))?;
    rustls::ServerConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_no_client_auth().with_single_cert(chain, key))
        .map(drop)
        .map_err(|e| format!("cannot use certificate and key: {e}"))
}

/// 参照しているファイルの問題。
pub fn check_files(config: &Config) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(ban_list) = &config.global.ban_list_file
        && let Some(reason) = unreadable(ban_list)
    {
        problems.push(format!(
            "global > ban_list_file: cannot read {}: {reason}",
            repr_str(ban_list)
        ));
    }

    for server in &config.servers {
        let place = format!("server \"{}\"", short(&server.name));
        if let Some(root) = &server.root
            && !Path::new(root).is_dir()
        {
            problems.push(format!(
                "{place} > root: not a directory: {}",
                repr_str(root)
            ));
        }
        if let Some(tls) = server.tls.as_ref().filter(|tls| !tls.reject) {
            let before = problems.len();
            for (key, path) in [("cert", &tls.cert), ("key", &tls.key)] {
                if let Some(reason) = unreadable(path) {
                    problems.push(format!(
                        "{place} > tls > {key}: cannot read {}: {reason}",
                        repr_str(path)
                    ));
                }
            }
            if problems.len() == before
                && let Err(message) = load_certificate(&tls.cert, &tls.key)
            {
                problems.push(format!("{place} > tls: {message}"));
            }
        }
        for route in &server.routes {
            let mut broken = |key: &str, problem: String| {
                let path = short(&route.path);
                problems.push(format!("{place} > route \"{path}\" > {key}: {problem}"));
            };
            if let Some(Auth { users_file, .. }) = &route.auth {
                match fs::read_to_string(users_file) {
                    Ok(text) => {
                        if let Err(e) = auth::Users::parse(&text) {
                            broken(
                                "auth > users_file",
                                format!("{}: {e}", repr_str(users_file)),
                            );
                        }
                    }
                    Err(e) => {
                        let (file, why) = (repr_str(users_file), reason(&e));
                        broken("auth > users_file", format!("cannot read {file}: {why}"));
                    }
                }
            }
            if let Action::Proxy(backend) = &route.action
                && let Some(ca) = &backend.tls.ca
                && let Some(why) = unreadable(ca)
            {
                broken(
                    "backend > tls > ca",
                    format!("cannot read {}: {why}", repr_str(ca)),
                );
            }
            // check_script = false の root は FastCGI 側のホストにある
            if let Action::FastCgi(fastcgi) = &route.action
                && fastcgi.check_script
                && let Some(root) = &fastcgi.root
                && !Path::new(root).is_dir()
            {
                problems.push(format!(
                    "{place} > route \"{}\" > fastcgi > root: not a directory: {}",
                    short(&route.path),
                    repr_str(root)
                ));
            }
        }
    }
    problems
}

/// 大文字と小文字を区別しないファイルシステムか。中身の 1 つで確かめる。
fn ignores_case(directory: &str) -> bool {
    let Ok(entries) = fs::read_dir(directory) else {
        return false;
    };
    for entry in entries.map_while(Result::ok) {
        let Ok(original) = entry.file_name().into_string() else {
            continue;
        };
        let swapped: String = original
            .chars()
            .flat_map(|c| {
                if c.is_lowercase() {
                    c.to_uppercase().collect::<Vec<_>>()
                } else {
                    c.to_lowercase().collect()
                }
            })
            .collect();
        if swapped != original {
            let identity = |path: &Path| fs::metadata(path).map(|m| (m.dev(), m.ino())).ok();
            let other = identity(&Path::new(directory).join(swapped));
            return other.is_some() && other == identity(&entry.path());
        }
    }
    false
}

/// ban list のうち、読み飛ばされる行。
fn ban_list_warnings(path: &str) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut warnings = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        let problem = if line.is_empty() {
            continue;
        } else if line.contains('-') {
            "Unsupported ban list entry ignored (range syntax)"
        } else if line.parse::<IpAddr>().is_ok()
            || (line.contains('/') && Network::parse(line).is_some())
        {
            continue;
        } else {
            "Invalid ban list entry ignored"
        };
        warnings.push(format!("{problem}: {path}:{} {}", number + 1, short(line)));
    }
    warnings
}

/// 動くが危険な設定。
pub fn file_warnings(config: &Config) -> Vec<String> {
    let mut warnings = config
        .global
        .ban_list_file
        .as_deref()
        .map(ban_list_warnings)
        .unwrap_or_default();
    warnings.extend(config.notes.iter().cloned());
    for server in &config.servers {
        let protected: Vec<&str> = server
            .routes
            .iter()
            .filter(|r| r.is_restricted())
            .map(|r| r.path.as_str())
            .collect();
        if let Some(root) = &server.root
            && !protected.is_empty()
            && ignores_case(root)
        {
            warnings.push(format!(
                "server \"{}\" > root: {} ignores letter case, but routes do not; {} can be \
                 bypassed with a different spelling. Use a case-sensitive file system",
                short(&server.name),
                repr_str(root),
                protected.join(", ")
            ));
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use super::*;

    fn server_with(body: &str, route: &str) -> String {
        format!("server \"main\" {{\n  root = \".\"\n  {body}\n  {route}\n}}\n")
    }

    fn server(body: &str) -> String {
        server_with(body, "route \"/\" { type = \"static\" }")
    }

    fn route(body: &str) -> String {
        server_with("", &format!("route \"/v1\" {{\n{body}\n}}"))
    }

    fn proxy(backend: &str, extra: &str) -> String {
        let upstream = if backend.contains("upstream") {
            ""
        } else {
            "upstream = \"http://example.com\"\n"
        };
        route(&format!(
            "type = \"proxy\"\nbackend {{\n{upstream}{backend}\n}}\n{extra}"
        ))
    }

    fn fastcgi(body: &str) -> String {
        let address = if body.contains("address") {
            ""
        } else {
            "address = \"127.0.0.1:9000\"\n"
        };
        route(&format!(
            "type = \"fastcgi\"\nfastcgi {{\n{address}{body}\n}}"
        ))
    }

    fn parse_env(text: &str, env: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let env: HashMap<&str, &str> = env.iter().copied().collect();
        parse_with(text, "server.hcl", None, &|name| {
            env.get(name).map(|v| (*v).to_owned())
        })
    }

    fn ok(text: &str) -> Config {
        parse_env(text, &[]).unwrap_or_else(|e| panic!("{text}\n{:?}", e.0))
    }

    fn errors_of(text: &str) -> Vec<String> {
        let errors = match parse_env(text, &[]) {
            Ok(_) => panic!("accepted: {text}"),
            Err(e) => e.0,
        };
        assert!(errors.iter().all(|line| !line.contains('\n')), "{errors:?}");
        errors
    }

    fn value_of(literal: &str, env: &[(&str, &str)]) -> String {
        let text = server(&format!("headers {{ set = {{ X = {literal} }} }}"));
        let config = parse_env(&text, env).unwrap_or_else(|e| panic!("{literal}: {:?}", e.0));
        String::from_utf8(config.servers[0].headers.set[0].1.to_vec()).unwrap()
    }

    #[test]
    fn string_literals() {
        for (literal, expected) in [
            (r#""a\tb""#, "a\tb"),
            (r#""say \"hi\"""#, "say \"hi\""),
            (r#""back\\slash""#, "back\\slash"),
            (r#""back\\n""#, "back\\n"),
            (r#""\u00e9\U0001F600""#, "é\u{1f600}"),
            (
                r#""$remote_addr $host $request_uri""#,
                "$remote_addr $host $request_uri",
            ),
            (r#""$${env.HOME}""#, "${env.HOME}"),
            (r#""%%{x} 100% $ $$x""#, "%{x} 100% $ $$x"),
        ] {
            assert_eq!(value_of(literal, &[]), expected, "{literal}");
        }
    }

    #[test]
    fn heredocs() {
        for (heredoc, expected) in [
            (
                "<<EOF\n  a \"q\" \\n $host\n$${x}\nEOF",
                "  a \"q\" \\n $host\n${x}\n",
            ),
            ("<<-EOF\n    a\n      b\n\n    EOF", "a\n  b\n\n"),
            ("<<EOF\nEOF", ""),
            ("<<EOF\n } # \" /* \nEOF", " } # \" /* \n"),
        ] {
            let text = route(&format!(
                "type = \"raw\"\nrespond {{\n status = 200\n body = {heredoc}\n}}"
            ));
            let Action::Raw { body, .. } = &ok(&text).servers[0].routes[0].action else {
                panic!("not raw");
            };
            assert_eq!(body, expected, "{heredoc}");
        }
    }

    #[test]
    fn crlf_and_bom() {
        for newline in ["\r\n", "\n"] {
            let text = format!("\u{feff}{}", server("port = 81").replace('\n', newline));
            assert_eq!(ok(&text).servers[0].port, 81);
        }
    }

    #[test]
    fn env_interpolation() {
        let env = [
            ("A", "alpha"),
            ("EMPTY", ""),
            ("DOLLAR", "${env.A}"),
            ("PORT", "8123"),
            ("BOOL", "false"),
        ];
        for (literal, expected) in [
            (r#""${env.A}""#, "alpha"),
            (r#""pre-${env.A}-post""#, "pre-alpha-post"),
            (r#""${ env.A }""#, "alpha"),
            (r#""${env("A")}""#, "alpha"),
            (r#""${env("A", "d")}""#, "alpha"),
            (r#""${env("UNSET", "d e}")}""#, "d e}"),
            (r#""${env("UNSET", "")}""#, ""),
            (r#""${env("EMPTY", "d")}""#, ""),
            (r#""${env("UNSET", "a\"b")}""#, "a\"b"),
            (r#""${env.DOLLAR}""#, "${env.A}"),
        ] {
            assert_eq!(value_of(literal, &env), expected, "{literal}");
        }

        let text = server("port = \"${env.PORT}\"\nhttp2 = \"${env.BOOL}\"");
        let config = parse_env(&text, &env).unwrap();
        assert_eq!(config.servers[0].port, 8123);
        assert!(!config.servers[0].http2);

        // ラベルは展開する。ヒアドキュメントの末尾改行は 1 行の値では許可しない
        let text = "server \"${env.A}\" {\n  root = \".\"\n  host = <<EOF\n${env.A}\nEOF\n}\n";
        assert!(parse_env(text, &env).unwrap_err().0[0].contains("host"));
        let text = text.replace("  host = <<EOF\n${env.A}\nEOF\n", "");
        assert_eq!(parse_env(&text, &env).unwrap().servers[0].name, "alpha");

        assert_eq!(
            errors_of(&server("host = \"${env.UNSET}\"")),
            ["server \"main\" > host: environment variable \"UNSET\" is not set"]
        );
    }

    #[test]
    fn expressions_are_rejected() {
        for literal in [
            r#""${var.name}""#,
            r#""${upper("a")}""#,
            r#""${1 + 2}""#,
            r#""${env.A:-d}""#,
            r#""${env.A}-${local.b}""#,
            r#""%{if true}a%{endif}""#,
            r#""${env("A", env("B", "c"))}""#,
            "env.HOME",
            r#"env("HOME")"#,
            "some_name",
            "1 + 2",
            r#""a" == "b""#,
            "[for x in [1]: x]",
            "{ for k, v in x : k => v }",
            "true ? a : b",
            r#""\q""#,
            r#""\uD800""#,
            r#""\/""#,
        ] {
            assert!(!errors_of(&server(&format!("host = {literal}"))).is_empty());
        }
    }

    #[test]
    fn messages_match_python() {
        // Python 版の出力をそのまま期待値にしている
        for (value, message) in [
            ("some_name", "expressions are not supported: some_name"),
            ("1 + 2", "expressions are not supported: ${1 + 2}"),
            (
                r#"env("HOME")"#,
                "expressions are not supported: ${env(\"HOME\")}",
            ),
            ("1e3", "expressions are not supported: ${1e3}"),
            ("-1", "expected a string, got -1"),
            ("1.0", "expected a string, got 1.0"),
            ("{a=1}", "expected a string, got {'a': 1}"),
            (
                r#"[1,"a",true,null]"#,
                "expected a string, got [1, 'a', True, None]",
            ),
            (r#""\q ${env.NOPE}""#, r"invalid escape sequence '\\q'"),
            (
                "\"x\ny\"",
                r"newline in quoted string (use \n or a heredoc)",
            ),
        ] {
            assert_eq!(
                errors_of(&server(&format!("host = {value}"))),
                [format!("server \"main\" > host: {message}")]
            );
        }
        assert_eq!(
            errors_of(&server("host { a = 1 }")),
            ["server \"main\" > host: expected a string, got [{'a': 1, '__is_block__': True}]"]
        );
        assert_eq!(
            errors_of("server = 1"),
            [
                "server: expected a block, got 1",
                "at least one server block is required"
            ]
        );
        let text = "server \"a\" {\n  port = 1\n  port = 2\n  tls {}\n  tls = {}\n  \
                    headers { set = { A = 1, \"A\" = 2 } }\n}";
        assert_eq!(
            errors_of(text),
            [
                "server.hcl:3: duplicate attribute \"port\"",
                "server.hcl:4: \"tls\" is defined as both an attribute and a block",
                "server.hcl:6: duplicate key \"A\"",
            ]
        );
    }

    #[test]
    fn python_hcl2_layouts() {
        for text in [
            "server \"a\" { port = 1 root = \".\" }",
            "server a { root=\".\" }",
            "server \"a\" {\n root = \".\"\n route \"/\" {} route \"/x\" {} }",
            "server \"a\" {\n root = \".\"\n headers { set = { A = 1 B = 2 } } # c\n}",
            "server \"a\" { /* c */ root /* c */ = \".\" }",
            "global { global { ban_list_file = \"x\" } }\nserver {}",
        ] {
            ok(text);
        }
        for tail in ["# c", "// c", "/* c */", "  "] {
            ok(&(server("") + tail));
        }
    }

    #[test]
    fn top_level_routes() {
        let text = "server {\n port = 8080\n root = \".\"\n}\nroute \"/\" { type = \"static\" }\n";
        let config = ok(text);
        assert_eq!(config.servers[0].name, "default");
        assert_eq!(config.servers[0].routes[0].path, "/");

        let config = ok(&(server("") + "route \"/x\" { type = \"static\" }\n"));
        let paths: Vec<&str> = config.servers[0]
            .routes
            .iter()
            .map(|r| r.path.as_str())
            .collect();
        assert_eq!(paths, ["/x", "/"]);
    }

    #[test]
    fn structure_errors() {
        let main = server("");
        for (text, message) in [
            (
                "server \"a\" { port = 1 }\nserver \"b\" { port = 2 }\nroute \"/\" {}\n",
                "top-level route blocks require exactly one server (found 2)",
            ),
            (
                "route \"/\" {}\n",
                "top-level route blocks require exactly one server",
            ),
            ("", "at least one server block is required"),
            ("global {}\n", "at least one server block is required"),
            (
                "server \"a\" { port = 1 }\nserver \"a\" { port = 2 }\n",
                "server \"a\": duplicate server name",
            ),
            (
                "server { port = 1 }\nserver { port = 2 }\n",
                "server \"default\": duplicate server name",
            ),
            (
                "server \"a\" { port = 1 }\nserver \"b\" { port = 1 }\n",
                "server \"b\": port 1 is already used by server \"a\"",
            ),
            (
                "server \"a\" {}\nserver \"b\" { port = 80 }\n",
                "port 80 is already used by server \"a\"",
            ),
            ("server \"a\" \"b\" {}\n", "unknown key \"b\""),
            ("server \"\" {}\n", "server name must not be empty"),
            (
                &(main.clone() + "global {}\nglobal {}\n"),
                "global: may appear only once",
            ),
            (
                &server("tls {}\ntls {}"),
                "tls: may appear only once (found 2)",
            ),
            (&server("tls \"x\" {}"), "tls: takes no label, got \"x\""),
            (
                &server("port = 1\nport = 2"),
                "duplicate attribute \"port\"",
            ),
            (
                &server("headers { set = { A = 1, A = 2 } }"),
                "duplicate key \"A\"",
            ),
            (&server("tls = {}\ntls {}"), "both an attribute and a block"),
            (
                &server_with("", "route \"/a\" {}\nroute \"/a/\" {}"),
                "duplicate route path \"/a\"",
            ),
            (
                &server_with("", "route \"a\" {}\nroute \"/a\" {}"),
                "duplicate route path \"/a\"",
            ),
            (&server_with("", "route {}"), "a path label is required"),
            (
                &server_with("", "route \"\" {}"),
                "a path label is required",
            ),
            (
                &server_with("", "route \"a\" \"b\" {}"),
                "route takes exactly one label",
            ),
            (&server("tls = \"yes\""), "tls: expected a block"),
            (&server("unknown {}"), "unknown key \"unknown\""),
        ] {
            let errors = errors_of(text);
            assert!(
                errors.iter().any(|line| line.contains(message)),
                "{text}: {errors:?}"
            );
        }
    }

    #[test]
    fn suggestions_and_collection() {
        let errors = errors_of(&proxy("upsteam = \"http://x\"", ""));
        let expected = "server \"main\" > route \"/v1\" > backend: unknown key \"upsteam\" \
                        (did you mean \"upstream\"?)";
        assert!(errors.iter().any(|e| e == expected), "{errors:?}");

        let text = r#"
global {
  worker_processes = 0
  logging { level = "loud" }
}
server "main" {
  port = 70000
  colour = "red"
  route "/a" { type = "proxy" }
  route "/b" { type = "nope" }
}
"#;
        assert_eq!(errors_of(text).len(), 6, "{:?}", errors_of(text));
    }

    #[test]
    fn schema_errors() {
        let g = |body: &str| server("") + &format!("global {{ {body} }}");
        let redirect = |body: &str| route(&format!("type = \"redirect\"\nredirect {{\n{body}\n}}"));
        let security = |body: &str| route(&format!("security {{ {body} }}"));
        let table: Vec<(String, &str)> = vec![
            (g("worker_processes = 0"), "global > worker_processes"),
            (g("max_connections = 1.5"), "global > max_connections"),
            (g("max_connections_per_ip = true"), "max_connections_per_ip"),
            (g("timeout = \"soon\""), "global > timeout"),
            (g("timeout_keepalive = 0"), "timeout_keepalive"),
            (g("graceful_timeout = \"-1s\""), "graceful_timeout"),
            (g("max_body_size = \"lots\""), "max_body_size"),
            (g("max_body_size = 0"), "max_body_size"),
            (
                g("compression_methods = [\"br\"]"),
                "compression_methods[0]",
            ),
            (g("compression_methods = []"), "compression_methods"),
            (
                g("file_cache { max_size = \"1tb\" }"),
                "file_cache > max_size",
            ),
            (
                g("response_cache { max_object_size = -1 }"),
                "max_object_size",
            ),
            (g("admin { enabled = \"maybe\" }"), "admin > enabled"),
            (g("logging { backup_count = -1 }"), "backup_count"),
            (g("global { worker_processes = 1 }"), "global > global"),
            (server("port = 0"), "port"),
            (server("port = 65536"), "port"),
            (server("port = \"http\""), "port"),
            (server("host = \"\""), "host"),
            (server("host = 1"), "host"),
            (
                server("compression_methods = [\"gzip\"]"),
                "unknown key \"compression_methods\"",
            ),
            (
                server("tls { enabled = true\n key = \"k\" }"),
                "missing required key \"cert\"",
            ),
            (
                server("tls { enabled = true\n cert = \"c\" }"),
                "missing required key \"key\"",
            ),
            (
                server("tls { min_version = \"SSL3\" }"),
                "tls > min_version",
            ),
            (server("http3 {}"), "http3: requires tls.enabled = true"),
            (
                server("http3 {\n enabled = false\n port = 0\n }"),
                "http3 > port",
            ),
            (
                server("headers { set = { \"Bad Name\" = \"v\" } }"),
                "invalid header name",
            ),
            (server("headers { add = { X = \"a\\r\\nb\" } }"), "CR or LF"),
            (server("headers { add = { X = \"a\\u0000\" } }"), "NUL"),
            (server("headers { remove = [\"a:b\"] }"), "remove[0]"),
            (server("headers { put = {} }"), "unknown key \"put\""),
            (
                server_with("", "route \"/\" { type = \"php\" }"),
                "type: must be one of",
            ),
            (
                server_with("", "route \"/\" { path = \"/x\" }"),
                "unknown key \"path\"",
            ),
            (route("methods = [\"TRACE\"]"), "methods[0]"),
            (route("methods = [\"FETCH\"]"), "methods[0]"),
            (route("autoindex = 3"), "autoindex"),
            (route("index = [1]"), "index[0]"),
            (route("type = \"proxy\""), "requires a \"backend\" block"),
            (
                route("type = \"proxy\"\nbackend {}"),
                "missing required key \"upstream\"",
            ),
            (route("type = \"fastcgi\""), "requires a \"fastcgi\" block"),
            (
                route("type = \"fastcgi\"\nfastcgi {}"),
                "missing required key \"address\"",
            ),
            (route("type = \"raw\""), "requires a \"respond\" block"),
            (
                route("type = \"raw\"\nrespond { status = 200 }"),
                "required key \"body\"",
            ),
            (
                route("type = \"raw\"\nrespond {\n status = 99\n body = \"\"\n }"),
                "status",
            ),
            (
                route("type = \"redirect\""),
                "requires a \"redirect\" block",
            ),
            (redirect("url = \"/\""), "required key \"code\""),
            (
                redirect("url = \"/\"\n code = 300"),
                "redirect > code: must be one of 301, 302, 303, 307, 308",
            ),
            (
                "server \"main\" { route \"/\" {} }".into(),
                "static route requires \"root\"",
            ),
            (route("cache {}"), "only allowed on proxy and fastcgi"),
            (security("ip_allow = [\"10.0.0.0/33\"]"), "ip_allow[0]"),
            (security("ip_allow = [\"example.com\"]"), "ip_allow[0]"),
            (security("ip_allow = [\"10.0.0.0/8\"]"), "deny_all"),
            (
                proxy("", "cache { default_ttl = \"x\" }"),
                "cache > default_ttl",
            ),
            (proxy("timeout = \"0s\"", ""), "backend > timeout"),
            (proxy("ssrf_allow = [\"10.0.0.0/99\"]", ""), "ssrf_allow[0]"),
            (proxy("ssrf_allow = [\"300.1.1.1\"]", ""), "ssrf_allow[0]"),
            (proxy("ssrf_allow = [\"bad host\"]", ""), "ssrf_allow[0]"),
            (
                fastcgi("front_controller = \"index.php\""),
                "front_controller",
            ),
            (
                fastcgi("script_extensions = [\"php\"]"),
                "script_extensions[0]",
            ),
            (
                fastcgi("params = { \"A B\" = \"1\" }"),
                "invalid parameter name",
            ),
            (fastcgi("max_connections = 0"), "max_connections"),
        ];
        for (text, path) in table {
            let errors = errors_of(&text);
            assert!(
                errors.len() == 1 && errors[0].contains(path),
                "{text}: {errors:?}"
            );
        }
    }

    #[test]
    fn upstream_and_fastcgi_addresses() {
        for bad in [
            "example.com",
            "ftp://example.com",
            "http://",
            "http://:80",
            "http://host:99999",
            "http://host:0",
            "http://a b",
            "http://[::1",
        ] {
            let errors = errors_of(&proxy(&format!("upstream = \"{bad}\""), ""));
            assert!(errors[0].contains("upstream"), "{bad}: {errors:?}");
        }
        for good in ["https://u:p@example.com:8/x?y", "http://[::1]:3000"] {
            ok(&proxy(&format!("upstream = \"{good}\""), ""));
        }
        for (text, expected) in [
            ("unix:/run/php.sock", Address::Unix("/run/php.sock".into())),
            ("127.0.0.1:9000", Address::Tcp("127.0.0.1".into(), 9000)),
            ("php:9000", Address::Tcp("php".into(), 9000)),
            ("[::1]:9000", Address::Tcp("::1".into(), 9000)),
        ] {
            let config = ok(&fastcgi(&format!("address = \"{text}\"")));
            let Action::FastCgi(f) = &config.servers[0].routes[0].action else {
                panic!("not fastcgi");
            };
            assert_eq!(f.address, expected);
        }
        for bad in [
            "unix:",
            "unix:run/php.sock",
            "localhost",
            "host:0",
            "host:70000",
            "::1:9000",
            "",
        ] {
            let errors = errors_of(&fastcgi(&format!("address = \"{bad}\"")));
            assert!(errors[0].contains("address"), "{bad}: {errors:?}");
        }
    }

    #[test]
    fn cross_checks() {
        let text = "server \"a\" {\n route \"/\" {\n type = \"fastcgi\"\n fastcgi {\n \
                    address = \"127.0.0.1:9000\"\n root = \"/srv\"\n }\n }\n}\n";
        assert!(errors_of(text)[0].contains("check_script = false"));
        ok(&text.replace("root = \"/srv\"", "check_script = false"));

        let block = "tls {\n enabled = true\n cert = \"c\"\n key = \"k\"\n }\n\
                     http3 { port = 9443 }";
        let text = format!(
            "server \"a\" {{\n port = 1\n {block}\n }}\n\
             server \"b\" {{\n port = 2\n {block}\n }}\n"
        );
        assert!(errors_of(&text)[0].contains("HTTP/3 UDP port 9443"));
    }

    #[test]
    fn empty_blocks_and_null() {
        let tls = "tls {\n enabled = true\n cert = \"c\"\n key = \"k\"\n }\n";
        let config = ok(&server(&format!("{tls}port = 9\nhttp3 {{}}")));
        assert_eq!(config.servers[0].http3.as_ref().unwrap().port, 9);
        assert!(
            ok(&proxy("", "cache {}")).servers[0].routes[0]
                .cache
                .is_some()
        );
        let off = proxy("", "cache { enabled = false }");
        assert!(ok(&off).servers[0].routes[0].cache.is_none());
        let config = ok(&server("port = null\nheaders = null"));
        assert_eq!(config.servers[0].port, 80);
    }

    #[test]
    fn syntax_errors_have_position() {
        for (text, position) in [
            ("server \"a\" {\n  port = }\n}\n", ":2:"),
            ("server \"a\" {\n  route /x {}\n}\n", ":2:9:"),
            ("a = \"unterminated", ":1:"),
            ("{\"server\": }", ":1:12:"),
            ("server \"a\" { host = \"é\" port = }", ":1:32:"),
            ("x = <<EOF\nabc\n", ":1:5:"),
        ] {
            let errors = errors_of(text);
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert!(
                errors[0].contains(&format!("server.hcl{position}"))
                    && errors[0].contains("syntax error"),
                "{text}: {errors:?}"
            );
        }
    }

    #[test]
    fn deep_nesting_is_an_error() {
        let n = 50_000;
        let nest = |open: &str, close: &str| format!("a = {}1{}", open.repeat(n), close.repeat(n));
        for text in [
            nest("[", "]"),
            nest("(", ")"),
            nest("{a=", "}"),
            "{\"a\":".repeat(100_000),
            format!("{{\"a\": {}", "[".repeat(n)),
            "a {\n".repeat(n),
            nest("!", ""),
            nest("-", ""),
            nest("- ", ""),
            nest("true ? ", " : 1"),
            nest("1 ? 1 : ", ""),
            nest("1 + ", ""),
            nest("", ".a"),
            nest("", "[0]"),
            nest("", ".*"),
            nest("\"${", "}\""),
            nest("[for x in ", ": x]"),
            nest("f(", ")"),
            format!("a = \"{}", "${".repeat(n)),
        ] {
            errors_of(&text);
        }
    }

    #[test]
    fn missing_file() {
        let error = load(Path::new("/nonexistent/none.hcl")).unwrap_err();
        assert!(error.0[0].contains("cannot read config file"));
    }

    #[test]
    fn json_form() {
        let config = ok(
            r#"{"server": {"a": {"port": 81, "root": ".", "route": {"/": {"type": "static"}}}}}"#,
        );
        assert_eq!(config.servers[0].routes[0].path, "/");
        assert!(errors_of(r#"{"server": {"a": {"prot": 1}}}"#)[0].contains("unknown key \"prot\""));
        assert_eq!(
            errors_of(r#"{"server": {"a": {}, "a": {}}}"#),
            ["server.hcl: duplicate key \"a\""]
        );
        let config = ok(r#"{"server": {"a": {"host": "${x}"}}}"#);
        assert_eq!(config.servers[0].host, "${x}");
    }

    const FULL: &str = r#"
global {
  worker_processes = 2
  max_body_size = "64MB"
  compression_methods = ["ZSTD"]
  global { ban_list_file = "ban.txt" }
  logging {
    level = "warn"
    max_bytes = "1MB"
    access_format = "%(remote_addr)s \"$${x}\""
  }
  file_cache { revalidate = "500ms" }
  response_cache { max_size = "1g" }
  admin { socket = "a.sock" }
}
server "a" {
  port = 8443
  root = "."
  tls {
    enabled = true
    cert = "c"
    key = "k"
    min_version = "tls1_3"
  }
  http3 {}
  headers {
    set = { X-A = "2" }
    add = { X-A = "1" }
    remove = "X-B"
  }
  route "/p/" {
    type = "proxy"
    methods = ["get"]
    backend {
      upstream = "https://example.com:8/x"
      ssrf_allow = "10.0.0.1"
      headers {
        set = { Host = "$host" }
      }
    }
    cache {}
    security {
      deny_all = true
      ip_allow = "10.0.0.0/255.0.0.0"
    }
  }
  route "/f" {
    type = "fastcgi"
    fastcgi {
      address = "unix:/s"
      params {
        A = 1
      }
    }
  }
}
"#;

    const FULL_JSON: &str = r#"{
  "global": {"worker_processes": 2, "max_body_size": 67108864,
    "compression_methods": ["zstd"], "ban_list_file": "ban.txt",
    "logging": {"level": "WARN", "max_bytes": 1048576,
      "access_format": "%(remote_addr)s \"${x}\""},
    "file_cache": {"revalidate": "500ms"}, "response_cache": {"max_size": "1g"},
    "admin": {"socket": "a.sock"}},
  "server": {"a": {"port": 8443, "root": ".",
    "tls": {"enabled": true, "cert": "c", "key": "k", "min_version": "TLS1.3"},
    "http3": {"enabled": true},
    "headers": {"add": {"X-A": "2"}, "remove": ["X-B"]},
    "route": [
      {"/p": {"type": "proxy", "methods": ["GET"],
        "backend": {"upstream": "https://example.com:8/x", "ssrf_allow": ["10.0.0.1"],
          "headers": {"set": {"Host": "$host"}}},
        "cache": {"enabled": true},
        "security": {"deny_all": true, "ip_allow": ["10.0.0.0/8"]}}},
      {"/f": {"type": "fastcgi",
        "fastcgi": {"address": "unix:/s", "params": {"A": 1}}}}
    ]}}
}"#;

    #[test]
    fn normalized_values() {
        let config = ok(FULL);
        let (global, main) = (&config.global, &config.servers[0]);
        assert_eq!(global.max_body_size, 64 << 20);
        assert_eq!(global.logging.level, "warning");
        assert_eq!(global.logging.max_bytes, 1 << 20);
        assert_eq!(global.logging.access_format, "%(remote_addr)s \"${x}\"");
        assert_eq!(global.file_cache.revalidate, Duration::from_millis(500));
        assert_eq!(global.response_cache.max_size, 1 << 30);
        assert_eq!(global.admin.socket, "a.sock");
        assert_eq!(global.ban_list_file.as_deref(), Some("ban.txt"));
        assert_eq!(global.compression_methods, [Encoding::Zstd]);
        assert!(main.tls.as_ref().unwrap().tls13_only);
        assert_eq!(main.headers.remove, ["X-B"]);
        assert_eq!(main.headers.set, [("X-A".into(), "2".into())]);
        let route = |path: &str| main.routes.iter().find(|r| r.path == path).unwrap();
        assert_eq!(route("/p").methods, ["GET"]);
        assert_eq!(route("/p").verdict("10.1.2.3".parse().unwrap()), Some(true));
        assert_eq!(
            route("/p").verdict("11.0.0.1".parse().unwrap()),
            Some(false)
        );
        let Action::Proxy(backend) = &route("/p").action else {
            panic!("not proxy");
        };
        assert_eq!(
            backend.set_headers,
            [("Host".into(), Template::lenient("$host"))]
        );
        let Action::FastCgi(f) = &route("/f").action else {
            panic!("not fastcgi");
        };
        assert_eq!(f.params, [("A".into(), Template::text("1"))]);
        assert_eq!(config, ok(FULL_JSON));
    }

    fn project_file(path: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
    }

    #[test]
    fn example_config_loads() {
        let config = load(&project_file("test-assets/config/example.hcl")).unwrap();
        assert_eq!(config.servers.len(), 2);
        assert_eq!(config.servers[0].name, "main-server");
        assert!(config.servers[0].routes[0].path.len() > 1);
    }

    #[test]
    fn documented_examples_load() {
        let text = fs::read_to_string(project_file("docs/configuration.md")).unwrap();
        let examples: Vec<&str> = text
            .split("\n```hcl\n")
            .skip(1)
            .filter_map(|part| part.split_once("\n```").map(|(code, _)| code))
            .collect();
        assert!(examples.len() >= 6);
        for example in examples {
            ok(example);
        }
    }

    #[test]
    fn files_are_checked() {
        let dir = std::env::temp_dir().join(format!("config-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, content: &str| {
            let path = dir.join(name);
            fs::write(&path, content).unwrap();
            path.display().to_string()
        };
        let pair = || rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let (first, second) = (pair(), pair());
        let cert = file("cert.pem", &first.cert.pem());
        let key = file("key.pem", &first.signing_key.serialize_pem());
        let other = file("other.pem", &second.signing_key.serialize_pem());
        let ban = file(
            "ban.txt",
            "# c\n10.0.0.1\n10.0.0.0/8 # ok\n1.2.3.4-1.2.3.9\nnope\n",
        );
        let missing = dir.join("missing").display().to_string();
        let root = dir.display().to_string();

        let config = |cert: &str, key: &str, root: &str, ban: &str| {
            ok(&format!(
                "global {{ ban_list_file = \"{ban}\" }}\nserver \"a\" {{\n root = \"{root}\"\n \
                 tls {{\n enabled = true\n cert = \"{cert}\"\n key = \"{key}\"\n }}\n}}\n"
            ))
        };
        let good = config(&cert, &key, &root, &ban);
        assert_eq!(check_files(&good), [] as [String; 0]);
        let warnings = file_warnings(&good);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("range syntax") && warnings[0].contains(":4 "));
        assert!(warnings[1].contains("Invalid ban list entry"));

        for (cert, key) in [(&cert, &other), (&ban, &key), (&cert, &cert)] {
            let problems = check_files(&config(cert, key, &root, &ban));
            assert!(
                problems.len() == 1 && problems[0].starts_with("server \"a\" > tls: cannot "),
                "{problems:?}"
            );
        }

        let problems = check_files(&config(&missing, &root, &ban, &missing));
        let places: Vec<&str> = problems
            .iter()
            .map(|p| p.split(": ").next().unwrap())
            .collect();
        assert_eq!(
            places,
            [
                "global > ban_list_file",
                "server \"a\" > root",
                "server \"a\" > tls > cert",
                "server \"a\" > tls > key",
            ]
        );
        assert!(problems[0].ends_with(": No such file or directory"));
        fs::remove_file(dir.join("cert.pem")).unwrap();
        fs::remove_file(dir.join("key.pem")).unwrap();
        fs::remove_file(dir.join("other.pem")).unwrap();
        fs::remove_file(dir.join("ban.txt")).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
}
