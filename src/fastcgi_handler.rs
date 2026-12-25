//! FastCGI ルート: 実行するスクリプトの決定、CGI 変数の組み立て、応答の変換。

use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::time::timeout;

use crate::config;
use crate::fastcgi::{Error, Output, Params, Pool};
use crate::http::{
    Body, BoxFuture, HTML, Headers, MAX_HEADER_COUNT, NameSet, Request, Response, Source, any_byte,
    is_control, is_plain_name, is_token,
};
use crate::static_files::{is_source_name, replaced_by_root, root_of};
use crate::target::{Target, strip_authority};
use crate::vars::{DocumentRoot, Scope};

const BUFFER_LIMIT: u64 = 1024 * 1024;
const MAX_HEADER_BLOCK: usize = 64 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const IDEMPOTENT: [&str; 6] = ["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"];

/// アプリケーションに渡さないヘッダー。proxy は HTTP_PROXY になってしまう (httpoxy)。
/// content-type と content-length は、HTTP_ の付かない変数で渡す
static NOT_FORWARDED: LazyLock<NameSet> = LazyLock::new(|| {
    let others = ["proxy", "content-type", "content-length"];
    NameSet::new(HOP_BY_HOP.into_iter().chain(others))
});

const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
/// pipeline や cache が名前で参照するため、表記をそろえる
const CANONICAL_NAMES: [&str; 13] = [
    "Alt-Svc",
    "Cache-Control",
    "Content-Encoding",
    "Content-Type",
    "ETag",
    "Expires",
    "Last-Modified",
    "Location",
    "Referrer-Policy",
    "Set-Cookie",
    "Vary",
    "X-Content-Type-Options",
    "X-Frame-Options",
];

#[derive(Clone)]
pub struct FastCgiRoute {
    config: config::FastCgi,
    /// このホストの server.root
    root: Option<String>,
    /// FastCGI サーバーから見たドキュメントルート。末尾の "/" は無い
    document_root: Vec<u8>,
    /// document_root に置き換わる、パスの先頭の部分 (nginx の alias)
    replaced: Vec<u8>,
    server_host: String,
    server_port: u16,
    allow_dotfiles: bool,
    cached: bool,
    buffer_limit: u64,
    pool: Arc<Pool>,
}

pub enum Outcome {
    /// 通常のファイルなので、静的配信に任せる
    Static,
    /// FastCGI に渡さず決まった応答 (404、301 など)
    Local(Response),
    /// アプリケーションの応答か、その失敗 (502、503、504)
    Origin { response: Response, ok: bool },
}

enum Resolved {
    Script { name: Vec<u8>, path_info: Vec<u8> },
    Static,
    Redirect(Vec<u8>),
    NotFound,
}

impl FastCgiRoute {
    /// route.action は FastCgi でなければならない。
    pub fn new(route: &config::Route, server: &config::Server, max_object_size: u64) -> Self {
        let config::Action::FastCgi(config) = &route.action else {
            panic!("not a fastcgi route: {}", route.path);
        };
        // リクエストごとに決まるものは `at` で置き換える
        let root = match root_of(route, server) {
            DocumentRoot::Fixed(root) => String::from_utf8_lossy(root).into_owned(),
            DocumentRoot::Computed(_) => String::new(),
        };
        let root = Some(root).filter(|root| !root.is_empty());
        let mut document_root = match (&config.root, &root) {
            (Some(remote), _) if !remote.is_empty() => remote.clone().into_bytes(),
            (_, Some(local)) => absolute(local),
            _ => Vec::new(),
        };
        while document_root.last() == Some(&b'/') {
            document_root.pop();
        }
        let cached = route.cache.is_some();
        Self {
            config: config.clone(),
            root,
            document_root,
            replaced: replaced_by_root(route).as_bytes().to_vec(),
            server_host: server.host.clone(),
            server_port: server.port,
            allow_dotfiles: route.allow_dotfiles,
            cached,
            buffer_limit: if cached {
                BUFFER_LIMIT.max(max_object_size)
            } else {
                BUFFER_LIMIT
            },
            pool: Pool::new(config),
        }
    }

    /// ドキュメントルートを root にしたもの。
    fn at(&self, root: &[u8]) -> Self {
        let mut document_root = match &self.config.root {
            Some(remote) if !remote.is_empty() => self.document_root.clone(),
            _ => root.to_vec(),
        };
        while document_root.last() == Some(&b'/') {
            document_root.pop();
        }
        Self {
            root: String::from_utf8(root.to_vec()).ok(),
            document_root,
            ..self.clone()
        }
    }

    pub fn intercepts_errors(&self) -> bool {
        self.config.intercept_errors
    }

    pub async fn serve(&self, request: &Request, scope: &Scope<'_>) -> Outcome {
        match scope.root {
            DocumentRoot::Fixed(_) => self.serve_script(request, scope).await,
            DocumentRoot::Computed(_) => self.at(&scope.root()).serve_script(request, scope).await,
        }
    }

    async fn serve_script(&self, request: &Request, scope: &Scope<'_>) -> Outcome {
        let target = scope.target;
        let local = |status| Outcome::Local(Response::new(status));
        if self.config.check_script && self.root.is_none() {
            log::error!("fastcgi route needs server.root or check_script=false");
            return local(500);
        }
        let (name, path_info) = match self.resolve(target) {
            Resolved::Script { name, path_info } => (name, path_info),
            Resolved::NotFound => return local(404),
            Resolved::Redirect(location) => {
                return Outcome::Local(Response::new(301).with("Location", location));
            }
            Resolved::Static if request.is("OPTIONS") => {
                let response = Response::new(204).with("Allow", "GET, HEAD, OPTIONS");
                return Outcome::Local(response);
            }
            Resolved::Static => return Outcome::Static,
        };

        // "/files" の alias に "/files../secret.php" が来ると、外に出てしまう
        let rest = name.strip_prefix(&self.replaced[..]).unwrap_or(&name);
        if rest.split(|&b| b == b'/').any(|part| part == b"..") {
            return local(404);
        }
        let params = self.params(request, scope, &name, &path_info).encode();
        let idempotent = IDEMPOTENT.iter().any(|method| request.is(method));
        let body = request.body.clone();
        let result = match self.pool.request(&params, body, idempotent).await {
            Ok(output) => self.response(request, output).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(mut response) => {
                response.relayed = true;
                Outcome::Origin {
                    ok: response.status < 500,
                    response,
                }
            }
            Err(error) => {
                let status = error.status();
                log::error!(
                    "FastCGI {status}: {} \"{}\": {error}",
                    request.method.escape_ascii(),
                    name.escape_ascii()
                );
                Outcome::Origin {
                    response: Response::new(status),
                    ok: false,
                }
            }
        }
    }

    // --- スクリプトの決定 ----------------------------------------------------

    /// このホストの root の下にあるものの情報。
    fn stat(&self, path: &[u8]) -> Option<Metadata> {
        let root = self.root.as_deref()?.trim_end_matches('/').as_bytes();
        let mut full = Vec::with_capacity(root.len() + path.len() + 1);
        full.extend_from_slice(root);
        for segment in path.split(|&b| b == b'/') {
            match segment {
                b"" | b"." => {}
                b".." => return None,
                _ => {
                    full.push(b'/');
                    full.extend_from_slice(segment);
                }
            }
        }
        if full.is_empty() {
            full.push(b'/');
        }
        fs::metadata(OsStr::from_bytes(&full)).ok()
    }

    fn front_controller(&self) -> Resolved {
        match &self.config.front_controller {
            Some(script) if !script.is_empty() => Resolved::Script {
                name: format!("/{}", script.trim_start_matches('/')).into_bytes(),
                path_info: Vec::new(),
            },
            _ => Resolved::NotFound,
        }
    }

    fn resolve(&self, target: &Target) -> Resolved {
        let segments: Vec<&[u8]> = target.segments().collect();
        let dotted = segments
            .iter()
            .any(|s| s.starts_with(b".") && s != b".well-known");
        if dotted && !self.allow_dotfiles {
            return Resolved::NotFound;
        }
        let extensions = &self.config.script_extensions;
        if extensions.is_empty() {
            return self.front_controller();
        }
        if !self.config.check_script && extensions.iter().any(String::is_empty) {
            return match dotted {
                true => Resolved::NotFound,
                false => {
                    let mut name = target.uri().into_owned();
                    if name.ends_with(b"/") {
                        name.extend_from_slice(self.config.index.as_bytes());
                    }
                    Resolved::Script {
                        name,
                        path_info: Vec::new(),
                    }
                }
            };
        }
        let is_file = |path: &[u8]| self.stat(path).is_some_and(|m| m.is_file());
        let script = |name| Resolved::Script {
            name,
            path_info: Vec::new(),
        };

        let found = segments
            .iter()
            .position(|s| extensions.iter().any(|e| s.ends_with(e.as_bytes())));
        if let Some(index) = found {
            if dotted {
                return Resolved::NotFound;
            }
            let name = [&b"/"[..], &segments[..=index].join(&b'/')].concat();
            if self.config.check_script && !is_file(&name) {
                return self.front_controller();
            }
            let mut path_info = Vec::new();
            for segment in &segments[index + 1..] {
                path_info.push(b'/');
                path_info.extend_from_slice(segment);
            }
            if target.trailing_slash {
                path_info.push(b'/');
            }
            return Resolved::Script { name, path_info };
        }

        let path = target.decoded().to_vec();
        let is_directory_url = target.trailing_slash || segments.is_empty();
        let mut index = path.clone();
        if !segments.is_empty() {
            index.push(b'/');
        }
        index.extend_from_slice(self.config.index.as_bytes());

        if !self.config.check_script {
            return match (dotted, is_directory_url) {
                (true, _) => Resolved::NotFound,
                (false, true) => script(index),
                (false, false) => self.front_controller(),
            };
        }

        let found = self.stat(&path);
        if found.as_ref().is_some_and(Metadata::is_file) && !target.trailing_slash {
            let name = segments.last().copied().unwrap_or_default();
            return if is_source_name(name, extensions) {
                Resolved::NotFound
            } else {
                Resolved::Static
            };
        }
        if dotted {
            return Resolved::NotFound;
        }
        if found.is_some_and(|m| m.is_dir()) && is_file(&index) {
            if is_directory_url {
                return script(index);
            }
            // "\" はブラウザが "/" と解釈し、別ホストへの誘導になる
            let mut location = Vec::new();
            for byte in target.raw_path() {
                match byte {
                    b'\\' => location.extend_from_slice(b"%5C"),
                    _ => location.push(byte),
                }
            }
            location.push(b'/');
            if !target.query.is_empty() {
                location.push(b'?');
                location.extend_from_slice(&target.query);
            }
            return Resolved::Redirect(location);
        }
        self.front_controller()
    }

    // --- CGI 変数 ------------------------------------------------------------

    fn params(
        &self,
        request: &Request,
        scope: &Scope<'_>,
        name: &[u8],
        path_info: &[u8],
    ) -> Params {
        let target = scope.target;
        let mut uri = strip_authority(&request.target).unwrap_or_else(|| {
            let mut uri = target.raw_path();
            if !target.query.is_empty() {
                uri.push(b'?');
                uri.extend_from_slice(&target.query);
            }
            uri
        });
        if let Some(fragment) = uri.iter().position(|&b| b == b'#') {
            uri.truncate(fragment);
        }
        let host = request.header("host");
        // IPv6 の "[::1]:80" は角括弧までがホスト名
        let server_name = match host.first() {
            None => self.server_host.as_bytes(),
            Some(b'[') => host.split_inclusive(|&b| b == b']').next().unwrap_or(&host),
            Some(_) => host.split(|&b| b == b':').next().unwrap_or(&host),
        };
        let document_root = &self.document_root[..];
        let file = name.strip_prefix(&self.replaced[..]).unwrap_or(name);
        let slash: &[u8] = if file.starts_with(b"/") { b"" } else { b"/" };

        let mut params = Params::with_capacity(24 + request.headers.len(), 2048);
        params.add(b"GATEWAY_INTERFACE", &[b"CGI/1.1"]);
        params.add(b"SERVER_SOFTWARE", &[b"MyHTTPServer"]);
        params.add(b"SERVER_PROTOCOL", &[request.version.name().as_bytes()]);
        params.add(b"REQUEST_METHOD", &[&request.method]);
        params.add(b"REQUEST_URI", &[&uri]);
        params.add(b"SCRIPT_NAME", &[name]);
        params.add(b"SCRIPT_FILENAME", &[document_root, slash, file]);
        params.add(b"PATH_INFO", &[path_info]);
        params.add(b"DOCUMENT_ROOT", &[document_root]);
        params.add(b"DOCUMENT_URI", &[name, path_info]);
        params.add(b"QUERY_STRING", &[&target.query]);
        params.add(b"CONTENT_TYPE", &[&request.header("content-type")]);
        params.add_number("CONTENT_LENGTH", request.body.len() as u64);
        params.add_shown("REMOTE_ADDR", request.peer.ip);
        params.add_number("REMOTE_PORT", request.peer.port.into());
        params.add(b"SERVER_ADDR", &[self.server_host.as_bytes()]);
        params.add(b"SERVER_NAME", &[server_name]);
        params.add_number("SERVER_PORT", self.server_port.into());
        params.add(b"REQUEST_SCHEME", &[request.scheme().as_bytes()]);
        params.add(b"REDIRECT_STATUS", &[b"200"]);
        if !path_info.is_empty() {
            params.add(b"PATH_TRANSLATED", &[document_root, path_info]);
        }
        if request.peer.https {
            params.add(b"HTTPS", &[b"on"]);
        }

        let connection = request.header("connection");
        let listed = |name: &[u8]| {
            let mut tokens = connection.split(|&b| b == b',');
            tokens.any(|token| token.trim_ascii().eq_ignore_ascii_case(name))
        };
        let mut key = Vec::with_capacity(64);
        for (header, value) in request.headers.iter() {
            if !is_plain_name(header)
                || NOT_FORWARDED.contains(header)
                || !connection.is_empty() && listed(header)
                // キャッシュが保存するのは無圧縮の応答にして、圧縮はこちらで行う
                || self.cached && header.eq_ignore_ascii_case(b"accept-encoding")
            {
                continue;
            }
            key.clear();
            key.extend_from_slice(b"HTTP_");
            key.extend(header.iter().map(|&b| match b {
                b'-' => b'_',
                _ => b.to_ascii_uppercase(),
            }));
            let cookie = header.eq_ignore_ascii_case(b"cookie");
            params.join(&key, if cookie { b"; " } else { b", " }, value);
        }

        let scope = Scope {
            root: DocumentRoot::Fixed(document_root),
            script: (name, path_info),
            ..*scope
        };
        for (key, template) in &self.config.params {
            params.set(key.as_bytes(), &template.eval(&scope));
        }
        params.remove(b"HTTP_PROXY");
        params
    }

    // --- 応答の変換 ----------------------------------------------------------

    async fn response(&self, request: &Request, mut output: Output) -> Result<Response, Error> {
        let (block, rest) = read_header_block(&mut output).await?;
        let head = parse_headers(&block)?;
        let mut response = head.response;
        let encoding = response.headers.joined("content-encoding");
        let encoded = !encoding.is_empty() && !encoding.eq_ignore_ascii_case(b"identity");
        response.compressible = !encoded;

        let is_head = request.is("HEAD");
        if is_head || matches!(response.status, 204 | 304) {
            drain(output).await;
            if is_head {
                response.compressible = false;
                response.body = Body::Omitted(head.length.filter(|_| !encoded));
            }
            return Ok(response);
        }

        let mut relay = Relay {
            rest,
            output,
            remaining: head.length,
        };
        // ほとんどは 1 つで終わるので、2 つ目が届くまで複製しない
        let mut first = Bytes::new();
        let mut buffered = BytesMut::new();
        while !head.unbuffered && (first.len() + buffered.len()) as u64 <= self.buffer_limit {
            let Some(chunk) = relay.chunk().await? else {
                response.body = Body::Bytes(match buffered.is_empty() {
                    false => buffered.freeze(),
                    // 受信した領域を指したまま保存すると、領域全体を抱え続ける
                    true if self.cached => Bytes::copy_from_slice(&first),
                    true => first,
                });
                return Ok(response);
            };
            if first.is_empty() && buffered.is_empty() {
                first = chunk;
            } else {
                buffered.extend_from_slice(&std::mem::take(&mut first));
                buffered.extend_from_slice(&chunk);
            }
        }
        response.body = Body::Stream {
            source: Box::new(Streaming {
                prefix: match buffered.is_empty() {
                    true => first,
                    false => buffered.freeze(),
                },
                relay,
            }),
            length: head.length,
        };
        Ok(response)
    }
}

/// Python の os.path.abspath と同じく、symlink を解決せずに絶対パスにする。
fn absolute(path: &str) -> Vec<u8> {
    let current = std::env::current_dir().unwrap_or_default();
    let mut out = PathBuf::new();
    for component in current.join(Path::new(path)).components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out.into_os_string().into_vec()
}

fn bad(message: &str) -> Error {
    Error::Failed(message.into())
}

/// (ヘッダー部, 読み過ぎた本体) を返す。
async fn read_header_block(output: &mut Output) -> Result<(Bytes, Bytes), Error> {
    let split = |mut block: Bytes, (at, end)| {
        let rest = block.split_off(end);
        block.truncate(at);
        (block, rest)
    };
    let ended = || bad("response ended inside the header block");
    // ほとんどは 1 つ目に収まるので、そのときは複製しない
    let first = output.next().await?.ok_or_else(ended)?;
    if let Some(found) = header_end(&first, 0)? {
        return Ok(split(first, found));
    }
    let mut buffer = BytesMut::from(&first[..]);
    loop {
        let searched = buffer.len();
        buffer.extend_from_slice(&output.next().await?.ok_or_else(ended)?);
        if let Some(found) = header_end(&buffer, searched)? {
            return Ok(split(buffer.freeze(), found));
        }
    }
}

/// 空行 (\n\n か \n\r\n) の、最初の改行の位置と、空行の終わり。searched までは調べ終えている。
fn header_end(buffer: &[u8], searched: usize) -> Result<Option<(usize, usize)>, Error> {
    if buffer.starts_with(b"\n") || buffer.starts_with(b"\r\n") {
        return Err(bad("response has no header block"));
    }
    let from = searched.saturating_sub(2);
    let found = memchr::memchr_iter(b'\n', &buffer[from..]).find_map(|i| {
        let at = from + i;
        match &buffer[at + 1..] {
            [b'\n', ..] => Some((at, at + 2)),
            [b'\r', b'\n', ..] => Some((at, at + 3)),
            _ => None,
        }
    });
    match found.map_or(buffer.len(), |(_, end)| end) {
        ..=MAX_HEADER_BLOCK => Ok(found),
        _ => Err(bad("response header block too large")),
    }
}

struct Head {
    /// 本文は空
    response: Response,
    length: Option<u64>,
    /// 届いた分からすぐ送る
    unbuffered: bool,
}

fn parse_headers(block: &Bytes) -> Result<Head, Error> {
    // 名前と値は、block の領域を共有する
    let mut fields = Headers::with_capacity(16);
    for line in block.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = memchr::memchr(b':', line).ok_or_else(|| bad("malformed header line"))?;
        let (name, mut value) = (&line[..colon], &line[colon + 1..]);
        while let [b' ' | b'\t', rest @ ..] = value {
            value = rest;
        }
        while let [rest @ .., b' ' | b'\t'] = value {
            value = rest;
        }
        // 読み捨てると、保存を禁じる Cache-Control や Set-Cookie を見落とす
        if !is_token(name) || any_byte(value, is_control) {
            let shown = name[..name.len().min(64)].escape_ascii();
            return Err(Error::Failed(format!(
                "invalid response header \"{shown}\""
            )));
        }
        if fields.len() == MAX_HEADER_COUNT {
            return Err(bad("too many response headers"));
        }
        fields.push_clean(block.slice_ref(name), block.slice_ref(value));
    }
    if fields.has_too_many_options() {
        return Err(bad("too many connection options"));
    }

    let hop_by_hop = fields.joined("connection");
    let listed = |name: &[u8]| {
        let mut tokens = hop_by_hop.split(|&b| b == b',');
        tokens.any(|token| token.trim_ascii().eq_ignore_ascii_case(name))
    };
    let mut status = None;
    let mut content_type = Bytes::new();
    let mut length = Bytes::new();
    let mut buffering = Bytes::new();
    let mut headers: Vec<(Bytes, Bytes)> = Vec::with_capacity(fields.len());
    let mut lowered = Vec::with_capacity(32);
    for (name, value) in fields.iter() {
        lowered.clear();
        lowered.extend(name.iter().map(u8::to_ascii_lowercase));
        match &lowered[..] {
            b"status" => {
                status = Some(parse_status(value).ok_or_else(|| {
                    let shown = value[..value.len().min(32)].escape_ascii();
                    Error::Failed(format!("invalid Status \"{shown}\""))
                })?);
            }
            b"content-type" => content_type = value.clone(),
            b"content-length" => length = value.clone(),
            b"x-accel-redirect" | b"x-sendfile" | b"x-lighttpd-send-file" => {
                let name = name.escape_ascii();
                log::warn!("Ignoring {name} from FastCGI application");
            }
            b"x-accel-buffering" => buffering = value.clone(),
            b"set-cookie" | b"server" | b"date" => {}
            // 鮮度の指定は、応答キャッシュが読んで取り除く
            b"x-accel-expires" => headers.push((name.clone(), value.clone())),
            other if other.starts_with(b"x-accel-") => {}
            other if HOP_BY_HOP.iter().any(|h| h.as_bytes() == other) => {}
            other if !hop_by_hop.is_empty() && listed(other) => {}
            _ => match headers
                .iter_mut()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
            {
                Some((_, joined)) => *joined = [&joined[..], b", ", value].concat().into(),
                None => {
                    let mut known = CANONICAL_NAMES.iter();
                    let known = known.find(|c| c.as_bytes().eq_ignore_ascii_case(name));
                    let shown = known.map(|c| Bytes::from_static(c.as_bytes()));
                    headers.push((shown.unwrap_or_else(|| name.clone()), value.clone()));
                }
            },
        }
    }

    let moved = headers.iter().any(|(name, _)| name == "Location");
    let status = status.unwrap_or(if moved { 302 } else { 200 });
    const EVENT_STREAM: &[u8] = b"text/event-stream";
    let event_stream = content_type
        .get(..EVENT_STREAM.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(EVENT_STREAM));
    if content_type.is_empty() {
        content_type = Bytes::from_static(b"application/octet-stream");
    } else if content_type == HTML {
        content_type = Bytes::from_static(HTML.as_bytes());
    }
    let mut response = Response::typed(status, content_type);
    for (name, value) in headers {
        response.headers.push_clean(name, value);
    }
    for cookie in fields.all("set-cookie") {
        let name = Bytes::from_static(b"Set-Cookie");
        response.headers.push_clean(name, cookie.clone());
    }
    let digits = !length.is_empty() && length.iter().all(u8::is_ascii_digit);
    Ok(Head {
        response,
        length: std::str::from_utf8(&length)
            .ok()
            .filter(|_| digits)
            .and_then(|text| text.parse().ok()),
        unbuffered: event_stream || buffering.eq_ignore_ascii_case(b"no"),
    })
}

/// "200" か "200 OK" の形。1xx は受け付けない。
fn parse_status(value: &[u8]) -> Option<u16> {
    let (code, rest) = value.split_first_chunk::<3>()?;
    let valid = matches!(code[0], b'2'..=b'5')
        && code.iter().all(u8::is_ascii_digit)
        && matches!(rest.first(), None | Some(b' ' | b'\t'));
    valid.then(|| code.iter().fold(0, |n, b| n * 10 + u16::from(b - b'0')))
}

/// 本体を使わない応答でも、短ければ読み切って接続を再利用する。
async fn drain(mut output: Output) {
    let reading = async {
        let mut total = 0;
        while let Some(chunk) = output.next().await? {
            total += chunk.len() as u64;
            if total > BUFFER_LIMIT {
                break;
            }
        }
        Ok::<_, Error>(())
    };
    // 出力を続けるアプリに HEAD の応答を待たせない
    match timeout(DRAIN_TIMEOUT, reading).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => log::warn!("FastCGI failed while discarding body: {e}"),
        Err(e) => log::warn!("FastCGI failed while discarding body: {e}"),
    }
}

/// ヘッダーより後ろの本体。
struct Relay {
    /// ヘッダーと一緒に読んだ分
    rest: Bytes,
    output: Output,
    /// Content-Length の残り
    remaining: Option<u64>,
}

impl Relay {
    async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        let chunk = if self.rest.is_empty() {
            self.output.next().await?
        } else {
            Some(std::mem::take(&mut self.rest))
        };
        // 広告した Content-Length と本体がずれると、HTTP/1.1 の区切りが壊れる
        let Some(remaining) = &mut self.remaining else {
            return Ok(chunk);
        };
        let Some(mut chunk) = chunk else {
            return match remaining {
                0 => Ok(None),
                _ => Err(bad("FastCGI body shorter than its Content-Length")),
            };
        };
        if chunk.len() as u64 > *remaining {
            log::warn!("FastCGI body exceeds its Content-Length; truncating");
            chunk.truncate(*remaining as usize);
            self.output.close();
        }
        *remaining -= chunk.len() as u64;
        Ok((!chunk.is_empty()).then_some(chunk))
    }
}

struct Streaming {
    /// バッファしきれずに読み終えた分
    prefix: Bytes,
    relay: Relay,
}

impl Source for Streaming {
    fn next(&mut self) -> BoxFuture<'_, io::Result<Option<Bytes>>> {
        Box::pin(async move {
            if !self.prefix.is_empty() {
                return Ok(Some(std::mem::take(&mut self.prefix)));
            }
            self.relay.chunk().await.map_err(io::Error::other)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use super::*;
    use crate::config::{Action, Address, FastCgi, Route, Server};
    use crate::fastcgi::tests::{Incoming, Seen, record, responder, settings, until};
    use crate::http::{Peer, Version};
    use crate::target;
    use crate::vars::Template;

    struct Site(PathBuf);

    impl Site {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let name = format!("fcgi-{}-{}", std::process::id(), NEXT.fetch_add(1, SeqCst));
            let root = std::env::temp_dir().join(name);
            for name in [
                "index.php",
                "info.php",
                "sub/index.php",
                "style.css",
                "uploads/evil.jpg",
                "config.PHP",
                "lib.phtml",
                "lib.inc",
                "app.phar",
                "index.php~",
                "index.php.bak",
                "wp-config.php.save",
                ".env",
                ".hidden/a.php",
                "empty/readme.txt",
            ] {
                let path = root.join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, "SECRET").unwrap();
            }
            fs::create_dir_all(root.join("dir.php")).unwrap();
            Self(root)
        }

        fn server(&self) -> Server {
            Server {
                host: "127.0.0.1".into(),
                port: 8080,
                root: Some(self.0.to_str().unwrap().into()),
                ..Server::default()
            }
        }

        fn route(&self, config: FastCgi) -> FastCgiRoute {
            let route = Route {
                action: Action::FastCgi(config),
                ..Route::default()
            };
            FastCgiRoute::new(&route, &self.server(), 0)
        }
    }

    impl Drop for Site {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn nowhere() -> FastCgi {
        settings(Address::Tcp("127.0.0.1".into(), 1))
    }

    fn request(method: &'static str, target: &str) -> Request {
        let mut headers = Headers::default();
        headers.push("Host", "example.test:8080");
        Request {
            method: method.into(),
            target: target.to_owned().into(),
            version: Version::Http11,
            headers,
            body: Bytes::new(),
            peer: Peer {
                ip: [192, 0, 2, 7].into(),
                port: 40000,
                https: false,
                connection: None,
            },
            upgrade: None,
        }
    }

    async fn serve(route: &FastCgiRoute, request: &Request) -> Outcome {
        let target = target::parse(&request.target).unwrap();
        let server = Server::default();
        let scope = Scope::new(request, &target, &server);
        route.serve(request, &scope).await
    }

    async fn origin(route: &FastCgiRoute, request: &Request) -> Response {
        match serve(route, request).await {
            Outcome::Origin { response, ok } => {
                assert_eq!(ok, response.status < 500);
                response
            }
            _ => panic!("not an origin response"),
        }
    }

    async fn body(body: Body) -> io::Result<Vec<u8>> {
        match body {
            Body::Bytes(bytes) => Ok(bytes.to_vec()),
            Body::Stream { mut source, .. } => {
                let mut all = Vec::new();
                while let Some(chunk) = source.next().await? {
                    assert!(!chunk.is_empty());
                    all.extend_from_slice(&chunk);
                }
                Ok(all)
            }
            _ => panic!("unexpected body"),
        }
    }

    /// 決まった出力を返す相手。
    async fn replying(output: Vec<u8>) -> (FastCgi, Arc<Seen>) {
        let output = Arc::new(output);
        let (address, seen) = responder(move |mut request: Incoming, _| {
            let output = output.clone();
            async move {
                request.respond(&output).await;
                Some(request)
            }
        })
        .await;
        (settings(address), seen)
    }

    #[test]
    fn resolves_scripts() {
        let site = Site::new();
        let mut config = nowhere();
        let show = |config: &FastCgi, path: &str| {
            let route = site.route(config.clone());
            match route.resolve(&target::parse(&Bytes::copy_from_slice(path.as_bytes())).unwrap()) {
                Resolved::Script { name, path_info } => {
                    format!("{}|{}", name.escape_ascii(), path_info.escape_ascii())
                }
                Resolved::Static => "static".into(),
                Resolved::Redirect(location) => format!("-> {}", location.escape_ascii()),
                Resolved::NotFound => "404".into(),
            }
        };
        for (path, expected) in [
            ("/", "/index.php|"),
            ("/info.php", "/info.php|"),
            ("/info.php/a/b?x=1", "/info.php|/a/b"),
            ("/info.php/a/", "/info.php|/a/"),
            ("/info.php/x.php", "/info.php|/x.php"),
            ("/sub/", "/sub/index.php|"),
            ("/sub?a=1&b=2", "-> /sub/?a=1&b=2"),
            ("/style.css", "static"),
            ("/style.css/", "404"),
        ] {
            assert_eq!(show(&config, path), expected, "{path}");
        }
        for front in [None, Some("/index.php".to_owned())] {
            config.front_controller = front.clone();
            for path in [
                "/uploads/evil.jpg/x.php",
                "/uploads/evil.jpg%2Fx.php",
                "/nope.php",
                "/nope.php/info.php",
                "/dir.php",
                "/pretty/url",
                "/empty/",
            ] {
                let expected = front.as_ref().map_or("404", |_| "/index.php|");
                assert_eq!(show(&config, path), expected, "{path}");
            }
        }
        for path in [
            "/config.PHP",
            "/lib.phtml",
            "/lib.inc",
            "/app.phar",
            "/index.php~",
            "/index.php.bak",
            "/index.php%7E",
            "/wp-config.php.save",
            "/.env",
            "/%2Eenv",
            "/.hidden/a.php",
            "/.hidden/a.php/x",
            "/info.php/.x",
        ] {
            assert_eq!(show(&config, path), "404", "{path}");
        }

        config.check_script = false;
        config.front_controller = None;
        for (path, expected) in [
            ("/remote/only.php/p", "/remote/only.php|/p"),
            ("/blog/", "/blog/index.php|"),
            ("/style.css", "404"),
        ] {
            assert_eq!(show(&config, path), expected, "{path}");
        }
    }

    #[test]
    fn builds_params() {
        let site = Site::new();
        let mut config = nowhere();
        config.params = vec![
            (
                "X_CUSTOM".into(),
                Template::lenient("$remote_addr|$host|$document_root"),
            ),
            ("HTTP_PROXY".into(), Template::text("never")),
        ];
        let route = site.route(config);
        let mut request = request("POST", "http://example.test/info.php/%E6%97%A5?q=%20#f");
        for (name, value) in [
            ("Proxy", "http://evil.test"),
            ("X_Forwarded_For", "spoofed"),
            ("X-Real-Thing", "yes"),
            ("Content-Type", "text/plain"),
            ("Content-Length", "999"),
            ("Connection", "close, x-drop"),
            ("X-Drop", "1"),
            ("Cookie", "a=1"),
            ("cookie", "b=2"),
        ] {
            request.headers.push(name, value);
        }
        request.body = Bytes::from_static(b"abc");
        let target = target::parse(&request.target).unwrap();
        let server = site.server();
        let scope = Scope::new(&request, &target, &server);
        let params: HashMap<String, String> = route
            .params(&request, &scope, b"/info.php", "/日".as_bytes())
            .iter()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .map(|(k, v)| (String::from_utf8(k).unwrap(), String::from_utf8(v).unwrap()))
            .collect();
        let root = site.0.to_str().unwrap();
        for (key, expected) in [
            ("REQUEST_URI", "/info.php/%E6%97%A5?q=%20".to_owned()),
            ("SCRIPT_FILENAME", format!("{root}/info.php")),
            ("DOCUMENT_ROOT", root.to_owned()),
            ("PATH_TRANSLATED", format!("{root}/日")),
            ("QUERY_STRING", "q=%20".into()),
            ("CONTENT_TYPE", "text/plain".into()),
            ("CONTENT_LENGTH", "3".into()),
            ("REMOTE_ADDR", "192.0.2.7".into()),
            ("REMOTE_PORT", "40000".into()),
            ("SERVER_NAME", "example.test".into()),
            ("SERVER_PORT", "8080".into()),
            ("SERVER_PROTOCOL", "HTTP/1.1".into()),
            ("HTTP_X_REAL_THING", "yes".into()),
            ("HTTP_COOKIE", "a=1; b=2".into()),
            ("X_CUSTOM", format!("192.0.2.7|example.test:8080|{root}")),
        ] {
            assert_eq!(params.get(key), Some(&expected), "{key}");
        }
        for key in [
            "HTTP_PROXY",
            "HTTP_X_FORWARDED_FOR",
            "HTTP_CONNECTION",
            "HTTP_X_DROP",
            "HTTP_CONTENT_LENGTH",
            "HTTPS",
            "REMOTE_USER",
        ] {
            assert!(!params.contains_key(key), "{key}");
        }
        let relative = absolute("a/./b/../c");
        assert!(relative.starts_with(b"/") && relative.ends_with(b"/a/c"));
    }

    #[tokio::test]
    async fn converts_response_headers() {
        let raw = b"Status: 201 Created\nContent-Type: text/plain\n\
            Set-Cookie: a=1; Path=/\r\nSet-Cookie: b=2\n\
            X-Multi: one\nx-multi: two\n\
            Connection: x-hop\nX-Hop: 1\nTransfer-Encoding: chunked\n\
            Server: PHP\nDate: now\nX-Sendfile: /etc/passwd\n\
            X-Accel-Redirect: /internal\nx-frame-options: SAMEORIGIN\n\r\nhello\n\nworld";
        let (config, _) = replying(raw.to_vec()).await;
        let site = Site::new();
        let response = origin(&site.route(config), &request("GET", "/info.php")).await;
        assert_eq!(response.status, 201);
        let headers: Vec<_> = response
            .headers
            .iter()
            .map(|(n, v)| format!("{}={}", n.escape_ascii(), v.escape_ascii()))
            .collect();
        assert_eq!(
            headers,
            [
                "Content-Type=text/plain",
                "X-Multi=one, two",
                "X-Frame-Options=SAMEORIGIN",
                "Set-Cookie=a=1; Path=/",
                "Set-Cookie=b=2",
            ]
        );
        assert!(response.compressible);
        assert_eq!(body(response.body).await.unwrap(), b"hello\n\nworld");
    }

    #[tokio::test]
    async fn status_and_malformed_output() {
        let large = [&b"X-Big: "[..], &[b'a'; 70000], b"\n\n"].concat();
        let many = |count: usize| [&b"X-A: 1\n".repeat(count)[..], b"\nbody"].concat();
        let (most, too_many) = (many(MAX_HEADER_COUNT), many(MAX_HEADER_COUNT + 1));
        let cases: &[(&[u8], u16)] = &[
            (&most, 200),
            (&too_many, 502),
            (b"Location: /elsewhere\r\n\r\n", 302),
            (b"Location: /elsewhere\nStatus: 301\n\n", 301),
            (b"Status: 404 Not Found\n\n", 404),
            (b"Status: 500\n\n", 500),
            (b"", 502),
            (b"just text", 502),
            (b"\r\nbody", 502),
            (b"Hello\n\nworld", 502),
            (b"Content-Type: text/html\n", 502),
            (b"Status: abc\n\n", 502),
            (b"Status: 101\n\n", 502),
            (b"Status: 2000\n\n", 502),
            (b"Bad Name: 1\n\n", 502),
            // 保存を禁じる印かもしれないので、読み捨てない
            (b"X-A: 1\nCache-Control : private\n\n", 502),
            (b"X-A: 1\nCache-Control: private\x01\n\n", 502),
            (b"Content-Length: 9\n\nshort", 502),
            (&large, 502),
        ];
        let site = Site::new();
        for (raw, status) in cases {
            let (config, _) = replying(raw.to_vec()).await;
            let response = origin(&site.route(config), &request("GET", "/info.php")).await;
            assert_eq!(response.status, *status, "{}", raw.escape_ascii());
        }
    }

    #[tokio::test]
    async fn headers_split_across_records() {
        let (address, _) = responder(|mut request: Incoming, _| async move {
            for byte in b"Content-Type: text/x\r\nX-A: 1\r\n\r\nbody" {
                request.stdout(&[*byte]).await;
            }
            request.end(0, 0).await;
            Some(request)
        })
        .await;
        let site = Site::new();
        let response = origin(&site.route(settings(address)), &request("GET", "/info.php")).await;
        assert_eq!(response.headers.get("x-a").unwrap(), "1");
        assert_eq!(body(response.body).await.unwrap(), b"body");
    }

    #[tokio::test]
    async fn head_and_encoded_responses() {
        let site = Site::new();
        let raw = b"Content-Type: text/plain\nContent-Length: 5\n\nhello";
        let (config, seen) = replying(raw.to_vec()).await;
        let route = site.route(config);
        let response = origin(&route, &request("HEAD", "/info.php")).await;
        assert!(matches!(response.body, Body::Omitted(Some(5))));
        let response = origin(&route, &request("GET", "/info.php")).await;
        assert_eq!(body(response.body).await.unwrap(), b"hello");
        assert_eq!(seen.connections.load(SeqCst), 1);

        let raw = b"Content-Encoding: gzip\nContent-Length: 2\n\nxx";
        let (config, _) = replying(raw.to_vec()).await;
        let route = site.route(config);
        let response = origin(&route, &request("GET", "/info.php")).await;
        assert!(!response.compressible);
        assert_eq!(response.headers.get("content-encoding").unwrap(), "gzip");
        let response = origin(&route, &request("HEAD", "/info.php")).await;
        assert!(matches!(response.body, Body::Omitted(None)));
    }

    #[tokio::test]
    async fn large_responses_stream_and_release_the_connection() {
        let payload = vec![7; 3 << 20];
        for extra in ["", "X-Accel-Buffering: no\n"] {
            let head = format!("Content-Length: {}\n{extra}\n", payload.len());
            let (config, seen) = replying([head.as_bytes(), &payload].concat()).await;
            let mut config = config;
            config.max_connections = 1;
            let site = Site::new();
            let route = site.route(config);
            for _ in 0..2 {
                let response = origin(&route, &request("GET", "/info.php")).await;
                assert!(
                    matches!(response.body, Body::Stream { length: Some(n), .. } if n == 3 << 20)
                );
                assert!(body(response.body).await.unwrap() == payload);
            }
            assert_eq!(seen.connections.load(SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn length_mismatch_and_truncation() {
        let site = Site::new();
        // (宣言した長さ, 実際の長さ)
        for (declared, sent) in [(10, 2 << 20), (3 << 20, 2 << 20), (3 << 19, 2 << 20)] {
            let head = format!("Content-Length: {declared}\n\n");
            let (config, _) = replying([head.as_bytes(), &vec![0; sent]].concat()).await;
            let response = origin(&site.route(config), &request("GET", "/info.php")).await;
            let result = body(response.body).await;
            if declared < sent {
                assert_eq!(result.unwrap().len(), declared);
            } else {
                assert!(result.unwrap_err().to_string().contains("shorter than"));
            }
        }

        // 応答の途中で切れたら、正常終了に見せない
        let (address, _) = responder(|mut request: Incoming, _| async move {
            request.stdout(b"Content-Type: a/b\n\n").await;
            request.stdout(&vec![0; 2 << 20]).await;
            None
        })
        .await;
        let route = site.route(settings(address));
        let response = origin(&route, &request("GET", "/info.php")).await;
        let Body::Stream { mut source, .. } = response.body else {
            panic!("expected a stream");
        };
        let failed = loop {
            match source.next().await {
                Ok(Some(_)) => {}
                other => break other.is_err(),
            }
        };
        assert!(failed && source.next().await.is_err());
    }

    #[tokio::test]
    async fn dropping_a_stream_aborts() {
        let (address, seen) = responder(|mut request: Incoming, seen| async move {
            request
                .stdout(b"Content-Type: text/event-stream\n\ndata: 1\n\n")
                .await;
            request.wait_closed(&seen).await;
            None
        })
        .await;
        let mut config = settings(address);
        config.max_connections = 1;
        let site = Site::new();
        let route = site.route(config);
        for consume in [true, false] {
            let response = origin(&route, &request("GET", "/info.php")).await;
            let Body::Stream { mut source, .. } = response.body else {
                panic!("expected a stream");
            };
            if consume {
                assert_eq!(source.next().await.unwrap().unwrap(), "data: 1\n\n");
            }
        }
        until(|| seen.aborts.load(SeqCst) == 2 && seen.closed.load(SeqCst) == 2).await;
    }

    #[tokio::test]
    async fn large_post_and_response_overlap() {
        let (address, _) = responder(|mut request: Incoming, _| async move {
            assert_eq!(request.params[&b"HTTP_X_BIG"[..]].len(), 150_000);
            let echoed = [&b"Content-Type: a/b\n\n"[..], &request.stdin].concat();
            request.send(&record(7, request.id, b"note")).await;
            request.respond(&echoed).await;
            Some(request)
        })
        .await;
        let site = Site::new();
        let route = site.route(settings(address));
        let mut request = request("POST", "/info.php");
        request.headers.push("X-Big", "b".repeat(150_000));
        request.body = (0..5 << 20)
            .map(|i: u32| i as u8)
            .collect::<Vec<_>>()
            .into();
        for _ in 0..2 {
            let response = origin(&route, &request).await;
            assert!(body(response.body).await.unwrap() == request.body);
        }
    }

    #[tokio::test]
    async fn local_outcomes() {
        let site = Site::new();
        let route = site.route(nowhere());
        assert!(matches!(
            serve(&route, &request("GET", "/style.css")).await,
            Outcome::Static
        ));
        for (method, path, status) in [
            ("OPTIONS", "/style.css", 204),
            ("GET", "/.env", 404),
            ("GET", "/sub", 301),
        ] {
            match serve(&route, &request(method, path)).await {
                Outcome::Local(response) => assert_eq!(response.status, status),
                _ => panic!("{path}"),
            }
        }
        assert_eq!(
            origin(&route, &request("GET", "/info.php")).await.status,
            502
        );

        // 呼び出し側が別スレッドで動かせること
        fn assert_send<T: Send>(_: T) {}
        let request = request("GET", "/");
        let target = target::parse(&Bytes::from_static(b"/")).unwrap();
        let server = Server::default();
        assert_send(route.serve(&request, &Scope::new(&request, &target, &server)));
    }
}
