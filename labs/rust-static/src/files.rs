//! 静的配信の応答を組み立てる。Python 版の `static_handler.py` と `pipeline.py` に相当する。

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::App;
use crate::cache::{Encoding, Entry, Level, compress};
use crate::proxy::{self, BodyStream};
use crate::request::Request;
use crate::target::{self, Target};

pub const MIN_COMPRESS_SIZE: usize = 128;
const MAX_TARGET_LENGTH: usize = 8192;
/// 小さなレンジを大量に並べて応答を膨らませる要求には、全体を返す
const MAX_RANGES: usize = 32;
pub const HTML: &str = "text/html; charset=utf-8";
const METHODS: [&[u8]; 9] = [
    b"GET", b"HEAD", b"POST", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE", b"CONNECT",
];

static STARTED: LazyLock<String> = LazyLock::new(|| httpdate::fmt_http_date(SystemTime::now()));

pub enum Body {
    Bytes(Bytes),
    File {
        file: File,
        offset: u64,
        length: u64,
    },
    Stream {
        stream: Box<BodyStream>,
        length: Option<u64>,
    },
    /// HEAD への応答。GET なら送る長さ
    Omitted(Option<u64>),
}

impl Body {
    /// Content-Length にする値。分からなければ None。
    pub fn len(&self) -> Option<u64> {
        match self {
            Self::Bytes(bytes) => Some(bytes.len() as u64),
            Self::File { length, .. } => Some(*length),
            Self::Stream { length, .. } | Self::Omitted(length) => *length,
        }
    }
}

pub struct Response {
    pub status: u16,
    /// Content-Length・Date・Connection を除くヘッダー行
    pub fields: Vec<u8>,
    pub body: Body,
    /// 送り終えるまで持つ upstream の枠
    pub permit: Option<OwnedSemaphorePermit>,
}

impl Response {
    fn new(status: u16, content_type: &str) -> Self {
        let mut fields = Vec::with_capacity(512);
        if status != 204 {
            push(&mut fields, "Content-Type", content_type);
        }
        fields.extend_from_slice(
            b"Server: MyHTTPServer\r\nX-Content-Type-Options: nosniff\r\n\
              X-Frame-Options: DENY\r\nReferrer-Policy: strict-origin-when-cross-origin\r\n",
        );
        Self {
            status,
            fields,
            body: Body::Bytes(Bytes::new()),
            permit: None,
        }
    }

    pub fn with(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        push(&mut self.fields, name, value);
        self
    }

    fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Body::Bytes(body.into());
        self
    }
}

pub fn push(fields: &mut Vec<u8>, name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
    fields.extend_from_slice(name.as_ref());
    fields.extend_from_slice(b": ");
    // 値に改行が混じると応答が分割される
    fields.extend(
        value
            .as_ref()
            .iter()
            .filter(|b| !matches!(b, b'\r' | b'\n' | 0)),
    );
    fields.extend_from_slice(b"\r\n");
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

/// 本文を持たない応答に、既定のエラーページを付ける。
pub fn with_error_page(
    response: Response,
    encoding: Option<Encoding>,
    none_match: &[u8],
) -> Response {
    let status = response.status;
    let title = format!("{status} {}", reason(status));
    let page = format!(
        "<!doctype html>\n<html>\n<head>\n  <meta charset=\"utf-8\">\n  <title>{title}</title>\n\
         </head>\n<body>\n  <h1>{title}</h1>\n  <hr>\n  <address>MyHTTPServer</address>\n</body>\n</html>"
    );
    let etag = format!("err-v1-{status}");
    let mut response = response
        .with("ETag", format!("W/\"{etag}\""))
        .with("Last-Modified", STARTED.as_str())
        .with("Vary", "Accept-Encoding");
    // "*" は「資源が存在すれば」なので、エラーページには一致させない
    if none_match != b"*" && any_etag_matches(none_match, &etag, false) {
        response.status = 304;
        return response;
    }
    match encoding {
        Some(encoding) => response
            .with("Content-Encoding", encoding.name())
            .with_body(compress(page.as_bytes(), encoding, Level::Dynamic)),
        None => response.with_body(page),
    }
}

pub fn error(status: u16) -> Response {
    with_error_page(Response::new(status, HTML), None, b"")
}

pub async fn respond(
    app: &App,
    request: &Request<'_>,
    body: &[u8],
    gate: &Arc<Semaphore>,
) -> Response {
    let encoding = preferred_encoding(&request.header("accept-encoding"));
    let response = match handle(app, request, body, gate, encoding).await {
        Ok(response) => response,
        Err(status) => Response::new(status, HTML),
    };
    if response.status >= 400 && !has_content(&response) {
        // Range は圧縮前のバイト位置で答えたので、416 のページも圧縮しない
        let encoding = encoding.filter(|_| response.status != 416);
        return with_error_page(response, encoding, &request.header("if-none-match"));
    }
    response
}

/// upstream が返したエラーは、すでに本文を持つ。
fn has_content(response: &Response) -> bool {
    !matches!(&response.body, Body::Bytes(body) if body.is_empty())
}

/// Err はエラーページにするステータス。
async fn handle(
    app: &App,
    request: &Request<'_>,
    body: &[u8],
    gate: &Arc<Semaphore>,
    encoding: Option<Encoding>,
) -> Result<Response, u16> {
    if !matches!(request.version, b"HTTP/1.1" | b"HTTP/1.0") {
        return Err(400);
    }
    let host = request.header("host");
    if host.is_empty() {
        if request.version != b"HTTP/1.0" {
            return Err(400);
        }
    } else if !is_valid_host(&host) {
        return Err(400);
    }
    if request.target.len() > MAX_TARGET_LENGTH {
        return Err(414);
    }
    if !METHODS.contains(&request.method) {
        return Err(400);
    }

    let allow = "GET, HEAD, OPTIONS";
    if request.target == b"*" {
        return match request.method {
            b"OPTIONS" => Ok(Response::new(204, "").with("Allow", allow)),
            _ => Err(400),
        };
    }
    // トンネルは提供せず、TRACE は認証情報の反射に使われるため受けない
    if matches!(request.method, b"TRACE" | b"CONNECT") {
        return Err(501);
    }
    let target = target::parse(&escape_non_ascii(request.target)).ok_or(400u16)?;
    if let Some(route) = proxy::find(&app.proxies, &target) {
        return proxy::serve(route, request, &target, body, gate, encoding).await;
    }
    if request.method == b"OPTIONS" {
        return Ok(Response::new(204, "").with("Allow", allow));
    }
    if !matches!(request.method, b"GET" | b"HEAD") {
        return Ok(Response::new(405, HTML).with("Allow", allow));
    }
    serve(app, request, &target, encoding)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => 403,
            _ => {
                eprintln!(
                    "cannot serve {}: {e}",
                    String::from_utf8_lossy(request.target).escape_debug()
                );
                500
            }
        })
}

async fn serve(
    app: &App,
    request: &Request<'_>,
    target: &Target,
    encoding: Option<Encoding>,
) -> io::Result<Response> {
    let not_found = || Ok(Response::new(404, HTML));
    // .git や .env の存在を悟らせない
    if target
        .segments
        .iter()
        .any(|s| s.starts_with(b".") && s != b".well-known")
    {
        return not_found();
    }
    let mut path = app.root.clone();
    for segment in &target.segments {
        path.push(b'/');
        path.extend_from_slice(segment);
    }
    if let Some(entry) = app.cache.get(&path).await? {
        // "/file.txt/" は "/file.txt" とは別の資源
        if target.trailing_slash {
            return not_found();
        }
        return serve_file(app, request, entry, encoding).await;
    }
    if !fs::metadata(std::ffi::OsStr::from_bytes(&path)).is_ok_and(|m| m.is_dir()) {
        return not_found();
    }
    for name in &app.index {
        let candidate = [&path[..], b"/", name.as_bytes()].concat();
        let Some(entry) = app.cache.get(&candidate).await? else {
            continue;
        };
        if target.segments.is_empty() || target.trailing_slash {
            return serve_file(app, request, entry, encoding).await;
        }
        // 相対リンクが壊れないよう、末尾スラッシュ付きへ寄せる
        let mut location = Vec::new();
        target.push_raw_path(0, &mut location);
        location.push(b'/');
        if !target.query.is_empty() {
            location.push(b'?');
            location.extend_from_slice(&target.query);
        }
        return Ok(Response::new(301, HTML).with("Location", location));
    }
    not_found()
}

async fn serve_file(
    app: &App,
    request: &Request<'_>,
    entry: Arc<Entry>,
    encoding: Option<Encoding>,
) -> io::Result<Response> {
    let content_type = content_type(&entry.path);
    let compressible = is_compressible(content_type);
    let mut encoding = encoding.filter(|_| {
        compressible
            && entry
                .body
                .as_ref()
                .is_some_and(|b| b.len() >= MIN_COMPRESS_SIZE)
    });

    let mut range = request.header("range");
    if !range.is_empty() {
        let if_range = request.header("if-range");
        let encoded_etag = encoding.map(|e| format!("{}-{}", entry.etag, e.name()));
        if encoded_etag.is_some_and(|etag| etag_equal(&if_range, &etag, true)) {
            // 圧縮版の続きを求めているので、圧縮版のバイト列から切り出す
        } else if range_applies(&if_range, &entry) {
            encoding = None;
        } else {
            range.to_mut().clear();
        }
    }

    let etag = match encoding {
        Some(encoding) => format!("{}-{}", entry.etag, encoding.name()),
        None => entry.etag.clone(),
    };
    let start = |status: u16, content_type: &str| {
        let response = Response::new(status, content_type)
            .with("Last-Modified", &entry.last_modified)
            .with("Cache-Control", "max-age=3600")
            .with("Accept-Ranges", "bytes")
            .with("ETag", format!("\"{etag}\""));
        if compressible {
            response.with("Vary", "Accept-Encoding")
        } else {
            response
        }
    };

    let status = precondition(request, &etag, entry.modified);
    if status != 0 {
        return Ok(match status {
            304 => start(304, content_type),
            // エラーページが自分の validator を付ける
            _ => Response::new(status, HTML),
        });
    }

    let body = match (&entry.body, encoding) {
        (Some(body), Some(encoding)) => Some(app.cache.variant(&entry, body, encoding).await),
        (body, _) => body.clone(),
    };
    let size = body.as_ref().map_or(entry.size, |b| b.len() as u64);
    let slice = |from: u64, length: u64| -> io::Result<Body> {
        Ok(match &body {
            Some(body) => Body::Bytes(body.slice(from as usize..(from + length) as usize)),
            None => {
                let file = File::open(std::ffi::OsStr::from_bytes(&entry.path))?;
                Body::File {
                    file,
                    offset: from,
                    length,
                }
            }
        })
    };

    let encoded = |response: Response| match encoding {
        Some(encoding) => response.with("Content-Encoding", encoding.name()),
        None => response,
    };
    match parse_ranges(&range, size) {
        Ranges::Ignore => {}
        Ranges::Invalid => {
            return Ok(Response::new(416, HTML).with("Content-Range", format!("bytes */{size}")));
        }
        Ranges::Some(ranges) if ranges.len() == 1 => {
            let (first, last) = ranges[0];
            let mut response = encoded(start(206, content_type))
                .with("Content-Range", format!("bytes {first}-{last}/{size}"));
            response.body = slice(first, last - first + 1)?;
            return Ok(response);
        }
        Ranges::Some(ranges) => {
            let requested: u64 = ranges.iter().map(|(a, b)| b - a + 1).sum();
            // 重なり合うレンジで応答が元より大きくなるなら、全体を返す
            if let Some(body) = &body
                && requested <= size
                && ranges.len() <= MAX_RANGES
            {
                let (boundary, multipart) = multipart(body, &ranges, content_type);
                let kind = format!("multipart/byteranges; boundary={boundary}");
                return Ok(encoded(start(206, &kind)).with_body(multipart));
            }
        }
    }
    let mut response = encoded(start(200, content_type));
    response.body = slice(0, size)?;
    Ok(response)
}

fn multipart(body: &[u8], ranges: &[(u64, u64)], content_type: &str) -> (String, Vec<u8>) {
    use std::hash::{BuildHasher, RandomState};
    // 本文に偶然含まれない程度に予測しにくければよい
    let boundary = format!(
        "myhttpserver-{:016x}",
        RandomState::new().hash_one(body.len())
    );
    let mut out = Vec::new();
    for (first, last) in ranges {
        let _ = write!(
            out,
            "--{boundary}\r\nContent-Type: {content_type}\r\n\
             Content-Range: bytes {first}-{last}/{}\r\n\r\n",
            body.len()
        );
        out.extend_from_slice(&body[*first as usize..=*last as usize]);
        out.extend_from_slice(b"\r\n");
    }
    let _ = write!(out, "--{boundary}--\r\n");
    (boundary, out)
}

// --- Range ---------------------------------------------------------------

enum Ranges {
    /// Range が無いか、知らない単位
    Ignore,
    Invalid,
    Some(Vec<(u64, u64)>),
}

fn parse_ranges(raw: &[u8], size: u64) -> Ranges {
    if raw.is_empty() {
        return Ranges::Ignore;
    }
    let Some((unit, specs)) = std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.split_once('='))
    else {
        return Ranges::Invalid;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Ranges::Ignore;
    }
    let parsed: Option<Vec<_>> = specs
        .split(',')
        .map(|spec| parse_range(spec.trim(), size))
        .collect();
    parsed.map_or(Ranges::Invalid, Ranges::Some)
}

fn parse_range(spec: &str, size: u64) -> Option<(u64, u64)> {
    let number = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(s.parse().unwrap_or(u64::MAX))
    };
    let (first, last) = spec.split_once('-')?;
    let (first, last) = (first.trim(), last.trim());
    let end = size.checked_sub(1)?;
    if first.is_empty() {
        let suffix = number(last).filter(|&n| n > 0)?;
        return Some((size.saturating_sub(suffix), end));
    }
    let first = number(first).filter(|&n| n <= end)?;
    let last = if last.is_empty() {
        end
    } else {
        number(last)?.min(end)
    };
    (first <= last).then_some((first, last))
}

fn range_applies(if_range: &[u8], entry: &Entry) -> bool {
    if if_range.is_empty() || etag_equal(if_range, &entry.etag, true) {
        return true;
    }
    parse_date(if_range).is_some_and(|date| entry.modified <= date)
}

// --- 条件付きリクエスト (RFC 9110 §13) --------------------------------------

/// 304 / 412、または続行の 0。
fn precondition(request: &Request<'_>, etag: &str, modified: i64) -> u16 {
    let if_match = request.header("if-match");
    if !if_match.is_empty() {
        if if_match[..] != *b"*" && !any_etag_matches(&if_match, etag, true) {
            return 412;
        }
    } else if parse_date(&request.header("if-unmodified-since")).is_some_and(|d| modified > d) {
        return 412;
    }
    let none_match = request.header("if-none-match");
    if !none_match.is_empty() {
        let matched = none_match[..] == *b"*" || any_etag_matches(&none_match, etag, false);
        return if matched { 304 } else { 0 };
    }
    let unchanged = parse_date(&request.header("if-modified-since")).is_some_and(|d| modified <= d);
    if unchanged { 304 } else { 0 }
}

fn parse_date(value: &[u8]) -> Option<i64> {
    let date = httpdate::parse_http_date(std::str::from_utf8(value).ok()?).ok()?;
    Some(date.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64)
}

pub fn any_etag_matches(list: &[u8], etag: impl AsRef<[u8]>, strong: bool) -> bool {
    !list.is_empty()
        && list
            .split(|&b| b == b',')
            .any(|tag| etag_equal(tag, etag.as_ref(), strong))
}

/// etag は引用符なし。クライアントが引用符を省いた値も受け入れる。
fn etag_equal(candidate: &[u8], etag: impl AsRef<[u8]>, strong: bool) -> bool {
    let mut raw = candidate.trim_ascii();
    if raw.len() >= 2 && raw[..2].eq_ignore_ascii_case(b"W/") {
        if strong {
            return false;
        }
        raw = raw[2..].trim_ascii_start();
    }
    if raw.len() >= 2 && raw.starts_with(b"\"") && raw.ends_with(b"\"") {
        raw = &raw[1..raw.len() - 1];
    }
    raw == etag.as_ref()
}

// --- 補助 -----------------------------------------------------------------

fn preferred_encoding(accept: &[u8]) -> Option<Encoding> {
    if accept.is_empty() || accept.len() > 256 {
        return None;
    }
    let accept = String::from_utf8_lossy(accept).to_ascii_lowercase();
    let quality = |wanted: &str| -> Option<f32> {
        let mut found = None;
        for item in accept.split(',') {
            let (name, params) = item.split_once(';').unwrap_or((item, ""));
            if name.trim() == wanted {
                found = Some(match params.trim().split_once('=') {
                    Some((key, value)) if key.trim() == "q" => value.trim().parse().unwrap_or(0.0),
                    _ => 1.0,
                });
            }
        }
        found
    };
    let default = quality("*").unwrap_or(0.0);
    [Encoding::Zstd, Encoding::Gzip]
        .into_iter()
        .find(|e| quality(e.name()).unwrap_or(default) > 0.0)
}

fn is_valid_host(host: &[u8]) -> bool {
    let (name, rest) = if host.starts_with(b"[") {
        let Some(close) = host.iter().position(|&b| b == b']') else {
            return false;
        };
        let inner = &host[1..close];
        if inner.is_empty()
            || !inner
                .iter()
                .all(|b| b.is_ascii_hexdigit() || b":.".contains(b))
        {
            return false;
        }
        (&host[..=close], &host[close + 1..])
    } else {
        let end = host.iter().position(|&b| b == b':').unwrap_or(host.len());
        let allowed = |b: &u8| b.is_ascii_alphanumeric() || b"._~!$&'()*+,;=%-".contains(b);
        if !host[..end].iter().all(allowed) {
            return false;
        }
        (&host[..end], &host[end..])
    };
    let port_ok = match rest {
        [] => true,
        [b':', port @ ..] => port.len() <= 5 && port.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    !name.is_empty() && port_ok
}

fn escape_non_ascii(target: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(target.len());
    for &byte in target {
        if byte.is_ascii() {
            out.push(byte);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub fn is_compressible(content_type: &str) -> bool {
    [
        "text/",
        "application/javascript",
        "application/json",
        "application/xml",
        "application/manifest+json",
        "application/wasm",
        "image/svg+xml",
        "font/ttf",
        "font/otf",
        "application/vnd.ms-fontobject",
    ]
    .iter()
    .any(|prefix| content_type.starts_with(prefix))
}

fn content_type(path: &[u8]) -> &'static str {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or_default();
    let extension = match name.iter().rposition(|&b| b == b'.') {
        Some(dot) if dot > 0 => name[dot + 1..].to_ascii_lowercase(),
        _ => Vec::new(),
    };
    match &extension[..] {
        b"html" | b"htm" => HTML,
        b"css" => "text/css; charset=utf-8",
        b"js" | b"mjs" => "application/javascript; charset=utf-8",
        b"json" | b"map" => "application/json; charset=utf-8",
        b"txt" => "text/plain; charset=utf-8",
        b"csv" => "text/csv; charset=utf-8",
        b"tsv" => "text/tab-separated-values; charset=utf-8",
        b"xml" => "application/xml; charset=utf-8",
        b"md" => "text/markdown; charset=utf-8",
        b"png" => "image/png",
        b"jpg" | b"jpeg" => "image/jpeg",
        b"gif" => "image/gif",
        b"webp" => "image/webp",
        b"avif" => "image/avif",
        b"svg" => "image/svg+xml",
        b"ico" => "image/x-icon",
        b"bmp" => "image/bmp",
        b"tif" | b"tiff" => "image/tiff",
        b"mp4" | b"m4v" => "video/mp4",
        b"webm" => "video/webm",
        b"mov" => "video/quicktime",
        b"avi" => "video/x-msvideo",
        b"ogv" => "video/ogg",
        b"mp3" => "audio/mpeg",
        b"wav" => "audio/wav",
        b"ogg" | b"oga" => "audio/ogg",
        b"m4a" => "audio/mp4",
        b"aac" => "audio/aac",
        b"flac" => "audio/flac",
        b"pdf" => "application/pdf",
        b"wasm" => "application/wasm",
        b"woff" => "font/woff",
        b"woff2" => "font/woff2",
        b"ttf" => "font/ttf",
        b"otf" => "font/otf",
        b"eot" => "application/vnd.ms-fontobject",
        b"zip" => "application/zip",
        b"gz" => "application/gzip",
        b"br" => "application/brotli",
        b"tar" => "application/x-tar",
        b"7z" => "application/x-7z-compressed",
        b"rar" => "application/vnd.rar",
        b"webmanifest" => "application/manifest+json; charset=utf-8",
        _ => "application/octet-stream",
    }
}
