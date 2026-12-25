//! HTTP/1.1・HTTP/2・HTTP/3 で共通のリクエスト処理。

use std::fmt::Write;
use std::sync::{Arc, LazyLock};
use std::time::{Instant, SystemTime};

use bytes::Bytes;
use log::info;
use memchr::memmem;

use crate::compress::{self, Encoding, Level, compress};
use crate::config::{AddHeader, Charset, HeaderRules};
use crate::http::{
    Body, Headers, Peer, Request, Response, Variants, Version, any_etag_matches, byte_table,
    is_control, reason,
};
use crate::logging::Record;
use crate::router::{self, Handled, Route};
use crate::site::Site;
use crate::stats::Protocol;
use crate::target;
use crate::vars::Scope;

const MAX_TARGET_LENGTH: usize = 8192;
/// 常に付けるのでない add_header を付けるステータス (nginx と同じ)
const PLAIN_STATUSES: [u16; 10] = [200, 201, 204, 206, 301, 302, 303, 304, 307, 308];

static STARTED: LazyLock<String> = LazyLock::new(|| httpdate::fmt_http_date(SystemTime::now()));

/// リクエストを処理し、送信直前の状態の応答を返す。
///
/// Content-Length・Date・Connection は、プロトコルごとの送信側が付ける。
pub async fn process(request: &Request, site: &Arc<Site>) -> Response {
    let target = target::parse(&request.target);
    let encoding = compress::preferred(
        &request.header("accept-encoding"),
        &site.global.compression_methods,
    )
    .filter(|_| site.server.compress);
    let Handled {
        mut response,
        route,
        target,
    } = match check(request) {
        Ok(()) => router::respond(request, target, encoding, site).await,
        Err((status, why)) => {
            info!("rejected request from {}: {why}", request.peer.ip);
            Handled {
                response: Response::new(status),
                route: None,
                target,
            }
        }
    };
    if response.status == 101 {
        return response;
    }
    add_error_validators(&mut response);
    let compressible = add_vary(&mut response);
    let encoding = encoding.filter(|&e| compressible && select_compression(&mut response, e));
    let scope = target.as_ref().map(|target| Scope {
        cache_status: response.cache_status,
        ..Scope::new(request, target, &site.server)
    });
    add_common_headers(&mut response, site, route.as_deref(), scope.as_ref());
    apply_if_none_match(request, &mut response);
    add_error_page(&mut response);
    if let Some(encoding) = encoding {
        apply_compression(&mut response, encoding, site).await;
    }
    response
}

/// リクエストとして読めなかったものへの応答。
pub fn refusal(status: u16, site: &Site) -> Response {
    let mut response = Response::new(status);
    add_error_validators(&mut response);
    add_vary(&mut response);
    add_common_headers(&mut response, site, None, None);
    add_error_page(&mut response);
    response
}

fn check(request: &Request) -> Result<(), (u16, &'static str)> {
    if matches!(request.version, Version::Http1Other(_)) {
        return Err((400, "unsupported version"));
    }
    let host = request.header("host");
    if host.is_empty() {
        if request.version != Version::Http10 {
            return Err((400, "missing Host"));
        }
    } else if !is_valid_host(&host) {
        return Err((400, "invalid Host"));
    }
    if request.target.len() > MAX_TARGET_LENGTH {
        return Err((414, "target is too long"));
    }
    if !matches!(
        &request.method[..],
        b"GET"
            | b"HEAD"
            | b"POST"
            | b"PUT"
            | b"DELETE"
            | b"OPTIONS"
            | b"PATCH"
            | b"TRACE"
            | b"CONNECT"
            | b"PURGE"
    ) {
        return Err((400, "unknown method"));
    }
    // ヘッダーの値の制御文字は、Request を組み立てる側がすべて断っている
    Ok(())
}

static HOST: [bool; 256] = byte_table(b"._~!$&'()*+,;=%-");

fn is_valid_host(host: &[u8]) -> bool {
    let (name_ok, rest) = if let Some(inner) = host.strip_prefix(b"[") {
        let Some(close) = inner.iter().position(|&b| b == b']') else {
            return false;
        };
        let allowed = |b: &u8| b.is_ascii_hexdigit() || b":.".contains(b);
        let name = &inner[..close];
        (
            !name.is_empty() && name.iter().all(allowed),
            &inner[close + 1..],
        )
    } else {
        let end = host.iter().position(|&b| b == b':').unwrap_or(host.len());
        let allowed = |&b: &u8| HOST[usize::from(b)];
        (end > 0 && host[..end].iter().all(allowed), &host[end..])
    };
    let port_ok = match rest {
        [] => true,
        [b':', port @ ..] => port.len() <= 5 && port.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    name_ok && port_ok
}

// --- 応答の仕上げ -----------------------------------------------------------

fn is_bare_error(response: &Response) -> bool {
    response.status >= 400 && response.body.is_empty()
}

/// 既定のエラーページは validator つきで配り、再検証に応じる。
fn add_error_validators(response: &mut Response) {
    if is_bare_error(response) {
        if !response.headers.contains("etag") {
            let etag = format!("W/\"err-v1-{}\"", response.status);
            response.headers.push("ETag", etag);
        }
        if !response.headers.contains("last-modified") {
            response
                .headers
                .push("Last-Modified", Bytes::from_static(STARTED.as_bytes()));
        }
    }
}

fn add_error_page(response: &mut Response) {
    if !is_bare_error(response) {
        return;
    }
    let title = format!("{} {}", response.status, reason(response.status));
    let page = format!(
        "<!doctype html>\n<html>\n<head>\n  <meta charset=\"utf-8\">\n  <title>{title}</title>\n  \
         <style>\n    body{{\n      margin: 40px;\n    }}\n  </style>\n</head>\n<body>\n  \
         <h1>{title}</h1>\n  <hr>\n  <address>MyHTTPServer</address>\n</body>\n</html>"
    );
    response.headers.set("Content-Type", crate::http::HTML);
    response.body = Body::Bytes(page.into());
}

/// 本文を圧縮するかを決め、するなら ETag も合わせる。
fn select_compression(response: &mut Response, encoding: Encoding) -> bool {
    let compress = matches!(&response.body, Body::Bytes(b) if b.len() >= compress::MIN_SIZE)
        && response.compressible
        // 206 の Content-Range は圧縮前のバイト位置を指す
        && response.status != 206
        && !forbids_transform(&response.headers.joined("cache-control"));
    if compress && let Some(etag) = response.headers.get("etag").cloned() {
        // 静的配信は ETag に圧縮方式を含めている。それ以外の強い ETag は、
        // 送るバイト列が変わるため弱い ETag に落とす
        let bare = etag.strip_suffix(b"\"").unwrap_or_default();
        let bare = bare.strip_suffix(encoding.name().as_bytes());
        let is_own = bare.is_some_and(|rest| rest.ends_with(b"-"));
        if !etag.starts_with(b"W/") && !is_own {
            response.headers.set("ETag", [&b"W/"[..], &etag].concat());
        }
    }
    compress
}

pub fn forbids_transform(cache_control: &[u8]) -> bool {
    !cache_control.is_empty()
        && memmem::find(&cache_control.to_ascii_lowercase(), b"no-transform").is_some()
}

/// 圧縮しうる種類なら true。圧縮しない場合も、中間キャッシュが混同しないよう付ける。
fn add_vary(response: &mut Response) -> bool {
    let headers = &mut response.headers;
    if headers.contains("content-encoding")
        || !headers
            .get("content-type")
            .is_some_and(|v| compress::is_compressible(v))
    {
        return false;
    }
    let vary = headers.joined("vary");
    if vary.is_empty() {
        headers.push("Vary", "Accept-Encoding");
        return true;
    }
    let listed = vary.trim_ascii() == b"*"
        || memmem::find(&vary.to_ascii_lowercase(), b"accept-encoding").is_some();
    if !listed {
        let vary = [&vary[..], b", Accept-Encoding"].concat();
        headers.set("Vary", vary);
    }
    true
}

async fn apply_compression(response: &mut Response, encoding: Encoding, site: &Site) {
    let Body::Bytes(body) = &response.body else {
        return;
    };
    if body.is_empty() {
        return; // 304 に変わった
    }
    let packed = match &response.variants {
        Variants::None => compress(body.clone(), encoding, Level::Dynamic).await,
        Variants::File(entry) => site.file_cache.variant(entry, body, encoding).await,
        Variants::Cached(variants) => variants.get(body, encoding).await,
    };
    response.body = Body::Bytes(packed);
    response.headers.push("Content-Encoding", encoding.name());
}

fn add_charset(headers: &mut Headers, charset: &Charset) {
    let Some(kind) = headers
        .get("content-type")
        .filter(|kind| !kind.contains(&b';'))
    else {
        return;
    };
    let is_kind = |t: &String| t == "*" || t.as_bytes().eq_ignore_ascii_case(kind.trim_ascii());
    // 圧縮済みの中身は、設定とは別のところで作られている
    if charset.types.iter().any(is_kind) && !headers.contains("content-encoding") {
        let kind = [&kind[..], b"; charset=", charset.name.as_bytes()].concat();
        headers.set("Content-Type", kind);
    }
}

fn add_common_headers(
    response: &mut Response,
    site: &Site,
    route: Option<&Route>,
    scope: Option<&Scope>,
) {
    if response.status == 405 && !response.headers.contains("allow") {
        response.headers.push("Allow", "GET, HEAD");
    }
    if let Some(charset) = route.and_then(|r| r.config.charset.as_ref()) {
        add_charset(&mut response.headers, charset);
    }
    let headers = &mut response.headers;
    for name in ["server", "content-length", "date"] {
        headers.remove(name);
    }
    if response.status == 204 || response.status < 200 {
        headers.remove("content-type");
    }
    headers.push("Server", "MyHTTPServer");
    // 設定や upstream の値を優先する
    for (name, value) in [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ] {
        if site.server.default_headers && !headers.contains(name) {
            headers.push(name, value);
        }
    }
    if let Some(status) = response.cache_status {
        headers.set("X-Cache", status);
    }
    if let Some(alt_svc) = &site.alt_svc {
        // upstream の Alt-Svc は upstream 自身の案内なので残さない
        headers.set("Alt-Svc", alt_svc.clone());
    }
    for rules in [Some(&site.server.headers), route.map(|r| &r.config.headers)] {
        let Some(HeaderRules { remove, set, add }) = rules else {
            continue;
        };
        for name in remove {
            headers.remove(name);
        }
        for (name, value) in set {
            headers.set(name.clone(), value.clone());
        }
        for AddHeader {
            name,
            value,
            always,
            replace,
        } in add
        {
            let value = match (value.constant(), scope) {
                (Some(text), _) => text.as_bytes().to_vec(),
                (None, Some(scope)) => value.eval(scope),
                (None, None) => continue,
            };
            // 変数で組み立てた値で、応答を分割させない
            if !value.is_empty()
                && !value.iter().any(|&b| is_control(b))
                && (*always || PLAIN_STATUSES.contains(&response.status))
            {
                match replace {
                    true => headers.set(name.clone(), value),
                    false => headers.push(name.clone(), value),
                }
            }
        }
    }
}

fn apply_if_none_match(request: &Request, response: &mut Response) {
    // RFC 9110 §13.2.1: 条件が無くても 2xx にならない応答では評価しない。
    // ハンドラーの実行後なので、更新系の結果を隠してもならない
    let status = response.status;
    if !((200..300).contains(&status) || is_bare_error(response) && status != 412)
        || !matches!(&request.method[..], b"GET" | b"HEAD")
        || !matches!(response.body, Body::Bytes(_) | Body::Omitted(_))
    {
        return;
    }
    let wanted = request.header("if-none-match");
    let Some(etag) = response.headers.get("etag").filter(|_| !wanted.is_empty()) else {
        return;
    };
    // "*" は「資源が存在すれば」なので、エラーページには一致させない
    if wanted.trim_ascii() == b"*" && status < 400 || any_etag_matches(&wanted, etag, false) {
        response.status = 304;
        response.body = Body::Bytes(Bytes::new());
    }
}

// --- 記録 -------------------------------------------------------------------

/// 送信中の応答。送り終えるか、途中で打ち切られたときに統計とログへ残す。
pub struct Receipt<'a> {
    site: &'a Site,
    peer: Peer,
    request: Option<&'a Request>,
    status: u16,
    cache_status: Option<&'static str>,
    started: Instant,
    dump: Option<String>,
    ended: Option<Instant>,
    /// 送った本文の量
    pub sent: u64,
}

impl<'a> Receipt<'a> {
    /// request が None なのは、リクエストとして読めなかった場合。
    pub fn new(
        site: &'a Site,
        peer: Peer,
        request: Option<&'a Request>,
        response: &Response,
        started: Instant,
    ) -> Self {
        let dump = request.filter(|_| site.dump != Dump::None);
        Self {
            site,
            peer,
            request,
            status: response.status,
            cache_status: response.cache_status,
            started,
            dump: dump.map(|request| site.dump.render(request, response)),
            ended: None,
            sent: 0,
        }
    }

    /// 送り終えた。処理時間をここまでとし、その時刻を返す。
    pub fn finish(&mut self) -> Instant {
        *self.ended.insert(Instant::now())
    }
}

impl Drop for Receipt<'_> {
    fn drop(&mut self) {
        let version = self.request.map_or(Version::Http11, |r| r.version);
        let ended = self.ended.unwrap_or_else(Instant::now);
        self.site.stats.request_finished(
            Protocol::from(version),
            self.status,
            self.sent,
            self.request.map_or(0, |r| r.body.len() as u64),
            ended.duration_since(self.started),
            self.cache_status,
        );
        if let Some(dump) = &self.dump {
            eprintln!("{dump}");
        }
        let agent = self.request.map(|r| r.header("user-agent"));
        self.site.access_log.write(&Record {
            ip: self.peer.ip,
            method: self.request.map_or(b"-", |r| &r.method),
            target: self.request.map_or(b"-", |r| &r.target),
            version: &version.name(),
            status: self.status,
            sent: self.sent,
            agent: agent.as_deref().filter(|a| !a.is_empty()).unwrap_or(b"-"),
        });
    }
}

/// `--dump-requests` の詳しさ。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Dump {
    None,
    Line,
    Headers,
    Full,
}

impl Dump {
    fn render(self, request: &Request, response: &Response) -> String {
        let mut out = format!(
            "[DUMP] {} {} {} {} -> {}",
            request.peer.ip,
            request.method.escape_ascii(),
            request.shown_target(),
            request.version.name(),
            response.status
        );
        if self >= Self::Headers {
            for (label, headers) in [("req", &request.headers), ("res", &response.headers)] {
                let _ = write!(out, "\n  {label}-headers:");
                for (name, value) in headers.iter() {
                    let (name, value) = (name.escape_ascii(), value.escape_ascii());
                    let _ = write!(out, "\n    {name}: {value}");
                }
            }
        }
        if self >= Self::Full {
            let body = &request.body;
            let _ = write!(
                out,
                "\n  req-body ({} bytes): {}",
                body.len(),
                body.escape_ascii()
            );
            let kind = response.headers.joined("content-type");
            match &response.body {
                Body::Bytes(body) if kind.starts_with(b"text/") => {
                    let _ = write!(
                        out,
                        "\n  res-body ({} bytes): {}",
                        body.len(),
                        body.escape_ascii()
                    );
                }
                body => {
                    let _ = write!(
                        out,
                        "\n  res-body ({:?} bytes): <{}>",
                        body.length(),
                        kind.escape_ascii()
                    );
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::is_valid_host;

    #[test]
    fn hosts() {
        for good in ["a", "a.b:80", "[::1]", "[::1]:8080", "127.0.0.1:", "a_b"] {
            assert!(is_valid_host(good.as_bytes()), "{good}");
        }
        for bad in [
            "a b", "a/b", ":80", "[]", "[::1", "[::1]x", "a:b", "a:123456", "a@b",
        ] {
            assert!(!is_valid_host(bad.as_bytes()), "{bad}");
        }
    }
}
