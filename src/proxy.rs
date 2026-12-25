//! リバースプロキシ。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use log::{error, warn};
use memchr::memmem;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::balancer::Balancer;
use crate::config::{self, Address, Backend, Balance, Matcher, PathMapping, Sticky};
use crate::gate::Slots;
use crate::http::{
    Body, HOP_BY_HOP, Headers, NameSet, Request, Response, any_byte, is_plain_name, push_number,
};
use crate::net::client_group;
use crate::router::{prefix, replace};
use crate::ssrf::Guard;
use crate::target::{Target, encode};
use crate::upstream::{BodyStream, Destination, Error, Failure, Reply, Upstream, connector};
use crate::vars::{Scope, Template, cookie};

/// 名前 (小文字) ごとの、負荷を分け合う upstream の組
pub type Balancers = HashMap<String, Arc<Balancer>>;

/// server ごとの、すべての upstream への同時接続数
pub const MAX_CONNECTIONS: usize = 256;
/// これを超える応答はメモリに溜めずストリームで流す
const BUFFER_LIMIT: usize = 1024 * 1024;
/// ボディ全体を書き換える必要があるときの上限
const MAX_REWRITE_SIZE: usize = 8 * 1024 * 1024;
const REWRITE_TYPES: [&[u8]; 5] = [
    b"text/",
    b"application/javascript",
    b"application/json",
    b"application/xml",
    b"application/xhtml",
];

#[derive(Clone)]
pub struct Pool(Arc<Slots>);

impl Pool {
    pub fn new() -> Self {
        Self(Arc::new(Slots::new(MAX_CONNECTIONS)))
    }
}

pub struct Proxy {
    backend: Backend,
    /// 1 つか、`balancer` の upstream と同じ並び
    upstreams: Vec<Arc<Upstream>>,
    balancer: Option<Arc<Balancer>>,
    /// Host ヘッダーに書く、upstream の名前
    authority: String,
    port: u16,
    /// upstream の URL のパス。末尾の "/" も残す
    path: String,
    /// ルートのパスのセグメント
    prefix: Vec<u8>,
    /// 届いたヘッダーのうち、upstream に渡さないもの
    dropped: NameSet,
    /// 付けるヘッダー。同じ名前は最後の 1 つだけ
    added: Vec<(String, Template)>,
    /// `added` か `remove_headers` が Accept-Encoding を決めている
    encoding_is_set: bool,
    /// 正規表現でなければ、ルートのパス
    route_path: String,
    buffer_limit: usize,
    /// Set-Cookie の Domain から外すホスト
    cookie_host: String,
    /// Host ヘッダーが無いときに名乗る "host:port"
    default_host: String,
}

/// 検証済みの http(s) URL を分けたもの。
struct Url {
    https: bool,
    host: String,
    port: Option<u16>,
    path: String,
}

impl Url {
    fn parse(url: &str) -> Self {
        let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let path = path.split(['?', '#']).next().unwrap_or_default();
        // IPv6 は角括弧の中にもコロンがある
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (host, port.parse().ok()),
            _ => (authority, None),
        };
        Self {
            https: scheme.eq_ignore_ascii_case("https"),
            host: host.trim_matches(['[', ']']).to_ascii_lowercase(),
            port,
            path: path.to_owned(),
        }
    }
}

const IDEMPOTENT: [&[u8]; 5] = [b"GET", b"HEAD", b"OPTIONS", b"PUT", b"DELETE"];

impl Proxy {
    /// cached_size は応答キャッシュに入れる大きさの上限。使わなければ 0。
    /// Err は利用者に見せる理由。
    pub fn new(
        backend: &Backend,
        route: &config::Route,
        pool: &Pool,
        balancers: &Balancers,
        cached_size: u64,
        server: &config::Server,
    ) -> Result<Self, String> {
        let url = Url::parse(&backend.upstream);
        let default_port = if url.https { 443 } else { 80 };
        let port = url.port.unwrap_or(default_port);
        let shown = match url.host.contains(':') {
            true => format!("[{}]", url.host),
            false => url.host.clone(),
        };
        let authority = match port == default_port {
            true => shown,
            false => format!("{shown}:{port}"),
        };
        let connector = match url.https {
            true => Some(connector(&backend.tls)?),
            false => None,
        };
        let connect = |address: &Address| {
            let (destination, host) = match address {
                Address::Tcp(host, port) => {
                    let guard = Guard::new(host.clone(), *port, backend.ssrf_allow.clone());
                    (Destination::Tcp(guard), host.clone())
                }
                Address::Unix(path) => (Destination::Unix(path.clone()), url.host.clone()),
            };
            let tls = connector.clone().map(|connector| {
                // 検証済みなので失敗しない。万一のときも、どの証明書とも一致しない名前にする
                let name = backend.tls.name.clone().unwrap_or(host);
                let name = ServerName::try_from(name).unwrap_or_else(|_| {
                    ServerName::try_from("invalid.invalid").expect("a valid name")
                });
                (connector, name)
            });
            let (first, idle) = (backend.connect_timeout, backend.timeout);
            Upstream::new(destination, tls, first, idle, pool.0.clone())
        };
        // ポートを書いたものは、組と同じ名前の実在のホスト
        let balancer = balancers
            .get(&url.host)
            .filter(|_| url.port.is_none())
            .cloned();
        let upstreams: Vec<_> = match &balancer {
            Some(balancer) => {
                let members = &balancer.config.members;
                members.iter().map(|m| connect(&m.address)).collect()
            }
            None => vec![connect(&Address::Tcp(url.host.clone(), port))],
        };
        if let Some(balancer) = &balancer {
            let _ = balancer.probes.set(upstreams.clone());
        }
        let cookie_host = match &backend.rewrite_url {
            Some(rewrite) => Url::parse(rewrite).host,
            None => url.host,
        };
        let added: Vec<_> = (backend.set_headers.iter().enumerate())
            .filter(|(i, (name, _))| {
                let mut later = backend.set_headers[i + 1..].iter();
                !later.any(|(n, _)| n.eq_ignore_ascii_case(name))
            })
            .map(|(_, field)| field.clone())
            .collect();
        let decided = || {
            let removed = backend.remove_headers.iter().map(|name| &name[..]);
            removed.chain(added.iter().map(|(name, _)| &name[..]))
        };
        let dropped = ["host", "content-length", "accept-encoding", "expect"];
        let dropped = HOP_BY_HOP.into_iter().chain(dropped).chain(decided());
        let encoding_is_set = decided().any(|n| n.eq_ignore_ascii_case("accept-encoding"));
        Ok(Self {
            dropped: NameSet::new(dropped),
            encoding_is_set,
            added,
            upstreams,
            balancer,
            backend: backend.clone(),
            authority,
            port,
            path: url.path,
            prefix: prefix(&route.path),
            route_path: match route.matcher {
                Matcher::Regex(_) | Matcher::Named => String::new(),
                _ => route.path.clone(),
            },
            buffer_limit: BUFFER_LIMIT.max(cached_size as usize),
            cookie_host,
            default_host: format!("{}:{}", server.host, server.port),
        })
    }

    pub fn intercepts_errors(&self) -> bool {
        self.backend.intercept_errors
    }

    /// 応答と、upstream が正常に答えたか。upstream に接続しなかったときは None。
    pub async fn serve(&self, request: &Request, scope: &Scope<'_>) -> (Response, Option<bool>) {
        let scope = &Scope {
            proxy: (&self.authority, self.port),
            ..*scope
        };
        let upgrade = request
            .upgrade
            .as_ref()
            .filter(|_| self.backend.websocket && request.is("GET"));
        let head = self.request_head(request, scope, upgrade);
        let shown = |upstream: &str, e: &dyn std::fmt::Debug| {
            let target = request.shown_target();
            error!("proxy upstream {upstream} failed: {target}: {e:?}");
        };

        let retry = &self.backend.retry;
        let hash = match self.balancer.as_ref().map(|b| &b.config.balance) {
            Some(Balance::Hash(key)) => key.eval(scope),
            Some(Balance::ClientIp) => client_group(request.peer.ip).to_string().into_bytes(),
            _ => Vec::new(),
        };
        let sticky = self
            .balancer
            .as_ref()
            .and_then(|b| b.config.sticky.as_ref());
        let cookies = request.header("cookie");
        let sticky_id = sticky.map_or(&b""[..], |s| cookie(&cookies, &s.cookie));
        let pick = |tried: &[usize]| {
            let balancer = self.balancer.as_ref()?;
            balancer.pick(&hash, sticky_id, tried, Instant::now())
        };
        let started = Instant::now();
        let mut tried = Vec::new();
        let mut lease = pick(&tried);
        if self.balancer.is_some() && lease.is_none() {
            shown(&self.authority, &"no upstream is available");
            return (Response::new(503).with("Retry-After", "1"), Some(false));
        }
        let repeatable = retry.non_idempotent || IDEMPOTENT.contains(&&request.method[..]);
        let (used, result) = loop {
            let index = lease.as_ref().map_or(0, |l| l.index);
            let begun = Instant::now();
            let exchange = self.upstreams[index].exchange(
                &head,
                &request.body,
                &request.method,
                upgrade.is_some(),
            );
            let result = exchange.await;
            let (failed, wanted, sent) = match &result {
                Ok((reply, _)) => {
                    let failed = retry.statuses.contains(&reply.status);
                    (failed, failed, true)
                }
                Err(Failure { error, sent }) => match error {
                    Error::Timeout => (true, retry.on_timeout, *sent),
                    _ => (true, retry.on_error, *sent),
                },
            };
            match &lease {
                Some(lease) if failed => lease.failed(),
                Some(lease) => lease.succeeded(begun.elapsed()),
                None => {}
            }
            tried.push(index);
            if wanted
                && (repeatable || !sent)
                && (retry.tries == 0 || tried.len() < retry.tries)
                && (retry.timeout.is_zero() || started.elapsed() < retry.timeout)
                && let Some(next) = pick(&tried)
            {
                match &result {
                    Ok((reply, _)) => shown(&self.label(index), &reply.status),
                    Err(Failure { error, .. }) => shown(&self.label(index), error),
                }
                lease = Some(next);
                continue;
            }
            break (index, result);
        };

        let (reply, mut stream) = match result {
            Ok(received) => received,
            Err(Failure {
                error: Error::Refused(why),
                ..
            }) => {
                warn!("SSRF blocked: {}: {why}", request.shown_target());
                return (Response::new(403), None);
            }
            Err(Failure { error, .. }) => {
                shown(&self.label(used), &error);
                let status = if matches!(error, Error::Timeout) {
                    504
                } else {
                    502
                };
                return (Response::new(status), Some(false));
            }
        };
        let set_cookie = lease.as_ref().zip(sticky).and_then(|(lease, sticky)| {
            let id = lease.cookie_id();
            (id.as_bytes() != sticky_id).then(|| sticky_cookie(sticky, id, request.peer.https))
        });
        stream.hold(lease);
        let status = reply.status;
        let ok = status < 500;
        if !ok {
            let target = request.shown_target();
            let label = self.label(used);
            warn!("proxy upstream {label} returned {status}: {target}");
        }
        let response = match status {
            101 => self.switch_protocols(reply, stream),
            _ => self.build_response(request, scope, reply, stream).await,
        };
        let mut response = response.unwrap_or_else(|e| {
            shown(&self.label(used), &e);
            Response::new(502)
        });
        if let Some(value) = set_cookie {
            response.headers.push("Set-Cookie", value);
        }
        (response, Some(ok))
    }

    /// ログに書く upstream の名前。
    fn label(&self, index: usize) -> String {
        match &self.balancer {
            Some(b) => format!("{} ({})", b.config.name, b.config.members[index].address),
            None => self.authority.clone(),
        }
    }

    fn switch_protocols(&self, reply: Reply, stream: BodyStream) -> Result<Response, Error> {
        let tunnel = stream
            .into_tunnel(self.backend.tunnel_timeout)
            .ok_or(Error::Protocol("the connection is already closed"))?;
        let mut response = Response::new(101);
        response.headers = reply.headers;
        let protocol = response.headers.joined("upgrade").into_owned();
        response.headers.strip_hop_by_hop();
        response.headers.set("Upgrade", protocol);
        response.body = Body::Tunnel(Box::new(tunnel));
        Ok(response)
    }

    /// upstream に送るパス。クエリは含まない。
    fn push_path(&self, target: &Target, out: &mut Vec<u8>) {
        match self.backend.path {
            PathMapping::Strip => {
                out.extend_from_slice(self.path.trim_end_matches('/').as_bytes());
                // 書き換えた後のパスには、ルートのパスが残っていないことがある
                let skip = match target.is_under(&self.prefix) {
                    true => self.prefix.iter().filter(|&&b| b == b'/').count(),
                    false => 0,
                };
                target.push_raw_path(skip, out);
            }
            PathMapping::Replace if !target.rewritten => {
                let uri = target.uri();
                let rest = uri.strip_prefix(self.route_path.as_bytes()).unwrap_or(&uri);
                out.extend_from_slice(self.path.as_bytes());
                encode(rest, out);
            }
            PathMapping::Keep | PathMapping::Replace => target.push_raw_path(0, out),
        }
    }

    fn request_head(
        &self,
        request: &Request,
        scope: &Scope<'_>,
        upgrade: Option<&Bytes>,
    ) -> Vec<u8> {
        let target = scope.target;
        let mut head = Vec::with_capacity(512 + request.target.len());
        head.extend_from_slice(&request.method);
        head.push(b' ');
        let start = head.len();
        self.push_path(target, &mut head);
        if head.len() == start {
            head.push(b'/');
        }
        if !target.query.is_empty() {
            head.push(b'?');
            head.extend_from_slice(&target.query);
        }
        head.extend_from_slice(b" HTTP/1.1\r\n");
        let sets_host = |(name, _): &(String, Template)| name.eq_ignore_ascii_case("host");
        if !self.added.iter().any(sets_host) {
            push_field(&mut head, b"Host", self.authority.as_bytes());
        }
        let listed = request.headers.joined("connection");
        let is_listed = |name: &[u8]| {
            let mut options = listed.split(|&b| b == b',').map(<[u8]>::trim_ascii);
            options.any(|option| option.eq_ignore_ascii_case(name))
        };
        for (name, value) in request.headers.iter() {
            if !self.dropped.contains(name) && is_plain_name(name) && !is_listed(name) {
                push_field(&mut head, name, value);
            }
        }
        if !self.encoding_is_set {
            // 復号できる方式だけを要求する。一部分だけでは復号できないので、Range では無圧縮を求める
            let encoding: &[u8] = match request.header("range").is_empty() {
                true => b"gzip",
                false => b"identity",
            };
            push_field(&mut head, b"Accept-Encoding", encoding);
        }
        for field in &self.added {
            let (name, value) = field;
            let line = head.len();
            push_field(&mut head, name.as_bytes(), b"");
            head.truncate(head.len() - 2);
            let start = head.len();
            value.eval_into(scope, &mut head);
            if head.len() == start && value.constant().is_none() {
                head.truncate(line);
                if sets_host(field) {
                    push_field(&mut head, b"Host", self.authority.as_bytes());
                }
                continue;
            }
            let unsafe_byte = |b: u8| (b == b'\r') | (b == b'\n') | (b == 0);
            if any_byte(&head[start..], unsafe_byte) {
                let mut text = head.split_off(start);
                text.retain(|&b| !unsafe_byte(b));
                head.append(&mut text);
            }
            head.extend_from_slice(b"\r\n");
        }
        if let Some(protocol) = upgrade {
            push_field(&mut head, b"Connection", b"Upgrade");
            push_field(&mut head, b"Upgrade", protocol);
        }
        // 本文を持つはずのメソッドでは、空でも長さを示す
        if !request.body.is_empty() || matches!(&request.method[..], b"POST" | b"PUT" | b"PATCH") {
            head.extend_from_slice(b"Content-Length: ");
            push_number(&mut head, request.body.len() as u64);
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        head
    }

    async fn build_response(
        &self,
        request: &Request,
        scope: &Scope<'_>,
        reply: Reply,
        mut stream: BodyStream,
    ) -> Result<Response, Error> {
        let status = reply.status;
        if status >= 600 {
            return Err(Error::Protocol("status code is out of range"));
        }
        let length = reply.length()?;
        let mut headers = reply.headers;
        if !headers.contains("content-type") {
            headers.push("Content-Type", "application/octet-stream");
        }
        let kind = headers.get("content-type").cloned().unwrap_or_default();
        let is_kind = |prefix: &[u8]| {
            let start = kind.get(..prefix.len());
            start.is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        };
        let encoding = headers.joined("content-encoding");
        let encoding = encoding.trim_ascii();
        let encoded = !encoding.is_empty() && !encoding.eq_ignore_ascii_case(b"identity");
        let gzip = encoding.eq_ignore_ascii_case(b"gzip");
        // 復号できないものは、届いたバイト列をそのまま渡す
        let decode = status != 206 && (gzip || encoding.eq_ignore_ascii_case(b"deflate"));
        let passthrough = encoded && !decode;
        let unbuffered = !self.backend.buffering
            || is_kind(b"text/event-stream")
            || headers
                .joined("x-accel-buffering")
                .eq_ignore_ascii_case(b"no");

        headers.strip_hop_by_hop();
        headers.remove("content-length");
        if !passthrough {
            headers.remove("content-encoding");
        }
        for name in &self.backend.hide_headers {
            headers.remove(name);
        }
        self.rewrite_headers(&mut headers, request, scope);

        let rewrites_body = self.backend.rewrite_url.is_some()
            && !passthrough
            && status != 206
            && REWRITE_TYPES.iter().any(|t| is_kind(t));
        // 復号や書き換えで長さが変わるなら、引き継げない
        let length = length.filter(|_| !decode);
        let mut response = Response::new(status);
        response.headers = headers;
        response.relayed = true;
        if request.is("HEAD") {
            let length = length.filter(|_| self.backend.rewrite_url.is_none());
            response.body = Body::Omitted(length);
            return Ok(response);
        }
        if response.is_bodyless() {
            return Ok(response);
        }

        if decode {
            stream.decode(gzip);
        }
        let limit = if rewrites_body {
            MAX_REWRITE_SIZE
        } else {
            self.buffer_limit
        };
        let whole = if unbuffered && !rewrites_body {
            None
        } else {
            stream.buffer(limit).await?
        };
        response.body = match whole {
            Some(body) if rewrites_body => Body::Bytes(self.rewrite(&body, request)),
            Some(body) => Body::Bytes(body),
            None if rewrites_body => return Err(Error::Protocol("too large to rewrite")),
            None => Body::Stream {
                source: Box::new(stream),
                length,
            },
        };
        Ok(response)
    }

    fn redirect_for(&self, name: &[u8], value: &[u8]) -> Option<&(String, Template)> {
        if !name.eq_ignore_ascii_case(b"location") {
            return None;
        }
        let mut redirects = self.backend.redirects.iter();
        redirects.find(|(from, _)| value.starts_with(from.as_bytes()))
    }

    /// upstream の URL をこのサーバーの URL に置き換える。
    fn rewrite(&self, text: &Bytes, request: &Request) -> Bytes {
        let Some(from) = &self.backend.rewrite_url else {
            return text.clone();
        };
        let from = from.trim_end_matches('/').as_bytes();
        if memmem::find(text, from).is_none() {
            return text.clone();
        }
        let host = request.header("host");
        let host = match host.is_empty() {
            true => self.default_host.as_bytes(),
            false => &host[..],
        };
        let to = [request.scheme().as_bytes(), b"://", host].concat();
        replace(text, from, &to).into()
    }

    fn rewrite_headers(&self, headers: &mut Headers, request: &Request, scope: &Scope<'_>) {
        if self.backend.rewrite_url.is_none()
            && !headers.contains("set-cookie")
            && !headers.contains("location")
        {
            return;
        }
        let received = std::mem::take(headers);
        *headers = Headers::with_capacity(received.len() + 6);
        for (name, value) in received.iter() {
            if name.eq_ignore_ascii_case(b"set-cookie") {
                let value = rewrite_cookie(value, &self.cookie_host, request.peer.https);
                headers.push(name.clone(), value);
            } else if let Some((from, to)) = self.redirect_for(name, value) {
                let mut moved = to.eval_url(scope);
                moved.extend_from_slice(&value[from.len()..]);
                headers.push(name.clone(), moved);
            } else {
                headers.push(name.clone(), self.rewrite(value, request));
            }
        }
    }
}

fn push_field(head: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    head.reserve(name.len() + value.len() + 4);
    for part in [name, b": ", value, b"\r\n"] {
        head.extend_from_slice(part);
    }
}

fn sticky_cookie(sticky: &Sticky, id: &str, https: bool) -> String {
    let age = sticky
        .max_age
        .map_or_else(String::new, |age| format!("; Max-Age={}", age.as_secs()));
    let secure = if https { "; Secure" } else { "" };
    let (name, path) = (&sticky.cookie, &sticky.path);
    format!("{name}={id}; Path={path}{age}; HttpOnly; SameSite=Lax{secure}")
}

/// upstream のホスト向けの Domain と、http では使えない Secure / SameSite=None を外す。
fn rewrite_cookie(cookie: &[u8], host: &str, https: bool) -> Vec<u8> {
    let mut parts = cookie.split(|&b| b == b';');
    let mut out = parts.next().unwrap_or_default().to_vec();
    for part in parts {
        let mut pair = part.splitn(2, |&b| b == b'=');
        let name = pair.next().unwrap_or_default().trim_ascii();
        let value = pair.next().map(<[u8]>::trim_ascii);
        let is = |wanted: &str| name.eq_ignore_ascii_case(wanted.as_bytes());
        let domain = value.map(|v| v.strip_prefix(b".").unwrap_or(v));
        if is("domain") && domain.is_some_and(|d| d.eq_ignore_ascii_case(host.as_bytes()))
            || !https && is("secure") && value.is_none()
        {
            continue;
        }
        out.push(b';');
        if !https && is("samesite") && value.is_some_and(|v| v.eq_ignore_ascii_case(b"none")) {
            out.extend_from_slice(b" SameSite=Lax");
        } else {
            out.extend_from_slice(part);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        for (url, https, host, port, path) in [
            ("http://a.example", false, "a.example", None, ""),
            (
                "HTTPS://A.example:8443/b/",
                true,
                "a.example",
                Some(8443),
                "/b/",
            ),
            ("http://[::1]:80/x?y", false, "::1", Some(80), "/x"),
            ("http://[::1]", false, "::1", None, ""),
        ] {
            let parsed = Url::parse(url);
            assert_eq!(
                (
                    parsed.https,
                    &parsed.host[..],
                    parsed.port,
                    &parsed.path[..]
                ),
                (https, host, port, path),
                "{url}"
            );
        }
    }

    #[test]
    fn cookies() {
        let cookie = b"a=b; Domain=.Up.example; Path=/; SameSite=None; Secure; HttpOnly";
        for (https, expected) in [
            (false, "a=b; Path=/; SameSite=Lax; HttpOnly"),
            (true, "a=b; Path=/; SameSite=None; Secure; HttpOnly"),
        ] {
            assert_eq!(
                rewrite_cookie(cookie, "up.example", https),
                expected.as_bytes()
            );
        }
        let other = b"a=b; Domain=example.com; Secure=x";
        assert_eq!(rewrite_cookie(other, "up.example", false), other);
    }
}
