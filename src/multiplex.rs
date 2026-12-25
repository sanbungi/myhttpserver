//! HTTP/2 と HTTP/3 に共通する、1 接続上の多重ストリーム処理。
//!
//! フレーミングとフロー制御は `Stream` の実装が担い、ここではリクエストの組み立て、
//! ボディの上限、応答の送信、悪用対策を扱う。

use std::fs::File;
use std::future::{Future, poll_fn};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::Poll;
use std::time::Duration;

use ::http::header::{CONTENT_LENGTH, DATE, HeaderMap, HeaderName, HeaderValue};
use bytes::{Bytes, BytesMut};
use log::{info, warn};
use tokio::sync::{Notify, Semaphore};
use tokio::time::{Instant, timeout_at};

use crate::http::{
    Body, Headers, MAX_HEADER_COUNT, NameSet, Peer, Request, Response, Source, Version, any_byte,
    is_control, is_token, parse_length, with_date,
};
use crate::http1::{NO_RESPONSE, body_timeout, read_file};
use crate::pipeline::{self, Receipt};
use crate::request::{accept_repeated, escape_non_ascii, trim_blank};
use crate::site::{Hosts, Site};
use crate::transport::{MIN_PROGRESS, WRITE_TIMEOUT, within};

pub const MAX_CONCURRENT_STREAMS: u32 = 100;
pub const MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
pub const STREAM_WINDOW: u32 = 1024 * 1024;
pub const CONNECTION_WINDOW: u32 = 4 * 1024 * 1024;
/// 閉じると決めてから、相手の確認を待つ時間
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// 応答前の取り消しを続けて許す数と、1 秒ごとに回復する数。
/// 使い切ったら接続を切る (CVE-2023-44487 対策)
const MAX_CLIENT_RESETS: f64 = 200.0;
const CLIENT_RESETS_PER_SECOND: f64 = 50.0;
/// 受信途中と処理中のボディが 1 接続で占有できるメモリの下限値
const MIN_BUFFERED_LIMIT: u64 = 16 * 1024 * 1024;
/// 同時に処理する数。受信しない応答がファイルやメモリを占有できる上限になる
const MAX_HANDLING: usize = 50;
/// ファイルから一度に読む量。受信しないストリームが 1 つずつ抱える
const FILE_CHUNK: u64 = 64 * 1024;

const CONNECTION_SPECIFIC: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// 1 リクエスト分のストリーム。Err は、相手がストリームか接続を閉じたことを示す。
pub trait Stream: Send {
    /// 次のボディ。終端は None。
    fn receive(&mut self) -> impl Future<Output = io::Result<Option<Bytes>>> + Send;
    /// 応答のヘッダーを送る。end なら応答はここで終わる。
    fn head(
        &mut self,
        status: u16,
        headers: HeaderMap,
        end: bool,
    ) -> impl Future<Output = io::Result<()>> + Send;
    /// フロー制御に従って送る。
    fn data(&mut self, data: Bytes, end: bool) -> impl Future<Output = io::Result<()>> + Send;
    /// 相手がこのストリームを取り消したら完了する。途中で捨ててよい。
    fn cancelled(&mut self) -> impl Future<Output = ()> + Send;
    /// 応答を途中で打ち切ったことを相手に伝える。
    fn abort(&mut self);
    /// 応答を終えた後の始末。受信しきっていないリクエストは断る。
    fn finish(&mut self) -> impl Future<Output = ()> + Send;
}

/// 1 接続のストリームが共有する状態。
pub struct Shared {
    pub hosts: Arc<Hosts>,
    /// hosts の既定の server
    pub site: Arc<Site>,
    pub peer: Peer,
    /// 取り消しが多すぎるとき、接続を切るよう知らせる
    pub excess: Notify,
    handling: Semaphore,
    buffered: AtomicU64,
    /// (残り, 最後に数えた時刻)
    resets: Mutex<(f64, Instant)>,
}

impl Shared {
    pub fn new(hosts: Arc<Hosts>, peer: Peer) -> Self {
        Self {
            site: hosts.default().clone(),
            hosts,
            peer,
            excess: Notify::new(),
            handling: Semaphore::new(MAX_HANDLING),
            buffered: AtomicU64::new(0),
            resets: Mutex::new((MAX_CLIENT_RESETS, Instant::now())),
        }
    }

    /// 相手がリクエストを取り消した。
    pub fn count_reset(&self) {
        let mut resets = self.resets.lock().unwrap();
        let (left, last) = *resets;
        let now = Instant::now();
        let recovered = (now - last).as_secs_f64() * CLIENT_RESETS_PER_SECOND;
        let left = MAX_CLIENT_RESETS.min(left + recovered) - 1.0;
        *resets = (left, now);
        if left < 0.0 {
            warn!("too many stream resets from {}", self.peer.ip);
            self.excess.notify_one();
        }
    }
}

/// 接続の `buffered` に数えている量。
struct Buffered<'a> {
    shared: &'a Shared,
    size: u64,
}

impl Buffered<'_> {
    fn add(&mut self, size: u64) -> bool {
        let limit = MIN_BUFFERED_LIMIT.max(2 * self.shared.site.global.max_body_size);
        self.size += size;
        self.shared.buffered.fetch_add(size, Relaxed) + size <= limit
    }
}

impl Drop for Buffered<'_> {
    fn drop(&mut self) {
        self.shared.buffered.fetch_sub(self.size, Relaxed);
    }
}

// --- リクエスト -------------------------------------------------------------

/// 疑似ヘッダー。
#[derive(Default)]
pub struct Pseudo {
    pub method: Bytes,
    pub scheme: Option<Bytes>,
    pub authority: Option<Bytes>,
    pub path: Bytes,
}

/// Err は、返すべきステータス。
pub fn build_request(
    pseudo: Pseudo,
    fields: impl Iterator<Item = (Bytes, Bytes)>,
    version: Version,
    peer: Peer,
) -> Result<Request, u16> {
    let mut headers = Headers::with_capacity(24);
    for (name, value) in fields {
        if headers.len() == MAX_HEADER_COUNT {
            return Err(431);
        }
        let value = value.slice_ref(trim_blank(&value));
        if !is_token(&name)
            || name.iter().any(u8::is_ascii_uppercase)
            || any_byte(&value, is_control)
            || is_connection_specific(&name)
        {
            return Err(400);
        }
        headers.push_clean(name, value);
    }
    if !accept_repeated(&mut headers) {
        return Err(400);
    }
    // RFC 9113 §8.2.3: 分けて届いた Cookie は、HTTP/1.1 の upstream へ渡す前に 1 行にする
    if headers.all("cookie").count() > 1 {
        let joined = headers.joined("cookie").into_owned();
        headers.set("cookie", joined);
    }

    let Pseudo {
        method,
        scheme,
        authority,
        path,
    } = pseudo;
    if method == "CONNECT" {
        return Err(501);
    }
    let known_scheme = |s: Bytes| matches!(&s[..], b"http" | b"https");
    let path_ok = path.starts_with(b"/") || path == "*" && method == "OPTIONS";
    let forbidden = |&b: &u8| is_control(b) || matches!(b, b' ' | b'\t');
    if !scheme.is_none_or(known_scheme) || !path_ok || path.iter().any(forbidden) {
        return Err(400);
    }
    // RFC 9113 §8.3.1: :authority を優先し、食い違う Host は受け付けない
    if let Some(authority) = authority.filter(|a| !a.is_empty()) {
        let host = headers.get("host").filter(|h| !h.is_empty());
        if host.is_some_and(|host| !host.eq_ignore_ascii_case(&authority))
            || authority.iter().any(forbidden)
        {
            return Err(400);
        }
        headers.set("host", authority);
    }
    Ok(Request {
        method,
        target: escape_non_ascii(path),
        version,
        headers,
        body: Bytes::new(),
        // TLS 上でしか提供しないので、クライアントの申告した scheme には依存しない
        peer,
        upgrade: None,
    })
}

fn is_connection_specific(name: &[u8]) -> bool {
    static NAMES: LazyLock<NameSet> = LazyLock::new(|| NameSet::new(CONNECTION_SPECIFIC));
    NAMES.contains(name)
}

/// リクエストを最後まで受信し、応答する。
///
/// request が Err なら、そのステータスを返す。ended は、ボディが無いと分かっていること。
pub async fn serve_stream<S: Stream>(
    shared: Arc<Shared>,
    request: Result<Request, u16>,
    ended: bool,
    mut stream: S,
) {
    let mut buffered = Buffered {
        shared: &shared,
        size: 0,
    };
    let mut error = None;
    let mut request = match request {
        Ok(request) => Some(request),
        Err(status) => {
            error = Some(status);
            None
        }
    };
    if let Some(request) = &mut request
        && !ended
    {
        let limit = body_timeout(shared.site.global.max_body_size);
        let receiving = receive_body(request, &mut stream, &mut buffered);
        match within(limit, receiving).await.unwrap_or(Ok(Err(408))) {
            Ok(Ok(body)) => request.body = body,
            Ok(Err(status)) => error = Some(status),
            Err(_) => return shared.count_reset(),
        }
    }

    let site = match &request {
        Some(request) => shared.hosts.site(request),
        None => &shared.site,
    };
    let started = Instant::now().into_std();
    let respond = async {
        // Semaphore は閉じないので、失敗しない
        let permit = shared.handling.acquire().await;
        let response = match (&request, error) {
            (Some(request), None) => pipeline::process(request, site).await,
            (_, status) => {
                let status = status.unwrap_or(400);
                info!("bad request from {}: {status}", shared.peer.ip);
                pipeline::refusal(status, site)
            }
        };
        (response, permit)
    };
    let (response, _permit) = tokio::select! {
        ready = respond => ready,
        () = stream.cancelled() => return shared.count_reset(),
    };
    if response.status == NO_RESPONSE && !response.relayed {
        return stream.abort();
    }
    let mut receipt = Receipt::new(site, shared.peer, request.as_ref(), &response, started);
    let head_only = request.as_ref().is_some_and(|r| r.is("HEAD"));
    let result = send(&mut stream, response, head_only, &mut receipt).await;
    drop(receipt);
    match result {
        Ok(()) => stream.finish().await,
        Err(Failure::Closed) => shared.count_reset(),
        Err(Failure::Broken) => stream.abort(),
    }
}

/// 外側の Err は相手が閉じたこと、内側の Err は返すべきステータス。
async fn receive_body<S: Stream>(
    request: &Request,
    stream: &mut S,
    buffered: &mut Buffered<'_>,
) -> io::Result<Result<Bytes, u16>> {
    let max = buffered.shared.site.global.max_body_size;
    let expected = match request.headers.get("content-length") {
        None => None,
        Some(length) => match parse_length(length) {
            None => return Ok(Err(400)),
            Some(length) if length >= max => return Ok(Err(413)),
            length => length,
        },
    };
    let mut body = BytesMut::new();
    while let Some(chunk) = stream.receive().await? {
        if (body.len() + chunk.len()) as u64 > max {
            return Ok(Err(413));
        }
        if !buffered.add(chunk.len() as u64) {
            return Ok(Err(503));
        }
        body.extend_from_slice(&chunk);
    }
    if expected.is_some_and(|length| length != body.len() as u64) {
        return Ok(Err(400));
    }
    Ok(Ok(body.freeze()))
}

// --- 応答 ------------------------------------------------------------------

enum Failure {
    /// 相手が閉じたか、取り消した
    Closed,
    /// こちらの都合で最後まで送れない
    Broken,
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        // 受信を止めた相手が、ストリームとメモリを占有し続けるのを防ぐ
        if e.kind() == io::ErrorKind::TimedOut {
            Self::Broken
        } else {
            Self::Closed
        }
    }
}

async fn send<S: Stream>(
    stream: &mut S,
    response: Response,
    head_only: bool,
    receipt: &mut Receipt<'_>,
) -> Result<(), Failure> {
    let status = response.status;
    let bodyless = response.is_bodyless();
    let end = head_only
        || bodyless
        || response.body.is_empty()
        || matches!(response.body, Body::Omitted(_));
    let mut headers = HeaderMap::with_capacity(response.headers.len() + 2);
    for (name, value) in response.headers.iter() {
        // 名前や値に使えない文字があるものは送らない
        if !is_connection_specific(name)
            && let Ok(name) = HeaderName::from_bytes(name)
            && let Ok(value) = HeaderValue::from_maybe_shared(value.slice_ref(trim_blank(value)))
        {
            headers.append(name, value);
        }
    }
    if let Some(length) = response.body.length().filter(|_| !bodyless) {
        headers.append(CONTENT_LENGTH, length.into());
    }
    if let Ok(date) = HeaderValue::from_maybe_shared(with_date(Bytes::clone)) {
        headers.append(DATE, date);
    }
    stream.head(status, headers, end).await?;
    if end {
        return Ok(());
    }

    // permit は送り終えるまで持つ
    let Response {
        body,
        permit: _permit,
        ..
    } = response;
    match body {
        Body::Bytes(body) => {
            receipt.sent = body.len() as u64;
            stream.data(body, true).await?;
        }
        Body::File {
            file,
            offset,
            length,
        } => send_file(stream, file, offset, length, receipt).await?,
        Body::Stream { source, length } => send_stream(stream, source, length, receipt).await?,
        Body::Omitted(_) | Body::Tunnel(_) => {}
    }
    Ok(())
}

async fn send_file<S: Stream>(
    stream: &mut S,
    file: File,
    offset: u64,
    length: u64,
    receipt: &mut Receipt<'_>,
) -> Result<(), Failure> {
    let file = Arc::new(file);
    while receipt.sent < length {
        let size = (length - receipt.sent).min(FILE_CHUNK);
        let chunk = read_file(&file, offset + receipt.sent, size).await;
        let chunk = chunk.map_err(|_| Failure::Broken)?;
        let last = receipt.sent + size == length;
        stream.data(chunk.into(), last).await?;
        receipt.sent += size;
    }
    if length == 0 {
        stream.data(Bytes::new(), true).await?;
    }
    Ok(())
}

async fn send_stream<S: Stream>(
    stream: &mut S,
    mut source: Box<dyn Source>,
    expected: Option<u64>,
    receipt: &mut Receipt<'_>,
) -> Result<(), Failure> {
    let mismatch = || {
        warn!("response does not match its Content-Length");
        Failure::Broken
    };
    loop {
        // 取り消しに気づかないと、upstream の接続を使い続けてしまう
        let chunk = tokio::select! {
            chunk = source.next() => chunk,
            () = stream.cancelled() => return Err(Failure::Closed),
        };
        let chunk = chunk.map_err(|e| {
            warn!("response broke off: {e}");
            Failure::Broken
        })?;
        let Some(chunk) = chunk else { break };
        let total = receipt.sent + chunk.len() as u64;
        if expected.is_some_and(|length| total > length) {
            return Err(mismatch());
        }
        stream.data(chunk, false).await?;
        receipt.sent = total;
    }
    if expected.is_some_and(|length| length != receipt.sent) {
        return Err(mismatch());
    }
    stream.data(Bytes::new(), true).await?;
    Ok(())
}

/// 相手が受信を続けている間は、遅くても待つ。progress は、これまでに受け取った量。
pub async fn while_receiving<T>(
    progress: impl Fn() -> u64,
    waiting: impl Future<Output = T>,
) -> io::Result<T> {
    tokio::pin!(waiting);
    // 待たずに済むなら、時計もタイマーも使わない
    if let Poll::Ready(done) = poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx))).await {
        return Ok(done);
    }
    let mut before = progress();
    loop {
        let deadline = Instant::now() + WRITE_TIMEOUT;
        if let Ok(done) = timeout_at(deadline, &mut waiting).await {
            return Ok(done);
        }
        let now = progress();
        if now.saturating_sub(before) < MIN_PROGRESS {
            return Err(io::ErrorKind::TimedOut.into());
        }
        before = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(
        pseudo: [&'static str; 4],
        fields: &[(&'static str, &'static str)],
    ) -> Result<Request, u16> {
        let [method, scheme, authority, path] = pseudo.map(Bytes::from);
        let pseudo = Pseudo {
            method,
            scheme: Some(scheme),
            authority: Some(authority),
            path,
        };
        let peer = Peer {
            ip: [127, 0, 0, 1].into(),
            port: 1,
            https: true,
            connection: Some(1),
        };
        let fields = fields.iter().map(|&(n, v)| (n.into(), v.into()));
        build_request(pseudo, fields, Version::Http2, peer)
    }

    const GET: [&str; 4] = ["GET", "https", "a.example", "/"];

    #[test]
    fn authority_becomes_host() {
        let request = build(GET, &[("a", " 1\t"), ("host", "A.example")]).unwrap();
        assert_eq!(&request.header("host")[..], b"a.example");
        assert_eq!(&request.header("a")[..], b"1");
        let request = build(GET, &[("cookie", "a=1"), ("b", ""), ("cookie", "c=2")]).unwrap();
        assert_eq!(request.headers.get("cookie").unwrap(), "a=1; c=2");
        let request = build(["GET", "https", "", "/"], &[("host", "b")]).unwrap();
        assert_eq!(&request.header("host")[..], b"b");
    }

    #[test]
    fn rejects_malformed_requests() {
        for field in [
            ("transfer-encoding", "chunked"),
            ("connection", "close"),
            ("X-Upper", "1"),
            ("a b", "1"),
            ("", "1"),
            ("a", "1\r\nb: 2"),
            ("a", "1\0"),
            ("host", "other"),
        ] {
            assert_eq!(build(GET, &[field]).unwrap_err(), 400, "{field:?}");
        }
        let lengths = [("content-length", "1"), ("content-length", "2")];
        assert_eq!(build(GET, &lengths).unwrap_err(), 400);
        assert_eq!(build(GET, &[("a", "1"); 256]).unwrap_err(), 431);
        for (pseudo, status) in [
            (["CONNECT", "https", "a", "/"], 501),
            (["GET", "ftp", "a", "/"], 400),
            (["GET", "https", "a", "http://b/"], 400),
            (["GET", "https", "a", "/a b"], 400),
            (["GET", "https", "a", "*"], 400),
            (["GET", "https", "a b", "/"], 400),
        ] {
            assert_eq!(build(pseudo, &[]).unwrap_err(), status, "{pseudo:?}");
        }
        assert!(build(["OPTIONS", "https", "a", "*"], &[]).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn waits_only_while_data_moves() {
        let started = Instant::now();
        let received = || started.elapsed().as_secs() * 1024;
        let slow = tokio::time::sleep(Duration::from_secs(100));
        assert!(while_receiving(received, slow).await.is_ok());
        let stuck = std::future::pending::<()>();
        assert!(while_receiving(|| 0, stuck).await.is_err());
        assert_eq!(started.elapsed().as_secs(), 130);
    }
}
