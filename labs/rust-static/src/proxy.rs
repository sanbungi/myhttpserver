//! リバースプロキシ。Python 版の `proxy_handler.py`、`streaming.py`、`upstream_gate.py` に相当する。
//!
//! 接続先は起動時に一度だけ解決した HTTP/1.1 の origin に限る。
//! https、rewrite_url、backend.headers、応答キャッシュは無い。

use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use flate2::{Decompress, FlushDecompress, Status};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::cache::{Encoding, Level, compress};
use crate::files::{
    Body, HTML, MIN_COMPRESS_SIZE, Response, any_etag_matches, is_compressible, push,
    with_error_page,
};
use crate::request::{Request, is_token};
use crate::target::Target;

/// worker (スレッド) あたりの上限。Python 版は worker プロセスごとに同じ数を持つ
pub const MAX_CONNECTIONS: usize = 256;
pub const MAX_PER_IP: usize = 64;
const MAX_IDLE: usize = 64;
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const GATE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_HEAD_SIZE: usize = 64 * 1024;
const MAX_LINE: usize = 4096;
const MAX_TRAILER_LINES: usize = 64;
/// これを超える応答はメモリに溜めずストリームで流す
const BUFFER_LIMIT: usize = 1024 * 1024;
const READ_SIZE: usize = 256 * 1024;
/// これ以下の応答は、送り終わる前でも枠を返す
const SMALL_BODY: usize = 64 * 1024;
const COMPRESS_IN_THREAD_SIZE: usize = 256 * 1024;

const HOP_BY_HOP: [&[u8]; 8] = [
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
];

pub struct Route {
    prefix: Vec<Vec<u8>>,
    upstream: Arc<Upstream>,
}

pub struct Upstream {
    address: SocketAddr,
    /// Host ヘッダーの値
    authority: String,
    base_path: String,
    timeout: Duration,
    slots: Arc<Semaphore>,
    /// 返却した順。末尾ほど新しい
    idle: Mutex<Vec<(Instant, TcpStream)>>,
}

impl Route {
    /// "/prefix=http://host:port/base[,timeout=300ms]"
    pub fn parse(spec: &str, slots: &Arc<Semaphore>) -> Result<Self, String> {
        let error = |message: &str| format!("--proxy {spec}: {message}");
        let (prefix, rest) = spec
            .split_once('=')
            .ok_or_else(|| error("expected PREFIX=URL"))?;
        let (url, options) = rest.split_once(',').unwrap_or((rest, ""));
        let url = url
            .strip_prefix("http://")
            .ok_or_else(|| error("only http:// is supported"))?;
        let (authority, path) = match url.find('/') {
            Some(i) => url.split_at(i),
            None => (url, ""),
        };
        let authority = authority.strip_suffix(":80").unwrap_or(authority);
        let timeout = match options.strip_prefix("timeout=") {
            Some(value) => value
                .strip_suffix("ms")
                .and_then(|ms| ms.parse().ok())
                .map(Duration::from_millis)
                .ok_or_else(|| error("timeout needs a value in ms"))?,
            None if options.is_empty() => DEFAULT_TIMEOUT,
            None => return Err(error("unknown option")),
        };
        let has_port = authority
            .rsplit_once(':')
            .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
        let resolved = if has_port {
            authority.to_socket_addrs()
        } else {
            format!("{authority}:80").to_socket_addrs()
        };
        let address = resolved
            .map_err(|e| error(&e.to_string()))?
            .next()
            .ok_or_else(|| error("no address"))?;
        let segments = prefix.split('/').filter(|s| !s.is_empty());
        Ok(Self {
            prefix: segments.map(|s| s.as_bytes().to_vec()).collect(),
            upstream: Arc::new(Upstream {
                address,
                authority: authority.to_owned(),
                base_path: path.trim_end_matches('/').to_owned(),
                timeout,
                slots: slots.clone(),
                idle: Mutex::default(),
            }),
        })
    }
}

/// セグメント境界で前方一致する、最も長いルート。
pub fn find<'a>(routes: &'a [Route], target: &Target) -> Option<&'a Route> {
    let matches = routes
        .iter()
        .filter(|r| target.segments.starts_with(&r.prefix));
    matches.max_by_key(|r| r.prefix.len())
}

/// upstream とのやり取りの失敗。
#[derive(Debug)]
enum Error {
    Timeout,
    Io(io::Error),
    Protocol(&'static str),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<tokio::time::error::Elapsed> for Error {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        Self::Timeout
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Io(e) => e,
            Error::Timeout => io::ErrorKind::TimedOut.into(),
            Error::Protocol(message) => Self::other(message),
        }
    }
}

// --- リクエスト ------------------------------------------------------------

/// Err はエラーページにするステータス。
pub async fn serve(
    route: &Route,
    request: &Request<'_>,
    target: &Target,
    body: &[u8],
    gate: &Arc<Semaphore>,
    encoding: Option<Encoding>,
) -> Result<Response, u16> {
    let permit = timeout(GATE_TIMEOUT, gate.clone().acquire_owned()).await;
    let Ok(Ok(permit)) = permit else {
        return Err(503);
    };
    let upstream = &route.upstream;
    let log = |e: &Error| {
        let target = request.target.escape_ascii();
        eprintln!("upstream {} failed: {target}: {e:?}", upstream.authority);
    };
    let head = request_head(route, request, target, body);
    let is_head = request.method == b"HEAD";
    let (reply, stream) = match exchange(upstream, &head, body, is_head).await {
        Ok(received) => received,
        Err(e) => {
            log(&e);
            return Err(if matches!(e, Error::Timeout) {
                504
            } else {
                502
            });
        }
    };
    let result = build_response(request, reply, stream, encoding).await;
    let mut response = result.map_err(|e| {
        log(&e);
        502u16
    })?;
    if !matches!(&response.body, Body::Bytes(body) if body.len() <= SMALL_BODY) {
        // 受け取りの遅いクライアントが溜める量を、本人の枠の中に収める
        response.permit = Some(permit);
    }
    Ok(response)
}

fn request_head(route: &Route, request: &Request<'_>, target: &Target, body: &[u8]) -> Vec<u8> {
    let upstream = &route.upstream;
    let mut head = Vec::with_capacity(512 + request.target.len());
    head.extend_from_slice(request.method);
    head.push(b' ');
    head.extend_from_slice(upstream.base_path.as_bytes());
    target.push_raw_path(route.prefix.len(), &mut head);
    if !target.query.is_empty() {
        head.push(b'?');
        head.extend_from_slice(&target.query);
    }
    head.extend_from_slice(b" HTTP/1.1\r\n");
    push(&mut head, "Host", &upstream.authority);

    let connection = request.header("connection");
    let mut ranged = false;
    for &(name, value) in request.fields() {
        let is = |other: &[u8]| name.eq_ignore_ascii_case(other);
        // CGI / WSGI 系の upstream は "X_Real_IP" を "X-Real-IP" と区別しないので捨てる
        if name.contains(&b'_')
            || is(b"host")
            || is(b"content-length")
            || is(b"accept-encoding")
            || is(b"expect")
            || is_hop_by_hop(name, &connection)
        {
            continue;
        }
        ranged |= is(b"range") && !value.is_empty();
        push(&mut head, name, value);
    }
    // 復号できる方式だけを要求する。一部分だけでは復号できないので、Range では無圧縮を求める
    push(
        &mut head,
        "Accept-Encoding",
        if ranged { "identity" } else { "gzip" },
    );
    if !body.is_empty() || matches!(request.method, b"POST" | b"PUT" | b"PATCH") {
        push(&mut head, "Content-Length", body.len().to_string());
    }
    head.extend_from_slice(b"\r\n");
    head
}

fn is_hop_by_hop(name: &[u8], connection: &[u8]) -> bool {
    HOP_BY_HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
        || connection
            .split(|&b| b == b',')
            .any(|option| option.trim_ascii().eq_ignore_ascii_case(name))
}

async fn exchange(
    upstream: &Arc<Upstream>,
    head: &[u8],
    body: &[u8],
    is_head: bool,
) -> Result<(Reply, BodyStream), Error> {
    let slot = timeout(upstream.timeout, upstream.slots.clone().acquire_owned())
        .await?
        .map_err(|_| Error::Protocol("shutting down"))?;
    let mut stream = match upstream.take_idle() {
        Some(stream) => stream,
        None => {
            let limit = upstream.timeout.min(CONNECT_TIMEOUT);
            let stream = timeout(limit, TcpStream::connect(upstream.address)).await??;
            stream.set_nodelay(true)?;
            stream
        }
    };

    let mut parts = [IoSlice::new(head), IoSlice::new(body)];
    let mut parts = &mut parts[..];
    IoSlice::advance_slices(&mut parts, 0);
    let mut reusable = true;
    while !parts.is_empty() {
        match timeout(upstream.timeout, stream.write_vectored(parts)).await? {
            Ok(n @ 1..) => IoSlice::advance_slices(&mut parts, n),
            // 本文を読まずに 413 などを返して閉じる origin もある。応答があれば使う
            _ => {
                reusable = false;
                break;
            }
        }
    }

    let mut wire = Wire {
        stream,
        buffer: BytesMut::with_capacity(4096),
        timeout: upstream.timeout,
    };
    let reply = loop {
        let reply = Reply::parse(wire.read_head().await?)?;
        match reply.status {
            101 => return Err(Error::Protocol("unexpected protocol switch")),
            100..200 => {}
            _ => break reply,
        }
    };
    let framing = if is_head || matches!(reply.status, 204 | 304) {
        Framing::Done
    } else {
        reply.framing()?
    };
    reusable &= reply.persistent() && !matches!(framing, Framing::Close);
    let mut body = BodyStream {
        wire: Some(wire),
        framing,
        reusable,
        upstream: upstream.clone(),
        slot: Some(slot),
        decoder: None,
        pending: BytesMut::new(),
    };
    if matches!(body.framing, Framing::Done | Framing::Length(0)) {
        body.finish();
    }
    Ok((reply, body))
}

impl Upstream {
    fn hostname(&self) -> &str {
        // IPv6 は角括弧の中にもコロンがある
        match self.authority.rsplit_once(':') {
            Some((host, _)) if !self.authority.ends_with(']') => host,
            _ => &self.authority,
        }
    }

    fn take_idle(&self) -> Option<TcpStream> {
        loop {
            let (since, stream) = self.idle.lock().unwrap().pop()?;
            if since.elapsed() >= IDLE_TIMEOUT {
                self.idle.lock().unwrap().clear();
                return None;
            }
            // 何か読めるのは、閉じられたか、頼んでいないデータが届いているとき
            let peeked = socket2::SockRef::from(&stream).peek(&mut [MaybeUninit::uninit()]);
            if peeked.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock) {
                return Some(stream);
            }
        }
    }

    fn put_idle(&self, stream: TcpStream) {
        let mut idle = self.idle.lock().unwrap();
        let expired = idle.partition_point(|(since, _)| since.elapsed() >= IDLE_TIMEOUT);
        idle.drain(..expired);
        if idle.len() < MAX_IDLE {
            idle.push((Instant::now(), stream));
        }
    }
}

// --- 応答の解析 ------------------------------------------------------------

struct Reply {
    status: u16,
    http10: bool,
    fields: Vec<(Bytes, Bytes)>,
}

impl Reply {
    /// head は末尾の空行を含まない。
    fn parse(head: Bytes) -> Result<Self, Error> {
        let malformed = || Error::Protocol("malformed response head");
        let mut rest = &head[..];
        let mut next_line = || {
            let end = memchr::memmem::find(rest, b"\r\n");
            let line = &rest[..end.unwrap_or(rest.len())];
            rest = end.map_or(&[][..], |i| &rest[i + 2..]);
            line
        };
        let line = next_line();
        let (http10, code) = match line {
            [
                b'H',
                b'T',
                b'T',
                b'P',
                b'/',
                b'1',
                b'.',
                minor @ b'0'..=b'9',
                b' ',
                code @ ..,
            ] => (*minor == b'0', code),
            _ => return Err(malformed()),
        };
        let status = match code {
            [a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9']
            | [a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', b' ', ..] => [a, b, c]
                .iter()
                .fold(0, |n, d| n * 10 + u16::from(**d - b'0')),
            _ => return Err(malformed()),
        };
        let mut fields = Vec::with_capacity(16);
        loop {
            let line = next_line();
            if line.is_empty() {
                break;
            }
            let colon = memchr::memchr(b':', line).ok_or_else(malformed)?;
            let (name, value) = (&line[..colon], line[colon + 1..].trim_ascii());
            if !is_token(name) || value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                return Err(malformed());
            }
            fields.push((head.slice_ref(name), head.slice_ref(value)));
        }
        Ok(Self {
            status,
            http10,
            fields,
        })
    }

    fn all(&self, name: &str) -> impl Iterator<Item = &Bytes> {
        let matches = move |f: &&(Bytes, Bytes)| f.0.eq_ignore_ascii_case(name.as_bytes());
        self.fields.iter().filter(matches).map(|f| &f.1)
    }

    /// 同名ヘッダーを ", " で結合した値。
    fn joined(&self, name: &str) -> Vec<u8> {
        self.all(name).fold(Vec::new(), |mut joined, value| {
            if !joined.is_empty() {
                joined.extend_from_slice(b", ");
            }
            joined.extend_from_slice(value);
            joined
        })
    }

    fn persistent(&self) -> bool {
        let connection = self.joined("connection");
        let mut options = connection.split(|&b| b == b',');
        !self.http10 && !options.any(|o| o.trim_ascii().eq_ignore_ascii_case(b"close"))
    }

    fn length(&self) -> Result<Option<u64>, Error> {
        let mut values = self.all("content-length");
        let Some(first) = values.next() else {
            return Ok(None);
        };
        let valid = (1..=18).contains(&first.len()) && first.iter().all(u8::is_ascii_digit);
        if !valid || values.any(|v| v != first) {
            return Err(Error::Protocol("invalid Content-Length"));
        }
        let digits = first.iter().map(|b| u64::from(b - b'0'));
        Ok(Some(digits.fold(0, |n, d| n * 10 + d)))
    }

    fn framing(&self) -> Result<Framing, Error> {
        let encoding = self.joined("transfer-encoding");
        let length = self.length()?;
        if !encoding.is_empty() {
            // 両方ある応答は長さの解釈が割れるので使わない
            if length.is_some() || !encoding.eq_ignore_ascii_case(b"chunked") {
                return Err(Error::Protocol("unsupported framing"));
            }
            return Ok(Framing::Chunked(0));
        }
        Ok(length.map_or(Framing::Close, Framing::Length))
    }
}

struct Wire {
    stream: TcpStream,
    buffer: BytesMut,
    timeout: Duration,
}

impl Wire {
    /// 1 回だけ読む。終端なら false。
    async fn fill(&mut self, size: usize) -> Result<bool, Error> {
        self.buffer.reserve(size);
        let read = self.stream.read_buf(&mut self.buffer);
        Ok(timeout(self.timeout, read).await?? > 0)
    }

    async fn fill_or_fail(&mut self, size: usize) -> Result<(), Error> {
        match self.fill(size).await? {
            true => Ok(()),
            false => Err(Error::Protocol("closed too early")),
        }
    }

    async fn read_head(&mut self) -> Result<Bytes, Error> {
        let mut searched = 0;
        loop {
            if let Some(i) = memchr::memmem::find(&self.buffer[searched..], b"\r\n\r\n") {
                let head = self.buffer.split_to(searched + i + 4).freeze();
                return Ok(head.slice(..searched + i));
            }
            if self.buffer.len() > MAX_HEAD_SIZE {
                return Err(Error::Protocol("response head is too large"));
            }
            searched = self.buffer.len().saturating_sub(3);
            self.fill_or_fail(4096).await?;
        }
    }

    async fn read_line(&mut self) -> Result<BytesMut, Error> {
        loop {
            if let Some(i) = memchr::memmem::find(&self.buffer, b"\r\n") {
                let mut line = self.buffer.split_to(i + 2);
                line.truncate(i);
                return Ok(line);
            }
            if self.buffer.len() > MAX_LINE {
                return Err(Error::Protocol("line is too long"));
            }
            self.fill_or_fail(4096).await?;
        }
    }
}

// --- 本文 -----------------------------------------------------------------

enum Framing {
    Length(u64),
    /// 今のチャンクの残り
    Chunked(u64),
    Close,
    Done,
}

/// upstream から届く本文。読み終えると接続を返却し、途中で捨てると切断する。
pub struct BodyStream {
    wire: Option<Wire>,
    framing: Framing,
    reusable: bool,
    upstream: Arc<Upstream>,
    slot: Option<OwnedSemaphorePermit>,
    decoder: Option<Decoder>,
    /// 先読みした分
    pending: BytesMut,
}

impl BodyStream {
    fn finish(&mut self) {
        self.framing = Framing::Done;
        if let Some(wire) = self.wire.take()
            && self.reusable
            && wire.buffer.is_empty()
        {
            self.upstream.put_idle(wire.stream);
        }
        self.slot = None;
    }

    /// 届いた順の本文。終端は None。
    pub async fn next(&mut self) -> io::Result<Option<Bytes>> {
        if !self.pending.is_empty() {
            return Ok(Some(self.pending.split().freeze()));
        }
        Ok(self.next_chunk().await?)
    }

    async fn next_chunk(&mut self) -> Result<Option<Bytes>, Error> {
        let Some(mut decoder) = self.decoder.take() else {
            return self.next_raw().await;
        };
        loop {
            if let Some(chunk) = decoder.decode()? {
                self.decoder = Some(decoder);
                return Ok(Some(chunk));
            }
            if decoder.ended_with_garbage {
                self.wire = None;
                self.finish();
                return Ok(None);
            }
            match self.next_raw().await? {
                Some(data) => decoder.feed(data),
                None if decoder.is_complete() => return Ok(None),
                None => return Err(Error::Protocol("compressed data is cut off")),
            }
        }
    }

    async fn next_raw(&mut self) -> Result<Option<Bytes>, Error> {
        let Some(wire) = &mut self.wire else {
            return Ok(None);
        };
        match self.framing {
            Framing::Done | Framing::Length(0) => {
                self.finish();
                Ok(None)
            }
            Framing::Length(left) => {
                if wire.buffer.is_empty() {
                    wire.fill_or_fail(left.min(READ_SIZE as u64) as usize)
                        .await?;
                }
                let size = left.min(wire.buffer.len() as u64);
                let data = wire.buffer.split_to(size as usize).freeze();
                self.framing = Framing::Length(left - size);
                if left == size {
                    self.finish();
                }
                Ok(Some(data))
            }
            Framing::Close => {
                if wire.buffer.is_empty() && !wire.fill(READ_SIZE / 4).await? {
                    self.finish();
                    return Ok(None);
                }
                Ok(Some(wire.buffer.split().freeze()))
            }
            Framing::Chunked(mut left) => {
                if left == 0 {
                    left = chunk_size(&wire.read_line().await?)?;
                }
                if left == 0 {
                    for _ in 0..MAX_TRAILER_LINES {
                        if wire.read_line().await?.is_empty() {
                            self.finish();
                            return Ok(None);
                        }
                    }
                    return Err(Error::Protocol("too many trailers"));
                }
                if wire.buffer.is_empty() {
                    wire.fill_or_fail(left.min(READ_SIZE as u64) as usize)
                        .await?;
                }
                let size = left.min(wire.buffer.len() as u64);
                let data = wire.buffer.split_to(size as usize).freeze();
                left -= size;
                if left == 0 {
                    while wire.buffer.len() < 2 {
                        wire.fill_or_fail(4096).await?;
                    }
                    if wire.buffer.split_to(2) != b"\r\n"[..] {
                        return Err(Error::Protocol("chunk is not terminated"));
                    }
                }
                self.framing = Framing::Chunked(left);
                Ok(Some(data))
            }
        }
    }

    /// limit 以下なら本文全体を返す。超えたら None で、続きは next で読む。
    async fn buffer(&mut self, limit: usize) -> Result<Option<Bytes>, Error> {
        if let (Framing::Length(length), None, Some(wire)) =
            (&self.framing, &self.decoder, &mut self.wire)
        {
            if *length > limit as u64 {
                return Ok(None);
            }
            let length = *length as usize;
            while wire.buffer.len() < length {
                wire.fill_or_fail(length - wire.buffer.len()).await?;
            }
            let body = wire.buffer.split_to(length).freeze();
            self.finish();
            return Ok(Some(body));
        }
        while let Some(chunk) = self.next_chunk().await? {
            self.pending.extend_from_slice(&chunk);
            if self.pending.len() > limit {
                return Ok(None);
            }
        }
        Ok(Some(self.pending.split().freeze()))
    }
}

fn chunk_size(line: &[u8]) -> Result<u64, Error> {
    let digits = line.split(|&b| b == b';').next().unwrap_or_default();
    let digits = digits.trim_ascii_end();
    if !(1..=15).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(Error::Protocol("invalid chunk size"));
    }
    let digit = |b: &u8| u64::from((*b as char).to_digit(16).unwrap_or(0));
    Ok(digits.iter().fold(0, |n, b| n << 4 | digit(b)))
}

/// gzip / deflate を展開する。小さなデータが巨大に展開されても、一度に作る量は抑える。
struct Decoder {
    gzip: bool,
    /// メンバーの途中だけ Some
    inflate: Option<Decompress>,
    members: usize,
    input: Bytes,
    /// 出力の領域を使い切った。入力が無くても続きがありうる
    more: bool,
    ended_with_garbage: bool,
}

impl Decoder {
    fn new(gzip: bool) -> Self {
        Self {
            gzip,
            inflate: None,
            members: 0,
            input: Bytes::new(),
            more: false,
            ended_with_garbage: false,
        }
    }

    fn feed(&mut self, data: Bytes) {
        self.input = if self.input.is_empty() {
            data
        } else {
            [&self.input[..], &data].concat().into()
        };
    }

    fn is_complete(&self) -> bool {
        self.inflate.is_none() && self.input.is_empty()
    }

    /// 次の出力。None なら feed が要る。
    fn decode(&mut self) -> Result<Option<Bytes>, Error> {
        while self.more || !self.input.is_empty() {
            let inflate = match &mut self.inflate {
                Some(inflate) => inflate,
                None => {
                    if self.members > 0 && (!self.gzip || self.input[0] != 0x1f) {
                        // 終端より後ろの余り。gzip だけは次のメンバーが続きうる
                        self.ended_with_garbage = true;
                        return Ok(None);
                    }
                    if !self.gzip && self.input.len() < 2 {
                        return Ok(None); // 形式は先頭 2 バイトで見分ける
                    }
                    self.inflate.insert(if self.gzip {
                        Decompress::new_gzip(15)
                    } else {
                        // "deflate" は zlib 形式だが、生の deflate を返す実装もある
                        let first = u16::from_be_bytes([self.input[0], self.input[1]]);
                        Decompress::new(self.input[0] & 0x0f == 8 && first.is_multiple_of(31))
                    })
                }
            };
            let room = (self.input.len() * 4).clamp(4096, READ_SIZE);
            let mut out = Vec::with_capacity(room);
            let before = inflate.total_in();
            let status = inflate
                .decompress_vec(&self.input, &mut out, FlushDecompress::None)
                .map_err(|_| Error::Protocol("broken compressed data"))?;
            let consumed = (inflate.total_in() - before) as usize;
            self.input.advance(consumed);
            self.more = out.len() == out.capacity() && status != Status::StreamEnd;
            if status == Status::StreamEnd {
                self.inflate = None;
                self.members += 1;
            } else if consumed == 0 && out.is_empty() && !self.input.is_empty() {
                return Err(Error::Protocol("compressed data makes no progress"));
            }
            if !out.is_empty() {
                return Ok(Some(out.into()));
            }
        }
        Ok(None)
    }
}

// --- 応答の組み立て ---------------------------------------------------------

async fn build_response(
    request: &Request<'_>,
    reply: Reply,
    mut stream: BodyStream,
    encoding: Option<Encoding>,
) -> Result<Response, Error> {
    let mut status = reply.status;
    let upstream_host = stream.upstream.hostname().to_owned();
    if status >= 600 {
        return Err(Error::Protocol("status code is out of range"));
    }
    if status >= 500 {
        eprintln!("upstream {} returned {status}", stream.upstream.authority);
    }
    let content_type = reply.all("content-type").next();
    let content_type = content_type.map_or(&b"application/octet-stream"[..], |v| &v[..]);
    let kind = String::from_utf8_lossy(content_type).to_ascii_lowercase();
    let received_as = reply.joined("content-encoding").to_ascii_lowercase();
    let encoded = !matches!(&received_as[..], b"" | b"identity");
    // 復号できないものは、届いたバイト列をそのまま渡す
    let decode = encoded && status != 206 && matches!(&received_as[..], b"gzip" | b"deflate");
    let passthrough = encoded && !decode;

    let is_head = request.method == b"HEAD";
    let mut body = if is_head {
        Body::Omitted(if encoded && !passthrough {
            None
        } else {
            reply.length()?
        })
    } else if matches!(status, 204 | 304) {
        Body::Bytes(Bytes::new())
    } else {
        if decode {
            stream.decoder = Some(Decoder::new(received_as == b"gzip"));
        }
        let length = if decode { None } else { reply.length()? };
        let unbuffered = kind.starts_with("text/event-stream")
            || reply
                .joined("x-accel-buffering")
                .eq_ignore_ascii_case(b"no");
        let whole = if unbuffered {
            None
        } else {
            stream.buffer(BUFFER_LIMIT).await?
        };
        match whole {
            Some(body) => Body::Bytes(body),
            None => Body::Stream {
                stream: Box::new(stream),
                length,
            },
        }
    };

    let mut etag = reply.joined("etag");
    if (200..300).contains(&status)
        && matches!(request.method, b"GET" | b"HEAD")
        && !matches!(body, Body::Stream { .. })
        && !etag.is_empty()
    {
        let wanted = request.header("if-none-match");
        let opaque = etag.strip_prefix(b"W/").unwrap_or(&etag);
        let opaque = opaque.strip_prefix(b"\"").unwrap_or(opaque);
        let opaque = opaque.strip_suffix(b"\"").unwrap_or(opaque);
        if wanted[..] == *b"*" || any_etag_matches(&wanted, opaque, false) {
            status = 304;
            body = Body::Bytes(Bytes::new());
        }
    }

    let compressible = is_compressible(&kind) && !kind.starts_with("text/event-stream");
    let cache_control = reply.joined("cache-control").to_ascii_lowercase();
    let mut sent_as = passthrough.then_some(&received_as[..]);
    if let (Body::Bytes(plain), Some(encoding)) = (&body, encoding)
        && compressible
        && !passthrough
        && status != 206
        && plain.len() >= MIN_COMPRESS_SIZE
        && memchr::memmem::find(&cache_control, b"no-transform").is_none()
    {
        let plain = plain.clone();
        let packed = if plain.len() > COMPRESS_IN_THREAD_SIZE {
            let task =
                tokio::task::spawn_blocking(move || compress(&plain, encoding, Level::Dynamic));
            task.await.expect("compression does not panic")
        } else {
            compress(&plain, encoding, Level::Dynamic)
        };
        body = Body::Bytes(packed.into());
        sent_as = Some(encoding.name().as_bytes());
        // 送るバイト列が変わるので、強い ETag は名乗れない
        if !etag.is_empty() && !etag.starts_with(b"W/") {
            etag.splice(..0, *b"W/");
        }
    }

    // 本文の無いエラーには既定のページを付ける。validator はページのものに替える
    let bare_error =
        status >= 400 && !is_head && matches!(&body, Body::Bytes(body) if body.is_empty());
    let fields = response_fields(&reply, bare_error, &upstream_host);
    let mut response = Response {
        status,
        fields,
        body,
        permit: None,
    };
    if bare_error {
        let response = response.with("Content-Type", HTML);
        return Ok(with_error_page(
            response,
            encoding,
            &request.header("if-none-match"),
        ));
    }
    if status != 204 {
        response = response.with("Content-Type", content_type);
    }
    if let Some(sent_as) = sent_as {
        response = response.with("Content-Encoding", sent_as);
    }
    if !etag.is_empty() {
        response = response.with("ETag", etag);
    }
    let mut vary = reply.joined("vary");
    let varies = vary.trim_ascii() == b"*"
        || memchr::memmem::find(&vary.to_ascii_lowercase(), b"accept-encoding").is_some();
    if compressible && !passthrough && !varies {
        if !vary.is_empty() {
            vary.extend_from_slice(b", ");
        }
        vary.extend_from_slice(b"Accept-Encoding");
    }
    if !vary.is_empty() {
        response = response.with("Vary", vary);
    }
    Ok(response)
}

/// upstream のヘッダーのうち、そのまま渡すものと共通ヘッダー。
fn response_fields(reply: &Reply, bare_error: bool, upstream_host: &str) -> Vec<u8> {
    let mut fields = Vec::with_capacity(512);
    let connection = reply.joined("connection");
    for (name, value) in &reply.fields {
        let is = |other: &[u8]| name.eq_ignore_ascii_case(other);
        let rebuilt = is(b"content-type")
            || is(b"content-encoding")
            || is(b"content-length")
            || is(b"etag")
            || is(b"vary")
            || is(b"date")
            || is(b"server");
        if rebuilt || is_hop_by_hop(name, &connection) || bare_error && is(b"last-modified") {
            continue;
        }
        if is(b"set-cookie") {
            push(&mut fields, name, rewrite_cookie(value, upstream_host));
        } else {
            push(&mut fields, name, value);
        }
    }
    push(&mut fields, "Server", "MyHTTPServer");
    // 設定や upstream の値を優先する
    for (name, value) in [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ] {
        if reply.all(name).next().is_none() {
            push(&mut fields, name, value);
        }
    }
    fields
}

/// upstream のホスト向けの Domain と、http では使えない Secure / SameSite=None を外す。
fn rewrite_cookie(cookie: &[u8], upstream_host: &str) -> Vec<u8> {
    let mut parts = cookie.split(|&b| b == b';');
    let mut out = parts.next().unwrap_or_default().to_vec();
    for part in parts {
        let mut pair = part.splitn(2, |&b| b == b'=');
        let name = pair.next().unwrap_or_default().trim_ascii();
        let value = pair.next().map(<[u8]>::trim_ascii);
        let domain = value.map(|v| v.strip_prefix(b".").unwrap_or(v));
        if name.eq_ignore_ascii_case(b"domain") && domain == Some(upstream_host.as_bytes())
            || name.eq_ignore_ascii_case(b"secure") && value.is_none()
        {
            continue;
        }
        out.push(b';');
        if name.eq_ignore_ascii_case(b"samesite")
            && value.is_some_and(|v| v.eq_ignore_ascii_case(b"none"))
        {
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
    use std::io::Write;

    fn decode_all(mut decoder: Decoder, chunks: &[&[u8]]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        for chunk in chunks {
            decoder.feed(Bytes::copy_from_slice(chunk));
            while let Some(data) = decoder.decode()? {
                assert!(data.len() <= READ_SIZE);
                out.extend_from_slice(&data);
            }
        }
        match decoder.is_complete() || decoder.ended_with_garbage {
            true => Ok(out),
            false => Err(Error::Protocol("cut off")),
        }
    }

    #[test]
    fn decoder_handles_members_garbage_and_truncation() {
        let plain = vec![b'z'; 3_000_000];
        let level = flate2::Compression::fast();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), level);
        encoder.write_all(&plain).unwrap();
        let gzip = encoder.finish().unwrap();
        let bytewise: Vec<&[u8]> = gzip.chunks(1).collect();
        assert_eq!(decode_all(Decoder::new(true), &bytewise).unwrap(), plain);
        let twice = decode_all(Decoder::new(true), &[&gzip, &gzip]).unwrap();
        assert_eq!(twice.len(), plain.len() * 2);
        assert!(decode_all(Decoder::new(true), &[&gzip, b"junk"]).is_ok());
        assert!(decode_all(Decoder::new(true), &[&gzip[..gzip.len() - 1]]).is_err());
        assert!(decode_all(Decoder::new(true), &[b"not gzip"]).is_err());

        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), level);
        raw.write_all(b"hello").unwrap();
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), level);
        zlib.write_all(b"hello").unwrap();
        for data in [raw.finish().unwrap(), zlib.finish().unwrap()] {
            let bytewise: Vec<&[u8]> = data.chunks(1).collect();
            let decoded = decode_all(Decoder::new(false), &bytewise).unwrap();
            assert_eq!(decoded, b"hello");
        }
    }

    #[test]
    fn rejects_malformed_replies() {
        let framing = |head: &'static [u8]| Reply::parse(Bytes::from_static(head))?.framing();
        assert!(framing(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1").is_ok());
        assert!(framing(b"HTTP/1.1 200").is_ok());
        for bad in [
            &b"HTTP/2 200 OK"[..],
            b"HTTP/1.1 20 OK",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2",
            b"HTTP/1.1 200 OK\r\nContent-Length: +1",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip",
            b"HTTP/1.1 200 OK\r\nA : 1",
            b"HTTP/1.1 200 OK\r\nA: 1\r\n folded",
        ] {
            assert!(framing(bad).is_err(), "{}", bad.escape_ascii());
        }
    }
}
