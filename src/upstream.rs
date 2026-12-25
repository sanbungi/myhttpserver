//! HTTP/1.1 の upstream へ 1 往復するクライアントと、その接続プール。

use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::Poll;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use flate2::{Decompress, FlushDecompress, Status};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::balancer::Lease;
use crate::config::{HealthCheck, UpstreamTls};
use crate::gate::{SharedSlot, Slots};
use crate::http::{BoxFuture, Headers, Source, TOKEN, any_byte, parse_length};
use crate::http1::parse_chunk_size;
use crate::request::{HEAD_END, LINE_END, split_line};
use crate::ssrf::{Denied, Guard};
use crate::transport::{Alarm, Expired, Transport, within};
use crate::{cores, tls};

const MAX_IDLE: usize = 64;
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEAD_SIZE: usize = 64 * 1024;
const MAX_FIELDS: usize = 512;
const MAX_LINE: usize = 4096;
const MAX_TRAILER_LINES: usize = 64;
const READ_SIZE: usize = 256 * 1024;

pub type Stream = Box<dyn Transport>;

pub enum Destination {
    Tcp(Guard),
    Unix(String),
}

pub struct Upstream {
    destination: Destination,
    /// https の upstream なら、証明書を確かめる方法と名前
    tls: Option<(TlsConnector, ServerName<'static>)>,
    connect_timeout: Duration,
    /// 読み書きが進まないまま待つ時間
    timeout: Duration,
    /// proxy ルート全体で共有する、同時接続数の枠
    slots: Arc<Slots>,
    /// 返却した順。末尾ほど新しい
    idle: Mutex<Vec<Idle>>,
}

struct Idle {
    since: Instant,
    stream: Stream,
    alarm: Alarm,
    /// 接続したスレッド。通知はここに届く
    core: usize,
}

/// upstream とのやり取りの失敗。
#[derive(Debug)]
pub enum Error {
    /// 接続してはならない相手
    Refused(String),
    /// 名前を引けない
    Unresolved(String),
    Timeout,
    Io(io::Error),
    Protocol(&'static str),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Expired> for Error {
    fn from(_: Expired) -> Self {
        Self::Timeout
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Io(e) => e,
            Error::Timeout => io::ErrorKind::TimedOut.into(),
            Error::Protocol(message) => Self::other(message),
            Error::Refused(message) | Error::Unresolved(message) => Self::other(message),
        }
    }
}

/// 送った後に失敗したなら、同じ要求を繰り返すと 2 回実行されるおそれがある。
#[derive(Debug)]
pub struct Failure {
    pub error: Error,
    pub sent: bool,
}

static TLS: LazyLock<TlsConnector> = LazyLock::new(|| {
    let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned();
    connector_with(RootCertStore::from_iter(roots))
});

fn connector_with(roots: RootCertStore) -> TlsConnector {
    let mut config = ClientConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

/// Err は利用者に見せる理由。
pub fn connector(config: &UpstreamTls) -> Result<TlsConnector, String> {
    if !config.verify {
        let mut client = ClientConfig::builder_with_provider(tls::provider())
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(tls::Unverified))
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        return Ok(TlsConnector::from(Arc::new(client)));
    }
    let Some(path) = &config.ca else {
        return Ok(TLS.clone());
    };
    let failed = |e: &dyn std::fmt::Display| format!("cannot read CA certificates {path}: {e}");
    let certs = CertificateDer::pem_file_iter(path).map_err(|e| failed(&e))?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        let cert = cert.map_err(|e| failed(&e))?;
        roots.add(cert).map_err(|e| failed(&e))?;
    }
    if roots.is_empty() {
        return Err(failed(&"no certificate found"));
    }
    Ok(connector_with(roots))
}

impl Upstream {
    pub fn new(
        destination: Destination,
        tls: Option<(TlsConnector, ServerName<'static>)>,
        connect_timeout: Duration,
        timeout: Duration,
        slots: Arc<Slots>,
    ) -> Arc<Self> {
        Arc::new(Self {
            destination,
            tls,
            connect_timeout: connect_timeout.min(timeout),
            timeout,
            slots,
            idle: Mutex::default(),
        })
    }

    /// 使い回した接続でも、今の名前解決で許される相手かを確かめる。
    async fn resolve(&self) -> Result<Arc<[SocketAddr]>, Error> {
        match &self.destination {
            Destination::Unix(_) => Ok(Arc::default()),
            Destination::Tcp(guard) => guard.addresses().await.map_err(|e| match e {
                Denied::Refused(why) => Error::Refused(why),
                Denied::Unresolved(why) => Error::Unresolved(why),
            }),
        }
    }

    /// 1 往復する。応答のヘッダーと、まだ読んでいない本文を返す。
    ///
    /// upgrade なら 101 も受け取る。そのときの本文は `into_tunnel` で取り出す。
    pub async fn exchange(
        self: &Arc<Self>,
        head: &[u8],
        body: &[u8],
        method: &[u8],
        upgrade: bool,
    ) -> Result<(Reply, BodyStream), Failure> {
        let unsent = |error| Failure { error, sent: false };
        let sent = |error| Failure { error, sent: true };
        let addresses = self.resolve().await.map_err(unsent)?;
        let slot = within(self.timeout, self.slots.acquire())
            .await
            .map_err(|e| unsent(e.into()))?;
        let is_head = method == b"HEAD";
        if let Some(idle) = self.take_idle() {
            let mut wire = Wire::new(idle.stream, idle.alarm, idle.core, self.timeout);
            match wire.round_trip(head, body, upgrade).await {
                Ok(reply) => return self.receive(wire, reply, is_head, slot).map_err(sent),
                // 使い回した接続は、送るのと入れ違いに閉じられることがある。
                // 繰り返しても害のない要求だけを、新しい接続でやり直す
                Err(Error::Io(_)) if !wire.received && matches!(method, b"GET" | b"HEAD") => {}
                Err(e) => return Err(sent(e)),
            }
        }
        let stream = self.connect(&addresses).await.map_err(unsent)?;
        let mut wire = Wire::new(stream, Alarm::new(), cores::current(), self.timeout);
        let reply = wire.round_trip(head, body, upgrade).await.map_err(sent)?;
        self.receive(wire, reply, is_head, slot).map_err(sent)
    }

    async fn connect(&self, addresses: &[SocketAddr]) -> Result<Stream, Error> {
        let connecting = async {
            match &self.destination {
                Destination::Tcp(_) => {
                    let tcp = TcpStream::connect(addresses).await?;
                    tcp.set_nodelay(true)?;
                    self.secure(tcp).await
                }
                Destination::Unix(path) => self.secure(UnixStream::connect(path).await?).await,
            }
        };
        Ok(within(self.connect_timeout, connecting).await??)
    }

    async fn secure<S: Transport + 'static>(&self, stream: S) -> io::Result<Stream> {
        Ok(match &self.tls {
            Some((tls, name)) => Box::new(tls.connect(name.clone(), stream).await?),
            None => Box::new(stream),
        })
    }

    /// 新しい接続で、使える状態かを確かめる。
    pub async fn probe(&self, check: &HealthCheck) -> bool {
        let probing = async {
            let addresses = self.resolve().await?;
            let stream = self.connect(&addresses).await?;
            let Some(path) = &check.path else {
                return Ok(true);
            };
            let host = check.host.as_deref().unwrap_or("localhost");
            let head = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: myhttpserver-health-check\r\n\
                 Connection: close\r\n\r\n"
            );
            let mut wire = Wire::new(stream, Alarm::new(), cores::current(), check.timeout);
            let reply = wire.round_trip(head.as_bytes(), b"", false).await?;
            let mut wanted = check.statuses.iter();
            Ok::<_, Error>(wanted.any(|&(from, to)| (from..=to).contains(&reply.status)))
        };
        matches!(within(check.timeout, probing).await, Ok(Ok(true)))
    }

    fn receive(
        self: &Arc<Self>,
        wire: Wire,
        reply: Reply,
        is_head: bool,
        slot: SharedSlot,
    ) -> Result<(Reply, BodyStream), Error> {
        let framing = if reply.status == 101 {
            Framing::Close
        } else if is_head || matches!(reply.status, 204 | 304) {
            Framing::Done
        } else {
            reply.framing()?
        };
        let reusable = wire.sent && reply.persistent() && !matches!(framing, Framing::Close);
        let mut body = BodyStream {
            wire: Some(wire),
            framing,
            reusable,
            upstream: self.clone(),
            slot: Some(slot),
            lease: None,
            decoder: None,
            pending: BytesMut::new(),
        };
        if matches!(body.framing, Framing::Done | Framing::Length(0)) {
            body.finish();
        }
        Ok((reply, body))
    }

    /// ほかのスレッドの接続も使えるが、通知のたびにスレッドをまたぐので遅い。
    /// 自分のものが無ければ、待機が上限に達するまでは新しく接続する。
    fn take_idle(&self) -> Option<Idle> {
        let core = cores::current();
        loop {
            let found = {
                let mut idle = self.idle.lock().unwrap();
                let own = idle.iter().rposition(|idle| idle.core == core);
                let index =
                    own.or_else(|| idle.len().checked_sub(1).filter(|_| idle.len() >= MAX_IDLE))?;
                idle.remove(index)
            };
            if found.since.elapsed() >= IDLE_TIMEOUT {
                continue;
            }
            // 何か読めるのは、閉じられたか、頼んでいないデータが届いているとき
            let socket = found.stream.socket();
            let socket = socket2::SockRef::from(&socket);
            let peeked = socket.peek(&mut [MaybeUninit::uninit()]);
            if peeked.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock) {
                return Some(found);
            }
        }
    }

    fn put_idle(&self, wire: Wire) {
        let now = Instant::now();
        let mut idle = self.idle.lock().unwrap();
        let expired = idle.partition_point(|idle| now - idle.since >= IDLE_TIMEOUT);
        idle.drain(..expired);
        if idle.len() < MAX_IDLE {
            idle.push(Idle {
                since: now,
                stream: wire.stream,
                alarm: wire.alarm,
                core: wire.core,
            });
        }
    }
}

// --- 応答の解析 ------------------------------------------------------------

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    http10: bool,
    pub headers: Headers,
}

impl Reply {
    /// head は末尾の空行を含まない。
    fn parse(head: Bytes) -> Result<Self, Error> {
        let malformed = || Error::Protocol("malformed response head");
        let (line, mut rest) = split_line(&head).ok_or_else(malformed)?;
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
        let mut headers = Headers::with_capacity(16);
        while let Some(text) = rest {
            let line;
            (line, rest) = split_line(text).ok_or_else(malformed)?;
            let end = line.iter().position(|&b| !TOKEN[usize::from(b)]);
            let colon = end.ok_or_else(malformed)?;
            let (name, value) = (&line[..colon], line[colon + 1..].trim_ascii());
            // 行の中に CR は残っていない
            if line[colon] != b':'
                || colon == 0
                || any_byte(value, |b| (b == b'\n') | (b == 0))
                || headers.len() == MAX_FIELDS
            {
                return Err(malformed());
            }
            headers.push_clean(head.slice_ref(name), head.slice_ref(value));
        }
        if headers.has_too_many_options() {
            return Err(malformed());
        }
        Ok(Self {
            status,
            http10,
            headers,
        })
    }

    fn persistent(&self) -> bool {
        !self.http10 && !self.headers.lists("connection", "close")
    }

    /// Content-Length。食い違う値が並ぶ応答は使わない。
    pub fn length(&self) -> Result<Option<u64>, Error> {
        let mut values = self.headers.all("content-length");
        let Some(first) = values.next() else {
            return Ok(None);
        };
        match parse_length(first) {
            Some(length) if values.all(|v| v == first) => Ok(Some(length)),
            _ => Err(Error::Protocol("invalid Content-Length")),
        }
    }

    fn framing(&self) -> Result<Framing, Error> {
        let encoding = self.headers.joined("transfer-encoding");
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
    stream: Stream,
    /// 接続とともに使い回す
    alarm: Alarm,
    /// 接続したスレッド
    core: usize,
    buffer: BytesMut,
    timeout: Duration,
    /// リクエストを最後まで送れた
    sent: bool,
    /// 応答を 1 バイトでも受け取った
    received: bool,
}

impl Wire {
    fn new(stream: Stream, alarm: Alarm, core: usize, timeout: Duration) -> Self {
        Self {
            stream,
            alarm,
            core,
            buffer: BytesMut::with_capacity(4096),
            timeout,
            sent: false,
            received: false,
        }
    }

    async fn round_trip(
        &mut self,
        head: &[u8],
        body: &[u8],
        upgrade: bool,
    ) -> Result<Reply, Error> {
        // 本文を読まずに 413 などを返して閉じる origin もある。応答があれば使う
        let sent = self.send(head, body).await;
        self.sent = sent.is_ok();
        if let Err(Error::Timeout) = sent {
            return Err(Error::Timeout);
        }
        // 1xx や細切れのヘッダーを送り続けられても、全体の期限で打ち切る
        let deadline = Instant::now() + self.timeout;
        loop {
            let reply = match self.read_head(deadline).await {
                Ok(head) => Reply::parse(head)?,
                Err(Error::Timeout) => return Err(Error::Timeout),
                Err(e) => return Err(sent.err().unwrap_or(e)),
            };
            match reply.status {
                101 if upgrade => return Ok(reply),
                101 => return Err(Error::Protocol("unexpected protocol switch")),
                100..200 => {}
                _ => return Ok(reply),
            }
        }
    }

    async fn send(&mut self, head: &[u8], body: &[u8]) -> Result<(), Error> {
        let mut parts = [IoSlice::new(head), IoSlice::new(body)];
        let mut parts = &mut parts[..];
        IoSlice::advance_slices(&mut parts, 0);
        while !parts.is_empty() {
            match within(self.timeout, self.stream.write_vectored(parts)).await?? {
                0 => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                n => IoSlice::advance_slices(&mut parts, n),
            }
        }
        Ok(within(self.timeout, self.stream.flush()).await??)
    }

    /// 1 回だけ読む。終端なら false。
    async fn fill(&mut self, size: usize) -> Result<bool, Error> {
        self.fill_until(size, Instant::now() + self.timeout).await
    }

    async fn fill_until(&mut self, size: usize, deadline: Instant) -> Result<bool, Error> {
        self.buffer.reserve(size);
        let mut read = pin!(self.stream.read_buf(&mut self.buffer));
        let read = poll_fn(|cx| {
            if let Poll::Ready(read) = read.as_mut().poll(cx) {
                return Poll::Ready(read.map_err(Error::Io));
            }
            let expired = self.alarm.poll(cx, deadline);
            expired.map(|()| Err(Error::Timeout))
        });
        let count = read.await?;
        self.received |= count > 0;
        Ok(count > 0)
    }

    async fn fill_or_fail(&mut self, size: usize) -> Result<(), Error> {
        self.fill_or_fail_until(size, Instant::now() + self.timeout)
            .await
    }

    async fn fill_or_fail_until(&mut self, size: usize, deadline: Instant) -> Result<(), Error> {
        match self.fill_until(size, deadline).await? {
            true => Ok(()),
            false => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
        }
    }

    async fn read_head(&mut self, deadline: Instant) -> Result<Bytes, Error> {
        let mut searched = 0;
        loop {
            if let Some(i) = HEAD_END.find(&self.buffer[searched..]) {
                let head = self.buffer.split_to(searched + i + 4).freeze();
                return Ok(head.slice(..searched + i));
            }
            if self.buffer.len() > MAX_HEAD_SIZE {
                return Err(Error::Protocol("response head is too large"));
            }
            searched = self.buffer.len().saturating_sub(3);
            self.fill_or_fail_until(4096, deadline).await?;
        }
    }

    async fn read_line(&mut self) -> Result<BytesMut, Error> {
        loop {
            if let Some(i) = LINE_END.find(&self.buffer) {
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
    slot: Option<SharedSlot>,
    lease: Option<Lease>,
    decoder: Option<Decoder>,
    /// 先読みした分
    pending: BytesMut,
}

/// 101 の後の、中身を解釈しない接続。
pub struct Tunnel {
    pub stream: Stream,
    /// 応答のヘッダーに続けて届いていたデータ
    pub early: Bytes,
    pub idle_timeout: Duration,
    _lease: Option<Lease>,
}

impl BodyStream {
    /// 101 を受け取った接続を取り出す。長く続くので、接続数の枠は返す。
    pub fn into_tunnel(mut self, idle_timeout: Duration) -> Option<Tunnel> {
        let wire = self.wire.take()?;
        Some(Tunnel {
            stream: wire.stream,
            early: wire.buffer.freeze(),
            idle_timeout,
            _lease: self.lease.take(),
        })
    }

    /// 読み終えるまで、選んだ upstream を処理中として数える。
    pub fn hold(&mut self, lease: Option<Lease>) {
        if self.slot.is_some() {
            self.lease = lease;
        }
    }

    fn finish(&mut self) {
        self.framing = Framing::Done;
        // 余りを残した接続を使い回すと、次の利用者への応答として読んでしまう
        if let Some(mut wire) = self.wire.take()
            && self.reusable
            && wire.buffer.is_empty()
            && !wire.stream.has_leftover()
        {
            self.upstream.put_idle(wire);
        }
        self.slot = None;
        self.lease = None;
    }

    /// 以降の本文を展開する。
    pub fn decode(&mut self, gzip: bool) {
        self.decoder = Some(Decoder::new(gzip));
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
                    let line = wire.read_line().await?;
                    left = parse_chunk_size(&line)
                        .filter(|&size| size <= i64::MAX as u64)
                        .ok_or(Error::Protocol("invalid chunk size"))?;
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
    pub async fn buffer(&mut self, limit: usize) -> Result<Option<Bytes>, Error> {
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

impl Source for BodyStream {
    fn next(&mut self) -> BoxFuture<'_, io::Result<Option<Bytes>>> {
        Box::pin(async {
            if !self.pending.is_empty() {
                return Ok(Some(self.pending.split().freeze()));
            }
            Ok(self.next_chunk().await?)
        })
    }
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
