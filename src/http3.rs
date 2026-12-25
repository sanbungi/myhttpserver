//! HTTP/3 (RFC 9114) の待ち受けと接続。QUIC は quinn に任せる。
//!
//! フレームは届いた分ずつ処理する。相手が名乗る長さを信じてメモリに溜めることはしない。

use std::io;
use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use ::http::HeaderMap;
use bytes::{Bytes, BytesMut};
use log::debug;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, Incoming, RecvStream, SendStream, VarInt};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use crate::config;
use crate::http::{Peer, Version};
use crate::http1::HEADER_TIMEOUT;
use crate::limits::admit;
use crate::multiplex::{
    CLOSE_TIMEOUT, CONNECTION_WINDOW, MAX_CONCURRENT_STREAMS, MAX_HEADER_LIST_SIZE, Pseudo,
    STREAM_WINDOW, Shared, Stream, build_request, serve_stream, while_receiving,
};
use crate::net::normalize;
use crate::qpack;
use crate::server::{Binding, Bindings, next_connection_id};
use crate::site::{Phase, reached};
use crate::stats::Protocol;
use crate::tls::{Certificates, server_config};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// ハンドシェイク途中の接続がこの数を超えたら、送信元を確かめる Retry を要求する
const RETRY_THRESHOLD: usize = 64;
/// さらに超えたら新規接続を無視する。送信元を偽装した Initial の洪水への備え
const MAX_PENDING_HANDSHAKES: usize = 1024;
/// 制御用と QPACK 用の 3 本のほかは、意味を持たない
const MAX_UNI_STREAMS: u32 = 16;
const SEND_WINDOW: u64 = 4 * 1024 * 1024;
const MAX_SETTINGS_SIZE: u64 = 4096;

/// RFC 9114 §8.1 のエラーコード。
#[derive(Clone, Copy)]
#[repr(u32)]
enum Code {
    NoError = 0x100,
    InternalError = 0x102,
    StreamCreation = 0x103,
    ClosedCriticalStream = 0x104,
    FrameUnexpected = 0x105,
    FrameError = 0x106,
    ExcessiveLoad = 0x107,
    MissingSettings = 0x10a,
    RequestRejected = 0x10b,
    RequestIncomplete = 0x10d,
    QpackDecompressionFailed = 0x200,
}

impl From<Code> for VarInt {
    fn from(code: Code) -> Self {
        Self::from_u32(code as u32)
    }
}

/// フレームの種類。
mod frame {
    pub const DATA: u64 = 0x00;
    pub const HEADERS: u64 = 0x01;
    pub const CANCEL_PUSH: u64 = 0x03;
    pub const SETTINGS: u64 = 0x04;
    pub const PUSH_PROMISE: u64 = 0x05;
    pub const GOAWAY: u64 = 0x07;
    pub const MAX_PUSH_ID: u64 = 0x0d;

    /// HTTP/2 にしか無く、受け取ってはならないもの。
    pub fn is_reserved(kind: u64) -> bool {
        matches!(kind, 0x02 | 0x06 | 0x08 | 0x09)
    }
}

// --- 待ち受け ----------------------------------------------------------------

/// Err は利用者に見せる理由。
pub fn configure(
    certificates: Arc<Certificates>,
    global: &config::Global,
) -> Result<quinn::ServerConfig, String> {
    // 0-RTT は再送攻撃に弱いので使わない (rustls の既定)
    let tls = server_config(certificates, true, &["h3"])?;
    let crypto = QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.max_incoming(MAX_PENDING_HANDSHAKES);
    let mut transport = quinn::TransportConfig::default();
    let idle = quinn::IdleTimeout::try_from(global.timeout_keepalive);
    transport
        .max_idle_timeout(Some(idle.unwrap_or(VarInt::MAX.into())))
        .max_concurrent_bidi_streams(MAX_CONCURRENT_STREAMS.into())
        .max_concurrent_uni_streams(MAX_UNI_STREAMS.into())
        .stream_receive_window(STREAM_WINDOW.into())
        .receive_window(CONNECTION_WINDOW.into())
        .send_window(SEND_WINDOW)
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// 待ち受けを始める。bindings が None になったらやめる。
pub fn listen(socket: UdpSocket, mut bindings: Bindings) -> io::Result<()> {
    let Some(mut binding) = bindings.borrow_and_update().clone() else {
        return Ok(());
    };
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        binding.quic.clone(),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    tokio::spawn(async move {
        let pending = Arc::new(AtomicUsize::new(0));
        loop {
            tokio::select! {
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { return };
                    accept(incoming, &binding, &pending);
                }
                _ = bindings.changed() => {
                    let next = bindings.borrow_and_update().clone();
                    endpoint.set_server_config(next.as_ref().and_then(|b| b.quic.clone()));
                    let Some(next) = next else { break };
                    binding = next;
                }
            }
        }
        // 残りの接続が閉じ、その知らせを送り終えるまで、この世代を終わらせない
        let _alive = binding.alive.clone();
        drop(binding);
        endpoint.wait_idle().await;
    });
    Ok(())
}

/// ハンドシェイクが済んでいない接続の数に入っている間だけ持つ。
struct Pending(Arc<AtomicUsize>);

impl Drop for Pending {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

fn accept(incoming: Incoming, binding: &Arc<Binding>, pending: &Arc<AtomicUsize>) {
    let count = pending.load(Relaxed);
    if count >= MAX_PENDING_HANDSHAKES {
        return incoming.ignore();
    }
    if count >= RETRY_THRESHOLD && incoming.may_retry() {
        let _ = incoming.retry();
        return;
    }
    let address = incoming.remote_address();
    let ip = normalize(address.ip());
    // 送信元が確かなら、ハンドシェイクの途中から IP ごとの上限に数える
    let admission = match incoming.remote_address_validated() {
        true => match admit(binding.hosts.default(), ip) {
            Ok(admission) => Some(admission),
            Err(_) => return incoming.refuse(),
        },
        false => None,
    };
    pending.fetch_add(1, Relaxed);
    let guard = Pending(pending.clone());
    let binding = binding.clone();
    tokio::spawn(async move {
        let Ok(connecting) = incoming.accept() else {
            return;
        };
        let Ok(Ok(connection)) = timeout(HANDSHAKE_TIMEOUT, connecting).await else {
            return;
        };
        drop(guard);
        let site = binding.hosts.default();
        let Ok(_admission) = admission.map_or_else(|| admit(site, ip), Ok) else {
            return connection.close(Code::ExcessiveLoad.into(), b"");
        };
        let _open = site.stats.connection_opened(Protocol::H3);
        let peer = Peer {
            ip,
            port: address.port(),
            https: true,
            connection: Some(next_connection_id()),
        };
        let mut phase = site.phase.clone();
        let code = tokio::select! {
            code = serve(&connection, Arc::new(Shared::new(binding.hosts.clone(), peer))) => code,
            () = reached(&mut phase, Phase::Killed) => Code::NoError,
        };
        connection.close(code.into(), b"");
    });
}

// --- 接続 ------------------------------------------------------------------

/// 接続を閉じる理由。
type Fatal = Code;

/// 接続が終わるまで処理し、閉じる理由を返す。
async fn serve(connection: &quinn::Connection, shared: Arc<Shared>) -> Code {
    let mut hello = BytesMut::new();
    put_varint(&mut hello, 0x00);
    let mut settings = BytesMut::new();
    for (id, value) in [
        (0x01, 0), // QPACK_MAX_TABLE_CAPACITY
        (0x06, MAX_HEADER_LIST_SIZE.into()),
        (0x07, 0), // QPACK_BLOCKED_STREAMS
    ] {
        put_varint(&mut settings, id);
        put_varint(&mut settings, value);
    }
    put_varint(&mut hello, frame::SETTINGS);
    put_varint(&mut hello, settings.len() as u64);
    hello.extend_from_slice(&settings);
    // 相手が単方向ストリームや窓を許さなければ、いつまでも送れない
    let greeting = async {
        let mut control = connection.open_uni().await.ok()?;
        control.write_all(&hello).await.ok()?;
        Some(control)
    };
    let Ok(Some(mut control)) = timeout(HEADER_TIMEOUT, greeting).await else {
        return Code::NoError;
    };

    let seen = Arc::new(Critical::default());
    let mut phase = shared.site.phase.clone();
    let mut unidirectional = JoinSet::new();
    // 接続が終わると、残りのストリームの処理も打ち切られる
    let mut streams: JoinSet<Result<(), Fatal>> = JoinSet::new();
    let mut next_id = 0;
    let mut closing = false;
    let mut idle = HEADER_TIMEOUT;
    let mut idle_since = Instant::now();
    loop {
        tokio::select! {
            accepted = connection.accept_bi() => {
                let (mut send, mut recv) = match accepted {
                    Ok(streams) => streams,
                    Err(e) => {
                        debug!("HTTP/3 connection from {} ended: {e}", shared.peer.ip);
                        return Code::NoError;
                    }
                };
                if closing {
                    let _ = send.reset(Code::RequestRejected.into());
                    let _ = recv.stop(Code::RequestRejected.into());
                    continue;
                }
                next_id = VarInt::from(send.id()).into_inner() + 4;
                idle = shared.site.global.timeout_keepalive;
                let serving = request(send, recv, connection.clone(), shared.clone());
                streams.spawn(Box::pin(serving));
            }
            accepted = connection.accept_uni() => {
                let Ok(recv) = accepted else { return Code::NoError };
                unidirectional.spawn(read_unidirectional(recv, seen.clone()));
            }
            Some(ended) = unidirectional.join_next() => {
                if let Ok(Err(code)) = ended {
                    return code;
                }
            }
            Some(ended) = streams.join_next() => {
                if let Ok(Err(code)) = ended {
                    return code;
                }
                idle_since = Instant::now();
            }
            () = async {
                reached(&mut phase, Phase::Draining).await;
                // 受け付けたばかりの接続では、最初のリクエストを少し待つ
                if next_id == 0 {
                    sleep(CLOSE_TIMEOUT).await;
                }
            }, if !closing => {
                closing = true;
                let mut goaway = BytesMut::new();
                let mut id = BytesMut::new();
                put_varint(&mut id, next_id);
                put_varint(&mut goaway, frame::GOAWAY);
                put_varint(&mut goaway, id.len() as u64);
                goaway.extend_from_slice(&id);
                let _ = timeout(CLOSE_TIMEOUT, control.write_all(&goaway)).await;
                (idle, idle_since) = (Duration::ZERO, Instant::now());
            }
            () = sleep_until(idle_since + idle), if streams.is_empty() => return Code::NoError,
            () = shared.excess.notified() => return Code::ExcessiveLoad,
        }
    }
}

/// 1 本ずつしか開けない単方向ストリーム。
#[derive(Default)]
struct Critical {
    control: AtomicBool,
    encoder: AtomicBool,
    decoder: AtomicBool,
}

async fn read_unidirectional(recv: RecvStream, seen: Arc<Critical>) -> Result<(), Fatal> {
    let mut reader = Reader::new(recv);
    let Ok(Some(kind)) = reader.varint().await else {
        return Ok(()); // 種類を示す前に閉じたものは無視してよい
    };
    let opened = match kind {
        0x00 => &seen.control,
        0x02 => &seen.encoder,
        0x03 => &seen.decoder,
        // クライアントは push できない
        0x01 => return Err(Code::StreamCreation),
        _ => {
            let _ = reader.recv.stop(Code::StreamCreation.into());
            return Ok(());
        }
    };
    if opened.swap(true, Relaxed) {
        return Err(Code::StreamCreation);
    }
    if kind == 0x00 {
        match read_control(&mut reader).await {
            Err(Broken::Fatal(code)) => return Err(code),
            Err(Broken::Stream(_)) => {}
            Ok(never) => match never {},
        }
    } else {
        // 動的表を使わないので、中身に意味は無い
        while let Ok(Some(_)) = reader.recv.read_chunk(usize::MAX, true).await {}
    }
    Err(Code::ClosedCriticalStream)
}

async fn read_control(reader: &mut Reader) -> Result<std::convert::Infallible, Broken> {
    let closed = Broken::Fatal(Code::ClosedCriticalStream);
    match reader.frame().await? {
        None => return Err(closed),
        Some((frame::SETTINGS, length)) if length > MAX_SETTINGS_SIZE => {
            return Err(Code::ExcessiveLoad.into());
        }
        // こちらの動作を変える設定は無い
        Some((frame::SETTINGS, length)) => reader.skip(length).await?,
        Some(_) => return Err(Code::MissingSettings.into()),
    }
    while let Some((kind, length)) = reader.frame().await? {
        match kind {
            frame::DATA | frame::HEADERS | frame::SETTINGS | frame::PUSH_PROMISE => {
                return Err(Code::FrameUnexpected.into());
            }
            frame::CANCEL_PUSH | frame::GOAWAY | frame::MAX_PUSH_ID if length > 8 => {
                return Err(Code::FrameError.into());
            }
            _ => reader.skip(length).await?,
        }
    }
    Err(closed)
}

// --- リクエスト -------------------------------------------------------------

async fn request(
    send: SendStream,
    recv: RecvStream,
    connection: quinn::Connection,
    shared: Arc<Shared>,
) -> Result<(), Fatal> {
    let peer = shared.peer;
    let mut stream = H3Stream {
        send,
        reader: Reader::new(recv),
        connection,
        data_left: 0,
        trailers: false,
        ended: false,
        finished: false,
    };
    let head = timeout(HEADER_TIMEOUT, stream.read_head()).await;
    let request = match head {
        Ok(Ok(Head::Fields(fields))) => assemble(fields, peer),
        Ok(Ok(Head::TooLarge)) => Err(431),
        Ok(Ok(Head::Missing)) => {
            stream.reset(Code::RequestIncomplete);
            return Ok(());
        }
        Ok(Err(Broken::Fatal(code))) => return Err(code),
        Ok(Err(Broken::Stream(_))) => {
            shared.count_reset();
            return Ok(());
        }
        Err(_) => Err(408),
    };
    serve_stream(shared, request, false, stream).await;
    Ok(())
}

fn assemble(fields: Vec<(Bytes, Bytes)>, peer: Peer) -> Result<crate::http::Request, u16> {
    let (mut method, mut scheme, mut authority, mut path) = (None, None, None, None);
    let mut fields = fields.into_iter().peekable();
    while let Some((name, value)) = fields.next_if(|(name, _)| name.starts_with(b":")) {
        let slot = match &name[..] {
            b":method" => &mut method,
            b":scheme" => &mut scheme,
            b":authority" => &mut authority,
            b":path" => &mut path,
            // ":protocol" (拡張 CONNECT) を含む未対応の疑似ヘッダー
            _ => return Err(501),
        };
        if slot.replace(value).is_some() {
            return Err(400);
        }
    }
    let pseudo = Pseudo {
        method: method.unwrap_or_default(),
        scheme: Some(scheme.unwrap_or_default()),
        authority,
        path: path.unwrap_or_default(),
    };
    // 通常のヘッダーの後ろにある疑似ヘッダーは、名前の検査で落ちる
    build_request(pseudo, fields, Version::Http3, peer)
}

enum Head {
    Fields(Vec<(Bytes, Bytes)>),
    TooLarge,
    /// ヘッダーを送らずに終わった
    Missing,
}

struct H3Stream {
    send: SendStream,
    reader: Reader,
    connection: quinn::Connection,
    /// 読んでいる途中の DATA フレームの残り
    data_left: u64,
    trailers: bool,
    /// リクエストを最後まで受信した
    ended: bool,
    /// 応答を最後まで渡した
    finished: bool,
}

impl H3Stream {
    async fn read_head(&mut self) -> Result<Head, Broken> {
        loop {
            match self.reader.frame().await? {
                None => return Ok(Head::Missing),
                Some((frame::HEADERS, length)) if length > MAX_HEADER_LIST_SIZE.into() => {
                    return Ok(Head::TooLarge);
                }
                Some((frame::HEADERS, length)) => {
                    let block = self.reader.exact(length as usize).await?;
                    return match qpack::decode(&block, MAX_HEADER_LIST_SIZE as usize) {
                        Ok(fields) => Ok(Head::Fields(fields)),
                        Err(qpack::Error::TooLarge) => Ok(Head::TooLarge),
                        Err(qpack::Error::Malformed) => Err(Code::QpackDecompressionFailed.into()),
                    };
                }
                Some((kind, length)) => self.skip_unknown(kind, length).await?,
            }
        }
    }

    /// リクエストのストリームに現れてよい、意味の無いフレームを読み飛ばす。
    async fn skip_unknown(&mut self, kind: u64, length: u64) -> Result<(), Broken> {
        match kind {
            frame::DATA
            | frame::HEADERS
            | frame::CANCEL_PUSH
            | frame::SETTINGS
            | frame::PUSH_PROMISE
            | frame::GOAWAY
            | frame::MAX_PUSH_ID => Err(Code::FrameUnexpected.into()),
            _ => self.reader.skip(length).await,
        }
    }

    async fn read_body(&mut self) -> Result<Option<Bytes>, Broken> {
        while self.data_left == 0 {
            match self.reader.frame().await? {
                None => {
                    self.ended = true;
                    return Ok(None);
                }
                Some((frame::DATA, length)) if !self.trailers => self.data_left = length,
                // トレーラーは使わない
                Some((frame::HEADERS, length)) if !self.trailers => {
                    self.trailers = true;
                    self.reader.skip(length).await?;
                }
                Some((kind, length)) => self.skip_unknown(kind, length).await?,
            }
        }
        let chunk = self.reader.chunk(self.data_left).await?;
        self.data_left -= chunk.len() as u64;
        Ok(Some(chunk))
    }

    fn reset(&mut self, code: Code) {
        self.finished = true;
        let _ = self.send.reset(code.into());
    }

    /// 相手が受信を続けている間は、遅くても待つ。
    async fn write(&mut self, mut data: Bytes) -> io::Result<()> {
        let accepted = AtomicU64::new(0);
        let writing = async {
            while !data.is_empty() {
                let written = self.send.write(&data).await?;
                accepted.fetch_add(written as u64, Relaxed);
                bytes::Buf::advance(&mut data, written);
            }
            Ok::<_, quinn::WriteError>(())
        };
        while_receiving(|| accepted.load(Relaxed), writing).await??;
        Ok(())
    }
}

impl Drop for H3Stream {
    fn drop(&mut self) {
        // quinn は、途中で手放した送信を正常な終わりとして扱う
        if !self.finished {
            let _ = self.send.reset(Code::InternalError.into());
        }
    }
}

impl Stream for H3Stream {
    async fn receive(&mut self) -> io::Result<Option<Bytes>> {
        match self.read_body().await {
            Ok(chunk) => Ok(chunk),
            Err(Broken::Stream(e)) => Err(e),
            Err(Broken::Fatal(code)) => {
                self.connection.close(code.into(), b"");
                Err(io::ErrorKind::InvalidData.into())
            }
        }
    }

    async fn head(&mut self, status: u16, headers: HeaderMap, end: bool) -> io::Result<()> {
        let status = status.to_string();
        let first = (&b":status"[..], status.as_bytes());
        let rest = headers.iter();
        let rest = rest.map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes()));
        let block = qpack::encode(std::iter::once(first).chain(rest));
        let mut out = BytesMut::with_capacity(block.len() + 9);
        put_varint(&mut out, frame::HEADERS);
        put_varint(&mut out, block.len() as u64);
        out.extend_from_slice(&block);
        self.write(out.freeze()).await?;
        if end {
            self.end();
        }
        Ok(())
    }

    async fn data(&mut self, data: Bytes, end: bool) -> io::Result<()> {
        if !data.is_empty() {
            let mut head = BytesMut::with_capacity(9);
            put_varint(&mut head, frame::DATA);
            put_varint(&mut head, data.len() as u64);
            self.write(head.freeze()).await?;
            self.write(data).await?;
        }
        if end {
            self.end();
        }
        Ok(())
    }

    async fn cancelled(&mut self) {
        let _ = self.send.stopped().await;
    }

    fn abort(&mut self) {
        self.reset(Code::InternalError);
    }

    async fn finish(&mut self) {
        if !self.ended {
            let _ = self.reader.recv.stop(Code::NoError.into());
        }
        // 届いたと分かる前に接続を閉じると、応答の残りが捨てられる
        let connection = self.connection.clone();
        let sent = || connection.stats().udp_tx.bytes;
        let _ = while_receiving(sent, self.send.stopped()).await;
    }
}

impl H3Stream {
    fn end(&mut self) {
        self.finished = true;
        let _ = self.send.finish();
    }
}

// --- フレームの読み書き ------------------------------------------------------

enum Broken {
    /// ストリームだけが閉じた
    Stream(io::Error),
    /// 接続を続けられない違反
    Fatal(Code),
}

impl From<Code> for Broken {
    fn from(code: Code) -> Self {
        Self::Fatal(code)
    }
}

impl From<quinn::ReadError> for Broken {
    fn from(e: quinn::ReadError) -> Self {
        Self::Stream(e.into())
    }
}

struct Reader {
    recv: RecvStream,
    buffer: Bytes,
}

impl Reader {
    fn new(recv: RecvStream) -> Self {
        Self {
            recv,
            buffer: Bytes::new(),
        }
    }

    /// 1 バイト以上を手元に置く。終端なら false。
    async fn fill(&mut self) -> Result<bool, Broken> {
        while self.buffer.is_empty() {
            match self.recv.read_chunk(usize::MAX, true).await? {
                Some(chunk) => self.buffer = chunk.bytes,
                None => return Ok(false),
            }
        }
        Ok(true)
    }

    /// limit 以下の、届いている分。フレームの途中で終わるのは違反。
    async fn chunk(&mut self, limit: u64) -> Result<Bytes, Broken> {
        if !self.fill().await? {
            return Err(Code::FrameError.into());
        }
        let size = limit.min(self.buffer.len() as u64) as usize;
        Ok(self.buffer.split_to(size))
    }

    async fn skip(&mut self, mut length: u64) -> Result<(), Broken> {
        while length > 0 {
            length -= self.chunk(length).await?.len() as u64;
        }
        Ok(())
    }

    /// length は、呼び出し側が上限を確かめたもの。
    async fn exact(&mut self, length: usize) -> Result<Bytes, Broken> {
        if self.buffer.len() >= length {
            return Ok(self.buffer.split_to(length));
        }
        let mut out = BytesMut::new();
        while out.len() < length {
            out.extend_from_slice(&self.chunk((length - out.len()) as u64).await?);
        }
        Ok(out.freeze())
    }

    /// 可変長整数 (RFC 9000 §16)。先頭で終わっていれば None。
    async fn varint(&mut self) -> Result<Option<u64>, Broken> {
        if !self.fill().await? {
            return Ok(None);
        }
        let first = self.buffer.split_to(1)[0];
        let mut value = u64::from(first & 0x3f);
        for _ in 1..1 << (first >> 6) {
            value = value << 8 | u64::from(self.chunk(1).await?[0]);
        }
        Ok(Some(value))
    }

    /// 次のフレームの (種類, 長さ)。
    async fn frame(&mut self) -> Result<Option<(u64, u64)>, Broken> {
        let Some(kind) = self.varint().await? else {
            return Ok(None);
        };
        if frame::is_reserved(kind) {
            return Err(Code::FrameUnexpected.into());
        }
        let length = self.varint().await?;
        Ok(Some((kind, length.ok_or(Code::FrameError)?)))
    }
}

fn put_varint(out: &mut BytesMut, value: u64) {
    let (size, mark) = match value {
        0..=0x3f => (1, 0),
        0x40..=0x3fff => (2, 0x40),
        0x4000..=0x3fff_ffff => (4, 0x80),
        _ => (8, 0xc0),
    };
    let start = out.len();
    out.extend_from_slice(&value.to_be_bytes()[8 - size..]);
    out[start] |= mark;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        // RFC 9000 付録 A.1
        for (value, bytes) in [
            (37, &b"\x25"[..]),
            (15293, b"\x7b\xbd"),
            (494_878_333, b"\x9d\x7f\x3e\x7d"),
            (151_288_809_941_952_652, b"\xc2\x19\x7c\x5e\xff\x14\xe8\x8c"),
        ] {
            let mut out = BytesMut::new();
            put_varint(&mut out, value);
            assert_eq!(out, bytes);
        }
    }

    #[test]
    fn pseudo_headers_come_first_and_once() {
        let peer = Peer {
            ip: [127, 0, 0, 1].into(),
            port: 1,
            https: true,
            connection: Some(1),
        };
        let build = |extra: &[(&'static str, &'static str)]| {
            let base = [
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
            ];
            let all = base.iter().chain(extra);
            let fields = all.map(|&(n, v)| (n.into(), v.into())).collect();
            assemble(fields, peer).map(|_| ())
        };
        assert_eq!(build(&[("a", "1")]), Ok(()));
        assert_eq!(build(&[(":path", "/b")]), Err(400));
        assert_eq!(build(&[("a", "1"), (":path", "/b")]), Err(400));
        assert_eq!(build(&[(":protocol", "websocket")]), Err(501));
        assert_eq!(assemble(Vec::new(), peer).map(|_| ()), Err(400));
    }
}
