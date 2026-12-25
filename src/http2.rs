//! HTTP/2 (RFC 9113) の 1 接続。フレーミングと HPACK は h2 クレートに任せる。

use std::future::poll_fn;
use std::io;
use std::os::fd::AsRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ::http::HeaderMap;
use bytes::{Buf, Bytes, BytesMut};
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::http::{BoxFuture, Peer, Request, Version};
use crate::http1::HEADER_TIMEOUT;
use crate::multiplex::{
    CLOSE_TIMEOUT, CONNECTION_WINDOW, MAX_CONCURRENT_STREAMS, MAX_HEADER_LIST_SIZE, Pseudo,
    STREAM_WINDOW, Shared, Stream, build_request, serve_stream, while_receiving,
};
use crate::site::{Hosts, Phase, Reach};
use crate::stats::Protocol;
use crate::transport::{Alarm, MIN_PROGRESS, Transport, WRITE_TIMEOUT, batched, unsent, within};

/// 1 ストリームが h2 の中に溜める量
const SEND_BUFFER: usize = 64 * 1024;
/// 受信の窓を開けないストリームを、ほかのストリームが進んでいても諦めるまでの時間
const MAX_WINDOW_WAIT: Duration = Duration::from_secs(120);

/// 接続が終わるまで処理する。
pub async fn serve<S: Transport>(stream: S, peer: Peer, hosts: Arc<Hosts>) -> io::Result<()> {
    let site = hosts.default().clone();
    let _open = site.stats.connection_opened(Protocol::H2);
    let delivered = Delivered::default();
    // stream は connection が持つので、この関数の中では閉じない
    let socket = stream.socket().as_raw_fd();
    let (stream, batch) = batched(stream);
    let handshake = h2::server::Builder::new()
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .max_send_buffer_size(SEND_BUFFER)
        .handshake::<_, Tracked>(stream);
    let mut connection = timeout(HEADER_TIMEOUT, handshake)
        .await?
        .map_err(io::Error::other)?;
    batch.begin();

    let shared = Arc::new(Shared::new(hosts, peer));
    let mut draining = Reach::new(&site.phase, Phase::Draining);
    let mut excess = pin!(shared.excess.notified());
    let mut alarm = Alarm::new();
    // 接続が終わると、残りのストリームの処理も打ち切られる
    let mut streams = JoinSet::new();
    let mut closing = false;
    let mut idle = HEADER_TIMEOUT;
    let mut idle_since = Instant::now();
    // 相手が受け取った量と、それを見た時刻
    let received = || delivered.get() as i64 - (batch.left() + unsent(&socket)) as i64;
    let mut mark = (Instant::now(), 0);
    // 受け付けて、まだ始めていないストリーム
    let mut fresh: Vec<BoxFuture<'static, ()>> = Vec::new();
    loop {
        // 待つための登録は、くり返しの間で使い回す
        let event = poll_fn(|cx| {
            if excess.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Event::Excess);
            }
            if !closing && draining.poll(cx).is_ready() {
                return Poll::Ready(Event::Draining);
            }
            let mut finished = false;
            while let Poll::Ready(Some(_)) = streams.poll_join_next(cx) {
                finished = true;
            }
            if finished {
                idle_since = Instant::now();
                mark = (idle_since, received());
            }
            loop {
                if let Poll::Ready(accepted) = connection.poll_accept(cx) {
                    return Poll::Ready(Event::Accepted(accepted));
                }
                // 届いている分をすべて受け付けてから始めると、応答がまとまる
                if fresh.is_empty() {
                    break;
                }
                for stream in fresh.drain(..) {
                    if let Some(stream) = start(stream) {
                        streams.spawn(stream);
                    }
                }
                idle_since = Instant::now();
                mark = (idle_since, received());
            }
            // 送れない間も、受信とストリームの処理は続ける
            if let Poll::Ready(Err(e)) = batch.flush(cx) {
                return Poll::Ready(Event::Broken(e));
            }
            if streams.is_empty() && alarm.poll(cx, idle_since + idle).is_ready() {
                return Poll::Ready(Event::Idle);
            }
            Poll::Pending
        });
        match event.await {
            Event::Accepted(accepted) => {
                let Some(accepted) = accepted else {
                    return Ok(());
                };
                let (request, respond) = accepted.map_err(io::Error::other)?;
                if !closing {
                    idle = site.global.timeout_keepalive;
                }
                let (parts, body) = request.into_parts();
                let ended = body.is_end_stream();
                let request = build(parts, peer);
                let stream = H2Stream {
                    respond,
                    send: None,
                    body: Some(body),
                    delivered: delivered.clone(),
                    queued: 0,
                    own: Arc::default(),
                };
                // 箱に入れないと、起動するまでに数 KB の状態を何度も複製する
                fresh.push(Box::pin(serve_stream(
                    shared.clone(),
                    request,
                    ended,
                    stream,
                )));
            }
            Event::Broken(e) => return Err(e),
            Event::Draining => {
                closing = true;
                connection.graceful_shutdown();
                (idle, idle_since) = (CLOSE_TIMEOUT, Instant::now());
            }
            // PING で延命するだけの接続も、最後の応答からの経過時間で閉じる
            Event::Idle => {
                // 処理は終わっていても、遅い相手はまだ応答を受け取っている
                if delivered.has_queued() || batch.left() + unsent(&socket) > 0 {
                    if mark.0.elapsed() >= WRITE_TIMEOUT {
                        let now = received();
                        if now - mark.1 < MIN_PROGRESS as i64 {
                            return Ok(());
                        }
                        mark = (Instant::now(), now);
                    }
                    idle_since = Instant::now();
                    continue;
                }
                if closing {
                    return Ok(());
                }
                closing = true;
                connection.graceful_shutdown();
                (idle, idle_since) = (CLOSE_TIMEOUT, Instant::now());
            }
            Event::Excess => {
                connection.abrupt_shutdown(Reason::ENHANCE_YOUR_CALM);
                let closed = poll_fn(|cx| {
                    let closed = connection.poll_closed(cx);
                    let _ = batch.flush(cx); // 失敗は poll_closed にも伝わる
                    closed
                });
                let _ = timeout(CLOSE_TIMEOUT, closed).await;
                return Ok(());
            }
        }
    }
}

type Accepted = Result<(::http::Request<RecvStream>, SendResponse<Tracked>), h2::Error>;

/// 接続で次に起きたこと。
#[allow(clippy::large_enum_variant)] // ほとんどが Accepted
enum Event {
    Accepted(Option<Accepted>),
    Draining,
    Idle,
    /// 取り消しが多すぎる
    Excess,
    /// 送信に失敗した
    Broken(io::Error),
}

/// 待たずに終わる応答は、タスクを作らずにここで済ませる。終わらなければ返す。
fn start(mut stream: BoxFuture<'static, ()>) -> Option<BoxFuture<'static, ()>> {
    // 終わらなければタスクが最初から poll し直すので、ここでの通知は要らない
    let mut cx = Context::from_waker(Waker::noop());
    // タスクと同じく、panic をこのストリームだけに留める
    let polled = catch_unwind(AssertUnwindSafe(|| stream.as_mut().poll(&mut cx)));
    match polled {
        Ok(Poll::Pending) => Some(stream),
        Ok(Poll::Ready(())) | Err(_) => None,
    }
}

fn build(parts: ::http::request::Parts, peer: Peer) -> Result<Request, u16> {
    let uri = parts.uri;
    let copy = |text: &str| Bytes::copy_from_slice(text.as_bytes());
    let pseudo = Pseudo {
        method: copy(parts.method.as_str()),
        scheme: uri.scheme_str().map(copy),
        authority: uri.authority().map(|a| copy(a.as_str())),
        path: uri
            .path_and_query()
            .map(|p| copy(p.as_str()))
            .unwrap_or_default(),
    };
    // 1 つずつ確保せず、1 つの領域に詰める
    let lengths = parts.headers.iter();
    let lengths = lengths.map(|(name, value)| name.as_str().len() + value.len());
    let mut buffer = BytesMut::with_capacity(lengths.sum());
    let mut pack = |text: &[u8]| {
        buffer.extend_from_slice(text);
        buffer.split().freeze()
    };
    let fields = parts.headers.iter();
    let fields =
        fields.map(|(name, value)| (pack(name.as_str().as_bytes()), pack(value.as_bytes())));
    build_request(pseudo, fields, Version::Http2, peer)
}

struct H2Stream {
    respond: SendResponse<Tracked>,
    /// 応答のヘッダーを送った後のもの
    send: Option<SendStream<Tracked>>,
    body: Option<RecvStream>,
    delivered: Delivered,
    /// h2 に渡した量と、そのうち送られた量
    queued: u64,
    own: Arc<AtomicU64>,
}

impl Stream for H2Stream {
    async fn receive(&mut self) -> io::Result<Option<Bytes>> {
        let Some(body) = &mut self.body else {
            return Ok(None);
        };
        let Some(chunk) = body.data().await else {
            return Ok(None);
        };
        let chunk = chunk.map_err(io::Error::other)?;
        let _ = body.flow_control().release_capacity(chunk.len());
        Ok(Some(chunk))
    }

    async fn head(&mut self, status: u16, headers: HeaderMap, end: bool) -> io::Result<()> {
        let mut response = ::http::Response::new(());
        *response.status_mut() = ::http::StatusCode::from_u16(status).map_err(io::Error::other)?;
        *response.headers_mut() = headers;
        let sent = self.respond.send_response(response, end);
        self.send = Some(sent.map_err(io::Error::other)?);
        Ok(())
    }

    async fn data(&mut self, mut data: Bytes, end: bool) -> io::Result<()> {
        let send = self.send.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        let tracked = |data| Tracked {
            data,
            connection: self.delivered.clone(),
            own: self.own.clone(),
        };
        while !data.is_empty() {
            send.reserve_capacity(data.len());
            let capacity = async {
                let mut capacity = std::pin::pin!(poll_fn(|cx| send.poll_capacity(cx)));
                loop {
                    if let Ok(capacity) = within(MAX_WINDOW_WAIT, &mut capacity).await {
                        return Ok(capacity);
                    }
                    // 渡した分はすべて送れたのに進めないのは、相手がこのストリームの窓を開けないとき
                    if self.own.load(Relaxed) >= self.queued {
                        return Err(io::Error::from(io::ErrorKind::TimedOut));
                    }
                }
            };
            let capacity = while_receiving(|| self.delivered.get(), capacity).await??;
            let capacity = capacity
                .ok_or(io::ErrorKind::ConnectionReset)?
                .map_err(io::Error::other)?;
            let chunk = data.split_to(capacity.min(data.len()));
            let last = end && data.is_empty();
            self.queued += chunk.len() as u64;
            send.send_data(tracked(chunk), last)
                .map_err(io::Error::other)?;
            if last {
                return Ok(());
            }
        }
        if end {
            send.send_data(tracked(Bytes::new()), true)
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    async fn cancelled(&mut self) {
        let _ = match &mut self.send {
            Some(send) => poll_fn(|cx| send.poll_reset(cx)).await,
            None => poll_fn(|cx| self.respond.poll_reset(cx)).await,
        };
    }

    fn abort(&mut self) {
        match &mut self.send {
            Some(send) => send.send_reset(Reason::INTERNAL_ERROR),
            None => self.respond.send_reset(Reason::INTERNAL_ERROR),
        }
    }

    async fn finish(&mut self) {
        // 受信の途中で手放すと、h2 が NO_ERROR の RST_STREAM を送る
        self.body = None;
    }
}

/// 1 接続で送ったボディの量。未送信のデータと処理中のストリームが複製を持つ。
#[derive(Clone, Default)]
struct Delivered(Arc<AtomicU64>);

impl Delivered {
    fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }

    /// 処理中のストリームが無いときに、h2 の中で送信を待つデータがあるか。
    fn has_queued(&self) -> bool {
        Arc::strong_count(&self.0) > 1
    }
}

/// h2 に渡すデータ。実際に送られた量を数える。
struct Tracked {
    data: Bytes,
    connection: Delivered,
    own: Arc<AtomicU64>,
}

impl Buf for Tracked {
    fn remaining(&self) -> usize {
        self.data.len()
    }

    fn chunk(&self) -> &[u8] {
        &self.data
    }

    fn advance(&mut self, count: usize) {
        self.data.advance(count);
        self.connection.0.fetch_add(count as u64, Relaxed);
        self.own.fetch_add(count as u64, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unfinished_streams_need_a_task() {
        assert!(start(Box::pin(async {})).is_none());
        assert!(start(Box::pin(std::future::pending())).is_some());
        // 1 つの失敗を、接続のほかのストリームに広げない
        assert!(start(Box::pin(async { panic!("expected by the test") })).is_none());
    }
}
