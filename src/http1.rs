//! HTTP/1.x の 1 接続。

use std::future::poll_fn;
use std::io::{self, IoSlice, Write};
use std::os::unix::fs::FileExt;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use log::{info, warn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

use crate::http::{
    Body, Peer, Request, Response, Source, Version, parse_length, push_number, reason, with_date,
};
use crate::pipeline::{self, Receipt};
use crate::request::{self, HEAD_END, LINE_END};
use crate::site::{Hosts, Phase, Reach, Site};
use crate::stats::Protocol;
use crate::transport::{
    Alarm, Expired, Transport, WRITE_TIMEOUT, Watched, send_disk_file, send_file, within, write_all,
};
use crate::upstream::Tunnel;

const MAX_HEADER_SIZE: usize = 64 * 1024;
/// 1 回の読み取りで受け取れる量
const READ_SIZE: usize = 4096;
const MAX_CHUNK_LINE: usize = 64;
const MAX_TRAILER_LINES: usize = 64;
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// 受け付けたばかりの接続は、停止や reload が始まっても最初の要求をこの間だけ待つ
const FIRST_REQUEST_GRACE: Duration = Duration::from_secs(1);
/// 使い回している接続でも、閉じるのと次のリクエストが入れ違うと、クライアントには失敗に見える。
/// 少し待って、届いたら Connection: close を付けて答える
const NEXT_REQUEST_GRACE: Duration = Duration::from_millis(100);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// 配信が止まっている間に、クライアントの切断を確かめる間隔
const DISCONNECT_CHECK: Duration = Duration::from_secs(1);
/// 応答せずに接続を閉じる、nginx と同じ印
pub const NO_RESPONSE: u16 = 444;
pub const FILE_CHUNK: u64 = 256 * 1024;

/// ボディを待つ時間。遅い回線の大きなアップロードを切らないよう、上限サイズに応じて延ばす。
pub fn body_timeout(max_body_size: u64) -> Duration {
    BODY_TIMEOUT + Duration::from_secs_f64(max_body_size as f64 / (1024.0 * 1024.0))
}

struct Connection<S> {
    hosts: Arc<Hosts>,
    /// hosts の既定の server
    site: Arc<Site>,
    stream: S,
    peer: Peer,
    buffer: BytesMut,
    draining: Reach,
    alarm: Alarm,
    /// 前の応答を送り終えた時刻
    idle_since: Instant,
}

enum Head {
    Complete(Bytes),
    Closed,
    Invalid(u16),
}

/// 読み取りの失敗。Status は応答してから切断する。
enum BodyError {
    Status(u16),
    Closed,
}

impl From<io::Error> for BodyError {
    fn from(_: io::Error) -> Self {
        Self::Closed
    }
}

/// 接続が終わるまで処理する。エラーは相手の切断か、応答を途中で打ち切ったことを示す。
pub async fn serve<S: Transport>(stream: S, peer: Peer, hosts: Arc<Hosts>) -> io::Result<()> {
    let site = hosts.default().clone();
    let _open = site.stats.connection_opened(Protocol::Http11);
    let connection = Connection {
        draining: Reach::new(&site.phase, Phase::Draining),
        alarm: Alarm::new(),
        idle_since: Instant::now(),
        site,
        hosts,
        stream,
        peer,
        buffer: BytesMut::with_capacity(READ_SIZE),
    };
    connection.run().await
}

/// 応答を待つクライアントがいなくなるまで待つ。先に届いた次のリクエストは buffer に置く。
async fn client_gone<S: Transport>(stream: &mut S, buffer: &mut BytesMut) {
    while buffer.len() < MAX_HEADER_SIZE {
        match stream.read_buf(buffer).await {
            Ok(1..) => {}
            // 送信側だけを閉じて待つクライアントもいるので、少し様子を見る
            Ok(0) => return sleep(DISCONNECT_CHECK).await,
            Err(_) => return,
        }
    }
    std::future::pending().await
}

impl<S: Transport> Connection<S> {
    async fn run(mut self) -> io::Result<()> {
        let mut idle = HEADER_TIMEOUT;
        let mut grace = FIRST_REQUEST_GRACE;
        let hosts = self.hosts.clone();
        loop {
            let head = match self.read_head(idle, grace).await? {
                Head::Complete(head) => head,
                Head::Closed => return self.close().await,
                Head::Invalid(status) => return self.refuse(status, None, Instant::now()).await,
            };
            let started = Instant::now();
            idle = self.site.global.timeout_keepalive;
            grace = NEXT_REQUEST_GRACE;
            let head = head.slice(..head.len() - 4);
            let Some(mut request) = request::parse(&head, self.peer) else {
                return self.refuse(400, None, started).await;
            };
            let limit = body_timeout(self.site.global.max_body_size);
            let body = match within(limit, self.read_body(&request)).await {
                Ok(result) => result,
                Err(Expired) => Err(BodyError::Status(408)),
            };
            match body {
                Ok(body) => request.body = body,
                Err(BodyError::Closed) => return Ok(()),
                Err(BodyError::Status(status)) => {
                    return self.refuse(status, Some(&request), started).await;
                }
            }

            let mut close = request.version == Version::Http10;
            // デコード済みのもの
            for name in ["transfer-encoding", "trailer", "expect"] {
                request.headers.remove(name);
            }
            // RFC 9110 §7.6.1: 列挙されたヘッダーはこの接続限り。
            // キャッシュのキーと upstream に送る内容がずれないよう、最初に取り除く
            if request.headers.has_too_many_options() {
                return self.refuse(400, Some(&request), started).await;
            }
            let protocol = request.header("upgrade");
            // h2c などを中継すると、アクセス制御の届かないリクエストを通してしまう
            if request.version == Version::Http11
                && request.body.is_empty()
                && protocol.eq_ignore_ascii_case(b"websocket")
                && request.headers.lists("connection", "upgrade")
            {
                request.upgrade = Some(Bytes::copy_from_slice(&protocol));
            }
            let mut listed = Vec::new();
            for value in request.headers.all("connection") {
                for option in value.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
                    if option.eq_ignore_ascii_case(b"close") {
                        close = true;
                    } else if !option.is_empty() && !option.eq_ignore_ascii_case(b"keep-alive") {
                        listed.push(value.slice_ref(option));
                    }
                }
            }
            for name in listed {
                request
                    .headers
                    .retain(|n, _| !n.eq_ignore_ascii_case(&name));
            }

            let site = hosts.site(&request);
            let response = tokio::select! {
                // すぐ作れる応答では、切断の確認もしない
                biased;
                response = pipeline::process(&request, site) => response,
                () = client_gone(&mut self.stream, &mut self.buffer) => return Ok(()),
            };
            if response.status == NO_RESPONSE && !response.relayed {
                return self.close().await;
            }
            close |= site.is_stopping();
            if self
                .send(site, Some(&request), response, close, started)
                .await?
            {
                return self.close().await;
            }
        }
    }

    /// TLS の close_notify も、受信しない相手には書き終わらないことがある。
    async fn close(&mut self) -> io::Result<()> {
        timeout(WRITE_TIMEOUT, self.stream.shutdown()).await?
    }

    /// `idle`: 次の要求を待つ時間。`grace`: 停止や reload が始まってから待つ時間。
    async fn read_head(&mut self, idle: Duration, grace: Duration) -> io::Result<Head> {
        // RFC 9112 §2.2: リクエスト行の前の空行は読み飛ばす
        let mut skipped = 0;
        loop {
            while skipped < 4 && matches!(self.buffer.first(), Some(b'\r' | b'\n')) {
                self.buffer.advance(1);
                skipped += 1;
            }
            if !self.buffer.is_empty() {
                break;
            }
            // 前のリクエストが使い終えた領域を、確保し直さずに使う
            self.buffer.reserve(READ_SIZE);
            let mut deadline = self.idle_since + idle;
            let mut drained = false;
            let mut read = pin!(self.stream.read_buf(&mut self.buffer));
            let read = poll_fn(|cx| {
                // すでに届いているリクエストは、停止中でも処理する
                if let Poll::Ready(read) = read.as_mut().poll(cx) {
                    return Poll::Ready(read.is_ok_and(|count| count > 0));
                }
                if !drained && self.draining.poll(cx).is_ready() {
                    drained = true;
                    deadline = deadline.min(Instant::now() + grace);
                }
                self.alarm.poll(cx, deadline).map(|()| false)
            });
            if !read.await {
                return Ok(Head::Closed);
            }
        }

        let mut deadline = None;
        let mut searched = 0;
        loop {
            if let Some(i) = HEAD_END.find(&self.buffer[searched..]) {
                if searched + i > MAX_HEADER_SIZE {
                    return Ok(Head::Invalid(431));
                }
                let head = self.buffer.split_to(searched + i + 4);
                return Ok(Head::Complete(head.freeze()));
            }
            if self.buffer.len() > MAX_HEADER_SIZE {
                return Ok(Head::Invalid(431));
            }
            searched = self.buffer.len().saturating_sub(3);
            let deadline = *deadline.get_or_insert_with(|| Instant::now() + HEADER_TIMEOUT);
            match timeout_at(deadline, self.stream.read_buf(&mut self.buffer)).await {
                Ok(Ok(1..)) => {}
                Ok(_) => return Ok(Head::Closed),
                Err(_) => return Ok(Head::Invalid(408)),
            }
        }
    }

    /// 境界を確かめながらボディを読み切る。
    async fn read_body(&mut self, request: &Request) -> Result<Bytes, BodyError> {
        let max = self.site.global.max_body_size;
        let length = request.headers.get("content-length");
        if let Some(encoding) = request.headers.get("transfer-encoding") {
            // 両方あるリクエストや HTTP/1.0 の chunked は、前段と長さの解釈が割れる
            if length.is_some() || request.version == Version::Http10 || encoding.is_empty() {
                return Err(BodyError::Status(400));
            }
            if !encoding.eq_ignore_ascii_case(b"chunked") {
                return Err(BodyError::Status(501));
            }
            self.send_continue(request).await?;
            return self.read_chunks(max).await;
        }
        let Some(length) = length else {
            return Ok(Bytes::new());
        };
        let length = parse_length(length).ok_or(BodyError::Status(400))?;
        if length >= max {
            warn!("body too large ({length} bytes) from {}", self.peer.ip);
            return Err(BodyError::Status(413));
        }
        if length == 0 {
            return Ok(Bytes::new());
        }
        self.send_continue(request).await?;
        Ok(self.read_exact(length as usize).await?)
    }

    async fn send_continue(&mut self, request: &Request) -> io::Result<()> {
        if request.version == Version::Http11
            && request
                .header("expect")
                .eq_ignore_ascii_case(b"100-continue")
        {
            self.write(b"HTTP/1.1 100 Continue\r\n\r\n", &[]).await?;
        }
        Ok(())
    }

    async fn fill(&mut self) -> io::Result<()> {
        match self.stream.read_buf(&mut self.buffer).await? {
            0 => Err(io::ErrorKind::UnexpectedEof.into()),
            _ => Ok(()),
        }
    }

    async fn read_exact(&mut self, count: usize) -> io::Result<Bytes> {
        while self.buffer.len() < count {
            // 届く前に全量は確保しない。長さを名乗るだけの相手に使わせないため
            let missing = count - self.buffer.len();
            self.buffer.reserve(missing.min(64 * 1024));
            self.fill().await?;
        }
        Ok(self.buffer.split_to(count).freeze())
    }

    async fn read_line(&mut self, limit: usize) -> Result<Bytes, BodyError> {
        loop {
            if let Some(i) = LINE_END.find(&self.buffer) {
                let line = self.buffer.split_to(i + 2).freeze().slice(..i);
                if line.len() > limit || line.iter().any(|b| matches!(b, b'\r' | b'\n')) {
                    return Err(BodyError::Status(400));
                }
                return Ok(line);
            }
            if self.buffer.len() > limit + 1 {
                return Err(BodyError::Status(400));
            }
            self.fill().await?;
        }
    }

    async fn read_chunks(&mut self, max: u64) -> Result<Bytes, BodyError> {
        let mut body = BytesMut::new();
        loop {
            let line = self.read_line(MAX_CHUNK_LINE).await?;
            let size = parse_chunk_size(&line).ok_or(BodyError::Status(400))?;
            if size == 0 {
                break;
            }
            if size.saturating_add(body.len() as u64) > max {
                warn!("chunked body too large from {}", self.peer.ip);
                return Err(BodyError::Status(413));
            }
            body.extend_from_slice(&self.read_exact(size as usize).await?);
            if self.read_exact(2).await? != b"\r\n"[..] {
                return Err(BodyError::Status(400));
            }
        }
        // トレーラーは使わないので空行まで読み飛ばす
        for _ in 0..MAX_TRAILER_LINES {
            if self.read_line(MAX_HEADER_SIZE).await?.is_empty() {
                return Ok(body.freeze());
            }
        }
        Err(BodyError::Status(400))
    }

    /// 以降のバイト列の境界を信用できないため、応答したら必ず切断する。
    async fn refuse(
        &mut self,
        status: u16,
        request: Option<&Request>,
        started: Instant,
    ) -> io::Result<()> {
        info!("bad request from {}: {status}", self.peer.ip);
        let site = match request {
            Some(request) => self.hosts.site(request).clone(),
            None => self.site.clone(),
        };
        let response = pipeline::refusal(status, &site);
        self.send(&site, request, response, true, started).await?;
        self.close().await?;
        // 未読データを残して閉じると RST になり、応答が届かないことがある
        let mut scratch = [0; 16 * 1024];
        let mut remaining = 256 * 1024;
        let _ = timeout(Duration::from_secs(1), async {
            while remaining > 0 {
                match self.stream.read(&mut scratch).await {
                    Ok(n @ 1..) => remaining -= n.min(remaining),
                    _ => return,
                }
            }
        })
        .await;
        Ok(())
    }

    /// 応答を送る。接続を閉じるべきなら true。
    async fn send(
        &mut self,
        site: &Site,
        request: Option<&Request>,
        response: Response,
        mut close: bool,
        started: Instant,
    ) -> io::Result<bool> {
        let started = started.into_std();
        let mut receipt = Receipt::new(site, self.peer, request, &response, started);
        let http10 = request.is_some_and(|r| r.version == Version::Http10);
        let unsized_stream = matches!(response.body, Body::Stream { length: None, .. });
        // HTTP/1.0 は chunked を解釈できないので、切断で終端を示す
        close |= unsized_stream && http10 && !response.is_bodyless();
        let chunked = unsized_stream && !http10;
        let head = encode_head(&response, chunked, close);
        let sending = async {
            self.send_body(request, response, &head, close, chunked, &mut receipt)
                .await
        };
        let result = sending.await;
        self.idle_since = Instant::from_std(receipt.finish());
        result
    }

    async fn send_body(
        &mut self,
        request: Option<&Request>,
        response: Response,
        head: &[u8],
        close: bool,
        chunked: bool,
        receipt: &mut Receipt<'_>,
    ) -> io::Result<bool> {
        if let Body::Tunnel(tunnel) = response.body {
            // 長く続くトンネルに、短いリクエストの枠を使わせない。
            // トンネルの数は、クライアントの接続数の上限で決まる
            drop(response.permit);
            self.write(head, &[]).await?;
            self.relay(*tunnel, receipt).await?;
            return Ok(true);
        }
        if response.is_bodyless() || request.is_some_and(|r| r.is("HEAD")) {
            self.write(head, &[]).await?;
            return Ok(close);
        }
        // 切断で終端を示す応答は、途中で打ち切られたら RST で閉じる。
        // 停止時にはこの関数ごと捨てられるので、先に設定しておく
        let ends_by_close = !chunked && matches!(response.body, Body::Stream { length: None, .. });
        if ends_by_close {
            self.set_abortive(true);
        }
        // permit は送り終えるまで持つ
        let Response {
            body,
            variants,
            permit: _permit,
            ..
        } = response;
        let result = match body {
            Body::Bytes(body) => {
                receipt.sent = body.len() as u64;
                match (self.stream.plain(), variants.locate(&body)) {
                    (Some(stream), Some((file, offset))) => {
                        send_file(stream, head, file, offset, receipt.sent).await
                    }
                    _ => self.write(head, &body).await,
                }
            }
            Body::File {
                file,
                offset,
                length,
            } => match self.stream.plain().filter(|_| length > 0) {
                Some(stream) => {
                    send_disk_file(stream, head, file, offset, length, &mut receipt.sent).await
                }
                None => self.write_file(head, file, offset, length, receipt).await,
            },
            Body::Stream { source, length } => {
                self.write_stream(head, source, chunked, length, receipt)
                    .await
            }
            Body::Omitted(_) | Body::Tunnel(_) => self.write(head, &[]).await,
        };
        if result.is_err() {
            // 途中で終わったことを RST で伝える。長さを示さない応答では他に手が無い
            self.set_abortive(true);
        } else if ends_by_close {
            self.set_abortive(false);
        }
        result.map(|()| close)
    }

    /// どちらかが閉じるか、しばらく何も届かなくなるまで、両方向に流す。
    async fn relay(&mut self, tunnel: Tunnel, receipt: &mut Receipt<'_>) -> io::Result<()> {
        let mut upstream = Watched::new(tunnel.stream);
        let mut client = Watched::new(&mut self.stream);
        let started = Instant::now();
        let last = [client.last.clone(), upstream.last.clone()];
        let copying = async {
            client.write_all(&tunnel.early).await?;
            upstream.write_all(&self.buffer.split()).await?;
            tokio::io::copy_bidirectional(&mut client, &mut upstream).await
        };
        let idle = async {
            loop {
                let newest = last.iter().map(|l| l.elapsed()).min().unwrap_or_default();
                match tunnel.idle_timeout.checked_sub(newest) {
                    Some(left) if !left.is_zero() => sleep(left).await,
                    _ => return,
                }
            }
        };
        let result = tokio::select! {
            result = copying => result.map(|(_, sent)| sent),
            () = idle => Ok(0),
        };
        info!(
            "tunnel for {} closed after {:.1}s",
            self.peer.ip,
            started.elapsed().as_secs_f64()
        );
        receipt.sent = result.unwrap_or(0) + tunnel.early.len() as u64;
        Ok(())
    }

    /// true なら、閉じるときに RST を送る。
    fn set_abortive(&self, abortive: bool) {
        let socket = self.stream.socket();
        let socket = socket2::SockRef::from(&socket);
        let _ = socket.set_linger(abortive.then_some(Duration::ZERO));
    }

    async fn write(&mut self, head: &[u8], body: &[u8]) -> io::Result<()> {
        let mut parts = [IoSlice::new(head), IoSlice::new(body)];
        write_all(&mut self.stream, &mut parts).await
    }

    async fn write_stream(
        &mut self,
        head: &[u8],
        mut source: Box<dyn Source>,
        chunked: bool,
        expected: Option<u64>,
        receipt: &mut Receipt<'_>,
    ) -> io::Result<()> {
        self.write(head, &[]).await?;
        let mut half_closed = false;
        loop {
            let mut next = source.next();
            let checked = Instant::now();
            let chunk = loop {
                tokio::select! {
                    chunk = &mut next => break chunk,
                    // SSE のように書き込みが無い間は、読まないと切断に気づけない
                    read = self.stream.read_buf(&mut self.buffer),
                        if !half_closed && self.buffer.len() < MAX_HEADER_SIZE =>
                    {
                        half_closed = read? == 0;
                    }
                    // 送信側だけを閉じて待つクライアントもいるので、少し様子を見る
                    _ = sleep_until(checked + DISCONNECT_CHECK), if half_closed => {
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }
                }
            };
            let chunk = chunk.inspect_err(|e| warn!("response broke off: {e}"))?;
            let Some(chunk) = chunk else { break };
            let total = receipt.sent + chunk.len() as u64;
            if expected.is_some_and(|length| total > length) {
                return Err(mismatch());
            }
            if chunked {
                let size = format!("{:x}\r\n", chunk.len());
                let mut parts = [size.as_bytes(), &chunk, b"\r\n"].map(IoSlice::new);
                write_all(&mut self.stream, &mut parts).await?;
            } else {
                self.write(&chunk, &[]).await?;
            }
            receipt.sent = total;
        }
        if expected.is_some_and(|length| length != receipt.sent) {
            return Err(mismatch());
        }
        if chunked {
            self.write(b"0\r\n\r\n", &[]).await?;
        }
        Ok(())
    }

    async fn write_file(
        &mut self,
        mut head: &[u8],
        file: std::fs::File,
        offset: u64,
        length: u64,
        receipt: &mut Receipt<'_>,
    ) -> io::Result<()> {
        let file = Arc::new(file);
        while receipt.sent < length {
            let size = (length - receipt.sent).min(FILE_CHUNK);
            let chunk = read_file(&file, offset + receipt.sent, size).await?;
            self.write(head, &chunk).await?;
            head = b"";
            receipt.sent += size;
        }
        Ok(())
    }
}

fn mismatch() -> io::Error {
    warn!("response does not match its Content-Length");
    io::ErrorKind::InvalidData.into()
}

/// 配信中に切り詰められたら失敗する。広告した長さは満たせない。
pub async fn read_file(file: &Arc<std::fs::File>, offset: u64, size: u64) -> io::Result<Vec<u8>> {
    let file = file.clone();
    let read = move || {
        let mut chunk = vec![0; size as usize];
        file.read_exact_at(&mut chunk, offset).map(|()| chunk)
    };
    let result = tokio::task::spawn_blocking(read).await?;
    result.inspect_err(|e| warn!("cannot read a file being sent: {e}"))
}

/// chunk-extension は解釈せず捨てる。
pub fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    let digits = line.split(|&b| b == b';').next()?.trim_ascii_end();
    if !(1..=16).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let digit = |b: &u8| u64::from((*b as char).to_digit(16).unwrap_or(0));
    Some(digits.iter().fold(0, |n, b| n << 4 | digit(b)))
}

fn encode_head(response: &Response, chunked: bool, close: bool) -> Vec<u8> {
    let size: usize = response
        .headers
        .iter()
        .map(|(n, v)| n.len() + v.len() + 4)
        .sum();
    let mut head = Vec::with_capacity(size + 192);
    let status = response.status;
    if status == 200 {
        head.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    } else {
        let _ = write!(head, "HTTP/1.1 {status} {}\r\n", reason(status));
    }
    for (name, value) in response.headers.iter() {
        head.extend_from_slice(name);
        head.extend_from_slice(b": ");
        head.extend_from_slice(value);
        head.extend_from_slice(b"\r\n");
    }
    if !response.is_bodyless() {
        if let Some(length) = response.body.length() {
            head.extend_from_slice(b"Content-Length: ");
            push_number(&mut head, length);
            head.extend_from_slice(b"\r\n");
        } else if chunked {
            head.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
    }
    head.extend_from_slice(b"Date: ");
    with_date(|date| head.extend_from_slice(date));
    head.extend_from_slice(if matches!(response.body, Body::Tunnel(_)) {
        b"\r\nConnection: Upgrade\r\n\r\n"
    } else if close {
        b"\r\nConnection: close\r\n\r\n"
    } else {
        b"\r\nConnection: keep-alive\r\n\r\n"
    });
    head
}

/// 受け入れなかった接続に送る応答。
pub fn rejection(status: u16, site: &Site) -> Vec<u8> {
    let mut response = pipeline::refusal(status, site);
    if status == 429 {
        response.headers.push("Retry-After", "1");
    }
    let mut out = encode_head(&response, false, true);
    if let Body::Bytes(body) = &response.body {
        out.extend_from_slice(body);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::parse_chunk_size;

    #[test]
    fn chunk_sizes() {
        assert_eq!(parse_chunk_size(b"1aF ;x=y"), Some(0x1af));
        assert_eq!(parse_chunk_size(b"ffffffffffffffff"), Some(u64::MAX));
        for bad in [&b""[..], b"0x1", b"+1", b" 1", b"10000000000000000", b"g"] {
            assert_eq!(parse_chunk_size(bad), None, "{}", bad.escape_ascii());
        }
    }
}
