//! HTTP/1.x の 1 接続。Python 版の `worker.py` と同じ上限と期限を使う。

use std::io::{self, IoSlice};
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, SystemTime};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

use crate::App;
use crate::files::{Body, Response, error, reason, respond};
use crate::log::Record;
use crate::proxy::BodyStream;
use crate::request::Request;

const MAX_HEADER_SIZE: usize = 64 * 1024;
const MAX_BODY_SIZE: u64 = 2 * 1024 * 1024;
const MAX_CHUNK_LINE: usize = 64;
const MAX_TRAILER_LINES: usize = 64;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(65);
const BODY_TIMEOUT: Duration = Duration::from_secs(12);
/// この間に 1 バイトも受け取らない相手は切る
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const DISCONNECT_CHECK: Duration = Duration::from_secs(1);
const FILE_CHUNK: u64 = 256 * 1024;

pub struct Connection {
    app: Arc<App>,
    stream: TcpStream,
    ip: String,
    /// この IP が upstream へ同時に出せる要求の枠
    gate: Arc<Semaphore>,
    buffer: BytesMut,
    stopping: watch::Receiver<bool>,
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

impl Connection {
    pub fn new(
        app: Arc<App>,
        stream: TcpStream,
        ip: String,
        gate: Arc<Semaphore>,
        stopping: watch::Receiver<bool>,
    ) -> Self {
        Self {
            app,
            stream,
            ip,
            gate,
            buffer: BytesMut::with_capacity(4096),
            stopping,
        }
    }

    pub async fn run(mut self) -> io::Result<()> {
        let mut idle = HEADER_TIMEOUT;
        loop {
            let head = match self.read_head(idle).await? {
                Head::Complete(head) => head,
                Head::Closed => return Ok(()),
                Head::Invalid(status) => return self.refuse(status, None).await,
            };
            idle = KEEPALIVE_TIMEOUT;
            let Some(request) = Request::parse(&head[..head.len() - 4]) else {
                return self.refuse(400, None).await;
            };
            let body = match timeout(BODY_TIMEOUT, self.read_body(&request)).await {
                Ok(result) => result,
                Err(_) => Err(BodyError::Status(408)),
            };
            let body = match body {
                Ok(body) => body,
                Err(BodyError::Closed) => return Ok(()),
                Err(BodyError::Status(status)) => return self.refuse(status, Some(&request)).await,
            };

            let response = respond(&self.app, &request, &body, &self.gate).await;
            let options = request.header("connection");
            let close = request.version == b"HTTP/1.0"
                || options
                    .split(|&b| b == b',')
                    .any(|o| o.trim_ascii().eq_ignore_ascii_case(b"close"))
                || *self.stopping.borrow();
            if self.send(Some(&request), response, close).await? {
                return self.stream.shutdown().await;
            }
        }
    }

    async fn read_head(&mut self, idle: Duration) -> io::Result<Head> {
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
            let read = tokio::select! {
                read = timeout(idle, self.stream.read_buf(&mut self.buffer)) => read,
                _ = self.stopping.wait_for(|stop| *stop) => return Ok(Head::Closed),
            };
            if !matches!(read, Ok(Ok(1..))) {
                return Ok(Head::Closed);
            }
        }

        let mut deadline = None;
        let mut searched = 0;
        loop {
            if let Some(i) = memchr::memmem::find(&self.buffer[searched..], b"\r\n\r\n") {
                if searched + i > MAX_HEADER_SIZE {
                    return Ok(Head::Invalid(431));
                }
                return Ok(Head::Complete(
                    self.buffer.split_to(searched + i + 4).freeze(),
                ));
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
    async fn read_body(&mut self, request: &Request<'_>) -> Result<Bytes, BodyError> {
        let length = request.first("content-length");
        if let Some(encoding) = request.first("transfer-encoding") {
            // 両方あるリクエストや HTTP/1.0 の chunked は、前段と長さの解釈が割れる
            if length.is_some() || request.version == b"HTTP/1.0" || encoding.is_empty() {
                return Err(BodyError::Status(400));
            }
            if !encoding.eq_ignore_ascii_case(b"chunked") {
                return Err(BodyError::Status(501));
            }
            self.send_continue(request).await?;
            return self.read_chunks().await;
        }
        let Some(length) = length else {
            return Ok(Bytes::new());
        };
        if !(1..=18).contains(&length.len()) || !length.iter().all(u8::is_ascii_digit) {
            return Err(BodyError::Status(400));
        }
        let length = length
            .iter()
            .fold(0u64, |n, b| n * 10 + u64::from(b - b'0'));
        if length >= MAX_BODY_SIZE {
            return Err(BodyError::Status(413));
        }
        if length == 0 {
            return Ok(Bytes::new());
        }
        self.send_continue(request).await?;
        Ok(self.read_exact(length as usize).await?)
    }

    async fn send_continue(&mut self, request: &Request<'_>) -> io::Result<()> {
        if request.version == b"HTTP/1.1"
            && request
                .header("expect")
                .eq_ignore_ascii_case(b"100-continue")
        {
            self.stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await?;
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
            if let Some(i) = memchr::memmem::find(&self.buffer, b"\r\n") {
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

    async fn read_chunks(&mut self) -> Result<Bytes, BodyError> {
        let mut body = BytesMut::new();
        loop {
            let line = self.read_line(MAX_CHUNK_LINE).await?;
            // chunk-extension は解釈せず捨てる
            let digits = line
                .split(|&b| b == b';')
                .next()
                .unwrap_or_default()
                .trim_ascii_end();
            if !(1..=16).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_hexdigit) {
                return Err(BodyError::Status(400));
            }
            let digit = |b: &u8| u64::from((*b as char).to_digit(16).unwrap_or(0));
            let size = digits.iter().fold(0u64, |n, b| n << 4 | digit(b));
            if size == 0 {
                break;
            }
            if size.saturating_add(body.len() as u64) > MAX_BODY_SIZE {
                return Err(BodyError::Status(413));
            }
            body.extend_from_slice(&self.read_exact(size as usize).await?);
            while self.buffer.len() < 2 {
                self.fill().await?;
            }
            if self.buffer.split_to(2) != b"\r\n"[..] {
                return Err(BodyError::Status(400));
            }
        }
        for _ in 0..MAX_TRAILER_LINES {
            if self.read_line(MAX_HEADER_SIZE).await?.is_empty() {
                return Ok(body.freeze());
            }
        }
        Err(BodyError::Status(400))
    }

    /// 以降のバイト列の境界を信用できないため、応答したら必ず切断する。
    async fn refuse(&mut self, status: u16, request: Option<&Request<'_>>) -> io::Result<()> {
        self.send(request, error(status), true).await?;
        self.stream.shutdown().await?;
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
        request: Option<&Request<'_>>,
        response: Response,
        mut close: bool,
    ) -> io::Result<bool> {
        let Response {
            status,
            fields,
            body,
            permit: _permit,
        } = response;
        let mut head = Vec::with_capacity(fields.len() + 192);
        head.extend_from_slice(format!("HTTP/1.1 {status} {}\r\n", reason(status)).as_bytes());
        head.extend_from_slice(&fields);
        if !matches!(status, 204 | 304) {
            if let Some(length) = body.len() {
                head.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
            } else if let Body::Stream { .. } = body {
                // HTTP/1.0 は chunked を解釈できないので、切断で終端を示す
                if request.is_some_and(|r| r.version == b"HTTP/1.0") {
                    close = true;
                } else {
                    head.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
                }
            }
        }
        head.extend_from_slice(b"Date: ");
        head.extend_from_slice(httpdate::fmt_http_date(SystemTime::now()).as_bytes());
        head.extend_from_slice(b"\r\nConnection: ");
        head.extend_from_slice(if close {
            b"close\r\n\r\n"
        } else {
            b"keep-alive\r\n\r\n"
        });

        let without_body =
            matches!(status, 204 | 304) || request.is_some_and(|r| r.method == b"HEAD");
        let mut sent = 0;
        let result = if without_body {
            self.write(&head, &[]).await
        } else {
            match body {
                Body::Bytes(body) => {
                    sent = body.len() as u64;
                    self.write(&head, &body).await
                }
                Body::File {
                    file,
                    offset,
                    length,
                } => {
                    sent = length;
                    self.write_file(&head, file, offset, length).await
                }
                Body::Stream { stream, length } => {
                    let http10 = request.is_some_and(|r| r.version == b"HTTP/1.0");
                    let chunked = length.is_none() && !http10;
                    let result = self
                        .write_stream(&head, *stream, chunked, length, &mut sent)
                        .await;
                    if result.is_err() {
                        // 途中で終わったことを RST で伝える。長さを示さない応答では他に手が無い
                        let socket = socket2::SockRef::from(&self.stream);
                        let _ = socket.set_linger(Some(Duration::ZERO));
                    }
                    result
                }
                Body::Omitted(_) => self.write(&head, &[]).await,
            }
        };

        self.app.requests.fetch_add(1, Relaxed);
        self.app.bytes_sent.fetch_add(sent, Relaxed);
        if let Some(log) = &self.app.log {
            let (method, target, version, agent) = match request {
                Some(r) => (r.method, r.target, r.version, r.header("user-agent")),
                None => (&b"-"[..], &b"-"[..], &b"HTTP/1.1"[..], Default::default()),
            };
            let agent = if agent.is_empty() { b"-" } else { &agent[..] };
            log.write(&Record {
                ip: &self.ip,
                method,
                target,
                version,
                status,
                sent,
                agent,
            });
        }
        result.map(|()| close)
    }

    async fn write(&mut self, head: &[u8], body: &[u8]) -> io::Result<()> {
        self.write_parts(&mut [IoSlice::new(head), IoSlice::new(body)])
            .await
    }

    async fn write_parts(&mut self, mut parts: &mut [IoSlice<'_>]) -> io::Result<()> {
        IoSlice::advance_slices(&mut parts, 0);
        while !parts.is_empty() {
            match timeout(WRITE_TIMEOUT, self.stream.write_vectored(parts)).await?? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => IoSlice::advance_slices(&mut parts, n),
            }
        }
        Ok(())
    }

    async fn write_stream(
        &mut self,
        head: &[u8],
        mut body: BodyStream,
        chunked: bool,
        expected: Option<u64>,
        sent: &mut u64,
    ) -> io::Result<()> {
        self.write(head, &[]).await?;
        let mut half_closed = false;
        loop {
            let next = body.next();
            tokio::pin!(next);
            let checked = Instant::now();
            let chunk = loop {
                tokio::select! {
                    chunk = &mut next => break chunk?,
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
            let Some(chunk) = chunk else { break };
            if chunked {
                let size = format!("{:x}\r\n", chunk.len());
                let parts = [size.as_bytes(), &chunk, b"\r\n"];
                self.write_parts(&mut parts.map(IoSlice::new)).await?;
            } else {
                self.write(&chunk, &[]).await?;
            }
            *sent += chunk.len() as u64;
        }
        if expected.is_some_and(|length| length != *sent) {
            return Err(io::Error::other("stream does not match its Content-Length"));
        }
        if chunked {
            self.write(b"0\r\n\r\n", &[]).await?;
        }
        Ok(())
    }

    async fn write_file(
        &mut self,
        head: &[u8],
        file: std::fs::File,
        mut offset: u64,
        mut length: u64,
    ) -> io::Result<()> {
        let file = Arc::new(file);
        let mut head = head;
        while length > 0 {
            let (source, size) = (file.clone(), length.min(FILE_CHUNK) as usize);
            let chunk = tokio::task::spawn_blocking(move || {
                let mut chunk = vec![0; size];
                // 配信中に切り詰められたら失敗させる。広告した長さは満たせない
                source.read_exact_at(&mut chunk, offset).map(|()| chunk)
            })
            .await??;
            self.write(head, &chunk).await?;
            head = b"";
            offset += size as u64;
            length -= size as u64;
        }
        Ok(())
    }
}
