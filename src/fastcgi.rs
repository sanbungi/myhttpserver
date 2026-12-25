//! FastCGI 1.0 (responder) のレコード層とコネクションプール。
//!
//! 送受信は 1 つのループで進める。stdout を読まずに stdin を送り切ろうとすると、
//! 双方のバッファが詰まって止まる。

use std::fmt;
use std::io;
use std::io::Write as _;
use std::mem::MaybeUninit;
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use socket2::{Domain, SockAddr, SockRef, Type};
use tokio::io::{Interest, Ready};
use tokio::net::{TcpStream, UnixStream};
use tokio::time::{Instant, sleep_until};

use crate::config::{self, Address};
use crate::cores;
use crate::gate::{SharedSlot, Slots};
use crate::http::push_number;
use crate::transport::within;

const VERSION: u8 = 1;
const BEGIN_REQUEST: u8 = 1;
const ABORT_REQUEST: u8 = 2;
const END_REQUEST: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;

const RESPONDER: u8 = 1;
const KEEP_CONN: u8 = 1;
const REQUEST_COMPLETE: u8 = 0;
const OVERLOADED: u8 = 2;

const HEADER: usize = 8;
/// パディングが要らない 8 の倍数
const CHUNK: usize = 0xFFF8;
/// これ以下の本文は、変数と一緒に送る
const JOINED_BODY: usize = 16 * 1024;
/// 最初に用意する受信領域。ほとんどの応答は収まる
const FIRST_READ: usize = 8 * 1024;
const READ_SIZE: usize = 64 * 1024;
const MAX_STDERR_LOG: usize = 4096;
/// 待機中の接続は FPM の子プロセスを 1 つ占有し続けるので、長くは持たない
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum Error {
    /// 枠が空かないか、アプリケーションが過負荷 (503)
    Busy(&'static str),
    /// 応答が止まった (504)
    Timeout(Duration),
    /// END_REQUEST より前に接続が切れた (502)
    Closed(String),
    /// 接続できないか、応答が壊れている (502)
    Failed(String),
}

impl Error {
    pub fn status(&self) -> u16 {
        match self {
            Self::Busy(_) => 503,
            Self::Timeout(_) => 504,
            Self::Closed(_) | Self::Failed(_) => 502,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy(message) => f.write_str(message),
            Self::Timeout(limit) => write!(f, "no data for {limit:?}"),
            Self::Closed(message) | Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

fn push_record(out: &mut Vec<u8>, kind: u8, id: u16, content: &[u8]) {
    // 呼び出し側が 0xFFFF 以下に分けている
    let length = content.len() as u16;
    let padding = content.len().wrapping_neg() & 7;
    out.extend_from_slice(&[VERSION, kind]);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&[padding as u8, 0]);
    out.extend_from_slice(content);
    out.extend_from_slice(&[0; 7][..padding]);
}

/// FCGI_PARAMS の名前と値の組。1 つずつ確保せず、1 つの領域に詰める。
#[derive(Default)]
pub struct Params {
    text: Vec<u8>,
    pairs: Vec<(Range<usize>, Range<usize>)>,
}

impl Params {
    pub fn with_capacity(pairs: usize, text: usize) -> Self {
        Self {
            text: Vec::with_capacity(text),
            pairs: Vec::with_capacity(pairs),
        }
    }

    fn write(&mut self, text: &[u8]) -> Range<usize> {
        let start = self.text.len();
        self.text.extend_from_slice(text);
        start..self.text.len()
    }

    /// 値は parts をつないだもの。同じ名前が無いことは、呼び出し側が確かめる。
    pub fn add(&mut self, name: &[u8], parts: &[&[u8]]) {
        let name = self.write(name);
        let start = self.text.len();
        for part in parts {
            self.text.extend_from_slice(part);
        }
        self.pairs.push((name, start..self.text.len()));
    }

    pub fn add_shown(&mut self, name: &str, value: impl fmt::Display) {
        let name = self.write(name.as_bytes());
        let start = self.text.len();
        let _ = write!(self.text, "{value}"); // Vec への書き込みは失敗しない
        self.pairs.push((name, start..self.text.len()));
    }

    /// `add_shown` と同じ。書式の機能を通さないので速い。
    pub fn add_number(&mut self, name: &str, number: u64) {
        let name = self.write(name.as_bytes());
        let start = self.text.len();
        push_number(&mut self.text, number);
        self.pairs.push((name, start..self.text.len()));
    }

    fn position(&self, name: &[u8]) -> Option<usize> {
        self.pairs
            .iter()
            .position(|(known, _)| self.text[known.clone()] == *name)
    }

    /// 同じ名前があれば、separator を挟んで値をつなぐ。
    pub fn join(&mut self, name: &[u8], separator: &[u8], value: &[u8]) {
        let Some(found) = self.position(name) else {
            return self.add(name, &[value]);
        };
        let old = self.pairs[found].1.clone();
        let start = self.text.len();
        self.text.extend_from_within(old);
        self.text.extend_from_slice(separator);
        self.text.extend_from_slice(value);
        self.pairs[found].1 = start..self.text.len();
    }

    /// 同じ名前があれば、値を置き換える。
    pub fn set(&mut self, name: &[u8], value: &[u8]) {
        match self.position(name) {
            Some(found) => self.pairs[found].1 = self.write(value),
            None => self.add(name, &[value]),
        }
    }

    pub fn remove(&mut self, name: &[u8]) {
        let text = &self.text;
        self.pairs.retain(|(known, _)| text[known.clone()] != *name);
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let text = |range: &Range<usize>| &self.text[range.clone()];
        self.pairs.iter().map(move |(n, v)| (text(n), text(v)))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.text.len() + 8 * self.pairs.len());
        for (name, value) in self.iter() {
            for length in [name.len(), value.len()] {
                if length < 128 {
                    out.push(length as u8);
                } else {
                    out.extend_from_slice(&(length as u32 | 0x8000_0000).to_be_bytes());
                }
            }
            out.extend_from_slice(name);
            out.extend_from_slice(value);
        }
        out
    }
}

enum Socket {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Socket {
    async fn ready(&self, interest: Interest) -> io::Result<Ready> {
        match self {
            Self::Unix(s) => s.ready(interest).await,
            Self::Tcp(s) => s.ready(interest).await,
        }
    }

    fn try_read(&self, buffer: &mut BytesMut) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.try_read_buf(buffer),
            Self::Tcp(s) => s.try_read_buf(buffer),
        }
    }

    fn try_write(&self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.try_write(data),
            Self::Tcp(s) => s.try_write(data),
        }
    }

    fn raw(&self) -> SockRef<'_> {
        match self {
            Self::Unix(s) => SockRef::from(s),
            Self::Tcp(s) => SockRef::from(s),
        }
    }

    /// 相手が閉じておらず、読み残しも無いか。
    fn is_quiet(&self) -> bool {
        // tokio の readiness は通知を処理するまで古いので、ソケットに直接聞く
        let peeked = self.raw().peek(&mut [MaybeUninit::uninit()]);
        matches!(peeked, Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    }
}

/// tokio の connect は、書けるという通知が届くまで待つ。UNIX ソケットの成否はその場で決まるので、待たない。
fn connect_unix(path: &Path) -> io::Result<UnixStream> {
    let kind = Type::STREAM.nonblocking().cloexec();
    let socket = socket2::Socket::new(Domain::UNIX, kind, None)?;
    socket.connect(&SockAddr::unix(path)?)?;
    UnixStream::from_std(socket.into())
}

struct Connection {
    socket: Socket,
    buffer: BytesMut,
    request_id: u16,
    /// 接続したスレッド。通知はここに届く
    core: usize,
}

#[derive(Default)]
struct Idle {
    /// 戻した順。末尾から使い回すので、先頭が最も古い
    connections: Vec<(Connection, Instant)>,
    reaping: bool,
}

/// 1 つの fastcgi ルートへの接続。
pub struct Pool {
    address: Address,
    keep_alive: bool,
    connect_timeout: Duration,
    timeout: Duration,
    slots: Slots,
    idle: Mutex<Idle>,
}

impl Pool {
    pub fn new(config: &config::FastCgi) -> Arc<Self> {
        Arc::new(Self {
            address: config.address.clone(),
            keep_alive: config.keep_alive,
            connect_timeout: config.connect_timeout,
            timeout: config.timeout,
            slots: Slots::new(config.max_connections),
            idle: Mutex::default(),
        })
    }

    /// 送信して最初の出力まで待つ。
    ///
    /// `idempotent` なら、使い回した接続が閉じられていたときに一度だけやり直す。
    pub async fn request(
        self: &Arc<Self>,
        params: &[u8],
        body: Bytes,
        idempotent: bool,
    ) -> Result<Output, Error> {
        let slot = within(self.connect_timeout, self.slots.acquire()).await;
        let Ok(slot) = slot else {
            return Err(Error::Busy("no free FastCGI connection"));
        };

        let mut idle = self.take_idle();
        loop {
            let reused = idle.is_some();
            let connection = match idle.take() {
                Some(connection) => connection,
                None => self.connect().await?,
            };
            let mut exchange = Exchange::new(self.clone(), connection, params, body.clone());
            match exchange.stdout().await {
                Ok(first) => {
                    let mut output = Output {
                        first: None,
                        exchange: Some(exchange),
                        slot: Some(slot),
                        failed: false,
                    };
                    match first {
                        Some(chunk) => output.first = Some(chunk),
                        None => output.complete(),
                    }
                    return Ok(output);
                }
                Err(Error::Closed(_)) if reused && !exchange.received && idempotent => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// 自分のスレッドの接続を優先する。無ければ、ほかのスレッドのものを使う。
    /// 新しく接続すると、合計が max_connections を超えて PHP-FPM の子プロセスを使い切る
    fn take_idle(&self) -> Option<Connection> {
        let core = cores::current();
        let mut idle = self.idle.lock().unwrap();
        loop {
            let own = idle.connections.iter().rposition(|(c, _)| c.core == core);
            let index = own.or_else(|| idle.connections.len().checked_sub(1))?;
            let (connection, expires) = idle.connections.remove(index);
            if expires > Instant::now() && connection.socket.is_quiet() {
                return Some(connection);
            }
        }
    }

    async fn connect(&self) -> Result<Connection, Error> {
        let connecting = async {
            Ok::<_, io::Error>(match &self.address {
                Address::Unix(path) => Socket::Unix(connect_unix(path.as_ref())?),
                Address::Tcp(host, port) => {
                    let stream = TcpStream::connect((host.as_str(), *port)).await?;
                    stream.set_nodelay(true)?;
                    Socket::Tcp(stream)
                }
            })
        };
        let failed = |e: &dyn fmt::Display| {
            Error::Failed(format!("cannot connect to {:?}: {e}", self.address))
        };
        let socket = within(self.connect_timeout, connecting)
            .await
            .map_err(|_| failed(&"timed out"))?
            .map_err(|e| failed(&e))?;
        Ok(Connection {
            socket,
            buffer: BytesMut::new(),
            request_id: 0,
            core: cores::current(),
        })
    }

    fn keep(self: &Arc<Self>, connection: Connection) {
        let mut idle = self.idle.lock().unwrap();
        let expires = Instant::now() + IDLE_TIMEOUT;
        idle.connections.push((connection, expires));
        if !idle.reaping {
            idle.reaping = true;
            tokio::spawn(reap(Arc::downgrade(self), expires));
        }
    }
}

/// 期限の来た待機中の接続を閉じる。待機が無くなれば終わる。
async fn reap(pool: Weak<Pool>, mut next: Instant) {
    loop {
        sleep_until(next).await;
        let Some(pool) = pool.upgrade() else { return };
        let mut idle = pool.idle.lock().unwrap();
        let now = Instant::now();
        idle.connections.retain(|(_, expires)| *expires > now);
        match idle.connections.first() {
            Some((_, expires)) => next = *expires,
            None => {
                idle.reaping = false;
                return;
            }
        }
    }
}

/// 1 リクエストぶんのやり取り。途中で捨てると接続は閉じる。
struct Exchange {
    pool: Arc<Pool>,
    /// END_REQUEST まで済んで接続を手放したら None
    connection: Option<Connection>,
    id: u16,
    /// 送りかけのレコード。空なら送り終えている
    pending: Bytes,
    /// これから送る stdin。終端のレコードを積んだら None
    stdin: Option<Bytes>,
    send_failed: bool,
    /// 応答を 1 バイトでも受け取ったか
    received: bool,
    stderr: Vec<u8>,
}

impl Exchange {
    fn new(pool: Arc<Pool>, mut connection: Connection, params: &[u8], body: Bytes) -> Self {
        // 前のリクエストの残りレコードを取り違えないよう、毎回変える
        connection.request_id = connection.request_id % u16::MAX + 1;
        let id = connection.request_id;
        let flags = if pool.keep_alive { KEEP_CONN } else { 0 };
        let joined = body.len() <= JOINED_BODY;
        let room = if joined { body.len() } else { 0 };
        let mut head = Vec::with_capacity(params.len() + room + 96);
        let begin = [0, RESPONDER, flags, 0, 0, 0, 0, 0];
        push_record(&mut head, BEGIN_REQUEST, id, &begin);
        for chunk in params.chunks(CHUNK) {
            push_record(&mut head, PARAMS, id, chunk);
        }
        push_record(&mut head, PARAMS, id, b"");
        // 分けて送ると、相手をそのたびに起こしてしまう
        if joined {
            if !body.is_empty() {
                push_record(&mut head, STDIN, id, &body);
            }
            push_record(&mut head, STDIN, id, b"");
        }
        let mut exchange = Self {
            pool,
            connection: Some(connection),
            id,
            pending: head.into(),
            stdin: (!joined).then_some(body),
            send_failed: false,
            received: false,
            stderr: Vec::new(),
        };
        // 書けるという通知は、まだ届いていないことがある。待たずに試す
        exchange.send(|socket, data| socket.raw().send_with_flags(data, libc::MSG_NOSIGNAL));
        exchange
    }

    /// 送りかけのレコードを、write で送れるだけ送る。
    fn send(&mut self, write: impl Fn(&Socket, &[u8]) -> io::Result<usize>) {
        let Some(connection) = &self.connection else {
            return;
        };
        match write(&connection.socket, &self.pending) {
            Ok(length) => self.sent(length),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            // 切断の扱いは読み取り側で決める
            Err(_) => {
                self.send_failed = true;
                self.pending = Bytes::new();
                self.stdin = None;
            }
        }
    }

    fn sent(&mut self, length: usize) {
        self.pending.advance(length);
        if !self.pending.is_empty() {
            return;
        }
        let Some(stdin) = &mut self.stdin else { return };
        let chunk = stdin.split_to(stdin.len().min(CHUNK));
        let mut record = Vec::with_capacity(chunk.len() + 2 * HEADER);
        push_record(&mut record, STDIN, self.id, &chunk);
        if chunk.is_empty() {
            self.stdin = None;
        }
        self.pending = record.into();
    }

    /// 送信を進めながら、次のレコードを読む。
    async fn record(&mut self) -> Result<(u8, u16, Bytes), Error> {
        loop {
            let Some(connection) = &mut self.connection else {
                return Err(Error::Failed("request already finished".into()));
            };
            let buffer = &mut connection.buffer;
            if let Some(&[version, kind, id1, id0, len1, len0, padding, _]) =
                buffer.first_chunk::<HEADER>()
            {
                if version != VERSION {
                    return Err(Error::Failed(format!("unsupported version {version}")));
                }
                let length = usize::from(u16::from_be_bytes([len1, len0]));
                if buffer.len() >= HEADER + length + usize::from(padding) {
                    buffer.advance(HEADER);
                    let content = buffer.split_to(length).freeze();
                    buffer.advance(usize::from(padding));
                    return Ok((kind, u16::from_be_bytes([id1, id0]), content));
                }
            }

            let interest = if self.pending.is_empty() {
                Interest::READABLE
            } else {
                Interest::READABLE | Interest::WRITABLE
            };
            // 送受信のどちらかが進むたびに待ち直すので、大きな stdin の送信中は切れない
            let limit = self.pool.timeout;
            let lost = |e: io::Error| Error::Closed(format!("connection lost: {e}"));
            let ready = within(limit, connection.socket.ready(interest))
                .await
                .map_err(|_| Error::Timeout(limit))?
                .map_err(lost)?;

            if ready.is_readable() {
                if connection.buffer.capacity() - connection.buffer.len() < 4096 {
                    let first = connection.buffer.capacity() == 0;
                    let size = if first { FIRST_READ } else { READ_SIZE };
                    connection.buffer.reserve(size);
                }
                match connection.socket.try_read(&mut connection.buffer) {
                    Ok(0) => {
                        return Err(Error::Closed("connection closed before END_REQUEST".into()));
                    }
                    Ok(_) => self.received = true,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(lost(e)),
                }
            }
            if ready.is_writable() && !self.pending.is_empty() {
                self.send(Socket::try_write);
            }
        }
    }

    /// 次の STDOUT。END_REQUEST に達したら接続を手放して None。
    async fn stdout(&mut self) -> Result<Option<Bytes>, Error> {
        loop {
            let (kind, id, content) = self.record().await?;
            if id != self.id {
                if id == 0 {
                    continue; // management record
                }
                return Err(Error::Failed(format!("unexpected request id {id}")));
            }
            match kind {
                STDOUT if !content.is_empty() => return Ok(Some(content)),
                STDOUT => {}
                STDERR => {
                    let room = MAX_STDERR_LOG - self.stderr.len();
                    self.stderr
                        .extend_from_slice(&content[..content.len().min(room)]);
                }
                END_REQUEST => {
                    self.finish(&content)?;
                    return Ok(None);
                }
                _ => return Err(Error::Failed(format!("unexpected record type {kind}"))),
            }
        }
    }

    fn finish(&mut self, content: &[u8]) -> Result<(), Error> {
        let &[a, b, c, d, protocol_status, _, _, _] = content else {
            return Err(Error::Failed("malformed END_REQUEST".into()));
        };
        match protocol_status {
            REQUEST_COMPLETE => {}
            OVERLOADED => return Err(Error::Busy("application is overloaded")),
            status => {
                return Err(Error::Failed(format!("request rejected: status {status}")));
            }
        }
        let app_status = u32::from_be_bytes([a, b, c, d]);
        if app_status != 0 {
            log::warn!("FastCGI application exited with status {app_status}");
        }
        let sent = !self.send_failed && self.pending.is_empty();
        if let Some(connection) = self.connection.take()
            && self.pool.keep_alive
            && sent
            && connection.buffer.is_empty()
            && connection.socket.is_quiet()
        {
            self.pool.keep(connection);
        }
        Ok(())
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        // レコードの途中には割り込めないので、送り終えている場合だけ中断を知らせる
        if let Some(connection) = &self.connection
            && self.pending.is_empty()
        {
            let mut abort = Vec::with_capacity(HEADER);
            push_record(&mut abort, ABORT_REQUEST, self.id, b"");
            let _ = connection.socket.try_write(&abort);
        }
        if !self.stderr.is_empty() {
            let message = String::from_utf8_lossy(&self.stderr);
            log::warn!("FastCGI stderr: {}", message.escape_default());
        }
    }
}

/// 1 リクエストぶんの STDOUT。
pub struct Output {
    first: Option<Bytes>,
    // 接続を閉じてから枠を返すよう、この順に並べる
    exchange: Option<Exchange>,
    slot: Option<SharedSlot>,
    failed: bool,
}

impl Output {
    /// 次の STDOUT。正常に終われば None。失敗した後は失敗を返し続ける。
    pub async fn next(&mut self) -> Result<Option<Bytes>, Error> {
        if let Some(first) = self.first.take() {
            return Ok(Some(first));
        }
        let Some(exchange) = &mut self.exchange else {
            return match self.failed {
                true => Err(Error::Failed("FastCGI request already failed".into())),
                false => Ok(None),
            };
        };
        let chunk = exchange.stdout().await;
        match &chunk {
            Ok(Some(_)) => {}
            Ok(None) => self.complete(),
            Err(_) => {
                self.failed = true;
                self.complete();
            }
        }
        chunk
    }

    /// 残りを読まずに終える。END_REQUEST の前なら接続は閉じる。
    pub fn close(&mut self) {
        self.first = None;
        self.complete();
    }

    fn complete(&mut self) {
        self.exchange = None;
        self.slot = None;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! テスト用の小さな responder。クライアントの誤りを写さないよう、別に書く。

    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    use super::*;

    pub fn record(kind: u8, id: u16, content: &[u8]) -> Vec<u8> {
        let mut out = vec![1, kind];
        out.extend(id.to_be_bytes());
        out.extend((content.len() as u16).to_be_bytes());
        out.extend([0, 0]);
        out.extend(content);
        out
    }

    #[derive(Default)]
    pub struct Seen {
        pub connections: AtomicUsize,
        pub requests: AtomicUsize,
        pub aborts: AtomicUsize,
        pub closed: AtomicUsize,
    }

    pub struct Incoming {
        pub stream: TcpStream,
        pub id: u16,
        pub flags: u8,
        /// 何本目の接続か (1 始まり)
        pub connection: usize,
        /// その接続で何件目か (1 始まり)
        pub sequence: usize,
        pub params: HashMap<Vec<u8>, Vec<u8>>,
        pub stdin: Vec<u8>,
    }

    impl Incoming {
        pub async fn send(&mut self, data: &[u8]) {
            let _ = self.stream.write_all(data).await;
        }

        pub async fn stdout(&mut self, data: &[u8]) {
            for chunk in data.chunks(30000) {
                let record = record(STDOUT, self.id, chunk);
                self.send(&record).await;
            }
        }

        pub async fn end(&mut self, app: u32, protocol: u8) {
            let mut body = app.to_be_bytes().to_vec();
            body.extend([protocol, 0, 0, 0]);
            let record = record(END_REQUEST, self.id, &body);
            self.send(&record).await;
        }

        pub async fn respond(&mut self, data: &[u8]) {
            self.stdout(data).await;
            self.end(0, 0).await;
        }

        /// 相手が切るまで読み、ABORT_REQUEST を数える。
        pub async fn wait_closed(&mut self, seen: &Seen) {
            while let Some((kind, ..)) = read_record(&mut self.stream).await {
                if kind == ABORT_REQUEST {
                    seen.aborts.fetch_add(1, SeqCst);
                }
            }
            seen.closed.fetch_add(1, SeqCst);
        }
    }

    pub async fn read_record(stream: &mut TcpStream) -> Option<(u8, u16, Vec<u8>)> {
        let mut header = [0; 8];
        stream.read_exact(&mut header).await.ok()?;
        assert_eq!(header[0], 1);
        let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let mut content = vec![0; length + usize::from(header[6])];
        stream.read_exact(&mut content).await.ok()?;
        content.truncate(length);
        Some((
            header[1],
            u16::from_be_bytes([header[2], header[3]]),
            content,
        ))
    }

    fn decode_pairs(mut data: &[u8]) -> HashMap<Vec<u8>, Vec<u8>> {
        fn length(data: &mut &[u8]) -> usize {
            if data[0] < 128 {
                usize::from(data.get_u8())
            } else {
                (data.get_u32() & 0x7fff_ffff) as usize
            }
        }
        let mut pairs = HashMap::new();
        while !data.is_empty() {
            let (name, value) = (length(&mut data), length(&mut data));
            pairs.insert(data[..name].to_vec(), data[name..name + value].to_vec());
            data = &data[name + value..];
        }
        pairs
    }

    /// handler が Incoming を返せば接続を続け、None なら閉じる。
    pub async fn responder<F, Fut>(handler: F) -> (Address, Arc<Seen>)
    where
        F: Fn(Incoming, Arc<Seen>) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = Option<Incoming>> + Send,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Seen::default());
        let shared = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let connection = shared.connections.fetch_add(1, SeqCst) + 1;
                let (handler, seen) = (handler.clone(), shared.clone());
                tokio::spawn(async move {
                    for sequence in 1.. {
                        let (mut params, mut stdin) = (Vec::new(), Vec::new());
                        let (mut id, mut flags) = (0, 0);
                        loop {
                            let Some((kind, request, content)) = read_record(&mut stream).await
                            else {
                                seen.closed.fetch_add(1, SeqCst);
                                return;
                            };
                            match kind {
                                BEGIN_REQUEST => (id, flags) = (request, content[2]),
                                PARAMS => params.extend(content),
                                STDIN if content.is_empty() => break,
                                STDIN => stdin.extend(content),
                                _ => panic!("unexpected record {kind}"),
                            }
                        }
                        seen.requests.fetch_add(1, SeqCst);
                        let incoming = Incoming {
                            stream,
                            id,
                            flags,
                            connection,
                            sequence,
                            params: decode_pairs(&params),
                            stdin,
                        };
                        match handler(incoming, seen.clone()).await {
                            Some(done) if flags & KEEP_CONN != 0 => stream = done.stream,
                            _ => return,
                        }
                    }
                });
            }
        });
        (Address::Tcp("127.0.0.1".into(), port), seen)
    }

    pub fn settings(address: Address) -> config::FastCgi {
        config::FastCgi {
            address,
            root: None,
            index: "index.php".into(),
            front_controller: None,
            script_extensions: vec![".php".into()],
            params: Vec::new(),
            connect_timeout: Duration::from_secs(2),
            timeout: Duration::from_secs(5),
            max_connections: 4,
            keep_alive: true,
            check_script: true,
            intercept_errors: false,
        }
    }

    pub async fn until(condition: impl Fn() -> bool) {
        timeout(Duration::from_secs(3), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition not met");
    }

    async fn read_all(pool: &Arc<Pool>, body: Bytes, idempotent: bool) -> Result<Vec<u8>, Error> {
        let mut output = pool.request(b"", body, idempotent).await?;
        let mut all = Vec::new();
        while let Some(chunk) = output.next().await? {
            all.extend_from_slice(&chunk);
        }
        Ok(all)
    }

    #[test]
    fn params_and_records() {
        let mut params = Params::default();
        params.add(b"A", &[b"B"]);
        params.add(&[b'X'; 300], &[&[b'y'; 30000], &[b'y'; 40000]]);
        params.add(b"E", &[]);
        let encoded = params.encode();
        assert_eq!(&encoded[..4], b"\x01\x01AB");
        let expected = [
            (b"A".to_vec(), b"B".to_vec()),
            (vec![b'X'; 300], vec![b'y'; 70000]),
            (b"E".to_vec(), Vec::new()),
        ];
        assert_eq!(decode_pairs(&encoded), expected.into_iter().collect());

        params.remove(&[b'X'; 300]);
        params.join(b"E", b", ", b"1");
        params.join(b"E", b", ", b"2");
        params.join(b"N", b", ", b"3");
        params.set(b"A", b"C");
        params.set(b"S", b"4");
        params.add_shown("P", 80);
        params.add_number("L", 0);
        let pairs: Vec<_> = params
            .iter()
            .map(|(n, v)| format!("{}={}", n.escape_ascii(), v.escape_ascii()))
            .collect();
        assert_eq!(pairs, ["A=C", "E=, 1, 2", "N=3", "S=4", "P=80", "L=0"]);

        let mut out = Vec::new();
        push_record(&mut out, STDIN, 7, b"abc");
        assert_eq!(out, b"\x01\x05\x00\x07\x00\x03\x05\x00abc\0\0\0\0\0");
    }

    #[tokio::test]
    async fn reuses_connections_and_changes_request_ids() {
        for keep_alive in [true, false] {
            let (address, seen) = responder(|mut request, _| async move {
                assert_eq!(request.id as usize, request.sequence);
                let flags = [request.flags];
                request.respond(&flags).await;
                Some(request)
            })
            .await;
            let mut settings = settings(address);
            settings.keep_alive = keep_alive;
            let pool = Pool::new(&settings);
            for _ in 0..3 {
                let flags = read_all(&pool, Bytes::new(), false).await.unwrap();
                assert_eq!(flags, [u8::from(keep_alive)]);
            }
            let expected = if keep_alive { 1 } else { 3 };
            assert_eq!(seen.connections.load(SeqCst), expected);
            assert_eq!(pool.slots.free(), 4);
        }
    }

    /// 一緒に送る本文も、分けて送る本文も、そのまま届く。
    #[tokio::test]
    async fn bodies_of_any_size() {
        let (address, _) = responder(|mut request, _| async move {
            let body = std::mem::take(&mut request.stdin);
            request.respond(&body).await;
            Some(request)
        })
        .await;
        let pool = Pool::new(&settings(address));
        for size in [0, 1, JOINED_BODY, JOINED_BODY + 1, CHUNK, 3 * CHUNK + 5] {
            let body: Bytes = (0..size).map(|i| i as u8).collect();
            let echoed = read_all(&pool, body.clone(), false).await.unwrap();
            assert!(echoed == body, "{size}");
        }
    }

    #[tokio::test]
    async fn broken_protocol() {
        let cases: &[(Vec<u8>, u16)] = &[
            (b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), 502),
            (b"\x02\x06\x00\x01\x00\x00\x00\x00".to_vec(), 502),
            (record(STDOUT, 1, b"abcdef")[..11].to_vec(), 502),
            (record(9, 1, b""), 502),
            (record(STDOUT, 999, b"x"), 502),
            (record(END_REQUEST, 1, b"\0\0"), 502),
            (record(END_REQUEST, 1, &[0, 0, 0, 0, 1, 0, 0, 0]), 502),
            (record(END_REQUEST, 1, &[0, 0, 0, 0, 2, 0, 0, 0]), 503),
            (Vec::new(), 502),
        ];
        for (raw, status) in cases {
            let sent = raw.clone();
            let (address, _) = responder(move |mut request, _| {
                let sent = sent.clone();
                async move {
                    request.send(&sent).await;
                    None
                }
            })
            .await;
            let pool = Pool::new(&settings(address));
            let error = read_all(&pool, Bytes::new(), true).await.unwrap_err();
            assert_eq!(error.status(), *status, "{raw:?}: {error}");
            assert_eq!(pool.slots.free(), 4);
            assert!(pool.idle.lock().unwrap().connections.is_empty());
        }
    }

    /// 使い回した接続だけを、安全な場合に限ってやり直す。
    #[tokio::test]
    async fn stale_connection_retry() {
        // (冪等, 途中まで応答する, 成功するか, 接続数)
        for (idempotent, partial, ok, connections) in [
            (true, false, true, 2),
            (false, false, false, 1),
            (true, true, false, 1),
        ] {
            let (address, seen) = responder(move |mut request, _| async move {
                if request.connection == 1 && request.sequence == 2 {
                    if partial {
                        let id = request.id;
                        request.send(&record(STDERR, id, b"x")).await;
                    }
                    return None;
                }
                request.respond(b"ok").await;
                Some(request)
            })
            .await;
            let pool = Pool::new(&settings(address));
            read_all(&pool, Bytes::new(), true).await.unwrap();
            let second = read_all(&pool, Bytes::new(), idempotent).await;
            assert_eq!(second.is_ok(), ok, "{idempotent} {partial}");
            assert_eq!(seen.connections.load(SeqCst), connections);
            assert_eq!(pool.slots.free(), 4);
        }
    }

    #[tokio::test]
    async fn fresh_connection_is_not_retried() {
        let (address, seen) = responder(|_, _| async { None }).await;
        let pool = Pool::new(&settings(address));
        assert!(read_all(&pool, Bytes::new(), true).await.is_err());
        assert_eq!(seen.requests.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn idle_connection_closed_by_application() {
        let (address, seen) = responder(|mut request, _| async move {
            request.respond(b"ok").await;
            // 応答の直後ではなく、待機に入ってから閉じる
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                drop(request);
            });
            None
        })
        .await;
        let pool = Pool::new(&settings(address));
        read_all(&pool, Bytes::new(), false).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(read_all(&pool, Bytes::new(), false).await.unwrap(), b"ok");
        assert_eq!(seen.connections.load(SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connections_expire() {
        let (address, _) = responder(|mut request, _| async move {
            request.respond(b"ok").await;
            Some(request)
        })
        .await;
        let pool = Pool::new(&settings(address));
        read_all(&pool, Bytes::new(), false).await.unwrap();
        assert_eq!(pool.idle.lock().unwrap().connections.len(), 1);
        tokio::time::sleep(IDLE_TIMEOUT + Duration::from_secs(1)).await;
        let idle = pool.idle.lock().unwrap();
        assert!(idle.connections.is_empty() && !idle.reaping);
    }

    #[tokio::test]
    async fn timeout_and_cancellation_return_the_slot() {
        let (address, seen) = responder(|mut request, seen| async move {
            request.wait_closed(&seen).await;
            None
        })
        .await;
        let mut settings = settings(address);
        settings.max_connections = 1;
        settings.connect_timeout = Duration::from_millis(100);
        settings.timeout = Duration::from_millis(300);
        let pool = Pool::new(&settings);

        let error = read_all(&pool, Bytes::new(), true).await.unwrap_err();
        assert_eq!(error.status(), 504);
        until(|| seen.closed.load(SeqCst) == 1).await;

        let first = tokio::spawn({
            let pool = pool.clone();
            async move { read_all(&pool, Bytes::new(), true).await.map(drop) }
        });
        until(|| seen.requests.load(SeqCst) == 2).await;
        let error = read_all(&pool, Bytes::new(), true).await.unwrap_err();
        assert_eq!(error.status(), 503);

        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!(pool.slots.free(), 1);
        assert!(pool.idle.lock().unwrap().connections.is_empty());
        until(|| seen.closed.load(SeqCst) == 2).await;
        assert_eq!(seen.aborts.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn connect_failure() {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let pool = Pool::new(&settings(Address::Tcp("127.0.0.1".into(), port)));
        let error = read_all(&pool, Bytes::new(), true).await.unwrap_err();
        assert_eq!(error.status(), 502);
        assert_eq!(pool.slots.free(), 4);
    }

    #[tokio::test]
    async fn unix_socket() {
        let path = std::env::temp_dir().join(format!("fcgi-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut reply = record(STDOUT, 1, b"ok");
            reply.extend(record(END_REQUEST, 1, &[0; 8]));
            stream.write_all(&reply).await.unwrap();
            // 要求を読み切る前に閉じると RST になる
            let _ = stream.read_to_end(&mut Vec::new()).await;
        });
        let address = Address::Unix(path.to_str().unwrap().into());
        let pool = Pool::new(&settings(address));
        assert_eq!(read_all(&pool, Bytes::new(), true).await.unwrap(), b"ok");
        std::fs::remove_file(path).unwrap();
    }

    /// 入力を読み始める前に大量に出力する相手でも、詰まらない。
    #[tokio::test]
    async fn output_before_stdin_is_consumed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..60 {
                let record = record(STDOUT, 1, &[0; 60000]);
                stream.write_all(&record).await.unwrap();
            }
            let mut received = 0;
            loop {
                let (kind, _, content) = read_record(&mut stream).await.unwrap();
                if kind == STDIN {
                    if content.is_empty() {
                        break;
                    }
                    received += content.len();
                }
            }
            assert_eq!(received, 8 << 20);
            let end = record(END_REQUEST, 1, &[0; 8]);
            stream.write_all(&end).await.unwrap();
        });
        let pool = Pool::new(&settings(Address::Tcp("127.0.0.1".into(), port)));
        let body = Bytes::from(vec![1; 8 << 20]);
        let output = timeout(Duration::from_secs(10), read_all(&pool, body, false))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.len(), 60 * 60000);
    }
}
