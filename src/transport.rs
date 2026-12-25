//! 平文と TLS の接続を同じように扱う。

use std::fs::File;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use log::warn;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::{TcpStream, UnixStream};
use tokio::time::{Instant, Sleep, sleep, timeout_at};

use crate::sealed;

/// 受信しないクライアントが接続を占有できる時間。
/// この間に MIN_PROGRESS 以上受け取っていれば、遅いだけとみなして待ち続ける
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
pub const MIN_PROGRESS: u64 = 16 * 1024;

/// 時間切れ。
#[derive(Debug, PartialEq)]
pub struct Expired;

impl From<Expired> for io::Error {
    fn from(_: Expired) -> Self {
        io::ErrorKind::TimedOut.into()
    }
}

/// tokio の timeout と同じ。ただし、待たずに終わる処理では時計もタイマーも使わない。
pub async fn within<F: Future>(limit: Duration, future: F) -> Result<F::Output, Expired> {
    let mut future = pin!(future);
    let mut timer = pin!(None::<Sleep>);
    poll_fn(|cx| {
        if let Poll::Ready(output) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(output));
        }
        if timer.is_none() {
            timer.set(Some(sleep(limit)));
        }
        let timer = timer.as_mut().as_pin_mut().expect("the timer is set");
        timer.poll(cx).map(|()| Err(Expired))
    })
    .await
}

/// 期限が延び続ける待ち。
///
/// 延びるたびにタイマーを登録し直すと、全スレッドで共有する表の lock を取り合う。
/// 古い期限のまま鳴らせて、そのとき新しい期限まで掛け直す。
pub struct Alarm {
    sleep: Pin<Box<Sleep>>,
    /// タイマーに渡してある waker
    waker: Option<Waker>,
}

impl Alarm {
    pub fn new() -> Self {
        Self {
            sleep: Box::pin(sleep(Duration::ZERO)),
            waker: None,
        }
    }

    /// deadline を過ぎたら Ready。deadline は呼ぶたびに変えてよい。
    pub fn poll(&mut self, cx: &mut Context<'_>, deadline: Instant) -> Poll<()> {
        let known = |waker: &Waker| waker.will_wake(cx.waker());
        if self.waker.as_ref().is_some_and(known)
            && self.sleep.deadline() <= deadline
            && !self.sleep.is_elapsed()
        {
            return Poll::Pending;
        }
        loop {
            if self.waker.is_none() || self.sleep.is_elapsed() || self.sleep.deadline() > deadline {
                self.sleep.as_mut().reset(deadline);
            }
            self.waker = Some(cx.waker().clone());
            if self.sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            if self.sleep.deadline() >= deadline {
                return Poll::Ready(());
            }
        }
    }
}

pub trait Transport: AsyncRead + AsyncWrite + Unpin + Send {
    fn socket(&self) -> BorrowedFd<'_>;

    /// 書いたものがそのまま相手に届く接続なら、そのソケット。
    fn plain(&self) -> Option<&TcpStream> {
        None
    }

    /// ソケットから読み終えていて、まだ渡していないデータがあるか。
    fn has_leftover(&mut self) -> bool {
        false
    }
}

impl Transport for TcpStream {
    fn socket(&self) -> BorrowedFd<'_> {
        self.as_fd()
    }

    fn plain(&self) -> Option<&TcpStream> {
        Some(self)
    }
}

impl Transport for UnixStream {
    fn socket(&self) -> BorrowedFd<'_> {
        self.as_fd()
    }
}

impl Transport for tokio_rustls::server::TlsStream<TcpStream> {
    fn socket(&self) -> BorrowedFd<'_> {
        self.get_ref().0.as_fd()
    }
}

impl<S: Transport> Transport for tokio_rustls::client::TlsStream<S> {
    fn socket(&self) -> BorrowedFd<'_> {
        self.get_ref().0.socket()
    }

    fn has_leftover(&mut self) -> bool {
        // 復号済みのデータは rustls の中にあり、ソケットを見ても分からない
        let state = self.get_mut().1.process_new_packets();
        state.map_or(true, |s| {
            s.plaintext_bytes_to_read() > 0 || s.peer_has_closed()
        })
    }
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn socket(&self) -> BorrowedFd<'_> {
        (**self).socket()
    }
}

/// 最後にデータを読んだ時刻を覚える。
pub struct Watched<S> {
    stream: S,
    pub last: Arc<LastRead>,
}

pub struct LastRead(Mutex<Instant>);

impl LastRead {
    pub fn elapsed(&self) -> Duration {
        self.0.lock().unwrap().elapsed()
    }
}

impl<S> Watched<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            last: Arc::new(LastRead(Mutex::new(Instant::now()))),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        if result.is_ready() {
            *self.last.0.lock().unwrap() = Instant::now();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// 送信をまとめる層。h2 は 1 フレームごとに書いて flush するので、そのまま通すと、
/// 小さな応答の 1 つずつに暗号化とシステムコールがかかる。
///
/// 書いたものは溜めておき、`Batch::flush` か、溜まりすぎたときに送る。どちらも同じタスクから呼ぶ。
pub struct Batched<S>(Arc<Mutex<Pending<S>>>);

/// `Batched` に溜めたものを送る側。
pub struct Batch<S>(Arc<Mutex<Pending<S>>>);

struct Pending<S> {
    stream: S,
    /// 送り終えると手放すので、待機中の接続は領域を持たない
    data: Vec<u8>,
    sent: usize,
    /// flush を後回しにするか
    lazy: bool,
}

/// これ以上は溜めない。TLS のレコード 2 つ分
const BATCH: usize = 32 * 1024;

pub fn batched<S: Transport>(stream: S) -> (Batched<S>, Batch<S>) {
    let pending = Arc::new(Mutex::new(Pending {
        stream,
        data: Vec::new(),
        sent: 0,
        lazy: false,
    }));
    (Batched(pending.clone()), Batch(pending))
}

impl<S: Transport> Pending<S> {
    fn left(&self) -> usize {
        self.data.len() - self.sent
    }

    /// 溜めたものが limit を下回るまで送る。
    fn drain(&mut self, cx: &mut Context<'_>, limit: usize) -> Poll<io::Result<()>> {
        while self.left() > 0 && self.left() >= limit {
            let stream = Pin::new(&mut self.stream);
            match ready!(stream.poll_write(cx, &self.data[self.sent..]))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => self.sent += n,
            }
        }
        if self.left() == 0 {
            (self.data, self.sent) = (Vec::new(), 0);
        }
        Poll::Ready(Ok(()))
    }

    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx, 0))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn write(&mut self, cx: &mut Context<'_>, parts: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx, BATCH))?;
        if self.sent > 0 {
            self.data.drain(..self.sent);
            self.sent = 0;
        }
        if self.data.capacity() == 0 {
            self.data.reserve(BATCH);
        }
        let before = self.data.len();
        for part in parts {
            let room = BATCH - self.data.len();
            self.data.extend_from_slice(&part[..part.len().min(room)]);
        }
        Poll::Ready(Ok(self.data.len() - before))
    }
}

impl<S: Transport> Batch<S> {
    /// ここから先は、明示的に flush するまで溜める。
    pub fn begin(&self) {
        self.0.lock().unwrap().lazy = true;
    }

    /// 溜めたものを送る。Pending なら、送れるようになったときに起こす。
    pub fn flush(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.lock().unwrap().flush(cx)
    }

    /// まだカーネルに渡していない量。
    pub fn left(&self) -> u64 {
        self.0.lock().unwrap().left() as u64
    }
}

impl<S: Transport> AsyncRead for Batched<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0.lock().unwrap().stream).poll_read(cx, buffer)
    }
}

impl<S: Transport> AsyncWrite for Batched<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.lock().unwrap().write(cx, &[IoSlice::new(data)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        parts: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.0.lock().unwrap().write(cx, parts)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut pending = self.0.lock().unwrap();
        match pending.lazy {
            true => Poll::Ready(Ok(())),
            false => pending.flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut pending = self.0.lock().unwrap();
        ready!(pending.flush(cx))?;
        Pin::new(&mut pending.stream).poll_shutdown(cx)
    }
}

/// カーネルが抱えていて、相手がまだ受け取っていない量。
pub fn unsent(tcp: &impl AsRawFd) -> u64 {
    let mut queued: libc::c_int = 0;
    // SAFETY: TIOCOUTQ は渡した c_int に書くだけ
    let result = unsafe { libc::ioctl(tcp.as_raw_fd(), libc::TIOCOUTQ, &raw mut queued) };
    if result == 0 { queued.max(0) as u64 } else { 0 }
}

/// すべて書いて flush する。相手が受信を続けている間は、遅くても期限を延ばす。
pub async fn write_all<S: Transport + ?Sized>(
    stream: &mut S,
    mut parts: &mut [IoSlice<'_>],
) -> io::Result<()> {
    IoSlice::advance_slices(&mut parts, 0);
    let socket = stream.socket().as_raw_fd();
    send_all(socket, |cx| {
        let mut stream = Pin::new(&mut *stream);
        if parts.is_empty() {
            return stream.poll_flush(cx).map_ok(|()| None);
        }
        let written = ready!(stream.as_mut().poll_write_vectored(cx, parts))?;
        IoSlice::advance_slices(&mut parts, written);
        Poll::Ready(Ok(Some(written)))
    })
    .await
}

/// head に続けて、file の offset から length バイトを、写さずに送る。
pub async fn send_file(
    stream: &TcpStream,
    mut head: &[u8],
    file: BorrowedFd<'_>,
    mut offset: u64,
    length: u64,
) -> io::Result<()> {
    let end = offset + length;
    send_all(stream.as_raw_fd(), |cx| {
        if !head.is_empty() {
            let sent = ready!(poll_send_head(stream, cx, head))?;
            head = &head[sent..];
            return Poll::Ready(Ok(Some(sent)));
        }
        if offset == end {
            return Poll::Ready(Ok(None));
        }
        let left = end - offset;
        let send = || sealed::send(stream, file, &mut offset, left);
        poll_send(stream, cx, send).map_ok(Some)
    })
    .await
}

/// 1 度に別スレッドへ任せる量。送信の列が途切れないよう、Linux の送信バッファの上限に合わせる
const DISK_CHUNK: u64 = 4 * 1024 * 1024;

/// `send_file` と同じ。ディスクを待つことがあるので、送るのは別スレッドに任せる。
/// sent は送った本文の量だけ進む。
pub async fn send_disk_file(
    stream: &TcpStream,
    mut head: &[u8],
    file: File,
    mut offset: u64,
    length: u64,
    sent: &mut u64,
) -> io::Result<()> {
    let socket = stream.as_raw_fd();
    send_all(socket, |cx| {
        if head.is_empty() {
            return Poll::Ready(Ok(None));
        }
        let done = ready!(poll_send_head(stream, cx, head))?;
        head = &head[done..];
        Poll::Ready(Ok(Some(done)))
    })
    .await?;
    // 取り消された後も、別スレッドは動いていることがある。番号が使い回された
    // 別の接続に書かないよう、自分の記述子を持たせる
    let shared = Arc::new((stream.as_fd().try_clone_to_owned()?, file));
    let end = offset + length;
    while offset < end {
        let shared = shared.clone();
        let count = (end - offset).min(DISK_CHUNK);
        let sending = move || {
            let mut next = offset;
            sealed::send(&shared.0, shared.1.as_fd(), &mut next, count)
        };
        let done = match tokio::task::spawn_blocking(sending).await? {
            // 配信中に切り詰められた。広告した長さは満たせない
            Ok(0) => {
                warn!("a file became shorter while it was being sent");
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Ok(done) => done as u64,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            Err(e) => return Err(e),
        };
        offset += done;
        *sent += done;
        if done < count {
            // 少し空くたびに送ると、細切れになって遅い
            let wait = |cx: &mut Context<'_>| {
                poll_send(stream, cx, || is_writable(stream)).map_ok(|_| None)
            };
            send_all(socket, wait).await?;
        }
    }
    Ok(())
}

/// 送信の領域が十分に空いていなければ WouldBlock。tokio の覚えている状態ではなく、今のソケットを調べる。
fn is_writable(stream: &TcpStream) -> io::Result<usize> {
    let mut state = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: state は 1 つだけの配列とみなせる
    match unsafe { libc::poll(&raw mut state, 1, 0) } {
        0 => Err(io::ErrorKind::WouldBlock.into()),
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(1),
    }
}

/// 続きがあると伝え、本文と同じパケットに載せる。
fn poll_send_head(
    stream: &TcpStream,
    cx: &mut Context<'_>,
    head: &[u8],
) -> Poll<io::Result<usize>> {
    let flags = libc::MSG_MORE | libc::MSG_NOSIGNAL;
    let socket = socket2::SockRef::from(stream);
    poll_send(stream, cx, || socket.send_with_flags(head, flags))
}

fn poll_send(
    stream: &TcpStream,
    cx: &mut Context<'_>,
    mut send: impl FnMut() -> io::Result<usize>,
) -> Poll<io::Result<usize>> {
    loop {
        ready!(stream.poll_write_ready(cx))?;
        match stream.try_io(Interest::WRITABLE, &mut send) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            result => return Poll::Ready(result),
        }
    }
}

/// step が None を返すまで続ける。step は途中なら送った量を返す。
async fn send_all(
    socket: RawFd,
    mut step: impl FnMut(&mut Context<'_>) -> Poll<io::Result<Option<usize>>>,
) -> io::Result<()> {
    let mut written = 0;
    // (期限, そのとき届いていた量)。初めて詰まるまでは時計も見ない
    let mut watch: Option<(Instant, i64)> = None;
    loop {
        let first = poll_fn(|cx| Poll::Ready(step(cx))).await;
        let done = if let Poll::Ready(done) = first {
            done?
        } else {
            let received = || written - unsent(&socket) as i64;
            let (deadline, before) =
                *watch.get_or_insert_with(|| (Instant::now() + WRITE_TIMEOUT, received()));
            match timeout_at(deadline, poll_fn(&mut step)).await {
                Ok(done) => done?,
                Err(_) => {
                    let now = received();
                    if now - before < MIN_PROGRESS as i64 {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    watch = Some((Instant::now() + WRITE_TIMEOUT, now));
                    continue;
                }
            }
        };
        match done {
            None => return Ok(()),
            Some(0) => return Err(io::ErrorKind::WriteZero.into()),
            Some(n) => written += n as i64,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::sleep;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn alarms_ring_at_the_latest_deadline() {
        let (start, second) = (Instant::now(), Duration::from_secs(1));
        let mut alarm = Alarm::new();
        // 延びた後に早まった期限にも従う
        for seconds in [10, 20, 2] {
            let deadline = start + seconds * second;
            let ring = poll_fn(|cx| Poll::Ready(alarm.poll(cx, deadline))).await;
            assert!(ring.is_pending());
        }
        poll_fn(|cx| alarm.poll(cx, start + 2 * second)).await;
        assert_eq!(start.elapsed().as_secs(), 2);
        // 掛け直していないタイマーが鳴っても、延びた期限までは待つ
        let mut deadline = start + 5 * second;
        assert!(
            poll_fn(|cx| Poll::Ready(alarm.poll(cx, deadline)))
                .await
                .is_pending()
        );
        deadline += 10 * second;
        poll_fn(|cx| alarm.poll(cx, deadline)).await;
        assert_eq!(start.elapsed().as_secs(), 15);
    }

    #[tokio::test(start_paused = true)]
    async fn within_a_limit() {
        let second = Duration::from_secs(1);
        assert_eq!(within(second, async { 1 }).await, Ok(1));
        assert_eq!(within(second * 2, sleep(second)).await, Ok(()));
        assert_eq!(within(second, sleep(second * 2)).await, Err(Expired));
    }

    const TOTAL: usize = 4 * 1024 * 1024;

    /// `pause` おきに 64KB ずつ読む相手に TOTAL バイト送る。
    async fn send_to(pause: Option<Duration>) -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpSocket::new_v4().unwrap();
        client.set_recv_buffer_size(32 * 1024).unwrap();
        let client = client.connect(listener.local_addr().unwrap()).await;
        let (mut server, mut client) = (listener.accept().await.unwrap().0, client.unwrap());
        socket2::SockRef::from(&server)
            .set_send_buffer_size(64 * 1024)
            .unwrap();
        let reader = tokio::spawn(async move {
            let mut buffer = vec![0; 64 * 1024];
            let mut left = TOTAL;
            while left > 0 {
                match pause {
                    Some(pause) => sleep(pause).await,
                    None => std::future::pending().await,
                }
                let size = left.min(buffer.len());
                client.read_exact(&mut buffer[..size]).await.unwrap();
                left -= size;
            }
        });
        let body = vec![b'x'; TOTAL];
        let mut parts = [IoSlice::new(b"head"), IoSlice::new(&body[4..])];
        let result = write_all(&mut server, &mut parts).await;
        if result.is_ok() {
            reader.await.unwrap();
        }
        result
    }

    /// 5000 バイトの応答の後ろに extra を続けて送る TLS の相手から、5000 バイトだけ読む。
    async fn leftover_after(extra: &'static [u8]) -> bool {
        use tokio::io::AsyncWriteExt;
        use tokio_rustls::rustls::pki_types::{PrivateKeyDer, ServerName};
        use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};

        let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
        let mut roots = RootCertStore::empty();
        roots.add(made.cert.der().clone()).unwrap();
        let server = ServerConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key)
            .unwrap();
        let client = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
            let tcp = listener.accept().await.unwrap().0;
            let mut stream = acceptor.accept(tcp).await.unwrap();
            stream.read_u8().await.unwrap();
            stream
                .write_all(&[&[b'x'; 5000], extra].concat())
                .await
                .unwrap();
            stream.flush().await.unwrap();
            stream
        });
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client));
        let tcp = TcpStream::connect(address).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut stream = connector.connect(name, tcp).await.unwrap();
        stream.write_u8(1).await.unwrap();
        stream.flush().await.unwrap();
        stream.read_exact(&mut [0; 5000]).await.unwrap();
        let _open = serving.await.unwrap();
        stream.has_leftover()
    }

    #[tokio::test]
    async fn decrypted_leftovers_are_noticed() {
        assert!(!leftover_after(b"").await);
        assert!(leftover_after(b"HTTP/1.1 200 OK\r\n\r\n").await);
    }

    #[tokio::test]
    async fn batches_are_sent_together_and_in_order() {
        use tokio::io::AsyncWriteExt;

        let (server, mut client) = UnixStream::pair().unwrap();
        let (mut stream, batch) = batched(server);
        // 始めるまでは、flush すればすぐに届く
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        client.read_exact(&mut [0; 5]).await.unwrap();

        batch.begin();
        stream.write_all(b"ab").await.unwrap();
        stream.flush().await.unwrap();
        let parts = [IoSlice::new(b"cd"), IoSlice::new(b"ef")];
        assert_eq!(stream.write_vectored(&parts).await.unwrap(), 4);
        assert_eq!(batch.left(), 6);
        let mut buffer = [0; 64];
        let early = client.try_read(&mut buffer).unwrap_err();
        assert_eq!(early.kind(), io::ErrorKind::WouldBlock);
        poll_fn(|cx| batch.flush(cx)).await.unwrap();
        assert_eq!(client.read(&mut buffer).await.unwrap(), 6);
        assert_eq!(&buffer[..6], b"abcdef");
        // 待機中の接続は、領域を持たない
        let pending = |batch: &Batch<_>| batch.0.lock().unwrap().data.capacity();
        assert_eq!((batch.left(), pending(&batch)), (0, 0));

        // 相手が読まない間は、上限までしか溜めない
        let sent: Vec<u8> = (0..TOTAL).map(|i| (i / 7) as u8).collect();
        let mut written = 0;
        while let Poll::Ready(result) = poll_fn(|cx| {
            let rest = &sent[written..];
            Poll::Ready(Pin::new(&mut stream).poll_write(cx, &rest[..rest.len().min(9000)]))
        })
        .await
        {
            written += result.unwrap();
        }
        assert!(written < TOTAL && batch.left() <= BATCH as u64);
        assert!(pending(&batch) <= 2 * BATCH);

        let rest = sent.clone();
        let writer = tokio::spawn(async move {
            stream.write_all(&rest[written..]).await.unwrap();
            // 溜まっている分も送ってから閉じる
            stream.shutdown().await.unwrap();
        });
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();
        assert!(received == sent);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_readers_are_kept_and_stuck_ones_dropped() {
        let started = Instant::now();
        send_to(Some(Duration::from_secs(10))).await.unwrap();
        assert!(started.elapsed() > 5 * WRITE_TIMEOUT);

        let started = Instant::now();
        let error = send_to(None).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed().as_secs(), WRITE_TIMEOUT.as_secs());
    }
}
