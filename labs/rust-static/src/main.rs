//! HTTP/1.1 の静的配信と proxy の速度を Python 版と比べるための試作。
//!
//! HCL、応答キャッシュ、FastCGI、TLS、HTTP/2・3、管理 CLI は無い。

mod cache;
mod files;
mod http1;
mod log;
mod proxy;
mod request;
mod target;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, mpsc, watch};

const GRACEFUL_TIMEOUT: Duration = Duration::from_secs(30);

pub struct App {
    root: Vec<u8>,
    index: Vec<String>,
    cache: cache::FileCache,
    proxies: Vec<proxy::Route>,
    log: Option<log::AccessLog>,
    requests: AtomicU64,
    bytes_sent: AtomicU64,
}

struct Options {
    host: String,
    port: u16,
    webroot: PathBuf,
    workers: usize,
    index: Vec<String>,
    access_log: Option<PathBuf>,
    max_connections: usize,
    max_connections_per_ip: usize,
    max_file_size: u64,
    revalidate_ms: u64,
    proxies: Vec<String>,
}

const USAGE: &str = "usage: rust-static --http-port PORT --webroot DIR [--host IP] [--workers N] \
[--index A,B] [--access-log FILE] [--max-connections N] [--max-connections-per-ip N] \
[--max-file-size BYTES] [--revalidate-ms MS] \
[--proxy PREFIX=http://HOST:PORT/PATH[,timeout=MSms]]...";

fn parse_options() -> Result<Options, String> {
    let mut options = Options {
        host: "127.0.0.1".into(),
        port: 0,
        webroot: PathBuf::new(),
        workers: 1,
        index: vec!["index.html".into()],
        access_log: None,
        max_connections: 1024,
        max_connections_per_ip: 20,
        max_file_size: 8 * 1024 * 1024,
        revalidate_ms: 1000,
        proxies: Vec::new(),
    };
    let mut args = std::env::args().skip(1);
    while let Some(name) = args.next() {
        let value = args.next().ok_or_else(|| format!("{name} needs a value"))?;
        let number = || value.parse::<u64>().map_err(|e| format!("{name}: {e}"));
        match name.as_str() {
            "--host" => options.host = value,
            "--http-port" => options.port = value.parse().map_err(|e| format!("{name}: {e}"))?,
            "--webroot" => options.webroot = value.into(),
            "--workers" => options.workers = number()?.max(1) as usize,
            "--index" => options.index = value.split(',').map(str::to_owned).collect(),
            "--access-log" => options.access_log = Some(value.into()),
            "--max-connections" => options.max_connections = number()? as usize,
            "--max-connections-per-ip" => options.max_connections_per_ip = number()? as usize,
            "--max-file-size" => options.max_file_size = number()?,
            "--revalidate-ms" => options.revalidate_ms = number()?,
            "--proxy" => options.proxies.push(value),
            _ => return Err(format!("unknown option {name}")),
        }
    }
    if options.port == 0 || !options.webroot.is_dir() {
        return Err("--http-port and an existing --webroot are required".into());
    }
    Ok(options)
}

fn main() -> io::Result<()> {
    let options = parse_options().unwrap_or_else(|e| {
        eprintln!("{e}\n{USAGE}");
        std::process::exit(2);
    });
    let mut runtime = match options.workers {
        1 => tokio::runtime::Builder::new_current_thread(),
        n => {
            let mut builder = tokio::runtime::Builder::new_multi_thread();
            builder.worker_threads(n);
            builder
        }
    };
    runtime.enable_all().build()?.block_on(serve(options))
}

async fn serve(options: Options) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let (log, writer) = match options.access_log {
        Some(path) => {
            let (log, writer) = log::AccessLog::open(path)?;
            (Some(log), Some(writer))
        }
        None => (None, None),
    };
    let root = options.webroot.canonicalize()?;
    let slots = Arc::new(Semaphore::new(proxy::MAX_CONNECTIONS * options.workers));
    let proxies = options.proxies.iter();
    let proxies = proxies.map(|spec| proxy::Route::parse(spec, &slots));
    let proxies = proxies
        .collect::<Result<_, _>>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let app = Arc::new(App {
        proxies,
        root: root.as_os_str().as_bytes().to_vec(),
        index: options.index,
        cache: cache::FileCache::new(
            256 * 1024 * 1024,
            options.max_file_size,
            Duration::from_millis(options.revalidate_ms),
        ),
        log,
        requests: AtomicU64::new(0),
        bytes_sent: AtomicU64::new(0),
    });
    let limits = Arc::new(Limits {
        max_total: options.max_connections,
        max_per_ip: options.max_connections_per_ip,
        max_upstream_per_ip: proxy::MAX_PER_IP * options.workers,
        total: AtomicUsize::new(0),
        per_ip: Mutex::default(),
    });

    let listener = TcpListener::bind((options.host.as_str(), options.port)).await?;
    eprintln!(
        "Serving {} on http://{}",
        root.display(),
        listener.local_addr()?
    );
    let (stop, stopping) = watch::channel(false);
    // 全接続が sender を落とすと、receiver が終わる
    let (alive, mut finished) = mpsc::channel::<()>(1);
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        };
        match accepted {
            Ok((stream, address)) => {
                let Some(permit) = Limits::admit(&limits, &stream, address) else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let ip = address.ip().to_string();
                let connection = http1::Connection::new(
                    app.clone(),
                    stream,
                    ip,
                    permit.2.clone(),
                    stopping.clone(),
                );
                let alive = alive.clone();
                tokio::spawn(async move {
                    let _guards = (permit, alive);
                    // 切断やタイムアウトは正常な終わり方
                    let _ = connection.run().await;
                });
            }
            Err(e) => {
                // ファイル記述子の不足など。待てば解消しうる
                eprintln!("accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    drop(listener);
    let _ = stop.send(true);
    drop(alive);
    let _ = tokio::time::timeout(GRACEFUL_TIMEOUT, finished.recv()).await;
    eprintln!(
        "stopped: requests={} bytes={}",
        app.requests.load(Relaxed),
        app.bytes_sent.load(Relaxed)
    );
    // 接続がすべて終わっていれば、ここで送信側が消えてログの書き込みも終わる
    if Arc::into_inner(app).is_some()
        && let Some(writer) = writer
    {
        let _ = writer.join();
    }
    Ok(())
}

struct Limits {
    max_total: usize,
    max_per_ip: usize,
    max_upstream_per_ip: usize,
    total: AtomicUsize,
    /// 接続数と、upstream への同時実行枠
    per_ip: Mutex<HashMap<IpAddr, (usize, Arc<Semaphore>)>>,
}

struct Permit(Arc<Limits>, IpAddr, Arc<Semaphore>);

impl Limits {
    fn admit(this: &Arc<Self>, stream: &TcpStream, address: SocketAddr) -> Option<Permit> {
        let ip = address.ip();
        let mut per_ip = this.per_ip.lock().unwrap();
        let new = || (0, Arc::new(Semaphore::new(this.max_upstream_per_ip)));
        let (count, gate) = per_ip.entry(ip).or_insert_with(new);
        *count += 1;
        this.total.fetch_add(1, Relaxed);
        let status = if this.total.load(Relaxed) > this.max_total {
            503
        } else if *count > this.max_per_ip {
            429
        } else {
            0
        };
        let gate = gate.clone();
        drop(per_ip);
        // 断る場合も、drop で数を戻す
        let permit = Permit(this.clone(), ip, gate);
        if status == 0 {
            return Some(permit);
        }
        let reason = files::reason(status);
        let refusal = format!(
            "HTTP/1.1 {status} {reason}\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.try_write(refusal.as_bytes());
        None
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.total.fetch_sub(1, Relaxed);
        let mut per_ip = self.0.per_ip.lock().unwrap();
        if let Some((count, _)) = per_ip.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                per_ip.remove(&self.1);
            }
        }
    }
}
