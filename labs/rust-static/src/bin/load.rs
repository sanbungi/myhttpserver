//! keep-alive の負荷生成。応答のステータスと本文の長さを毎回確かめる。
//!
//! load PORT PATH SECONDS CONNECTIONS THREADS [ACCEPT_ENCODING]

use std::io;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 1µs 刻み。最後の枠は 1 秒以上
const BUCKETS: usize = 1_000_001;

struct Totals {
    latency: Vec<u32>,
    bytes: u64,
}

async fn connection(
    port: u16,
    request: Vec<u8>,
    warm: Instant,
    end: Instant,
) -> io::Result<Totals> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.set_nodelay(true)?;
    let mut totals = Totals {
        latency: vec![0; BUCKETS],
        bytes: 0,
    };
    let mut buffer = vec![0u8; 256 * 1024];
    let mut expected = None;
    loop {
        let started = Instant::now();
        if started >= end {
            return Ok(totals);
        }
        stream.write_all(&request).await?;
        let mut filled = 0;
        let head_end = loop {
            let n = stream.read(&mut buffer[filled..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            filled += n;
            if let Some(i) = memchr::memmem::find(&buffer[..filled], b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = std::str::from_utf8(&buffer[..head_end]).map_err(io::Error::other)?;
        if !head.starts_with("HTTP/1.1 200 ") {
            return Err(io::Error::other(head.to_owned()));
        }
        let length = head
            .split("\r\n")
            .find_map(|line| {
                let (name, value) = line.split_once(": ")?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.parse::<usize>().ok())?
            })
            .ok_or_else(|| io::Error::other("no Content-Length"))?;
        if *expected.get_or_insert(length) != length {
            return Err(io::Error::other("length changed between responses"));
        }
        let mut remaining = (head_end + length)
            .checked_sub(filled)
            .ok_or_else(|| io::Error::other("more data than Content-Length"))?;
        while remaining > 0 {
            let size = remaining.min(buffer.len());
            let n = stream.read(&mut buffer[..size]).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            remaining -= n;
        }
        if started >= warm {
            let micros = started.elapsed().as_micros() as usize;
            totals.latency[micros.min(BUCKETS - 1)] += 1;
            totals.bytes += length as u64;
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |i: usize| args[i].parse::<usize>().expect("number");
    let (port, path, connections, threads) = (number(0) as u16, &args[1], number(3), number(4));
    let seconds: f64 = args[2].parse().expect("seconds");
    let encoding = args.get(5).map_or("identity", String::as_str);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: load/1.0\r\n\
         Accept: */*\r\nAccept-Encoding: {encoding}\r\n\r\n"
    )
    .into_bytes();

    // 起動直後の接続確立と最初の圧縮は数えない
    let warm = Instant::now() + Duration::from_millis(500);
    let end = warm + Duration::from_secs_f64(seconds);
    let mut latency = vec![0u64; BUCKETS];
    let (mut bytes, mut failures) = (0, 0);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|thread| {
                let share = (thread..connections).step_by(threads).count();
                let request = &request;
                scope.spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build();
                    runtime.unwrap().block_on(async move {
                        let tasks: Vec<_> = (0..share)
                            .map(|_| tokio::spawn(connection(port, request.clone(), warm, end)))
                            .collect();
                        let mut results = Vec::new();
                        for task in tasks {
                            results.push(task.await.expect("load task does not panic"));
                        }
                        results
                    })
                })
            })
            .collect();
        for result in workers.into_iter().flat_map(|w| w.join().unwrap()) {
            match result {
                Ok(totals) => {
                    bytes += totals.bytes;
                    for (sum, count) in latency.iter_mut().zip(&totals.latency) {
                        *sum += u64::from(*count);
                    }
                }
                Err(e) => {
                    failures += 1;
                    eprintln!("connection failed: {e}");
                }
            }
        }
    });

    let total: u64 = latency.iter().sum();
    let percentile = |p: f64| {
        let rank = (total as f64 * p) as u64;
        let mut seen = 0;
        let bucket = latency.iter().position(|count| {
            seen += count;
            seen > rank
        });
        bucket.unwrap_or(0) as f64 / 1000.0
    };
    println!(
        "{:.0} req/s {:.0} MB/s p50={:.3}ms p99={:.3}ms p99.9={:.3}ms failures={failures}",
        total as f64 / seconds,
        bytes as f64 / seconds / 1e6,
        percentile(0.5),
        percentile(0.99),
        percentile(0.999),
    );
    std::process::exit(i32::from(failures > 0 || total == 0));
}
