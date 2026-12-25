//! 計測用の接続先。決まった応答を keep-alive で返すだけ。
//!
//! origin PORT THREADS
//!
//! /small 600B の JSON、/big 約 135KB のテキスト、/wait20 は 20ms 待ってから /small と同じ応答

use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn response(content_type: &str, body: &[u8]) -> &'static [u8] {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Date: Thu, 24 Dec 2026 00:00:00 GMT\r\nServer: origin\r\nCache-Control: no-cache\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out.leak()
}

/// 圧縮率が実際の文書に近くなるよう、限られた語を不規則に並べる
fn text(size: usize) -> Vec<u8> {
    let mut state = 1u64;
    let mut random = |below: u64| {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) % below
    };
    let words: Vec<Vec<u8>> = (0..2000)
        .map(|_| {
            (0..2 + random(9))
                .map(|_| b'a' + random(26) as u8)
                .collect()
        })
        .collect();
    let mut out = Vec::with_capacity(size + 16);
    while out.len() < size {
        // 小さい番号ほどよく出る
        let word = random(2000) * random(2000) / 2000;
        out.extend_from_slice(&words[word as usize]);
        out.push(if random(12) == 0 { b'\n' } else { b' ' });
    }
    out.truncate(size);
    out
}

async fn serve(mut stream: TcpStream, small: &[u8], big: &[u8]) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let mut buffer = vec![0; 16 * 1024];
    let mut filled = 0;
    loop {
        let end = loop {
            if let Some(i) = memchr::memmem::find(&buffer[..filled], b"\r\n\r\n") {
                break i + 4;
            }
            match stream.read(&mut buffer[filled..]).await? {
                0 => return Ok(()),
                n => filled += n,
            }
        };
        let body = match &buffer[..end] {
            head if head.starts_with(b"GET /big") => big,
            head if head.starts_with(b"GET /wait20") => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                small
            }
            _ => small,
        };
        buffer.copy_within(end..filled, 0);
        filled -= end;
        stream.write_all(body).await?;
    }
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let port: u16 = args[0].parse().expect("port");
    let threads: usize = args[1].parse().expect("threads");
    let small = response("application/json", &[b'a'; 600]);
    let big = response("text/plain; charset=utf-8", &text(135_000));
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime
        .worker_threads(threads)
        .enable_all()
        .build()?
        .block_on(async {
            let listener = TcpListener::bind(("127.0.0.1", port)).await?;
            loop {
                let (stream, _) = listener.accept().await?;
                tokio::spawn(serve(stream, small, big));
            }
        })
}
