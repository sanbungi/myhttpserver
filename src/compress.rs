//! 応答の圧縮。

use std::io::Write;

use bytes::Bytes;

pub const MIN_SIZE: usize = 128;
/// これを超える本文は、ほかの接続を待たせないよう別スレッドで圧縮する
const INLINE_SIZE: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Encoding {
    Gzip,
    Zstd,
}

impl Encoding {
    pub fn name(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Level {
    /// 使い回す結果。時間をかけて小さくする
    Cached,
    Dynamic,
}

pub async fn compress(body: Bytes, encoding: Encoding, level: Level) -> Bytes {
    if body.len() <= INLINE_SIZE {
        return compress_now(&body, encoding, level);
    }
    let task = tokio::task::spawn_blocking(move || compress_now(&body, encoding, level));
    task.await.expect("compression does not panic")
}

fn compress_now(body: &[u8], encoding: Encoding, level: Level) -> Bytes {
    let (zstd_level, gzip_level) = match level {
        Level::Cached => (9, 6),
        // zlib-rs の 1 は速さ優先で、zlib の 1 より 2 割ほど大きくなる
        Level::Dynamic => (3, 2),
    };
    match encoding {
        Encoding::Zstd => zstd::bulk::compress(body, zstd_level).expect("zstd to memory"),
        Encoding::Gzip => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(gzip_level));
            encoder.write_all(body).expect("gzip to memory");
            encoder.finish().expect("gzip to memory")
        }
    }
    .into()
}

/// Accept-Encoding で許されたもののうち、methods の先頭に近いもの。
pub fn preferred(accept: &[u8], methods: &[Encoding]) -> Option<Encoding> {
    if accept.is_empty() || accept.len() > 256 {
        return None;
    }
    let quality = |wanted: &str| -> Option<f32> {
        let mut found = None;
        for item in accept.split(|&b| b == b',') {
            let (name, params) = match memchr::memchr(b';', item) {
                Some(i) => (&item[..i], &item[i + 1..]),
                None => (item, &b""[..]),
            };
            if name.trim_ascii().eq_ignore_ascii_case(wanted.as_bytes()) {
                let given = memchr::memchr(b'=', params).map(|i| params.split_at(i));
                found = Some(match given {
                    Some((key, value)) if key.trim_ascii().eq_ignore_ascii_case(b"q") => {
                        let value = std::str::from_utf8(value[1..].trim_ascii());
                        value.ok().and_then(|v| v.parse().ok()).unwrap_or(0.0)
                    }
                    _ => 1.0,
                });
            }
        }
        found
    };
    let accepted =
        |e: &Encoding| quality(e.name()).unwrap_or_else(|| quality("*").unwrap_or(0.0)) > 0.0;
    methods.iter().copied().find(accepted)
}

/// 圧縮で小さくなる種類か。content_type は大文字を含んでもよい。
pub fn is_compressible(content_type: &[u8]) -> bool {
    let starts = |prefix: &str| {
        content_type
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    };
    // event-stream は 1 件ずつ届くことに意味がある
    !starts("text/event-stream")
        && [
            "text/",
            "application/javascript",
            "application/json",
            "application/xml",
            "application/xhtml",
            "application/manifest+json",
            "application/rss+xml",
            "application/atom+xml",
            "application/wasm",
            "image/svg+xml",
            "font/ttf",
            "font/otf",
            "application/vnd.ms-fontobject",
        ]
        .into_iter()
        .any(starts)
}

#[cfg(test)]
mod tests {
    use super::{Encoding::*, is_compressible, preferred};

    #[test]
    fn negotiation() {
        let both = [Gzip, Zstd];
        for (accept, expected) in [
            ("gzip, zstd", Some(Gzip)),
            ("zstd, gzip;q=0", Some(Zstd)),
            ("*", Some(Gzip)),
            ("*;q=0, zstd;q=0.1", Some(Zstd)),
            ("br", None),
            ("gzip;q=bad", None),
            ("GZIP", Some(Gzip)),
        ] {
            assert_eq!(preferred(accept.as_bytes(), &both), expected, "{accept}");
        }
        assert!(is_compressible(b"Text/HTML; charset=utf-8"));
        assert!(!is_compressible(b"text/event-stream"));
        assert!(!is_compressible(b"image/png"));
    }
}
