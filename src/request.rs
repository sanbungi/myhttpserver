//! HTTP/1.x のリクエスト行とヘッダーの厳格な解析。
//!
//! 前段のプロキシと解釈がずれるとリクエストスマグリングになるため、寛容な補正はしない。

use std::io::Write;
use std::sync::LazyLock;

use bytes::Bytes;
use memchr::memmem::Finder;

use crate::http::{Headers, MAX_HEADER_COUNT, Peer, Request, TOKEN, Version, any_byte, is_control};

/// 行とヘッダー全体の終わり。探すたびに準備し直さない
pub static LINE_END: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"\r\n"));
pub static HEAD_END: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"\r\n\r\n"));

/// 最初の行と、CRLF より後ろ。LF の続かない CR があれば None。
pub fn split_line(text: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    match memchr::memchr(b'\r', text) {
        None => Some((text, None)),
        Some(i) if text.get(i + 1) == Some(&b'\n') => Some((&text[..i], Some(&text[i + 2..]))),
        Some(_) => None,
    }
}

/// head は末尾の空行を含まない。構文違反は None (400 にする)。
pub fn parse(head: &Bytes, peer: Peer) -> Option<Request> {
    let (line, mut rest) = split_line(head)?;
    let mut parts = line.split(|&b| b == b' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    let version = match version {
        b"HTTP/1.1" => Version::Http11,
        b"HTTP/1.0" => Version::Http10,
        [
            b'H',
            b'T',
            b'T',
            b'P',
            b'/',
            b'1',
            b'.',
            minor @ b'0'..=b'9',
        ] => Version::Http1Other(minor - b'0'),
        _ => return None,
    };
    if parts.next().is_some()
        || method.is_empty()
        || target.is_empty()
        || any_byte(line, |b| (b < 0x20) | (b == 0x7f))
    {
        return None;
    }

    let mut headers = Headers::with_capacity(16);
    while let Some(text) = rest {
        let line;
        (line, rest) = split_line(text)?;
        // コロン前の空白、行折り返し (obs-fold)、名前なしの行はここで落ちる
        let colon = line.iter().position(|&b| !TOKEN[usize::from(b)])?;
        let (name, value) = (&line[..colon], trim_blank(&line[colon + 1..]));
        if line[colon] != b':'
            || colon == 0
            || any_byte(value, is_control)
            || headers.len() == MAX_HEADER_COUNT
        {
            return None;
        }
        headers.push_clean(head.slice_ref(name), head.slice_ref(value));
    }
    if !accept_repeated(&mut headers) {
        return None;
    }
    // absolute-form の URL は Host より優先する (RFC 9112 §3.2.2)
    if let Some(authority) = authority(target)
        && (headers.contains("host") || version == Version::Http10)
    {
        headers.set("Host", head.slice_ref(authority));
    }
    Some(Request {
        method: head.slice_ref(method),
        target: escape_non_ascii(head.slice_ref(target)),
        version,
        headers,
        body: Bytes::new(),
        peer,
        upgrade: None,
    })
}

/// absolute-form の、パスより前のホスト。
fn authority(target: &[u8]) -> Option<&[u8]> {
    if target.starts_with(b"/") {
        return None;
    }
    let start = memchr::memmem::find(target, b"://")? + 3;
    let rest = &target[start..];
    let end = rest.iter().position(|b| b"/?#".contains(b));
    Some(&rest[..end.unwrap_or(rest.len())])
}

/// 1 つに決められず、解釈違いを突かれるヘッダーの重複なら false。
pub fn accept_repeated(headers: &mut Headers) -> bool {
    if headers.all("host").count() > 1 || headers.all("transfer-encoding").count() > 1 {
        return false;
    }
    let mut lengths = headers.all("content-length");
    let Some(first) = lengths.next().cloned() else {
        return true;
    };
    let mut repeated = false;
    for value in lengths {
        repeated = true;
        if *value != first {
            return false;
        }
    }
    if repeated {
        headers.set("Content-Length", first);
    }
    true
}

pub fn trim_blank(value: &[u8]) -> &[u8] {
    let blank = |b: &u8| matches!(b, b' ' | b'\t');
    let start = value.iter().position(|b| !blank(b)).unwrap_or(value.len());
    let end = value.iter().rposition(|b| !blank(b));
    &value[start..end.map_or(start, |i| i + 1)]
}

pub fn escape_non_ascii(target: Bytes) -> Bytes {
    if target.is_ascii() {
        return target;
    }
    let mut out = Vec::with_capacity(target.len() + 16);
    for &byte in &target {
        if byte.is_ascii() {
            out.push(byte);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(head: &'static [u8]) -> Option<Request> {
        let peer = Peer {
            ip: [127, 0, 0, 1].into(),
            port: 1,
            https: false,
            connection: None,
        };
        super::parse(&Bytes::from_static(head), peer)
    }

    #[test]
    fn rejects_ambiguous_syntax() {
        for bad in [
            &b"GET / HTTP/1.1\nHost: a"[..],
            b"",
            b"GET  / HTTP/1.1",
            b"GET / HTTP/2",
            b"GET / HTTP/1.1 ",
            b"GET /\t HTTP/1.1",
            b"GET / HTTP/1.1\r\nHost : a",
            b"GET / HTTP/1.1\r\nHost: a\r\n folded",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: a",
            b"GET / HTTP/1.1\r\nA: 1\rB: 2",
            b"GET / HTTP/1.1\r\nA: 1\0",
            b"GET / HTTP/1.1\r\n: 1",
            b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2",
        ] {
            assert!(parse(bad).is_none(), "{}", bad.escape_ascii());
        }
        let many = [&b"GET / HTTP/1.1"[..], &b"\r\nA: 1".repeat(256)].concat();
        assert!(parse(many.leak()).is_none());
    }

    #[test]
    fn the_url_overrides_host() {
        for (head, host) in [
            (&b"GET http://a:1/x HTTP/1.1\r\nHost: b"[..], "a:1"),
            (b"GET http://a?x HTTP/1.1\r\nHost: b", "a"),
            (b"GET http://a HTTP/1.0", "a"),
            (b"GET http://a/ HTTP/1.1", ""),
            (b"GET /http://a/ HTTP/1.1\r\nHost: b", "b"),
            (b"GET /?u=http://a/ HTTP/1.1\r\nHost: b", "b"),
        ] {
            assert_eq!(&parse(head).unwrap().header("host")[..], host.as_bytes());
        }
    }

    #[test]
    fn keeps_repeated_fields() {
        let request = parse(
            b"GET /\xe3 HTTP/1.1\r\nA: 1\r\na:  2 \r\nContent-Length: 1\r\ncontent-length: 1",
        )
        .unwrap();
        assert_eq!(&request.header("a")[..], b"1, 2");
        assert_eq!(&request.header("content-length")[..], b"1");
        assert_eq!(request.target, "/%E3");
    }
}
