//! リクエスト行とヘッダーの厳格な解析。Python 版の `protocol.parse_request` と同じ規則。
//!
//! 前段のプロキシと解釈がずれるとリクエストスマグリングになるため、寛容な補正はしない。

use std::borrow::Cow;

const MAX_HEADER_COUNT: usize = 255;

pub struct Request<'a> {
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub version: &'a [u8],
    headers: Vec<(&'a [u8], &'a [u8])>,
}

pub fn is_token(name: &[u8]) -> bool {
    let allowed = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    !name.is_empty() && name.iter().all(allowed)
}

fn is_control(byte: u8) -> bool {
    byte < 0x20 && byte != b'\t' || byte == 0x7f
}

fn trim(value: &[u8]) -> &[u8] {
    let blank = |b: &u8| matches!(b, b' ' | b'\t');
    let start = value.iter().position(|b| !blank(b)).unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !blank(b))
        .map_or(start, |i| i + 1);
    &value[start..end]
}

impl<'a> Request<'a> {
    /// head は末尾の空行を含まない。構文違反は None (400 にする)。
    pub fn parse(head: &'a [u8]) -> Option<Self> {
        let mut lines = Lines(Some(head));
        let line = lines.next()?;
        let mut parts = line.split(|&b| b == b' ');
        let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some()
            || method.is_empty()
            || target.is_empty()
            || !matches!(
                version,
                [b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'0'..=b'9']
            )
            || line.iter().any(|&b| is_control(b) || b == b'\t')
        {
            return None;
        }

        let mut headers = Vec::with_capacity(16);
        for line in lines {
            // コロン前の空白、行折り返し (obs-fold)、名前なしの行はここで落ちる
            let colon = memchr::memchr(b':', line)?;
            let (name, value) = (&line[..colon], trim(&line[colon + 1..]));
            if !is_token(name)
                || value.iter().any(|&b| is_control(b))
                || headers.len() == MAX_HEADER_COUNT
            {
                return None;
            }
            headers.push((name, value));
        }
        let request = Self {
            method,
            target,
            version,
            headers,
        };
        let unique = |name| request.all(name).count() <= 1;
        // 1 つに決められず、解釈違いを突かれるもの
        if !unique("host") || !unique("transfer-encoding") {
            return None;
        }
        let mut lengths = request.all("content-length");
        let first = lengths.next();
        lengths.all(|v| Some(v) == first).then_some(())?;
        drop(lengths);
        Some(request)
    }

    pub fn fields(&self) -> &[(&'a [u8], &'a [u8])] {
        &self.headers
    }

    pub fn all(&self, name: &str) -> impl Iterator<Item = &'a [u8]> {
        let matches = move |field: &&(&[u8], &[u8])| field.0.eq_ignore_ascii_case(name.as_bytes());
        self.headers.iter().filter(matches).map(|field| field.1)
    }

    pub fn first(&self, name: &str) -> Option<&'a [u8]> {
        self.all(name).next()
    }

    /// 同名ヘッダーを ", " で結合した値。無ければ空。
    pub fn header(&self, name: &str) -> Cow<'a, [u8]> {
        let mut values = self.all(name);
        let Some(first) = values.next() else {
            return Cow::Borrowed(b"");
        };
        values.fold(Cow::Borrowed(first), |joined, value| {
            Cow::Owned([&joined[..], b", ", value].concat())
        })
    }
}

/// "\r\n" だけを行の区切りとして分ける。
struct Lines<'a>(Option<&'a [u8]>);

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = self.0?;
        match memchr::memmem::find(rest, b"\r\n") {
            Some(i) => {
                self.0 = Some(&rest[i + 2..]);
                Some(&rest[..i])
            }
            None => {
                self.0 = None;
                Some(rest)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Request;

    #[test]
    fn rejects_ambiguous_syntax() {
        assert!(Request::parse(b"GET / HTTP/1.1\r\nHost: a\r\nA: 1\r\na: 2").is_some());
        for bad in [
            &b"GET / HTTP/1.1\nHost: a"[..],
            b"GET  / HTTP/1.1",
            b"GET / HTTP/1.1\r\nHost : a",
            b"GET / HTTP/1.1\r\nHost: a\r\n folded",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: a",
            b"GET / HTTP/1.1\r\nA: 1\rB: 2",
            b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2",
        ] {
            assert!(Request::parse(bad).is_none(), "{}", bad.escape_ascii());
        }
    }

    #[test]
    fn joins_repeated_fields() {
        let request = Request::parse(b"GET / HTTP/1.1\r\nA: 1\r\na:  2 ").unwrap();
        assert_eq!(&request.header("a")[..], b"1, 2");
    }
}
