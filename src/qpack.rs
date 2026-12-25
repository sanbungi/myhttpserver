//! QPACK (RFC 9204) のうち、動的表を使わない範囲。
//!
//! 動的表の大きさを 0 と伝えるので、相手も静的表とリテラルだけを使う。

use std::sync::LazyLock;

use bytes::Bytes;

#[derive(Debug, PartialEq)]
pub enum Error {
    /// 展開した大きさが上限を超えた
    TooLarge,
    /// 接続を続けられない構文違反
    Malformed,
}

/// RFC 9204 §4.2.2: 1 フィールドにつき、名前と値のほかに数える大きさ
const FIELD_OVERHEAD: usize = 32;

/// 名前と値の組に展開する。
pub fn decode(block: &[u8], max_size: usize) -> Result<Vec<(Bytes, Bytes)>, Error> {
    let mut input = Input(block);
    let required_insert_count = input.integer(8)?;
    let _base = input.integer(7)?;
    if required_insert_count != 0 {
        return Err(Error::Malformed);
    }
    let mut fields = Vec::new();
    let mut size = 0;
    while let Some(&first) = input.0.first() {
        let (name, value) = match first {
            // 静的表の 1 行
            0xc0.. => {
                let (name, value) = static_entry(input.integer(6)?)?;
                (name.into(), value.into())
            }
            // 静的表の名前とリテラルの値
            0x50..=0x5f | 0x70..=0x7f => {
                let (name, _) = static_entry(input.integer(4)?)?;
                (name.into(), input.string(7)?)
            }
            // どちらもリテラル
            0x20..=0x3f => (input.string(3)?, input.string(7)?),
            // 動的表の参照
            _ => return Err(Error::Malformed),
        };
        size += name.len() + value.len() + FIELD_OVERHEAD;
        if size > max_size {
            return Err(Error::TooLarge);
        }
        fields.push((name, value));
    }
    Ok(fields)
}

/// 名前は小文字であること。
pub fn encode<'a>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Vec<u8> {
    let mut out = vec![0, 0];
    for (name, value) in fields {
        let mut named = None;
        let exact = STATIC.iter().enumerate().find(|(index, entry)| {
            if entry.0.as_bytes() != name {
                return false;
            }
            named.get_or_insert(*index);
            entry.1.as_bytes() == value
        });
        if let Some((index, _)) = exact {
            put_integer(&mut out, 0xc0, 6, index);
            continue;
        }
        if let Some(index) = named {
            put_integer(&mut out, 0x50, 4, index);
        } else {
            put_integer(&mut out, 0x20, 3, name.len());
            out.extend_from_slice(name);
        }
        put_integer(&mut out, 0, 7, value.len());
        out.extend_from_slice(value);
    }
    out
}

fn static_entry(index: usize) -> Result<(&'static str, &'static str), Error> {
    STATIC.get(index).copied().ok_or(Error::Malformed)
}

/// flags の下位 bits ビットから始まる整数 (RFC 7541 §5.1)。
fn put_integer(out: &mut Vec<u8>, flags: u8, bits: u32, value: usize) {
    let limit = (1 << bits) - 1;
    if value < limit {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | limit as u8);
    let mut rest = value - limit;
    while rest >= 128 {
        out.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> Result<u8, Error> {
        let (&first, rest) = self.0.split_first().ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(first)
    }

    /// 下位 bits ビットから始まる整数。
    fn integer(&mut self, bits: u32) -> Result<usize, Error> {
        let limit = (1usize << bits) - 1;
        let mut value = usize::from(self.byte()?) & limit;
        if value < limit {
            return Ok(value);
        }
        // これより大きい数が要る場面は無い
        for shift in [0, 7, 14, 21] {
            let byte = self.byte()?;
            value += usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Error::Malformed)
    }

    /// 長さが下位 bits ビットから始まる文字列。その 1 つ上のビットは Huffman 符号の印。
    fn string(&mut self, bits: u32) -> Result<Bytes, Error> {
        let huffman = self.0.first().ok_or(Error::Malformed)? & (1 << bits) != 0;
        let length = self.integer(bits)?;
        let (text, rest) = self.0.split_at_checked(length).ok_or(Error::Malformed)?;
        self.0 = rest;
        if huffman {
            return unhuffman(text).ok_or(Error::Malformed).map(Bytes::from);
        }
        Ok(Bytes::copy_from_slice(text))
    }
}

/// 符号の長さごとの、最初の符号と、`symbols` での位置。
///
/// HPACK の Huffman 符号は、長さと記号の順に番号を振ったものになっている。
struct Huffman {
    first: [u32; 31],
    start: [usize; 32],
    symbols: Vec<u16>,
}

const END_OF_STRING: u16 = 256;

static HUFFMAN: LazyLock<Huffman> = LazyLock::new(|| {
    let mut symbols: Vec<u16> = (0..=END_OF_STRING).collect();
    symbols.sort_by_key(|&s| HUFFMAN_LENGTHS[usize::from(s)]);
    let mut table = Huffman {
        first: [0; 31],
        start: [0; 32],
        symbols,
    };
    let mut code = 0;
    for length in 1..=30 {
        let count = HUFFMAN_LENGTHS
            .iter()
            .filter(|&&l| usize::from(l) == length)
            .count();
        code <<= 1;
        table.first[length] = code;
        table.start[length + 1] = table.start[length] + count;
        code += count as u32;
    }
    table
});

fn unhuffman(text: &[u8]) -> Option<Vec<u8>> {
    let table = &*HUFFMAN;
    let mut out = Vec::with_capacity(text.len() * 8 / 5);
    let (mut code, mut length) = (0u32, 0);
    for byte in text {
        for bit in (0..8).rev() {
            code = code << 1 | u32::from(byte >> bit & 1);
            length += 1;
            let count = table.start[length + 1] - table.start[length];
            // 最長でも EOS の 30 ビットで必ず決まる
            if let Some(offset) = code.checked_sub(table.first[length])
                && (offset as usize) < count
            {
                let symbol = table.symbols[table.start[length] + offset as usize];
                out.push(u8::try_from(symbol).ok()?);
                (code, length) = (0, 0);
            }
        }
    }
    // 端数は 7 ビットまでで、すべて 1
    (length < 8 && code == (1 << length) - 1).then_some(out)
}

/// RFC 7541 付録 B の符号の長さ。最後は EOS。
#[rustfmt::skip]
const HUFFMAN_LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28,
    28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11,
    10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8,
    15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5,
    6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7,
    7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23,
    23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21,
    23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25,
    26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26,
    28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

/// RFC 9204 付録 A。
const STATIC: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(block: &[u8]) -> Result<Vec<(Bytes, Bytes)>, Error> {
        decode(block, 1000)
    }

    #[test]
    fn round_trip() {
        let long = "v".repeat(300);
        let input = [
            (":status", "200"),
            ("content-type", "text/css"),
            ("content-type", &long),
            ("x-unknown-name", ""),
        ];
        let block = encode(input.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())));
        assert!(block.len() < 350);
        let output = fields(&block).unwrap();
        let output: Vec<_> = output.iter().map(|(n, v)| (&n[..], &v[..])).collect();
        assert_eq!(output, input.map(|(n, v)| (n.as_bytes(), v.as_bytes())));
        assert_eq!(decode(&block, 400), Err(Error::TooLarge));
    }

    #[test]
    fn huffman_examples_from_rfc7541() {
        let example = b"\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff";
        assert_eq!(unhuffman(example).unwrap(), b"www.example.com");
        assert_eq!(unhuffman(b"\x64\x02").unwrap(), b"302");
        // 余りが 8 ビット以上、余りに 0 がある、EOS を含む
        for bad in [&b"\x64\x02\xff"[..], b"\x00\x00", b"\xff\xff\xff\xff"] {
            assert_eq!(unhuffman(bad), None);
        }
    }

    #[test]
    fn rejects_malformed_blocks() {
        for bad in [
            &b""[..],
            b"\x00",
            b"\x01\x00",                             // 動的表を使う
            b"\x00\x00\x80",                         // 動的表の行
            b"\x00\x00\xff\x24",                     // 静的表の外 (99)
            b"\x00\x00\x23abc",                      // 値が無い
            b"\x00\x00\x51\x05abc",                  // 値が途中で終わる
            b"\x00\x00\xff\xff\xff\xff\xff\xff\x01", // 大きすぎる整数
        ] {
            assert_eq!(fields(bad), Err(Error::Malformed), "{}", bad.escape_ascii());
        }
        assert_eq!(fields(b"\x00\x00\xff\x23").unwrap()[0].0, "x-frame-options");
    }
}
