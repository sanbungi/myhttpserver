//! request-target の正規化。復号と正規化はここだけで行う。
//!
//! ルーティングとアクセス制御は `path`、upstream への転送は `raw` を使う。
//! 両者を同じセグメント列から作り、制御をすり抜ける解釈のずれを防ぐ。

use std::borrow::Cow;
use std::sync::Arc;

use bytes::Bytes;

use crate::http::byte_table;
use crate::vars::Variables;

#[derive(Clone, Debug)]
pub struct Target {
    /// percent-decode して正規化したパス。"/" で始まり、"/" で終わらない。ルートなら空。
    /// 復号して現れた区切りも "/" にしてあるので、分ければ必ず正しいセグメントになる
    path: Bytes,
    /// エンコードされたままの path。復号して現れた区切りは "%2F" などのまま残る
    raw: Bytes,
    pub trailing_slash: bool,
    pub query: Bytes,
    /// 設定の `$変数`。使わないリクエストでは None
    pub variables: Option<Arc<Variables>>,
    /// 選んだルートの中でパスを書き換えた。ルートのパスはもう先頭にない
    pub rewritten: bool,
}

/// "/" で始まり "/" で終わらないパスのセグメント。
fn split_path(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.split(|&b| b == b'/').skip(1)
}

impl Target {
    /// 設定がパスを書き換えた後の target。path は復号済み。
    pub fn replaced(&self, path: &[u8], query: Bytes) -> Option<Self> {
        let mut encoded = Vec::with_capacity(path.len() + 16);
        if !path.starts_with(b"/") {
            encoded.push(b'/');
        }
        encode(path, &mut encoded);
        Some(Self {
            query,
            variables: self.variables.clone(),
            ..parse(&encoded.into())?
        })
    }

    pub fn variables(&mut self) -> &mut Variables {
        Arc::make_mut(self.variables.get_or_insert_default())
    }

    /// percent-decode 済みのセグメント。
    pub fn segments(&self) -> impl Iterator<Item = &[u8]> {
        split_path(&self.path)
    }

    pub fn is_root(&self) -> bool {
        self.path.is_empty()
    }

    /// セグメントの単位で prefix から始まるか。prefix は `router::prefix` の形。
    pub fn is_under(&self, prefix: &[u8]) -> bool {
        let rest = self.path.strip_prefix(prefix);
        rest.is_some_and(|rest| matches!(rest, [] | [b'/', ..]))
    }

    /// 復号して正規化したパス。末尾の "/" も残す。
    pub fn uri(&self) -> Cow<'_, [u8]> {
        match self.trailing_slash {
            true => Cow::Owned([self.decoded(), b"/"].concat()),
            false => Cow::Borrowed(self.decoded()),
        }
    }

    /// percent-decode 済みのパス。"/" 以外は末尾の "/" を持たない。
    pub fn decoded(&self) -> &[u8] {
        match self.path.is_empty() {
            true => b"/",
            false => &self.path,
        }
    }

    /// エンコード済みのパス全体。
    pub fn raw_path(&self) -> Vec<u8> {
        let mut path = Vec::with_capacity(self.raw.len() + 1);
        self.push_raw_path(0, &mut path);
        path
    }

    /// `raw_path` と同じか。
    pub fn raw_path_is(&self, path: &[u8]) -> bool {
        match self.raw.is_empty() || self.trailing_slash {
            true => path.strip_suffix(b"/") == Some(&self.raw[..]),
            false => path == self.raw,
        }
    }

    /// 末尾に "/" を足した URL。
    pub fn with_slash(&self) -> Vec<u8> {
        let mut location = self.raw_path();
        location.push(b'/');
        if !self.query.is_empty() {
            location.push(b'?');
            location.extend_from_slice(&self.query);
        }
        location
    }

    /// 先頭のセグメント skip 個を除いた、エンコード済みのパスを書き足す。
    ///
    /// ルートは %2F も区切りとみなして選ぶので、除くときも同じ数え方をする。
    pub fn push_raw_path(&self, mut skip: usize, out: &mut Vec<u8>) {
        let start = out.len();
        if skip == 0 {
            out.extend_from_slice(&self.raw);
        } else {
            for raw in split_path(&self.raw) {
                let parts = split_encoded(raw);
                if skip >= parts.len() {
                    skip -= parts.len();
                    continue;
                }
                out.push(b'/');
                match skip {
                    0 => out.extend_from_slice(raw),
                    _ => out.extend_from_slice(&parts[skip..].join(&b"%2F"[..])),
                }
                skip = 0;
            }
        }
        if out.len() == start || self.trailing_slash {
            out.push(b'/');
        }
    }
}

/// %2F と %5C で分ける。空の部分は数えない。
fn split_encoded(raw: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::with_capacity(1);
    let (mut start, mut i) = (0, 0);
    while let Some(found) = memchr::memchr(b'%', &raw[i..]) {
        i += found;
        let code = raw.get(i + 1..i + 3).unwrap_or_default();
        if code.eq_ignore_ascii_case(b"2f") || code.eq_ignore_ascii_case(b"5c") {
            parts.push(&raw[start..i]);
            start = i + 3;
            i = start;
        } else {
            i += 1;
        }
    }
    parts.push(&raw[start..]);
    parts.retain(|part| !part.is_empty());
    parts
}

/// 復号済みのパスを、URL に書ける形にする。
pub fn encode(path: &[u8], out: &mut Vec<u8>) {
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&b);
    percent_encode(path, safe, out);
}

/// URL の一部を、区切りの文字は変えずに、改行や空白だけ書ける形にする。
pub fn encode_unsafe(url: &[u8], out: &mut Vec<u8>) {
    percent_encode(url, |b| b.is_ascii_graphic() && b != b'\\', out);
}

fn percent_encode(text: &[u8], safe: impl Fn(u8) -> bool, out: &mut Vec<u8>) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for &byte in text {
        if safe(byte) {
            out.push(byte);
        } else {
            let (high, low) = (usize::from(byte >> 4), usize::from(byte & 15));
            out.extend_from_slice(&[b'%', DIGITS[high], DIGITS[low]]);
        }
    }
}

fn hex(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|v| v as u8)
}

fn decode(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let (Some(high), Some(low)) = (hex(raw[i + 1]), hex(raw[i + 2]))
        {
            out.push(high << 4 | low);
            i += 3;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    (!out.contains(&0)).then_some(out)
}

/// absolute-form なら authority より後ろだけを返す。
pub fn strip_authority(target: &[u8]) -> Option<Vec<u8>> {
    if target.starts_with(b"/") {
        return Some(target.to_vec());
    }
    let scheme = memchr::memmem::find(target, b"://").filter(|&i| i > 0)?;
    let rest = &target[scheme + 3..];
    match rest.iter().position(|b| b"/?#".contains(b)) {
        Some(i) if rest[i] == b'/' => Some(rest[i..].to_vec()),
        Some(i) => Some([b"/", &rest[i..]].concat()),
        None => Some(b"/".to_vec()),
    }
}

/// 復号や正規化で変わらない文字。"/" だけは、次の文字も見ないと分からない。
static PLAIN: [bool; 256] = byte_table(b"-._~!$&'()*+,;=:@");

/// すでに正規化されているパスの (パス, 末尾が "/" か)。違えば None。
///
/// ほとんどのリクエストがこの形なので、複製せずに済ませる。
fn plain_path(path: &[u8]) -> Option<(usize, bool)> {
    let mut previous = 0;
    for &byte in path {
        // "//" と、"." で始まるセグメントは、省かれるかもしれない
        let after_slash = previous == b'/' && (byte == b'/' || byte == b'.');
        if after_slash || !PLAIN[usize::from(byte)] && byte != b'/' {
            return None;
        }
        previous = byte;
    }
    match path {
        [b'/'] => Some((0, false)),
        [b'/', .., b'/'] => Some((path.len() - 1, true)),
        [b'/', ..] => Some((path.len(), false)),
        _ => None,
    }
}

/// 受け入れられない target は None (400 にする)。
pub fn parse(target: &Bytes) -> Option<Target> {
    let mut target = match target.starts_with(b"/") {
        true => target.clone(),
        false => strip_authority(target)?.into(),
    };
    if let Some(i) = memchr::memchr(b'#', &target) {
        target.truncate(i);
    }
    let (path, query) = match memchr::memchr(b'?', &target) {
        Some(i) => (target.slice(..i), target.slice(i + 1..)),
        None => (target, Bytes::new()),
    };
    let (path, raw, trailing_slash) = match plain_path(&path) {
        Some((end, trailing_slash)) => (path.slice(..end), path.slice(..end), trailing_slash),
        None => normalize(&path)?,
    };
    Some(Target {
        path,
        raw,
        trailing_slash,
        query,
        variables: None,
        rewritten: false,
    })
}

/// (復号して正規化したパス, エンコードされたままのパス, 末尾が "/" か)
fn normalize(path: &[u8]) -> Option<(Bytes, Bytes, bool)> {
    let mut raw_segments: Vec<&[u8]> = Vec::new();
    let mut decoded_segments: Vec<Vec<u8>> = Vec::new();
    let mut ends_open = false;
    for raw in path.split(|&b| b == b'/') {
        let decoded = decode(raw)?;
        ends_open = matches!(&decoded[..], b"" | b"." | b"..");
        match &decoded[..] {
            b"" | b"." => continue,
            b".." => {
                // ルートより上に出るパスは直さず拒否する
                raw_segments.pop()?;
                decoded_segments.pop();
                continue;
            }
            _ => {}
        }
        if decoded.iter().any(|b| matches!(b, b'/' | b'\\')) {
            // %2F や %5C の中に dot segment を隠した要求
            let mut inner = decoded.split(|b| matches!(b, b'/' | b'\\'));
            if inner.any(|part| part == b"." || part == b"..") {
                return None;
            }
        }
        raw_segments.push(raw);
        decoded_segments.push(decoded);
    }

    let (mut decoded, mut encoded) = (Vec::new(), Vec::new());
    for raw in &raw_segments {
        encoded.push(b'/');
        for &byte in *raw {
            match byte {
                // ブラウザは "/\\host" を別ホストと解釈する
                b'\\' => encoded.extend_from_slice(b"%5C"),
                _ => encoded.push(byte),
            }
        }
    }
    let parts = decoded_segments
        .iter()
        .flat_map(|s| s.split(|b| matches!(b, b'/' | b'\\')));
    for part in parts.filter(|part| !part.is_empty()) {
        decoded.push(b'/');
        decoded.extend_from_slice(part);
    }
    let trailing_slash = !raw_segments.is_empty() && ends_open;
    Some((decoded.into(), encoded.into(), trailing_slash))
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::{normalize, plain_path};

    fn parse(target: &str) -> Option<super::Target> {
        super::parse(&Bytes::copy_from_slice(target.as_bytes()))
    }

    fn joined(target: &str) -> Option<String> {
        let parsed = parse(target)?;
        let path = parsed.segments().collect::<Vec<_>>().join(&b'/');
        Some(String::from_utf8(path).unwrap())
    }

    #[test]
    fn the_shortcut_agrees_with_the_full_normalization() {
        const PARTS: [&str; 12] = [
            "/", "/", "a", ".", "..", "b~", "%2F", "%2e", "\\", ":@", "\u{e9}", "%00",
        ];
        let mut plain = 0;
        for number in 0..12usize.pow(5) {
            let digits = (0..5).map(|i| PARTS[number / 12usize.pow(i) % 12]);
            let path: String = std::iter::once("/").chain(digits).collect();
            if let Some((end, trailing_slash)) = plain_path(path.as_bytes()) {
                let same = Bytes::copy_from_slice(&path.as_bytes()[..end]);
                let expected = Some((same.clone(), same, trailing_slash));
                assert_eq!(normalize(path.as_bytes()), expected, "{path}");
                plain += 1;
            }
        }
        assert!(plain > 1000);
        assert_eq!(plain_path(b""), None);
        assert_eq!(plain_path(b"*"), None);
    }

    #[test]
    fn normalizes_and_rejects() {
        for (target, expected) in [
            ("/", Some("")),
            ("/a//./b/../c", Some("a/c")),
            ("/a%2Fb", Some("a/b")),
            ("/a%2", Some("a%2")),
            ("/a%41", Some("aA")),
            ("http://host/a?b", Some("a")),
            ("http://host", Some("")),
            ("/..", None),
            ("/a/%2e%2e/%2e%2e", None),
            ("/a%2f..%2fb", None),
            ("/a%00", None),
            ("a", None),
        ] {
            assert_eq!(joined(target).as_deref(), expected, "{target}");
        }
    }

    #[test]
    fn rewrites_paths() {
        let target = parse("/x").unwrap();
        for (path, raw) in [
            ("/a b/%41?\u{e9}/", Some("/a%20b/%2541%3F%C3%A9/")),
            ("a//./b", Some("/a/b")),
            ("/../etc/passwd", None),
            ("/a\\..\\b", None),
        ] {
            let replaced = target.replaced(path.as_bytes(), Bytes::new());
            let found = replaced.map(|t| String::from_utf8(t.raw_path()).unwrap());
            assert_eq!(found.as_deref(), raw, "{path}");
        }
    }

    #[test]
    fn strips_the_route_prefix() {
        for (target, skip, expected) in [
            ("/p", 1, "/"),
            ("/p/", 1, "/"),
            ("/p/a%20b/", 1, "/a%20b/"),
            ("/p%2Fx/admin", 1, "/x/admin"),
            ("/p%2Fx/admin", 2, "/admin"),
            ("/a\\b", 0, "/a%5Cb"),
            ("/", 0, "/"),
        ] {
            let mut out = Vec::new();
            parse(target).unwrap().push_raw_path(skip, &mut out);
            assert_eq!(out, expected.as_bytes(), "{target}");
        }
    }
}
