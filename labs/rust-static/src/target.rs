//! request-target の正規化。Python 版の `paths.py` と同じ規則。

pub struct Target {
    /// percent-decode 済みのセグメント。区切りも復号した後のもの
    pub segments: Vec<Vec<u8>>,
    /// エンコードされたままのセグメント
    raw_segments: Vec<Vec<u8>>,
    pub trailing_slash: bool,
    pub query: Vec<u8>,
}

impl Target {
    /// segments の先頭 skip 個を除いた、エンコード済みのパスを書き足す。
    ///
    /// ルートは %2F も区切りとみなして選ぶので、除くときも同じ数え方をする。
    pub fn push_raw_path(&self, mut skip: usize, out: &mut Vec<u8>) {
        let start = out.len();
        for raw in &self.raw_segments {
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
fn strip_authority(target: &[u8]) -> Option<Vec<u8>> {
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

/// 受け入れられない target は None (400 にする)。
pub fn parse(target: &[u8]) -> Option<Target> {
    let mut target = strip_authority(target)?;
    if let Some(i) = memchr::memchr(b'#', &target) {
        target.truncate(i);
    }
    let (path, query) = match memchr::memchr(b'?', &target) {
        Some(i) => (&target[..i], target[i + 1..].to_vec()),
        None => (&target[..], Vec::new()),
    };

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

    // ブラウザは "/\\host" を別ホストと解釈する
    let escape = |raw: &&[u8]| match memchr::memchr(b'\\', raw) {
        Some(_) => raw
            .split(|&b| b == b'\\')
            .collect::<Vec<_>>()
            .join(&b"%5C"[..]),
        None => raw.to_vec(),
    };
    let raw_segments: Vec<Vec<u8>> = raw_segments.iter().map(escape).collect();
    let trailing_slash = !raw_segments.is_empty() && ends_open;
    let segments = decoded_segments
        .iter()
        .flat_map(|s| s.split(|b| matches!(b, b'/' | b'\\')))
        .filter(|part| !part.is_empty())
        .map(<[u8]>::to_vec)
        .collect();
    Some(Target {
        segments,
        raw_segments,
        trailing_slash,
        query,
    })
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn joined(target: &str) -> Option<String> {
        let parsed = parse(target.as_bytes())?;
        let path = parsed.segments.join(&b'/');
        Some(String::from_utf8(path).unwrap())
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
            parse(target.as_bytes())
                .unwrap()
                .push_raw_path(skip, &mut out);
            assert_eq!(out, expected.as_bytes(), "{target}");
        }
    }
}
