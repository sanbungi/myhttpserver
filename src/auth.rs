//! Basic 認証と htpasswd。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex};

use md5::Md5;
use sha_crypt::{PasswordVerifier, ShaCrypt};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::http::Request;

/// ハッシュの計算は重い。ほかの処理の CPU を奪わないよう、同時に行う数を絞る
const MAX_CHECKS: usize = 4;
const MAX_PASSWORD: usize = 512;
/// 確かめた組を覚えておく数
const MAX_REMEMBERED: usize = 1024;

/// htpasswd の内容。
pub struct Users {
    hashes: HashMap<Vec<u8>, String>,
    /// 一度確かめた「名前:パスワード」のハッシュ。毎回の計算を省く
    verified: Mutex<HashMap<[u8; 32], ()>>,
    /// 覚えた値から、パスワードを逆算しにくくする
    salt: [u8; 16],
    checks: Arc<Semaphore>,
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

impl Users {
    /// Err は利用者に見せる理由。
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut hashes = HashMap::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let number = number + 1;
            let Some((name, rest)) = line.split_once(':').filter(|(name, _)| !name.is_empty())
            else {
                return Err(format!("line {number}: expected \"name:hash\""));
            };
            // 3 つ目の欄はコメント
            let hash = rest.split(':').next().unwrap_or_default();
            if !is_supported(hash) {
                return Err(format!(
                    "line {number}: unsupported password format (use bcrypt: htpasswd -B)"
                ));
            }
            // nginx や Apache と同じく、最初の行だけが有効
            if let Entry::Vacant(entry) = hashes.entry(name.as_bytes().to_vec()) {
                entry.insert(hash.to_owned());
            }
        }
        let random = || RandomState::new().hash_one(0u8).to_ne_bytes();
        let mut salt = [0; 16];
        salt[..8].copy_from_slice(&random());
        salt[8..].copy_from_slice(&random());
        Ok(Self {
            hashes,
            verified: Mutex::default(),
            salt,
            checks: Arc::new(Semaphore::new(MAX_CHECKS)),
        })
    }

    /// Authorization ヘッダーの名前とパスワードが正しいか。
    pub async fn accept(self: &Arc<Self>, request: &Request) -> bool {
        let Some(given) = credentials(&request.header("authorization")) else {
            return false;
        };
        let Some(colon) = memchr::memchr(b':', &given) else {
            return false;
        };
        if given.len() - colon > MAX_PASSWORD {
            return false;
        }
        // 居ない名前でも同じだけ時間をかけ、名前の有無を悟らせない
        let found = self.hashes.get(&given[..colon]);
        let Some(hash) = found.or_else(|| self.hashes.values().next()).cloned() else {
            return false;
        };
        let known = found.is_some();
        let key = sha256(&[&self.salt, &given]);
        if known && self.verified.lock().unwrap().contains_key(&key) {
            return true;
        }
        let Ok(permit) = self.checks.clone().acquire_owned().await else {
            return false;
        };
        let check = move || {
            // 切断で待つのをやめても計算は続く。枠は計算が終わるまで返さない
            let _permit = permit;
            verify(&given[colon + 1..], &hash)
        };
        let matched = tokio::task::spawn_blocking(check).await.unwrap_or(false);
        if !(known && matched) {
            return false;
        }
        let mut verified = self.verified.lock().unwrap();
        if verified.len() >= MAX_REMEMBERED {
            verified.clear();
        }
        verified.insert(key, ());
        true
    }
}

fn is_supported(hash: &str) -> bool {
    if is_bcrypt(hash) {
        return hash.len() == 60;
    }
    ["$apr1$", "$1$", "$5$", "$6$", "{SHA}", "{PLAIN}"]
        .iter()
        .any(|prefix| hash.len() > prefix.len() && hash.starts_with(prefix))
}

fn is_bcrypt(hash: &str) -> bool {
    ["$2a$", "$2b$", "$2x$", "$2y$"]
        .iter()
        .any(|prefix| hash.starts_with(prefix))
}

fn verify(password: &[u8], hash: &str) -> bool {
    if is_bcrypt(hash) {
        return bcrypt::verify(password, hash).unwrap_or(false);
    }
    if hash.starts_with("$5$") || hash.starts_with("$6$") {
        return ShaCrypt::default().verify_password(password, hash).is_ok();
    }
    if let Some(expected) = hash.strip_prefix("{SHA}") {
        let digest = encode_base64(&Sha1::digest(password));
        return same(digest.as_bytes(), expected.as_bytes());
    }
    if let Some(expected) = hash.strip_prefix("{PLAIN}") {
        return same(password, expected.as_bytes());
    }
    for magic in ["$apr1$", "$1$"] {
        if let Some((salt, expected)) = hash
            .strip_prefix(magic)
            .and_then(|rest| rest.split_once('$'))
        {
            let digest = md5_crypt(password, salt.as_bytes(), magic.as_bytes());
            return same(digest.as_bytes(), expected.as_bytes());
        }
    }
    false
}

/// どこまで一致したかを、かかった時間から悟らせない比較。
fn same(a: &[u8], b: &[u8]) -> bool {
    let differs = a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y));
    a.len() == b.len() && differs == 0
}

/// Apache の apr1 と、元になった crypt(3) の MD5 方式。
fn md5_crypt(password: &[u8], salt: &[u8], magic: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let salt = &salt[..salt.len().min(8)];
    let inner = Md5::new()
        .chain_update(password)
        .chain_update(salt)
        .chain_update(password)
        .finalize();
    let mut hasher = Md5::new()
        .chain_update(password)
        .chain_update(magic)
        .chain_update(salt);
    for chunk in password.chunks(16) {
        hasher.update(&inner[..chunk.len()]);
    }
    let mut bits = password.len();
    while bits > 0 {
        hasher.update(if bits & 1 == 1 {
            &[0][..]
        } else {
            &password[..1]
        });
        bits >>= 1;
    }
    let mut digest = hasher.finalize();
    for i in 0..1000 {
        let mut hasher = Md5::new();
        let odd = i % 2 == 1;
        hasher.update(if odd { password } else { &digest[..] });
        if i % 3 != 0 {
            hasher.update(salt);
        }
        if i % 7 != 0 {
            hasher.update(password);
        }
        hasher.update(if odd { &digest[..] } else { password });
        digest = hasher.finalize();
    }
    let mut out = String::with_capacity(22);
    let mut push = |a: usize, b: usize, c: usize, count: usize| {
        let mut value = a << 16 | b << 8 | c;
        for _ in 0..count {
            out.push(char::from(DIGITS[value & 63]));
            value >>= 6;
        }
    };
    let d = |i: usize| usize::from(digest[i]);
    for (a, b, c) in [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)] {
        push(d(a), d(b), d(c), 4);
    }
    push(0, 0, d(11), 2);
    out
}

// --- base64 -----------------------------------------------------------------

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let byte = |i: usize| chunk.get(i).copied().map_or(0, usize::from);
        let value = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..4 {
            out.push(match i <= chunk.len() {
                true => char::from(BASE64[value >> (18 - 6 * i) & 63]),
                false => '=',
            });
        }
    }
    out
}

fn decode_base64(text: &[u8]) -> Option<Vec<u8>> {
    let end = text.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1);
    let mut out = Vec::with_capacity(end * 3 / 4);
    for chunk in text[..end].chunks(4) {
        let mut value = 0;
        for i in 0..4 {
            let digit = match chunk.get(i) {
                Some(c) => BASE64.iter().position(|d| d == c)?,
                None => 0,
            };
            value = value << 6 | digit;
        }
        let count = match chunk.len() {
            1 => return None,
            n => n - 1,
        };
        out.extend_from_slice(&(value as u32).to_be_bytes()[1..=count]);
    }
    Some(out)
}

/// Basic 認証の名前。正しいかどうかは確かめない。
pub fn user_name(request: &Request) -> Vec<u8> {
    let mut found = credentials(&request.header("authorization")).unwrap_or_default();
    match found.iter().position(|&b| b == b':') {
        Some(end) => found.truncate(end),
        None => found.clear(),
    }
    found
}

/// "名前:パスワード"。
fn credentials(header: &[u8]) -> Option<Vec<u8>> {
    let (scheme, rest) = header.split_at_checked(6)?;
    scheme.eq_ignore_ascii_case(b"basic ").then_some(())?;
    decode_base64(rest.trim_ascii())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// htpasswd と openssl passwd で作った "secret" のハッシュ
    const HASHES: [&str; 7] = [
        "$apr1$qMLe3dTZ$6Sva2K/qDXGArD4sxxcQ60",
        "$1$abcdefgh$cHJi5PXp/ki/ktXzqlk6I1",
        "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=",
        "{PLAIN}secret",
        "$2y$04$AghyQnD7rUzewxroydVhiet8b7Dp.cMGH06xsKS2KgXaZsK.DAKhe",
        "$5$nnDFhgN/nGj3cC9s$Gl55DtEG.GEE7ZEAwTRHuu76BEChcjoyG7iXy.8sbQ0",
        "$6$0JhKzGS4Aq0wE1Tp$KgmE8yh8eIL7kluA3UQCw.DMh6pOoKatwIDjQJUOeu/A/Ng.KvRUtdRKlOnEVsQW5A19LhVi6ndotwhoQH3k91",
    ];

    #[test]
    fn password_formats() {
        for hash in HASHES {
            assert!(is_supported(hash), "{hash}");
            assert!(verify(b"secret", hash), "{hash}");
            assert!(!verify(b"Secret", hash), "{hash}");
            assert!(!verify(b"", hash), "{hash}");
        }
        for bad in ["", "secret", "$2y$05$short", "{SHA}", "rqXexS6ZhobKA"] {
            assert!(!is_supported(bad), "{bad}");
        }
    }

    #[test]
    fn base64() {
        for text in ["", "a", "ab", "abc", "abcd", "\u{e9}~:"] {
            let encoded = encode_base64(text.as_bytes());
            assert_eq!(decode_base64(encoded.as_bytes()).unwrap(), text.as_bytes());
        }
        assert_eq!(credentials(b"basic YTpi").unwrap(), b"a:b");
        for bad in [&b"Basic a"[..], b"Basic a?==", b"Bearer YTpi", b"", b"Basi"] {
            assert_eq!(credentials(bad), None);
        }
    }

    #[test]
    fn reads_htpasswd() {
        let users = Users::parse("# x\n\na:{PLAIN}b:comment\nc:{SHA}xx\n").unwrap();
        assert_eq!(users.hashes[&b"a"[..]], "{PLAIN}b");
        for (text, line) in [("a", 1), ("\n:x", 2), ("a:plain", 1)] {
            let error = Users::parse(text).err().unwrap();
            assert!(error.starts_with(&format!("line {line}: ")), "{error}");
        }
    }

    #[tokio::test]
    async fn a_cancelled_check_keeps_its_slot() {
        let hash = bcrypt::hash("right", 12).unwrap();
        let users = Arc::new(Users::parse(&format!("a:{hash}\n")).unwrap());
        let head = b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Basic YTp3cm9uZw==";
        let peer = crate::http::Peer {
            ip: [127, 0, 0, 1].into(),
            port: 1,
            https: false,
            connection: None,
        };
        let request = crate::request::parse(&bytes::Bytes::from_static(head), peer).unwrap();
        let check = users.accept(&request);
        let limit = std::time::Duration::from_millis(20);
        assert!(tokio::time::timeout(limit, check).await.is_err());
        assert_eq!(users.checks.available_permits(), MAX_CHECKS - 1);
    }
}
