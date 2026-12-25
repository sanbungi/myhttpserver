//! ディレクトリの一覧。起動時の状態を配る。

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt::Write;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;

/// リクエストのパス (復号済み、末尾の "/" なし) ごとの一覧。
pub struct Listings(HashMap<Vec<u8>, Page>);

pub struct Page {
    path: Vec<u8>,
    /// (名前, ディレクトリか)
    entries: Vec<(Vec<u8>, bool)>,
    pub modified: i64,
    pub last_modified: String,
    /// 弱い ETag
    pub etag: String,
    body: OnceLock<Bytes>,
}

impl Listings {
    /// directory 以下をすべて調べる。url は directory のパス。
    pub fn scan(directory: &str, url: &str) -> Self {
        let start: Vec<&str> = url.split('/').filter(|s| !s.is_empty()).collect();
        let mut pages = HashMap::new();
        let url = format!("/{}", start.join("/")).into_bytes();
        let mut waiting = vec![(directory.as_bytes().to_vec(), url)];
        while let Some((directory, path)) = waiting.pop() {
            let Some(page) = Page::read(&directory, &path) else {
                continue;
            };
            for (name, _) in page.entries.iter().filter(|(_, is_dir)| *is_dir) {
                let below = |parent| [without_slash(parent), b"/", name].concat();
                waiting.push((below(&directory), below(&path)));
            }
            pages.insert(path, page);
        }
        Self(pages)
    }

    pub fn page(&self, path: &[u8]) -> Option<&Page> {
        self.0.get(path)
    }
}

fn without_slash(path: &[u8]) -> &[u8] {
    path.strip_suffix(b"/").unwrap_or(path)
}

impl Page {
    fn read(directory: &[u8], path: &[u8]) -> Option<Self> {
        let directory = OsStr::from_bytes(directory);
        let mut entries: Vec<_> = fs::read_dir(directory)
            .ok()?
            .flatten()
            .map(|entry| {
                // symlink は辿らない。循環や root の外へ出ることがある
                let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
                (entry.file_name().as_bytes().to_vec(), is_dir)
            })
            .filter(|(name, _)| !name.starts_with(b"."))
            .collect();
        entries.sort_by_cached_key(|(name, is_dir)| {
            (!is_dir, name.to_ascii_lowercase(), name.clone())
        });
        let meta = fs::metadata(directory).ok()?;
        let mut hasher = DefaultHasher::new();
        (path, meta.mtime(), meta.mtime_nsec(), &entries).hash(&mut hasher);
        let modified = UNIX_EPOCH + Duration::from_secs(meta.mtime().max(0) as u64);
        Some(Self {
            path: path.to_vec(),
            entries,
            modified: meta.mtime(),
            last_modified: httpdate::fmt_http_date(modified),
            etag: format!("W/\"auto-v1-{:016x}\"", hasher.finish()),
            body: OnceLock::new(),
        })
    }

    pub fn body(&self) -> Bytes {
        self.body.get_or_init(|| self.render().into()).clone()
    }

    fn render(&self) -> String {
        let title = escape(&self.path);
        let mut out = format!(
            "<!doctype html>\n<html>\n<head>\n  <meta charset=\"utf-8\">\n  \
             <title>Index of {title}</title>\n  <style>\n    body{{margin:40px;}}\n    \
             ul{{list-style:none;padding-left:0;}}\n    li{{margin:4px 0;}}\n    \
             a{{text-decoration:none;}}\n    a:hover{{text-decoration:underline;}}\n  \
             </style>\n</head>\n<body>\n  <h1>Index of {title}</h1>\n  <hr>\n  <ul>\n"
        );
        let base = without_slash(&self.path);
        if let Some(end) = base.iter().rposition(|&b| b == b'/') {
            let parent = quote(if end == 0 { b"/" } else { &base[..end] });
            let _ = writeln!(out, "    <li><a href=\"{parent}\">../</a></li>");
        }
        for (name, is_dir) in &self.entries {
            let slash = if *is_dir { "/" } else { "" };
            let (href, shown) = (quote(&[base, b"/", name].concat()), escape(name));
            let _ = writeln!(
                out,
                "    <li><a href=\"{href}{slash}\">{shown}{slash}</a></li>"
            );
        }
        out + "  </ul>\n  <hr>\n  <address>MyHTTPServer</address>\n</body>\n</html>"
    }
}

/// 復号済みのパスを、属性値にも入れられる形にエンコードし直す。
fn quote(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for &byte in path {
        if byte.is_ascii_alphanumeric() || b"_.-~/".contains(&byte) {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn escape(text: &[u8]) -> String {
    String::from_utf8_lossy(text)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_and_escapes() {
        let root = std::env::temp_dir().join(format!("autoindex-{}", std::process::id()));
        fs::create_dir_all(root.join("a b/z")).unwrap();
        for name in ["a b/<x>&.txt", "a b/.hidden", "a b/A"] {
            fs::write(root.join(name), "").unwrap();
        }
        std::os::unix::fs::symlink(&root, root.join("a b/loop")).unwrap();
        let listings = Listings::scan(root.join("a b").to_str().unwrap(), "/a b");
        fs::remove_dir_all(&root).unwrap();
        assert!(listings.page(b"/").is_none());
        let page = listings.page(b"/a b").unwrap();
        let body = String::from_utf8(page.body().to_vec()).unwrap();
        let links: Vec<_> = body.lines().filter(|l| l.contains("<li>")).collect();
        assert_eq!(
            links,
            [
                r#"    <li><a href="/">../</a></li>"#,
                r#"    <li><a href="/a%20b/z/">z/</a></li>"#,
                r#"    <li><a href="/a%20b/%3Cx%3E%26.txt">&lt;x&gt;&amp;.txt</a></li>"#,
                r#"    <li><a href="/a%20b/A">A</a></li>"#,
                r#"    <li><a href="/a%20b/loop">loop</a></li>"#,
            ]
        );
        assert!(listings.page(b"/a b/z").unwrap().body().len() > 100);
    }
}
