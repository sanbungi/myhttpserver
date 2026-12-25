//! 静的ファイル配信。

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use bytes::Bytes;
use log::{error, warn};

use crate::autoindex::Listings;
use crate::compress::{self, Encoding};
use crate::config::{self, Matcher, Root, Types};
use crate::file_cache::Entry;
use crate::http::{
    Body, HTML, Request, Response, Variants, any_etag_matches, parse_date, strong_etag_equal,
};
use crate::pipeline::forbids_transform;
use crate::site::Site;
use crate::target::Target;
use crate::vars::DocumentRoot;

/// 小さなレンジを大量に並べて応答を膨らませる要求には、全体を返す
const MAX_RANGES: usize = 32;

pub async fn serve(
    request: &Request,
    target: &Target,
    route: &config::Route,
    root: &[u8],
    listings: Option<&Listings>,
    encoding: Option<Encoding>,
    site: &Site,
) -> Response {
    let result = find(request, target, route, root, listings, encoding, site).await;
    result.unwrap_or_else(|e| {
        let shown = request.shown_target();
        if e.kind() == io::ErrorKind::PermissionDenied {
            warn!("permission denied: {shown}");
            return Response::new(403);
        }
        error!("cannot serve {shown}: {e}");
        Response::new(500)
    })
}

async fn find(
    request: &Request,
    target: &Target,
    route: &config::Route,
    root: &[u8],
    listings: Option<&Listings>,
    encoding: Option<Encoding>,
    site: &Site,
) -> io::Result<Response> {
    let not_found = || Ok(Response::new(404));
    let Some(path) = locate(route, root, target) else {
        return not_found();
    };
    if !matches!(&request.method[..], b"GET" | b"HEAD") {
        return Ok(Response::new(405).with("Allow", "GET, HEAD, OPTIONS"));
    }
    // .git や .env の存在を悟らせない
    let hidden = |s: &[u8]| s.starts_with(b".") && s != b".well-known";
    if !route.allow_dotfiles && target.segments().any(hidden) {
        return not_found();
    }
    let encoding = encoding.filter(|_| !forbids_transform(&route.cache_control));
    let serve = |entry| serve_file(request, route, entry, encoding, site);

    if let Some(entry) = site.file_cache.get(&path).await? {
        // "/file.txt/" は "/file.txt" とは別の資源
        if target.trailing_slash {
            return not_found();
        }
        if is_protected(&entry.path, site) {
            warn!("refused to serve script source: {}", path.escape_ascii());
            return not_found();
        }
        return serve(entry).await;
    }
    if !fs::metadata(OsStr::from_bytes(&path)).is_ok_and(|m| m.is_dir()) {
        return not_found();
    }
    let lacks_slash = !target.is_root() && !target.trailing_slash;
    let add_slash = || Ok(Response::new(301).with("Location", target.with_slash()));
    if lacks_slash && route.like_nginx {
        return add_slash();
    }

    let mut index = None;
    for name in index_names(route) {
        let candidate = [without_slash(&path), b"/", name.as_bytes()].concat();
        let found = site.file_cache.get(&candidate).await?;
        index = found.filter(|entry| !is_protected(&entry.path, site));
        if index.is_some() {
            break;
        }
    }
    // 相対リンクが壊れないよう末尾スラッシュ付きへ寄せる。
    // autoindex は一覧内のリンクが絶対パスなので、そのまま返す
    if lacks_slash && listings.is_none() {
        if index.is_none() {
            return not_found();
        }
        return add_slash();
    }
    if let Some(entry) = index {
        return serve(entry).await;
    }
    let Some(page) = listings.and_then(|l| l.page(target.decoded())) else {
        return Ok(Response::new(if route.like_nginx { 403 } else { 404 }));
    };
    let response = |status| {
        let response = Response::new(status).with("Last-Modified", page.last_modified.clone());
        with_cache_control(response, route).with("ETag", page.etag.clone())
    };
    Ok(
        match precondition(request, page.etag.as_bytes(), page.modified) {
            Some(304) => response(304),
            Some(status) => Response::new(status),
            None => response(200).with_body(page.body()),
        },
    )
}

fn with_cache_control(response: Response, route: &config::Route) -> Response {
    match route.cache_control.is_empty() {
        true => response,
        false => response.with("Cache-Control", route.cache_control.clone()),
    }
}

fn index_names(route: &config::Route) -> impl Iterator<Item = &str> {
    let names = route.index.iter();
    names
        .map(|name| name.trim().trim_start_matches('/'))
        .filter(|name| !name.is_empty() && name.split('/').all(|part| part != ".."))
}

// --- ファイルの置き場所 -------------------------------------------------------

/// `$document_root`。
pub fn root_of<'a>(route: &'a config::Route, server: &'a config::Server) -> DocumentRoot<'a> {
    let root = match &route.root {
        Some(
            Root::Under(root)
            | Root::Alias {
                directory: root, ..
            },
        ) => root,
        Some(Root::Computed(root)) => return DocumentRoot::Computed(root),
        None => server.root.as_deref().unwrap_or_default(),
    };
    DocumentRoot::Fixed(root.as_bytes())
}

/// リクエストごとに決めたルートが、`..` で外に出たり、相対パスになったりしていないか。
pub fn is_usable_root(root: &[u8]) -> bool {
    root.starts_with(b"/") && !root.contains(&0) && !root.split(|&b| b == b'/').any(|p| p == b"..")
}

/// `$document_root` に置き換わる、パスの先頭の部分。
pub fn replaced_by_root(route: &config::Route) -> &str {
    match &route.root {
        Some(Root::Alias { path, .. }) => path,
        _ => "",
    }
}

/// リクエストに対応するファイルのパス。末尾の "/" は付けない。
///
/// root は `root_of` を評価したもの。
pub fn locate(route: &config::Route, root: &[u8], target: &Target) -> Option<Vec<u8>> {
    let mut path;
    if let Some(Root::Alias {
        directory,
        path: replaced,
    }) = &route.root
    {
        path = directory.as_bytes().to_vec();
        if route.matcher != Matcher::Exact || route.path != *replaced {
            let uri = target.uri();
            let rest = uri.strip_prefix(replaced.as_bytes())?;
            // "/files" の alias に "/files../secret" が来ると、外に出てしまう
            if rest.split(|&b| b == b'/').any(|part| part == b"..") {
                return None;
            }
            if route.matcher == Matcher::Segments && !rest.starts_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(rest);
        }
        while path.len() > 1 && path.ends_with(b"/") {
            path.pop();
        }
    } else {
        if root.is_empty() {
            return None;
        }
        let end = root.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
        let root = &root[..end];
        path = Vec::with_capacity(root.len() + target.decoded().len());
        path.extend_from_slice(root);
        if !target.is_root() {
            path.extend_from_slice(target.decoded());
        }
    }
    if path.is_empty() {
        path.push(b'/');
    }
    Some(path)
}

/// autoindex で一覧にする (ディレクトリ, その URL)。
pub fn listing_root(route: &config::Route, server: &config::Server) -> Option<(String, String)> {
    let DocumentRoot::Fixed(root) = root_of(route, server) else {
        return None;
    };
    let root = std::str::from_utf8(root).unwrap_or_default();
    if !route.autoindex || root.is_empty() {
        return None;
    }
    let url = match route.matcher {
        Matcher::Segments => &route.path[..],
        // 文字列としての前方一致は、名前の途中で終わることがある
        Matcher::Prefix => &route.path[..route.path.rfind('/').map_or(0, |i| i + 1)],
        _ => "/",
    };
    let directory = match &route.root {
        Some(Root::Alias { directory, path }) => return Some((directory.clone(), path.clone())),
        _ => format!("{}/{}", root.trim_end_matches('/'), url.trim_matches('/')),
    };
    Some((directory, url.to_owned()))
}

/// ディレクトリへのリクエストなら、そこにある index の target。
pub fn find_index(route: &config::Route, root: &[u8], target: &Target) -> Option<Target> {
    if !target.trailing_slash && !target.is_root() {
        return None;
    }
    let directory = locate(route, root, target)?;
    let name = index_names(route).find(|name| {
        let path = [without_slash(&directory), b"/", name.as_bytes()].concat();
        fs::metadata(OsStr::from_bytes(&path)).is_ok_and(|m| m.is_file())
    })?;
    target.replaced(
        &[&target.uri()[..], name.as_bytes()].concat(),
        target.query.clone(),
    )
}

fn without_slash(path: &[u8]) -> &[u8] {
    path.strip_suffix(b"/").unwrap_or(path)
}

/// 同じ server に fastcgi ルートがあれば、そのスクリプトのソースは配らない。
fn is_protected(path: &[u8], site: &Site) -> bool {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or_default();
    site.server.routes.iter().any(|route| {
        matches!(&route.action, config::Action::FastCgi(fastcgi)
            if is_source_name(name, &fastcgi.script_extensions))
    })
}

async fn serve_file(
    request: &Request,
    route: &config::Route,
    entry: Arc<Entry>,
    encoding: Option<Encoding>,
    site: &Site,
) -> io::Result<Response> {
    let default = route.default_type.as_deref();
    let content_type = match (&route.types, entry.kind) {
        // 文字コードを決めつけない。中身と違えば文字化けする
        (None, Some(kind)) if route.like_nginx => {
            let kind = kind.split(';').next().unwrap_or_default();
            Bytes::from_static(kind.as_bytes())
        }
        (None, Some(kind)) => Bytes::from_static(kind.as_bytes()),
        _ => content_type(route.types.as_deref(), &entry.path)
            .or(default)
            .unwrap_or("application/octet-stream")
            .to_owned()
            .into(),
    };
    let mut encoding = encoding.filter(|_| {
        let large = |b: &Bytes| b.len() >= compress::MIN_SIZE;
        entry.body.as_ref().is_some_and(large) && compress::is_compressible(&content_type)
    });
    let tag = |encoding: Option<Encoding>| &entry.etags[encoding.map_or(0, |e| 1 + e as usize)];

    let mut range = request.header("range");
    if !range.is_empty() {
        let if_range = request.header("if-range");
        if encoding.is_some() && strong_etag_equal(&if_range, tag(encoding)) {
            // 圧縮版の続きを求めているので、圧縮版のバイト列から切り出す
        } else if if_range.is_empty()
            || strong_etag_equal(&if_range, tag(None))
            || parse_date(&if_range).is_some_and(|date| entry.modified <= date)
        {
            encoding = None;
        } else {
            range.to_mut().clear();
        }
    }

    let etag = tag(encoding);
    let start = |status, content_type: Bytes| {
        let response = Response::typed(status, content_type)
            .with("Last-Modified", entry.last_modified.clone());
        with_cache_control(response, route)
            .with("Accept-Ranges", "bytes")
            .with("ETag", etag.clone())
    };
    match precondition(request, etag, entry.modified) {
        Some(304) => return Ok(start(304, content_type)),
        // エラーページが自分の validator を付ける
        Some(status) => return Ok(Response::new(status)),
        None => {}
    }

    let partial = !range.is_empty();
    let body = match (&entry.body, encoding) {
        (Some(body), Some(encoding)) if partial => {
            Some(site.file_cache.variant(&entry, body, encoding).await)
        }
        (body, _) => body.clone(),
    };
    let size = body.as_ref().map_or(entry.size, |b| b.len() as u64);
    let slice = |from: u64, length: u64| -> io::Result<Body> {
        Ok(match &body {
            Some(body) => Body::Bytes(body.slice(from as usize..(from + length) as usize)),
            None => Body::File {
                file: File::open(OsStr::from_bytes(&entry.path))?,
                offset: from,
                length,
            },
        })
    };

    match parse_ranges(&range, size) {
        Ranges::Ignore => {}
        Ranges::Invalid => {
            // Range は圧縮前のバイト位置で答えたので、エラーページも圧縮しない
            let mut response = Response::new(416).with("Content-Range", format!("bytes */{size}"));
            response.compressible = false;
            return Ok(response);
        }
        Ranges::Some(ranges) => {
            let requested: u64 = ranges.iter().map(|(a, b)| b - a + 1).sum();
            let mut response = if let [(first, last)] = ranges[..] {
                let mut response = start(206, content_type.clone())
                    .with("Content-Range", format!("bytes {first}-{last}/{size}"));
                response.body = slice(first, last - first + 1)?;
                Some(response)
            } else if let Some(body) = &body
                // 重なり合うレンジで応答が元より大きくなるなら、全体を返す
                && requested <= size
                && ranges.len() <= MAX_RANGES
            {
                let (boundary, multipart) = multipart(body, &ranges, &content_type);
                let kind = format!("multipart/byteranges; boundary={boundary}");
                Some(start(206, kind.into()).with_body(multipart))
            } else {
                None
            };
            if let Some(response) = &mut response {
                response.compressible = false;
                response.variants = Variants::File(entry.clone());
                if let Some(encoding) = encoding {
                    response.headers.push("Content-Encoding", encoding.name());
                    response.headers.push("Vary", "Accept-Encoding");
                }
            }
            if let Some(response) = response {
                return Ok(response);
            }
        }
    }
    let mut response = start(200, content_type);
    response.body = match &entry.body {
        Some(body) => Body::Bytes(body.clone()),
        None => slice(0, size)?,
    };
    response.variants = Variants::File(entry);
    Ok(response)
}

fn multipart(body: &[u8], ranges: &[(u64, u64)], content_type: &[u8]) -> (String, Vec<u8>) {
    use std::hash::{BuildHasher, RandomState};
    // 本文に偶然含まれない程度に予測しにくければよい
    let boundary = format!(
        "myhttpserver-{:016x}",
        RandomState::new().hash_one(body.len())
    );
    let mut out = Vec::new();
    for (first, last) in ranges {
        let _ = write!(
            out,
            "--{boundary}\r\nContent-Type: {}\r\n\
             Content-Range: bytes {first}-{last}/{}\r\n\r\n",
            String::from_utf8_lossy(content_type),
            body.len()
        );
        out.extend_from_slice(&body[*first as usize..=*last as usize]);
        out.extend_from_slice(b"\r\n");
    }
    let _ = write!(out, "--{boundary}--\r\n");
    (boundary, out)
}

// --- Range ------------------------------------------------------------------

enum Ranges {
    /// Range が無いか、知らない単位
    Ignore,
    Invalid,
    Some(Vec<(u64, u64)>),
}

fn parse_ranges(raw: &[u8], size: u64) -> Ranges {
    if raw.is_empty() {
        return Ranges::Ignore;
    }
    let Some((unit, specs)) = std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.split_once('='))
    else {
        return Ranges::Invalid;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Ranges::Ignore;
    }
    let parsed: Option<Vec<_>> = specs
        .split(',')
        .map(|spec| parse_range(spec.trim(), size))
        .collect();
    parsed.map_or(Ranges::Invalid, Ranges::Some)
}

fn parse_range(spec: &str, size: u64) -> Option<(u64, u64)> {
    let number = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(s.parse().unwrap_or(u64::MAX))
    };
    let (first, last) = spec.split_once('-')?;
    let (first, last) = (first.trim(), last.trim());
    let end = size.checked_sub(1)?;
    if first.is_empty() {
        let suffix = number(last).filter(|&n| n > 0)?;
        return Some((size.saturating_sub(suffix), end));
    }
    let first = number(first).filter(|&n| n <= end)?;
    let last = if last.is_empty() {
        end
    } else {
        number(last)?.min(end)
    };
    (first <= last).then_some((first, last))
}

// --- 条件付きリクエスト (RFC 9110 §13) ---------------------------------------

/// 304 / 412、または続行の None。
fn precondition(request: &Request, etag: &[u8], modified: i64) -> Option<u16> {
    let matches =
        |list: &[u8], strong| list.trim_ascii() == b"*" || any_etag_matches(list, etag, strong);
    let if_match = request.header("if-match");
    if !if_match.is_empty() {
        if !matches(&if_match, true) {
            return Some(412);
        }
    } else if parse_date(&request.header("if-unmodified-since")).is_some_and(|d| modified > d) {
        return Some(412);
    }
    let none_match = request.header("if-none-match");
    if !none_match.is_empty() {
        return matches(&none_match, false).then_some(304);
    }
    parse_date(&request.header("if-modified-since"))
        .is_some_and(|date| modified <= date)
        .then_some(304)
}

/// ".php.bak" や ".php~" のような控えも含め、ソースになり得る名前か。
pub fn is_source_name(name: &[u8], extensions: &[String]) -> bool {
    // 大文字小文字を区別しないファイルシステムや、末尾の "." を無視する環境も想定する
    let end = name
        .iter()
        .rposition(|b| !matches!(b, b'.' | b' '))
        .map_or(0, |i| i + 1);
    let name = &name[..end];
    let starts = |text: &[u8], part: &[u8]| {
        let start = text.get(..part.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(part))
    };
    // ".pht" と ".inc" は、".phthisis" や ".include" のような別の単語に当てない
    let ends_word = |text: &[u8], part: &[u8], word: fn(&u8) -> bool| {
        starts(text, part) && !text.get(part.len()).is_some_and(word)
    };
    memchr::memchr_iter(b'.', name).any(|dot| {
        let rest = &name[dot..];
        [&b".php"[..], b".phtml", b".phar"]
            .into_iter()
            .chain(extensions.iter().map(String::as_bytes))
            .any(|part| part.starts_with(b".") && starts(rest, part))
            || ends_word(rest, b".pht", u8::is_ascii_alphabetic)
            || ends_word(rest, b".inc", u8::is_ascii_alphanumeric)
    }) || extensions
        .iter()
        .filter(|e| !e.is_empty() && !e.starts_with('.'))
        .any(|e| (0..name.len()).any(|i| starts(&name[i..], e.as_bytes())))
}

/// 拡張子から決まる Content-Type。types は nginx の設定にあるもの。
pub fn content_type<'a>(types: Option<&'a Types>, path: &[u8]) -> Option<&'a str> {
    let extension = extension(path);
    match types {
        Some(types) => types.get(&extension).map(String::as_str),
        None => known_type(&extension),
    }
}

/// types が無いときの `content_type`。
pub fn builtin_type(path: &[u8]) -> Option<&'static str> {
    known_type(&extension(path))
}

/// 小文字にした拡張子。
fn extension(path: &[u8]) -> Vec<u8> {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or_default();
    match name.iter().rposition(|&b| b == b'.') {
        Some(dot) if dot > 0 => name[dot + 1..].to_ascii_lowercase(),
        _ => Vec::new(),
    }
}

fn known_type(extension: &[u8]) -> Option<&'static str> {
    Some(match extension {
        b"html" | b"htm" => HTML,
        b"css" => "text/css; charset=utf-8",
        b"js" | b"mjs" => "application/javascript; charset=utf-8",
        b"json" | b"map" => "application/json; charset=utf-8",
        b"txt" => "text/plain; charset=utf-8",
        b"csv" => "text/csv; charset=utf-8",
        b"tsv" => "text/tab-separated-values; charset=utf-8",
        b"xml" => "application/xml; charset=utf-8",
        b"md" => "text/markdown; charset=utf-8",
        b"png" => "image/png",
        b"jpg" | b"jpeg" => "image/jpeg",
        b"gif" => "image/gif",
        b"webp" => "image/webp",
        b"avif" => "image/avif",
        b"svg" => "image/svg+xml",
        b"ico" => "image/x-icon",
        b"bmp" => "image/bmp",
        b"tif" | b"tiff" => "image/tiff",
        b"mp4" | b"m4v" => "video/mp4",
        b"webm" => "video/webm",
        b"mov" => "video/quicktime",
        b"avi" => "video/x-msvideo",
        b"ogv" => "video/ogg",
        b"mp3" => "audio/mpeg",
        b"wav" => "audio/wav",
        b"ogg" | b"oga" => "audio/ogg",
        b"m4a" => "audio/mp4",
        b"aac" => "audio/aac",
        b"flac" => "audio/flac",
        b"pdf" => "application/pdf",
        b"wasm" => "application/wasm",
        b"woff" => "font/woff",
        b"woff2" => "font/woff2",
        b"ttf" => "font/ttf",
        b"otf" => "font/otf",
        b"eot" => "application/vnd.ms-fontobject",
        b"zip" => "application/zip",
        b"gz" => "application/gzip",
        b"br" => "application/brotli",
        b"tar" => "application/x-tar",
        b"7z" => "application/x-7z-compressed",
        b"rar" => "application/vnd.rar",
        b"webmanifest" => "application/manifest+json; charset=utf-8",
        b"bin" | b"exe" | b"dmg" | b"iso" => "application/octet-stream",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_names() {
        let extensions = [".cgi", "", "~x"].map(str::to_owned);
        for name in [
            "a.php",
            "A.PHP.",
            "a.php~",
            "a.phtml",
            "a.pht",
            "a.inc",
            "a.inc.bak",
            "x.cgi",
            "a.b.PhP.jpg",
            "a.pht.phthisis",
            "a.pht1",
            "a~X.txt",
        ] {
            assert!(is_source_name(name.as_bytes(), &extensions), "{name}");
        }
        for name in [
            "a.txt",
            "a.phthisis",
            "a.include",
            "a.inc1",
            "php",
            "a.html",
            "a.ph",
            "..",
            "",
        ] {
            assert!(!is_source_name(name.as_bytes(), &extensions), "{name}");
        }
    }

    #[test]
    fn ranges() {
        let parse = |raw: &str| match parse_ranges(raw.as_bytes(), 100) {
            Ranges::Ignore => None,
            Ranges::Invalid => Some(vec![]),
            Ranges::Some(ranges) => Some(ranges),
        };
        for (raw, expected) in [
            ("", None),
            ("items=0-1", None),
            ("bytes=0-0,-1", Some(vec![(0, 0), (99, 99)])),
            ("bytes=90-", Some(vec![(90, 99)])),
            ("bytes=-500", Some(vec![(0, 99)])),
            ("bytes=0-99999999999999999999999", Some(vec![(0, 99)])),
            ("bytes=100-", Some(vec![])),
            ("bytes=-0", Some(vec![])),
            ("bytes=5-1", Some(vec![])),
            ("bytes=1-2,", Some(vec![])),
            ("bytes", Some(vec![])),
        ] {
            assert_eq!(parse(raw), expected, "{raw}");
        }
    }
}
