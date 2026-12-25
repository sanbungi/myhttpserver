//! nginx の設定ファイルの構文と include。意味は `nginx_import` が決める。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_DEPTH: usize = 16;
const MAX_FILES: usize = 1000;
const MAX_SIZE: u64 = 16 * 1024 * 1024;
const MAX_NESTING: usize = 32;

/// 1 つの命令。
#[derive(Clone, Debug)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    /// `{ … }` の中身
    pub block: Option<Vec<Directive>>,
    file: Arc<str>,
    line: usize,
}

impl Directive {
    /// "file:line: message"。
    pub fn error(&self, message: impl std::fmt::Display) -> String {
        format!("{}:{}: {message}", self.file, self.line)
    }

    pub fn arg(&self, index: usize) -> &str {
        self.args.get(index).map_or("", String::as_str)
    }
}

/// HCL と JSON 以外は nginx の設定として読むか。
pub fn is_nginx_path(path: &Path) -> bool {
    let extension = path.extension().and_then(|e| e.to_str());
    match extension.map(str::to_ascii_lowercase).as_deref() {
        Some("conf" | "nginx" | "vhost") => true,
        Some("hcl" | "json") => false,
        // sites-enabled の下は "default" や "example.com" のような名前が多い
        _ => path.components().any(|c| {
            let name = c.as_os_str();
            name == "sites-enabled" || name == "sites-available"
        }),
    }
}

/// nginx が相対パスの起点にするディレクトリ。
///
/// conf.d などの中のファイルだけを渡されたときも、nginx.conf のある場所を探す。
pub fn base_directory(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or(Path::new(""));
    let mut places = parent.ancestors();
    let found = places.find(|place| place.join("nginx.conf").is_file());
    found.unwrap_or(parent).to_owned()
}

// --- include ----------------------------------------------------------------

/// パターンに当たるファイル。名前順。
///
/// 相対パスは directory から探す。`*`、`?`、`[…]` を使える。使っていなければ、無いことは誤り。
pub fn expand(directory: &Path, pattern: &str) -> io::Result<Vec<PathBuf>> {
    let full = directory.join(pattern);
    let has_glob = |text: &str| text.contains(['*', '?', '[']);
    if !has_glob(pattern) {
        fs::metadata(&full)?;
        return Ok(vec![full]);
    }
    let mut found = vec![PathBuf::new()];
    for part in full.components() {
        let name = part.as_os_str();
        let Some(text) = name.to_str().filter(|text| has_glob(text)) else {
            for path in &mut found {
                path.push(name);
            }
            found.retain(|path| path.as_os_str().is_empty() || path.exists());
            continue;
        };
        let mut next = Vec::new();
        for path in found {
            let place = match path.as_os_str().is_empty() {
                true => Path::new("."),
                false => &path,
            };
            let Ok(entries) = fs::read_dir(place) else {
                continue;
            };
            for entry in entries {
                let name = entry?.file_name();
                let Some(name) = name.to_str() else { continue };
                // シェルと同じく、隠しファイルは明示したときだけ
                if (!name.starts_with('.') || text.starts_with('.'))
                    && matches(text.as_bytes(), name.as_bytes())
                {
                    next.push(path.join(name));
                }
            }
        }
        found = next;
    }
    found.retain(|path| path.is_file());
    found.sort();
    Ok(found)
}

/// シェルのワイルドカード。
fn matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    // 最後の "*" の位置と、そこに当てた範囲の終わり
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        let step = match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, t));
                p += 1;
                continue;
            }
            Some(b'?') => Some(p + 1),
            Some(b'[') => match class(&pattern[p + 1..], text[t]) {
                Some((true, length)) => Some(p + 1 + length),
                Some((false, _)) => None,
                None => (text[t] == b'[').then_some(p + 1),
            },
            Some(&c) if c == text[t] => Some(p + 1),
            _ => None,
        };
        match (step, star) {
            (Some(next), _) => (p, t) = (next, t + 1),
            (None, Some((at, end))) => {
                star = Some((at, end + 1));
                (p, t) = (at + 1, end + 1);
            }
            (None, None) => return false,
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

/// `[` より後ろを読んで、(byte が当たるか, `]` までの長さ)。閉じていなければ None。
fn class(pattern: &[u8], byte: u8) -> Option<(bool, usize)> {
    let negate = matches!(pattern.first(), Some(b'!' | b'^'));
    let start = usize::from(negate);
    let end = start + 1 + pattern.get(start + 1..)?.iter().position(|&b| b == b']')?;
    let set = &pattern[start..end];
    let mut found = false;
    let mut i = 0;
    while i < set.len() {
        if let Some(&[first, b'-', last]) = set.get(i..i + 3) {
            found |= (first..=last).contains(&byte);
            i += 3;
        } else {
            found |= set[i] == byte;
            i += 1;
        }
    }
    Some((found != negate, end + 1))
}

// --- 構文 --------------------------------------------------------------------

/// ファイルを読み、include を中身で置き換える。
pub fn read(path: &Path) -> Result<Vec<Directive>, Vec<String>> {
    read_with(path, "").map(|read| read.directives)
}

pub struct Read {
    pub directives: Vec<Directive>,
    /// 読んだ順のファイルと中身
    pub files: Vec<(PathBuf, String)>,
}

/// `globals` は `nginx -g` の命令。ファイルの前に書いてあるものとして扱う。
pub fn read_with(path: &Path, globals: &str) -> Result<Read, Vec<String>> {
    let mut all = parse(globals, "-g").map_err(|e| vec![e])?;
    let mut reader = Reader {
        directory: base_directory(path),
        files: Vec::new(),
        size: 0,
        errors: Vec::new(),
    };
    let directives = reader.file(path, 0).unwrap_or_else(|e| {
        reader.errors.push(e);
        Vec::new()
    });
    if reader.errors.is_empty() {
        all.extend(directives);
        Ok(Read {
            directives: all,
            files: reader.files,
        })
    } else {
        Err(reader.errors)
    }
}

pub fn parse(text: &str, file: &str) -> Result<Vec<Directive>, String> {
    Lexer::new(text, file.into()).directives(0)
}

struct Reader {
    /// include の相対パスの起点。最初のファイルのあるディレクトリ
    directory: PathBuf,
    files: Vec<(PathBuf, String)>,
    size: u64,
    errors: Vec<String>,
}

/// 無くても、同じ働きをこのサーバーが持っているもの。
const BUILT_IN: [&str; 4] = [
    "mime.types",
    "fastcgi_params",
    "fastcgi.conf",
    "fastcgi-php.conf",
];

impl Reader {
    fn file(&mut self, path: &Path, depth: usize) -> Result<Vec<Directive>, String> {
        let shown = path.display().to_string();
        let failed = |e: io::Error| {
            let text = e.to_string();
            let reason = text.split(" (os error").next().unwrap_or_default();
            format!("{shown}: cannot read config file: {reason}")
        };
        self.size += fs::metadata(path).map_err(failed)?.len();
        if depth > MAX_DEPTH || self.files.len() >= MAX_FILES || self.size > MAX_SIZE {
            return Err(format!(
                "{shown}: too many or too large includes (does a file include itself?)"
            ));
        }
        let bytes = fs::read(path).map_err(failed)?;
        let text = String::from_utf8(bytes).map_err(|_| format!("{shown}: not a UTF-8 file"))?;
        let mut lexer = Lexer::new(&text, shown.into());
        let directives = lexer.directives(0);
        self.files.push((path.to_owned(), text));
        let directives = directives?;
        Ok(self.resolve(directives, depth))
    }

    fn resolve(&mut self, directives: Vec<Directive>, depth: usize) -> Vec<Directive> {
        let mut out = Vec::with_capacity(directives.len());
        for mut directive in directives {
            if directive.name == "include" && directive.block.is_none() {
                out.extend(self.include(&directive, depth));
                continue;
            }
            let block = directive.block.take();
            directive.block = block.map(|inner| self.resolve(inner, depth));
            out.push(directive);
        }
        out
    }

    fn include(&mut self, directive: &Directive, depth: usize) -> Vec<Directive> {
        let [pattern] = &directive.args[..] else {
            self.errors
                .push(directive.error("\"include\" takes exactly one path"));
            return Vec::new();
        };
        let files = match expand(&self.directory, pattern) {
            Ok(files) => files,
            Err(_) if BUILT_IN.iter().any(|name| ends_with_name(pattern, name)) => {
                return Vec::new();
            }
            Err(e) => {
                let text = e.to_string();
                let reason = text.split(" (os error").next().unwrap_or_default();
                self.errors
                    .push(directive.error(format!("cannot include \"{pattern}\": {reason}")));
                return Vec::new();
            }
        };
        let mut out = Vec::new();
        for file in files {
            match self.file(&file, depth + 1) {
                Ok(directives) => out.extend(directives),
                Err(e) => {
                    self.errors.push(e);
                    // 自分自身を include していると、同じ誤りを限りなく繰り返す
                    if self.files.len() >= MAX_FILES || depth >= MAX_DEPTH {
                        break;
                    }
                }
            }
        }
        out
    }
}

fn ends_with_name(path: &str, name: &str) -> bool {
    path.rsplit('/').next() == Some(name)
}

struct Lexer<'a> {
    text: &'a [u8],
    at: usize,
    line: usize,
    file: Arc<str>,
}

enum Token {
    Word(String),
    End,
    Open,
    Close,
    Eof,
}

impl<'a> Lexer<'a> {
    fn new(text: &'a str, file: Arc<str>) -> Self {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        Self {
            text: text.as_bytes(),
            at: 0,
            line: 1,
            file,
        }
    }

    fn error(&self, line: usize, message: &str) -> String {
        format!("{}:{line}: syntax error: {message}", self.file)
    }

    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        self.line += usize::from(byte == b'\n');
        Some(byte)
    }

    fn token(&mut self) -> Result<Token, String> {
        loop {
            match self.peek() {
                None => return Ok(Token::Eof),
                Some(b) if b.is_ascii_whitespace() => {
                    self.bump();
                }
                Some(b'#') => {
                    while self.peek().is_some_and(|b| b != b'\n') {
                        self.bump();
                    }
                }
                Some(_) => break,
            }
        }
        let line = self.line;
        let single = match self.peek() {
            Some(b';') => Some(Token::End),
            Some(b'{') => Some(Token::Open),
            Some(b'}') => Some(Token::Close),
            _ => None,
        };
        if let Some(token) = single {
            self.bump();
            return Ok(token);
        }
        let quote = self.peek().filter(|b| matches!(b, b'"' | b'\''));
        if quote.is_some() {
            self.bump();
        }
        let mut word = Vec::new();
        loop {
            let Some(byte) = self.peek() else {
                let message = match quote {
                    Some(_) => "unterminated string",
                    None => "unexpected end of file",
                };
                return Err(self.error(line, message));
            };
            match quote {
                Some(quote) if byte == quote => {
                    self.bump();
                    // nginx と同じく、閉じた後に続けて書けるのは区切りだけ
                    let after = self.peek();
                    if !after.is_none_or(|b| b.is_ascii_whitespace() || b";{)".contains(&b)) {
                        return Err(self.error(self.line, "unexpected text after a quoted string"));
                    }
                    break;
                }
                None if byte.is_ascii_whitespace() || byte == b';' => break,
                // "${name}" の "{" はブロックの始まりではない
                None if byte == b'{' && word.last() != Some(&b'$') => break,
                _ => {}
            }
            self.bump();
            if byte != b'\\' {
                word.push(byte);
                continue;
            }
            match self.bump() {
                Some(b @ (b'"' | b'\'' | b'\\')) => word.push(b),
                Some(b't') => word.push(b'\t'),
                Some(b'r') => word.push(b'\r'),
                Some(b'n') => word.push(b'\n'),
                Some(other) => word.extend_from_slice(&[b'\\', other]),
                None => return Err(self.error(line, "unexpected end of file")),
            }
        }
        // 元が UTF-8 で、ASCII の位置でしか切っていない
        String::from_utf8(word)
            .map(Token::Word)
            .map_err(|_| self.error(line, "invalid text"))
    }

    fn directives(&mut self, nesting: usize) -> Result<Vec<Directive>, String> {
        if nesting > MAX_NESTING {
            return Err(self.error(self.line, "blocks are nested too deeply"));
        }
        let mut out = Vec::new();
        loop {
            let name = match self.token()? {
                Token::Word(name) => name,
                Token::Eof if nesting == 0 => return Ok(out),
                Token::Close if nesting > 0 => return Ok(out),
                Token::Eof => return Err(self.error(self.line, "missing \"}\"")),
                Token::Close => return Err(self.error(self.line, "unexpected \"}\"")),
                Token::End => return Err(self.error(self.line, "unexpected \";\"")),
                Token::Open => return Err(self.error(self.line, "unexpected \"{\"")),
            };
            let mut directive = Directive {
                name,
                args: Vec::new(),
                block: None,
                file: self.file.clone(),
                line: self.line,
            };
            loop {
                match self.token()? {
                    Token::Word(word) => directive.args.push(word),
                    Token::End => break,
                    Token::Open => {
                        directive.block = Some(self.directives(nesting + 1)?);
                        break;
                    }
                    Token::Close | Token::Eof => {
                        let message = format!("\"{}\" is not terminated by \";\"", directive.name);
                        return Err(self.error(directive.line, &message));
                    }
                }
            }
            out.push(directive);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Vec<Directive>, String> {
        Lexer::new(text, "x.conf".into()).directives(0)
    }

    #[test]
    fn splits_words() {
        let all = parse(
            "# c\nreturn 200 \"a \\\"b\\\" # c\"; # x\nlocation ~ \\.php$ { a 'x;y' ${v}z; }\n\
             rewrite ^/(\\d+)$ /b#c;",
        )
        .unwrap();
        assert_eq!(all[0].args, ["200", "a \"b\" # c"]);
        assert_eq!(all[1].args, ["~", "\\.php$"]);
        let inner = &all[1].block.as_ref().unwrap()[0];
        assert_eq!(inner.args, ["x;y", "${v}z"]);
        assert_eq!(all[2].args, ["^/(\\d+)$", "/b#c"]);
        assert_eq!(all[2].error("bad"), "x.conf:4: bad");
    }

    #[test]
    fn reports_the_line() {
        for (text, expected) in [
            ("a;\n}", "x.conf:2: syntax error: unexpected \"}\""),
            ("a {\nb;", "x.conf:2: syntax error: missing \"}\""),
            (
                "a b\n",
                "x.conf:1: syntax error: \"a\" is not terminated by \";\"",
            ),
            ("a \"b", "x.conf:1: syntax error: unterminated string"),
            (
                "a \"b\"c;",
                "x.conf:1: syntax error: unexpected text after a quoted string",
            ),
            (";", "x.conf:1: syntax error: unexpected \";\""),
        ] {
            assert_eq!(parse(text).unwrap_err(), expected, "{text}");
        }
        assert!(parse(&"a{".repeat(100)).unwrap_err().contains("too deeply"));
    }

    #[test]
    fn matches_like_a_shell() {
        for (pattern, text, expected) in [
            ("*.conf", "a.conf", true),
            ("*.conf", "a.conf.bak", false),
            ("a?c", "abc", true),
            ("a*b*c", "aXbYbZc", true),
            ("[a-c]x", "bx", true),
            ("[!a-c]x", "bx", false),
            ("[ab", "[ab", true),
            ("*", "", true),
        ] {
            assert_eq!(
                matches(pattern.as_bytes(), text.as_bytes()),
                expected,
                "{pattern} {text}"
            );
        }
    }

    #[test]
    fn includes_files_in_order() {
        let place = std::env::temp_dir().join(format!("nginx-include-{}", std::process::id()));
        fs::create_dir_all(place.join("d")).unwrap();
        for (name, text) in [
            (
                "main.conf",
                "include d/*.conf; include mime.types; include loop.conf;",
            ),
            ("d/b.conf", "b;"),
            ("d/a.conf", "a;"),
            ("d/.hidden.conf", "hidden;"),
            ("loop.conf", "include loop.conf;"),
            ("good.conf", "x { include d/*.conf; } include none/*.conf;"),
        ] {
            fs::write(place.join(name), text).unwrap();
        }
        let good = read(&place.join("good.conf")).unwrap();
        let names: Vec<_> = good[0]
            .block
            .as_ref()
            .unwrap()
            .iter()
            .map(|d| &d.name[..])
            .collect();
        assert_eq!(names, ["a", "b"]);
        let errors = read(&place.join("main.conf")).unwrap_err();
        assert!(errors[0].contains("too many"), "{errors:?}");
        fs::remove_dir_all(&place).unwrap();
    }
}
