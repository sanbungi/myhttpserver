//! エラーログとアクセスログ。

use std::cell::RefCell;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write as _};
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::Duration;

use chrono::format::{Item, StrftimeItems};
use log::{Level, LevelFilter, Log, Metadata, Record as LogRecord};

use crate::config::Logging;
use crate::http::{push_number, unix_seconds};

const BATCH: usize = 64 * 1024;
/// 書き込みが追いつかない分はここまで溜め、超えた行は捨てる (リクエストは待たせない)
const MAX_PENDING: usize = 8 * 1024 * 1024;
/// 1 行ごとに書き込みスレッドを起こすと、切り替えだけで処理能力が落ちる
const MAX_DELAY: Duration = Duration::from_millis(50);
const DEFAULT_DATEFMT: &str = "%d/%b/%Y:%H:%M:%S %z";

/// ログを書く側が止まらないよう、毒された lock もそのまま使う。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// --- ファイル ---------------------------------------------------------------

/// 大きさで世代を送る追記ファイル。同じファイルを複数のハンドルやプロセスが
/// 開いていても、1 回の超過で 1 世代だけ送る。
struct RotatingFile {
    path: PathBuf,
    file: File,
    max_bytes: u64,
    backups: u32,
}

fn append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

impl RotatingFile {
    fn open(path: PathBuf, max_bytes: u64, backups: u32) -> io::Result<Self> {
        let file = append(&path)?;
        Ok(Self {
            path,
            file,
            max_bytes,
            backups,
        })
    }

    /// 名前を変えられたファイルから、同じ名前の新しいファイルへ移る。
    fn reopen(&mut self) {
        match append(&self.path) {
            Ok(file) => self.file = file,
            Err(e) => log::warn!("cannot reopen the log {}: {e}", self.path.display()),
        }
    }

    /// `lines` は改行で終わる行の並び。行の途中では世代を分けない。
    fn write(&mut self, mut lines: &[u8]) -> io::Result<()> {
        while !lines.is_empty() {
            let mut take = lines.len();
            if self.backups > 0 {
                // ほかのプロセスも追記するので、実際の大きさを見る
                let size = self.file.metadata()?.len();
                let room = self.max_bytes.saturating_sub(size);
                if take as u64 > room {
                    take = match memchr::memrchr(b'\n', &lines[..room as usize]) {
                        Some(end) => end + 1,
                        None if size > 0 => {
                            if let Err(e) = self.rotate() {
                                self.file.write_all(lines)?;
                                return Err(e);
                            }
                            continue;
                        }
                        None => memchr::memchr(b'\n', lines).map_or(take, |end| end + 1),
                    };
                }
            }
            self.file.write_all(&lines[..take])?;
            lines = &lines[take..];
        }
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        // ロックは今のファイル自体に取る
        self.file.lock()?;
        let next = self.shift().and_then(|()| append(&self.path));
        let _ = self.file.unlock();
        self.file = next?;
        Ok(())
    }

    fn shift(&self) -> io::Result<()> {
        let ours = self.file.metadata()?;
        match fs::metadata(&self.path) {
            Ok(now) if (now.dev(), now.ino()) == (ours.dev(), ours.ino()) => {}
            // 別の書き手が先に送った。新しいファイルへ移るだけでよい
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        let numbered = |n: u32| {
            let mut name = self.path.clone().into_os_string();
            name.push(format!(".{n}"));
            PathBuf::from(name)
        };
        // backup_count が巨大でも、実在する分だけ見る
        let mut last = 1;
        while last < self.backups && numbered(last).exists() {
            last += 1;
        }
        for n in (1..last).rev() {
            fs::rename(numbered(n), numbered(n + 1))?;
        }
        fs::rename(&self.path, numbered(1))
    }
}

fn log_path(config: &Logging, name: Option<&str>, kind: &str) -> PathBuf {
    let dir = Path::new(&config.log_dir);
    match name.filter(|name| !name.is_empty()) {
        Some(name) => dir.join(name),
        None => dir.join(format!("{}.{kind}.log", config.app_name)),
    }
}

// --- エラーログ -------------------------------------------------------------

struct State {
    level: LevelFilter,
    color: bool,
    /// ファイルが標準エラーそのものなら、同じ行を 2 度書かない
    console: bool,
    writer: SyncSender<Message>,
}

enum Message {
    Line {
        console: String,
        file: String,
    },
    Reopen,
    /// それまでの行を書き終えたら、送り手を捨てる
    Flush(#[allow(dead_code)] SyncSender<()>),
}

/// 書き込みを待たせられる行数。端末やファイルが止まっても、サーバーは止めずに行を捨てる
const MAX_QUEUED_LINES: usize = 4096;
const FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

fn write_messages(messages: &Receiver<Message>, mut file: RotatingFile) {
    for message in messages {
        match message {
            Message::Line {
                console,
                file: line,
            } => {
                // eprintln! は失敗すると panic するので使わない
                let _ = io::stderr().lock().write_all(console.as_bytes());
                let _ = file.write(line.as_bytes());
            }
            Message::Reopen => file.reopen(),
            Message::Flush(_) => {}
        }
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

struct Logger;

fn parse_level(name: &str) -> LevelFilter {
    match name.trim().to_ascii_uppercase().as_str() {
        "DEBUG" | "NOTSET" => LevelFilter::Debug,
        "WARNING" | "WARN" => LevelFilter::Warn,
        "ERROR" | "CRITICAL" | "FATAL" => LevelFilter::Error,
        _ => LevelFilter::Info,
    }
}

/// 依存クレートの debug / info で溢れないようにする。
fn allowed(metadata: &Metadata<'_>, level: LevelFilter) -> bool {
    let own = metadata.target().split("::").next() == Some(env!("CARGO_CRATE_NAME"));
    let limit = if own {
        level
    } else {
        level.min(LevelFilter::Warn)
    };
    metadata.level() <= limit
}

/// 行や端末表示を偽装できる文字を無害にする。
pub fn one_line(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for c in message.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push('\t'),
            '\u{2028}' | '\u{2029}' => out.extend(c.escape_unicode()),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        lock(&STATE)
            .as_ref()
            .is_some_and(|state| allowed(metadata, state.level))
    }

    fn log(&self, record: &LogRecord<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        // 引数の整形が別のログを出しても固まらないよう、lock の外で作る
        let message = one_line(&record.args().to_string());
        let (name, color) = match record.level() {
            Level::Error => ("ERROR", "\x1b[31m"),
            Level::Warn => ("WARNING", "\x1b[33m"),
            Level::Info => ("INFO", "\x1b[32m"),
            Level::Debug => ("DEBUG", "\x1b[36m"),
            Level::Trace => ("TRACE", "\x1b[36m"),
        };
        let time = chrono::Local::now().format("%Y-%m-%d %H:%M:%S,%3f");
        let source = format!("{}:{}", record.target(), record.line().unwrap_or(0));
        let file = format!("{time} [{name}] {source} {message}\n");

        let guard = lock(&STATE);
        let Some(state) = guard.as_ref() else { return };
        let console = match (state.console, state.color) {
            (false, _) => String::new(),
            (true, true) => format!("{time} [{color}{name}\x1b[0m] {source} {message}\n"),
            (true, false) => file.clone(),
        };
        let _ = state.writer.try_send(Message::Line { console, file });
    }

    fn flush(&self) {
        let Some(writer) = lock(&STATE).as_ref().map(|state| state.writer.clone()) else {
            return;
        };
        let (done, finished) = sync_channel(0);
        if writer.try_send(Message::Flush(done)).is_ok() {
            let _ = finished.recv_timeout(FLUSH_TIMEOUT);
        }
    }
}

fn is_stderr(file: &File) -> bool {
    let stderr = io::stderr().as_fd().try_clone_to_owned();
    let id = |file: &File| file.metadata().map(|m| (m.dev(), m.ino()));
    stderr
        .is_ok_and(|stderr| matches!((id(&File::from(stderr)), id(file)), (Ok(a), Ok(b)) if a == b))
}

/// すべてのログファイルを開き直す。
pub fn reopen() {
    if let Some(state) = lock(&STATE).as_ref() {
        let _ = state.writer.try_send(Message::Reopen);
    }
    for writer in lock(&WRITERS).iter().filter_map(|(_, w)| w.upgrade()) {
        lock(&writer.0.pending).reopen = true;
        writer.0.arrived.notify_one();
    }
}

/// `log` クレートの出力先を設定する。2 回目以降は設定を置き換える。
pub fn init(config: &Logging) -> io::Result<()> {
    fs::create_dir_all(&config.log_dir)?;
    let path = log_path(config, config.error_log_file.as_deref(), "error");
    let file = RotatingFile::open(path, config.max_bytes, config.backup_count)?;
    let console = !is_stderr(&file.file);
    let env = std::env::var("LOG_LEVEL").ok().filter(|v| !v.is_empty());
    let level = parse_level(env.as_deref().unwrap_or(&config.level));
    let color =
        io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    let (writer, messages) = sync_channel(MAX_QUEUED_LINES);
    thread::Builder::new()
        .name("log".into())
        .spawn(move || write_messages(&messages, file))?;
    log::logger().flush();
    *lock(&STATE) = Some(State {
        level,
        color,
        console,
        writer,
    });
    // 2 回目以降は登録済みで失敗するが、設定は上で差し替わっている
    let _ = log::set_logger(&Logger);
    log::set_max_level(level);
    Ok(())
}

// --- アクセスログ -----------------------------------------------------------

pub struct Record<'a> {
    pub ip: IpAddr,
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub version: &'a str,
    pub status: u16,
    pub sent: u64,
    pub agent: &'a [u8],
}

#[derive(Default)]
struct Pending {
    lines: Vec<u8>,
    dropped: u64,
    max_bytes: u64,
    backups: u32,
    /// 書き込みスレッドが引き取った回数と、書き終えた回数
    taken: u64,
    done: u64,
    urgent: bool,
    reopen: bool,
    closed: bool,
}

impl Pending {
    fn push(&mut self, line: &[u8]) {
        if self.lines.len() + line.len() > MAX_PENDING {
            self.dropped += 1;
        } else {
            self.lines.extend_from_slice(line);
        }
    }
}

#[derive(Default)]
struct Queue {
    pending: Mutex<Pending>,
    arrived: Condvar,
    written: Condvar,
}

/// ファイルごとに 1 つ。持ち主が居なくなるとスレッドは残りを書いて終わる。
struct Writer(Arc<Queue>);

impl Drop for Writer {
    fn drop(&mut self) {
        lock(&self.0.pending).closed = true;
        self.0.arrived.notify_one();
    }
}

static WRITERS: Mutex<Vec<(PathBuf, Weak<Writer>)>> = Mutex::new(Vec::new());

/// 同じファイルを指すログは 1 本のスレッドにまとめる。
fn writer_for(path: PathBuf, max_bytes: u64, backups: u32) -> io::Result<Arc<Writer>> {
    let mut writers = lock(&WRITERS);
    writers.retain(|(_, writer)| writer.strong_count() > 0);
    let live = writers
        .iter()
        .filter(|(other, _)| *other == path)
        .find_map(|(_, writer)| writer.upgrade());
    if let Some(writer) = live {
        let mut pending = lock(&writer.0.pending);
        (pending.max_bytes, pending.backups) = (max_bytes, backups);
        drop(pending);
        return Ok(writer);
    }
    let file = RotatingFile::open(path.clone(), max_bytes, backups)?;
    let queue = Arc::new(Queue::default());
    {
        let mut pending = lock(&queue.pending);
        (pending.max_bytes, pending.backups) = (max_bytes, backups);
    }
    let source = queue.clone();
    std::thread::Builder::new()
        .name("access-log".into())
        .spawn(move || run(file, &source))?;
    let writer = Arc::new(Writer(queue));
    writers.push((path, Arc::downgrade(&writer)));
    Ok(writer)
}

fn run(mut file: RotatingFile, queue: &Queue) {
    let mut batch = Vec::new();
    let mut failing = false;
    loop {
        let idle = |p: &mut Pending| p.lines.is_empty() && !p.closed && !p.reopen;
        let small = |p: &mut Pending| p.lines.len() < BATCH && !p.urgent && !p.closed && !p.reopen;
        let pending = queue
            .arrived
            .wait_while(lock(&queue.pending), idle)
            .unwrap_or_else(PoisonError::into_inner);
        let (mut pending, _) = queue
            .arrived
            .wait_timeout_while(pending, MAX_DELAY, small)
            .unwrap_or_else(PoisonError::into_inner);
        std::mem::swap(&mut pending.lines, &mut batch);
        pending.taken += 1;
        pending.urgent = false;
        let reopen = std::mem::take(&mut pending.reopen);
        (file.max_bytes, file.backups) = (pending.max_bytes, pending.backups);
        let (taken, closed) = (pending.taken, pending.closed);
        let dropped = std::mem::take(&mut pending.dropped);
        drop(pending);

        let result = file.write(&batch);
        batch.clear();
        if let Err(e) = &result
            && !failing
        {
            log::warn!("cannot write the access log {}: {e}", file.path.display());
        }
        failing = result.is_err();
        if reopen {
            file.reopen();
        }
        if dropped > 0 {
            log::warn!("access log is too slow: dropped {dropped} line(s)");
        }
        lock(&queue.pending).done = taken;
        queue.written.notify_all();
        if closed {
            return;
        }
    }
}

enum Piece {
    Text(String),
    Field {
        field: Field,
        left: bool,
        width: usize,
    },
}

#[derive(Clone, Copy)]
enum Field {
    RemoteAddr,
    Time,
    Method,
    Url,
    Version,
    Status,
    Size,
    Agent,
    Level,
    Name,
    Message,
    Process,
}

/// Python の `%(name)s` 形式。知らない名前はそのまま出力する。
fn parse_format(format: &str) -> Vec<Piece> {
    let mut pieces = Vec::new();
    let mut text = String::new();
    let mut rest = format;
    while let Some(at) = rest.find('%') {
        text.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some(after) = rest.strip_prefix("%%") {
            text.push('%');
            rest = after;
        } else if let Some((piece, after)) = parse_field(rest) {
            pieces.push(Piece::Text(std::mem::take(&mut text)));
            pieces.push(piece);
            rest = after;
        } else {
            text.push('%');
            rest = &rest[1..];
        }
    }
    text.push_str(rest);
    pieces.push(Piece::Text(text));
    pieces
}

fn parse_field(text: &str) -> Option<(Piece, &str)> {
    let (name, spec) = text.strip_prefix("%(")?.split_once(')')?;
    let field = match name {
        "remote_addr" => Field::RemoteAddr,
        "asctime" => Field::Time,
        "method" => Field::Method,
        "url" => Field::Url,
        "http_version" => Field::Version,
        "status_code" => Field::Status,
        "response_size" => Field::Size,
        "user_agent" => Field::Agent,
        "levelname" => Field::Level,
        "name" => Field::Name,
        "message" => Field::Message,
        "process" => Field::Process,
        _ => return None,
    };
    let end = spec.find(['s', 'd', 'i', 'r'])?;
    let flags = &spec[..end];
    let width = flags.trim_start_matches('-');
    let width = match width {
        "" => 0,
        digits => usize::from(digits.parse::<u8>().ok()?),
    };
    let left = flags.starts_with('-');
    Some((Piece::Field { field, left, width }, &spec[end + 1..]))
}

/// 引用符から抜け出す文字と、行や端末表示を偽装できる C0 / C1 制御文字を無害にする。
/// バイトは Python 版と同じく latin-1 として読む。
fn push_escaped(line: &mut Vec<u8>, value: &[u8]) {
    let space = |b: &u8| matches!(b, 0x09..=0x0d | 0x1c..=0x20 | 0x85 | 0xa0);
    let Some(start) = value.iter().position(|b| !space(b)) else {
        line.push(b'-');
        return;
    };
    let end = value.iter().rposition(|b| !space(b)).unwrap_or(start);
    let mut rest = &value[start..=end];
    loop {
        // そのまま書ける部分は、まとめて写す
        let plain = |&b: &u8| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\';
        let length = rest.iter().position(|b| !plain(b)).unwrap_or(rest.len());
        line.extend_from_slice(&rest[..length]);
        let Some((&byte, after)) = rest[length..].split_first() else {
            return;
        };
        rest = after;
        match byte {
            b'"' | b'\\' => line.extend_from_slice(&[b'\\', byte]),
            0xa0.. => line.extend_from_slice(char::from(byte).encode_utf8(&mut [0; 2]).as_bytes()),
            _ => {
                let _ = write!(line, "\\x{byte:02x}");
            }
        }
    }
}

fn push_ip(line: &mut Vec<u8>, ip: IpAddr) {
    let IpAddr::V4(ip) = ip else {
        let _ = write!(line, "{ip}");
        return;
    };
    for (i, part) in ip.octets().into_iter().enumerate() {
        if i > 0 {
            line.push(b'.');
        }
        push_number(line, part.into());
    }
}

pub struct AccessLog {
    writer: Arc<Writer>,
    format: Vec<Piece>,
    datefmt: String,
    name: String,
}

fn format_time(time: chrono::DateTime<chrono::Local>, datefmt: &str) -> Option<String> {
    let mut text = String::new();
    write!(text, "{}", time.format(datefmt)).ok()?;
    Some(text)
}

impl AccessLog {
    pub fn open(config: &Logging) -> io::Result<Self> {
        fs::create_dir_all(&config.log_dir)?;
        let path = log_path(config, config.access_log_file.as_deref(), "access");
        let mut datefmt = config.access_datefmt.clone();
        // chrono は知らない指定を整形時の失敗にするので、先に確かめる
        if StrftimeItems::new(&datefmt).any(|item| item == Item::Error)
            || format_time(chrono::Local::now(), &datefmt).is_none()
        {
            log::warn!("unsupported access_datefmt {datefmt:?}; using the default");
            datefmt = DEFAULT_DATEFMT.into();
        }
        Ok(Self {
            writer: writer_for(path, config.max_bytes, config.backup_count)?,
            format: parse_format(&config.access_format),
            datefmt,
            name: config.access_logger_name.clone(),
        })
    }

    fn push_time(&self, line: &mut Vec<u8>) {
        /// 整形済みの時刻。同じ秒の間は使い回す
        struct Now {
            second: i64,
            datefmt: String,
            text: String,
        }
        thread_local! {
            static NOW: RefCell<Option<Now>> = const { RefCell::new(None) };
        }
        let second = unix_seconds();
        NOW.with_borrow_mut(|now| {
            let cached = now.as_ref();
            if cached.is_none_or(|now| now.second != second || now.datefmt != self.datefmt) {
                let time = chrono::DateTime::from_timestamp(second, 0).unwrap_or_default();
                *now = Some(Now {
                    second,
                    datefmt: self.datefmt.clone(),
                    text: format_time(time.into(), &self.datefmt).unwrap_or_default(),
                });
            }
            line.extend_from_slice(now.as_ref().map_or(b"", |now| now.text.as_bytes()));
        });
    }

    fn format(&self, record: &Record<'_>) -> Vec<u8> {
        let mut line = Vec::with_capacity(128 + record.target.len() + record.agent.len());
        for piece in &self.format {
            let (field, left, width) = match piece {
                Piece::Text(text) => {
                    line.extend_from_slice(text.as_bytes());
                    continue;
                }
                Piece::Field { field, left, width } => (*field, *left, *width),
            };
            let start = line.len();
            let _ = match field {
                Field::RemoteAddr => {
                    push_ip(&mut line, record.ip);
                    Ok(())
                }
                Field::Time => {
                    self.push_time(&mut line);
                    Ok(())
                }
                Field::Method => {
                    push_escaped(&mut line, record.method);
                    Ok(())
                }
                Field::Url => {
                    push_escaped(&mut line, record.target);
                    Ok(())
                }
                Field::Version => {
                    push_escaped(&mut line, record.version.as_bytes());
                    Ok(())
                }
                Field::Status => {
                    push_number(&mut line, record.status.into());
                    Ok(())
                }
                Field::Size => {
                    push_number(&mut line, record.sent);
                    Ok(())
                }
                Field::Agent => {
                    push_escaped(&mut line, record.agent);
                    Ok(())
                }
                Field::Level => write!(line, "INFO"),
                Field::Name => write!(line, "{}", self.name),
                Field::Message => Ok(()),
                Field::Process => write!(line, "{}", std::process::id()),
            };
            let padding = width.saturating_sub(line.len() - start);
            if padding > 0 {
                let at = if left { line.len() } else { start };
                line.splice(at..at, std::iter::repeat_n(b' ', padding));
            }
        }
        line.push(b'\n');
        line
    }

    pub fn write(&self, record: &Record<'_>) {
        let line = self.format(record);
        let queue = &self.writer.0;
        let mut pending = lock(&queue.pending);
        let before = pending.lines.len();
        pending.push(&line);
        // 最初の 1 行と、まとめて書く量に達したときだけ起こす
        if before == 0 || (before < BATCH && pending.lines.len() >= BATCH) {
            queue.arrived.notify_one();
        }
    }

    /// 溜めた行を書き終えるまで待つ。終了の直前に呼ぶ。
    pub fn flush(&self) {
        let queue = &self.writer.0;
        let mut pending = lock(&queue.pending);
        let target = pending.taken + u64::from(!pending.lines.is_empty());
        pending.urgent = true;
        queue.arrived.notify_one();
        drop(
            queue
                .written
                .wait_while(pending, |p| p.done < target)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> Logging {
        let dir = std::env::temp_dir().join(format!("myhttp-log-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Logging {
            log_dir: dir.to_str().unwrap().into(),
            ..Logging::default()
        }
    }

    fn record<'a>(target: &'a [u8], agent: &'a [u8]) -> Record<'a> {
        Record {
            ip: "127.0.0.1".parse().unwrap(),
            method: b"GET",
            target,
            version: "HTTP/1.1",
            status: 200,
            sent: 5,
            agent,
        }
    }

    #[test]
    fn access_lines_are_escaped() {
        let log = AccessLog::open(&temp("escape")).unwrap();
        for (target, agent, expected) in [
            (
                &b"/a\"b\\\x1b"[..],
                &b""[..],
                r#""GET /a\"b\\\x1b HTTP/1.1" 200 5 "-""#,
            ),
            (
                b"/\r\n\x7f\x9b",
                b"  x  ",
                r#""GET /\x0d\x0a\x7f\x9b HTTP/1.1" 200 5 "x""#,
            ),
            (b"/\xe9", b" \t ", "\"GET /\u{e9} HTTP/1.1\" 200 5 \"-\""),
        ] {
            let line = String::from_utf8(log.format(&record(target, agent))).unwrap();
            assert!(line.starts_with("127.0.0.1 - - ["), "{line}");
            assert!(line.ends_with(&format!("] {expected}\n")), "{line}");
        }
    }

    #[test]
    fn custom_format_and_bad_datefmt() {
        let config = Logging {
            access_format: "%(status_code)d|%(method)-5s|%(url)4s|%%|%(nope)s|%(levelname)s".into(),
            access_datefmt: "%Q".into(),
            ..temp("format")
        };
        let log = AccessLog::open(&config).unwrap();
        assert_eq!(log.datefmt, DEFAULT_DATEFMT);
        let line = log.format(&record(b"/", b""));
        assert_eq!(line, b"200|GET  |   /|%|%(nope)s|INFO\n");
    }

    #[test]
    fn rotation_keeps_every_line_across_logs_and_reopens() {
        let config = Logging {
            access_format: "%(url)s".into(),
            max_bytes: 1000,
            backup_count: 1000,
            ..temp("rotate")
        };
        let logs = [
            AccessLog::open(&config).unwrap(),
            AccessLog::open(&config).unwrap(),
        ];
        assert!(Arc::ptr_eq(&logs[0].writer, &logs[1].writer));
        std::thread::scope(|scope| {
            for log in &logs {
                scope.spawn(move || {
                    for _ in 0..2000 {
                        log.write(&record(b"/0123456789", b""));
                    }
                });
            }
        });
        logs[0].flush();
        drop(logs);
        // reload 後に開き直したものが続きを書く
        let log = AccessLog::open(&config).unwrap();
        log.write(&record(b"/0123456789", b""));
        log.flush();

        let mut lines = 0;
        for entry in fs::read_dir(&config.log_dir).unwrap() {
            let text = fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(text.len() <= 1000, "{}", text.len());
            assert!(text.lines().all(|line| line == "/0123456789"));
            lines += text.lines().count();
        }
        assert_eq!(lines, 4001);
    }

    #[test]
    fn backup_count_limits_generations_and_two_handles_share_one() {
        let config = temp("backups");
        fs::create_dir_all(&config.log_dir).unwrap();
        let path = Path::new(&config.log_dir).join("x.log");
        let open = || RotatingFile::open(path.clone(), 10, 2).unwrap();
        let (mut a, mut b) = (open(), open());
        a.write(b"aaaaaaaa\n").unwrap();
        a.write(b"bb\n").unwrap();
        // b は古いファイルを開いたまま。世代を重ねて送らずに移る
        b.write(b"c\n").unwrap();
        let read = |name: &str| fs::read_to_string(Path::new(&config.log_dir).join(name)).ok();
        assert_eq!(read("x.log").unwrap(), "bb\nc\n");
        assert_eq!(read("x.log.1").unwrap(), "aaaaaaaa\n");
        assert!(read("x.log.2").is_none());
        // 1 行が上限より長くても書く。古い世代は backup_count で打ち切る
        b.write(b"dddddddddddddddd\n").unwrap();
        b.write(b"e\n").unwrap();
        assert_eq!(read("x.log").unwrap(), "e\n");
        assert_eq!(read("x.log.1").unwrap(), "dddddddddddddddd\n");
        assert_eq!(read("x.log.2").unwrap(), "bb\nc\n");
        assert!(read("x.log.3").is_none());
    }

    #[test]
    fn overflowing_lines_are_counted() {
        let mut pending = Pending::default();
        for _ in 0..10 {
            pending.push(&vec![b'x'; MAX_PENDING / 8]);
        }
        assert_eq!((pending.lines.len(), pending.dropped), (MAX_PENDING, 2));
    }

    #[test]
    fn logger_filters_sanitizes_and_can_be_replaced() {
        let first = temp("first");
        init(&first).unwrap();
        log::info!("one\ntwo\x1b[31m");
        log::debug!("hidden");
        log::info!(target: "rustls::client", "noise");
        log::warn!(target: "rustls::client", "important");
        let second = Logging {
            level: "debug".into(),
            ..temp("second")
        };
        init(&second).unwrap();
        log::debug!("shown");
        log::logger().flush();

        let read = |c: &Logging| {
            fs::read_to_string(Path::new(&c.log_dir).join("myhttpserver.error.log")).unwrap()
        };
        let text = read(&first);
        // ロガーはプロセスに 1 つなので、並行するテストの行も混ざる
        let own = |line: &&str| line.contains("logging::tests:") || line.contains("rustls::client");
        assert_eq!(text.lines().filter(own).count(), 2, "{text}");
        assert!(text.contains(" [INFO] myhttpserver::logging::tests:"));
        assert!(text.contains(r"one\ntwo\x1b[31m"));
        assert!(text.contains(" [WARNING] rustls::client:"));
        assert!(read(&second).contains("[DEBUG]"));
    }
}
