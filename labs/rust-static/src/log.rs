//! アクセスログ。書式は Python 版と同じ。書き込みは専用スレッドがまとめて行う。

use std::cell::RefCell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_BYTES: u64 = 5 * 1024 * 1024;
const BACKUPS: u32 = 5;
const BATCH: usize = 64 * 1024;
/// 書き込みが追いつかなければ待たせる。記録は捨てない
const MAX_PENDING: usize = 8 * 1024 * 1024;
/// 1 行ごとに書き込みスレッドを起こすと、切り替えだけで処理能力が半分になる
const MAX_DELAY: Duration = Duration::from_millis(50);

thread_local! {
    static NOW: RefCell<(u64, String)> = const { RefCell::new((0, String::new())) };
}

pub struct Record<'a> {
    pub ip: &'a str,
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub version: &'a [u8],
    pub status: u16,
    pub sent: u64,
    pub agent: &'a [u8],
}

#[derive(Default)]
struct Pending {
    lines: Vec<u8>,
    closed: bool,
}

#[derive(Default)]
struct Shared {
    pending: Mutex<Pending>,
    arrived: Condvar,
    written: Condvar,
}

pub struct AccessLog(Arc<Shared>);

impl Drop for AccessLog {
    fn drop(&mut self) {
        self.0.pending.lock().unwrap().closed = true;
        self.0.arrived.notify_one();
    }
}

impl AccessLog {
    pub fn open(path: PathBuf) -> io::Result<(Self, JoinHandle<()>)> {
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let shared = Arc::new(Shared::default());
        let source = shared.clone();
        let writer = std::thread::spawn(move || {
            if let Err(e) = run(&path, file, &source) {
                eprintln!("access log stopped: {e}");
                // 以後の行を溜めず、待っているスレッドも放す
                source.pending.lock().unwrap().closed = true;
                source.written.notify_all();
            }
        });
        Ok((Self(shared), writer))
    }

    pub fn write(&self, record: &Record<'_>) {
        let Record {
            ip,
            method,
            target,
            version,
            status,
            sent,
            agent,
        } = *record;
        let mut line = Vec::with_capacity(128 + target.len() + agent.len());
        let _ = write!(line, "{ip} - - [");
        with_timestamp(|now| line.extend_from_slice(now.as_bytes()));
        line.extend_from_slice(b"] \"");
        push_escaped(&mut line, method);
        line.push(b' ');
        push_escaped(&mut line, target);
        line.push(b' ');
        push_escaped(&mut line, version);
        let _ = write!(line, "\" {status} {sent} \"");
        push_escaped(&mut line, agent);
        line.extend_from_slice(b"\"\n");
        let full = |pending: &mut Pending| pending.lines.len() > MAX_PENDING && !pending.closed;
        let pending = self.0.pending.lock().unwrap();
        let mut pending = self.0.written.wait_while(pending, full).unwrap();
        if pending.closed {
            return;
        }
        let before = pending.lines.len();
        pending.lines.extend_from_slice(&line);
        // 最初の 1 行と、まとめて書く量に達したときだけ起こす
        if before == 0 || (before < BATCH && pending.lines.len() >= BATCH) {
            self.0.arrived.notify_one();
        }
    }
}

fn with_timestamp(use_it: impl FnOnce(&str)) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    NOW.with_borrow_mut(|(second, text)| {
        if *second != now {
            *second = now;
            *text = chrono::Local::now()
                .format("%d/%b/%Y:%H:%M:%S %z")
                .to_string();
        }
        use_it(text);
    });
}

/// 引用符から抜け出す文字と、行や端末表示を偽装できる制御文字を無害にする。
fn push_escaped(line: &mut Vec<u8>, value: &[u8]) {
    for &byte in value {
        match byte {
            b'"' | b'\\' => line.extend_from_slice(&[b'\\', byte]),
            0x20..0x7f => line.push(byte),
            _ => {
                let _ = write!(line, "\\x{byte:02x}");
            }
        }
    }
}

fn run(path: &Path, mut file: File, shared: &Shared) -> io::Result<()> {
    let mut size = file.metadata()?.len();
    let mut batch = Vec::with_capacity(BATCH * 2);
    loop {
        let idle = |pending: &mut Pending| pending.lines.is_empty() && !pending.closed;
        let small = |pending: &mut Pending| pending.lines.len() < BATCH && !pending.closed;
        let pending = shared.pending.lock().unwrap();
        let pending = shared.arrived.wait_while(pending, idle).unwrap();
        let (mut pending, _) = shared
            .arrived
            .wait_timeout_while(pending, MAX_DELAY, small)
            .unwrap();
        std::mem::swap(&mut pending.lines, &mut batch);
        let closed = pending.closed;
        drop(pending);
        shared.written.notify_all();

        if size > 0 && size + batch.len() as u64 > MAX_BYTES {
            rotate(path)?;
            file = OpenOptions::new().create(true).append(true).open(path)?;
            size = 0;
        }
        file.write_all(&batch)?;
        size += batch.len() as u64;
        batch.clear();
        if closed {
            return Ok(());
        }
    }
}

fn rotate(path: &Path) -> io::Result<()> {
    let numbered = |n: u32| PathBuf::from(format!("{}.{n}", path.display()));
    for n in (1..BACKUPS).rev() {
        if numbered(n).exists() {
            fs::rename(numbered(n), numbered(n + 1))?;
        }
    }
    fs::rename(path, numbered(1))
}

#[cfg(test)]
mod tests {
    use super::{AccessLog, Record};

    #[test]
    fn every_line_is_written_and_escaped() {
        let path = std::env::temp_dir().join(format!("rust-static-log-{}", std::process::id()));
        let (log, writer) = AccessLog::open(path.clone()).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..5000 {
                        log.write(&Record {
                            ip: "127.0.0.1",
                            method: b"GET",
                            target: b"/a\"b\\\x1b",
                            version: b"HTTP/1.1",
                            status: 200,
                            sent: 5,
                            agent: b"-",
                        });
                    }
                });
            }
        });
        drop(log);
        writer.join().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(text.lines().count(), 20_000);
        let ending = r#""GET /a\"b\\\x1b HTTP/1.1" 200 5 "-""#;
        assert!(
            text.lines().all(|line| line.ends_with(ending)),
            "{}",
            &text[..200]
        );
    }
}
