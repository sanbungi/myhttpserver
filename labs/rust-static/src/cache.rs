//! 静的ファイルのメモリキャッシュ。全スレッドで 1 つを共有する。

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use bytes::Bytes;
use tokio::sync::OnceCell;

/// これ以下のファイルは、別スレッドへ渡すよりその場で読む方が速い
const INLINE_SIZE: u64 = 64 * 1024;
const INLINE_COMPRESS_SIZE: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Encoding {
    Zstd,
    Gzip,
}

impl Encoding {
    pub fn name(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Level {
    /// 使い回す結果。時間をかけて小さくする
    Cached,
    Dynamic,
}

pub fn compress(body: &[u8], encoding: Encoding, level: Level) -> Vec<u8> {
    let (zstd_level, gzip_level) = match level {
        Level::Cached => (9, 6),
        // zlib-rs の 1 は速さ優先で、zlib の 1 より 2 割ほど大きくなる
        Level::Dynamic => (3, 2),
    };
    match encoding {
        Encoding::Zstd => zstd::bulk::compress(body, zstd_level).expect("zstd to memory"),
        Encoding::Gzip => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(gzip_level));
            encoder.write_all(body).expect("gzip to memory");
            encoder.finish().expect("gzip to memory")
        }
    }
}

type Signature = (i64, i64, u64, u64);

fn signature(meta: &Metadata) -> Signature {
    (meta.mtime(), meta.mtime_nsec(), meta.size(), meta.ino())
}

pub struct Entry {
    pub path: Vec<u8>,
    pub size: u64,
    /// 秒単位。Last-Modified と同じ精度で比較する
    pub modified: i64,
    pub last_modified: String,
    pub etag: String,
    /// 大きなファイルは None。都度ディスクから流す
    pub body: Option<Bytes>,
    signature: Signature,
    checked: AtomicU64,
    used: AtomicU64,
    charged: AtomicUsize,
    variants: [OnceCell<Bytes>; 2],
}

pub struct FileCache {
    entries: RwLock<HashMap<Vec<u8>, Arc<Entry>>>,
    bytes: AtomicUsize,
    max_size: usize,
    max_file_size: u64,
    revalidate: Duration,
    epoch: Instant,
}

impl FileCache {
    pub fn new(max_size: usize, max_file_size: u64, revalidate: Duration) -> Self {
        Self {
            entries: RwLock::default(),
            bytes: AtomicUsize::new(0),
            max_size,
            max_file_size,
            revalidate,
            epoch: Instant::now(),
        }
    }

    /// 通常ファイルなら Entry。存在しない・通常ファイルでないなら None。
    pub async fn get(&self, path: &[u8]) -> io::Result<Option<Arc<Entry>>> {
        let now = self.epoch.elapsed().as_micros() as u64;
        let cached = self.entries.read().unwrap().get(path).cloned();
        if let Some(entry) = &cached {
            entry.used.store(now, Relaxed);
            if now.saturating_sub(entry.checked.load(Relaxed)) < self.revalidate.as_micros() as u64
            {
                return Ok(cached);
            }
        }
        let meta = match fs::metadata(OsStr::from_bytes(path)) {
            Ok(meta) => Some(meta),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
            // 不在のほか、長すぎる名前や symlink の循環
            Err(_) => None,
        };
        if let Some(entry) = cached {
            if meta
                .as_ref()
                .is_some_and(|m| signature(m) == entry.signature)
            {
                entry.checked.store(now, Relaxed);
                return Ok(Some(entry));
            }
            self.remove(path);
        }
        // FIFO やデバイスを開くと止まるので、開く前に確かめる
        let Some(meta) = meta.filter(Metadata::is_file) else {
            return Ok(None);
        };

        let entry = if meta.size() > self.max_file_size {
            build(path.to_vec(), &meta, None, now)
        } else if meta.size() <= INLINE_SIZE {
            load(path.to_vec(), now)?
        } else {
            let path = path.to_vec();
            tokio::task::spawn_blocking(move || load(path, now)).await??
        };
        let entry = Arc::new(entry);
        self.insert(entry.clone());
        Ok(Some(entry))
    }

    /// 圧縮版を返す。同時に求められても 1 回だけ作る。
    pub async fn variant(&self, entry: &Arc<Entry>, body: &Bytes, encoding: Encoding) -> Bytes {
        let make = || async {
            let made: Bytes = if body.len() <= INLINE_COMPRESS_SIZE {
                compress(body, encoding, Level::Cached).into()
            } else {
                let body = body.clone();
                let task =
                    tokio::task::spawn_blocking(move || compress(&body, encoding, Level::Cached));
                task.await.expect("compression does not panic").into()
            };
            self.charge(entry, made.len());
            made
        };
        entry.variants[encoding as usize]
            .get_or_init(make)
            .await
            .clone()
    }

    fn charge(&self, entry: &Arc<Entry>, size: usize) {
        let mut entries = self.entries.write().unwrap();
        // 作っている間に外された entry を数えると、二度と引かれない
        if entries
            .get(&entry.path)
            .is_some_and(|e| Arc::ptr_eq(e, entry))
        {
            entry.charged.fetch_add(size, Relaxed);
            self.bytes.fetch_add(size, Relaxed);
            self.evict(&mut entries);
        }
    }

    fn insert(&self, entry: Arc<Entry>) {
        let mut entries = self.entries.write().unwrap();
        self.bytes.fetch_add(entry.charged.load(Relaxed), Relaxed);
        if let Some(old) = entries.insert(entry.path.clone(), entry) {
            self.bytes.fetch_sub(old.charged.load(Relaxed), Relaxed);
        }
        self.evict(&mut entries);
    }

    fn remove(&self, path: &[u8]) {
        if let Some(old) = self.entries.write().unwrap().remove(path) {
            self.bytes.fetch_sub(old.charged.load(Relaxed), Relaxed);
        }
    }

    fn evict(&self, entries: &mut HashMap<Vec<u8>, Arc<Entry>>) {
        while self.bytes.load(Relaxed) > self.max_size && entries.len() > 1 {
            let oldest = entries
                .values()
                .min_by_key(|e| e.used.load(Relaxed))
                .cloned();
            let Some(oldest) = oldest else { return };
            entries.remove(&oldest.path);
            self.bytes.fetch_sub(oldest.charged.load(Relaxed), Relaxed);
        }
    }
}

fn load(path: Vec<u8>, now: u64) -> io::Result<Entry> {
    // stat と内容が食い違わないよう、開いたファイルに対して fstat する
    let mut file = File::open(OsStr::from_bytes(&path))?;
    let meta = file.metadata()?;
    let mut body = Vec::with_capacity(meta.size() as usize);
    file.read_to_end(&mut body)?;
    Ok(build(path, &meta, Some(body.into()), now))
}

fn build(path: Vec<u8>, meta: &Metadata, body: Option<Bytes>, now: u64) -> Entry {
    let size = body.as_ref().map_or(meta.size(), |b| b.len() as u64);
    let nanos = meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128;
    let modified = UNIX_EPOCH + Duration::from_secs(meta.mtime().max(0) as u64);
    Entry {
        path,
        size,
        modified: meta.mtime(),
        last_modified: httpdate::fmt_http_date(modified),
        etag: format!("{nanos:x}-{:x}", meta.size()),
        charged: AtomicUsize::new(512 + body.as_ref().map_or(0, Bytes::len)),
        body,
        signature: signature(meta),
        checked: AtomicU64::new(now),
        used: AtomicU64::new(now),
        variants: Default::default(),
    }
}
