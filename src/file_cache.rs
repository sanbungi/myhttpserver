//! 静的ファイルのメモリキャッシュ。全スレッドで 1 つを共有する。
//!
//! 本体と圧縮版を合計サイズの上限つきで持つ。`revalidate` ごとに stat し、
//! 更新時刻・サイズ・inode が変わっていれば読み直す。

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use tokio::sync::OnceCell;

use crate::compress::{Encoding, Level, compress};
use crate::config;
use crate::http::coarse_clock;
use crate::sealed::Sealed;
use crate::static_files::builtin_type;

/// これ以下のファイルは、別スレッドへ渡すよりその場で読む方が速い
const INLINE_SIZE: u64 = 64 * 1024;
const OVERHEAD: usize = 512;
/// これ以上のファイルは、カーネルに写さずに送れる形で持つ
pub const SEALED_SIZE: u64 = 32 * 1024;

type Signature = (i64, i64, u64, u64);

fn signature(meta: &Metadata) -> Signature {
    (meta.mtime(), meta.mtime_nsec(), meta.size(), meta.ino())
}

pub struct Entry {
    pub path: Vec<u8>,
    pub size: u64,
    /// 秒単位。Last-Modified と同じ精度で比較する
    pub modified: i64,
    pub last_modified: Bytes,
    /// そのままの本文と、`Encoding` の順の圧縮版の ETag
    pub etags: [Bytes; 3],
    /// 内蔵の表で決まる Content-Type
    pub kind: Option<&'static str>,
    /// 大きなファイルは None。都度ディスクから流す
    pub body: Option<Bytes>,
    /// body の実体。小さなファイルでは None
    pub sealed: Option<Arc<Sealed>>,
    signature: Signature,
    checked: AtomicU64,
    used: AtomicU64,
    charged: AtomicUsize,
    variants: [OnceCell<Bytes>; 2],
}

/// 設定を読み直しても引き継ぐ累計。
#[derive(Default)]
pub struct Counters {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub evictions: AtomicU64,
}

pub struct FileCache {
    entries: RwLock<HashMap<Vec<u8>, Arc<Entry>>>,
    bytes: AtomicUsize,
    max_size: usize,
    max_file_size: u64,
    revalidate: Duration,
    counters: Arc<Counters>,
}

impl FileCache {
    pub fn new(config: &config::FileCache, counters: Arc<Counters>) -> Self {
        Self {
            entries: RwLock::default(),
            bytes: AtomicUsize::new(0),
            max_size: config.max_size as usize,
            max_file_size: config.max_file_size.min(config.max_size),
            revalidate: config.revalidate,
            counters,
        }
    }

    /// 通常ファイルなら Entry。存在しない・通常ファイルでないなら None。
    pub async fn get(&self, path: &[u8]) -> io::Result<Option<Arc<Entry>>> {
        let now = monotonic_micros();
        let cached = self.entries.read().unwrap().get(path).cloned();
        if let Some(entry) = &cached {
            // 同じ値を書き直すと、ほかのコアの持つ複製を無駄に無効にする
            if entry.used.load(Relaxed) != now {
                entry.used.store(now, Relaxed);
            }
            if now.saturating_sub(entry.checked.load(Relaxed)) < self.revalidate.as_micros() as u64
            {
                self.counters.hits.fetch_add(1, Relaxed);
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
                self.counters.hits.fetch_add(1, Relaxed);
                return Ok(Some(entry));
            }
            self.remove(path);
        }
        // FIFO やデバイスを開くと止まるので、開く前に確かめる
        let Some(meta) = meta.filter(Metadata::is_file) else {
            return Ok(None);
        };

        self.counters.misses.fetch_add(1, Relaxed);
        let entry = if meta.size() > self.max_file_size {
            build(path.to_vec(), &meta, None, None, now)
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
            let made = compress(body.clone(), encoding, Level::Cached).await;
            self.charge(entry, made.len());
            made
        };
        entry.variants[encoding as usize]
            .get_or_init(make)
            .await
            .clone()
    }

    /// すべて捨てて件数を返す。
    pub fn clear(&self) -> usize {
        let mut entries = self.entries.write().unwrap();
        self.bytes.store(0, Relaxed);
        let count = entries.len();
        entries.clear();
        count
    }

    /// (件数, バイト数)
    pub fn usage(&self) -> (usize, usize) {
        (self.entries.read().unwrap().len(), self.bytes.load(Relaxed))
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
        let mut entries = self.entries.write().unwrap();
        if let Some(old) = entries.remove(path) {
            self.bytes.fetch_sub(old.charged.load(Relaxed), Relaxed);
        }
    }

    /// 使われていない順に捨てる。順序は捨てるときだけ調べるので、1 割の余裕ができるまで続ける。
    fn evict(&self, entries: &mut HashMap<Vec<u8>, Arc<Entry>>) {
        if self.bytes.load(Relaxed) <= self.max_size || entries.len() <= 1 {
            return;
        }
        let mut oldest: Vec<_> = entries.values().cloned().collect();
        oldest.sort_unstable_by_key(|e| e.used.load(Relaxed));
        oldest.pop(); // いま使うものは残す
        let goal = self.max_size - self.max_size / 10;
        for entry in oldest {
            if self.bytes.load(Relaxed) <= goal {
                return;
            }
            entries.remove(&entry.path);
            self.bytes.fetch_sub(entry.charged.load(Relaxed), Relaxed);
            self.counters.evictions.fetch_add(1, Relaxed);
        }
    }
}

/// 数ミリ秒の粗さで進む時刻。
fn monotonic_micros() -> u64 {
    let (seconds, nanos) = coarse_clock(libc::CLOCK_MONOTONIC_COARSE);
    seconds as u64 * 1_000_000 + nanos as u64 / 1000
}

fn load(path: Vec<u8>, now: u64) -> io::Result<Entry> {
    // stat と内容が食い違わないよう、開いたファイルに対して fstat する
    let mut file = File::open(OsStr::from_bytes(&path))?;
    let meta = file.metadata()?;
    if meta.size() >= SEALED_SIZE {
        if let Ok(sealed) = Sealed::copy_of(&mut file) {
            let body = sealed.bytes();
            return Ok(build(path, &meta, Some(body), Some(sealed), now));
        }
        file.rewind()?; // 記述子が足りないときなど。普通のメモリに読む
    }
    let mut body = Vec::with_capacity(meta.size() as usize);
    file.read_to_end(&mut body)?;
    Ok(build(path, &meta, Some(body.into()), None, now))
}

fn build(
    path: Vec<u8>,
    meta: &Metadata,
    body: Option<Bytes>,
    sealed: Option<Arc<Sealed>>,
    now: u64,
) -> Entry {
    let size = body.as_ref().map_or(meta.size(), |b| b.len() as u64);
    let nanos = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
    let modified = UNIX_EPOCH + Duration::from_secs(meta.mtime().max(0) as u64);
    Entry {
        size,
        modified: meta.mtime(),
        last_modified: httpdate::fmt_http_date(modified).into(),
        etags: ["", "-gzip", "-zstd"]
            .map(|suffix| format!("\"{nanos:x}-{:x}{suffix}\"", meta.size()).into()),
        kind: builtin_type(&path),
        charged: AtomicUsize::new(OVERHEAD + body.as_ref().map_or(0, Bytes::len)),
        body,
        sealed,
        signature: signature(meta),
        checked: AtomicU64::new(now),
        used: AtomicU64::new(now),
        variants: Default::default(),
        path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache(max_size: u64, revalidate: Duration) -> FileCache {
        let config = config::FileCache {
            max_size,
            max_file_size: 1 << 20,
            revalidate,
        };
        FileCache::new(&config, Arc::default())
    }

    #[tokio::test]
    async fn rereads_changed_files_and_counts_usage() {
        let dir = std::env::temp_dir().join(format!("file-cache-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a");
        let key = path.as_os_str().as_bytes();
        fs::write(&path, vec![b'a'; 1000]).unwrap();
        let cache = cache(1 << 20, Duration::ZERO);
        let first = cache.get(key).await.unwrap().unwrap();
        let body = first.body.clone().unwrap();
        let packed = cache.variant(&first, &body, Encoding::Gzip).await;
        assert_eq!(cache.usage(), (1, OVERHEAD + 1000 + packed.len()));

        fs::write(&path, b"changed").unwrap();
        let second = cache.get(key).await.unwrap().unwrap();
        assert_eq!(second.body.as_deref(), Some(&b"changed"[..]));
        // 外された entry の圧縮版は数えない
        cache.variant(&first, &body, Encoding::Zstd).await;
        assert_eq!(cache.usage(), (1, OVERHEAD + 7));
        assert!(
            cache
                .get(dir.as_os_str().as_bytes())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(cache.clear(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn evicts_the_oldest() {
        let dir = std::env::temp_dir().join(format!("file-cache-lru-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let cache = cache(5 * (1000 + OVERHEAD as u64), Duration::from_secs(60));
        let key = |i: usize| dir.join(i.to_string()).as_os_str().as_bytes().to_vec();
        for i in 0..6 {
            fs::write(dir.join(i.to_string()), vec![0; 1000]).unwrap();
            cache.get(&key(i)).await.unwrap().unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            cache.get(&key(0)).await.unwrap().unwrap();
        }
        let (count, bytes) = cache.usage();
        assert!(count >= 4 && bytes <= 5 * (1000 + OVERHEAD));
        let entries = cache.entries.read().unwrap();
        assert!(entries.contains_key(&key(0)) && !entries.contains_key(&key(1)));
        drop(entries);
        fs::remove_dir_all(dir).unwrap();
    }
}
