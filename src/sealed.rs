//! 書き換えられないメモリ上のファイル。`Bytes` としても、sendfile の送り元としても使える。
//!
//! 元のファイルを直接 sendfile すると、送っている間の書き換えが応答に混ざる。
//! 写しを封印しておけば、読んだときの内容がそのまま届く。

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd};
use std::ptr::{NonNull, null_mut};
use std::slice;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use bytes::Bytes;

/// 同時に持つ数の上限。1 つがファイル記述子を 1 つ使う
const MAX_OPEN: usize = 1024;
static OPEN: AtomicUsize = AtomicUsize::new(0);

pub struct Sealed {
    file: File,
    start: NonNull<u8>,
    length: usize,
    _slot: Slot,
}

// SAFETY: 封印した後は、誰も中身を変えられない
unsafe impl Send for Sealed {}
unsafe impl Sync for Sealed {}

struct Slot;

impl Slot {
    fn take() -> io::Result<Self> {
        let slot = Self; // 超えたときも drop で戻す
        match OPEN.fetch_add(1, Relaxed) < MAX_OPEN {
            true => Ok(slot),
            false => Err(io::Error::other("too many sealed files")),
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Relaxed);
    }
}

impl Sealed {
    /// source の残りを写す。空なら失敗する。
    pub fn copy_of(source: &mut File) -> io::Result<Arc<Self>> {
        const NAME: &CStr = c"myhttpserver-file";
        const SEALS: libc::c_int =
            libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        let slot = Slot::take()?;
        let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        // SAFETY: NAME は NUL で終わる
        let fd = check(unsafe { libc::memfd_create(NAME.as_ptr(), flags) })?;
        // SAFETY: いま作った、ほかに持ち主のいない記述子
        let mut file = unsafe { File::from_raw_fd(fd) };
        io::copy(source, &mut file)?;
        // SAFETY: 整数を渡すだけ
        check(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SEALS) })?;
        let length = file.metadata()?.len() as usize;
        // MAP_SHARED は、古いカーネルでは書き込みを封じたファイルに使えない
        let flags = libc::MAP_PRIVATE | libc::MAP_POPULATE;
        // SAFETY: 新しい場所に、読み取り専用で割り当てる
        let start = unsafe { libc::mmap(null_mut(), length, libc::PROT_READ, flags, fd, 0) };
        if start == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Arc::new(Self {
            file,
            start: NonNull::new(start.cast()).ok_or(io::ErrorKind::InvalidData)?,
            length,
            _slot: slot,
        }))
    }

    pub fn bytes(self: &Arc<Self>) -> Bytes {
        struct Owner(Arc<Sealed>);
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                self.0.as_slice()
            }
        }
        Bytes::from_owner(Owner(self.clone()))
    }

    /// part がこの中の一部なら、ファイルとその位置。
    pub fn locate(&self, part: &[u8]) -> Option<(BorrowedFd<'_>, u64)> {
        let offset = part
            .as_ptr()
            .addr()
            .checked_sub(self.start.as_ptr().addr())?;
        let end = offset.checked_add(part.len())?;
        (end <= self.length).then(|| (self.file.as_fd(), offset as u64))
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: 長さは割り当てたときのまま。封印したので縮みも書き換わりもしない
        unsafe { slice::from_raw_parts(self.start.as_ptr(), self.length) }
    }
}

impl Drop for Sealed {
    fn drop(&mut self) {
        // SAFETY: copy_of で割り当てた範囲。参照はすべて Arc を持つ
        unsafe { libc::munmap(self.start.as_ptr().cast(), self.length) };
    }
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(result),
    }
}

/// file の offset から count バイトまでを、写さずに socket へ送る。offset は送った分だけ進む。
pub fn send(
    socket: &impl AsRawFd,
    file: BorrowedFd<'_>,
    offset: &mut u64,
    count: u64,
) -> io::Result<usize> {
    let mut position = libc::off64_t::try_from(*offset).map_err(io::Error::other)?;
    let count = count.min(1 << 30) as usize;
    let (socket, file) = (socket.as_raw_fd(), file.as_raw_fd());
    // SAFETY: position は呼び出しの間だけ使われる
    let sent = unsafe { libc::sendfile64(socket, file, &raw mut position, count) };
    let sent = usize::try_from(sent).map_err(|_| io::Error::last_os_error())?;
    *offset += sent as u64;
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::FileExt;

    use super::*;

    #[test]
    fn a_copy_never_changes() {
        let path = std::env::temp_dir().join(format!("sealed-{}", std::process::id()));
        std::fs::write(&path, vec![b'a'; 100_000]).unwrap();
        let sealed = Sealed::copy_of(&mut File::open(&path).unwrap()).unwrap();
        std::fs::write(&path, b"changed").unwrap();
        let bytes = sealed.bytes();
        assert!(bytes.len() == 100_000 && bytes.iter().all(|&b| b == b'a'));
        assert!((&sealed.file).write_all(b"b").is_err());
        assert!(sealed.file.write_at(b"b", 0).is_err() && sealed.file.set_len(1).is_err());

        let at = |part: &[u8]| sealed.locate(part).map(|(_, offset)| offset);
        assert_eq!(at(&bytes), Some(0));
        assert_eq!(at(&bytes.slice(10..20)), Some(10));
        assert_eq!(at(&bytes[99_999..]), Some(99_999));
        assert_eq!(at(&vec![b'a'; 100_000]), None);

        // 応答が本文を持っている間は、キャッシュから外されても残る
        drop(sealed);
        assert_eq!(bytes[99_999], b'a');
        std::fs::write(&path, b"").unwrap();
        assert!(Sealed::copy_of(&mut File::open(&path).unwrap()).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
