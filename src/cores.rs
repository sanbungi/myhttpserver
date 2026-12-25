//! 接続を処理するスレッド。それぞれが自分の epoll を持つ。
//!
//! 1 つの実行環境を分け合うと、通知を受けたスレッドと処理するスレッドが毎回変わり、
//! 接続の状態がコアの間を行き来する。接続を 1 つのスレッドに任せると、それが無くなる。

use std::cell::Cell;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tokio::runtime::{Builder, Handle};
use tokio::sync::watch;

use crate::privileges::Identity;

/// ブロックする処理のスレッドの、全体での上限
const MAX_BLOCKING: usize = 512;
const STOP_TIMEOUT: Duration = Duration::from_secs(1);

thread_local! {
    static CURRENT: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// いまのスレッドの番号。接続を処理するスレッドでなければ、どれとも違う値。
pub fn current() -> usize {
    CURRENT.get()
}

pub struct Cores {
    cores: Vec<Core>,
    /// 次の待ち受けを任せるスレッド
    next: AtomicUsize,
    stop: watch::Sender<bool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

struct Core {
    runtime: Handle,
    connections: Arc<AtomicUsize>,
}

/// 処理中の接続。終わるか捨てられると、数から引く。
pub struct Counted(Arc<AtomicUsize>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl Cores {
    /// count は 1 以上。user があれば、その権限で動かす。
    pub fn start(count: usize, user: Option<&Identity>) -> io::Result<Self> {
        let mut started = Self {
            cores: Vec::new(),
            next: AtomicUsize::new(0),
            stop: watch::Sender::new(false),
            threads: Mutex::default(),
        };
        for index in 0..count {
            let runtime = Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads((MAX_BLOCKING / count).max(16))
                .build()?;
            started.cores.push(Core {
                runtime: runtime.handle().clone(),
                connections: Arc::default(),
            });
            let mut stop = started.stop.subscribe();
            // ブロックする処理のスレッドは、このスレッドが作るので権限を引き継ぐ
            let user = user.cloned();
            let run = move || {
                if let Some(user) = user {
                    user.assume_or_abort();
                }
                CURRENT.set(index);
                let _ = runtime.block_on(stop.wait_for(|stop| *stop));
                // ファイルの読み取りなど、止められない処理を待ち続けない
                runtime.shutdown_timeout(STOP_TIMEOUT);
            };
            let thread = thread::Builder::new().name(format!("core-{index}"));
            started.threads.lock().unwrap().push(thread.spawn(run)?);
        }
        Ok(started)
    }

    /// 待ち受けを任せる実行環境。
    ///
    /// 専用のスレッドで受け付けると、忙しいときに処理するスレッドと CPU を奪い合い、
    /// 一斉に届いた接続が待たされる。
    pub fn listening(&self) -> Handle {
        let index = self.next.fetch_add(1, Relaxed) % self.cores.len();
        self.cores[index].runtime.clone()
    }

    /// 接続のいちばん少ないスレッド。Counted は接続を閉じるまで持つ。
    ///
    /// Future を受け取って包むと、包むたびに大きさが倍になり、接続あたり数十 KB を無駄にする。
    /// 呼び出し側で spawn する。
    pub fn assign(&self) -> (&Handle, Counted) {
        let least = self
            .cores
            .iter()
            .min_by_key(|c| c.connections.load(Relaxed));
        let core = least.expect("there is at least one");
        core.connections.fetch_add(1, Relaxed);
        (&core.runtime, Counted(core.connections.clone()))
    }
}

/// 残っている処理を打ち切り、スレッドが終わるのを待つ。
impl Drop for Cores {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        for thread in self.threads.lock().unwrap().drain(..) {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn connections_are_spread_and_stay_on_their_thread() {
        assert_eq!(current(), usize::MAX);
        let cores = Cores::start(3, None).unwrap();
        let (sender, receiver) = mpsc::channel();
        let release = watch::Sender::new(false);
        let open = |cores: &Cores| {
            let (sender, mut release) = (sender.clone(), release.subscribe());
            let (runtime, counted) = cores.assign();
            runtime.spawn(async move {
                let _counted = counted;
                let before = current();
                tokio::time::sleep(Duration::from_millis(5)).await;
                assert_eq!(tokio::spawn(async { current() }).await.unwrap(), before);
                sender.send(before).unwrap();
                let _ = release.wait_for(|release| *release).await;
            });
            receiver.recv_timeout(Duration::from_secs(5)).unwrap()
        };
        let mut used: Vec<_> = (0..6).map(|_| open(&cores)).collect();
        used.sort_unstable();
        assert_eq!(used, [0, 0, 1, 1, 2, 2]);
        // 失敗した接続も、残りを巻き込まずに数から引かれる
        let (runtime, counted) = cores.assign();
        runtime.spawn(async move {
            let _counted = counted;
            panic!("expected by the test")
        });
        release.send_replace(true);
        let total = || {
            cores
                .cores
                .iter()
                .map(|c| c.connections.load(Relaxed))
                .sum::<usize>()
        };
        for _ in 0..500 {
            if total() == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(total(), 0);
        // 終わらない接続があっても止まる
        cores.assign().0.spawn(std::future::pending::<()>());
        drop(cores);
    }
}
