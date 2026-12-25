//! ある世代の設定で動く server 1 つ分の状態。すべてのスレッドで共有する。

use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker, ready};

use tokio::sync::watch;

use crate::config;
use crate::control::Control;
use crate::file_cache::FileCache;
use crate::http::Request;
use crate::limits::{BanList, IpTable};
use crate::logging::AccessLog;
use crate::names::Names;
use crate::pipeline::Dump;
use crate::response_cache::ResponseCache;
use crate::router::Routes;
use crate::stats::ServerStats;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Phase {
    Running,
    /// 新しいリクエストを受けず、処理中のものを終えて閉じる
    Draining,
    /// 処理中のものも打ち切る
    Killed,
}

/// 段階が進むのを待つ。途中で捨ててよい。
pub async fn reached(phase: &mut watch::Receiver<Phase>, wanted: Phase) {
    // 送り手が居なくなるのは、その世代を片付けた後だけ
    let _ = phase.wait_for(|phase| *phase >= wanted).await;
}

/// `reached` を、何度も安く確かめられる形にしたもの。
///
/// 待つ登録には全接続で共有する lock が要るので、接続の間は登録したままにする。
pub struct Reach {
    /// 登録した後に変化があったかを見る
    seen: watch::Receiver<Phase>,
    reached: Pin<Box<dyn Future<Output = ()> + Send>>,
    waker: Option<Waker>,
    done: bool,
}

impl Reach {
    pub fn new(phase: &watch::Receiver<Phase>, wanted: Phase) -> Self {
        let mut own = phase.clone();
        Self {
            seen: phase.clone(),
            reached: Box::pin(async move { reached(&mut own, wanted).await }),
            waker: None,
            done: false,
        }
    }

    /// 一度 Ready になったら、その後も Ready を返す。
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.done {
            return Poll::Ready(());
        }
        let known = |waker: &Waker| waker.will_wake(cx.waker());
        if self.waker.as_ref().is_some_and(known) && matches!(self.seen.has_changed(), Ok(false)) {
            return Poll::Pending;
        }
        self.waker = Some(cx.waker().clone());
        ready!(self.reached.as_mut().poll(cx));
        self.done = true;
        Poll::Ready(())
    }
}

pub struct Site {
    pub server: config::Server,
    /// `server.name` と同じ。応答キャッシュのキーに使う
    pub name: Arc<str>,
    pub global: Arc<config::Global>,
    pub routes: Routes,
    pub file_cache: FileCache,
    pub response_cache: Arc<ResponseCache>,
    pub stats: Arc<ServerStats>,
    pub access_log: Arc<AccessLog>,
    /// 開いている接続の数
    pub connections: AtomicUsize,
    pub addresses: Arc<IpTable>,
    pub bans: Arc<BanList>,
    /// Alt-Svc の値
    pub alt_svc: Option<String>,
    pub control: Weak<dyn Control>,
    pub dump: Dump,
    pub phase: watch::Receiver<Phase>,
}

/// 1 つの待ち受けを分け合う server。
///
/// 接続の数や時間の制限には、Host が分かる前から決まっている既定の server を使う。
pub struct Hosts(pub Names<Arc<Site>>);

impl Hosts {
    pub fn default(&self) -> &Arc<Site> {
        self.0.default()
    }

    pub fn site(&self, request: &Request) -> &Arc<Site> {
        if self.0.is_single() {
            return self.0.default();
        }
        self.0.find(&request.header("host"))
    }
}

impl Site {
    pub fn is_stopping(&self) -> bool {
        // 作ったときの Running から変わっていなければ、lock を取らずに済む
        !matches!(self.phase.has_changed(), Ok(false)) && *self.phase.borrow() >= Phase::Draining
    }
}
