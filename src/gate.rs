//! upstream への同時実行枠を、クライアントの間で分け合う。

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::cores;
use crate::http::Peer;
use crate::net::client_group;
use crate::transport::within;

const WAIT: Duration = Duration::from_secs(10);
/// 1 枠は最大で約 1MB の応答を抱えるので、これがメモリの上限にもなる
const MAX_PER_CONNECTION: usize = 16;
const MAX_PER_IP: usize = 64;
/// これより長く待っているものがあれば、同じスレッドかどうかによらず先に渡す
const FAIR_WAIT: Duration = Duration::from_millis(10);
/// 同じスレッドで待つものを探す範囲
const NEARBY: usize = 64;

/// 応答を受け取らないクライアントが、共有の接続プールやメモリを使い切るのを防ぐ。
///
/// HTTP/2 と HTTP/3 では 1 接続から多数の応答を溜められるため、接続と IP の両方で制限する。
pub struct Gate {
    connections: Arc<Keyed<u64>>,
    ips: Arc<Keyed<IpAddr>>,
}

/// 応答を送り終えるまで持つ枠。
pub struct Permit {
    _connection: Option<Slot<u64>>,
    _ip: Slot<IpAddr>,
}

impl Gate {
    pub fn new(capacity: usize) -> Self {
        let per_connection = (capacity / 4).clamp(1, MAX_PER_CONNECTION);
        let per_ip = (capacity / 2).min(MAX_PER_IP).max(per_connection);
        Self {
            connections: Keyed::new(per_connection),
            ips: Keyed::new(per_ip),
        }
    }

    /// 枠が空かなければ None (503 にする)。
    pub async fn acquire(&self, peer: &Peer) -> Option<Permit> {
        let waiting = async {
            let connection = match peer.connection {
                Some(id) => Some(self.connections.acquire(id).await),
                None => None,
            };
            Permit {
                _connection: connection,
                _ip: self.ips.acquire(client_group(peer.ip)).await,
            }
        };
        within(WAIT, waiting).await.ok()
    }
}

/// すべてのクライアントで分け合う枠。
pub struct Slots(Arc<Keyed<()>>);

pub type SharedSlot = Slot<()>;

impl Slots {
    pub fn new(limit: usize) -> Self {
        Self(Keyed::new(limit))
    }

    pub async fn acquire(&self) -> SharedSlot {
        self.0.acquire(()).await
    }

    #[cfg(test)]
    pub fn free(&self) -> usize {
        let entries = self.0.entries.lock().unwrap();
        self.0.limit - entries.get(&()).map_or(0, |share| share.held)
    }
}

/// キーごとの枠。使われていないキーは残さない。
struct Keyed<K: Hash + Eq + Copy> {
    limit: usize,
    entries: Mutex<HashMap<K, Share>>,
}

#[derive(Default)]
struct Share {
    held: usize,
    /// 来た順。枠が空いている間は、待つものは無い
    waiting: BTreeMap<u64, Waiter>,
    next: u64,
}

struct Waiter {
    since: Instant,
    core: usize,
    wake: oneshot::Sender<()>,
}

pub struct Slot<K: Hash + Eq + Copy> {
    owner: Arc<Keyed<K>>,
    key: K,
    /// 待ち始めたときの番号。まだ waiting に残っているなら、枠は受け取っていない
    ticket: Option<u64>,
}

impl Share {
    /// 空いた枠を渡す相手。
    ///
    /// ほかのスレッドは眠っていることがあり、起きるまで枠が遊ぶ。すぐに使える相手を優先する。
    fn next_waiter(&mut self) -> Option<Waiter> {
        let (&oldest, first) = self.waiting.first_key_value()?;
        let mut chosen = oldest;
        let core = cores::current();
        if first.core != core && first.since.elapsed() < FAIR_WAIT {
            let mut nearby = self.waiting.iter().take(NEARBY);
            chosen = nearby
                .find(|(_, w)| w.core == core)
                .map_or(oldest, |(&n, _)| n);
        }
        self.waiting.remove(&chosen)
    }
}

impl<K: Hash + Eq + Copy> Keyed<K> {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            entries: Mutex::default(),
        })
    }

    async fn acquire(self: &Arc<Self>, key: K) -> Slot<K> {
        let (ticket, woken) = {
            let mut entries = self.entries.lock().unwrap();
            let share = entries.entry(key).or_default();
            if share.held < self.limit {
                share.held += 1;
                (None, None)
            } else {
                let (wake, woken) = oneshot::channel();
                let ticket = share.next;
                share.next += 1;
                let waiter = Waiter {
                    since: Instant::now(),
                    core: cores::current(),
                    wake,
                };
                share.waiting.insert(ticket, waiter);
                (Some(ticket), Some(woken))
            }
        };
        // 待っている間に捨てられたら、drop が順番待ちから外すか、受け取った枠を返す
        let slot = Slot {
            owner: self.clone(),
            key,
            ticket,
        };
        if let Some(woken) = woken {
            // 渡すときは必ず送るので、失敗しない
            let _ = woken.await;
        }
        slot
    }
}

impl<K: Hash + Eq + Copy> Drop for Slot<K> {
    fn drop(&mut self) {
        let mut entries = self.owner.entries.lock().unwrap();
        let Some(share) = entries.get_mut(&self.key) else {
            return;
        };
        if let Some(ticket) = self.ticket
            && share.waiting.remove(&ticket).is_some()
        {
            return; // 枠は受け取っていない
        }
        if let Some(waiter) = share.next_waiter() {
            // 相手が待つのをやめていても、枠は相手の drop が返す
            let _ = waiter.wake.send(());
            return;
        }
        share.held -= 1;
        if share.held == 0 {
            entries.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::timeout;

    use super::*;

    fn peer(connection: Option<u64>) -> Peer {
        Peer {
            ip: [127, 0, 0, 1].into(),
            port: 1,
            https: false,
            connection,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_connection_cannot_take_everything() {
        let gate = Gate::new(16);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(gate.acquire(&peer(Some(1))).await.unwrap());
        }
        assert!(gate.acquire(&peer(Some(1))).await.is_none());
        for _ in 0..4 {
            held.push(gate.acquire(&peer(Some(2))).await.unwrap());
        }
        // IP の上限 8 に達した
        assert!(gate.acquire(&peer(Some(3))).await.is_none());
        held.pop();
        assert!(gate.acquire(&peer(None)).await.is_some());
        // 待っている側は、空いた枠を受け取る
        let (first, second) = (peer(None), peer(None));
        let mut waiting = Box::pin(gate.acquire(&first));
        let mut cancelled = Box::pin(gate.acquire(&second));
        held.push(gate.acquire(&peer(None)).await.unwrap());
        for waiter in [&mut cancelled, &mut waiting] {
            assert!(timeout(Duration::from_secs(1), waiter).await.is_err());
        }
        held.pop();
        drop(cancelled);
        held.push(waiting.await.unwrap());
        assert!(gate.acquire(&peer(None)).await.is_none());
        drop(held);
        assert!(gate.ips.entries.lock().unwrap().is_empty());
        assert!(gate.connections.entries.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn waiters_on_the_same_thread_go_first_but_not_forever() {
        let slots = Slots::new(1);
        let held = slots.acquire().await;
        let mut far = Box::pin(slots.acquire());
        let mut near = Box::pin(slots.acquire());
        for waiter in [&mut far, &mut near] {
            assert!(timeout(Duration::ZERO, waiter).await.is_err());
        }
        let elsewhere = |core| {
            let mut entries = slots.0.entries.lock().unwrap();
            let waiting = &mut entries.get_mut(&()).unwrap().waiting;
            waiting.first_entry().unwrap().get_mut().core = core;
        };
        elsewhere(7);
        drop(held);
        let held = timeout(Duration::ZERO, &mut near).await.unwrap();
        assert!(timeout(Duration::ZERO, &mut far).await.is_err());
        // 長く待たせたら、後から来た同じスレッドのものより先に渡す
        let mut late = Box::pin(slots.acquire());
        assert!(timeout(FAIR_WAIT, &mut late).await.is_err());
        drop(held);
        let held = timeout(Duration::ZERO, &mut far).await.unwrap();
        assert!(timeout(Duration::ZERO, &mut late).await.is_err());
        assert_eq!(slots.free(), 0);
        // 枠を渡された後、受け取る前に捨てられても失われない
        drop(held);
        assert_eq!(slots.free(), 0);
        drop(late);
        assert_eq!(slots.free(), 1);
        assert!(slots.0.entries.lock().unwrap().is_empty());
    }
}
