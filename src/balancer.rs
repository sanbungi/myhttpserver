//! 負荷を分け合う upstream の選択と、その状態。

use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use log::{info, warn};
use serde_json::{Value, json};

use crate::config::{self, Balance};
use crate::upstream::Upstream;

/// ハッシュの輪に置く、重み 1 あたりの点の数
const POINTS: u32 = 160;
/// 応答までの時間の移動平均で、新しい値にかける重み
const SMOOTHING: f64 = 0.2;

pub struct Balancer {
    pub config: config::Pool,
    members: Vec<Member>,
    /// 重みつきの順番の状態
    turns: Mutex<Vec<i64>>,
    /// (位置, 何番目の upstream か)。位置の順
    ring: Vec<(u64, usize)>,
    random: RandomState,
    counter: AtomicU64,
    /// ヘルスチェックに使う接続。最初に使ったルートのもの
    pub probes: OnceLock<Vec<Arc<Upstream>>>,
}

struct Member {
    label: String,
    /// Cookie に入れる印。アドレスを明かさない
    id: String,
    active: AtomicUsize,
    requests: AtomicU64,
    failures: AtomicU64,
    /// 応答までの秒数の移動平均 (f64 のビット列)
    latency: AtomicU64,
    /// ヘルスチェックの結果
    healthy: AtomicBool,
    passive: Mutex<Passive>,
}

/// 実際の通信の失敗による除外。
struct Passive {
    failures: u32,
    since: Instant,
    until: Option<Instant>,
}

/// 選んだ upstream。応答を受け取り終えるまで持つ。
pub struct Lease {
    balancer: Arc<Balancer>,
    pub index: usize,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.member().active.fetch_sub(1, Relaxed);
    }
}

/// 実行ごとに変わらないハッシュ。サーバーが複数台でも同じ相手を選ぶ。
fn stable_hash(data: &[u8]) -> u64 {
    let mut hash = data.iter().fold(0xcbf2_9ce4_8422_2325, |h: u64, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    // 似た入力が輪の上で固まらないようにする
    for multiplier in [0xbf58_476d_1ce4_e5b9, 0x94d0_49bb_1331_11eb] {
        hash = (hash ^ hash >> 30).wrapping_mul(multiplier);
    }
    hash ^ hash >> 31
}

impl Balancer {
    pub fn new(config: &config::Pool) -> Arc<Self> {
        let now = Instant::now();
        let members: Vec<Member> = config
            .members
            .iter()
            .map(|member| {
                let label = member.address.to_string();
                Member {
                    id: format!("{:016x}", stable_hash(label.as_bytes())),
                    label,
                    active: AtomicUsize::new(0),
                    requests: AtomicU64::new(0),
                    failures: AtomicU64::new(0),
                    latency: AtomicU64::new(0),
                    healthy: AtomicBool::new(true),
                    passive: Mutex::new(Passive {
                        failures: 0,
                        since: now,
                        until: None,
                    }),
                }
            })
            .collect();
        let mut ring = Vec::new();
        if matches!(config.balance, Balance::Hash(_) | Balance::ClientIp) {
            for (i, member) in members.iter().enumerate() {
                for point in 0..POINTS * config.members[i].weight.clamp(1, 100) {
                    ring.push((
                        stable_hash(format!("{}#{point}", member.label).as_bytes()),
                        i,
                    ));
                }
            }
            ring.sort_unstable();
        }
        Arc::new(Self {
            turns: Mutex::new(vec![0; members.len()]),
            config: config.clone(),
            members,
            ring,
            random: RandomState::new(),
            counter: AtomicU64::new(0),
            probes: OnceLock::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// 次に使う upstream。`key` はハッシュで選ぶ方式だけが使う。
    pub fn pick(
        self: &Arc<Self>,
        key: &[u8],
        cookie: &[u8],
        tried: &[usize],
        now: Instant,
    ) -> Option<Lease> {
        let open = |i: usize| {
            let config = &self.config.members[i];
            let limit = config.max_connections;
            !config.down
                && !tried.contains(&i)
                && self.members[i].healthy.load(Relaxed)
                && (limit == 0 || self.members[i].active.load(Relaxed) < limit)
        };
        let trusted = |i: usize| open(i) && !self.members[i].is_suspended(now);
        if !cookie.is_empty()
            && let Some(i) = self.members.iter().position(|m| m.id.as_bytes() == cookie)
            && trusted(i)
            && let Some(lease) = self.lease(i)
        {
            return Some(lease);
        }
        let all = || 0..self.members.len();
        let backup = |i: &usize| self.config.members[*i].backup;
        // 失敗が続いて外したものしか残っていなければ、断るよりは試す
        let tiers: [Vec<usize>; 3] = [
            all().filter(|i| !backup(i) && trusted(*i)).collect(),
            all().filter(|i| backup(i) && trusted(*i)).collect(),
            all().filter(|i| open(*i)).collect(),
        ];
        let mut candidates = tiers.into_iter().find(|tier| !tier.is_empty())?;
        while !candidates.is_empty() {
            let chosen = self.choose(&candidates, key);
            if let Some(lease) = self.lease(chosen) {
                return Some(lease);
            }
            // 数えている間に埋まった
            candidates.retain(|&i| i != chosen);
        }
        None
    }

    fn lease(self: &Arc<Self>, index: usize) -> Option<Lease> {
        let limit = match self.config.members[index].max_connections {
            0 => usize::MAX,
            limit => limit,
        };
        let member = &self.members[index];
        let more = |n: usize| (n < limit).then(|| n + 1);
        member.active.try_update(Relaxed, Relaxed, more).ok()?;
        member.requests.fetch_add(1, Relaxed);
        Some(Lease {
            balancer: self.clone(),
            index,
        })
    }

    /// candidates は空でないこと。
    fn choose(&self, candidates: &[usize], key: &[u8]) -> usize {
        let weight = |i: usize| f64::from(self.config.members[i].weight.max(1));
        let load = |i: usize| (self.members[i].active.load(Relaxed) + 1) as f64 / weight(i);
        let least = |score: &dyn Fn(usize) -> f64| {
            // 同点なら順番に使う
            let start = self.counter.fetch_add(1, Relaxed) as usize % candidates.len();
            let rotated = candidates[start..].iter().chain(&candidates[..start]);
            let best = rotated
                .copied()
                .min_by(|&a, &b| score(a).total_cmp(&score(b)));
            best.expect("candidates are not empty")
        };
        match &self.config.balance {
            Balance::First => candidates[0],
            Balance::RoundRobin => self.next_turn(candidates),
            Balance::LeastConn => least(&load),
            Balance::LeastTime => least(&|i| self.members[i].latency() * load(i)),
            Balance::Random => {
                let random = self.random.hash_one(self.counter.fetch_add(1, Relaxed));
                let pick = |n: u64| self.weighted(candidates, n);
                let (a, b) = (pick(random & 0xffff_ffff), pick(random >> 32));
                if load(b) < load(a) { b } else { a }
            }
            Balance::ClientIp | Balance::Hash(_) => {
                let hash = stable_hash(key);
                let start = self.ring.partition_point(|&(point, _)| point < hash);
                let around = self.ring[start..].iter().chain(&self.ring[..start]);
                let mut owners = around.map(|&(_, i)| i);
                owners
                    .find(|i| candidates.contains(i))
                    .unwrap_or(candidates[0])
            }
        }
    }

    /// 重みに応じて選ぶ。number は 32 ビットの乱数。
    fn weighted(&self, candidates: &[usize], number: u64) -> usize {
        let weight = |i: usize| u64::from(self.config.members[i].weight.max(1));
        let total: u64 = candidates.iter().map(|&i| weight(i)).sum();
        let mut left = (number * total) >> 32;
        for &i in candidates {
            match left.checked_sub(weight(i)) {
                Some(rest) => left = rest,
                None => return i,
            }
        }
        candidates[0]
    }

    /// 重みの大きいものが続かないように散らす、nginx と同じ順番。
    fn next_turn(&self, candidates: &[usize]) -> usize {
        let mut turns = self.turns.lock().unwrap();
        let mut total = 0;
        let mut best = candidates[0];
        for &i in candidates {
            let weight = i64::from(self.config.members[i].weight.max(1));
            total += weight;
            turns[i] += weight;
            if turns[i] > turns[best] {
                best = i;
            }
        }
        turns[best] -= total;
        best
    }

    /// ヘルスチェックの結果が変わった。
    fn set_healthy(&self, index: usize, healthy: bool) {
        let member = &self.members[index];
        if member.healthy.swap(healthy, Relaxed) == healthy {
            return;
        }
        let name = &self.config.name;
        if healthy {
            *member.passive.lock().unwrap() = Passive {
                failures: 0,
                since: Instant::now(),
                until: None,
            };
            info!("upstream {name}: {} is up", member.label);
        } else {
            warn!("upstream {name}: {} is down", member.label);
        }
    }

    pub fn snapshot(&self) -> Value {
        let now = Instant::now();
        let members = self.members.iter().zip(&self.config.members);
        let members: Vec<Value> = members
            .map(|(member, config)| {
                let state = if config.down {
                    "disabled"
                } else if !member.healthy.load(Relaxed) {
                    "down"
                } else if member.is_suspended(now) {
                    "suspended"
                } else {
                    "up"
                };
                json!({
                    "address": member.label,
                    "state": state,
                    "backup": config.backup,
                    "weight": config.weight,
                    "active": member.active.load(Relaxed),
                    "requests": member.requests.load(Relaxed),
                    "failures": member.failures.load(Relaxed),
                    "latency": member.latency(),
                })
            })
            .collect();
        json!(members)
    }
}

impl Member {
    fn latency(&self) -> f64 {
        f64::from_bits(self.latency.load(Relaxed))
    }

    fn is_suspended(&self, now: Instant) -> bool {
        let passive = self.passive.lock().unwrap();
        passive.until.is_some_and(|until| now < until)
    }
}

impl Lease {
    fn member(&self) -> &Member {
        &self.balancer.members[self.index]
    }

    pub fn cookie_id(&self) -> &str {
        &self.member().id
    }

    pub fn succeeded(&self, elapsed: Duration) {
        let member = self.member();
        let (old, new) = (member.latency(), elapsed.as_secs_f64());
        let average = match old == 0.0 {
            true => new,
            false => old + (new - old) * SMOOTHING,
        };
        member.latency.store(average.to_bits(), Relaxed);
        let mut passive = member.passive.lock().unwrap();
        if passive.until.take().is_some() {
            passive.failures = 0;
        }
    }

    pub fn failed(&self) {
        let member = self.member();
        member.failures.fetch_add(1, Relaxed);
        let config = &self.balancer.config.members[self.index];
        if config.max_fails == 0 || self.balancer.len() == 1 {
            return;
        }
        let now = Instant::now();
        let mut passive = member.passive.lock().unwrap();
        if now - passive.since > config.fail_timeout {
            passive.failures = 0;
            passive.since = now;
        }
        passive.failures += 1;
        if passive.failures >= config.max_fails {
            let first = passive.until.is_none();
            passive.until = Some(now + config.fail_timeout);
            if first {
                let name = &self.balancer.config.name;
                warn!("upstream {name}: {} is failing; suspended", member.label);
            }
        }
    }
}

/// 世代が片付くまで、定期的に確かめる。
pub fn watch(balancer: &Arc<Balancer>) {
    let Some(check) = balancer.config.health_check.clone() else {
        return;
    };
    let Some(probes) = balancer.probes.get() else {
        return; // どのルートも使っていない
    };
    for (index, upstream) in probes.iter().enumerate() {
        if balancer.config.members[index].down {
            continue;
        }
        let balancer = Arc::downgrade(balancer);
        let (upstream, check) = (Arc::downgrade(upstream), check.clone());
        tokio::spawn(async move {
            // 一斉に確かめない
            let spread = check.interval.mul_f64(index as f64 / 16.0 % 1.0);
            tokio::time::sleep(spread).await;
            let mut streak: i64 = 0;
            loop {
                let Some(upstream) = upstream.upgrade() else {
                    return;
                };
                let ok = upstream.probe(&check).await;
                drop(upstream);
                let Some(balancer) = balancer.upgrade() else {
                    return;
                };
                streak = match (ok, streak) {
                    (true, 0..) => streak + 1,
                    (true, _) => 1,
                    (false, ..=0) => streak - 1,
                    (false, _) => -1,
                };
                if streak >= check.rise.into() {
                    balancer.set_healthy(index, true);
                } else if -streak >= check.fall.into() {
                    balancer.set_healthy(index, false);
                }
                drop(balancer);
                tokio::time::sleep(check.interval).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Address, Member, Pool};
    use crate::vars::Template;

    fn pool(balance: Balance, weights: &[u32]) -> Pool {
        let member = |(i, &weight): (usize, &u32)| Member {
            address: Address::Tcp(format!("10.0.0.{i}"), 80),
            weight,
            max_fails: 1,
            fail_timeout: Duration::from_secs(10),
            max_connections: 0,
            backup: false,
            down: false,
        };
        Pool {
            name: "app".into(),
            balance,
            members: weights.iter().enumerate().map(member).collect(),
            sticky: None,
            health_check: None,
        }
    }

    fn picks(balancer: &Arc<Balancer>, count: usize) -> Vec<usize> {
        let pick = |_| balancer.pick(b"", b"", &[], Instant::now()).unwrap().index;
        (0..count).map(pick).collect()
    }

    #[test]
    fn round_robin_spreads_weights() {
        let balancer = Balancer::new(&pool(Balance::RoundRobin, &[5, 1, 1]));
        assert_eq!(picks(&balancer, 7), [0, 0, 1, 0, 2, 0, 0]);
    }

    #[test]
    fn least_connections() {
        let balancer = Balancer::new(&pool(Balance::LeastConn, &[1, 2]));
        let held: Vec<_> = (0..6)
            .map(|_| balancer.pick(b"", b"", &[], Instant::now()).unwrap())
            .collect();
        let first = held.iter().filter(|l| l.index == 0).count();
        assert_eq!(first, 2);
        drop(held);
        assert_eq!(balancer.members[1].active.load(Relaxed), 0);
    }

    #[test]
    fn hashing_moves_few_keys() {
        let hash = Balance::Hash(Template::default());
        let balancer = Balancer::new(&pool(hash, &[1, 1, 1, 1]));
        let pick = |key: u32, tried: &[usize]| {
            let lease = balancer.pick(&key.to_be_bytes(), b"", tried, Instant::now());
            lease.unwrap().index
        };
        let mut counts = [0; 4];
        for key in 0..4000 {
            let owner = pick(key, &[]);
            counts[owner] += 1;
            assert_eq!(pick(key, &[]), owner);
            let other = pick(key, &[3]);
            assert!(if owner == 3 {
                other != 3
            } else {
                other == owner
            });
        }
        assert!(
            counts.iter().all(|&n| (600..1500).contains(&n)),
            "{counts:?}"
        );
    }

    #[test]
    fn random_and_least_time_prefer_the_better() {
        let balancer = Balancer::new(&pool(Balance::Random, &[1, 1]));
        let busy = balancer.lease(0).unwrap();
        let first = picks(&balancer, 200).iter().filter(|&&i| i == 0).count();
        assert!((20..90).contains(&first), "{first}");
        drop(busy);

        let balancer = Balancer::new(&pool(Balance::LeastTime, &[1, 1]));
        for (index, ms) in [(0, 50), (1, 5)] {
            let lease = balancer.lease(index).unwrap();
            lease.succeeded(Duration::from_millis(ms));
        }
        assert_eq!(picks(&balancer, 3), [1, 1, 1]);
    }

    #[test]
    fn skips_the_unavailable() {
        let mut config = pool(Balance::First, &[1, 1, 1, 1]);
        config.members[0].down = true;
        config.members[1].max_connections = 1;
        config.members[3].backup = true;
        let balancer = Balancer::new(&config);
        let held = balancer.lease(1).unwrap();
        assert_eq!(picks(&balancer, 1), [2]);

        // 失敗したものを外し、予備に切り替える
        balancer.lease(2).unwrap().failed();
        assert_eq!(picks(&balancer, 1), [3]);
        balancer.set_healthy(3, false);
        assert_eq!(picks(&balancer, 1), [2]);
        balancer.set_healthy(2, false);
        assert!(balancer.pick(b"", b"", &[], Instant::now()).is_none());
        drop(held);
        assert_eq!(picks(&balancer, 1), [1]);

        let after = Instant::now() + Duration::from_secs(11);
        balancer.set_healthy(2, true);
        assert_eq!(balancer.pick(b"", b"", &[1], after).unwrap().index, 2);
    }

    #[test]
    fn cookies_stick() {
        let balancer = Balancer::new(&pool(Balance::RoundRobin, &[1, 1, 1]));
        let id = balancer.members[2].id.clone();
        let pick = |cookie: &str| {
            let lease = balancer.pick(b"", cookie.as_bytes(), &[], Instant::now());
            lease.unwrap()
        };
        assert!((0..5).all(|_| pick(&id).index == 2));
        pick(&id).failed();
        assert_ne!(pick(&id).index, 2);
        pick("forged");
    }
}
