//! 接続の受け入れ判断。

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use log::{info, warn};

use crate::config::RateLimit;
use crate::net::{Network, client_group};
use crate::site::Site;
use crate::stats::Rejection;

/// IP ごとの接続数。設定を読み直しても、すべての server で 1 つを共有する。
#[derive(Default)]
pub struct IpTable {
    active: Mutex<HashMap<IpAddr, usize>>,
    /// 出入りをログに出す (`--debug-ip-table`)
    debug: bool,
}

impl IpTable {
    pub fn new(debug: bool) -> Self {
        Self {
            debug,
            ..Self::default()
        }
    }

    fn acquire(&self, ip: IpAddr, limit: usize) -> bool {
        let ip = client_group(ip);
        let mut active = self.active.lock().unwrap();
        let count = active.entry(ip).or_default();
        // 上限の 0 は設定できないので、拒否するとき 0 の項目が残ることはない
        let accepted = *count < limit;
        if accepted {
            *count += 1;
        }
        let count = *count;
        drop(active);
        self.report(if accepted { "acquire" } else { "deny" }, ip, count);
        accepted
    }

    fn release(&self, ip: IpAddr) {
        let ip = client_group(ip);
        let mut active = self.active.lock().unwrap();
        let left = active.get(&ip).map_or(0, |count| count - 1);
        if left == 0 {
            active.remove(&ip);
        } else {
            active.insert(ip, left);
        }
        drop(active);
        self.report("release", ip, left);
    }

    fn report(&self, event: &str, ip: IpAddr, active: usize) {
        if self.debug {
            info!("ip_table event={event} ip={ip} active={active}");
        }
    }
}

#[derive(Default)]
pub struct BanList(Vec<Network>);

impl BanList {
    /// 読めない行は警告して飛ばす。
    pub fn load(path: Option<&str>) -> Self {
        let Some(path) = path else {
            return Self::default();
        };
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) => {
                warn!("failed to read ban_list_file {path}: {e}");
                return Self::default();
            }
        };
        let mut banned = Vec::new();
        for (number, line) in text.lines().enumerate() {
            let entry = line.split('#').next().unwrap_or_default().trim();
            if entry.is_empty() {
                continue;
            }
            match Network::parse(entry) {
                Some(network) => banned.push(network),
                None => warn!(
                    "invalid ban list entry ignored: {path}:{} {entry}",
                    number + 1
                ),
            }
        }
        info!("loaded ban list: {} entries from {path}", banned.len());
        Self(banned)
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|network| network.contains(ip))
    }
}

/// 受け入れた接続。閉じるまで持つ。
pub struct Admission {
    site: Arc<Site>,
    ip: IpAddr,
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.site.addresses.release(self.ip);
        self.site.connections.fetch_sub(1, Relaxed);
    }
}

/// 受け入れないなら、返すステータスを Err で返す。ip は正規化済みであること。
pub fn admit(site: &Arc<Site>, ip: IpAddr) -> Result<Admission, u16> {
    let reject = |reason, status, why: &str| {
        warn!("connection from {ip} rejected: {why}");
        site.stats.connection_rejected(reason);
        Err(status)
    };
    if site.bans.contains(ip) {
        return reject(Rejection::Banned, 403, "banned");
    }
    let limit = site.global.max_connections;
    if !acquire(&site.connections, limit) {
        return reject(Rejection::ServerLimit, 429, "too many connections");
    }
    if !site
        .addresses
        .acquire(ip, site.global.max_connections_per_ip)
    {
        site.connections.fetch_sub(1, Relaxed);
        return reject(Rejection::IpLimit, 429, "too many connections from the IP");
    }
    Ok(Admission {
        site: site.clone(),
        ip,
    })
}

fn acquire(count: &AtomicUsize, limit: usize) -> bool {
    count
        .try_update(Relaxed, Relaxed, |n| (n < limit).then_some(n + 1))
        .is_ok()
}

/// リクエストの頻度の制限 (nginx の limit_req と同じ数え方)。
pub struct Zone {
    entries: Mutex<Entries>,
    hasher: RandomState,
}

/// キーのハッシュごとの記録。
#[derive(Default)]
struct Entries {
    map: HashMap<u64, Usage>,
    /// 使われた順。先頭が最も古い
    order: BTreeMap<u64, u64>,
    next: u64,
}

struct Usage {
    /// 頻度を超えた数
    excess: f64,
    last: Instant,
    order: u64,
}

const MAX_KEYS: usize = 100_000;

impl Zone {
    pub fn new() -> Self {
        Self {
            entries: Mutex::default(),
            hasher: RandomState::new(),
        }
    }

    /// 受けてよければ、その前に待たせる時間。断るなら None。
    pub fn admit(&self, limit: &RateLimit, key: &[u8], now: Instant) -> Option<Duration> {
        let key = self.hasher.hash_one(key);
        let rate = limit.per_second;
        let decayed = |usage: &Usage| {
            usage.excess - rate * now.saturating_duration_since(usage.last).as_secs_f64()
        };
        let mut guard = self.entries.lock().unwrap();
        let entries = &mut *guard;
        let known = entries.map.get(&key);
        let excess = known.map_or(0.0, |usage| (decayed(usage) + 1.0).max(0.0));
        if excess > f64::from(limit.burst) {
            return None;
        }
        // 古いものから、用の済んだ記録を 2 つまで捨てる。溢れたら、済んでいなくても捨てる
        for _ in 0..2 {
            let Some((&order, &oldest)) = entries.order.first_key_value() else {
                break;
            };
            let is_full = entries.map.len() >= MAX_KEYS;
            if oldest == key || !is_full && decayed(&entries.map[&oldest]) > -1.0 {
                break;
            }
            entries.order.remove(&order);
            entries.map.remove(&oldest);
        }
        let order = entries.next;
        entries.next += 1;
        let usage = Usage {
            excess,
            last: now,
            order,
        };
        if let Some(old) = entries.map.insert(key, usage) {
            entries.order.remove(&old.order);
        }
        entries.order.insert(order, key);
        let late = excess - f64::from(limit.nodelay);
        Some(match late > 0.0 {
            true => Duration::from_secs_f64(late / rate),
            false => Duration::ZERO,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_the_rate() {
        let limit = |burst, nodelay| RateLimit {
            zone: String::new(),
            key: None,
            per_second: 2.0,
            burst,
            nodelay,
            status: 503,
        };
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let ms = |ms| Some(Duration::from_millis(ms));

        let zone = Zone::new();
        assert_eq!(zone.admit(&limit(0, 0), b"a", at(0)), ms(0));
        assert_eq!(zone.admit(&limit(0, 0), b"a", at(100)), None);
        assert_eq!(zone.admit(&limit(0, 0), b"b", at(100)), ms(0));
        assert_eq!(zone.admit(&limit(0, 0), b"a", at(500)), ms(0));

        let zone = Zone::new();
        let waits = |limit| [0; 4].map(|_| zone.admit(&limit, b"a", at(0)));
        assert_eq!(waits(limit(2, 0)), [ms(0), ms(500), ms(1000), None]);
        let zone = Zone::new();
        let waits = |limit| [0; 4].map(|_| zone.admit(&limit, b"a", at(0)));
        assert_eq!(waits(limit(2, 1)), [ms(0), ms(0), ms(500), None]);
    }

    #[test]
    fn a_full_zone_still_counts_new_keys() {
        let limit = RateLimit {
            zone: String::new(),
            key: None,
            per_second: 0.01,
            burst: 0,
            nodelay: 0,
            status: 503,
        };
        let (zone, now) = (Zone::new(), Instant::now());
        for i in 0..MAX_KEYS + 10 {
            assert!(zone.admit(&limit, &i.to_ne_bytes(), now).is_some());
        }
        assert!(zone.admit(&limit, b"new", now).is_some());
        assert!(zone.admit(&limit, b"new", now).is_none());
        let sizes = |zone: &Zone| {
            let entries = zone.entries.lock().unwrap();
            (entries.map.len(), entries.order.len())
        };
        assert_eq!(sizes(&zone), (MAX_KEYS, MAX_KEYS));
        // 用が済んだら、使われるたびに減っていく
        let later = now + Duration::from_secs(1000);
        assert!(zone.admit(&limit, b"new", later).is_some());
        assert_eq!(sizes(&zone), (MAX_KEYS - 2, MAX_KEYS - 2));
    }

    #[test]
    fn counts_per_ip() {
        let table = IpTable::default();
        let (a, b) = ([127, 0, 0, 1].into(), [127, 0, 0, 2].into());
        assert!(table.acquire(a, 2) && table.acquire(a, 2) && table.acquire(b, 2));
        assert!(!table.acquire(a, 2));
        table.release(a);
        assert!(table.acquire(a, 2));
        for ip in [a, a, b] {
            table.release(ip);
        }
        let [c, d, e] =
            ["2001:db8::1", "2001:db8::ffff:2", "2001:db8:0:1::1"].map(|ip| ip.parse().unwrap());
        assert!(table.acquire(c, 1) && !table.acquire(d, 1) && table.acquire(e, 1));
        table.release(d);
        table.release(e);
        assert!(table.active.lock().unwrap().is_empty());
    }

    #[test]
    fn reads_ban_lists() {
        let path = std::env::temp_dir().join(format!("bans-{}", std::process::id()));
        let text = "# comment\n10.0.0.0/8\n192.0.2.1 # x\nbad\n1.1.1.1-2.2.2.2\n::ffff:9.9.9.9\n";
        fs::write(&path, text).unwrap();
        let bans = BanList::load(path.to_str());
        fs::remove_file(&path).unwrap();
        assert_eq!(bans.0.len(), 3);
        for (ip, banned) in [("10.1.1.1", true), ("9.9.9.9", true), ("192.0.2.2", false)] {
            assert_eq!(bans.contains(ip.parse().unwrap()), banned, "{ip}");
        }
        assert_eq!(BanList::load(Some("/nonexistent")).0.len(), 0);
    }
}
