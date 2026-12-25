//! server ごとの統計。設定を読み直しても引き継ぐ。

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::http::Version;
use crate::{file_cache, response_cache};

/// 処理時間ヒストグラムの上限 (秒)。これを超えたものは最後の 1 つ余分な枠に数える
pub const LATENCY_BUCKETS: [f64; 12] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
const CACHE_STATUSES: [&str; 5] = ["HIT", "MISS", "STALE", "REVALIDATED", "BYPASS"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Http10,
    Http11,
    H2,
    H3,
}

impl Protocol {
    pub const ALL: [Self; 4] = [Self::Http10, Self::Http11, Self::H2, Self::H3];

    pub fn name(self) -> &'static str {
        ["http/1.0", "http/1.1", "h2", "h3"][self as usize]
    }
}

impl From<Version> for Protocol {
    fn from(version: Version) -> Self {
        match version {
            Version::Http10 => Self::Http10,
            Version::Http11 | Version::Http1Other(_) => Self::Http11,
            Version::Http2 => Self::H2,
            Version::Http3 => Self::H3,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Rejection {
    Banned,
    ServerLimit,
    IpLimit,
}

const REJECTIONS: [&str; 3] = ["banned", "server_limit", "ip_limit"];

#[derive(Clone, Copy)]
pub enum Origin {
    Proxy,
    FastCgi,
}

const ORIGINS: [&str; 2] = ["proxy", "fastcgi"];

/// 0 の項目は出さない。
fn named(names: impl IntoIterator<Item = String>, counts: &[AtomicU64]) -> Value {
    let pairs = names.into_iter().zip(counts);
    let used = pairs.map(|(name, count)| (name, count.load(Relaxed)));
    Value::Object(
        used.filter(|(_, count)| *count > 0)
            .map(|(name, count)| (name, count.into()))
            .collect(),
    )
}

pub struct ServerStats {
    pub file_cache: Arc<file_cache::Counters>,
    pub response_cache: Arc<response_cache::Counters>,
    connections_total: [AtomicU64; 4],
    connections_active: [AtomicI64; 4],
    rejected: [AtomicU64; 3],
    requests: [AtomicU64; 4],
    responses: [AtomicU64; 500],
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    latency_counts: [AtomicU64; LATENCY_BUCKETS.len() + 1],
    latency_micros: AtomicU64,
    cache: [AtomicU64; 5],
    upstream_requests: [AtomicU64; 2],
    upstream_errors: [AtomicU64; 2],
}

impl Default for ServerStats {
    fn default() -> Self {
        Self {
            file_cache: Arc::default(),
            response_cache: Arc::default(),
            connections_total: Default::default(),
            connections_active: Default::default(),
            rejected: Default::default(),
            requests: Default::default(),
            responses: std::array::from_fn(|_| AtomicU64::new(0)),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            latency_counts: Default::default(),
            latency_micros: AtomicU64::new(0),
            cache: Default::default(),
            upstream_requests: Default::default(),
            upstream_errors: Default::default(),
        }
    }
}

/// 接続が終わるまで持つ。
pub struct OpenConnection(Arc<ServerStats>, Protocol);

impl Drop for OpenConnection {
    fn drop(&mut self) {
        self.0.connections_active[self.1 as usize].fetch_sub(1, Relaxed);
    }
}

impl ServerStats {
    pub fn connection_opened(self: &Arc<Self>, protocol: Protocol) -> OpenConnection {
        self.connections_total[protocol as usize].fetch_add(1, Relaxed);
        self.connections_active[protocol as usize].fetch_add(1, Relaxed);
        OpenConnection(self.clone(), protocol)
    }

    pub fn connection_rejected(&self, reason: Rejection) {
        self.rejected[reason as usize].fetch_add(1, Relaxed);
    }

    pub fn request_finished(
        &self,
        protocol: Protocol,
        status: u16,
        sent: u64,
        received: u64,
        took: Duration,
        cache_status: Option<&str>,
    ) {
        self.requests[protocol as usize].fetch_add(1, Relaxed);
        if let Some(count) = self.responses.get(usize::from(status.wrapping_sub(100))) {
            count.fetch_add(1, Relaxed);
        }
        self.bytes_sent.fetch_add(sent, Relaxed);
        if received > 0 {
            self.bytes_received.fetch_add(received, Relaxed);
        }
        let seconds = took.as_secs_f64();
        let bucket = LATENCY_BUCKETS.partition_point(|&upper| upper < seconds);
        self.latency_counts[bucket].fetch_add(1, Relaxed);
        self.latency_micros
            .fetch_add(took.as_micros() as u64, Relaxed);
        if let Some(i) =
            cache_status.and_then(|status| CACHE_STATUSES.iter().position(|s| *s == status))
        {
            self.cache[i].fetch_add(1, Relaxed);
        }
    }

    pub fn upstream_finished(&self, origin: Origin, ok: bool) {
        self.upstream_requests[origin as usize].fetch_add(1, Relaxed);
        if !ok {
            self.upstream_errors[origin as usize].fetch_add(1, Relaxed);
        }
    }

    /// JSON にできる値。`merge` で server をまたいで合算できる。
    pub fn snapshot(&self) -> Map<String, Value> {
        let protocols = || Protocol::ALL.map(|p| p.name().to_owned());
        let own = |names: &[&str]| names.iter().map(|&n| n.to_owned()).collect::<Vec<_>>();
        let active: Map<String, Value> = Protocol::ALL
            .iter()
            .map(|&p| (p, self.connections_active[p as usize].load(Relaxed).max(0)))
            .filter(|(p, count)| {
                *count > 0 || self.connections_total[*p as usize].load(Relaxed) > 0
            })
            .map(|(p, count)| (p.name().to_owned(), count.into()))
            .collect();
        let counts: Vec<u64> = self
            .latency_counts
            .iter()
            .map(|c| c.load(Relaxed))
            .collect();
        let value = json!({
            "connections_total": named(protocols(), &self.connections_total),
            "connections_active": active,
            "connections_rejected": named(own(&REJECTIONS), &self.rejected),
            "requests": named(protocols(), &self.requests),
            "responses": named((100..600).map(|s| s.to_string()), &self.responses),
            "bytes_sent": self.bytes_sent.load(Relaxed),
            "bytes_received": self.bytes_received.load(Relaxed),
            "latency_counts": counts,
            "latency_sum": self.latency_micros.load(Relaxed) as f64 / 1e6,
            "cache": named(own(&CACHE_STATUSES), &self.cache),
            "upstream_requests": named(own(&ORIGINS), &self.upstream_requests),
            "upstream_errors": named(own(&ORIGINS), &self.upstream_errors),
        });
        match value {
            Value::Object(map) => map,
            _ => unreachable!("json! of an object"),
        }
    }
}

/// 数値を合算する。片方にしかないキーはそのまま残す。
pub fn merge(left: &mut Value, right: &Value) {
    match (left, right) {
        (Value::Object(left), Value::Object(right)) => {
            for (key, value) in right {
                match left.get_mut(key) {
                    Some(existing) => merge(existing, value),
                    None => {
                        left.insert(key.clone(), value.clone());
                    }
                }
            }
        }
        (Value::Array(left), Value::Array(right)) => {
            for (a, b) in left.iter_mut().zip(right) {
                merge(a, b);
            }
        }
        (left, right) => {
            *left = match (left.as_i64(), right.as_i64()) {
                (Some(a), Some(b)) => (a + b).into(),
                _ => (left.as_f64().unwrap_or(0.0) + right.as_f64().unwrap_or(0.0)).into(),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_merges() {
        let stats = Arc::new(ServerStats::default());
        let open = stats.connection_opened(Protocol::H2);
        stats.request_finished(
            Protocol::H2,
            200,
            10,
            5,
            Duration::from_millis(1),
            Some("HIT"),
        );
        stats.request_finished(Protocol::H2, 404, 1, 0, Duration::from_secs(60), None);
        let mut total = Value::Object(stats.snapshot());
        assert_eq!(total["connections_active"]["h2"], 1);
        assert_eq!(total["latency_counts"][0], 1);
        assert_eq!(total["latency_counts"][12], 1);
        drop(open);
        merge(&mut total, &Value::Object(stats.snapshot()));
        assert_eq!(total["connections_active"]["h2"], 1);
        assert_eq!(total["responses"], json!({"200": 2, "404": 2}));
        assert_eq!(total["bytes_sent"], 22);
        assert_eq!(total["cache"], json!({"HIT": 2}));
    }
}
