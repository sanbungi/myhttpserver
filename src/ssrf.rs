//! upstream の接続先検証 (SSRF 対策)。
//!
//! 設定に明記した upstream と ssrf_allow は信頼し、それ以外の内部アドレスへの接続を拒否する。
//! 接続には、ここで確かめたアドレスだけを使う。もう一度名前を引くと、別の答えが返りうる。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use log::warn;
use tokio::net::lookup_host;
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout};

use crate::net::{Network, normalize};

const TTL: Duration = Duration::from_secs(30);
/// 引けなかった名前を、次に引き直すまでの時間
const RETRY: Duration = Duration::from_secs(1);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub enum Denied {
    /// 内部のアドレスを指している
    Refused(String),
    /// 名前を引けない。設定ではなく DNS の問題
    Unresolved(String),
}

async fn lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    match timeout(LOOKUP_TIMEOUT, lookup_host((host, port))).await? {
        Ok(found) => Ok(found.collect()),
        Err(e) => Err(e),
    }
}

fn networks(list: &[&str]) -> Vec<Network> {
    let parse = |text: &&str| Network::parse(text).expect("valid constant");
    list.iter().map(parse).collect()
}

static BLOCKED: LazyLock<Vec<Network>> = LazyLock::new(|| {
    networks(&[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ])
});

/// コンテナや社内サーバーに割り当てられる範囲。loopback や link-local は含めない
static LAN: LazyLock<Vec<Network>> = LazyLock::new(|| {
    networks(&[
        "10.0.0.0/8",
        "100.64.0.0/10",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    ])
});

fn any_contains(networks: &[Network], ip: IpAddr) -> bool {
    networks.iter().any(|network| network.contains(ip))
}

/// NAT64 (64:ff9b::/96) と 6to4 (2002::/16) は、中の IPv4 アドレスに届く。
fn destination(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else { return ip };
    let embedded = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    };
    match v6.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] | [0x2002, high, low, ..] => embedded(high, low),
        _ => normalize(ip),
    }
}

pub struct Guard {
    host: String,
    port: u16,
    /// 設定の ssrf_allow
    extra: Vec<String>,
    /// すべてのリクエストが読む。待ち手に順に渡す非同期の Mutex だと、
    /// 渡した先のスレッドが起きるまで、ほかの全員も待つことになる
    checked: std::sync::Mutex<Option<(Instant, Checked)>>,
    /// 名前を引く間だけ持つ。中身は最初に名前を引けたときに決めて、変えない
    allowed: Mutex<Option<Vec<Network>>>,
}

/// 接続してよいアドレスか、断る理由。
type Checked = Result<Arc<[SocketAddr]>, Denied>;

impl Guard {
    pub fn new(host: String, port: u16, extra: Vec<String>) -> Self {
        Self {
            host,
            port,
            extra,
            checked: std::sync::Mutex::default(),
            allowed: Mutex::default(),
        }
    }

    /// 接続してよいアドレス。
    pub async fn addresses(&self) -> Checked {
        if let Some(result) = self.recent() {
            return result;
        }
        let mut allowed = self.allowed.lock().await;
        // 待っている間に、ほかのリクエストが引き終えたかもしれない
        if let Some(result) = self.recent() {
            return result;
        }
        let result = match lookup(&self.host, self.port).await {
            Ok(found) if !found.is_empty() => {
                if allowed.is_none() {
                    *allowed = Some(self.allowlist(&found).await);
                }
                check(&self.host, found, allowed.as_deref().unwrap_or(&[]))
                    .map(Arc::from)
                    .map_err(Denied::Refused)
            }
            Ok(_) => Err(Denied::Unresolved(format!("{} has no address", self.host))),
            Err(e) => Err(Denied::Unresolved(format!(
                "cannot resolve {}: {e}",
                self.host
            ))),
        };
        *self.checked.lock().unwrap() = Some((Instant::now(), result.clone()));
        result
    }

    /// 期限の切れていない結果。
    fn recent(&self) -> Option<Checked> {
        let checked = self.checked.lock().unwrap();
        let (since, result) = checked.as_ref()?;
        let failed = matches!(result, Err(Denied::Unresolved(_)));
        let limit = if failed { RETRY } else { TTL };
        (since.elapsed() < limit).then(|| result.clone())
    }

    async fn allowlist(&self, found: &[SocketAddr]) -> Vec<Network> {
        let mut allowed: Vec<_> = found.iter().map(|a| Network::single(a.ip())).collect();
        if found.iter().any(|a| any_contains(&LAN, a.ip())) {
            // 最初から LAN 内を指す名前は、コンテナの作り直しなどで移動しうる。
            // 公開アドレスだった名前が内部を指すようになった場合は許可しない
            allowed.extend_from_slice(&LAN);
        }
        for entry in &self.extra {
            if let Some(network) = Network::parse(entry) {
                allowed.push(network);
                continue;
            }
            match lookup(entry, 0).await {
                Ok(found) => allowed.extend(found.iter().map(|a| Network::single(a.ip()))),
                Err(e) => warn!("cannot resolve ssrf_allow entry {entry}: {e}"),
            }
        }
        allowed
    }
}

fn check(
    host: &str,
    found: Vec<SocketAddr>,
    allowed: &[Network],
) -> Result<Vec<SocketAddr>, String> {
    let refused = |a: &&SocketAddr| {
        any_contains(&BLOCKED, destination(a.ip())) && !any_contains(allowed, a.ip())
    };
    match found.iter().find(refused) {
        Some(address) => Err(format!(
            "{host} resolved to the private address {} (add it to ssrf_allow if intended)",
            address.ip()
        )),
        None => Ok(found),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pinned(first: &str, extra: &[&str], later: &str) -> bool {
        let address = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 80);
        let extra = extra.iter().map(|&e| e.to_owned()).collect();
        let guard = Guard::new("app.internal".into(), 80, extra);
        let allowed = guard.allowlist(&[address(first)]).await;
        assert!(check("h", vec![address(first)], &allowed).is_ok());
        check("h", vec![address(later)], &allowed).is_ok()
    }

    #[tokio::test]
    async fn pins_where_a_name_may_point() {
        // LAN 内の名前は LAN の中だけを動ける
        assert!(pinned("10.0.0.5", &[], "192.168.3.3").await);
        assert!(!pinned("10.0.0.5", &[], "127.0.0.1").await);
        assert!(!pinned("10.0.0.5", &[], "169.254.169.254").await);
        // 公開アドレスだった名前は内部へ動けない
        assert!(pinned("93.184.216.34", &[], "93.184.216.35").await);
        for later in ["10.0.0.1", "127.0.0.1", "::1", "::ffff:10.0.0.1", "fe80::1"] {
            assert!(!pinned("93.184.216.34", &[], later).await, "{later}");
        }
        assert!(pinned("93.184.216.34", &["10.0.0.0/8"], "10.0.0.1").await);
    }

    #[test]
    fn blocked_ranges() {
        let blocked = |ip: &str| any_contains(&BLOCKED, destination(ip.parse().unwrap()));
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.2",
            "169.254.169.254",
            "172.31.255.255",
            "192.0.0.1",
            "192.168.1.1",
            "198.19.0.1",
            "::",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:192.168.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:0.0.0.0",
            "64:ff9b::7f00:1",
            "2002:a00:1::1",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
        ] {
            assert!(blocked(ip), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "2001:4860:4860::8888",
            "64:ff9b::808:808",
        ] {
            assert!(!blocked(ip), "{ip}");
        }
    }

    #[tokio::test]
    async fn a_failed_lookup_does_not_pin_an_empty_list() {
        // 空の許可リストを固定すると、名前解決が直っても拒否し続ける
        let guard = Guard::new(String::new(), 80, vec!["10.0.0.0/8".into()]);
        assert!(matches!(
            guard.addresses().await,
            Err(Denied::Unresolved(_))
        ));
        assert!(guard.allowed.lock().await.is_none());
    }

    #[tokio::test]
    async fn trusts_literal_upstreams() {
        let guard = Guard::new("127.0.0.1".into(), 81, vec![]);
        assert_eq!(guard.addresses().await.unwrap()[0].port(), 81);
    }
}
