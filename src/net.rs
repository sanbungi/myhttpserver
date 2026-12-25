//! IP アドレスの範囲。

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

/// IPv4-mapped IPv6 を IPv4 にする。デュアルスタックで待ち受けると IPv4 はこの形で届く。
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// 接続数や同時実行を数える単位。IPv6 は 1 つの契約に /64 が割り当てられる。
pub fn client_group(ip: IpAddr) -> IpAddr {
    match normalize(ip) {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & mask(64))),
        v4 => v4,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Network {
    v4: bool,
    /// IPv4 も上位に詰めた 128 ビットで持つ
    bits: u128,
    prefix: u8,
}

fn to_bits(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(v4) => (true, u128::from(v4.to_bits()) << 96),
        IpAddr::V6(v6) => (false, v6.to_bits()),
    }
}

fn mask(prefix: u8) -> u128 {
    match prefix {
        0 => 0,
        n => u128::MAX << (128 - u32::from(n)),
    }
}

impl Network {
    /// "10.0.0.0/8" または単独の IP。ホスト部のビットは無視する。
    pub fn parse(text: &str) -> Option<Self> {
        let (ip, prefix) = match text.split_once('/') {
            Some((ip, prefix)) => {
                let digits = !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit());
                (ip, Some(prefix.parse::<u8>().ok().filter(|_| digits)?))
            }
            None => (text, None),
        };
        let ip: IpAddr = ip.parse().ok()?;
        let width = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(width);
        if prefix > width {
            return None;
        }
        // ::ffff:a.b.c.d/96+n は、比較する側と同じく IPv4 として持つ
        if let IpAddr::V6(v6) = ip
            && v6.to_ipv4_mapped().is_some()
            && prefix >= 96
        {
            return Some(Self::new(normalize(ip), prefix - 96));
        }
        Some(Self::new(ip, prefix))
    }

    fn new(ip: IpAddr, prefix: u8) -> Self {
        let (v4, bits) = to_bits(ip);
        Self {
            v4,
            bits: bits & mask(prefix),
            prefix,
        }
    }

    pub fn single(ip: IpAddr) -> Self {
        let ip = normalize(ip);
        Self::new(ip, if ip.is_ipv4() { 32 } else { 128 })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (v4, bits) = to_bits(normalize(ip));
        v4 == self.v4 && bits & mask(self.prefix) == self.bits
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v6 = Ipv6Addr::from_bits(self.bits);
        if self.v4 {
            let v4 = std::net::Ipv4Addr::from_bits((self.bits >> 96) as u32);
            write!(f, "{v4}/{}", self.prefix)
        } else {
            write!(f, "{v6}/{}", self.prefix)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Network;

    #[test]
    fn parses_and_matches() {
        for (net, inside, outside) in [
            ("10.1.2.3/8", "10.9.9.9", "11.0.0.1"),
            ("0.0.0.0/0", "8.8.8.8", "::1"),
            ("127.0.0.1", "::ffff:127.0.0.1", "127.0.0.2"),
            ("::ffff:10.0.0.0/104", "10.1.1.1", "11.1.1.1"),
            ("fc00::/7", "fd00::1", "fe80::1"),
        ] {
            let network = Network::parse(net).unwrap();
            assert!(network.contains(inside.parse().unwrap()), "{net} {inside}");
            assert!(
                !network.contains(outside.parse().unwrap()),
                "{net} {outside}"
            );
        }
        for bad in [
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "example.com",
            "",
            "1.2.3",
        ] {
            assert!(Network::parse(bad).is_none(), "{bad}");
        }
        assert_eq!(
            Network::parse("10.1.2.3/8").unwrap().to_string(),
            "10.0.0.0/8"
        );
    }
}
