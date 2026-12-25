//! ホスト名から、対応するものを引く。仮想ホストと SNI の証明書に使う。

use std::collections::HashMap;

use crate::config::HostPattern;
use crate::vars::{Pattern, host_name};

pub struct Names<T> {
    /// 1 つしか無ければ、名前を調べない
    single: bool,
    default: T,
    exact: HashMap<String, T>,
    /// 長い順
    suffixes: Vec<(String, T)>,
    prefixes: Vec<(String, T)>,
    /// 書いた順
    patterns: Vec<(Pattern, T)>,
}

impl<T: Clone> Names<T> {
    /// entries は空でないこと。同じ名前は先のものを使う。
    pub fn new(entries: Vec<(&[HostPattern], T)>, default: usize) -> Self {
        let mut names = Self {
            single: entries.len() == 1,
            default: entries[default].1.clone(),
            exact: HashMap::new(),
            suffixes: Vec::new(),
            prefixes: Vec::new(),
            patterns: Vec::new(),
        };
        for (hosts, value) in entries {
            for host in hosts {
                let value = value.clone();
                match host {
                    HostPattern::Exact(name) => {
                        names.exact.entry(name.clone()).or_insert(value);
                    }
                    HostPattern::Suffix(name) => names.suffixes.push((name.clone(), value)),
                    HostPattern::Prefix(name) => names.prefixes.push((name.clone(), value)),
                    HostPattern::Regex(pattern) => names.patterns.push((pattern.clone(), value)),
                }
            }
        }
        for wild in [&mut names.suffixes, &mut names.prefixes] {
            wild.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
        }
        names
    }

    pub fn is_single(&self) -> bool {
        self.single
    }

    pub fn default(&self) -> &T {
        &self.default
    }

    /// host はポートを含んでいてよい。
    pub fn find(&self, host: &[u8]) -> &T {
        if self.single {
            return &self.default;
        }
        let host = host_name(host);
        let Ok(name) = std::str::from_utf8(&host) else {
            return &self.default;
        };
        if let Some(found) = self.exact.get(name) {
            return found;
        }
        let suffix = |(end, _): &&(String, T)| name.len() > end.len() && name.ends_with(end);
        let prefix =
            |(start, _): &&(String, T)| name.len() > start.len() && name.starts_with(start);
        let wild = self.suffixes.iter().find(suffix);
        if let Some((_, found)) = wild.or_else(|| self.prefixes.iter().find(prefix)) {
            return found;
        }
        let mut patterns = self.patterns.iter();
        let found = patterns.find(|(pattern, _)| pattern.is_match(&host) == Ok(true));
        found.map_or(&self.default, |(_, value)| value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_most_specific_name() {
        let exact = |name: &str| HostPattern::Exact(name.into());
        let regex = |text| HostPattern::Regex(Pattern::new(text, true).unwrap());
        let groups = [
            vec![],
            vec![exact("a.example"), exact("www.a.example")],
            vec![HostPattern::Suffix(".example".into())],
            vec![HostPattern::Suffix(".a.example".into())],
            vec![HostPattern::Prefix("www.".into()), exact("a.example")],
            vec![regex(r"^api\d+\.test$")],
        ];
        let entries = groups.iter().enumerate().map(|(i, g)| (&g[..], i));
        let names = Names::new(entries.collect(), 0);
        for (host, expected) in [
            ("A.Example:8080", 1),
            ("a.example.", 1),
            ("b.example", 2),
            (".example", 0),
            ("x.a.example", 3),
            ("www.other", 4),
            ("api12.test", 5),
            ("api.test", 0),
            ("", 0),
            ("[::1]:80", 0),
        ] {
            assert_eq!(*names.find(host.as_bytes()), expected, "{host}");
        }
    }
}
