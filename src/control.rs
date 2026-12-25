//! 起動中のサーバーに対する操作。管理ソケットと status ルートが使う。

use serde_json::Value;

use crate::http::BoxFuture;
use crate::vars::Pattern;

/// キャッシュから消す対象。`all` 以外は応答キャッシュだけに効く。
#[derive(Clone, Default, Debug)]
pub struct Purge {
    pub url: Option<String>,
    pub prefix: Option<String>,
    /// パスとクエリに当てる正規表現
    pub regex: Option<Pattern>,
    /// 応答の Surrogate-Key、Cache-Tag、xkey に挙がった名前
    pub tag: Option<String>,
    pub all: bool,
    /// 消さずに期限切れにする。stale_while_revalidate などの間はまだ使える
    pub soft: bool,
    /// None ならすべての server
    pub server: Option<String>,
}

#[derive(Debug, Default)]
pub struct Failure {
    pub message: String,
    pub errors: Vec<String>,
}

pub trait Control: Send + Sync + 'static {
    /// {pid, uptime, config, generation, servers: {name: {port, tls, http3}},
    ///  workers: [{pid, server, generation, state, uptime}]}
    ///
    /// workers の 1 要素は「ある世代の設定で動く server」で、state は running か draining。
    fn status(&self) -> Value;
    /// {started_at, generation, workers: status と同じ, servers: {name: 統計}, total: 統計,
    ///  upstreams: {name: [{address, state, active, requests, failures, latency, …}]}}
    ///
    /// 統計は `ServerStats::snapshot` に file_cache と response_cache
    /// ({hits, misses, evictions, entries, bytes, …}) を足したもの。
    fn stats(&self) -> Value;
    /// 消した件数。
    fn purge(&self, purge: &Purge) -> Result<usize, String>;
    /// 応答キャッシュの中身。よく使われた順に limit 件まで。
    fn cache_entries(&self, filter: &Purge, limit: usize) -> Result<Value, String>;
    /// {generation, warnings: [文字列]}
    fn reload(&self) -> BoxFuture<'_, Result<Value, Failure>>;
    /// 停止を始める。待つ時間の上限 (秒) を返す。
    fn stop(&self) -> f64;
}
