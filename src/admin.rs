//! 管理用の Unix ソケット (サーバーとクライアント) と Prometheus 形式。
//!
//! プロトコルは改行区切りの JSON。要求は {"cmd": ..., ...}、応答は
//! {"ok": true, "result": ...} か {"ok": false, "error": ..., "errors": [...]}。

use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File};
use std::io::{self, BufRead as _, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use socket2::{Domain, SockAddr, Socket, Type};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::control::{Control, Failure, Purge};
use crate::stats::LATENCY_BUCKETS;
use crate::vars::Pattern;

const MAX_REQUEST_SIZE: u64 = 64 * 1024;
const MAX_RESPONSE_SIZE: u64 = 16 * 1024 * 1024;
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLIENTS: usize = 64;
const MAX_LISTED: u64 = 1000;

pub struct AdminSocket {
    listener: UnixListener,
    path: PathBuf,
    /// 作ったソケットの (dev, ino)
    id: (u64, u64),
}

#[derive(Debug)]
pub enum BindError {
    /// 別のサーバーが動いているか、ソケットではないファイルがある
    Busy(String),
    Io(std::io::Error),
}

impl From<io::Error> for BindError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn file_id(path: &Path) -> io::Result<(u64, u64)> {
    fs::symlink_metadata(path).map(|m| (m.dev(), m.ino()))
}

fn connect(path: &Path, limit: Duration) -> io::Result<UnixStream> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    // Unix ソケットの connect は、待ち行列が詰まると送信の期限まで待つ
    socket.set_write_timeout(Some(limit))?;
    socket.set_read_timeout(Some(limit))?;
    socket.connect(&SockAddr::unix(path)?)?;
    Ok(socket.into())
}

fn make_parent(directory: &Path) -> io::Result<()> {
    let missing: Vec<&Path> = directory.ancestors().take_while(|p| !p.is_dir()).collect();
    for path in missing.into_iter().rev() {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o700))?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn remove_stale(path: &Path) -> Result<(), BindError> {
    let kind = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata.file_type(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let shown = path.display();
    if !kind.is_socket() {
        return Err(BindError::Busy(format!(
            "{shown} exists and is not a socket; refusing to remove"
        )));
    }
    match connect(path, Duration::from_secs(1)) {
        Ok(_) => Err(BindError::Busy(format!(
            "another server is already running on {shown}"
        ))),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(fs::remove_file(path)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(BindError::Busy(format!(
            "cannot check admin socket {shown}: {e}"
        ))),
    }
}

impl AdminSocket {
    pub fn bind(path: &str) -> Result<Self, BindError> {
        let path = std::path::absolute(path)?;
        let directory = path.parent().unwrap_or(Path::new("/"));
        make_parent(directory)?;
        // 同時に起動した 2 つが互いの新しいソケットを残骸扱いしないようにする
        let lock = File::open(directory)?;
        let _ = lock.lock();
        remove_stale(&path)?;

        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        if let Err(e) = socket.bind(&SockAddr::unix(&path)?) {
            return Err(match e.kind() {
                io::ErrorKind::AddrInUse => {
                    BindError::Busy(format!("{} is already in use", path.display()))
                }
                _ => e.into(),
            });
        }
        // listen するまで誰も接続できないので、umask を変えずに 0600 にできる
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        socket.listen(64)?;
        socket.set_nonblocking(true)?;
        let id = file_id(&path)?;
        Ok(Self {
            listener: socket.into(),
            path,
            id,
        })
    }

    /// 捨てると、自分のソケットだけを消す。
    pub async fn serve(&self, control: Arc<dyn Control>) {
        let listener = self
            .listener
            .try_clone()
            .and_then(tokio::net::UnixListener::from_std);
        let listener = match listener {
            Ok(listener) => listener,
            Err(e) => {
                log::error!("Admin socket is disabled: {e}");
                return;
            }
        };
        let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let Ok(slot) = clients.clone().try_acquire_owned() else {
                        continue;
                    };
                    let control = control.clone();
                    // stop の応答を書き切れるよう、接続は serve を捨てても残す
                    tokio::spawn(async move {
                        serve_client(stream, control).await;
                        drop(slot);
                    });
                }
                Err(e) => {
                    log::warn!("Cannot accept an admin connection: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

impl Drop for AdminSocket {
    fn drop(&mut self) {
        // 別のインスタンスが作り直したソケットは消さない
        if file_id(&self.path).is_ok_and(|id| id == self.id) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

async fn serve_client(stream: tokio::net::UnixStream, control: Arc<dyn Control>) {
    let mut stream = BufReader::new(stream);
    loop {
        let mut line = Vec::new();
        let mut limited = (&mut stream).take(MAX_REQUEST_SIZE + 1);
        let read = limited.read_until(b'\n', &mut line);
        // 改行が無いのは、切断か長すぎる行
        if !matches!(timeout(CLIENT_IDLE_TIMEOUT, read).await, Ok(Ok(_))) || !line.ends_with(b"\n")
        {
            return;
        }
        let reply = encode(&dispatch(&line, control.as_ref()).await);
        let write = stream.get_mut().write_all(&reply);
        if !matches!(timeout(CLIENT_WRITE_TIMEOUT, write).await, Ok(Ok(()))) {
            return;
        }
    }
}

/// Python の `json.dumps` と同じく、区切りの後ろに空白を入れる。
struct Spaced;

impl serde_json::ser::Formatter for Spaced {
    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first { Ok(()) } else { w.write_all(b", ") }
    }

    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first { Ok(()) } else { w.write_all(b", ") }
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        w.write_all(b": ")
    }
}

fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, Spaced);
    // Value の直列化は Vec への書き込みでは失敗しない
    let _ = serde::Serialize::serialize(value, &mut serializer);
    out.push(b'\n');
    out
}

async fn dispatch(line: &[u8], control: &dyn Control) -> Value {
    let request: Value = serde_json::from_slice(line).unwrap_or_default();
    let result = match request["cmd"].as_str() {
        Some("ping") => Ok(json!("pong")),
        Some("status") => Ok(control.status()),
        Some("stats") => Ok(control.stats()),
        Some("purge") => purge(&request, control),
        Some("cache_list") => cache_list(&request, control),
        Some("reload") => control.reload().await,
        Some("stop") => Ok(json!({"pid": std::process::id(), "graceful_timeout": control.stop()})),
        _ => return json!({"ok": false, "error": "invalid request or unknown command"}),
    };
    match result {
        Ok(result) => json!({"ok": true, "result": result}),
        Err(e) => json!({"ok": false, "error": e.message, "errors": e.errors}),
    }
}

fn fail(message: String) -> Failure {
    Failure {
        message,
        errors: Vec::new(),
    }
}

const SELECTORS: [&str; 4] = ["url", "prefix", "regex", "tag"];

/// 対象の指定を読む。いくつ指定されたかも返す。
fn selection(request: &Value) -> Result<(Purge, usize), Failure> {
    let mut texts = [const { None }; SELECTORS.len()];
    for (name, text) in SELECTORS.iter().zip(&mut texts) {
        *text = match &request[*name] {
            Value::Null => None,
            Value::String(given) => Some(given.clone()),
            _ => return Err(fail(format!("{name} must be a string"))),
        };
    }
    let given = texts.iter().flatten().count();
    let [url, prefix, regex, tag] = texts;
    let regex = regex.map(|regex| Pattern::new(&regex, false));
    let purge = Purge {
        url,
        prefix,
        regex: regex.transpose().map_err(fail)?,
        tag,
        all: request["all"] == Value::Bool(true),
        soft: request["soft"] == Value::Bool(true),
        server: None,
    };
    let given = given + usize::from(purge.all);
    Ok((purge, given))
}

fn cache_list(request: &Value, control: &dyn Control) -> Result<Value, Failure> {
    let (mut filter, _) = selection(request)?;
    filter.server = request["server"].as_str().map(str::to_owned);
    let limit = request["limit"].as_u64().unwrap_or(50).min(MAX_LISTED);
    control.cache_entries(&filter, limit as usize).map_err(fail)
}

fn purge(request: &Value, control: &dyn Control) -> Result<Value, Failure> {
    let (purge, given) = selection(request)?;
    if given != 1 {
        let message = "specify exactly one of url, prefix, regex, tag or all";
        return Err(fail(message.into()));
    }
    let status = control.status();
    let name = &request["server"];
    let server = match name {
        Value::Null => None,
        Value::String(s) if status["servers"].get(s).is_some() => Some(s.clone()),
        Value::String(s) => return Err(fail(format!("unknown server: {s}"))),
        other => return Err(fail(format!("unknown server: {other}"))),
    };
    let targets = status["workers"].as_array().map_or(0, |workers| {
        workers
            .iter()
            .filter(|w| server.as_ref().is_none_or(|s| w["server"] == s.as_str()))
            .count()
    });
    let removed = control.purge(&Purge { server, ..purge }).map_err(fail)?;
    Ok(json!({"removed": removed, "workers": targets, "unresponsive": 0}))
}

// --- クライアント側 ---------------------------------------------------------

#[derive(Debug)]
pub enum CallError {
    /// サーバーが要求を断った
    Refused(Failure),
    Io(io::Error),
}

impl From<io::Error> for CallError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// CLI 用の同期クライアント。`request` は {"cmd": ..., ...}。
pub fn call(path: &str, request: &Value, limit: Duration) -> Result<Value, CallError> {
    let mut stream = connect(Path::new(path), limit)?;
    stream.write_all(&encode(request))?;
    let mut line = Vec::new();
    io::BufReader::new(stream.take(MAX_RESPONSE_SIZE)).read_until(b'\n', &mut line)?;
    if !line.ends_with(b"\n") {
        return Err(io::Error::other("connection closed by server").into());
    }
    let mut reply: Value = serde_json::from_slice(&line).map_err(io::Error::from)?;
    if reply["ok"] == Value::Bool(true) {
        return Ok(reply["result"].take());
    }
    let errors = reply["errors"].as_array().into_iter().flatten();
    Err(CallError::Refused(Failure {
        message: reply["error"].as_str().unwrap_or("request failed").into(),
        errors: errors
            .filter_map(|e| e.as_str().map(str::to_owned))
            .collect(),
    }))
}

// --- Prometheus -------------------------------------------------------------

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

struct Sample {
    suffix: &'static str,
    labels: Vec<(&'static str, String)>,
    value: String,
}

fn sample(labels: Vec<(&'static str, String)>, value: &Value) -> Sample {
    Sample {
        suffix: "",
        labels,
        value: value.to_string(),
    }
}

fn family(out: &mut String, name: &str, kind: &str, help: &str, samples: Vec<Sample>) {
    if samples.is_empty() {
        return;
    }
    let _ = writeln!(out, "# HELP myhttpserver_{name} {help}");
    let _ = writeln!(out, "# TYPE myhttpserver_{name} {kind}");
    for s in samples {
        let labels: Vec<String> = s
            .labels
            .iter()
            .map(|(key, value)| format!("{key}=\"{}\"", escape_label(value)))
            .collect();
        let labels = match labels.is_empty() {
            true => String::new(),
            false => format!("{{{}}}", labels.join(",")),
        };
        let _ = writeln!(out, "myhttpserver_{name}{}{labels} {}", s.suffix, s.value);
    }
}

/// (メトリクス名, snapshot のキー, ラベル名, 型, 説明)
const LABELED: [(&str, &str, &str, &str, &str); 8] = [
    (
        "requests_total",
        "requests",
        "protocol",
        "counter",
        "Requests handled.",
    ),
    (
        "responses_total",
        "responses",
        "status",
        "counter",
        "Responses by status.",
    ),
    (
        "connections_total",
        "connections_total",
        "protocol",
        "counter",
        "Accepted connections.",
    ),
    (
        "connections_active",
        "connections_active",
        "protocol",
        "gauge",
        "Open connections.",
    ),
    (
        "connections_rejected_total",
        "connections_rejected",
        "reason",
        "counter",
        "Rejected connections.",
    ),
    (
        "cache_responses_total",
        "cache",
        "status",
        "counter",
        "Responses by cache status.",
    ),
    (
        "upstream_requests_total",
        "upstream_requests",
        "kind",
        "counter",
        "Upstream requests.",
    ),
    (
        "upstream_errors_total",
        "upstream_errors",
        "kind",
        "counter",
        "Failed upstream requests.",
    ),
];

const CACHE_METRICS: [(&str, &str, &str); 5] = [
    ("hits", "_total", "counter"),
    ("misses", "_total", "counter"),
    ("evictions", "_total", "counter"),
    ("entries", "", "gauge"),
    ("bytes", "", "gauge"),
];

pub fn render_prometheus(stats: &Value) -> String {
    let mut out = String::new();
    let servers: Vec<(&String, &Value)> =
        stats["servers"].as_object().into_iter().flatten().collect();
    let server_label = |name: &str| ("server", name.to_owned());
    let or_zero = |value: &Value| match value {
        Value::Null => json!(0),
        other => other.clone(),
    };

    for (name, key, help) in [
        (
            "start_time_seconds",
            "started_at",
            "Server start time (unix time).",
        ),
        (
            "config_generation",
            "generation",
            "Number of the loaded configuration.",
        ),
    ] {
        let samples = vec![sample(vec![], &or_zero(&stats[key]))];
        family(&mut out, name, "gauge", help, samples);
    }

    let mut workers: Vec<((&str, &str), u64)> = Vec::new();
    for worker in stats["workers"].as_array().into_iter().flatten() {
        let text = |key: &str| worker[key].as_str().unwrap_or("");
        let key = (text("server"), text("state"));
        match workers.iter_mut().find(|(k, _)| *k == key) {
            Some((_, count)) => *count += 1,
            None => workers.push((key, 1)),
        }
    }
    let samples = workers
        .into_iter()
        .map(|((server, state), count)| {
            let labels = vec![server_label(server), ("state", state.to_owned())];
            sample(labels, &count.into())
        })
        .collect();
    family(
        &mut out,
        "workers",
        "gauge",
        "Worker processes by state.",
        samples,
    );

    for (name, key, label, kind, help) in LABELED {
        let mut samples = Vec::new();
        for (server, data) in &servers {
            for (item, value) in data[key].as_object().into_iter().flatten() {
                let labels = vec![server_label(server), (label, item.clone())];
                samples.push(sample(labels, value));
            }
        }
        family(&mut out, name, kind, help, samples);
    }

    for (name, key, help) in [
        ("sent_bytes_total", "bytes_sent", "Response bytes sent."),
        (
            "received_bytes_total",
            "bytes_received",
            "Request bytes received.",
        ),
    ] {
        let samples = servers
            .iter()
            .map(|(server, data)| sample(vec![server_label(server)], &or_zero(&data[key])))
            .collect();
        family(&mut out, name, "counter", help, samples);
    }

    let mut histogram = Vec::new();
    for (server, data) in &servers {
        let Some(counts) = data["latency_counts"].as_array().filter(|c| !c.is_empty()) else {
            continue;
        };
        let bounds = LATENCY_BUCKETS
            .iter()
            .map(|upper| format!("{upper:?}"))
            .chain(["+Inf".to_owned()]);
        let mut cumulative = 0u64;
        for (upper, count) in bounds.zip(counts) {
            cumulative = cumulative.saturating_add(count.as_u64().unwrap_or(0));
            histogram.push(Sample {
                suffix: "_bucket",
                ..sample(
                    vec![server_label(server), ("le", upper)],
                    &cumulative.into(),
                )
            });
        }
        let sum = match &data["latency_sum"] {
            Value::Null => json!(0.0),
            other => other.clone(),
        };
        for (suffix, value) in [("_sum", sum), ("_count", cumulative.into())] {
            histogram.push(Sample {
                suffix,
                ..sample(vec![server_label(server)], &value)
            });
        }
    }
    family(
        &mut out,
        "request_duration_seconds",
        "histogram",
        "Request processing time.",
        histogram,
    );

    let up = |member: &Value| Value::from(u8::from(member["state"] == "up"));
    let member_value = |key: &'static str| move |member: &Value| member[key].clone();
    type Read<'a> = &'a dyn Fn(&Value) -> Value;
    let metrics: [(&str, &str, &str, Read); 4] = [
        ("backend_up", "gauge", "Whether the member is used.", &up),
        (
            "backend_active",
            "gauge",
            "Requests in progress.",
            &member_value("active"),
        ),
        (
            "backend_requests_total",
            "counter",
            "Requests sent to the member.",
            &member_value("requests"),
        ),
        (
            "backend_failures_total",
            "counter",
            "Failed requests to the member.",
            &member_value("failures"),
        ),
    ];
    for (name, kind, help, read) in metrics {
        let mut samples = Vec::new();
        for (pool, members) in stats["upstreams"].as_object().into_iter().flatten() {
            for member in members.as_array().into_iter().flatten() {
                let address = member["address"].as_str().unwrap_or_default();
                let labels = vec![("upstream", pool.clone()), ("address", address.to_owned())];
                samples.push(sample(labels, &read(member)));
            }
        }
        family(&mut out, name, kind, help, samples);
    }

    for cache in ["file_cache", "response_cache"] {
        for (key, suffix, kind) in CACHE_METRICS {
            let samples = servers
                .iter()
                .filter_map(|(server, data)| {
                    let value = data[cache].get(key)?;
                    Some(sample(vec![server_label(server)], value))
                })
                .collect();
            let name = format!("{cache}_{key}{suffix}");
            family(&mut out, &name, kind, &format!("{cache} {key}."), samples);
        }
    }

    if out.is_empty() {
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    use super::*;
    use crate::http::BoxFuture;

    #[derive(Default)]
    struct Fake {
        purged: Mutex<Vec<Purge>>,
    }

    impl Control for Fake {
        fn status(&self) -> Value {
            json!({
                "servers": {"a": {}, "b": {}},
                "workers": [{"server": "a"}, {"server": "a"}, {"server": "b"}],
            })
        }
        fn stats(&self) -> Value {
            json!({"generation": 3})
        }
        fn purge(&self, purge: &Purge) -> Result<usize, String> {
            self.purged.lock().unwrap().push(purge.clone());
            Ok(7)
        }
        fn cache_entries(&self, _: &Purge, limit: usize) -> Result<Value, String> {
            Ok(json!({"entries": [], "total": limit}))
        }
        fn reload(&self) -> BoxFuture<'_, Result<Value, Failure>> {
            Box::pin(async {
                Err(Failure {
                    message: "invalid configuration".into(),
                    errors: vec!["bad port".into()],
                })
            })
        }
        fn stop(&self) -> f64 {
            2.5
        }
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("myhttp-adm-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// 応答を閉じられるまで読む。
    fn exchange(path: &str, payload: &[u8]) -> String {
        let mut stream = connect(Path::new(path), Duration::from_secs(3)).unwrap();
        let _ = stream.write_all(payload);
        let mut line = String::new();
        let _ = io::BufReader::new(stream).read_line(&mut line);
        line
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commands_over_the_socket() {
        let dir = temp("serve");
        let path = dir.join("run/admin.sock");
        let text = path.to_str().unwrap().to_owned();
        let admin = Arc::new(AdminSocket::bind(&text).unwrap());
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("run")), 0o700);
        assert!(matches!(
            AdminSocket::bind(&text),
            Err(BindError::Busy(m)) if m == format!("another server is already running on {text}")
        ));

        let fake = Arc::new(Fake::default());
        let server = tokio::spawn({
            let (admin, fake) = (admin.clone(), fake.clone());
            async move { admin.serve(fake).await }
        });
        let client = tokio::task::spawn_blocking(move || {
            // 行を完結させない相手がいても、ほかは止まらない
            let mut silent = connect(Path::new(&text), Duration::from_secs(3)).unwrap();
            silent.write_all(b"{\"cmd\":").unwrap();

            let invalid = "{\"ok\": false, \"error\": \"invalid request or unknown command\"}\n";
            for payload in [
                "{\"cmd\":\"exec\"}\n",
                "[1]\n",
                "not json\n",
                "{\"cmd\":1}\n",
            ] {
                assert_eq!(exchange(&text, payload.as_bytes()), invalid, "{payload}");
            }
            assert_eq!(exchange(&text, &vec![b'x'; 256 * 1024]), "");
            assert_eq!(
                exchange(&text, b"{\"cmd\":\"ping\"}\n"),
                "{\"ok\": true, \"result\": \"pong\"}\n"
            );

            let ask = |request: Value| call(&text, &request, Duration::from_secs(3));
            let refused = |request: Value| match ask(request) {
                Err(CallError::Refused(failure)) => failure,
                other => panic!("{other:?}"),
            };
            assert_eq!(ask(json!({"cmd": "stats"})).unwrap()["generation"], 3);
            assert_eq!(
                ask(json!({"cmd": "stop"})).unwrap()["graceful_timeout"],
                2.5
            );
            for (request, workers) in [
                (json!({"cmd": "purge", "all": true}), 3),
                (json!({"cmd": "purge", "url": "/x", "server": "a"}), 2),
                (
                    json!({"cmd": "purge", "prefix": "/", "url": null, "server": "b"}),
                    1,
                ),
            ] {
                let expected = json!({"removed": 7, "workers": workers, "unresponsive": 0});
                assert_eq!(ask(request).unwrap(), expected);
            }
            let one = "specify exactly one of url, prefix, regex, tag or all";
            for (request, message) in [
                (json!({"cmd": "purge"}), one),
                (json!({"cmd": "purge", "all": "yes"}), one),
                (json!({"cmd": "purge", "all": true, "url": "/"}), one),
                (json!({"cmd": "purge", "url": 1}), "url must be a string"),
                (
                    json!({"cmd": "purge", "all": true, "server": "c"}),
                    "unknown server: c",
                ),
            ] {
                assert_eq!(refused(request).message, message);
            }
            let failure = refused(json!({"cmd": "reload"}));
            assert_eq!(failure.message, "invalid configuration");
            assert_eq!(failure.errors, ["bad port"]);
        });
        client.await.unwrap();
        assert_eq!(fake.purged.lock().unwrap().len(), 3);
        server.abort();
        let _ = server.await;
        drop(admin);
        assert!(!path.exists());
    }

    #[test]
    fn stale_socket_is_replaced_but_other_files_are_kept() {
        let dir = temp("stale");
        fs::create_dir_all(&dir).unwrap();
        let stale = dir.join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        let first = AdminSocket::bind(stale.to_str().unwrap()).unwrap();

        // 作り直されたソケットは、古い持ち主が捨てられても残る
        fs::rename(&stale, dir.join("moved.sock")).unwrap();
        let second = AdminSocket::bind(stale.to_str().unwrap()).unwrap();
        drop(first);
        assert!(stale.exists());
        drop(second);
        assert!(!stale.exists());

        let regular = dir.join("file.sock");
        fs::write(&regular, "keep").unwrap();
        let expected = format!(
            "{} exists and is not a socket; refusing to remove",
            regular.display()
        );
        assert!(matches!(
            AdminSocket::bind(regular.to_str().unwrap()),
            Err(BindError::Busy(m)) if m == expected
        ));
        assert_eq!(fs::read_to_string(&regular).unwrap(), "keep");
    }

    /// tests/advanced/test_admin_cli.py の厳格なパーサと同じ観点。系列名を返す。
    fn parse(text: &str) -> HashMap<String, String> {
        let mut types = HashMap::new();
        let (mut helps, mut series) = (HashSet::new(), HashMap::new());
        let mut current = String::new();
        for line in text.strip_suffix('\n').unwrap().split('\n') {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                assert!(helps.insert(rest.split(' ').next().unwrap().to_owned()));
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest.split_once(' ').unwrap();
                assert!(helps.contains(name));
                assert!(["counter", "gauge", "histogram"].contains(&kind));
                assert!(types.insert(name.to_owned(), kind.to_owned()).is_none());
                current = name.to_owned();
            } else {
                let (key, value) = line.rsplit_once(' ').unwrap();
                let name = key.split('{').next().unwrap();
                if types[&current] == "histogram" {
                    let suffix = name.strip_prefix(&current).unwrap();
                    assert!(["_bucket", "_sum", "_count"].contains(&suffix));
                } else {
                    assert_eq!(name, current);
                }
                let value: f64 = value.parse().unwrap();
                assert!(series.insert(key.to_owned(), value).is_none(), "{key}");
            }
        }
        types
    }

    #[test]
    fn prometheus_output() {
        let name = "a\"b\\c\nd";
        let data = json!({
            "requests": {"h2": 3},
            "latency_counts": vec![1; LATENCY_BUCKETS.len() + 1],
            "latency_sum": 1.5,
            "file_cache": {"hits": 2, "entries": 1},
        });
        let stats = json!({
            "started_at": 1.0,
            "generation": 1,
            "workers": [
                {"server": name, "state": "running"},
                {"server": name, "state": "running"},
            ],
            "servers": {name: data},
        });
        let text = render_prometheus(&stats);
        let types = parse(&text);
        let label = r#"server="a\"b\\c\nd""#;
        for line in [
            format!("myhttpserver_workers{{{label},state=\"running\"}} 2"),
            format!("myhttpserver_requests_total{{{label},protocol=\"h2\"}} 3"),
            format!("myhttpserver_request_duration_seconds_bucket{{{label},le=\"1.0\"}} 9"),
            format!("myhttpserver_request_duration_seconds_bucket{{{label},le=\"+Inf\"}} 13"),
            format!("myhttpserver_request_duration_seconds_count{{{label}}} 13"),
            format!("myhttpserver_request_duration_seconds_sum{{{label}}} 1.5"),
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        assert_eq!(types["myhttpserver_request_duration_seconds"], "histogram");
        assert_eq!(types["myhttpserver_file_cache_entries"], "gauge");
        assert_eq!(types["myhttpserver_file_cache_hits_total"], "counter");
        assert!(!text.contains("restarts"));
    }
}
