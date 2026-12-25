//! コマンドライン。サブコマンドが無ければ serve。

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use rcgen::{CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use serde_json::{Value, json};

use crate::admin::{self, CallError};
use crate::config::{Admin, Config, Route, Server};
use crate::config_loader::{self, ConfigError};
use crate::logging::one_line;
use crate::nginx_command;
use crate::server::{self, Dump, ServeOptions};
use crate::stats::LATENCY_BUCKETS;

const DEFAULT_CONFIG: &str = "test-assets/config/example.hcl";
const COMMANDS: [&str; 9] = [
    "serve", "check", "status", "stats", "cache", "reload", "stop", "init", "cert",
];

const EXIT_ERROR: u8 = 1;
const EXIT_UNAVAILABLE: u8 = 2;

#[derive(Parser)]
#[command(
    name = "myhttpserver",
    about = "My HTTP Server. Without a command, starts the server.",
    args_override_self = true,
    infer_long_args = true,
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// サブコマンドなしの起動
#[derive(Parser)]
#[command(
    name = "myhttpserver",
    about = "My HTTP Server",
    args_override_self = true,
    infer_long_args = true
)]
struct Legacy {
    #[command(flatten)]
    serve: ServeArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Start the server
    Serve(ServeArgs),
    /// Validate a configuration file
    Check {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// Show the server and worker state
    Status(Target),
    /// Show statistics
    Stats {
        #[command(flatten)]
        target: Target,
        #[arg(long, conflicts_with = "prometheus")]
        json: bool,
        #[arg(long)]
        prometheus: bool,
        #[arg(long, value_name = "SECONDS", allow_negative_numbers = true)]
        watch: Option<f64>,
    },
    /// Inspect or purge caches
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Reload the configuration
    Reload(Target),
    /// Stop the server gracefully
    Stop(Target),
    /// Write a starter configuration
    Init {
        #[arg(default_value = "myhttpserver.hcl")]
        path: PathBuf,
        /// Overwrite
        #[arg(long)]
        force: bool,
    },
    /// Create a self-signed certificate
    Cert {
        /// Host name or IP address (repeatable)
        #[arg(long)]
        domain: Vec<String>,
        #[arg(long, default_value = ".", value_name = "DIR")]
        out: PathBuf,
        /// Overwrite
        #[arg(long)]
        force: bool,
    },
}

#[derive(Args)]
struct ServeArgs {
    /// Web root for --port mode
    #[arg(long, default_value = "test-assets/html/")]
    webroot: PathBuf,
    /// Configuration file
    #[arg(long, default_value = DEFAULT_CONFIG)]
    config: PathBuf,
    /// Serve --webroot on this HTTP port
    #[arg(long)]
    port: Option<u16>,
    /// Alias for --port
    #[arg(long)]
    http_port: Option<u16>,
    /// (unused)
    #[arg(long)]
    enable_https: bool,
    /// (unused)
    #[arg(long, default_value_t = 443)]
    https_port: u16,
    /// Bind host
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// Log IP table acquire/release/deny
    #[arg(long)]
    debug_ip_table: bool,
    /// Dump requests: line, headers or full
    #[arg(long, value_enum)]
    dump_requests: Option<DumpArg>,
}

#[derive(Clone, Copy, ValueEnum)]
enum DumpArg {
    Line,
    Headers,
    Full,
}

#[derive(Args)]
struct Target {
    /// Admin socket path
    #[arg(long)]
    socket: Option<String>,
    /// Read the admin socket path from this file
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Subcommand)]
enum CacheAction {
    /// Remove cached entries
    Purge {
        #[command(flatten)]
        target: Target,
        #[command(flatten)]
        selector: Selector,
        /// Expire instead of removing, so that stale responses stay usable
        #[arg(long)]
        soft: bool,
        /// Only workers of this server
        #[arg(long)]
        server: Option<String>,
    },
    /// List cached responses, most used first
    List {
        #[command(flatten)]
        target: Target,
        #[command(flatten)]
        filter: Filter,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        /// Only this server
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show cache statistics
    Stats(Target),
}

#[derive(Args)]
struct Filter {
    #[arg(long)]
    url: Option<String>,
    #[arg(long)]
    prefix: Option<String>,
    /// Regular expression for the path and query
    #[arg(long)]
    regex: Option<String>,
    /// Name in the Surrogate-Key, Cache-Tag or xkey header of the response
    #[arg(long)]
    tag: Option<String>,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct Selector {
    #[arg(long)]
    url: Option<String>,
    #[arg(long)]
    prefix: Option<String>,
    /// Regular expression for the path and query
    #[arg(long)]
    regex: Option<String>,
    /// Name in the Surrogate-Key, Cache-Tag or xkey header of the response
    #[arg(long)]
    tag: Option<String>,
    #[arg(long)]
    all: bool,
}

/// 失敗の内容は終了コードと、標準エラーに出す行。
#[derive(Debug, PartialEq)]
struct Exit {
    code: u8,
    message: String,
}

fn failed(message: impl std::fmt::Display) -> Exit {
    Exit {
        code: EXIT_ERROR,
        message: format!("error: {message}"),
    }
}

fn unavailable(message: impl std::fmt::Display) -> Exit {
    Exit {
        code: EXIT_UNAVAILABLE,
        message: format!("error: {message}"),
    }
}

fn parse(args: Vec<OsString>) -> Result<Command, clap::Error> {
    let first = args.get(1).and_then(|a| a.to_str());
    if first.is_some_and(|a| COMMANDS.contains(&a) || a == "-h" || a == "--help") {
        Cli::try_parse_from(args).map(|cli| cli.command)
    } else {
        Legacy::try_parse_from(args).map(|legacy| Command::Serve(legacy.serve))
    }
}

pub fn main(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args: Vec<_> = args.collect();
    if nginx_command::is_nginx(&args) {
        return ExitCode::from(nginx_command::main(&args));
    }
    let command = match parse(args) {
        Ok(command) => command,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(u8::try_from(e.exit_code()).unwrap_or(EXIT_UNAVAILABLE));
        }
    };
    match run(command) {
        Ok(code) => ExitCode::from(code),
        Err(exit) => {
            eprintln!("{}", printable(&exit.message));
            ExitCode::from(exit.code)
        }
    }
}

fn run(command: Command) -> Result<u8, Exit> {
    match command {
        Command::Serve(args) => return Ok(server::run(serve_options(args))),
        Command::Check { config } => check(&config)?,
        Command::Status(target) => {
            let status = request(&socket_path(&target)?, &json!({"cmd": "status"}))?;
            print(&format_status(&status));
        }
        Command::Stats {
            target,
            json,
            prometheus,
            watch,
        } => stats(&socket_path(&target)?, json, prometheus, watch)?,
        Command::Cache {
            action:
                CacheAction::Purge {
                    target,
                    selector,
                    soft,
                    server,
                },
        } => {
            let result = request(
                &socket_path(&target)?,
                &json!({
                    "cmd": "purge",
                    "url": selector.url,
                    "prefix": selector.prefix,
                    "regex": selector.regex,
                    "tag": selector.tag,
                    "all": selector.all,
                    "soft": soft,
                    "server": server,
                }),
            )?;
            print(&format!(
                "{} {} entries from {} worker(s)",
                if soft { "expired" } else { "removed" },
                result["removed"],
                result["workers"]
            ));
        }
        Command::Cache {
            action:
                CacheAction::List {
                    target,
                    filter,
                    limit,
                    server,
                    json,
                },
        } => {
            let result = request(
                &socket_path(&target)?,
                &json!({
                    "cmd": "cache_list",
                    "url": filter.url,
                    "prefix": filter.prefix,
                    "regex": filter.regex,
                    "tag": filter.tag,
                    "limit": limit,
                    "server": server,
                }),
            )?;
            print(&match json {
                true => serde_json::to_string_pretty(&result).map_err(failed)?,
                false => format_cache_list(&result),
            });
        }
        Command::Cache {
            action: CacheAction::Stats(target),
        } => {
            let stats = request(&socket_path(&target)?, &json!({"cmd": "stats"}))?;
            print(&format_cache_stats(&stats));
        }
        Command::Reload(target) => {
            let path = socket_path(&target)?;
            let result = request_within(&path, &json!({"cmd": "reload"}), 90)?;
            for warning in result["warnings"].as_array().into_iter().flatten() {
                eprintln!("warning: {}", one_line(&text(warning)));
            }
            print(&format!("reloaded (generation {})", result["generation"]));
        }
        Command::Stop(target) => stop(&socket_path(&target)?)?,
        Command::Init { path, force } => {
            print(&init(&path, force)?);
        }
        Command::Cert { domain, out, force } => {
            print(&cert(domain, &out, force)?);
        }
    }
    Ok(0)
}

/// `println!` は出力先が閉じると panic する。
/// 端末の表示を変えられる制御文字を無害にする。
fn printable(text: &str) -> String {
    let lines: Vec<String> = text.split('\n').map(one_line).collect();
    lines.join("\n")
}

fn print(text: &str) -> bool {
    let mut out = io::stdout().lock();
    writeln!(out, "{}", printable(text))
        .and_then(|()| out.flush())
        .is_ok()
}

// --- serve / check ----------------------------------------------------------

fn serve_options(args: ServeArgs) -> ServeOptions {
    let port = args.http_port.or(args.port);
    let source = std::path::absolute(&args.config).unwrap_or_else(|_| args.config.clone());
    let (config, webroot, host) = (args.config, args.webroot, args.host.clone());
    let load = move || {
        let mut loaded = config_loader::load(&config)?;
        match port {
            Some(port) => compat(&mut loaded, &host, port, &webroot)?,
            None if loaded.servers.is_empty() => {
                return Err(ConfigError(vec!["no server block is defined".into()]));
            }
            None => {}
        }
        Ok(loaded)
    };
    ServeOptions {
        load: Box::new(load),
        source,
        host: args.host,
        dump: match args.dump_requests {
            None => Dump::None,
            Some(DumpArg::Line) => Dump::Line,
            Some(DumpArg::Headers) => Dump::Headers,
            Some(DumpArg::Full) => Dump::Full,
        },
        debug_ip_table: args.debug_ip_table,
        // 互換モードは設定ファイルを分けずに複数起動する
        admin_optional: port.is_some(),
        started: None,
    }
}

/// `--port` の起動。global は設定ファイルのまま、server を静的配信 1 つに置き換える。
fn compat(config: &mut Config, host: &str, port: u16, webroot: &Path) -> Result<(), ConfigError> {
    let root: PathBuf = std::path::absolute(webroot)
        .unwrap_or_else(|_| webroot.to_owned())
        .components()
        .collect();
    // webroot を使うのはこのモードだけなので、ここでだけ確認する
    if !root.is_dir() {
        return Err(ConfigError(vec![format!(
            "No such directory: {}",
            root.display()
        )]));
    }
    config.servers = vec![Server {
        name: "compat".into(),
        host: host.into(),
        port,
        root: Some(root.to_string_lossy().into_owned()),
        routes: vec![Route::default()],
        ..Server::default()
    }];
    config.pools.clear();
    Ok(())
}

fn check(path: &Path) -> Result<(), Exit> {
    let (errors, servers) = match config_loader::load(path) {
        Ok(config) => {
            for warning in config_loader::file_warnings(&config) {
                eprintln!("warning: {}", one_line(&warning));
            }
            (config_loader::check_files(&config), config.servers.len())
        }
        Err(ConfigError(errors)) => (errors, 0),
    };
    if !errors.is_empty() {
        let lines: Vec<String> = errors.iter().map(|e| format!("error: {e}")).collect();
        return Err(Exit {
            code: EXIT_ERROR,
            message: lines.join("\n"),
        });
    }
    print(&format!("OK: {} ({servers} server(s))", path.display()));
    Ok(())
}

// --- 管理コマンド -----------------------------------------------------------

fn socket_path(target: &Target) -> Result<String, Exit> {
    if let Some(socket) = target.socket.as_ref().filter(|s| !s.is_empty()) {
        return Ok(socket.clone());
    }
    let default = Path::new(DEFAULT_CONFIG);
    let Some(path) = target
        .config
        .as_deref()
        .or_else(|| default.exists().then_some(default))
    else {
        return Ok(Admin::default().socket);
    };
    let shown = path.display();
    let config = config_loader::load(path).map_err(|ConfigError(errors)| {
        let reason: Vec<&str> = errors.iter().flat_map(|e| e.split_whitespace()).collect();
        unavailable(format!(
            "cannot read {shown} (use --socket): {}",
            reason.join(" ")
        ))
    })?;
    let admin = config.global.admin;
    if !admin.enabled {
        return Err(unavailable(format!(
            "the admin socket is disabled in {shown}"
        )));
    }
    Ok(admin.socket)
}

fn not_running(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}

fn request(path: &str, request: &Value) -> Result<Value, Exit> {
    request_within(path, request, 10)
}

/// 接続できなければ exit 2、サーバーが拒否したら exit 1。
fn request_within(path: &str, request: &Value, seconds: u64) -> Result<Value, Exit> {
    admin::call(path, request, Duration::from_secs(seconds)).map_err(|e| match e {
        CallError::Refused(failure) => {
            let mut exit = failed(failure.message);
            for detail in failure.errors {
                exit.message.push_str("\n  ");
                exit.message.push_str(&detail);
            }
            exit
        }
        CallError::Io(e) if not_running(&e) => {
            unavailable(format!("server is not running (socket: {path})"))
        }
        CallError::Io(e) => unavailable(format!("cannot talk to the server on {path}: {e}")),
    })
}

fn text(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

fn entries(value: &Value) -> impl Iterator<Item = (&String, &Value)> {
    value.as_object().into_iter().flatten()
}

fn duration(seconds: f64) -> String {
    let total = seconds.max(0.0) as u64;
    let (days, rest) = (total / 86400, total % 86400);
    let clock = format!("{}:{:02}:{:02}", rest / 3600, rest / 60 % 60, rest % 60);
    match days {
        0 => clock,
        1 => format!("1 day, {clock}"),
        _ => format!("{days} days, {clock}"),
    }
}

fn size(value: u64) -> String {
    if value < 1024 {
        return format!("{value} B");
    }
    let mut value = value as f64 / 1024.0;
    let mut unit = "KiB";
    for next in ["MiB", "GiB", "TiB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    format!("{value:.1} {unit}")
}

/// ヒストグラムから分位点 (秒) を線形補間で推定する。最後の上限を超える区間なら inf。
fn latency_quantile(counts: &[u64], quantile: f64) -> Option<f64> {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return None;
    }
    let rank = quantile * total as f64;
    let (mut seen, mut lower) = (0.0, 0.0);
    for (&upper, &count) in LATENCY_BUCKETS.iter().zip(counts) {
        let count = count as f64;
        if count > 0.0 && seen + count >= rank {
            return Some(lower + (upper - lower) * (rank - seen) / count);
        }
        seen += count;
        lower = upper;
    }
    Some(f64::INFINITY)
}

fn latency(value: Option<f64>) -> String {
    match value {
        None => "-".into(),
        Some(v) if v.is_infinite() => format!(">{}s", LATENCY_BUCKETS[LATENCY_BUCKETS.len() - 1]),
        Some(v) => format!("{:.1}ms", v * 1000.0),
    }
}

fn ratio(hits: u64, total: u64) -> String {
    match total {
        0 => "-".into(),
        _ => format!(
            "{:.1}% ({hits}/{total})",
            100.0 * hits as f64 / total as f64
        ),
    }
}

fn counts<'a>(counter: impl IntoIterator<Item = (&'a str, u64)>) -> String {
    let mut items: Vec<_> = counter.into_iter().filter(|(_, n)| *n > 0).collect();
    items.sort();
    let items: Vec<String> = items.iter().map(|(k, n)| format!("{k}={n}")).collect();
    match items.is_empty() {
        true => "-".into(),
        false => items.join("  "),
    }
}

fn object_counts(value: &Value) -> String {
    counts(entries(value).map(|(k, v)| (k.as_str(), number(v))))
}

fn sum(value: &Value) -> u64 {
    entries(value).map(|(_, v)| number(v)).sum()
}

fn format_status(status: &Value) -> String {
    let age = |value: &Value| duration(value.as_f64().unwrap_or(0.0));
    let mut lines = vec![
        format!("pid         {}", status["pid"]),
        format!("uptime      {}", age(&status["uptime"])),
        format!(
            "config      {} (generation {})",
            text(&status["config"]),
            status["generation"]
        ),
    ];
    for (name, server) in entries(&status["servers"]) {
        let mut line = format!("server      {name} port={}", server["port"]);
        for feature in ["tls", "http3"] {
            if server[feature] == Value::Bool(true) {
                line.push(' ');
                line.push_str(feature);
            }
        }
        lines.push(line);
    }
    for worker in status["workers"].as_array().into_iter().flatten() {
        lines.push(format!(
            "worker      generation={} server={} state={} uptime={}",
            worker["generation"],
            text(&worker["server"]),
            text(&worker["state"]),
            age(&worker["uptime"])
        ));
    }
    lines.join("\n")
}

fn format_stats(stats: &Value, now: f64) -> String {
    let total = &stats["total"];
    let uptime = (now - stats["started_at"].as_f64().unwrap_or(now)).max(0.001);
    let requests = sum(&total["requests"]);
    let workers = stats["workers"].as_array().map_or(&[][..], Vec::as_slice);
    let mut states: Vec<(&str, u64)> = Vec::new();
    for worker in workers {
        let state = worker["state"].as_str().unwrap_or("");
        match states.iter_mut().find(|(s, _)| *s == state) {
            Some((_, n)) => *n += 1,
            None => states.push((state, 1)),
        }
    }
    let mut classes: Vec<(String, u64)> = Vec::new();
    for (status, count) in entries(&total["responses"]) {
        let class = format!("{}xx", status.chars().next().unwrap_or('?'));
        match classes.iter_mut().find(|(c, _)| *c == class) {
            Some((_, n)) => *n += number(count),
            None => classes.push((class, number(count))),
        }
    }
    let buckets: Vec<u64> = total["latency_counts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(number)
        .collect();
    let percentiles: Vec<String> = [50, 95, 99]
        .iter()
        .map(|&p| {
            let value = latency_quantile(&buckets, f64::from(p) / 100.0);
            format!("p{p}={}", latency(value))
        })
        .collect();
    let cache = &total["cache"];
    let served = ["HIT", "STALE", "REVALIDATED"]
        .iter()
        .map(|&k| number(&cache[k]))
        .sum();
    let looked_up = entries(cache)
        .filter(|(k, _)| *k != "BYPASS")
        .map(|(_, v)| number(v))
        .sum();
    let files = &total["file_cache"];
    let hits = number(&files["hits"]);
    let rows = [
        ("uptime", duration(uptime)),
        ("workers", format!("{} ({})", workers.len(), counts(states))),
        (
            "requests",
            format!("{requests} ({:.2}/s)", requests as f64 / uptime),
        ),
        ("protocols", object_counts(&total["requests"])),
        (
            "status",
            counts(classes.iter().map(|(c, n)| (c.as_str(), *n))),
        ),
        ("latency", percentiles.join("  ")),
        (
            "bytes",
            format!(
                "sent {}, received {}",
                size(number(&total["bytes_sent"])),
                size(number(&total["bytes_received"]))
            ),
        ),
        ("response cache", ratio(served, looked_up)),
        ("file cache", ratio(hits, hits + number(&files["misses"]))),
        (
            "connections",
            format!(
                "active {}, rejected {}",
                sum(&total["connections_active"]),
                object_counts(&total["connections_rejected"])
            ),
        ),
        ("upstream errors", object_counts(&total["upstream_errors"])),
    ];
    let rows: Vec<String> = rows
        .iter()
        .map(|(name, value)| format!("{name:<16}{value}"))
        .chain(Some(format_upstreams(stats)).filter(|text| !text.is_empty()))
        .collect();
    rows.join("\n")
}

fn format_cache_list(list: &Value) -> String {
    let entries = list["entries"].as_array().map_or(&[][..], Vec::as_slice);
    let mut lines = vec![format!(
        "{:>7} {:>7} {:>7} {:>10} {:>4}  url",
        "hits", "ttl", "age", "size", "code"
    )];
    for entry in entries {
        let tags: Vec<&str> = entry["tags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let tags = match tags.is_empty() {
            true => String::new(),
            false => format!("  [{}]", tags.join(" ")),
        };
        lines.push(format!(
            "{:>7} {:>7} {:>7} {:>10} {:>4}  {}{tags}",
            number(&entry["hits"]),
            number(&entry["ttl"]),
            number(&entry["age"]),
            size(number(&entry["bytes"])),
            number(&entry["status"]),
            text(&entry["url"]),
        ));
    }
    lines.push(format!(
        "{} of {} entries",
        entries.len(),
        number(&list["total"])
    ));
    lines.join("\n")
}

fn format_upstreams(stats: &Value) -> String {
    let mut lines = Vec::new();
    for (name, members) in entries(&stats["upstreams"]) {
        for member in members.as_array().into_iter().flatten() {
            lines.push(format!(
                "upstream        {name} {} {} active={} requests={} failures={} latency={}",
                text(&member["address"]),
                text(&member["state"]),
                number(&member["active"]),
                number(&member["requests"]),
                number(&member["failures"]),
                latency(member["latency"].as_f64().filter(|&l| l > 0.0)),
            ));
        }
    }
    lines.join("\n")
}

fn format_cache_stats(stats: &Value) -> String {
    let mut lines = Vec::new();
    let total = ("total", &stats["total"]);
    let servers = entries(&stats["servers"]).map(|(name, data)| (name.as_str(), data));
    for (name, data) in servers.chain([total]) {
        lines.push(name.to_owned());
        for key in ["response_cache", "file_cache"] {
            let Some(cache) = data.get(key) else {
                lines.push(format!("  {key:<16}-"));
                continue;
            };
            let (hits, misses) = (number(&cache["hits"]), number(&cache["misses"]));
            lines.push(format!(
                "  {key:<16}entries={} size={} hit={} evictions={}",
                number(&cache["entries"]),
                size(number(&cache["bytes"])),
                ratio(hits, hits + misses),
                number(&cache["evictions"])
            ));
        }
        let statuses = object_counts(&data["cache"]);
        lines.push(format!("  {:<16}{statuses}", "statuses"));
    }
    lines.join("\n")
}

fn stats(path: &str, json: bool, prometheus: bool, watch: Option<f64>) -> Result<(), Exit> {
    loop {
        let stats = request(path, &json!({"cmd": "stats"}))?;
        let output = if json {
            serde_json::to_string_pretty(&stats).map_err(failed)?
        } else if prometheus {
            admin::render_prometheus(&stats).trim_end().to_owned()
        } else {
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            format_stats(&stats, now.map_or(0.0, |d| d.as_secs_f64()))
        };
        let Some(interval) = watch else {
            print(&output);
            return Ok(());
        };
        let clear = if io::stdout().is_terminal() {
            "\x1b[H\x1b[2J"
        } else {
            ""
        };
        if !print(&format!("{clear}{output}\n")) {
            return Ok(());
        }
        let pause = Duration::try_from_secs_f64(interval.max(0.1));
        std::thread::sleep(pause.unwrap_or(Duration::MAX));
    }
}

fn stop(path: &str) -> Result<(), Exit> {
    let result = request(path, &json!({"cmd": "stop"}))?;
    let graceful = result["graceful_timeout"].as_f64().unwrap_or(0.0);
    let wait = Duration::try_from_secs_f64(graceful + 15.0).unwrap_or(Duration::MAX);
    let started = Instant::now();
    while started.elapsed() < wait {
        // サーバーは処理中のリクエストを終えてからソケットを消す
        match admin::call(path, &json!({"cmd": "ping"}), Duration::from_secs(2)) {
            Err(CallError::Io(e)) if not_running(&e) => {
                print("stopped");
                return Ok(());
            }
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    Err(failed("server did not stop in time"))
}

// --- init / cert ------------------------------------------------------------

const TEMPLATE: &str = r#"# myhttpserver configuration (HCL).
#   myhttpserver check --config this-file
#   myhttpserver serve --config this-file --host 0.0.0.0

global {
  worker_processes       = 2     # request processing threads
  max_connections        = 1024  # total per server
  max_connections_per_ip = 20
  timeout_keepalive      = "65s"
  graceful_timeout       = "30s"
  compression_methods    = ["zstd", "gzip"]

  # Control socket used by status / stats / reload / stop / cache.
  # A relative path is resolved against the current directory.
  admin {
    socket = "run/myhttpserver.sock"
  }

  logging {
    level   = "info"
    log_dir = "logs"
  }
}

server "main" {
  host = "localhost"
  port = 8080
  root = @ROOT@

  # Create a self-signed certificate with `myhttpserver cert --out certs`.
  # tls {
  #   enabled = true
  #   cert    = "certs/server.crt"
  #   key     = "certs/server.key"
  # }

  # HTTP/3 (requires tls).
  # http3 {
  #   enabled = true
  # }

  route "/" {
    type    = "static"
    index   = ["index.html"]
    methods = ["GET", "HEAD", "OPTIONS"]
  }

  # Aggregated statistics. Keep it restricted.
  # route "/status" {
  #   type = "status"
  #   security {
  #     ip_allow = ["127.0.0.1/32"]
  #     deny_all = true
  #   }
  # }

  # route "/api" {
  #   type = "proxy"
  #   backend {
  #     upstream = "http://127.0.0.1:9000"
  #     timeout  = "30s"
  #   }
  #   cache {
  #     enabled     = true
  #     default_ttl = "10s"
  #   }
  # }
}
"#;

/// symlink をたどった絶対パス。まだ無い部分はそのまま。
fn resolve(path: &Path) -> io::Result<PathBuf> {
    if let Ok(resolved) = path.canonicalize() {
        return Ok(resolved);
    }
    let absolute = std::path::absolute(path)?;
    let parent = absolute.parent().and_then(|p| p.canonicalize().ok());
    Ok(match (parent, absolute.file_name()) {
        (Some(parent), Some(name)) => parent.join(name),
        _ => absolute,
    })
}

fn init(path: &Path, force: bool) -> Result<String, Exit> {
    if path.exists() && !force {
        return Err(failed(format!(
            "{} already exists (use --force to overwrite)",
            path.display()
        )));
    }
    let resolved = resolve(path).map_err(failed)?;
    let webroot = resolved.parent().unwrap_or(Path::new("/")).join("public");
    let root = webroot
        .to_str()
        .ok_or_else(|| failed("the web root path is not valid UTF-8"))?;
    // HCL の "${" と "%{" はテンプレート構文なのでエスケープする
    let quoted = Value::from(root)
        .to_string()
        .replace("${", "$${")
        .replace("%{", "%%{");
    fs::create_dir_all(&webroot).map_err(failed)?;
    let index = webroot.join("index.html");
    if !index.exists() {
        let page = "<!doctype html>\n<title>myhttpserver</title>\n<p>It works.</p>\n";
        fs::write(index, page).map_err(failed)?;
    }
    fs::write(path, TEMPLATE.replace("@ROOT@", &quoted)).map_err(failed)?;
    Ok(format!("wrote {} (web root: {root})", path.display()))
}

fn certificate_params(domains: &[String]) -> Result<CertificateParams, String> {
    // 空の名前は rcgen が受け付けてしまう。IP アドレスは rcgen が見分ける
    if domains.iter().any(String::is_empty) {
        return Err("empty domain".into());
    }
    let mut params = CertificateParams::new(domains.to_vec()).map_err(|e| e.to_string())?;
    let mut name = DistinguishedName::new();
    let first = domains.first().map_or("", String::as_str);
    name.push(
        DnType::CommonName,
        first.chars().take(64).collect::<String>(),
    );
    params.distinguished_name = name;
    params.is_ca = IsCa::ExplicitNoCa;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?;
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    params.not_before = epoch + now.saturating_sub(Duration::from_secs(300));
    params.not_after = epoch + now + Duration::from_secs(365 * 86400);
    Ok(params)
}

fn cert(mut domains: Vec<String>, out: &Path, force: bool) -> Result<String, Exit> {
    if domains.is_empty() {
        domains = ["localhost", "127.0.0.1", "::1"].map(String::from).to_vec();
    }
    let params =
        certificate_params(&domains).map_err(|e| failed(format!("invalid --domain: {e}")))?;

    let base = if out == Path::new(".") {
        Path::new("")
    } else {
        out
    };
    let (cert_path, key_path) = (base.join("server.crt"), base.join("server.key"));
    let existing: Vec<&PathBuf> = [&cert_path, &key_path]
        .into_iter()
        .filter(|p| p.symlink_metadata().is_ok())
        .collect();
    if let Some(first) = existing.first()
        && !force
    {
        return Err(failed(format!(
            "{} already exists (use --force to overwrite)",
            first.display()
        )));
    }

    let key = KeyPair::generate().map_err(failed)?;
    let certificate = params.self_signed(&key).map_err(failed)?;
    let write = || -> io::Result<()> {
        fs::create_dir_all(out)?;
        for path in &existing {
            fs::remove_file(path)?;
        }
        // 作った時点から 0600。create_new (O_EXCL) で、すり替えられた symlink には書かない
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)?;
        file.write_all(key.serialize_pem().as_bytes())?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&cert_path)?;
        file.write_all(certificate.pem().as_bytes())
    };
    write().map_err(failed)?;
    Ok(format!(
        "wrote {} and {} for {}",
        cert_path.display(),
        key_path.display(),
        domains.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("myhttp-cli-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn command(args: &[&str]) -> Result<Command, clap::Error> {
        let program = std::iter::once("myhttpserver");
        parse(
            program
                .chain(args.iter().copied())
                .map(OsString::from)
                .collect(),
        )
    }

    #[test]
    fn arguments() {
        for (args, code) in [
            (&["cache", "purge"][..], 2),
            (&["cache", "purge", "--all", "--url", "/a"], 2),
            (&["cache"], 2),
            (&["stats", "--json", "--prometheus"], 2),
            (&["--dump-requests", "all"], 2),
            (&["--unknown"], 2),
            (&["bogus"], 2),
            (&["--help"], 0),
            (&["status", "--help"], 0),
        ] {
            let error = command(args).err().unwrap_or_else(|| panic!("{args:?}"));
            assert_eq!(error.exit_code(), code, "{args:?}");
        }
        for (args, port) in [
            (&[][..], None),
            (&["--port", "1", "--port", "2"], Some(2)),
            (&["serve", "--port", "1", "--http-port", "3"], Some(3)),
        ] {
            let Ok(Command::Serve(serve)) = command(args) else {
                panic!("{args:?}");
            };
            assert_eq!(serve.config, Path::new(DEFAULT_CONFIG));
            assert_eq!(serve.host, "127.0.0.1");
            let options = serve_options(serve);
            assert_eq!(options.admin_optional, port.is_some());
            assert!(options.source.is_absolute());
        }
    }

    #[test]
    fn compat_config() {
        let dir = temp("compat");
        let mut config = Config {
            pools: Vec::new(),
            notes: Vec::new(),
            global: Default::default(),
            servers: vec![],
        };
        compat(&mut config, "0.0.0.0", 8000, &dir.join("")).unwrap();
        let server = &config.servers[0];
        assert_eq!((server.name.as_str(), server.port), ("compat", 8000));
        assert_eq!(server.root.as_deref(), dir.to_str());
        assert_eq!(server.routes, [Route::default()]);
        let missing = compat(&mut config, "h", 1, &dir.join("none")).unwrap_err();
        assert!(missing.0[0].starts_with("No such directory: "));
    }

    #[test]
    fn displayed_values() {
        for (seconds, expected) in [
            (0.9, "0:00:00"),
            (3723.0, "1:02:03"),
            (86400.0, "1 day, 0:00:00"),
            (180000.0, "2 days, 2:00:00"),
        ] {
            assert_eq!(duration(seconds), expected);
        }
        for (bytes, expected) in [
            (1023, "1023 B"),
            (1536, "1.5 KiB"),
            (5 << 20, "5.0 MiB"),
            (3000 << 40, "3000.0 TiB"),
        ] {
            assert_eq!(size(bytes), expected);
        }
        let mut histogram = [0; LATENCY_BUCKETS.len() + 1];
        assert_eq!(latency(latency_quantile(&histogram, 0.5)), "-");
        histogram[1] = 10;
        assert_eq!(latency(latency_quantile(&histogram, 0.5)), "3.0ms");
        histogram[LATENCY_BUCKETS.len()] = 990;
        assert_eq!(latency(latency_quantile(&histogram, 0.99)), ">10s");
    }

    #[test]
    fn status_table() {
        let status = json!({
            "pid": 12, "uptime": 61.5, "config": "/etc/a.hcl", "generation": 2,
            "servers": {
                "main": {"port": 80, "tls": false, "http3": false},
                "tls": {"port": 443, "tls": true, "http3": true},
            },
            "workers": [
                {"pid": 12, "server": "main", "generation": 1, "state": "draining", "uptime": 3600},
            ],
        });
        assert_eq!(
            format_status(&status),
            "pid         12\n\
             uptime      0:01:01\n\
             config      /etc/a.hcl (generation 2)\n\
             server      main port=80\n\
             server      tls port=443 tls http3\n\
             worker      generation=1 server=main state=draining uptime=1:00:00"
        );
    }

    #[test]
    fn stats_tables() {
        let total = json!({
            "requests": {"http/1.1": 3, "h2": 1},
            "responses": {"200": 2, "204": 1, "404": 1},
            "latency_counts": [0, 4],
            "bytes_sent": 2048, "bytes_received": 0,
            "cache": {"HIT": 1, "MISS": 1, "BYPASS": 5},
            "file_cache": {"hits": 3, "misses": 1, "entries": 2, "bytes": 10, "evictions": 0},
            "connections_active": {"h2": 1},
            "connections_rejected": {},
        });
        let stats = json!({
            "started_at": 100.0,
            "workers": [{"state": "running"}, {"state": "running"}],
            "servers": {"main": total},
            "total": total,
        });
        assert_eq!(
            format_stats(&stats, 102.0),
            "uptime          0:00:02\n\
             workers         2 (running=2)\n\
             requests        4 (2.00/s)\n\
             protocols       h2=1  http/1.1=3\n\
             status          2xx=3  4xx=1\n\
             latency         p50=3.0ms  p95=4.8ms  p99=5.0ms\n\
             bytes           sent 2.0 KiB, received 0 B\n\
             response cache  50.0% (1/2)\n\
             file cache      75.0% (3/4)\n\
             connections     active 1, rejected -\n\
             upstream errors -"
        );
        let block = "  response_cache  -\n  \
                     file_cache      entries=2 size=10 B hit=75.0% (3/4) evictions=0\n  \
                     statuses        BYPASS=5  HIT=1  MISS=1";
        assert_eq!(
            format_cache_stats(&stats),
            format!("main\n{block}\ntotal\n{block}")
        );
    }

    #[test]
    fn unreachable_server_exits_2() {
        let socket = temp("absent").join("no.sock");
        let socket = socket.to_str().unwrap();
        let exit = request(socket, &json!({"cmd": "status"})).unwrap_err();
        assert_eq!(
            exit,
            unavailable(format!("server is not running (socket: {socket})"))
        );
        assert_eq!(exit.code, 2);
    }

    #[test]
    fn init_writes_a_template_and_keeps_existing_files() {
        let dir = temp("init").join("a ${b}");
        let config = dir.join("new.hcl");
        init(&config, false).unwrap();
        let text = fs::read_to_string(&config).unwrap();
        hcl_edit::parser::parse_body(&text).unwrap();
        assert!(text.contains("/a $${b}/public\""), "{text}");
        assert!(dir.join("public/index.html").is_file());

        fs::write(&config, "# mine\n").unwrap();
        assert_eq!(init(&config, false).unwrap_err().code, 1);
        assert_eq!(fs::read_to_string(&config).unwrap(), "# mine\n");
        init(&config, true).unwrap();
        assert_ne!(fs::read_to_string(&config).unwrap(), "# mine\n");
    }

    #[test]
    fn certificate_files() {
        let out = temp("cert").join("certs");
        let domains = || vec!["example.test".to_owned(), "::1".to_owned()];
        cert(domains(), &out, false).unwrap();
        let key_path = out.join("server.key");
        let mode = fs::metadata(&key_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let key = fs::read(&key_path).unwrap();

        assert_eq!(cert(domains(), &out, false).unwrap_err().code, 1);
        assert_eq!(fs::read(&key_path).unwrap(), key);

        // --force は symlink の先を書き換えない
        let victim = out.join("victim");
        fs::write(&victim, "keep").unwrap();
        fs::remove_file(&key_path).unwrap();
        std::os::unix::fs::symlink(&victim, &key_path).unwrap();
        cert(domains(), &out, true).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert!(key_path.symlink_metadata().unwrap().is_file());
        assert_ne!(fs::read(&key_path).unwrap(), key);

        let params = certificate_params(&domains()).unwrap();
        assert_eq!(
            params.subject_alt_names,
            [
                rcgen::SanType::DnsName("example.test".try_into().unwrap()),
                rcgen::SanType::IpAddress("::1".parse::<IpAddr>().unwrap()),
            ]
        );
        for bad in ["", "日本"] {
            assert!(certificate_params(&[bad.to_owned()]).is_err(), "{bad}");
        }
    }
}
