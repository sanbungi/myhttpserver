//! 待ち受けと、設定の世代の管理。
//!
//! 設定を読み直すと、新しい世代の `Site` を作って待ち受けソケットの行き先を差し替える。
//! 古い世代の接続は、処理中のリクエストを終えてから閉じる。

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::future::poll_fn;
use std::io;
use std::io::Write;
use std::net::{self, IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, Weak};
use std::task::Poll;
use std::time::{Duration, Instant};

use log::{debug, error, info, warn};
use serde_json::{Map, Value, json};
use socket2::{Domain, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, sleep_until, timeout};
use tokio_rustls::TlsAcceptor;

use crate::admin::{AdminSocket, BindError};
use crate::balancer::Balancer;
use crate::config::{self, Config};
use crate::config_loader::{ConfigError, check_files, file_warnings};
use crate::control::{Control, Failure, Purge};
use crate::cores::Cores;
use crate::file_cache::FileCache;
use crate::http::{BoxFuture, Peer, unix_time};
use crate::limits::{BanList, IpTable, admit};
use crate::logging::{self, AccessLog};
use crate::multiplex::CLOSE_TIMEOUT;
use crate::names::Names;
use crate::net::normalize;
pub use crate::pipeline::Dump;
use crate::privileges::{self, Keeper};
use crate::proxy::Balancers;
use crate::response_cache::ResponseCache;
use crate::router::Routes;
use crate::site::{Hosts, Phase, Reach, Site, reached};
use crate::stats::{ServerStats, merge};
use crate::{balancer, http1, http2, http3, router, tls};

const BACKLOG: i32 = 1024;
const ACCEPT_RETRY: Duration = Duration::from_millis(500);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 打ち切った接続の後始末を待つ時間
const KILL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_THREADS: usize = 1024;
const MAX_FILES: u64 = 65536;

pub struct ServeOptions {
    /// 設定を読む。起動時と reload のたびに呼ぶ
    pub load: Box<dyn Fn() -> Result<Config, ConfigError> + Send + Sync>,
    /// status に表示する設定ファイル
    pub source: PathBuf,
    /// 待ち受けるアドレス
    pub host: String,
    pub dump: Dump,
    pub debug_ip_table: bool,
    /// 管理ソケットが使用中でも起動する (`--port` での起動)
    pub admin_optional: bool,
    /// 待ち受けを始めたら 1 度だけ呼ぶ
    pub started: Option<Box<dyn FnOnce() + Send + Sync>>,
}

/// 停止するまで戻らない。終了コードを返す。
pub fn run(options: ServeOptions) -> u8 {
    let config = match (options.load)() {
        Ok(config) => config,
        Err(ConfigError(errors)) => {
            for error in errors {
                eprintln!("config error: {}", logging::one_line(&error));
            }
            return 1;
        }
    };
    if let Err(e) = logging::init(&config.global.logging) {
        eprintln!("cannot open the log: {e}");
        return 1;
    }
    std::panic::set_hook(Box::new(|panic| error!("panic: {panic}")));
    for warning in file_warnings(&config) {
        warn!("{warning}");
    }
    raise_file_limit();
    // 設定の管理と HTTP/3 を受け持つ。ほかの待ち受けと接続は Cores に任せる
    let threads = config.global.worker_processes.clamp(1, MAX_THREADS);
    let user = config.global.user.clone();
    let start = || {
        if let Some(user) = &user {
            let changed = privileges::as_user(Some(user), || ());
            changed.map_err(|e| {
                io::Error::other(format!("cannot change to the user \"{}\": {e}", user.name))
            })?;
        }
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(threads).enable_all();
        if let Some(user) = user.clone() {
            builder.on_thread_start(move || user.assume_or_abort());
        }
        let runtime = builder.build()?;
        let keeper = Keeper::start(runtime.handle().clone())?;
        Ok::<_, io::Error>((
            runtime,
            keeper,
            Arc::new(Cores::start(threads, user.as_ref())?),
        ))
    };
    let (runtime, keeper, cores) = match start() {
        Ok(started) => started,
        Err(e) => {
            error!("Cannot start: {e}");
            log::logger().flush();
            return 1;
        }
    };
    let code = runtime.block_on(serve(options, config, keeper, cores.clone()));
    // ファイルの読み取りなど、止められない処理を待ち続けない
    runtime.shutdown_timeout(Duration::from_secs(1));
    drop(cores);
    info!("Server stopped.");
    log::logger().flush();
    code
}

fn raise_file_limit() {
    // SAFETY: 渡した構造体を読み書きするだけ
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) == 0 && limit.rlim_cur < MAX_FILES {
            limit.rlim_cur = limit.rlim_max.min(MAX_FILES);
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit);
        }
    }
}

// --- 世代 -------------------------------------------------------------------

/// 待ち受けソケットに届いた接続の行き先。
pub struct Binding {
    pub hosts: Arc<Hosts>,
    tls: Option<TlsAcceptor>,
    pub quic: Option<quinn::ServerConfig>,
    /// 待ち受けを分け合う server ごと。すべての複製が捨てられたら、その server の接続は残っていない
    pub alive: Arc<[mpsc::Sender<Infallible>]>,
}

/// None になったら待ち受けをやめる。
pub type Bindings = watch::Receiver<Option<Arc<Binding>>>;

/// 1 つの世代の、1 つの server。
struct Running {
    site: Arc<Site>,
    generation: u64,
    started: Instant,
    phase: watch::Sender<Phase>,
    /// 接続が残っているかを見る側。閉じるのを待つときに取り出す
    ended: Option<mpsc::Receiver<Infallible>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Endpoint {
    kind: Kind,
    /// None なら `--host`
    address: Option<IpAddr>,
    port: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Kind {
    Tcp,
    Udp,
}

impl Endpoint {
    /// server が待ち受けるもの。
    fn of(server: &config::Server) -> Vec<Self> {
        let mut ports = vec![(Kind::Tcp, server.port)];
        ports.extend(server.http3.as_ref().map(|h| (Kind::Udp, h.port)));
        let addresses: Vec<_> = match &server.addresses[..] {
            [] => vec![None],
            addresses => addresses.iter().copied().map(Some).collect(),
        };
        let mut endpoints = Vec::new();
        for (kind, port) in ports {
            endpoints.extend(addresses.iter().map(|&address| Self {
                kind,
                address,
                port,
            }));
        }
        endpoints
    }

    fn shown(&self, host: &str) -> String {
        match self.address {
            Some(address) => SocketAddr::new(address, self.port).to_string(),
            None => format!("{host}:{}", self.port),
        }
    }
}

/// 受け付けた接続は処理するスレッドの epoll に登録するので、tokio の TcpListener は使わない
type Listener = AsyncFd<net::TcpListener>;

enum Socketed {
    Tcp(Listener, Handle),
    Udp(UdpSocket),
}

struct State {
    generation: u64,
    config: Arc<Config>,
    running: Vec<Running>,
    listeners: HashMap<Endpoint, watch::Sender<Option<Arc<Binding>>>>,
    balancers: Arc<Balancers>,
}

struct Server {
    options: ServeOptions,
    started: Instant,
    started_at: f64,
    addresses: Arc<IpTable>,
    /// server 名ごと。設定を読み直しても引き継ぐ
    stats: Mutex<HashMap<String, Arc<ServerStats>>>,
    state: Mutex<State>,
    reloading: AtomicBool,
    stop: watch::Sender<bool>,
    keeper: Keeper,
    cores: Arc<Cores>,
    this: Weak<Server>,
}

/// 権限を下げていないスレッドで動かす。
async fn serve(mut options: ServeOptions, config: Config, keeper: Keeper, cores: Arc<Cores>) -> u8 {
    let admin = match bind_admin(&config.global.admin, options.admin_optional) {
        Ok(admin) => admin,
        Err(message) => {
            error!("Cannot start: {message}");
            return 1;
        }
    };
    let signals = [
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::quit()),
        signal(SignalKind::hangup()),
        signal(SignalKind::user_defined1()),
        signal(SignalKind::user_defined2()),
    ];
    let [
        Ok(mut terminate),
        Ok(mut interrupt),
        Ok(mut quit),
        Ok(mut hangup),
        Ok(mut reopen),
        Ok(mut upgrade),
    ] = signals
    else {
        error!("Cannot start: signal handlers are not available");
        return 1;
    };

    let started = options.started.take();
    let config = Arc::new(config);
    let server = Arc::new_cyclic(|this| Server {
        started: Instant::now(),
        started_at: unix_time(),
        addresses: Arc::new(IpTable::new(options.debug_ip_table)),
        options,
        stats: Mutex::default(),
        state: Mutex::new(State {
            generation: 0,
            config: config.clone(),
            running: Vec::new(),
            listeners: HashMap::new(),
            balancers: Arc::default(),
        }),
        reloading: AtomicBool::new(false),
        stop: watch::Sender::new(false),
        keeper,
        cores,
        this: this.clone(),
    });
    if let Err(errors) = server.start(config).await {
        error!("Cannot start: {}", errors.join("; "));
        return 1;
    }
    if let Some(started) = started {
        started();
    }
    let control = server.clone();
    // ソケットを消せるのは、作ったときの権限を持つこのスレッドだけなので、持っておく
    let admin = admin.map(|admin| {
        let admin = Arc::new(admin);
        let serving = admin.clone();
        let task = tokio::spawn(async move { serving.serve(control).await });
        (admin, task)
    });

    let mut stop = server.stop.subscribe();
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            _ = quit.recv() => break,
            // logrotate がファイルを動かした後に送ってくる
            _ = reopen.recv() => logging::reopen(),
            _ = upgrade.recv() => warn!("Replacing the executable (SIGUSR2) is not supported"),
            _ = stop.wait_for(|stop| *stop) => break,
            _ = hangup.recv() => {
                let server = server.clone();
                tokio::spawn(async move {
                    if let Err(Failure { message, errors }) = server.reload().await {
                        error!("Reload failed: {message} {}", errors.join("; "));
                    }
                });
            }
        }
    }
    info!("Server shutdown...");
    server.stop.send_replace(true);
    let retired = server.retire_all();
    tokio::pin!(retired);
    tokio::select! {
        () = &mut retired => {}
        _ = async { tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {}, _ = quit.recv() => {} } } => {
            warn!("Second stop signal; closing connections");
            for running in &server.state.lock().unwrap().running {
                running.phase.send_replace(Phase::Killed);
            }
            retired.await;
        }
    }
    // ソケットが消えるのを stop コマンドが待っているので、接続を閉じた後に捨てる
    if let Some((admin, task)) = admin {
        task.abort();
        let _ = task.await;
        drop(admin);
    }
    0
}

/// Err なら起動しない。
fn bind_admin(config: &config::Admin, optional: bool) -> Result<Option<AdminSocket>, String> {
    if !config.enabled {
        return Ok(None);
    }
    match AdminSocket::bind(&config.socket) {
        Ok(admin) => Ok(Some(admin)),
        // 設定ファイルなしの起動は複数同時に動かすため、失敗しても配信は続ける
        Err(BindError::Busy(message)) if !optional => Err(message),
        Err(BindError::Busy(message)) => {
            warn!("Admin socket is disabled: {message}");
            Ok(None)
        }
        Err(BindError::Io(e)) => {
            warn!("Admin socket is disabled: {}: {e}", config.socket);
            Ok(None)
        }
    }
}

/// 使い始める前の世代。捨てれば、まだ何も変わっていない。
struct Prepared {
    running: Vec<Running>,
    bindings: Vec<(Endpoint, Arc<Binding>)>,
    sockets: HashMap<Endpoint, Socketed>,
    balancers: Arc<Balancers>,
}

/// 待ち受けを組み立てている間の、1 つの server。
struct Member<'a> {
    config: &'a config::Server,
    site: Arc<Site>,
    alive: mpsc::Sender<Infallible>,
    /// 平文なら None
    certificate: Option<tls::Certificate>,
}

impl Server {
    /// 新しい世代を始め、前の世代を閉じ始める。失敗したら前の世代のまま続ける。
    async fn start(self: &Arc<Self>, config: Arc<Config>) -> Result<u64, Vec<String>> {
        let server = self.clone();
        let prepared = config.clone();
        // autoindex の走査や証明書の読み取りで、ほかの接続を待たせない
        let prepare = move || server.prepare(prepared);
        let prepared = self.keeper.run(prepare).await.map_err(|e| vec![e])??;

        let mut state = self.state.lock().unwrap();
        // 準備している間に停止が始まっていたら、もう待ち受けを増やさない
        if *self.stop.borrow() {
            return Err(vec!["server is stopping".into()]);
        }
        let mut sockets = Vec::new();
        for (endpoint, socket) in prepared.sockets {
            let (sender, receiver) = watch::channel(None);
            state.listeners.insert(endpoint, sender);
            sockets.push((endpoint, socket, receiver));
        }
        for balancer in prepared.balancers.values() {
            balancer::watch(balancer);
        }
        let wanted: HashMap<_, _> = prepared.bindings.into_iter().collect();
        state.listeners.retain(|endpoint, sender| {
            let binding = wanted.get(endpoint).cloned();
            let keep = binding.is_some();
            sender.send_replace(binding);
            keep
        });
        state.generation += 1;
        state.config = config;
        state.balancers = prepared.balancers;
        let generation = state.generation;
        let old: Vec<_> = state.running.iter().map(|r| r.generation).collect();
        state
            .running
            .extend(prepared.running.into_iter().map(|mut r| {
                r.generation = generation;
                r
            }));
        for (endpoint, socket, bindings) in sockets {
            let result = match socket {
                Socketed::Tcp(listener, runtime) => {
                    runtime.spawn(accept_loop(listener, bindings, self.cores.clone()));
                    Ok(())
                }
                Socketed::Udp(socket) => http3::listen(socket, bindings),
            };
            if let Err(e) = result {
                error!("cannot listen on {endpoint:?}: {e}");
                // 残すと、次の読み直しでも待ち受けを引き継いだとみなしてしまう
                state.listeners.remove(&endpoint);
            }
        }
        drop(state);
        for generation in old {
            let server = self.clone();
            tokio::spawn(async move { server.retire(generation).await });
        }
        Ok(generation)
    }

    fn prepare(&self, config: Arc<Config>) -> Result<Prepared, Vec<String>> {
        let global = Arc::new(config.global.clone());
        let failed = |e: io::Error| vec![format!("cannot open the access log: {e}")];
        let access_log = Arc::new(AccessLog::open(&global.logging).map_err(failed)?);
        let bans = Arc::new(BanList::load(global.ban_list_file.as_deref()));
        let balancers: Arc<Balancers> = Arc::new(
            config
                .pools
                .iter()
                .map(|pool| (pool.name.to_ascii_lowercase(), Balancer::new(pool)))
                .collect(),
        );
        let mut shared = router::Shared::new(balancers.clone());
        let mut prepared = Prepared {
            running: Vec::new(),
            bindings: Vec::new(),
            sockets: HashMap::new(),
            balancers,
        };
        let mut errors = Vec::new();
        let mut members = Vec::new();
        for server in &config.servers {
            let mut fail = |e: String| errors.push(format!("{}: {e}", server.name));
            let routes = match Routes::build(server, &global, &mut shared) {
                Ok(routes) => routes,
                Err(messages) => {
                    messages.into_iter().for_each(&mut fail);
                    continue;
                }
            };
            let certificate = match server.tls.as_ref().map(tls::certificate).transpose() {
                Ok(certificate) => certificate,
                Err(e) => {
                    fail(e);
                    continue;
                }
            };
            let (phase, phase_receiver) = watch::channel(Phase::Running);
            let (alive, ended) = mpsc::channel(1);
            let stats = {
                let mut all = self.stats.lock().unwrap();
                all.entry(server.name.clone()).or_default().clone()
            };
            let advertised = server.http3.as_ref().filter(|h| h.advertise);
            let control: Weak<dyn Control> = self.this.clone();
            let site = Arc::new(Site {
                name: server.name.as_str().into(),
                routes,
                file_cache: FileCache::new(&global.file_cache, stats.file_cache.clone()),
                response_cache: ResponseCache::new(
                    &global.response_cache,
                    stats.response_cache.clone(),
                ),
                stats,
                access_log: access_log.clone(),
                connections: AtomicUsize::new(0),
                addresses: self.addresses.clone(),
                bans: bans.clone(),
                alt_svc: advertised
                    .map(|h| format!("h3=\":{}\"; ma={}", h.port, h.alt_svc_max_age)),
                control,
                dump: self.options.dump,
                phase: phase_receiver,
                global: global.clone(),
                server: server.clone(),
            });
            prepared.running.push(Running {
                site: site.clone(),
                generation: 0,
                started: Instant::now(),
                phase,
                ended: Some(ended),
            });
            members.push(Member {
                config: server,
                site,
                alive,
                certificate,
            });
        }

        // 待ち受けごとに、それを分け合う server をまとめる
        let mut endpoints: Vec<(Endpoint, Vec<&Member>)> = Vec::new();
        for member in &members {
            for endpoint in Endpoint::of(member.config) {
                match endpoints.iter_mut().find(|(e, _)| *e == endpoint) {
                    Some((_, sharing)) => sharing.push(member),
                    None => endpoints.push((endpoint, vec![member])),
                }
            }
        }
        for (endpoint, sharing) in endpoints {
            let shown = endpoint.shown(&self.options.host);
            let mut fail = |e: String| errors.push(format!("{}: {e}", sharing[0].config.name));
            match self.build_binding(endpoint.kind, &sharing, &global) {
                Ok(binding) => prepared.bindings.push((endpoint, binding)),
                Err(e) => fail(e),
            }
            for Member { config, .. } in &sharing {
                let scheme = match (endpoint.kind, &config.tls) {
                    (Kind::Udp, _) => "h3",
                    (_, Some(_)) => "https",
                    (_, None) => "http",
                };
                info!("Serving {} on {scheme}://{shown}", config.name);
            }
            if self.state.lock().unwrap().listeners.contains_key(&endpoint) {
                continue; // 前の世代から引き継ぐ
            }
            match bind(&self.options.host, endpoint, &self.cores) {
                Ok(socket) => {
                    prepared.sockets.insert(endpoint, socket);
                }
                Err(e) => fail(format!(
                    "cannot listen on {shown} ({:?}): {e}",
                    endpoint.kind
                )),
            }
        }
        if errors.is_empty() {
            Ok(prepared)
        } else {
            errors.sort();
            errors.dedup();
            Err(errors)
        }
    }

    fn build_binding(
        &self,
        kind: Kind,
        sharing: &[&Member],
        global: &config::Global,
    ) -> Result<Arc<Binding>, String> {
        let default = sharing.iter().position(|m| m.config.default).unwrap_or(0);
        let sites = sharing
            .iter()
            .map(|m| (&m.config.names[..], m.site.clone()));
        let hosts = Arc::new(Hosts(Names::new(sites.collect(), default)));
        let mut certificates = Vec::new();
        for member in sharing {
            if let Some(certificate) = &member.certificate {
                certificates.push((&member.config.names[..], certificate.clone()));
            }
        }
        let (mut acceptor, mut quic) = (None, None);
        // 平文と TLS が同じ待ち受けに混ざらないことは、設定の検証で確かめている
        if certificates.len() == sharing.len() {
            let certificates = Arc::new(tls::Certificates(Names::new(certificates, default)));
            if kind == Kind::Udp {
                quic = Some(http3::configure(certificates, global)?);
            } else {
                let alpn: &[&str] = match sharing[default].config.http2 {
                    true => &["h2", "http/1.1"],
                    false => &["http/1.1"],
                };
                let mut settings = sharing.iter().filter_map(|m| m.config.tls.as_ref());
                let only_tls13 = settings.any(|tls| tls.tls13_only);
                let config = tls::server_config(certificates, only_tls13, alpn)?;
                acceptor = Some(TlsAcceptor::from(Arc::new(config)));
            }
        }
        Ok(Arc::new(Binding {
            hosts,
            tls: acceptor,
            quic,
            alive: sharing.iter().map(|m| m.alive.clone()).collect(),
        }))
    }

    /// 処理中のリクエストを待ってから、その世代を片付ける。
    async fn retire(&self, generation: u64) {
        let mut waiting = Vec::new();
        for running in &mut self.state.lock().unwrap().running {
            if running.generation == generation
                && let Some(ended) = running.ended.take()
            {
                running.phase.send_if_modified(|phase| {
                    let changed = *phase < Phase::Draining;
                    *phase = (*phase).max(Phase::Draining);
                    changed
                });
                waiting.push((ended, running.phase.clone(), running.site.clone()));
            }
        }
        let log = waiting.first().map(|(_, _, site)| site.access_log.clone());
        let started = tokio::time::Instant::now();
        for (mut ended, phase, site) in waiting {
            // すべての server を同時に閉じ始めているので、期限も共通にする
            let deadline = started + site.global.graceful_timeout;
            let mut killed = phase.subscribe();
            tokio::select! {
                _ = ended.recv() => continue,
                _ = sleep_until(deadline) => {
                    warn!("{}: closing connections after the drain timeout", site.server.name);
                    phase.send_replace(Phase::Killed);
                }
                () = reached(&mut killed, Phase::Killed) => {}
            }
            let _ = timeout(KILL_TIMEOUT, ended.recv()).await;
        }
        if let Some(log) = log {
            let _ = tokio::task::spawn_blocking(move || log.flush()).await;
        }
        let mut state = self.state.lock().unwrap();
        state.running.retain(|r| r.generation != generation);
    }

    /// 待ち受けをやめ、すべての世代が片付くのを待つ。
    async fn retire_all(&self) {
        let generations: Vec<u64> = {
            let mut state = self.state.lock().unwrap();
            for (_, sender) in state.listeners.drain() {
                sender.send_replace(None);
            }
            state.running.iter().map(|r| r.generation).collect()
        };
        if let Some(newest) = generations.into_iter().max() {
            self.retire(newest).await;
        }
        // reload の直後なら、前の世代も別に片付けている最中
        while !self.state.lock().unwrap().running.is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    }

    fn workers(&self, state: &State) -> Vec<Value> {
        let running = state.running.iter().map(|running| {
            let draining = *running.phase.borrow() >= Phase::Draining;
            json!({
                "pid": std::process::id(),
                "server": running.site.server.name,
                "generation": running.generation,
                "state": if draining { "draining" } else { "running" },
                "uptime": running.started.elapsed().as_secs_f64(),
                "connections": running.site.connections.load(Relaxed),
            })
        });
        running.collect()
    }

    async fn try_reload(self: &Arc<Self>) -> Result<Value, Failure> {
        let server = self.clone();
        let load = move || {
            let config = (server.options.load)()?;
            match check_files(&config) {
                errors if errors.is_empty() => {
                    let warnings = file_warnings(&config);
                    Ok((config, warnings))
                }
                errors => Err(ConfigError(errors)),
            }
        };
        let invalid = |errors| Failure {
            message: "invalid configuration".into(),
            errors,
        };
        let loaded = self.keeper.run(load).await.map_err(|e| invalid(vec![e]))?;
        let (config, mut warnings) = loaded.map_err(|ConfigError(errors)| invalid(errors))?;

        let old = self.state.lock().unwrap().config.clone();
        for (changed, name) in [
            (old.global.admin != config.global.admin, "admin"),
            (old.global.user != config.global.user, "user"),
            (
                old.global.worker_processes != config.global.worker_processes,
                "worker_processes",
            ),
        ] {
            if changed {
                warnings.push(format!("global.{name} changes take effect after a restart"));
            }
        }
        let logging = config.global.logging.clone();
        let generation = self.start(Arc::new(config)).await;
        let generation = generation.map_err(|errors| Failure {
            message: "new servers failed to start; keeping the old configuration".into(),
            errors,
        })?;
        let opened = self.keeper.run(move || logging::init(&logging)).await;
        if let Err(e) = opened.and_then(|opened| opened.map_err(|e| e.to_string())) {
            warnings.push(format!("cannot open the log: {e}"));
        }
        // nginx と同じく、名前を変えられたログからも移る
        logging::reopen();
        info!("Reloaded configuration (generation {generation})");
        Ok(json!({"generation": generation, "warnings": warnings}))
    }
}

/// 読み直しの途中で panic しても、次の読み直しを受け付けられるようにする。
struct Reloading(Arc<Server>);

impl Drop for Reloading {
    fn drop(&mut self) {
        self.0.reloading.store(false, Relaxed);
    }
}

impl Control for Server {
    fn status(&self) -> Value {
        let state = self.state.lock().unwrap();
        let servers: Map<String, Value> = state
            .config
            .servers
            .iter()
            .map(|s| {
                let (tls, http3) = (s.tls.is_some(), s.http3.is_some());
                let value = json!({"port": s.port, "tls": tls, "http3": http3});
                (s.name.clone(), value)
            })
            .collect();
        let source = std::path::absolute(&self.options.source);
        json!({
            "pid": std::process::id(),
            "started_at": self.started_at,
            "uptime": self.started.elapsed().as_secs_f64(),
            "generation": state.generation,
            "reloading": self.reloading.load(Relaxed),
            "config": source.unwrap_or_else(|_| self.options.source.clone()).to_string_lossy(),
            "servers": servers,
            "workers": self.workers(&state),
        })
    }

    fn stats(&self) -> Value {
        let state = self.state.lock().unwrap();
        // 後ろほど新しい世代。閉じている途中の server は、新しい方の値で代表させる
        let mut servers: BTreeMap<&str, Value> = BTreeMap::new();
        for Running { site, .. } in &state.running {
            let mut stats = site.stats.snapshot();
            let (entries, bytes) = site.file_cache.usage();
            let counters = &site.stats.file_cache;
            stats.insert(
                "file_cache".into(),
                json!({
                    "hits": counters.hits.load(Relaxed),
                    "misses": counters.misses.load(Relaxed),
                    "evictions": counters.evictions.load(Relaxed),
                    "entries": entries,
                    "bytes": bytes,
                }),
            );
            let cache = site.response_cache.snapshot();
            stats.insert("response_cache".into(), Value::Object(cache));
            servers.insert(&site.server.name, Value::Object(stats));
        }
        let pools = state.balancers.values();
        let upstreams: BTreeMap<_, _> = pools
            .map(|b| (b.config.name.clone(), b.snapshot()))
            .collect();
        let mut total = json!({});
        for stats in servers.values() {
            merge(&mut total, stats);
        }
        json!({
            "started_at": self.started_at,
            "generation": state.generation,
            "workers": self.workers(&state),
            "servers": servers,
            "total": total,
            "upstreams": upstreams,
        })
    }

    fn purge(&self, purge: &Purge) -> Result<usize, String> {
        let state = self.state.lock().unwrap();
        let wanted = |name: &str| purge.server.as_deref().is_none_or(|server| server == name);
        if !state.config.servers.iter().any(|s| wanted(&s.name)) {
            let name = purge.server.as_deref().unwrap_or_default();
            return Err(format!("unknown server: {name}"));
        }
        let mut removed = 0;
        for Running { site, .. } in &state.running {
            if wanted(&site.server.name) {
                removed += site.response_cache.purge(purge);
                if purge.all {
                    removed += site.file_cache.clear();
                }
            }
        }
        Ok(removed)
    }

    fn cache_entries(&self, filter: &Purge, limit: usize) -> Result<Value, String> {
        let state = self.state.lock().unwrap();
        let wanted = |name: &str| filter.server.as_deref().is_none_or(|server| server == name);
        if !state.config.servers.iter().any(|s| wanted(&s.name)) {
            let name = filter.server.as_deref().unwrap_or_default();
            return Err(format!("unknown server: {name}"));
        }
        let mut found = Vec::new();
        for Running { site, .. } in &state.running {
            if wanted(&site.server.name) {
                found.extend(site.response_cache.entries(filter));
            }
        }
        drop(state);
        let total = found.len();
        found.sort_by_key(|(used, _)| std::cmp::Reverse(*used));
        found.truncate(limit);
        let entries: Vec<Value> = found.into_iter().map(|(_, entry)| entry).collect();
        Ok(json!({"total": total, "entries": entries}))
    }

    fn reload(&self) -> BoxFuture<'_, Result<Value, Failure>> {
        Box::pin(async {
            let failure = |message: &str| Failure {
                message: message.into(),
                errors: Vec::new(),
            };
            let Some(server) = self.this.upgrade().filter(|_| !*self.stop.borrow()) else {
                return Err(failure("server is starting or stopping"));
            };
            if self.reloading.swap(true, Relaxed) {
                return Err(failure("a reload is already in progress"));
            }
            // 頼んだ側が途中で切断しても、読み直しは最後まで進める
            let task = tokio::spawn(async move {
                let guard = Reloading(server);
                guard.0.try_reload().await
            });
            task.await.unwrap_or_else(|e| Err(failure(&e.to_string())))
        })
    }

    fn stop(&self) -> f64 {
        let stop = self.stop.clone();
        tokio::spawn(async move {
            // 応答を書き終えてから停止を始める
            sleep(Duration::from_millis(50)).await;
            stop.send_replace(true);
        });
        let state = self.state.lock().unwrap();
        state.config.global.graceful_timeout.as_secs_f64()
    }
}

// --- 待ち受け ----------------------------------------------------------------

fn bind(host: &str, endpoint: Endpoint, cores: &Cores) -> io::Result<Socketed> {
    let port = endpoint.port;
    let address: SocketAddr = match endpoint.address {
        Some(address) => SocketAddr::new(address, port),
        None => (host, port)
            .to_socket_addrs()?
            .next()
            .ok_or(io::ErrorKind::AddrNotAvailable)?,
    };
    let kind = match endpoint.kind {
        Kind::Tcp => Type::STREAM,
        Kind::Udp => Type::DGRAM,
    };
    let socket = Socket::new(Domain::for_address(address), kind, None)?;
    socket.set_nonblocking(true)?;
    if endpoint.address.is_some_and(|address| address.is_ipv6()) {
        // "::" と "0.0.0.0" の両方で待ち受けられるようにする
        socket.set_only_v6(true)?;
    }
    Ok(match endpoint.kind {
        Kind::Tcp => {
            socket.set_reuse_address(true)?;
            socket.bind(&address.into())?;
            socket.listen(BACKLOG)?;
            let runtime = cores.listening();
            let entered = runtime.enter();
            // SAFETY: TcpListener は、捨てるまで同じ記述子を持ち続ける
            let listener =
                unsafe { AsyncFd::register_with_interest(socket.into(), Interest::READABLE) };
            let listener = listener.map_err(io::Error::from)?;
            drop(entered);
            Socketed::Tcp(listener, runtime)
        }
        Kind::Udp => {
            socket.bind(&address.into())?;
            Socketed::Udp(socket.into())
        }
    })
}

async fn accept_loop(listener: Listener, mut bindings: Bindings, cores: Arc<Cores>) {
    let mut binding = bindings.borrow_and_update().clone();
    while let Some(current) = &binding {
        let accepted = tokio::select! {
            accepted = listener.async_io(Interest::READABLE, accept_one) => accepted,
            _ = bindings.changed() => {
                let next = bindings.borrow_and_update().clone();
                if next.is_none() {
                    // 受け付け待ちを残して閉じると、その接続は RST で切られる
                    for _ in 0..2 * BACKLOG {
                        let Ok((stream, address)) = accept_one(listener.get_ref()) else { break };
                        accept(stream, address, current, &cores);
                    }
                }
                binding = next;
                continue;
            }
        };
        match accepted {
            Ok((stream, address)) => accept(stream, address, current, &cores),
            Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => {}
            Err(e) => {
                // ファイル記述子の不足など。待てば解消しうる
                error!(
                    "accept failed on {:?}: {e}",
                    listener.get_ref().local_addr()
                );
                sleep(ACCEPT_RETRY).await;
            }
        }
    }
}

fn accept_one(listener: &net::TcpListener) -> io::Result<(net::TcpStream, SocketAddr)> {
    let flags = libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    let (stream, address) = SockRef::from(listener).accept4(flags)?;
    let address = address.as_socket().ok_or(io::ErrorKind::InvalidData)?;
    Ok((stream.into(), address))
}

fn accept(mut stream: net::TcpStream, address: SocketAddr, binding: &Arc<Binding>, cores: &Cores) {
    let ip = normalize(address.ip());
    let hosts = binding.hosts.clone();
    let site = hosts.default().clone();
    let admission = match admit(&site, ip) {
        Ok(admission) => admission,
        Err(status) => {
            // TLS では、握手をしないと応答を送れない
            if binding.tls.is_none() {
                let _ = stream.write(&http1::rejection(status, &site));
            }
            return;
        }
    };
    let peer = Peer {
        ip,
        port: address.port(),
        https: binding.tls.is_some(),
        connection: None,
    };
    let alive = binding.alive.clone();
    let tls = binding.tls.clone();
    let (runtime, counted) = cores.assign();
    runtime.spawn(async move {
        let _held = (admission, alive, counted);
        let mut killed = Reach::new(&site.phase, Phase::Killed);
        let _ = stream.set_nodelay(true);
        // このスレッドの epoll に登録する
        let stream = match TcpStream::from_std(stream) {
            Ok(stream) => stream,
            Err(e) => return error!("cannot serve a connection from {ip}: {e}"),
        };
        let mut serving = pin!(serve_connection(stream, tls, peer, hosts));
        let result = poll_fn(|cx| match serving.as_mut().poll(cx) {
            Poll::Pending => killed.poll(cx).map(Ok),
            result => result,
        });
        if let Err(e) = result.await {
            debug!("connection from {ip} ended: {e}");
        }
    });
}

/// 同じ接続のリクエストを見分ける番号。
pub fn next_connection_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Relaxed)
}

async fn serve_connection(
    stream: TcpStream,
    tls: Option<TlsAcceptor>,
    mut peer: Peer,
    hosts: Arc<Hosts>,
) -> io::Result<()> {
    let Some(tls) = tls else {
        return http1::serve(stream, peer, hosts).await;
    };
    let mut phase = hosts.default().phase.clone();
    let stream = tokio::select! {
        stream = timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)) => stream??,
        () = async {
            reached(&mut phase, Phase::Draining).await;
            sleep(CLOSE_TIMEOUT).await;
        } => return Err(io::ErrorKind::TimedOut.into()),
    };
    if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
        peer.connection = Some(next_connection_id());
        return http2::serve(stream, peer, hosts).await;
    }
    http1::serve(stream, peer, hosts).await
}
