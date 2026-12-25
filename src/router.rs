//! ルートの選択と、種別ごとのハンドラーへの振り分け。

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use log::{error, info};
use memchr::memmem;

use crate::auth::Users;
use crate::autoindex::Listings;
use crate::compress::Encoding;
use crate::config::{self, Action, ErrorPage, Fallback, Matcher, Root, TryFiles};
use crate::control::Purge;
use crate::fastcgi_handler::{FastCgiRoute, Outcome};
use crate::gate::Gate;
use crate::http::{Body, BoxFuture, Request, Response, TEXT};
use crate::limits::Zone;
use crate::net::client_group;
use crate::proxy::{self, Balancers, Proxy};
use crate::response_cache::{Conditions, Fetch, effective_query};
use crate::rules::{self, Context, Step};
use crate::site::Site;
use crate::stats::Origin as OriginKind;
use crate::target::Target;
use crate::vars::{self, DocumentRoot, Scope, TooComplex};
use crate::{admin, privileges, static_files};

/// これ以下の応答は、送り終わる前でも upstream の枠を返す
const SMALL_BODY: usize = 64 * 1024;
/// 内部での転送の上限。設定の誤りで回り続けないようにする
const MAX_REDIRECTS: usize = 10;

pub struct Route {
    pub config: config::Route,
    prefix: Vec<u8>,
    handler: Handler,
    users: Option<Arc<Users>>,
    /// `config.limits` と同じ並び
    zones: Vec<Arc<Zone>>,
}

enum Handler {
    Static(Option<Listings>),
    Origin { origin: Origin, gate: Arc<Gate> },
    Local,
}

enum Origin {
    Proxy(Box<Proxy>),
    FastCgi(Box<FastCgiRoute>),
}

/// 1 つの世代の、すべての server で共有するもの。
pub struct Shared {
    balancers: Arc<Balancers>,
    zones: HashMap<String, Arc<Zone>>,
    /// htpasswd のパスごと
    users: HashMap<String, Arc<Users>>,
}

impl Shared {
    pub fn new(balancers: Arc<Balancers>) -> Self {
        Self {
            balancers,
            zones: HashMap::new(),
            users: HashMap::new(),
        }
    }

    fn users(&mut self, path: &str) -> Result<Arc<Users>, String> {
        if let Some(users) = self.users.get(path) {
            return Ok(users.clone());
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read the password file {path}: {e}"))?;
        let users = Users::parse(&text).map_err(|e| format!("{path}: {e}"))?;
        let users = Arc::new(users);
        self.users.insert(path.to_owned(), users.clone());
        Ok(users)
    }
}

/// server のルート。
pub struct Routes {
    top: Level,
    named: HashMap<String, Arc<Route>>,
    /// ルートを選ぶ前に決まった応答に使う設定
    base: Option<Arc<Route>>,
    /// "/" で区切った前方一致だけなので、パスを組み立てずに選べる
    plain: bool,
}

#[derive(Clone)]
enum Found {
    Route(Arc<Route>),
    /// "/a" に来たリクエストを "/a/" へ
    AddSlash,
    Nothing,
}

impl Routes {
    /// ルートを使える状態にする。autoindex の走査を含むので時間がかかりうる。
    pub fn build(
        server: &config::Server,
        global: &config::Global,
        shared: &mut Shared,
    ) -> Result<Self, Vec<String>> {
        // 接続プールを共有する proxy どうしで、同じ枠を使う
        let pool = proxy::Pool::new();
        let proxy_gate = Arc::new(Gate::new(proxy::MAX_CONNECTIONS));
        let object_size = global.response_cache.max_object_size;
        let mut build = |route: &config::Route| -> Result<Arc<Route>, String> {
            let handler = match &route.action {
                Action::Static => {
                    let place = static_files::listing_root(route, server);
                    let scan = |(directory, url): (String, String)| {
                        // 権限を下げた後では読めないものを、一覧に載せない
                        let scan = || Listings::scan(&directory, &url);
                        privileges::as_user(global.user.as_ref(), scan)
                    };
                    let listings = place.map(scan).transpose();
                    Handler::Static(listings.map_err(|e| format!("cannot list files: {e}"))?)
                }
                Action::Proxy(backend) => Handler::Origin {
                    origin: Origin::Proxy(Box::new(Proxy::new(
                        backend,
                        route,
                        &pool,
                        &shared.balancers,
                        route.cache.as_ref().map_or(0, |_| object_size),
                        server,
                    )?)),
                    gate: proxy_gate.clone(),
                },
                Action::FastCgi(fastcgi) => Handler::Origin {
                    origin: Origin::FastCgi(Box::new(FastCgiRoute::new(
                        route,
                        server,
                        object_size,
                    ))),
                    gate: Arc::new(Gate::new(fastcgi.max_connections)),
                },
                Action::Raw { .. }
                | Action::Redirect { .. }
                | Action::Status
                | Action::StubStatus => Handler::Local,
            };
            let auth = route.auth.as_ref();
            let users = auth.map(|auth| shared.users(&auth.users_file));
            let mut zone = |limit: &config::RateLimit| {
                let zones = shared.zones.entry(limit.zone.clone());
                zones.or_insert_with(|| Arc::new(Zone::new())).clone()
            };
            Ok(Arc::new(Route {
                prefix: prefix(&route.path),
                handler,
                users: users.transpose()?,
                zones: route.limits.iter().map(&mut zone).collect(),
                config: route.clone(),
            }))
        };
        let mut errors = Vec::new();
        let mut built = Vec::new();
        for route in server.routes.iter().chain(server.base.as_deref()) {
            match build(route) {
                Ok(route) => built.push(route),
                Err(e) => errors.push(format!("route {}: {e}", route.path)),
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let base = server.base.as_ref().and_then(|_| built.pop());
        Ok(Self::arrange(built, base))
    }

    fn arrange(routes: Vec<Arc<Route>>, base: Option<Arc<Route>>) -> Self {
        let is_named = |r: &&Arc<Route>| r.config.matcher == Matcher::Named;
        let named = routes.iter().filter(is_named);
        Self {
            plain: routes.iter().all(|r| r.config.matcher == Matcher::Segments),
            named: named.map(|r| (r.config.path.clone(), r.clone())).collect(),
            top: Level::new(&routes, None),
            base,
        }
    }

    /// 完全一致、最も長い前方一致、正規表現の順に選ぶ。
    ///
    /// 正規表現で選んだら、そのグループを target の変数に残す。
    fn find(&self, target: &mut Target) -> Result<Found, TooComplex> {
        if self.plain {
            let mut prefixes = self.top.prefixes.iter();
            let found = prefixes.find(|(route, _)| target.is_under(&route.prefix));
            return Ok(found.map_or(Found::Nothing, |(route, _)| Found::Route(route.clone())));
        }
        let uri = target.uri().into_owned();
        Ok(self.top.find(&uri, target)?.0)
    }
}

/// 同じブロックに書かれたルート。
struct Level {
    exact: HashMap<Vec<u8>, Arc<Route>>,
    /// 前方一致のルートと、その内側。長い順
    prefixes: Vec<(Arc<Route>, Level)>,
    regexes: Vec<Arc<Route>>,
}

impl Level {
    /// parent は、囲んでいる前方一致のルートのパス。
    fn new(routes: &[Arc<Route>], parent: Option<&str>) -> Self {
        let mut level = Self {
            exact: HashMap::new(),
            prefixes: Vec::new(),
            regexes: Vec::new(),
        };
        for route in routes {
            let config = &route.config;
            if config.within.as_deref() != parent {
                continue;
            }
            match config.matcher {
                Matcher::Exact => {
                    level
                        .exact
                        .insert(config.path.clone().into_bytes(), route.clone());
                }
                Matcher::Segments | Matcher::Prefix => {
                    // 自分自身の内側には入らない
                    let inner = match parent == Some(&config.path) {
                        true => Self::new(&[], None),
                        false => Self::new(routes, Some(&config.path)),
                    };
                    level.prefixes.push((route.clone(), inner));
                }
                Matcher::Regex(_) => level.regexes.push(route.clone()),
                Matcher::Named => {}
            }
        }
        level
            .prefixes
            .sort_by_key(|(route, _)| Reverse(route.config.path.len()));
        level
    }

    /// (選んだもの, 外側の正規表現を試さずに決まり)。
    ///
    /// nginx と同じく、まずこの階層で最も長い前方一致を選び、その内側を先に調べる。
    /// 別のルートの内側にある、もっと長いものは選ばない。
    fn find(&self, uri: &[u8], target: &mut Target) -> Result<(Found, bool), TooComplex> {
        if let Some(route) = self.exact.get(uri) {
            return Ok((Found::Route(route.clone()), true));
        }
        let prefix =
            self.prefixes
                .iter()
                .find(|(route, _)| match route.config.matcher == Matcher::Prefix {
                    true => uri.starts_with(route.config.path.as_bytes()),
                    false => target.is_under(&route.prefix),
                });
        let lacks_slash = |route: &Route| {
            let path = route.config.path.as_bytes();
            matches!(route.handler, Handler::Origin { .. })
                && route.config.matcher == Matcher::Prefix
                && path.strip_suffix(b"/") == Some(uri)
        };
        let is_whole = prefix.is_some_and(|(route, _)| route.config.path.as_bytes() == uri);
        if !is_whole && self.prefixes.iter().any(|(route, _)| lacks_slash(route)) {
            return Ok((Found::AddSlash, true));
        }
        let mut found = Found::Nothing;
        if let Some((route, inner)) = prefix {
            let (nested, done) = inner.find(uri, target)?;
            if done {
                return Ok((nested, true));
            }
            found = match nested {
                Found::Nothing => Found::Route(route.clone()),
                nested => nested,
            };
            if route.config.before_regex {
                return Ok((found, false));
            }
        }
        for route in &self.regexes {
            if let Matcher::Regex(pattern) = &route.config.matcher
                && pattern.is_match(uri)?
            {
                target.variables().capture(pattern, uri)?;
                return Ok((Found::Route(route.clone()), true));
            }
        }
        Ok((found, false))
    }
}

/// `Target::is_under` で比べる形にしたルートのパス。"/" なら空。
pub fn prefix(path: &str) -> Vec<u8> {
    let parts = path.split('/').filter(|s| !s.is_empty());
    parts.flat_map(|s| ["/", s]).collect::<String>().into()
}

/// 応答と、それを決めたルート。
pub struct Handled {
    pub response: Response,
    pub route: Option<Arc<Route>>,
    /// 書き換えた後のもの
    pub target: Option<Target>,
}

/// 次に実行するルートの決め方。
enum Next {
    /// server の命令から始める
    Start,
    Find,
    Named(String),
}

pub async fn respond(
    request: &Request,
    target: Option<Target>,
    encoding: Option<Encoding>,
    site: &Arc<Site>,
) -> Handled {
    let refuse = |response, target| Handled {
        response,
        route: site.routes.base.clone(),
        target,
    };
    // "OPTIONS *" はサーバー全体への問い合わせ
    if request.target == b"*"[..] {
        let response = match request.is("OPTIONS") {
            true => Response::new(204).with("Allow", "GET, HEAD, OPTIONS"),
            false => Response::new(400),
        };
        return refuse(response, target);
    }
    // トンネルは提供せず、TRACE は認証情報の反射に使われるため受けない
    if request.is("TRACE") || request.is("CONNECT") {
        return refuse(Response::new(501), target);
    }
    let Some(target) = target else {
        return refuse(Response::new(400), None);
    };
    let visit = Visit {
        request: Cow::Borrowed(request),
        target,
        encoding,
        site,
        internal: false,
        limited: false,
        challenge: None,
    };
    visit.run().await
}

/// 1 つのリクエストが、ルートを渡り歩く間の状態。
struct Visit<'a> {
    request: Cow<'a, Request>,
    target: Target,
    encoding: Option<Encoding>,
    site: &'a Arc<Site>,
    /// 内部で転送した後
    internal: bool,
    /// 頻度の制限に数えた
    limited: bool,
    /// エラーページに置き換えた 401 の WWW-Authenticate
    challenge: Option<Bytes>,
}

impl Visit<'_> {
    async fn run(mut self) -> Handled {
        let mut next = Next::Start;
        // error_pages で転送した後の、応答のステータス。0 なら転送先に任せる
        let mut replaced: Option<u16> = None;
        for _ in 0..=MAX_REDIRECTS {
            let (route, result) = self.step(next).await;
            let mut response = match result {
                Ok(response) => response,
                Err(then) => {
                    self.internal = true;
                    next = then;
                    continue;
                }
            };
            let intercepted = !response.relayed || route.as_ref().is_some_and(|r| r.intercepts());
            if let Some(status) = replaced {
                // 転送先が断ったのなら、成功したことにしない
                let refused = !response.relayed && response.status >= 300;
                if status != 0 && response.status != status && !refused {
                    response.status = status;
                    // どれも、転送先のファイルが正常に届いたときのもの
                    for name in ["ETag", "Last-Modified", "Accept-Ranges"] {
                        response.headers.remove(name);
                    }
                }
            } else if intercepted
                && let Some(route) = &route
                && let Some(page) = route.config.error_page(response.status)
            {
                match self.go_to_error_page(page, route, response) {
                    Ok(done) => response = done,
                    Err((status, then)) => {
                        self.internal = true;
                        (replaced, next) = (Some(status), then);
                        continue;
                    }
                }
            }
            if response.status == 401
                && !response.headers.contains("www-authenticate")
                && let Some(challenge) = self.challenge.take()
            {
                response.headers.push("WWW-Authenticate", challenge);
            }
            return Handled {
                response,
                route,
                target: Some(self.target),
            };
        }
        error!(
            "too many internal redirects: {}",
            self.request.shown_target()
        );
        Handled {
            response: Response::new(500),
            route: None,
            target: Some(self.target),
        }
    }

    /// Ok ならこのまま返す応答、Err なら (応答のステータス, 次のルート)。
    fn go_to_error_page(
        &mut self,
        page: &ErrorPage,
        route: &Route,
        response: Response,
    ) -> Result<Response, (u16, Next)> {
        let status = page.replace.unwrap_or(response.status);
        self.challenge = response.headers.get("www-authenticate").cloned();
        match &page.to {
            Fallback::Status(status) => Ok(Response::new(*status)),
            Fallback::Named(name) => Err((status, Next::Named(name.clone()))),
            Fallback::Uri(to) => {
                let context = self.context(route);
                if to.is_absolute_url() {
                    let code = page.replace.filter(|c| (301..=308).contains(c));
                    let location = to.eval_url(&context.scope(&self.target));
                    return Ok(Response::new(code.unwrap_or(302)).with("Location", location));
                }
                let Some(target) = context.apply(to, false, &self.target) else {
                    return Ok(response);
                };
                self.target = target;
                let request = self.request.to_mut();
                if !request.is("HEAD") {
                    request.method = Bytes::from_static(b"GET");
                }
                request.body = Bytes::new();
                request.upgrade = None;
                // エラーページそのものを、部分的に返したり省いたりしない
                request.headers.retain(|name, _| {
                    let conditional = name
                        .get(..3)
                        .is_some_and(|n| n.eq_ignore_ascii_case(b"if-"));
                    !conditional && !name.eq_ignore_ascii_case(b"range")
                });
                Err((status, Next::Start))
            }
        }
    }

    fn context<'b>(&'b self, route: &'b Route) -> Context<'b> {
        Context {
            request: &self.request,
            site: self.site,
            root: static_files::root_of(&route.config, &self.site.server),
            replaced: static_files::replaced_by_root(&route.config).as_bytes(),
            types: route.config.types.as_deref(),
        }
    }

    /// ディスクを調べる処理を、ほかのリクエストを待たせずに行う。
    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Visit) -> T + Send + 'static,
    ) -> Option<T> {
        let (request, target) = (self.request.clone().into_owned(), self.target.clone());
        let (site, encoding, internal) = (self.site.clone(), self.encoding, self.internal);
        let run = move || {
            work(&mut Visit {
                request: Cow::Owned(request),
                target,
                encoding,
                site: &site,
                internal,
                limited: true,
                challenge: None,
            })
        };
        // 失敗するのは、プロセスを終えるときだけ
        tokio::task::spawn_blocking(run).await.ok()
    }

    /// 命令を実行する。route が None なら server の命令。
    async fn execute(&mut self, route: Option<&Arc<Route>>) -> Step {
        let site = self.site;
        let rules = route.map_or(&site.server.rules, |r| &r.config.rules);
        if rules.is_empty() {
            return Step::Next;
        }
        if !rules::reads_disk(rules) {
            return self.execute_now(route);
        }
        let route = route.cloned();
        let run = move |visit: &mut Visit| {
            let step = visit.execute_now(route.as_ref());
            (step, visit.target.clone())
        };
        let Some((step, target)) = self.blocking(run).await else {
            return Step::Respond(Box::new(Response::new(503)));
        };
        self.target = target;
        step
    }

    fn execute_now(&mut self, route: Option<&Arc<Route>>) -> Step {
        let site = self.site;
        let mut target = self.target.clone();
        let step = match route.or(site.routes.base.as_ref()) {
            Some(owner) => {
                let rules = route.map_or(&site.server.rules, |r| &r.config.rules);
                self.context(owner).run(rules, &mut target)
            }
            None => Context {
                request: &self.request,
                site,
                root: DocumentRoot::Fixed(
                    site.server.root.as_deref().unwrap_or_default().as_bytes(),
                ),
                replaced: b"",
                types: None,
            }
            .run(&site.server.rules, &mut target),
        };
        self.target = target;
        step
    }

    /// try_files の結果。Err は、どれも無いときの行き先。
    fn try_files(&self, route: &Route, files: &TryFiles) -> Result<Target, Fallback> {
        let context = self.context(route);
        let root = context.scope(&self.target).root();
        let locate = |t: &Target| static_files::locate(&route.config, &root, t);
        let found = rules::try_files(files, &context, &self.target, locate);
        found.map_err(Clone::clone)
    }

    async fn step(&mut self, next: Next) -> (Option<Arc<Route>>, Result<Response, Next>) {
        let site = self.site;
        let base = &site.routes.base;
        if matches!(next, Next::Start)
            && let Step::Respond(response) = self.execute(None).await
        {
            return (base.clone(), Ok(*response));
        }
        let route = if let Next::Named(name) = &next {
            site.routes.named.get(name).cloned()
        } else {
            match site.routes.find(&mut self.target) {
                Ok(Found::Route(route)) => Some(route),
                Ok(Found::Nothing) => None,
                Ok(Found::AddSlash) => {
                    let location = self.target.with_slash();
                    let response = Response::new(301).with("Location", location);
                    return (base.clone(), Ok(response));
                }
                Err(TooComplex) => {
                    return (base.clone(), Ok(rules::too_complex(&self.request)));
                }
            }
        };
        let Some(route) = route else {
            return (base.clone(), Ok(Response::new(404)));
        };
        let result = self.visit(&route).await;
        (Some(route), result)
    }

    async fn visit(&mut self, route: &Arc<Route>) -> Result<Response, Next> {
        let config = &route.config;
        if config.internal && !self.internal {
            return Ok(Response::new(404));
        }
        match self.execute(Some(route)).await {
            Step::Next => {}
            Step::Find => return Err(Next::Find),
            Step::Respond(response) => return Ok(*response),
        }
        if matches!(config.root, Some(Root::Computed(_))) {
            let context = self.context(route);
            let root = context.scope(&self.target).root();
            if !static_files::is_usable_root(&root) {
                info!("refused the document root {}", root.escape_ascii());
                return Ok(Response::new(404));
            }
        }
        let too_large = |limit| self.request.body.len() as u64 > limit;
        if config.max_body_size.is_some_and(too_large) {
            return Ok(Response::new(413));
        }
        if !self.limited && !route.zones.is_empty() {
            self.limited = true;
            if let Err(status) = self.limit(route).await {
                return Ok(Response::new(status));
            }
        }
        if let Some(response) = self.authorize(route).await {
            return Ok(response);
        }
        if let Some(response) = self.check_method(route) {
            return Ok(response);
        }
        if config.try_files.is_some() {
            let owner = route.clone();
            let find = move |visit: &mut Visit| {
                let files = owner.config.try_files.as_ref()?;
                Some(visit.try_files(&owner, files))
            };
            let Some(found) = self.blocking(find).await.flatten() else {
                return Ok(Response::new(503));
            };
            match found {
                Ok(found) => self.target = found,
                Err(Fallback::Status(status)) => return Ok(Response::new(status)),
                Err(Fallback::Named(name)) => return Err(Next::Named(name)),
                Err(Fallback::Uri(to)) => {
                    let applied = self.context(route).apply(&to, false, &self.target);
                    let Some(target) = applied else {
                        return Ok(Response::new(400));
                    };
                    self.target = target;
                    return Err(Next::Start);
                }
            }
        }
        if matches!(route.handler, Handler::Static(_))
            && !self.site.routes.plain
            && (self.target.trailing_slash || self.target.is_root())
            && let Some(index) = {
                let route = route.clone();
                let find = move |visit: &mut Visit| {
                    let context = visit.context(&route);
                    let root = context.scope(&visit.target).root();
                    static_files::find_index(&route.config, &root, &visit.target)
                };
                self.blocking(find).await.flatten()
            }
        {
            // "index.php" を、それを実行するルートに渡す
            self.target = index;
            return Err(Next::Start);
        }
        Ok(self.handle(route).await)
    }

    /// 頻度を超えていれば、返すステータス。
    async fn limit(&self, route: &Route) -> Result<(), u16> {
        let mut wait = Duration::ZERO;
        for (limit, zone) in route.config.limits.iter().zip(&route.zones) {
            let key = match &limit.key {
                Some(key) => key.eval(&self.context(route).scope(&self.target)),
                None => client_group(self.request.peer.ip).to_string().into_bytes(),
            };
            if key.is_empty() {
                continue;
            }
            match zone.admit(limit, &key, Instant::now()) {
                Some(delay) => wait = wait.max(delay),
                None => {
                    let (ip, zone) = (self.request.peer.ip, &limit.zone);
                    info!("request from {ip} exceeds the limit of zone \"{zone}\"");
                    return Err(limit.status);
                }
            }
        }
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        Ok(())
    }

    /// 断るときの応答。
    async fn authorize(&self, route: &Route) -> Option<Response> {
        let config = &route.config;
        let verdict = config.verdict(self.request.peer.ip);
        let allowed = verdict.unwrap_or(true);
        let Some((users, auth)) = route.users.as_ref().zip(config.auth.as_ref()) else {
            return (!allowed).then(|| Response::new(403));
        };
        if config.satisfy_any {
            // どの規則にも当たらないのは、許可されたことにならない
            if verdict == Some(true) {
                return None;
            }
        } else if !allowed {
            return Some(Response::new(403));
        }
        if users.accept(&self.request).await {
            return None;
        }
        let realm = auth.realm.replace(['"', '\\'], "");
        let challenge = format!("Basic realm=\"{realm}\", charset=\"UTF-8\"");
        Some(Response::new(401).with("WWW-Authenticate", challenge))
    }

    /// ハンドラーに渡さずに決まる応答。
    fn check_method(&self, route: &Route) -> Option<Response> {
        let (request, config) = (&self.request, &route.config);
        if request.is("PURGE") {
            return Some(self.purge(route));
        }
        let is_options = request.is("OPTIONS");
        let method_allowed = config.methods.is_empty()
            || config
                .methods
                .iter()
                .any(|m| request.method == m.as_bytes());
        if !method_allowed && config.methods_strict {
            return Some(Response::new(403));
        }
        if !method_allowed && !is_options {
            let allowed = config.methods.join(", ");
            let response = Response::typed(405, TEXT)
                .with_body(format!("405 Method Not Allowed\nAllowed: {allowed}"))
                .with("Allow", allowed);
            return Some(response);
        }
        // CORS preflight などは origin に判断させる
        if is_options && !matches!(route.handler, Handler::Origin { .. }) {
            let allowed = match config.methods.is_empty() {
                true => "GET, HEAD, OPTIONS".to_owned(),
                false => config.methods.join(", "),
            };
            return Some(Response::new(204).with("Allow", allowed));
        }
        None
    }

    /// Varnish などと同じ PURGE メソッド。
    fn purge(&self, route: &Route) -> Response {
        let request = &self.request;
        let ip = request.peer.ip;
        let allowed = |cache: &config::Cache| cache.purge_allow.iter().any(|n| n.contains(ip));
        if !route.config.cache.as_ref().is_some_and(allowed) {
            return Response::new(405).with("Allow", "GET, HEAD");
        }
        let soft = request.header("soft-purge").trim_ascii() == b"1";
        let tags = request.header("surrogate-key");
        let tags: Vec<_> = tags
            .split(|b| b.is_ascii_whitespace() || *b == b',')
            .filter(|tag| !tag.is_empty())
            .collect();
        let cache = &self.site.response_cache;
        let removed: usize = if tags.is_empty() {
            let host = request.header("host");
            let url = [&host[..], &vars::request_uri(request)].concat();
            cache.purge(&Purge {
                url: Some(String::from_utf8_lossy(&url).into_owned()),
                soft,
                ..Purge::default()
            })
        } else {
            let purge = |tag: &[u8]| {
                cache.purge(&Purge {
                    tag: Some(String::from_utf8_lossy(tag).into_owned()),
                    soft,
                    ..Purge::default()
                })
            };
            tags.into_iter().map(purge).sum()
        };
        info!("purged {removed} cached responses for {ip}");
        Response::typed(200, "application/json; charset=utf-8")
            .with_body(format!("{{\"purged\": {removed}}}\n"))
            .with("Cache-Control", "no-store")
    }

    async fn handle(&self, route: &Arc<Route>) -> Response {
        let (request, target, site) = (&*self.request, &self.target, self.site);
        let config = &route.config;
        match &route.handler {
            Handler::Static(listings) => {
                let (listings, encoding) = (listings.as_ref(), self.encoding);
                let context = self.context(route);
                let root = context.scope(target).root();
                static_files::serve(request, target, config, &root, listings, encoding, site).await
            }
            Handler::Origin { .. } => match &config.cache {
                // 切り替えた後の通信は保存できない
                Some(cache) if request.upgrade.is_none() => {
                    let context = self.context(route);
                    let scope = context.scope(target);
                    let mut key: Vec<_> = cache.key.iter().map(|k| k.eval(&scope)).collect();
                    if !site.routes.plain {
                        // 同じパスが、内部での転送によって別のルートに届くことがある
                        key.push(format!("{:?} {}", config.matcher, config.path).into_bytes());
                    }
                    let conditions = Conditions {
                        key,
                        bypass: cache.bypass.iter().any(|value| value.is_true(&scope)),
                    };
                    let fetch = || FromOrigin {
                        site: site.clone(),
                        route: route.clone(),
                        target: Arc::new(target.clone()),
                        original: request.target.clone(),
                    };
                    let (name, responses) = (&site.name, &site.response_cache);
                    let handling =
                        responses.handle(request, target, cache, &conditions, name, fetch);
                    handling.await
                }
                // 接続ごとに抱える領域を、中継しない接続の分まで大きくしない
                _ => Box::pin(forward(request, target, route, site)).await,
            },
            Handler::Local => local(request, target, config, site),
        }
    }
}

impl Route {
    fn intercepts(&self) -> bool {
        let Handler::Origin { origin, .. } = &self.handler else {
            return false;
        };
        match origin {
            Origin::Proxy(proxy) => proxy.intercepts_errors(),
            Origin::FastCgi(fastcgi) => fastcgi.intercepts_errors(),
        }
    }
}

/// キャッシュに渡す origin。裏での再検証のために、リクエストより長く生きられる。
#[derive(Clone)]
struct FromOrigin {
    site: Arc<Site>,
    route: Arc<Route>,
    target: Arc<Target>,
    /// 届いたリクエストの target
    original: Bytes,
}

impl Fetch for FromOrigin {
    fn fetch(&self, request: Request) -> BoxFuture<'static, Response> {
        let mut this = self.clone();
        // キャッシュは、キーに含めないクエリを取り除いて渡す
        if request.target != self.original
            && let Some(cache) = &self.route.config.cache
        {
            let target = Arc::make_mut(&mut this.target);
            target.query = effective_query(cache, &target.query);
        }
        Box::pin(async move { forward(&request, &this.target, &this.route, &this.site).await })
    }
}

async fn forward(request: &Request, target: &Target, route: &Route, site: &Site) -> Response {
    let Handler::Origin { origin, gate } = &route.handler else {
        unreachable!("only origin routes are forwarded");
    };
    let Some(permit) = gate.acquire(&request.peer).await else {
        return Response::new(503).with("Retry-After", "1");
    };
    let scope = Scope {
        root: static_files::root_of(&route.config, &site.server),
        replaced: static_files::replaced_by_root(&route.config).as_bytes(),
        ..Scope::new(request, target, &site.server)
    };
    let mut response = match origin {
        Origin::Proxy(proxy) => {
            let (response, ok) = proxy.serve(request, &scope).await;
            if let Some(ok) = ok {
                site.stats.upstream_finished(OriginKind::Proxy, ok);
            }
            response
        }
        Origin::FastCgi(fastcgi) => match fastcgi.serve(request, &scope).await {
            Outcome::Static => {
                // 応答キャッシュは圧縮前の応答を持つので、圧縮版の ETag を付けさせない
                let root = scope.root();
                static_files::serve(request, target, &route.config, &root, None, None, site).await
            }
            Outcome::Local(response) => response,
            Outcome::Origin { response, ok } => {
                site.stats.upstream_finished(OriginKind::FastCgi, ok);
                response
            }
        },
    };
    if route.config.cache.is_none() {
        // 応答キャッシュへの指示なので、外には見せない
        response.headers.remove("x-accel-expires");
    }
    // 受け取りの遅いクライアントが溜める量を、本人の枠の中に収める
    if !matches!(&response.body, Body::Bytes(body) if body.len() <= SMALL_BODY) {
        response.permit = Some(Box::new(permit));
    }
    response
}

fn local(request: &Request, target: &Target, config: &config::Route, site: &Site) -> Response {
    match &config.action {
        Action::Raw { status, body } => Response::new(*status).with_body(body.clone()),
        Action::Redirect { url, code } => {
            Response::new(*code).with("Location", redirect_location(url, request, target))
        }
        Action::Status => status(target, site),
        Action::StubStatus => stub_status(site),
        _ => unreachable!("built as another handler"),
    }
}

fn redirect_location(url: &str, request: &Request, target: &Target) -> Vec<u8> {
    let uri = if request.target.starts_with(b"/") {
        request.target.to_vec()
    } else {
        let mut uri = target.raw_path();
        if !target.query.is_empty() {
            uri.push(b'?');
            uri.extend_from_slice(&target.query);
        }
        uri
    };
    replace(url.as_bytes(), b"$request_uri", &uri)
}

pub fn replace(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = 0;
    for i in memmem::find_iter(text, from) {
        out.extend_from_slice(&text[rest..i]);
        out.extend_from_slice(to);
        rest = i + from.len();
    }
    out.extend_from_slice(&text[rest..]);
    out
}

/// nginx の stub_status と同じ書式。
fn stub_status(site: &Site) -> Response {
    let Some(control) = site.control.upgrade() else {
        return Response::new(503);
    };
    let total = &control.stats()["total"];
    let sum = |key: &str| -> u64 {
        let counts = total[key].as_object().into_iter().flatten();
        counts.filter_map(|(_, count)| count.as_u64()).sum()
    };
    let (active, accepted) = (sum("connections_active"), sum("connections_total"));
    let requests = sum("requests");
    let text = format!(
        "Active connections: {active} \nserver accepts handled requests\n \
         {accepted} {accepted} {requests} \nReading: 0 Writing: {active} Waiting: 0 \n"
    );
    Response::typed(200, "text/plain")
        .with_body(text)
        .with("Cache-Control", "no-store")
}

/// 統計。"?format=prometheus" で Prometheus 形式を返す。
fn status(target: &Target, site: &Site) -> Response {
    let Some(control) = site.control.upgrade() else {
        return Response::new(503);
    };
    let stats = control.stats();
    let prometheus = target
        .query
        .split(|&b| b == b'&')
        .any(|part| part == b"format=prometheus");
    let response = if prometheus {
        Response::typed(200, "text/plain; version=0.0.4; charset=utf-8")
            .with_body(admin::render_prometheus(&stats))
    } else {
        Response::typed(200, "application/json; charset=utf-8")
            .with_body(serde_json::to_vec_pretty(&stats).unwrap_or_default())
    };
    response.with("Cache-Control", "no-store")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target;
    use crate::vars::Pattern;

    fn routes(list: &[(&str, Matcher)]) -> Routes {
        let build = |(path, matcher): &(&str, Matcher)| {
            let (within, path) = path
                .split_once('>')
                .map_or((None, *path), |(w, p)| (Some(w), p));
            Arc::new(Route {
                config: config::Route {
                    path: path.trim_start_matches("^~").into(),
                    before_regex: path.starts_with("^~"),
                    within: within.map(str::to_owned),
                    matcher: matcher.clone(),
                    ..Default::default()
                },
                prefix: prefix(path.trim_start_matches("^~")),
                handler: Handler::Local,
                users: None,
                zones: Vec::new(),
            })
        };
        Routes::arrange(list.iter().map(build).collect(), None)
    }

    fn found(routes: &Routes, path: &str) -> String {
        let mut target = target::parse(&Bytes::copy_from_slice(path.as_bytes())).unwrap();
        match routes.find(&mut target) {
            Ok(Found::Route(route)) => route.config.path.clone(),
            Ok(Found::AddSlash) => "add slash".into(),
            _ => "nothing".into(),
        }
    }

    #[test]
    fn finds_the_longest_prefix() {
        let all = routes(&["/", "/a/b", "/a"].map(|path| (path, Matcher::Segments)));
        assert!(all.plain);
        for (target, expected) in [
            ("/a/b/c", "/a/b"),
            ("/a%2Fb", "/a/b"),
            ("/ab", "/"),
            ("/a/bc", "/a"),
            ("/x/../a/", "/a"),
        ] {
            assert_eq!(found(&all, target), expected);
        }
        assert_eq!(
            found(&routes(&[("/a/b", Matcher::Segments)]), "/a"),
            "nothing"
        );
    }

    #[test]
    fn follows_the_order_of_nginx() {
        let regex = |text: &str| Matcher::Regex(Pattern::new(text, false).unwrap());
        let all = routes(&[
            ("/", Matcher::Prefix),
            ("/images/", Matcher::Prefix),
            ("^~/static/", Matcher::Prefix),
            ("/app", Matcher::Prefix),
            ("/images/logo.png", Matcher::Exact),
            ("png", regex(r"\.png$")),
            ("any", regex("^/images/a")),
            ("/app>inner", regex(r"\.png$")),
            ("/static/>nested", regex(r"\.php$")),
            ("@named", Matcher::Named),
        ]);
        for (target, expected) in [
            ("/images/logo.png", "/images/logo.png"),
            ("/images/logo.png/", "/images/"),
            ("/images/a.png", "png"),
            ("/images/a.gif", "any"),
            ("/images/b.gif", "/images/"),
            ("/static/a.png", "/static/"),
            ("/static/a.php", "nested"),
            ("/apple", "/app"),
            ("/apple.png", "inner"),
            ("/a.php", "/"),
            ("/@named", "/"),
        ] {
            assert_eq!(found(&all, target), expected, "{target}");
        }
    }

    #[test]
    fn nested_routes_do_not_escape_their_parent() {
        let regex = |text: &str| Matcher::Regex(Pattern::new(text, false).unwrap());
        let all = routes(&[
            ("/", Matcher::Prefix),
            ("/app/", Matcher::Prefix),
            ("/app/>^~/app/data/", Matcher::Prefix),
            ("/app/>inner", regex(r"\.txt$")),
            ("sql", regex(r"\.sql$")),
            ("/t/", Matcher::Prefix),
            ("/t/>/t/abcd", Matcher::Prefix),
            ("/t/>/t/abc=", Matcher::Exact),
            ("/t/abc", Matcher::Prefix),
        ]);
        for (target, expected) in [
            // 内側の "^~" は、外側の正規表現を止めない
            ("/app/data/x.sql", "sql"),
            ("/app/data/x.txt", "/app/data/"),
            ("/app/x.txt", "inner"),
            // 先に、外側の階層で最も長いものを選ぶ
            ("/t/abcd", "/t/abc"),
            ("/t/abc=", "/t/abc"),
            ("/t/x", "/t/"),
        ] {
            assert_eq!(found(&all, target), expected, "{target}");
        }
    }

    #[test]
    fn replaces_all() {
        assert_eq!(replace(b"a$xb$x", b"$x", b"$x1"), b"a$x1b$x1");
    }
}
