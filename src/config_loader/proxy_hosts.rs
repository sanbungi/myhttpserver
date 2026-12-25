//! Nginx Proxy Manager のような、ホストごとの簡易定義。`Server` に展開する。

use super::*;
use crate::config::{Condition, Rule, Test};
use crate::vars::Var;

const ONE_YEAR: u64 = 365 * 86400;
/// 画像やスクリプトを、鮮度の指定が無くても保存しておく時間
const ASSET_TTL: Duration = Duration::from_secs(30 * 60);
const ASSETS: &str = r"\.(css|js|mjs|jpe?g|png|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot)$";
/// クエリに現れる、よくある攻撃の形
const EXPLOITS: &str = concat!(
    r"union.*select.*(\(|%28)|concat.*(\(|%28)|(<|%3c).*script.*(>|%3e)",
    r"|GLOBALS(=|\[|%5b)|_REQUEST(=|\[|%5b)|proc/self/environ|mosConfig_[a-z_]+=",
    r"|base64_(en|de)code(\(|%28)|=(\.\./|\.\.%2f)+|[a-z0-9_]=https?(:|%3a)//.*\.(php|txt)\?*$",
);

const TLS_FIELDS: Kind = Kind::Block(
    &[
        ("cert", Kind::Scalar(name)),
        ("key", Kind::Scalar(name)),
        ("min_version", Kind::Scalar(tls_version)),
    ],
    |out, path, errors| require(out, &["cert", "key"], path, errors),
);

const LOCATION: Kind = Kind::Labelled(
    &[
        ("forward", Kind::List(forward)),
        ("balance", Kind::Scalar(balance)),
        ("websocket", Kind::Scalar(boolean)),
        ("headers", HEADERS),
        ("access_list", Kind::Scalar(name)),
    ],
    |out, path, errors| require(out, &["forward"], path, errors),
);

const PROXY_HOST: Kind = Kind::Labelled(
    &[
        ("domains", Kind::List(server_name)),
        ("forward", Kind::List(forward)),
        ("balance", Kind::Scalar(balance)),
        ("port", Kind::Scalar(port)),
        ("https_port", Kind::Scalar(port)),
        ("tls", TLS_FIELDS),
        ("force_https", Kind::Scalar(boolean)),
        ("hsts", Kind::Scalar(boolean)),
        ("hsts_subdomains", Kind::Scalar(boolean)),
        ("http2", Kind::Scalar(boolean)),
        ("http3", Kind::Scalar(boolean)),
        ("websocket", Kind::Scalar(boolean)),
        ("block_exploits", Kind::Scalar(boolean)),
        ("cache_assets", Kind::Scalar(boolean)),
        ("access_list", Kind::Scalar(name)),
        ("max_body_size", Kind::Scalar(positive_size)),
        ("timeout", Kind::Scalar(timeout)),
        ("headers", HEADERS),
        ("backend_headers", HEADERS),
        ("backend_tls", UPSTREAM_TLS),
        ("location", LOCATION),
    ],
    |out, path, errors| {
        require(out, &["domains", "forward"], path, errors);
        needs_tls(out, path, errors);
    },
);

const REDIRECT_HOST: Kind = Kind::Labelled(
    &[
        ("domains", Kind::List(server_name)),
        ("to", Kind::Scalar(upstream)),
        ("code", Kind::Scalar(redirect_code)),
        ("preserve_path", Kind::Scalar(boolean)),
        ("port", Kind::Scalar(port)),
        ("https_port", Kind::Scalar(port)),
        ("tls", TLS_FIELDS),
        ("force_https", Kind::Scalar(boolean)),
        ("hsts", Kind::Scalar(boolean)),
        ("hsts_subdomains", Kind::Scalar(boolean)),
        ("http2", Kind::Scalar(boolean)),
        ("http3", Kind::Scalar(boolean)),
    ],
    |out, path, errors| {
        require(out, &["domains", "to"], path, errors);
        needs_tls(out, path, errors);
    },
);

const ACCESS_LIST: Kind = Kind::Labelled(
    &[
        ("allow", Kind::List(cidr)),
        ("users_file", Kind::Scalar(name)),
        ("realm", Kind::Scalar(header_value)),
        ("satisfy", Kind::Scalar(satisfy)),
    ],
    |out, path, errors| {
        if out.strings("allow").is_empty() && out.get("users_file").is_none() {
            report(errors, path, "needs \"allow\" or \"users_file\"");
        }
    },
);

pub const BLOCKS: [(&str, Kind); 3] = [
    ("proxy_host", PROXY_HOST),
    ("redirect_host", REDIRECT_HOST),
    ("access_list", ACCESS_LIST),
];

/// 書いたのに効かない設定を知らせる。
fn needs_tls(out: &Value, path: &[String], errors: &mut Vec<String>) {
    if out.get("tls").is_some() {
        return;
    }
    for key in [
        "force_https",
        "hsts",
        "hsts_subdomains",
        "http2",
        "http3",
        "https_port",
    ] {
        if out.get(key).is_some() {
            report(
                errors,
                &child(path, key),
                "has no effect without a tls block",
            );
        }
    }
}

fn is_pool_name(text: &str) -> bool {
    is_hostname(text) && !text.contains(':')
}

/// upstream の URL か、`upstream` ブロックの名前。
fn forward(value: &Value) -> Result<Value, String> {
    let wanted = "an http(s) URL or the name of an upstream block";
    shaped(value, wanted, |text| {
        is_upstream(text) || is_pool_name(text)
    })
}

fn list<'a>(all: &'a [(String, Value)], key: &str) -> &'a [(String, Value)] {
    let found = all.iter().find(|(k, _)| k == key);
    found.map(|(_, v)| v.entries()).unwrap_or_default()
}

/// ほかのブロックへの参照を確かめる。ホストの定義があれば true。
pub fn check(all: &[(String, Value)], errors: &mut Vec<String>) -> bool {
    let pools = list(all, "upstream");
    let access_lists = list(all, "access_list");
    for (label, host) in list(all, "proxy_host") {
        let place = [format!("proxy_host \"{}\"", short(label))];
        let locations = host.get("location").map(Value::entries).unwrap_or_default();
        let mut parts = vec![(place.to_vec(), host)];
        for (path, location) in locations {
            let place = child(&place, format!("location \"{}\"", short(path)));
            if !path.starts_with('/') {
                report(errors, &place, "must start with \"/\"");
            }
            parts.push((place, location));
        }
        for (place, part) in parts {
            check_forward(part, pools, &place, errors);
            if let Some(name) = part.text("access_list")
                && !access_lists.iter().any(|(known, _)| *known == name)
            {
                let message = format!("no access_list is named \"{}\"", short(&name));
                report(errors, &child(&place, "access_list"), &message);
            }
        }
    }
    !list(all, "proxy_host").is_empty() || !list(all, "redirect_host").is_empty()
}

fn check_forward(
    part: &Value,
    pools: &[(String, Value)],
    place: &[String],
    errors: &mut Vec<String>,
) {
    let targets = part.strings("forward");
    let place = child(place, "forward");
    let schemes: HashSet<_> = targets
        .iter()
        .map(|t| t.split_once("://").map(|p| p.0))
        .collect();
    for target in &targets {
        if target.contains("://") {
            if targets.len() > 1 && split_url(target).2.len() > 1 {
                let message = "a URL with a path cannot be combined with other targets";
                report(errors, &place, message);
            }
        } else if !pools
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(target))
        {
            let message = format!("no upstream is named \"{}\"", short(target));
            report(errors, &place, &message);
        } else if targets.len() > 1 {
            report(errors, &place, "an upstream name must be the only target");
        }
    }
    if targets.len() > 1 && schemes.len() > 1 {
        report(errors, &place, "http and https targets cannot be mixed");
    }
}

/// (https か, "host:port", パス)。
fn split_url(url: &str) -> (bool, String, &str) {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let https = scheme.eq_ignore_ascii_case("https");
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let has_port = authority
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.is_empty() && !port.contains(']'));
    let authority = authority.trim_end_matches(':');
    let address = match has_port {
        true => authority.to_owned(),
        false => format!("{authority}:{}", if https { 443 } else { 80 }),
    };
    (https, address, path)
}

pub fn build(data: &Value, config: &mut Config) {
    let entries = data.entries();
    let access_lists = list(entries, "access_list");
    for (label, host) in list(entries, "proxy_host") {
        let routes = proxy_routes(label, host, access_lists, &mut config.pools);
        let mut rules = Vec::new();
        if host.flag("block_exploits", false) {
            rules.push(Rule::If(
                Condition {
                    value: Template::var(Var::Args),
                    test: Test::Matches(Pattern::new(EXPLOITS, true).expect("a valid pattern")),
                    negate: false,
                },
                vec![answer(403, None)],
            ));
        }
        push_servers(label, host, routes, rules, config);
    }
    for (label, host) in list(entries, "redirect_host") {
        let mut to = host.text("to").unwrap_or_default();
        if host.flag("preserve_path", true) {
            to = to.trim_end_matches('/').to_owned();
            to.push_str("$request_uri");
        }
        let rule = answer(host.number("code", 301), Some(&to));
        push_servers(label, host, Vec::new(), vec![rule], config);
    }
}

fn answer(status: u16, text: Option<&str>) -> Rule {
    Rule::Return {
        status,
        text: text.map(Template::lenient),
        content_type: None,
    }
}

/// HTTP と HTTPS の待ち受けに分ける。
fn push_servers(
    label: &str,
    host: &Value,
    routes: Vec<Route>,
    rules: Vec<Rule>,
    config: &mut Config,
) {
    let domains = host.strings("domains");
    let plain = Server {
        name: label.to_owned(),
        host: domains.first().cloned().unwrap_or_default(),
        port: host.number("port", 80),
        names: domains
            .iter()
            .filter_map(|d| host_pattern(d).ok())
            .collect(),
        headers: build_headers(host.get("headers")),
        rules,
        routes,
        ..Server::default()
    };
    let Some(tls) = host.get("tls") else {
        config.servers.push(plain);
        return;
    };
    let https_port = host.number("https_port", 443);
    let mut secure = Server {
        port: https_port,
        http2: host.flag("http2", true),
        tls: Some(Tls {
            cert: tls.text("cert").unwrap_or_default(),
            key: tls.text("key").unwrap_or_default(),
            reject: false,
            tls13_only: tls.text("min_version").is_some_and(|m| m.ends_with("1.3")),
        }),
        http3: host.flag("http3", false).then_some(Http3 {
            port: https_port,
            advertise: true,
            alt_svc_max_age: 86400,
        }),
        ..plain.clone()
    };
    if host.flag("hsts", false) || host.flag("hsts_subdomains", false) {
        let more = match host.flag("hsts_subdomains", false) {
            true => "; includeSubDomains",
            false => "",
        };
        let value = format!("max-age={ONE_YEAR}{more}");
        let header = ("Strict-Transport-Security".into(), value.into());
        secure.headers.set.push(header);
    }
    let mut plain = Server {
        name: format!("{label}:http"),
        ..plain
    };
    if host.flag("force_https", true) {
        let port = match https_port {
            443 => String::new(),
            port => format!(":{port}"),
        };
        // $host はポートを含むので、名前だけの変数から組み立てる
        let url = Template::parse(&format!("https://$name{port}$request_uri"), |name| {
            Ok::<_, std::convert::Infallible>(match name {
                "name" => Some(Var::Host),
                _ => Var::builtin(name),
            })
        });
        let Ok(url) = url;
        plain.rules = vec![Rule::Return {
            status: 308,
            text: Some(url),
            content_type: None,
        }];
        plain.routes = Vec::new();
    }
    config.servers.extend([secure, plain]);
}

fn proxy_routes(
    label: &str,
    host: &Value,
    access_lists: &[(String, Value)],
    pools: &mut Vec<Pool>,
) -> Vec<Route> {
    let locations = host.get("location").map(Value::entries).unwrap_or_default();
    let mut routes = Vec::new();
    for (path, part) in [("/", host)]
        .into_iter()
        .chain(locations.iter().map(|(path, part)| (&path[..], part)))
    {
        let route = proxy_route(label, path, part, host, access_lists, pools);
        if path == "/" && host.flag("cache_assets", false) {
            routes.push(Route {
                path: ASSETS.to_owned(),
                // ほかの location の下のものは、そちらに任せる
                within: Some("/".into()),
                matcher: Matcher::Regex(Pattern::new(ASSETS, true).expect("a valid pattern")),
                cache: Some(Cache {
                    default_ttl: ASSET_TTL,
                    // 利用者ごとのページを ".css" で終わる URL で呼び出して、
                    // 保存させる攻撃がある。origin に Cookie を渡さなければ成り立たない
                    strip_cookies: true,
                    ..Cache::default()
                }),
                ..route.clone()
            });
        }
        routes.push(route);
    }
    routes
}

fn proxy_route(
    label: &str,
    path: &str,
    part: &Value,
    host: &Value,
    access_lists: &[(String, Value)],
    pools: &mut Vec<Pool>,
) -> Route {
    let targets = part.strings("forward");
    let (upstream, has_path) = match &targets[..] {
        [url] if url.contains("://") => (url.clone(), split_url(url).2.len() > 1),
        [name] => (format!("http://{name}"), false),
        _ => {
            let name = format!("{label}{path}").replace(|c: char| !c.is_ascii_alphanumeric(), "-");
            // "!" はホスト名に使えないので、実在のホストと取り違えない
            let mut name = format!("{}!", name.trim_matches('-').to_ascii_lowercase());
            // "a" の "/b" と "a-b"
            while pools.iter().any(|p| p.name.eq_ignore_ascii_case(&name)) {
                name.push('!');
            }
            let https = targets.first().is_some_and(|t| split_url(t).0);
            let servers = targets.iter().map(|t| Value::Str(split_url(t).1)).collect();
            let mut fields = vec![("servers".to_owned(), Value::List(servers))];
            fields.extend(
                part.text("balance")
                    .map(|b| ("balance".to_owned(), Value::Str(b))),
            );
            pools.push(build_pool(&name, &Value::Map(fields, false)));
            let scheme = if https { "https" } else { "http" };
            (format!("{scheme}://{name}"), false)
        }
    };
    let empty = Value::Null;
    let mut set_headers: Vec<(String, Template)> = [
        ("Host", "$host"),
        ("X-Real-IP", "$remote_addr"),
        ("X-Forwarded-For", "$proxy_add_x_forwarded_for"),
        ("X-Forwarded-Proto", "$scheme"),
        ("X-Forwarded-Host", "$host"),
    ]
    .map(|(name, value)| (name.to_owned(), Template::lenient(value)))
    .into();
    let (more, remove_headers) = header_edits(host.get("backend_headers"));
    for (name, value) in more {
        set_headers.retain(|(known, _)| !known.eq_ignore_ascii_case(&name));
        set_headers.push((name, Template::lenient(&value)));
    }
    let tls = host.get("backend_tls").unwrap_or(&empty);
    let mut route = Route {
        path: normalize_route_path(path),
        action: Action::Proxy(Box::new(Backend {
            upstream,
            path: if has_path {
                PathMapping::Strip
            } else {
                PathMapping::Keep
            },
            timeout: host.duration("timeout", Duration::from_secs(60)),
            set_headers,
            remove_headers,
            websocket: part.flag("websocket", host.flag("websocket", true)),
            tls: UpstreamTls {
                verify: tls.flag("verify", true),
                name: tls.text("name"),
                ca: tls.text("ca"),
            },
            ..Backend::default()
        })),
        max_body_size: host
            .get("max_body_size")
            .map(|_| host.number("max_body_size", 0)),
        ..Route::default()
    };
    if path != "/" {
        route.headers = build_headers(part.get("headers"));
    }
    let list_name = part
        .text("access_list")
        .or_else(|| host.text("access_list"));
    let access_list = list_name.and_then(|name| access_lists.iter().find(|(n, _)| *n == name));
    if let Some((name, list)) = access_list {
        let allowed = list.strings("allow");
        if !allowed.is_empty() {
            route.access = allow_only(allowed.iter().filter_map(|n| Network::parse(n)));
        }
        route.auth = list.text("users_file").map(|users_file| Auth {
            realm: list.text("realm").unwrap_or_else(|| name.clone()),
            users_file,
        });
        route.satisfy_any = list.text("satisfy").as_deref() == Some("any");
    }
    route
}
