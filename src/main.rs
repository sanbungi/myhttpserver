mod admin;
mod auth;
mod autoindex;
mod balancer;
mod cli;
mod compress;
mod config;
mod config_loader;
mod control;
mod cores;
mod fastcgi;
mod fastcgi_handler;
mod file_cache;
mod gate;
mod http;
mod http1;
mod http2;
mod http3;
mod limits;
mod logging;
mod multiplex;
mod names;
mod net;
mod nginx;
mod nginx_import;
mod pipeline;
mod proxy;
mod qpack;
mod request;
mod response_cache;
mod router;
mod rules;
mod sealed;
mod server;
mod site;
mod ssrf;
mod static_files;
mod stats;
mod target;
mod tls;
mod transport;
mod upstream;
mod vars;

fn main() -> std::process::ExitCode {
    cli::main(std::env::args_os())
}
