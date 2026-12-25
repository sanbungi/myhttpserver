//! `nginx` という名前で起動されたときのコマンドライン。
//!
//! 起動スクリプトや Docker イメージの `nginx` を、そのまま置き換えられるようにする。

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::{Config, Logging};
use crate::config_loader::{ConfigError, check_files, file_warnings};
use crate::logging::one_line;
use crate::nginx::{self, Directive};
use crate::nginx_import;
use crate::server::{self, Dump, ServeOptions};

const PREFIX: &str = "/etc/nginx";
const PID_FILE: &str = "/run/nginx.pid";
const ACCESS_LOG: &str = "/var/log/nginx/access.log";
const ERROR_LOG: &str = "/var/log/nginx/error.log";
/// 設定の書き方が対応する nginx の版。起動スクリプトが番号を見ることがある
const VERSION: &str = "1.28.0";
/// 切り離した子が、待ち受けを始めたことを親に知らせる記述子
const READY_FD: &str = "MYHTTPSERVER_READY_FD";
/// このモジュールが扱うので、「効果がない」と知らせない命令
const HANDLED: [&str; 4] = ["access_log", "daemon", "error_log", "pid"];

const USAGE: &str =
    "Usage: nginx [-?hvVtTq] [-s signal] [-p prefix] [-e filename] [-c filename] [-g directives]

Options:
  -?,-h         : this help
  -v            : show version and exit
  -V            : show version and configure options then exit
  -t            : test configuration and exit
  -T            : test configuration, dump it and exit
  -q            : suppress non-error messages during configuration testing
  -s signal     : send signal to a master process: stop, quit, reopen, reload
  -p prefix     : set prefix path (default: /etc/nginx)
  -e filename   : set error log file (default: /var/log/nginx/error.log)
  -c filename   : set configuration file (default: /etc/nginx/nginx.conf)
  -g directives : set global directives out of configuration file";

/// 起動されたときの名前が nginx か。
pub fn is_nginx(args: &[OsString]) -> bool {
    let name = args.first().and_then(|a| Path::new(a).file_name());
    name.is_some_and(|name| name == "nginx")
}

#[derive(Default, Debug, PartialEq)]
struct Options {
    help: bool,
    version: bool,
    build: bool,
    test: bool,
    dump: bool,
    quiet: bool,
    signal: Option<String>,
    prefix: Option<String>,
    error_log: Option<String>,
    config: Option<String>,
    directives: String,
}

/// nginx と同じく、`-tc file` のようにまとめても、`-cfile` のように続けても書ける。
fn parse(args: &[OsString]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = args.iter().skip(1);
    while let Some(arg) = args.next() {
        let arg = arg.to_string_lossy();
        let Some(letters) = arg.strip_prefix('-') else {
            return Err(format!("invalid option: \"{arg}\""));
        };
        for (at, letter) in letters.char_indices() {
            let mut value = || {
                let rest = &letters[at + letter.len_utf8()..];
                let value = match rest {
                    "" => args.next().map(|a| a.to_string_lossy().into_owned()),
                    rest => Some(rest.to_owned()),
                };
                value.ok_or_else(|| format!("option \"-{letter}\" requires a parameter"))
            };
            match letter {
                '?' | 'h' => options.help = true,
                'v' => options.version = true,
                'V' => (options.version, options.build) = (true, true),
                't' => options.test = true,
                'T' => (options.test, options.dump) = (true, true),
                'q' => options.quiet = true,
                's' => options.signal = Some(value()?),
                'p' => options.prefix = Some(value()?),
                'e' => options.error_log = Some(value()?),
                'c' => options.config = Some(value()?),
                'g' => options.directives = value()?,
                _ => return Err(format!("invalid option: \"{letter}\"")),
            }
            if "specg".contains(letter) {
                break;
            }
        }
    }
    if let Some(signal) = &options.signal
        && signal_number(signal).is_none()
    {
        return Err(format!("invalid option: \"-s {signal}\""));
    }
    Ok(options)
}

fn signal_number(name: &str) -> Option<i32> {
    Some(match name {
        "stop" => libc::SIGTERM,
        "quit" => libc::SIGQUIT,
        "reopen" => libc::SIGUSR1,
        "reload" => libc::SIGHUP,
        _ => return None,
    })
}

/// 設定のうち、プロセスの動かし方を決めるもの。
#[derive(Debug, PartialEq)]
struct Process {
    daemon: bool,
    pid: PathBuf,
    logging: Logging,
    notes: Vec<String>,
}

/// 設定ファイルの場所と、`-p` `-e` `-g`。
struct Source {
    path: PathBuf,
    prefix: PathBuf,
    error_log: Option<String>,
    directives: String,
}

impl Source {
    fn new(options: &Options) -> Self {
        let prefix = PathBuf::from(options.prefix.as_deref().unwrap_or(PREFIX));
        let path = match &options.config {
            Some(path) => prefix.join(path),
            None => Path::new(PREFIX).join("nginx.conf"),
        };
        Self {
            path,
            prefix,
            error_log: options.error_log.clone(),
            directives: options.directives.clone(),
        }
    }

    fn load(&self) -> Result<(Config, Process), Vec<String>> {
        let directives = nginx::read_with(&self.path, &self.directives)?.directives;
        let process = self.process(&directives);
        let mut config = nginx_import::load_directives(&self.path, &directives, &HANDLED)?;
        config.global.logging = process.logging.clone();
        config.notes.extend(process.notes.iter().cloned());
        Ok((config, process))
    }

    fn process(&self, directives: &[Directive]) -> Process {
        let top = |name: &str| directives.iter().find(|d| d.name == name);
        let mut notes = Vec::new();
        let mut file = |d: Option<&Directive>, default: &str| {
            let target = d.map_or(default, |d| d.arg(0));
            match target {
                "off" => "/dev/null".into(),
                "stderr" => "/dev/stderr".into(),
                _ if target.starts_with("syslog:") || target.contains('$') => {
                    if let Some(d) = d {
                        let message = format!("cannot log to \"{target}\"; using {default}");
                        notes.push(d.error(message));
                    }
                    default.to_owned()
                }
                _ => self.prefix.join(target).to_string_lossy().into_owned(),
            }
        };
        let default = self.error_log.as_deref().unwrap_or(ERROR_LOG);
        let error = file(top("error_log"), default);

        // アクセスログは全体で 1 つ。http の段のものを優先する
        let http = top("http").and_then(|d| d.block.as_deref());
        let http = http.unwrap_or(directives);
        let mut found = Vec::new();
        access_logs(http, &mut found);
        let chosen = http.iter().find(|d| d.name == "access_log");
        let chosen = chosen.or_else(|| found.iter().copied().find(|d| d.arg(0) != "off"));
        let access = file(chosen, ACCESS_LOG);
        let mut others: Vec<&str> = found.iter().map(|d| d.arg(0)).collect();
        others.retain(|&other| chosen.is_none_or(|d| d.arg(0) != other));
        others.sort_unstable();
        others.dedup();
        if !others.is_empty() {
            notes.push(format!(
                "all requests are logged to {access}; access_log is not used for: {}",
                others.join(", ")
            ));
        }

        Process {
            daemon: top("daemon").is_none_or(|d| d.arg(0) != "off"),
            pid: self.prefix.join(top("pid").map_or(PID_FILE, |d| d.arg(0))),
            logging: Logging {
                level: match top("error_log").map_or("", |d| d.arg(1)) {
                    "debug" => "debug",
                    "info" | "notice" => "info",
                    _ => "warning",
                }
                .into(),
                log_dir: "/".into(),
                error_log_file: Some(error),
                access_log_file: Some(access),
                // 世代を送るのは logrotate の仕事
                backup_count: 0,
                ..Logging::default()
            },
            notes,
        }
    }
}

fn access_logs<'a>(directives: &'a [Directive], found: &mut Vec<&'a Directive>) {
    for d in directives {
        if d.name == "access_log" {
            found.push(d);
        }
        access_logs(d.block.as_deref().unwrap_or_default(), found);
    }
}

pub fn main(args: &[OsString]) -> u8 {
    let options = match parse(args) {
        Ok(options) => options,
        Err(message) => {
            say(&format!("nginx: {message}"));
            return 1;
        }
    };
    if options.help || options.version {
        let own = env!("CARGO_PKG_VERSION");
        say(&format!(
            "nginx version: nginx/{VERSION} (myhttpserver/{own})"
        ));
        if options.build {
            say("configure arguments: --prefix=/etc/nginx --conf-path=/etc/nginx/nginx.conf");
        }
        if options.help {
            say(USAGE);
        }
        return 0;
    }

    let source = Source::new(&options);
    let loaded = source.load().and_then(|(config, process)| {
        let errors = check_files(&config);
        match errors.is_empty() {
            true => Ok((config, process)),
            false => Err(errors),
        }
    });
    let shown = source.path.display().to_string();
    let (config, process) = match loaded {
        Ok(loaded) => loaded,
        Err(errors) => {
            for error in errors {
                say(&format!("nginx: [emerg] {}", one_line(&error)));
            }
            if options.test {
                say(&format!("nginx: configuration file {shown} test failed"));
            }
            return 1;
        }
    };
    if options.test {
        if !options.quiet {
            for warning in file_warnings(&config) {
                say(&format!("nginx: [warn] {}", one_line(&warning)));
            }
            say(&format!(
                "nginx: the configuration file {shown} syntax is ok"
            ));
            say(&format!(
                "nginx: configuration file {shown} test is successful"
            ));
        }
        return if options.dump { dump(&source) } else { 0 };
    }
    if let Some(number) = options.signal.as_deref().and_then(signal_number) {
        return match send(&process.pid, number) {
            Ok(()) => 0,
            Err(message) => {
                say(&format!("nginx: [error] {message}"));
                1
            }
        };
    }
    let ready = ready_pipe();
    if process.daemon && ready.is_none() {
        return detach(args).unwrap_or_else(|e| {
            say(&format!("nginx: [emerg] cannot start in background: {e}"));
            1
        });
    }
    serve(source, process.pid, ready)
}

fn say(text: &str) {
    let _ = writeln!(io::stderr().lock(), "{text}");
}

fn dump(source: &Source) -> u8 {
    let Ok(read) = nginx::read_with(&source.path, &source.directives) else {
        return 1;
    };
    let mut out = io::stdout().lock();
    for (path, text) in read.files {
        let end = if text.ends_with('\n') { "" } else { "\n" };
        let path = path.display();
        if write!(out, "# configuration file {path}:\n{text}{end}\n").is_err() {
            return 1;
        }
    }
    0
}

fn send(file: &Path, signal: i32) -> Result<(), String> {
    let shown = file.display();
    let text = fs::read_to_string(file).map_err(|e| format!("open() \"{shown}\" failed: {e}"))?;
    let pid = text.trim().parse().ok().filter(|&pid: &i32| pid > 0);
    let pid =
        pid.ok_or_else(|| format!("invalid PID number \"{}\" in \"{shown}\"", text.trim()))?;
    // SAFETY: メモリに触れない
    match unsafe { libc::kill(pid, signal) } {
        0 => Ok(()),
        _ => Err(format!(
            "kill({pid}, {signal}) failed: {}",
            io::Error::last_os_error()
        )),
    }
}

// --- 起動 -------------------------------------------------------------------

/// 自分をもう 1 つ起動し、待ち受けを始めるまで待つ。
fn detach(args: &[OsString]) -> io::Result<u8> {
    let (mut reader, writer) = io::pipe()?;
    let fd = writer.as_raw_fd();
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg0(&args[0])
        .args(&args[1..])
        .env(READY_FD, fd.to_string())
        .stdin(Stdio::null());
    // SAFETY: fork の後に呼んでよいシステムコールだけを使う
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 || libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    drop(writer);
    if reader.read(&mut [0])? == 1 {
        return Ok(0);
    }
    let status = child.wait()?;
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1)
        .max(1))
}

/// detach から起動されていれば、知らせる先。
fn ready_pipe() -> Option<File> {
    let fd: i32 = std::env::var(READY_FD).ok()?.parse().ok()?;
    // SAFETY: fcntl は記述子が開いているかを確かめるだけ
    if fd <= 2 || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return None;
    }
    // SAFETY: detach がこのために渡した記述子で、ほかに持ち主はいない
    Some(unsafe { OwnedFd::from_raw_fd(fd) }.into())
}

fn serve(source: Source, pid: PathBuf, ready: Option<File>) -> u8 {
    let path = source.path.clone();
    let written = pid.clone();
    let load = move || source.load().map(|(config, _)| config).map_err(ConfigError);
    let started = move || {
        if let Err(e) = fs::write(&written, format!("{}\n", std::process::id())) {
            log::warn!("cannot write the pid file {}: {e}", written.display());
        }
        if let Some(mut parent) = ready {
            leave_terminal();
            let _ = parent.write_all(b"\n");
        }
    };
    let code = server::run(ServeOptions {
        load: Box::new(load),
        source: path,
        host: "0.0.0.0".into(),
        dump: Dump::None,
        debug_ip_table: false,
        admin_optional: true,
        started: Some(Box::new(started)),
    });
    let own = std::process::id().to_string();
    if fs::read_to_string(&pid).is_ok_and(|text| text.trim() == own) {
        let _ = fs::remove_file(&pid);
    }
    code
}

/// 起動した側が、出力の閉じるのを待ち続けないようにする。ログは別に開いてある。
fn leave_terminal() {
    if let Ok(null) = File::options().read(true).write(true).open("/dev/null") {
        for fd in 0..=2 {
            // SAFETY: 標準入出力を置き換えるだけで、閉じた状態にはならない
            unsafe { libc::dup2(null.as_raw_fd(), fd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(args: &[&str]) -> Vec<OsString> {
        let all = std::iter::once(&"/usr/sbin/nginx").chain(args);
        all.map(OsString::from).collect()
    }

    #[test]
    fn options_like_nginx() {
        assert!(is_nginx(&args(&[])));
        assert!(!is_nginx(&[OsString::from("/bin/myhttpserver")]));
        let parsed = parse(&args(&["-g", "daemon off;"])).unwrap();
        assert_eq!(parsed.directives, "daemon off;");
        let parsed = parse(&args(&["-qtc", "/a.conf", "-p/b"])).unwrap();
        assert!(parsed.quiet && parsed.test && !parsed.dump);
        assert_eq!(parsed.config.as_deref(), Some("/a.conf"));
        assert_eq!(parsed.prefix.as_deref(), Some("/b"));
        for bad in [&["-x"][..], &["-c"], &["-s", "bogus"], &["start"]] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    fn process(text: &str, globals: &str) -> Process {
        let options = Options {
            config: Some("/none/nginx.conf".into()),
            ..Options::default()
        };
        let mut directives = nginx::parse(globals, "-g").unwrap();
        directives.extend(nginx::parse(text, "x.conf").unwrap());
        Source::new(&options).process(&directives)
    }

    #[test]
    fn process_settings() {
        let found = process("events {} http {}", "");
        assert!(found.daemon);
        assert_eq!(found.pid, Path::new(PID_FILE));
        assert_eq!(
            found.logging.access_log_file.as_deref(),
            Some("/var/log/nginx/access.log")
        );

        let found = process(
            "pid /tmp/x.pid; error_log stderr notice;
             http { access_log off; server { access_log logs/a.log; } }",
            "daemon off;",
        );
        assert!(!found.daemon);
        assert_eq!(found.pid, Path::new("/tmp/x.pid"));
        let logging = &found.logging;
        assert_eq!(logging.error_log_file.as_deref(), Some("/dev/stderr"));
        assert_eq!(logging.access_log_file.as_deref(), Some("/dev/null"));
        assert_eq!(logging.level, "info");
        assert!(found.notes[0].contains("logs/a.log"), "{:?}", found.notes);

        let found = process("http { server { access_log syslog:server=x; } }", "");
        assert_eq!(found.logging.access_log_file.as_deref(), Some(ACCESS_LOG));
        assert!(found.notes[0].starts_with("x.conf:1: cannot log to"));
    }
}
