//! nginx の rewrite モジュールに相当する命令の実行。

use log::{debug, error};

use crate::config::{Condition, Fallback, Flag, Rule, Test, TryFiles, Types};
use crate::http::{Request, Response};
use crate::site::Site;
use crate::static_files::content_type;
use crate::target::Target;
use crate::vars::{DocumentRoot, Scope, Template, TooComplex};

/// 命令を実行した後にすること。
pub enum Step {
    /// 今のルートのまま続ける
    Next,
    /// ルートを選び直す
    Find,
    Respond(Box<Response>),
}

/// 1 つのリクエストについての、命令の実行に要るもの。
pub struct Context<'a> {
    pub request: &'a Request,
    pub site: &'a Site,
    pub root: DocumentRoot<'a>,
    /// root に置き換わる、パスの先頭の部分
    pub replaced: &'a [u8],
    pub types: Option<&'a Types>,
}

/// ディスクを調べる命令があるか。
pub fn reads_disk(rules: &[Rule]) -> bool {
    rules.iter().any(|rule| match rule {
        Rule::If(condition, inner) => {
            matches!(
                condition.test,
                Test::IsFile | Test::IsDirectory | Test::Exists
            ) || reads_disk(inner)
        }
        _ => false,
    })
}

enum Flow {
    Continue,
    Stop(Step),
}

impl Context<'_> {
    pub fn scope<'a>(&'a self, target: &'a Target) -> Scope<'a> {
        Scope {
            root: self.root,
            replaced: self.replaced,
            ..Scope::new(self.request, target, &self.site.server)
        }
    }

    pub fn run(&self, rules: &[Rule], target: &mut Target) -> Step {
        let mut changed = false;
        match self.run_all(rules, target, &mut changed) {
            Ok(Flow::Continue) if changed => Step::Find,
            Ok(Flow::Continue) => Step::Next,
            Ok(Flow::Stop(step)) => step,
            Err(TooComplex) => Step::Respond(Box::new(too_complex(self.request))),
        }
    }

    fn run_all(
        &self,
        rules: &[Rule],
        target: &mut Target,
        changed: &mut bool,
    ) -> Result<Flow, TooComplex> {
        for rule in rules {
            match rule {
                Rule::If(condition, inner) => {
                    if self.holds(condition, target)?
                        && let Flow::Stop(step) = self.run_all(inner, target, changed)?
                    {
                        return Ok(Flow::Stop(step));
                    }
                }
                Rule::Set(name, value) => {
                    let value = value.eval(&self.scope(target));
                    target.variables().set(name, value);
                }
                Rule::Break => {
                    target.rewritten |= *changed;
                    return Ok(Flow::Stop(Step::Next));
                }
                Rule::Return {
                    status,
                    text,
                    content_type: default,
                } => {
                    let scope = self.scope(target);
                    let mut response = Response::new(*status);
                    match text {
                        Some(url) if matches!(status, 301 | 302 | 303 | 307 | 308) => {
                            response.headers.push("Location", url.eval_url(&scope));
                        }
                        Some(text) => {
                            let kind = match default {
                                Some(default) => {
                                    content_type(self.types, &target.uri()).unwrap_or(default)
                                }
                                None => "text/plain",
                            };
                            response.headers.set("Content-Type", kind.to_owned());
                            response = response.with_body(text.eval(&scope));
                            // 本文を決めてあるので、error_pages で置き換えない
                            response.relayed = true;
                        }
                        None => {}
                    }
                    return Ok(Flow::Stop(Step::Respond(Box::new(response))));
                }
                Rule::Rewrite {
                    pattern,
                    to,
                    keep_query,
                    flag,
                } => {
                    let uri = target.uri().into_owned();
                    if !pattern.is_match(&uri)? {
                        continue;
                    }
                    target.variables().capture(pattern, &uri)?;
                    if let Flag::Redirect(status) = flag {
                        let mut location = to.eval_url(&self.scope(target));
                        if *keep_query && !target.query.is_empty() {
                            let more = location.contains(&b'?');
                            location.push(if more { b'&' } else { b'?' });
                            location.extend_from_slice(&target.query);
                        }
                        let response = Response::new(*status).with("Location", location);
                        return Ok(Flow::Stop(Step::Respond(Box::new(response))));
                    }
                    let Some(next) = self.apply(to, *keep_query, target) else {
                        return Ok(Flow::Stop(Step::Respond(Box::new(Response::new(400)))));
                    };
                    *target = next;
                    *changed = true;
                    match flag {
                        Flag::Last => return Ok(Flow::Stop(Step::Find)),
                        Flag::Break => {
                            target.rewritten = true;
                            return Ok(Flow::Stop(Step::Next));
                        }
                        Flag::Continue | Flag::Redirect(_) => {}
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// to を今の値で展開した先の target。
    pub fn apply(&self, to: &Template, keep_query: bool, target: &Target) -> Option<Target> {
        let (path, query) = to.split_query();
        let scope = self.scope(target);
        let mut query = query.map_or(Vec::new(), |query| query.eval_url(&scope));
        if keep_query && !target.query.is_empty() {
            if !query.is_empty() {
                query.push(b'&');
            }
            query.extend_from_slice(&target.query);
        }
        target.replaced(&path.eval(&scope), query.into())
    }

    fn holds(&self, condition: &Condition, target: &mut Target) -> Result<bool, TooComplex> {
        let value = condition.value.eval(&self.scope(target));
        let found = match &condition.test {
            Test::True => !matches!(&value[..], b"" | b"0"),
            Test::Equals(text) => value == text.as_bytes(),
            Test::Matches(pattern) => {
                // 一致しなければ、前のグループを残す
                pattern.is_match(&value)? && target.variables().capture(pattern, &value)?
            }
            Test::IsFile => kind(&value).is_some_and(|m| m.is_file()),
            Test::IsDirectory => kind(&value).is_some_and(|m| m.is_dir()),
            Test::Exists => kind(&value).is_some(),
        };
        Ok(found != condition.negate)
    }
}

pub fn too_complex(request: &Request) -> Response {
    error!(
        "a regular expression is too complex for {}",
        request.shown_target()
    );
    Response::new(500)
}

fn kind(path: &[u8]) -> Option<std::fs::Metadata> {
    use std::os::unix::ffi::OsStrExt;
    // 変数から組み立てたパスで、root の外を覗かせない
    if path.contains(&0) || path.split(|&b| b == b'/').any(|part| part == b"..") {
        return None;
    }
    std::fs::metadata(std::ffi::OsStr::from_bytes(path)).ok()
}

/// 最初に見つかった候補。Err は、どれも無いときの行き先。
pub fn try_files<'a>(
    files: &'a TryFiles,
    context: &Context,
    target: &Target,
    locate: impl Fn(&Target) -> Option<Vec<u8>>,
) -> Result<Target, &'a Fallback> {
    for candidate in &files.candidates {
        let path = candidate.eval(&context.scope(target));
        // "$uri/" の最後の "/" は、ディレクトリを探す印。"/docs" へのリクエストに "/docs/" の
        // 中身を返すと相対リンクが壊れるので、見つけた後のパスには残さない
        let is_directory = candidate.ends_with_slash();
        let place = path.strip_suffix(b"/").filter(|_| is_directory);
        let found = target.replaced(place.unwrap_or(&path), target.query.clone());
        // "/file.txt/" というファイルは無い
        let Some(mut found) = found.filter(|t| is_directory || !t.trailing_slash) else {
            continue;
        };
        let wanted = |meta: std::fs::Metadata| match is_directory {
            true => meta.is_dir(),
            false => meta.is_file(),
        };
        if locate(&found)
            .and_then(|path| kind(&path))
            .is_some_and(wanted)
        {
            found.rewritten = target.rewritten;
            return Ok(found);
        }
        debug!("try_files: no {}", path.escape_ascii());
    }
    Err(&files.fallback)
}
