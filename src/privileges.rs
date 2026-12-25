//! root で起動したときに、リクエストを扱うスレッドの権限を下げる。
//!
//! Linux の権限はスレッドごとに決まる。libc の setuid はすべてのスレッドを変えるので、
//! システムコールを直接呼び、設定を読み直すスレッドだけを root のまま残す。証明書の鍵を読み、
//! 1024 番より下のポートで待ち受けるのに要る。
//!
//! 同じメモリを共有するので、プロセスを分ける nginx ほどの隔離にはならない。防げるのは、
//! その利用者に読めないファイルを配ってしまうこと。

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc;
use std::thread;

use log::error;
use tokio::runtime::Handle;
use tokio::sync::oneshot;

/// 権限を下げた後の利用者。
#[derive(Clone, Debug, PartialEq)]
pub struct Identity {
    pub name: String,
    uid: u32,
    gid: u32,
    /// gid も含む
    groups: Vec<u32>,
}

/// root として動いているか。
pub fn is_root() -> bool {
    // SAFETY: 引数も失敗もない
    unsafe { libc::geteuid() == 0 }
}

impl Identity {
    /// Err は利用者に見せる理由。
    pub fn find(user: &str, group: Option<&str>) -> Result<Self, String> {
        // 静的にリンクした実行ファイルでは、libc の検索が使えないことがある
        let read = |path| std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
        let (users, groups) = (read("/etc/passwd")?, read("/etc/group")?);
        Self::look_up(&users, &groups, user, group)
    }

    fn look_up(users: &str, groups: &str, user: &str, group: Option<&str>) -> Result<Self, String> {
        let entry = |text: &str, name: &str| -> Option<Vec<String>> {
            let mut lines = text.lines().map(|line| line.split(':'));
            let found = lines.find(|fields| fields.clone().next() == Some(name))?;
            Some(found.map(str::to_owned).collect())
        };
        let id = |fields: &[String], i: usize| fields.get(i)?.parse::<u32>().ok();
        let found = entry(users, user).and_then(|e| Some((id(&e, 2)?, id(&e, 3)?)));
        let (uid, primary) = found.ok_or_else(|| format!("unknown user \"{user}\""))?;
        // 省いたら、利用者と同じ名前のグループ
        let named = entry(groups, group.unwrap_or(user)).and_then(|e| id(&e, 2));
        let gid = match (named, group) {
            (Some(gid), _) => gid,
            (None, None) => primary,
            (None, Some(group)) => return Err(format!("unknown group \"{group}\"")),
        };
        let mut all = vec![gid];
        for line in groups.lines() {
            let fields: Vec<_> = line.split(':').map(str::to_owned).collect();
            let is_member = fields
                .get(3)
                .is_some_and(|members| members.split(',').any(|name| name.trim() == user));
            all.extend(id(&fields, 2).filter(|gid| is_member && !all.contains(gid)));
        }
        Ok(Self {
            name: user.to_owned(),
            uid,
            gid,
            groups: all,
        })
    }

    pub fn is_root(&self) -> bool {
        self.uid == 0
    }

    /// 今のスレッドと、そこから作るスレッドだけの権限を下げる。元には戻せない。
    pub fn assume(&self) -> io::Result<()> {
        let (uid, gid) = (self.uid, self.gid);
        // 下げた後のスレッドが作ったスレッドは、引き継いでいる。もう一度下げる権限は無い
        // SAFETY: 引数も失敗もない
        if unsafe { libc::geteuid() } == uid {
            return Ok(());
        }
        let check = |result: libc::c_long| match result {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        };
        // SAFETY: groups は、呼び出しの間、長さの分だけ読める
        unsafe {
            check(libc::syscall(
                libc::SYS_setgroups,
                self.groups.len(),
                self.groups.as_ptr(),
            ))?;
            check(libc::syscall(libc::SYS_setresgid, gid, gid, gid))?;
            // 0 から変えると、capability もすべて失う
            check(libc::syscall(libc::SYS_setresuid, uid, uid, uid))
        }
    }

    /// `assume` と同じ。できなければ、root のまま動き続けずにプロセスを終える。
    pub fn assume_or_abort(&self) {
        if let Err(e) = self.assume() {
            eprintln!("cannot change to the user \"{}\": {e}", self.name);
            std::process::abort();
        }
    }
}

/// 権限を下げたスレッドで work を行う。
pub fn as_user<T: Send>(user: Option<&Identity>, work: impl FnOnce() -> T + Send) -> io::Result<T> {
    let Some(user) = user else {
        return Ok(work());
    };
    thread::scope(|scope| {
        let run = || user.assume().map(|()| work());
        let thread = thread::Builder::new().spawn_scoped(scope, run)?;
        thread
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the thread panicked")))
    })
}

type Job = Box<dyn FnOnce() + Send>;

/// 起動したときの権限のまま動く、ただ 1 つのスレッド。設定の読み直しに使う。
pub struct Keeper(mpsc::Sender<Job>);

impl Keeper {
    /// 権限を下げていないスレッドから呼ぶ。
    pub fn start(runtime: Handle) -> io::Result<Self> {
        let (sender, jobs) = mpsc::channel::<Job>();
        let run = move || {
            let _entered = runtime.enter();
            for job in jobs {
                if catch_unwind(AssertUnwindSafe(job)).is_err() {
                    error!("a job of the configuration thread panicked");
                }
            }
        };
        thread::Builder::new().name("keeper".into()).spawn(run)?;
        Ok(Self(sender))
    }

    /// work が panic したら Err。
    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, String> {
        let (sender, result) = oneshot::channel();
        let job = move || {
            let _ = sender.send(work());
        };
        let failed = || "the configuration thread failed".to_owned();
        self.0.send(Box::new(job)).map_err(|_| failed())?;
        result.await.map_err(|_| failed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "root:x:0:0:root:/root:/bin/sh\n\
        web:x:101:102:web,,,:/nonexistent:/bin/false\n\
        broken:x:y:1::/:\nnobody:x:65534:65534:nobody:/:/bin/false\n";
    const GROUPS: &str = "root:x:0:\nweb:x:103:\ncerts:x:200:a,web\nlogs:x:201:web\n\
        nogroup:x:65534:\nwebby:x:202:webby\n";

    #[test]
    fn users_and_groups_are_looked_up() {
        let find = |user, group| Identity::look_up(USERS, GROUPS, user, group);
        let ids = |found: Identity| (found.uid, found.gid, found.groups);
        assert_eq!(
            find("web", None).map(ids).unwrap(),
            (101, 103, vec![103, 200, 201])
        );
        assert_eq!(
            find("web", Some("certs")).map(ids).unwrap(),
            (101, 200, vec![200, 201])
        );
        // 同じ名前のグループが無い
        assert_eq!(
            find("nobody", None).map(ids).unwrap(),
            (65534, 65534, vec![65534])
        );
        assert!(find("root", None).unwrap().is_root());
        for (user, group) in [("broken", None), ("we", None), ("web", Some("x"))] {
            assert!(find(user, group).is_err(), "{user}");
        }
    }

    #[tokio::test]
    async fn the_keeper_survives_a_panic() {
        let keeper = Keeper::start(Handle::current()).unwrap();
        assert_eq!(keeper.run(|| 1).await, Ok(1));
        assert!(keeper.run(|| panic!("expected by the test")).await.is_err());
        assert_eq!(keeper.run(|| 2).await, Ok(2));
    }
}
