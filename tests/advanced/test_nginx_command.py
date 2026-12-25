"""`nginx` という名前で起動したときに、起動スクリプトや Docker イメージが使う操作が動くか。"""

import os
import pwd
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

import pytest
import requests

from tests.admin_client import wait_until
from tests.harness import BINARY, free_port, make_self_signed_cert, wait_for_port


class Nginx:
    def __init__(self, directory: Path):
        self.directory, self.port = directory, free_port()
        self.executable = directory / "nginx"
        self.executable.symlink_to(Path(BINARY).resolve())
        self.config = directory / "nginx.conf"
        self.pid_file = directory / "nginx.pid"
        self.write("one")

    def write(self, body: str, extra: str = "") -> None:
        self.config.write_text(f"""
            worker_processes 1; pid {self.pid_file}; error_log {self.directory}/error.log notice;
            events {{}}
            http {{
                access_log {self.directory}/access.log;
                server {{ listen 127.0.0.1:{self.port}; location / {{ return 200 "{body}"; }} }}
                {extra}
            }}
        """)

    def command(self, *args: str) -> list[str]:
        return [str(self.executable), "-c", str(self.config), *args]

    def run(self, *args: str) -> subprocess.CompletedProcess:
        # 出力を受け取る側は、切り離した子が開いたままだと終わらない
        return subprocess.run(
            self.command(*args), capture_output=True, text=True, timeout=20, cwd=self.directory
        )

    def get(self, path: str = "/") -> str:
        return requests.get(f"http://127.0.0.1:{self.port}{path}", timeout=5).text

    def pid(self) -> int:
        return int(self.pid_file.read_text())


def running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.fixture
def nginx(tmp_path):
    nginx = Nginx(tmp_path)
    yield nginx
    if nginx.pid_file.exists() and running(pid := nginx.pid()):
        os.kill(pid, signal.SIGKILL)


def test_version_and_configuration_test(nginx):
    version = nginx.run("-v")
    assert version.returncode == 0
    assert version.stderr.startswith("nginx version: nginx/1.")
    good = nginx.run("-t")
    assert (good.returncode, good.stdout) == (0, "")
    assert good.stderr.endswith("test is successful\n")
    dumped = nginx.run("-T")
    assert dumped.stdout.startswith(f"# configuration file {nginx.config}:\n")

    nginx.write("one", extra="bogus on;")
    bad = nginx.run("-t")
    assert bad.returncode == 1
    assert "nginx: [emerg]" in bad.stderr and '"bogus"' in bad.stderr
    assert nginx.run().returncode == 1
    assert not nginx.pid_file.exists()


def test_background_start_reload_reopen_and_quit(nginx):
    # 戻った時点で、もう待ち受けている
    assert nginx.run().returncode == 0
    assert nginx.get() == "one"
    pid = nginx.pid()

    nginx.write("two")
    assert nginx.run("-s", "reload").returncode == 0
    wait_until(lambda: nginx.get() == "two")
    nginx.write("three", extra="bogus on;")
    assert nginx.run("-s", "reload").returncode == 1
    assert nginx.get() == "two"

    # logrotate と同じ順番: 名前を変えてから知らせる
    nginx.write("two")
    logs = [nginx.directory / name for name in ("access.log", "error.log")]
    for log in logs:
        log.rename(f"{log}.1")
    assert nginx.run("-s", "reopen").returncode == 0
    wait_until(lambda: all(log.exists() for log in logs))
    nginx.get("/after-reopen")
    wait_until(lambda: "/after-reopen" in logs[0].read_text())

    assert nginx.run("-s", "quit").returncode == 0
    wait_until(lambda: not running(pid))
    assert not nginx.pid_file.exists()
    assert nginx.run("-s", "quit").returncode == 1


@pytest.fixture
def as_root():
    """root で動かすために、コマンドの前に付けるもの。"""
    if os.geteuid() == 0:
        return []
    sudo = shutil.which("sudo")
    if sudo and subprocess.run([sudo, "-n", "true"], capture_output=True).returncode == 0:
        return [sudo, "-n"]
    pytest.skip("needs root")


def test_requests_are_handled_as_the_configured_user(as_root):
    # pytest の作るディレクトリは、ほかの利用者が入れない
    with tempfile.TemporaryDirectory() as directory:
        os.chmod(directory, 0o755)
        nginx = Nginx(Path(directory))
        shutil.copy(BINARY, f"{directory}/copy")
        nginx.executable.unlink()
        os.rename(f"{directory}/copy", nginx.executable)
        make_self_signed_cert(nginx.directory)
        (nginx.directory / "server.key").chmod(0o600)
        for name, mode in (("open", 0o755), ("closed", 0o700)):
            place = nginx.directory / "site" / name
            place.mkdir(parents=True)
            (place / "secret-name.txt").write_text(name)
            place.chmod(mode)
        (nginx.directory / "site/private.txt").write_text("private")
        (nginx.directory / "site/private.txt").chmod(0o600)
        secure = free_port()

        def write(extra=""):
            nginx.config.write_text(f"""
                user nobody; worker_processes 2; pid {nginx.pid_file};
                error_log {directory}/error.log; events {{}}
                http {{
                    access_log {directory}/access.log;
                    server {{
                        listen 127.0.0.1:{nginx.port}; {extra}
                        root {directory}/site; autoindex on;
                    }}
                }}
            """)

        def run(*args):
            command = [*as_root, *nginx.command(*args)]
            return subprocess.run(command, capture_output=True, text=True, timeout=20)

        def status(path):
            url = f"http://127.0.0.1:{nginx.port}{path}"
            return requests.get(url, timeout=5).status_code

        write()
        started = run()
        assert started.returncode == 0, started.stderr
        pid = nginx.pid()
        try:
            assert status("/open/secret-name.txt") == 200
            assert status("/private.txt") == 403
            assert status("/closed/secret-name.txt") in (403, 404)
            assert "secret-name" in nginx.get("/open/")
            assert "secret-name" not in nginx.get("/closed/")

            users = {}
            for task in Path(f"/proc/{pid}/task").iterdir():
                lines = (task / "status").read_text().splitlines()
                fields = dict(line.split(":", 1) for line in lines)
                name = fields["Name"].strip()
                users.setdefault(name.split("-")[0], set()).add(
                    (*fields["Uid"].split(), fields["CapEff"].strip().strip("0"))
                )
            nobody = str(pwd.getpwnam("nobody").pw_uid)
            assert users["core"] == users["tokio"] == {(nobody,) * 4 + ("",)}

            # 読み直しでは、root にしか読めない鍵とログを開ける
            tls = "ssl_certificate server.crt; ssl_certificate_key server.key;"
            write(f"listen 127.0.0.1:{secure} ssl; {tls}")
            (nginx.directory / "access.log").rename(nginx.directory / "access.log.1")
            assert run("-s", "reload").returncode == 0
            url = f"https://127.0.0.1:{secure}/open/secret-name.txt"

            def served():
                try:
                    return requests.get(url, verify=False, timeout=5).text == "open"
                except requests.ConnectionError:
                    return False

            wait_until(served)
            wait_until((nginx.directory / "access.log").exists)
            assert status("/private.txt") == 403
        finally:
            run("-s", "quit")
        wait_until(lambda: not Path(f"/proc/{pid}").exists())
        assert not nginx.pid_file.exists()


def test_foreground_logs_to_the_container_output(nginx):
    text = nginx.config.read_text()
    text = text.replace(f"{nginx.directory}/access.log", "/dev/stdout")
    text = text.replace(f"{nginx.directory}/error.log", "/dev/stderr")
    nginx.config.write_text(text)
    proc = subprocess.Popen(
        nginx.command("-g", "daemon off;"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=nginx.directory,
    )
    try:
        wait_for_port(nginx.port, proc)
        assert nginx.get("/seen") == "one"
        # Docker の nginx イメージは SIGQUIT で止める
        time.sleep(0.2)
        proc.send_signal(signal.SIGQUIT)
        out, err = proc.communicate(timeout=10)
    finally:
        proc.kill()
    assert proc.returncode == 0
    assert out.count("/seen") == 1
    assert err.count("Server stopped.") == 1
