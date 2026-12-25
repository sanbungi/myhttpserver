"""任意の設定でサーバーを起動するテスト用ハーネス。

conftest.py の共有サーバーでは表現できない設定 (TLS、FastCGI、キャッシュなど) に使う。
"""

import datetime
import ipaddress
import os
import signal
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
# 別の場所に作ったものを試すときは MYHTTPSERVER_BIN で指定する
BINARY = os.environ.get("MYHTTPSERVER_BIN") or str(
    PROJECT_ROOT / "target" / "release" / "myhttpserver"
)


def free_port() -> int:
    """TCP でも UDP (HTTP/3) でも空いているポート。"""
    while True:
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            try:
                udp.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port


def make_self_signed_cert(directory: Path) -> tuple[Path, Path]:
    """localhost / 127.0.0.1 用の自己署名証明書を作り、(cert, key) のパスを返す。"""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "server.crt", directory / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def wait_for_port(port: int, proc: subprocess.Popen, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early with code {proc.returncode}")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on port {port}")


def stop_process_group(proc: subprocess.Popen, timeout: float = 10.0) -> int:
    """SIGTERM で止め、終わらなければ SIGKILL する。終了コードを返す。"""
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(5)
    return proc.returncode


@contextmanager
def run_server(
    config_text: str, directory: Path, port: int, *extra_args: str, name: str = "server.hcl"
) -> Iterator[subprocess.Popen]:
    """HCL 文字列でサーバーを起動し、port が開くまで待つ。name が .conf なら nginx の設定。

    config_text の global ブロックには、directory 内を指す admin.socket を書くこと。
    失敗したときはサーバーログを例外に含める。
    """
    config_path = directory / name
    config_path.write_text(config_text, encoding="utf-8")
    log_path = directory / "server.out"
    env = {**os.environ, "NO_COLOR": "1"}
    with log_path.open("wb") as log:
        proc = subprocess.Popen(
            [BINARY, "--config", str(config_path), *extra_args],
            stdout=log,
            stderr=log,
            cwd=directory,
            env=env,
            start_new_session=True,
        )
    try:
        try:
            wait_for_port(port, proc)
        except RuntimeError as e:
            raise RuntimeError(f"{e}\n{log_path.read_text(errors='replace')}") from e
        yield proc
    finally:
        stop_process_group(proc)
