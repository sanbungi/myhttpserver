"""ソケット・TLS・QUIC の待ち受け。"""

import asyncio
import logging
import os
import socket
import ssl
from typing import Optional

from .config_model import TlsConfig
from .context import WorkerContext
from .worker import (
    MAX_HEADER_SIZE,
    admit_connection,
    extract_peer,
    rejection,
    release_connection,
    serve_connection,
)

logger = logging.getLogger(__name__)

_BACKLOG = 1024
_ACCEPT_BATCH = 64
_ACCEPT_RETRY = 0.5
_HANDSHAKE_TIMEOUT = 10.0
# 遅い相手への送信中に切らないための長い値。進まない接続は worker 側が先に切る
_TLS_SHUTDOWN_TIMEOUT = 3600.0

_TLS_MIN_VERSION_BY_NAME = {
    "TLS1": ssl.TLSVersion.TLSv1,
    "TLS1.0": ssl.TLSVersion.TLSv1,
    "TLSV1": ssl.TLSVersion.TLSv1,
    "TLSV1.0": ssl.TLSVersion.TLSv1,
    "TLS1.1": ssl.TLSVersion.TLSv1_1,
    "TLSV1.1": ssl.TLSVersion.TLSv1_1,
    "TLS1.2": ssl.TLSVersion.TLSv1_2,
    "TLSV1.2": ssl.TLSVersion.TLSv1_2,
    "TLS1.3": ssl.TLSVersion.TLSv1_3,
    "TLSV1.3": ssl.TLSVersion.TLSv1_3,
}


def _resolve_tls_min_version(min_version: str) -> ssl.TLSVersion:
    candidate = str(min_version).strip().upper().replace("_", ".").replace("-", ".")
    resolved = _TLS_MIN_VERSION_BY_NAME.get(candidate)
    if resolved is not None:
        return resolved

    logger.warning("Unknown tls.min_version=%r. Falling back to TLS1.2.", min_version)
    return ssl.TLSVersion.TLSv1_2


def build_ssl_context(tls: TlsConfig, http2: bool = True) -> ssl.SSLContext:
    """証明書を読み込めなければ例外。設定検証からも使う。"""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = _resolve_tls_min_version(tls.min_version)
    context.load_cert_chain(certfile=tls.cert, keyfile=tls.key)
    # 圧縮は CRIME、再ネゴシエーションは DoS の原因になる
    context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
    if http2:
        # RFC 9113 §9.2.2 が禁じる暗号スイートを避け、前方秘匿性のある AEAD に絞る
        context.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    context.set_alpn_protocols(["h2", "http/1.1"] if http2 else ["http/1.1"])
    return context


def _bind_socket(host: str, port: int, kind: socket.SocketKind) -> socket.socket:
    """SO_REUSEPORT で複数 worker が同じポートを共有できるソケットを作る。"""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, kind)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Linux (kernel >= 3.9) や macOS で利用可能
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind((host, port))
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


class HTTPServer:
    def __init__(self, ctx: WorkerContext, host: str = "127.0.0.1", port: int = 8080):
        self.ctx = ctx
        self.host = host
        self.port = port
        self._listener: Optional[socket.socket] = None
        self._tls_context: Optional[ssl.SSLContext] = None
        self._retry: Optional[asyncio.TimerHandle] = None
        self._http3 = None
        self._connections: set[asyncio.Task] = set()

    async def start(self) -> None:
        """待ち受けを始める。bind や証明書の失敗は例外として伝える。"""
        config = self.ctx.server
        tls = config.tls
        context = build_ssl_context(tls, config.http2) if tls.enabled else None

        if tls.enabled and config.http3.enabled:
            from .http3 import serve_http3

            udp_port = config.http3.port or self.port
            sock = _bind_socket(self.host, udp_port, socket.SOCK_DGRAM)
            self._http3 = await serve_http3(self.ctx, sock)
            if config.http3.advertise:
                self.ctx.alt_svc = (
                    f'h3=":{udp_port}"; ma={config.http3.alt_svc_max_age}'
                )
        elif config.http3.enabled:
            logger.warning("http3 requires tls; HTTP/3 is disabled for %s", config.name)

        listener = _bind_socket(self.host, self.port, socket.SOCK_STREAM)
        listener.listen(_BACKLOG)
        self._listener = listener
        self._tls_context = context
        self._watch_listener()
        logger.info(
            "[PID: %s] Serving %s on %s://%s:%s%s",
            os.getpid(),
            config.name,
            "https" if context else "http",
            self.host,
            self.port,
            " (+HTTP/3)" if self._http3 else "",
        )

    # start_server(ssl=...) はハンドシェイクが済むまで通知してこないため、
    # 何も送らない接続を数えられない。自分で accept して先に上限を確かめる。

    def _watch_listener(self) -> None:
        self._retry = None
        loop = asyncio.get_running_loop()
        loop.add_reader(self._listener, self._accept_pending, _ACCEPT_BATCH)

    def _accept_pending(self, limit: int) -> None:
        """待っている接続を limit 本まで受け付ける。"""
        for _ in range(limit):
            try:
                sock, address = self._listener.accept()
            except BlockingIOError:
                return
            except ConnectionAbortedError:
                continue
            except OSError as e:
                # ファイル記述子の不足など。待てば解消しうる
                logger.error("accept failed on port %s: %s", self.port, e)
                loop = asyncio.get_running_loop()
                loop.remove_reader(self._listener)
                self._retry = loop.call_later(_ACCEPT_RETRY, self._watch_listener)
                return
            sock.setblocking(False)
            self._admit(sock, address)

    def _admit(self, sock: socket.socket, address) -> None:
        ip, port = extract_peer(address)
        status = admit_connection(self.ctx, ip)
        if status:
            if self._tls_context is None:
                try:
                    sock.send(rejection(status))
                except OSError:
                    pass
            sock.close()
            return
        task = asyncio.get_running_loop().create_task(self._serve(sock, ip, port))
        self._connections.add(task)
        task.add_done_callback(self._connections.discard)

    async def _serve(self, sock: socket.socket, ip: str, port: int) -> None:
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=MAX_HEADER_SIZE, loop=loop)
        protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
        options = {}
        if self._tls_context is not None:
            options = {
                "ssl": self._tls_context,
                "ssl_handshake_timeout": _HANDSHAKE_TIMEOUT,
                "ssl_shutdown_timeout": _TLS_SHUTDOWN_TIMEOUT,
            }
        try:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                # uvloop は戻り値の 2 番目に内部の SSL 層を返すので使わない
                transport, _ = await loop.connect_accepted_socket(
                    lambda: protocol, sock, **options
                )
            except (OSError, TimeoutError) as e:
                # スキャナーや証明書を拒否したクライアントなど (正常)
                logger.debug("Could not set up connection from %s: %s", ip, e)
                sock.close()
                return
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            await serve_connection(reader, writer, self.ctx, ip, port)
        finally:
            release_connection(self.ctx, ip)

    def stop_accepting(self) -> None:
        """TCP の新規受付だけを止める。既存の接続はそのまま処理を続ける。"""
        listener = self._listener
        if listener is None:
            return
        asyncio.get_running_loop().remove_reader(listener)
        # 受け付け待ちを残して閉じると、その接続は RST で切られる
        self._accept_pending(2 * _BACKLOG)
        if self._retry is not None:
            self._retry.cancel()
        self._listener = None
        listener.close()

    async def shutdown(self, timeout: float) -> None:
        """新規受付を止め、処理中のリクエストを timeout 秒まで待ってから閉じる。"""
        self.ctx.draining = True
        self.stop_accepting()
        # writer.close() では、TLS の相手が close_notify を返すまで読み取りが終わらない
        now = asyncio.get_running_loop().time()
        for waiting in list(self.ctx.idle_waits):
            waiting.reschedule(now)
        for callback in list(self.ctx.drain_callbacks):
            callback()

        waiting = [asyncio.create_task(self._wait_connections())]
        if self._http3 is not None:
            waiting.append(asyncio.create_task(self._close_http3()))
        _, pending = await asyncio.wait(waiting, timeout=timeout)
        for task in [*pending, *self._connections]:
            task.cancel()
        await asyncio.gather(*pending, *self._connections, return_exceptions=True)
        if self._http3 is not None:
            self._http3.close()
        await self.ctx.aclose()

    async def _close_http3(self) -> None:
        """HTTP/3 の接続が無くなりしだい UDP ソケットを閉じる。

        開いたままだと SO_REUSEPORT で新しい接続が振り分けられ続け、応答できない。
        """
        await self._http3.wait_idle()
        self._http3.close()

    async def _wait_connections(self) -> None:
        while self._connections:
            await asyncio.wait(set(self._connections))
