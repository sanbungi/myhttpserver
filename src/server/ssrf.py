"""upstream の接続先検証 (SSRF 対策)。

設定に明記した upstream と ssrf_allow は信頼し、それ以外の内部アドレスへの接続を拒否する。
"""

import asyncio
import ipaddress
import logging
import socket
import time
from typing import Dict, Optional, Tuple
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

_SSRF_BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

# コンテナや社内サーバーに割り当てられる範囲。loopback や link-local は含めない
_LAN_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_private_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """アドレスがプライベート/予約済みネットワークに属するか判定する。"""
    # ::ffff:a.b.c.d への接続は IPv4 の a.b.c.d に届く
    addr = getattr(addr, "ipv4_mapped", None) or addr
    for network in _SSRF_BLOCKED_NETWORKS:
        if addr in network:
            return True
    return False


def _is_allowed_by_ssrf_allowlist(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allowed_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    """アドレスが SSRF 許可リストに含まれるか判定する。"""
    for network in allowed_networks:
        if addr in network:
            return True
    return False


def build_ssrf_allowlist(
    upstream_url: str, extra_allow: list[str] | None = None
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """設定で明示されたupstreamホストとssrf_allowからSSRF許可ネットワーク一覧を構築する。

    - upstream URL のホスト（IP リテラル、またはDNS解決結果）を自動で許可
    - ssrf_allow に記載された IP/CIDR を追加許可
    """
    allowed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []

    # upstream ホストを許可リストに追加
    parsed = urlparse(upstream_url)
    hostname = parsed.hostname
    if hostname:
        try:
            addr = ipaddress.ip_address(hostname)
            # 単一IPを /32 or /128 としてネットワーク化
            allowed.append(
                ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
            )
        except ValueError:
            # ドメイン名 — DNS 解決して許可
            try:
                addrinfo = socket.getaddrinfo(
                    hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM
                )
                for _family, _type, _proto, _canonname, sockaddr in addrinfo:
                    try:
                        addr = ipaddress.ip_address(sockaddr[0])
                        allowed.append(
                            ipaddress.ip_network(
                                f"{addr}/{addr.max_prefixlen}", strict=False
                            )
                        )
                    except ValueError:
                        continue
            except socket.gaierror:
                pass

    # ssrf_allow の明示エントリを追加
    for entry in extra_allow or []:
        entry = entry.strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                allowed.append(ipaddress.ip_network(entry, strict=False))
            else:
                addr = ipaddress.ip_address(entry)
                allowed.append(
                    ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
                )
        except ValueError:
            # ドメイン名の場合はDNS解決
            try:
                addrinfo = socket.getaddrinfo(
                    entry, None, socket.AF_UNSPEC, socket.SOCK_STREAM
                )
                for _family, _type, _proto, _canonname, sockaddr in addrinfo:
                    try:
                        addr = ipaddress.ip_address(sockaddr[0])
                        allowed.append(
                            ipaddress.ip_network(
                                f"{addr}/{addr.max_prefixlen}", strict=False
                            )
                        )
                    except ValueError:
                        continue
            except socket.gaierror:
                logger.warning("ssrf_allow entry DNS resolution failed: %s", entry)

    return tuple(allowed)


def _validate_upstream_target(
    url: str,
    ssrf_allowlist: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
) -> None:
    """upstream URL のホストが許可外の内部ネットワークを指していれば ValueError。"""
    hostname = urlparse(url).hostname
    if not hostname:
        raise ValueError("upstream URL にホスト名がありません")

    try:
        addresses = [ipaddress.ip_address(hostname)]
    except ValueError:
        try:
            addrinfo = socket.getaddrinfo(
                hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM
            )
        except socket.gaierror as e:
            raise ValueError(
                f"upstream ホスト {hostname} の DNS 解決に失敗: {e}"
            ) from e
        addresses = [ipaddress.ip_address(info[4][0]) for info in addrinfo]

    for addr in addresses:
        if _is_private_ip(addr) and not _is_allowed_by_ssrf_allowlist(
            addr, ssrf_allowlist
        ):
            raise ValueError(
                f"upstream ホスト {hostname} はプライベート IP {addr} に解決されました"
            )


class UpstreamGuard:
    """検証結果を短時間使い回し、リクエストごとの DNS 解決を避ける。"""

    TTL = 30.0

    def __init__(self) -> None:
        self._allowlists: Dict[tuple, tuple] = {}
        self._results: Dict[tuple, Tuple[float, Optional[str]]] = {}

    async def check(self, upstream_url: str, ssrf_allow: list[str]) -> None:
        """許可されない接続先なら ValueError。"""
        key = (upstream_url, tuple(ssrf_allow))
        now = time.monotonic()
        cached = self._results.get(key)
        if cached is None or cached[0] <= now:
            error = await asyncio.to_thread(self._check_blocking, key)
            cached = self._results[key] = (now + self.TTL, error)
        if cached[1] is not None:
            raise ValueError(cached[1])

    def _check_blocking(self, key: tuple) -> Optional[str]:
        upstream_url, ssrf_allow = key
        allowlist = self._allowlists.get(key)
        if allowlist is None:
            host = build_ssrf_allowlist(upstream_url)
            if any(n.network_address in lan for n in host for lan in _LAN_NETWORKS):
                # 最初から LAN 内を指す名前は、コンテナの作り直しなどで移動しうる。
                # 公開アドレスだった名前が内部を指すようになった場合は許可しない
                host += _LAN_NETWORKS
            allowlist = host + build_ssrf_allowlist("", list(ssrf_allow))
            # 名前解決に失敗した空の結果を固定すると、復旧後も 403 が続く
            if host:
                self._allowlists[key] = allowlist
        try:
            _validate_upstream_target(upstream_url, allowlist)
        except ValueError as e:
            return f"{e} (意図した接続先なら ssrf_allow に追加してください)"
        return None
