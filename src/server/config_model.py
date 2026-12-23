import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

SUPPORTED_COMPRESSION_METHODS = ("gzip", "zstd")
DEFAULT_COMPRESSION_METHODS = ["gzip", "zstd"]


def normalize_compression_methods(methods: Optional[List[str]]) -> List[str]:
    if not methods:
        return list(DEFAULT_COMPRESSION_METHODS)

    normalized: List[str] = []
    for method in methods:
        if not isinstance(method, str):
            continue
        candidate = method.strip().lower()
        if candidate in SUPPORTED_COMPRESSION_METHODS and candidate not in normalized:
            normalized.append(candidate)

    return normalized or list(DEFAULT_COMPRESSION_METHODS)


def normalize_route_path(path: str) -> str:
    if not path:
        return "/"
    if not path.startswith("/"):
        path = f"/{path}"
    if path != "/":
        path = path.rstrip("/")
    return path or "/"


def normalize_bool(value, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        candidate = value.strip().lower()
        if candidate in {"1", "true", "yes", "on"}:
            return True
        if candidate in {"0", "false", "no", "off"}:
            return False
    return default


_DURATION_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?$")
_DURATION_UNITS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
_SIZE_RE = re.compile(r"^(\d+)\s*(b|kb?|mb?|gb?)?$")
_SIZE_UNITS = {"b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}


def parse_duration(value) -> float:
    """"30s" / "500ms" / "5m" / 数値(秒) を秒に変換する。不正なら ValueError。"""
    if isinstance(value, bool):
        raise ValueError(f"invalid duration: {value!r}")
    if isinstance(value, (int, float)):
        if value < 0:
            raise ValueError(f"invalid duration: {value!r}")
        return float(value)
    match = _DURATION_RE.match(str(value).strip().lower())
    if not match:
        raise ValueError(f"invalid duration: {value!r}")
    return float(match.group(1)) * _DURATION_UNITS[match.group(2) or "s"]


def parse_size(value) -> int:
    """"64MB" / "512k" / 数値(バイト) をバイト数に変換する。不正なら ValueError。"""
    if isinstance(value, bool):
        raise ValueError(f"invalid size: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"invalid size: {value!r}")
        return value
    match = _SIZE_RE.match(str(value).strip().lower())
    if not match:
        raise ValueError(f"invalid size: {value!r}")
    return int(match.group(1)) * _SIZE_UNITS[(match.group(2) or "b")[0]]


def _string_list(value) -> List[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [item.strip() for item in value if isinstance(item, str) and item.strip()]


@dataclass
class HeadersConfig:
    add: Dict[str, str] = field(default_factory=dict)  # set or add
    remove: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict) -> "HeadersConfig":
        if not isinstance(data, dict) or not data:
            return cls()

        # HCLの記述ゆれ吸収: add / set を統合し、set を後勝ちにする
        merged_add: Dict[str, str] = {}
        raw_add = data.get("add", {})
        raw_set = data.get("set", {})
        if isinstance(raw_add, dict):
            merged_add.update(raw_add)
        if isinstance(raw_set, dict):
            merged_add.update(raw_set)

        normalized_add: Dict[str, str] = {}
        for raw_key, raw_value in merged_add.items():
            if not isinstance(raw_key, str):
                continue
            key = raw_key.strip()
            if not key:
                continue
            normalized_add[key] = str(raw_value)

        raw_remove = data.get("remove", [])
        if isinstance(raw_remove, str):
            raw_remove = [raw_remove]

        normalized_remove: List[str] = []
        if isinstance(raw_remove, list):
            for item in raw_remove:
                if not isinstance(item, str):
                    continue
                name = item.strip()
                if name:
                    normalized_remove.append(name)

        return cls(add=normalized_add, remove=normalized_remove)


@dataclass
class LoggingConfig:
    level: str = "info"
    app_name: str = "myhttpserver"
    log_dir: str = "logs"
    error_log_file: Optional[str] = None
    access_log_file: Optional[str] = None
    max_bytes: int = 5 * 1024 * 1024
    backup_count: int = 5
    access_format: str = (
        '%(remote_addr)s - - [%(asctime)s] "%(method)s %(url)s %(http_version)s" '
        '%(status_code)s %(response_size)s "%(user_agent)s"'
    )
    access_datefmt: str = "%d/%b/%Y:%H:%M:%S %z"
    access_logger_name: str = "access"
    output: str = "stdout"  # backward-compat
    format: str = "text"  # backward-compat

    @staticmethod
    def _to_int(value, default: int, min_value: int = 0) -> int:
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return default
        if parsed < min_value:
            return default
        return parsed

    @classmethod
    def from_dict(cls, data: Dict) -> "LoggingConfig":
        if not data:
            return cls()
        return cls(
            level=str(data.get("level", "info")),
            app_name=str(data.get("app_name", "myhttpserver")),
            log_dir=str(data.get("log_dir", "logs")),
            error_log_file=data.get("error_log_file"),
            access_log_file=data.get("access_log_file"),
            max_bytes=cls._to_int(data.get("max_bytes"), 5 * 1024 * 1024, min_value=1),
            backup_count=cls._to_int(data.get("backup_count"), 5, min_value=0),
            access_format=str(
                data.get(
                    "access_format",
                    '%(remote_addr)s - - [%(asctime)s] "%(method)s %(url)s %(http_version)s" '
                    '%(status_code)s %(response_size)s "%(user_agent)s"',
                )
            ),
            access_datefmt=str(data.get("access_datefmt", "%d/%b/%Y:%H:%M:%S %z")),
            access_logger_name=str(data.get("access_logger_name", "access")),
            output=str(data.get("output", "stdout")),
            format=str(data.get("format", "text")),
        )


@dataclass
class TlsConfig:
    enabled: bool = False
    cert: Optional[str] = None
    key: Optional[str] = None
    min_version: str = "TLS1.2"

    @classmethod
    def from_dict(cls, data: Dict) -> "TlsConfig":
        return cls(**data) if data else cls()


@dataclass
class BackendConfig:
    upstream: str
    timeout: str = "30s"
    headers: Optional[HeadersConfig] = None
    rewrite_url: Optional[str] = None
    ssrf_allow: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict) -> "BackendConfig":
        if not data:
            return None
        raw_ssrf_allow = data.get("ssrf_allow", [])
        if isinstance(raw_ssrf_allow, str):
            raw_ssrf_allow = [raw_ssrf_allow]
        ssrf_allow: List[str] = []
        if isinstance(raw_ssrf_allow, list):
            for item in raw_ssrf_allow:
                if isinstance(item, str) and item.strip():
                    ssrf_allow.append(item.strip())
        return cls(
            upstream=data.get("upstream", ""),
            timeout=data.get("timeout", "30s"),
            headers=HeadersConfig.from_dict(data.get("headers", {})),
            rewrite_url=data.get("rewrite_url"),
            ssrf_allow=ssrf_allow,
        )


@dataclass
class RespondConfig:
    status: int
    body: str

    @classmethod
    def from_dict(cls, data: Dict) -> "RespondConfig":
        if not data:
            return None
        return cls(**data)


@dataclass
class SecurityConfig:
    deny_all: bool = False
    ip_allow: List[str] = field(default_factory=list)
    # HACK Basic認証なども追加する

    @classmethod
    def from_dict(cls, data: Dict) -> "SecurityConfig":
        if not data:
            return None
        return cls(**data)


@dataclass
class RedirectConfig:
    url: str
    code: int

    @classmethod
    def from_dict(cls, data: Dict) -> "RedirectConfig":
        if not data:
            return None
        return cls(**data)


@dataclass
class FastCGIConfig:
    """FastCGI ルートの接続先と CGI 変数。

    address: "unix:/run/php/php-fpm.sock" または "127.0.0.1:9000"
    root: FastCGI サーバー側から見たドキュメントルート (省略時は server.root)
    front_controller: 該当スクリプトが無いときに渡すスクリプト (例 "/index.php")
    """

    address: str
    root: Optional[str] = None
    index: str = "index.php"
    front_controller: Optional[str] = None
    script_extensions: List[str] = field(default_factory=lambda: [".php"])
    params: Dict[str, str] = field(default_factory=dict)
    connect_timeout: float = 5.0
    timeout: float = 60.0
    max_connections: int = 32
    # 待機中の接続は PHP-FPM の子プロセスを占有するので、明示したときだけ使い回す
    keep_alive: bool = False
    # True ならスクリプトの実在をこのホストの root で確認する (別ホストの FPM では False)
    check_script: bool = True

    @classmethod
    def from_dict(cls, data: Dict) -> Optional["FastCGIConfig"]:
        if not data:
            return None
        params = data.get("params", {})
        return cls(
            address=str(data.get("address", "")),
            root=data.get("root"),
            index=str(data.get("index", "index.php")).lstrip("/"),
            front_controller=data.get("front_controller"),
            script_extensions=_string_list(data.get("script_extensions")) or [".php"],
            params={str(k): str(v) for k, v in params.items()},
            connect_timeout=parse_duration(data.get("connect_timeout", 5)),
            timeout=parse_duration(data.get("timeout", 60)),
            max_connections=max(1, int(data.get("max_connections", 32))),
            keep_alive=normalize_bool(data.get("keep_alive", False), False),
            check_script=normalize_bool(data.get("check_script", True), True),
        )


@dataclass
class RouteCacheConfig:
    """proxy / fastcgi ルートの共有キャッシュ設定。"""

    enabled: bool = False
    default_ttl: float = 0.0  # 鮮度指定も Last-Modified も無い 200 応答に使う TTL
    max_ttl: float = 86400.0
    stale_while_revalidate: float = 0.0
    stale_if_error: float = 0.0
    include_query: bool = True
    bypass_cookies: List[str] = field(default_factory=list)  # 前方一致

    @classmethod
    def from_dict(cls, data: Dict) -> Optional["RouteCacheConfig"]:
        if not data:
            return None
        return cls(
            enabled=normalize_bool(data.get("enabled", True), True),
            default_ttl=parse_duration(data.get("default_ttl", 0)),
            max_ttl=parse_duration(data.get("max_ttl", 86400)),
            stale_while_revalidate=parse_duration(
                data.get("stale_while_revalidate", 0)
            ),
            stale_if_error=parse_duration(data.get("stale_if_error", 0)),
            include_query=normalize_bool(data.get("include_query", True), True),
            bypass_cookies=_string_list(data.get("bypass_cookies")),
        )


_DEFAULT_CACHE_CONTROL = "max-age=3600"


@dataclass
class RouteConfig:
    path: str
    type: str
    methods: Optional[List[str]] = None
    index: List[str] = field(default_factory=list)
    autoindex: bool = False
    cache_control: str = _DEFAULT_CACHE_CONTROL
    headers: Optional[HeadersConfig] = None
    backend: Optional[BackendConfig] = None
    respond: Optional[RespondConfig] = None
    security: Optional[SecurityConfig] = None
    redirect: Optional[RedirectConfig] = None
    fastcgi: Optional[FastCGIConfig] = None
    cache: Optional[RouteCacheConfig] = None
    allow_dotfiles: bool = False

    @classmethod
    def from_dict(cls, path: str, data: Dict) -> "RouteConfig":
        return cls(
            path=normalize_route_path(path),
            type=data.get("type", "static"),
            index=data.get("index", []),
            autoindex=normalize_bool(data.get("autoindex", False)),
            cache_control=str(
                data.get("cache_control", _DEFAULT_CACHE_CONTROL)
            ),
            methods=[str(m).upper() for m in data.get("methods") or []],
            headers=HeadersConfig.from_dict(data.get("headers", {})),
            backend=BackendConfig.from_dict(data.get("backend", {})),
            respond=RespondConfig.from_dict(data.get("respond", {})),
            security=SecurityConfig.from_dict(data.get("security", {})),
            redirect=RedirectConfig.from_dict(data.get("redirect", {})),
            fastcgi=FastCGIConfig.from_dict(data.get("fastcgi", {})),
            cache=RouteCacheConfig.from_dict(data.get("cache", {})),
            allow_dotfiles=normalize_bool(data.get("allow_dotfiles", False)),
        )


# ==========================================
# Server & Global
# ==========================================


@dataclass
class Http3Config:
    enabled: bool = False
    port: Optional[int] = None  # 省略時は server.port と同じ番号の UDP
    advertise: bool = True  # Alt-Svc を付ける
    alt_svc_max_age: int = 86400

    @classmethod
    def from_dict(cls, data: Dict) -> "Http3Config":
        if not data:
            return cls()
        port = data.get("port")
        return cls(
            enabled=normalize_bool(data.get("enabled", True), True),
            port=int(port) if port is not None else None,
            advertise=normalize_bool(data.get("advertise", True), True),
            alt_svc_max_age=int(data.get("alt_svc_max_age", 86400)),
        )


@dataclass
class ServerConfig:
    name: str
    host: str
    port: int
    root: Optional[str] = None
    compression_methods: List[str] = field(
        default_factory=lambda: list(DEFAULT_COMPRESSION_METHODS)
    )
    tls: TlsConfig = field(default_factory=TlsConfig)
    headers: Optional[HeadersConfig] = None
    routes: List[RouteConfig] = field(default_factory=list)
    http2: bool = True  # TLS の ALPN で h2 を提示するか
    http3: Http3Config = field(default_factory=Http3Config)

    @classmethod
    def from_dict(cls, name: str, data: Dict) -> "ServerConfig":
        routes = []
        raw_routes = data.get("route", [])

        if isinstance(raw_routes, dict):
            raw_routes = [raw_routes]

        # pyhclの route は辞書のリストになっている
        for route_entry in raw_routes:
            for path, route_data in route_entry.items():
                routes.append(RouteConfig.from_dict(path, route_data))
        routes.sort(key=lambda r: len(r.path), reverse=True)

        return cls(
            name=name,
            host=data.get("host", "localhost"),
            port=data.get("port", 80),
            root=data.get("root"),
            tls=TlsConfig.from_dict(data.get("tls", {})),
            headers=HeadersConfig.from_dict(data.get("headers", {})),
            routes=routes,
            http2=normalize_bool(data.get("http2", True), True),
            http3=Http3Config.from_dict(data.get("http3", {})),
        )


DEFAULT_MAX_BODY_SIZE = 1024 * 1024 * 2  # 2MB


@dataclass
class FileCacheConfig:
    max_size: int = 256 * 1024 * 1024
    max_file_size: int = 8 * 1024 * 1024  # 超えるファイルはキャッシュせずストリーム配信
    revalidate: float = 1.0  # この秒数は stat を省略する

    @classmethod
    def from_dict(cls, data: Dict) -> "FileCacheConfig":
        data = data or {}
        return cls(
            max_size=parse_size(data.get("max_size", cls.max_size)),
            max_file_size=parse_size(data.get("max_file_size", cls.max_file_size)),
            revalidate=parse_duration(data.get("revalidate", cls.revalidate)),
        )


@dataclass
class ResponseCacheConfig:
    max_size: int = 128 * 1024 * 1024
    max_object_size: int = 4 * 1024 * 1024

    @classmethod
    def from_dict(cls, data: Dict) -> "ResponseCacheConfig":
        data = data or {}
        return cls(
            max_size=parse_size(data.get("max_size", cls.max_size)),
            max_object_size=parse_size(
                data.get("max_object_size", cls.max_object_size)
            ),
        )


@dataclass
class AdminConfig:
    enabled: bool = True
    socket: str = "run/myhttpserver.sock"

    @classmethod
    def from_dict(cls, data: Dict) -> "AdminConfig":
        data = data or {}
        return cls(
            enabled=normalize_bool(data.get("enabled", True), True),
            socket=str(data.get("socket", cls.socket)),
        )


@dataclass
class GlobalConfig:
    worker_processes: int = 1
    max_connections: int = 1024
    max_connections_per_ip: int = 20
    timeout: str = "30s"
    timeout_keepalive: str = "65s"
    ban_list_file: Optional[str] = None
    max_body_size: int = DEFAULT_MAX_BODY_SIZE
    compression_methods: List[str] = field(
        default_factory=lambda: list(DEFAULT_COMPRESSION_METHODS)
    )
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    graceful_timeout: str = "30s"
    file_cache: FileCacheConfig = field(default_factory=FileCacheConfig)
    response_cache: ResponseCacheConfig = field(default_factory=ResponseCacheConfig)
    admin: AdminConfig = field(default_factory=AdminConfig)

    @staticmethod
    def _to_positive_int(value, default: int) -> int:
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return default
        if parsed < 1:
            return default
        return parsed

    @classmethod
    def from_dict(cls, data: Dict) -> "GlobalConfig":
        if not data:
            return cls()
        nested_global = data.get("global")
        nested_ban_list_file = None
        if isinstance(nested_global, dict):
            nested_ban_list_file = nested_global.get("ban_list_file")
        return cls(
            worker_processes=cls._to_positive_int(
                data.get("worker_processes"), 1
            ),
            max_connections=cls._to_positive_int(data.get("max_connections"), 1024),
            max_connections_per_ip=cls._to_positive_int(
                data.get("max_connections_per_ip"), 20
            ),
            timeout=data.get("timeout", "30s"),
            timeout_keepalive=data.get("timeout_keepalive", "65s"),
            ban_list_file=data.get("ban_list_file") or nested_ban_list_file,
            max_body_size=cls._to_positive_int(
                data.get("max_body_size"), DEFAULT_MAX_BODY_SIZE
            ),
            compression_methods=normalize_compression_methods(
                data.get("compression_methods")
            ),
            logging=LoggingConfig.from_dict(data.get("logging", {})),
            graceful_timeout=data.get("graceful_timeout", "30s"),
            file_cache=FileCacheConfig.from_dict(data.get("file_cache", {})),
            response_cache=ResponseCacheConfig.from_dict(
                data.get("response_cache", {})
            ),
            admin=AdminConfig.from_dict(data.get("admin", {})),
        )


@dataclass
class AppConfig:
    global_settings: GlobalConfig
    servers: List[ServerConfig]

    @classmethod
    def load(cls, raw_hcl: Dict) -> "AppConfig":
        g_config = GlobalConfig.from_dict(raw_hcl.get("global", {}))

        # Serversセクションの読み込み
        servers = []
        raw_servers = raw_hcl.get("server", {})
        for name, server_data in raw_servers.items():
            servers.append(ServerConfig.from_dict(name, server_data))
        for server in servers:
            server.compression_methods = list(g_config.compression_methods)

        return cls(global_settings=g_config, servers=servers)
