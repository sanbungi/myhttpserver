"""設定ファイル (HCL2 / JSON) の読み込みとスキーマ検証。

受け付けるキーは config_model の from_dict が読むものだけ。from_dict は不正な値を
黙って既定値にするため、ここで全部の誤りを集めて ConfigError にする。
"""

import difflib
import ipaddress
import json
import math
import os
import re
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import urlsplit

import hcl2
from hcl2.utils import SerializationOptions
from lark import Tree
from lark.exceptions import UnexpectedInput

from .config_model import (
    SUPPORTED_COMPRESSION_METHODS,
    AppConfig,
    normalize_route_path,
    parse_duration,
    parse_size,
)

ROUTE_TYPES = ("static", "proxy", "raw", "redirect", "fastcgi", "status")
REDIRECT_CODES = (301, 302, 303, 307, 308)
HTTP_METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "WARN", "ERROR", "CRITICAL", "FATAL")
# core._TLS_MIN_VERSION_BY_NAME が解釈できる表記
TLS_VERSIONS = tuple(
    f"{prefix}{version}"
    for prefix in ("TLS", "TLSV")
    for version in ("1", "1.0", "1.1", "1.2", "1.3")
)
_ORIGIN_TYPES = ("proxy", "fastcgi")
_BLOCK = "__is_block__"


class ConfigError(Exception):
    """設定の誤り。errors に 1 件 1 行の説明を持つ。"""

    def __init__(self, errors: list[str]):
        super().__init__("\n".join(errors))
        self.errors = errors


class _Bad:
    """解決できなかった値。検証時にその位置のパスつきで報告する。"""

    def __init__(self, message: str):
        self.message = message

    def __str__(self) -> str:
        return f"<{self.message}>"


_SKIP = _Bad("invalid")  # 報告済みの値


# ---------------------------------------------------------------------------
# HCL の文字列・式
# ---------------------------------------------------------------------------

_TEMPLATE_TOKEN_RE = re.compile(
    r"\\(?:u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)?|\$\$\{|%%\{|\$\{|%\{", re.DOTALL
)
_ENV_RE = re.compile(
    r"\$\{\s*env(?:\.([A-Za-z_]\w*)"
    r'|\(\s*"([^"\\$}]+)"\s*(?:,\s*"((?:[^"\\]|\\.)*)"\s*)?\))\s*\}'
)
_HEREDOC_RE = re.compile(r'"<<(-?)([A-Za-z_][\w-]*)\n((?:.*\n)?)[ \t]*\2"', re.DOTALL)
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}


def _short(text: str, limit: int = 60) -> str:
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    return text if len(text) <= limit else text[:limit] + "..."


def _decode_template(text: str, *, escapes: bool, env: bool = True) -> str | _Bad:
    out: list[str] = []
    pos = 0
    while match := _TEMPLATE_TOKEN_RE.search(text, pos):
        out.append(text[pos : match.start()])
        token = match.group()
        pos = match.end()
        if token in ("$${", "%%{"):
            out.append(token[1:])
        elif token.startswith("\\"):
            if not escapes:
                out.append(token)
            elif token[1:] in _ESCAPES:
                out.append(_ESCAPES[token[1:]])
            elif len(token) > 2:
                code = int(token[2:], 16)
                if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                    return _Bad(f"invalid unicode escape {token}")
                out.append(chr(code))
            else:
                return _Bad(f"invalid escape sequence {token!r}")
        else:
            found = _ENV_RE.match(text, match.start()) if env else None
            if not found:
                return _Bad(
                    f'unsupported interpolation "{_short(text[match.start() :], 30)}" '
                    '(only ${env.NAME} and ${env("NAME", "default")}; '
                    "write $${ for a literal ${)"
                )
            pos = found.end()
            name = found[1] or found[2]
            value: str | _Bad | None = os.environ.get(name)
            if value is None:
                if found[3] is None:
                    return _Bad(f'environment variable "{name}" is not set')
                value = _decode_template(found[3], escapes=True, env=False)
                if isinstance(value, _Bad):
                    return value
            out.append(value)
    out.append(text[pos:])
    return "".join(out)


def _decode_string(raw: str) -> str | _Bad:
    """python-hcl2 が返すソースのままの文字列を値にする。"""
    heredoc = _HEREDOC_RE.fullmatch(raw)
    if heredoc:
        body = heredoc[3]
        if heredoc[1]:
            lines = body.splitlines(keepends=True)
            indent = min(
                (len(s) - len(s.lstrip(" \t")) for s in lines if s.strip()),
                default=0,
            )
            body = "".join(s[indent:] if s.strip() else "\n" for s in lines)
        return _decode_template(body, escapes=False)
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        return _Bad(f"expressions are not supported: {_short(raw)}")
    if "\n" in raw:
        return _Bad("newline in quoted string (use \\n or a heredoc)")
    return _decode_template(raw[1:-1], escapes=True)


def _decode_key(raw: str) -> str:
    # 引用符の無いキーは識別子。式のキーやラベルの失敗はキー名に残して unknown key にする
    if raw.startswith(('"', "${")):
        value = _decode_string(raw)
        return str(value)
    return raw


def _decode_tree(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict = {}
        for raw_key, item in value.items():
            if raw_key == _BLOCK:
                out[_BLOCK] = True
                continue
            key = _decode_key(raw_key)
            if key in out:
                out[key] = _Bad(f'duplicate key "{key}"')
            else:
                out[key] = _decode_tree(item)
        return out
    if isinstance(value, list):
        return [_decode_tree(item) for item in value]
    if isinstance(value, str):
        return _decode_string(value)
    return value


def _duplicate_attributes(tree: Tree, source: str) -> list[str]:
    """python-hcl2 は同じ属性を後勝ちで捨てるので、構文木の段階で調べる。"""
    errors: list[str] = []
    stack = [tree]
    while stack:
        node = stack.pop()
        children = [c for c in node.children if isinstance(c, Tree)]
        stack.extend(reversed(children))
        if node.data == "body":
            attributes: set[str] = set()
            blocks: dict[str, Tree] = {}
            for child in children:
                if child.data == "block":
                    name = str(child.children[0].children[0])
                    blocks.setdefault(name, child.children[0])
                elif child.data == "attribute":
                    token = child.children[0].children[0]
                    if str(token) in attributes:
                        errors.append(
                            f'{source}:{token.line}: duplicate attribute "{token}"'
                        )
                    attributes.add(str(token))
            for name in attributes & blocks.keys():
                line = blocks[name].children[0].line
                errors.append(
                    f'{source}:{line}: "{name}" is defined as both '
                    "an attribute and a block"
                )
        elif node.data == "object":
            keys: set[str] = set()
            for child in children:
                if child.data != "object_elem":
                    continue
                tokens = list(child.children[0].scan_values(lambda _: True))
                key = "".join(str(t) for t in tokens).strip().strip('"')
                if key in keys:
                    errors.append(f'{source}:{tokens[0].line}: duplicate key "{key}"')
                keys.add(key)
    return errors


def _syntax_error(error: Exception, source: str) -> ConfigError:
    if not isinstance(error, UnexpectedInput):
        detail = _short(str(error).split("\n", 1)[0], 200)
        return ConfigError([f"{source}: syntax error: {detail}"])
    token = getattr(error, "token", None)
    if token is None:
        what = f"character {getattr(error, 'char', '')!r}"
    elif token.type == "$END":
        what = "end of file"
    else:
        what = f"token {_short(str(token), 20)!r}"
    line, column = max(error.line or 1, 1), max(error.column or 1, 1)
    return ConfigError([f"{source}:{line}:{column}: syntax error: unexpected {what}"])


def _parse_hcl(text: str, source: str) -> tuple[dict, list[str]]:
    try:
        tree = hcl2.parses_to_tree(text)
        errors = _duplicate_attributes(tree, source)
        if errors:
            raise ConfigError(errors)
        data = hcl2.serialize(
            hcl2.transform(tree),
            serialization_options=SerializationOptions(with_comments=False),
        )
    except (ConfigError, RecursionError):
        raise
    except Exception as e:
        raise _syntax_error(e, source) from e
    return _decode_tree(data), []


def _parse_json(text: str, source: str) -> tuple[dict, list[str]]:
    duplicates: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict:
        result: dict = {}
        for key, value in items:
            if key in result:
                duplicates.append(f'{source}: duplicate key "{key}"')
            result[key] = value
        return result

    try:
        data = json.loads(text, object_pairs_hook=pairs)
    except json.JSONDecodeError as e:
        raise ConfigError(
            [f"{source}:{e.lineno}:{e.colno}: syntax error: {e.msg}"]
        ) from e
    except ValueError as e:
        raise ConfigError([f"{source}: syntax error: {e}"]) from e
    return data, duplicates


# ---------------------------------------------------------------------------
# スキーマ
# ---------------------------------------------------------------------------

Path_ = tuple[str, ...]
Check = Callable[[Any, Path_, list[str]], Any]


def _error(errors: list[str], path: Path_, message: str) -> _Bad:
    errors.append(f"{' > '.join(path)}: {message}" if path else message)
    return _SKIP


def _scalar(convert: Callable[[Any], Any]) -> Check:
    """convert は値を返すか、説明つきの ValueError を投げる。"""

    def check(value: Any, path: Path_, errors: list[str]) -> Any:
        if isinstance(value, _Bad):
            return _error(errors, path, value.message)
        try:
            return convert(value)
        except (ValueError, OverflowError) as e:
            return _error(errors, path, str(e))

    return check


def _shown(value: Any) -> str:
    return _short(repr(value))


def _to_str(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(f"expected a string, got {_shown(value)}")
    if "\0" in value:
        raise ValueError("must not contain NUL")
    return value


def _to_name(value: Any) -> str:
    """空でない 1 行の文字列。"""
    text = _to_str(value)
    if not text.strip() or "\r" in text or "\n" in text:
        raise ValueError(
            f"expected a non-empty single-line string, got {_shown(value)}"
        )
    return text


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    # 環境変数から来た値は文字列になる
    if isinstance(value, str):
        candidate = value.strip().lower()
        if candidate in ("true", "1", "yes", "on"):
            return True
        if candidate in ("false", "0", "no", "off"):
            return False
    raise ValueError(f"expected true or false, got {_shown(value)}")


def _int(minimum: int, maximum: int | None = None) -> Check:
    bounds = f">= {minimum}" if maximum is None else f"{minimum}-{maximum}"

    def convert(value: Any) -> int:
        if isinstance(value, str) and re.fullmatch(r"-?\d{1,18}", value.strip()):
            value = int(value)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"expected an integer, got {_shown(value)}")
        if value < minimum or (maximum is not None and value > maximum):
            raise ValueError(f"must be {bounds}, got {value}")
        return value

    return _scalar(convert)


def _duration(*, positive: bool) -> Check:
    def convert(value: Any) -> Any:
        if not isinstance(value, (str, int, float)):
            raise ValueError(f"invalid duration: {_shown(value)}")
        seconds = parse_duration(value)
        if not math.isfinite(seconds) or (positive and seconds <= 0):
            raise ValueError(
                f"duration must be {'positive' if positive else 'finite'}, "
                f"got {_shown(value)}"
            )
        return value

    return _scalar(convert)


def _size(minimum: int = 0) -> Check:
    def convert(value: Any) -> int:
        if not isinstance(value, (str, int)):
            raise ValueError(f"invalid size: {_shown(value)}")
        size = parse_size(value)
        if size < minimum:
            raise ValueError(f"size must be >= {minimum}, got {_shown(value)}")
        return size

    return _scalar(convert)


def _enum(choices: tuple, normalize: Callable[[str], str]) -> Check:
    def convert(value: Any) -> str:
        text = _to_str(value)
        if normalize(text) not in choices:
            raise ValueError(
                f"must be one of {', '.join(choices)}; got {_shown(value)}"
            )
        return normalize(text)

    return _scalar(convert)


def _list(item: Check, *, allow_scalar: bool = True) -> Check:
    def check(value: Any, path: Path_, errors: list[str]) -> Any:
        if isinstance(value, _Bad):
            return _error(errors, path, value.message)
        if allow_scalar and isinstance(value, str):
            value = [value]
        if not isinstance(value, list):
            return _error(errors, path, f"expected a list, got {_shown(value)}")
        return [
            item(v, (*path[:-1], f"{path[-1]}[{i}]"), errors)
            for i, v in enumerate(value)
        ]

    return check


def _unwrap(value: Any, path: Path_, errors: list[str]) -> dict | None:
    """ブロック (要素 1 つのリスト) とオブジェクトのどちらも dict にする。"""
    if isinstance(value, _Bad):
        _error(errors, path, value.message)
        return None
    if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
        if len(value) > 1:
            _error(errors, path, f"may appear only once (found {len(value)})")
            return None
        value = value[0]
        # HCL のブロックにラベルが付いていると、本体が 1 段深くなる
        if _BLOCK not in value and len(value) == 1:
            label, body = next(iter(value.items()))
            if isinstance(body, dict) and _BLOCK in body:
                _error(errors, path, f'takes no label, got "{label}"')
                return None
    if not isinstance(value, dict):
        _error(errors, path, f"expected a block, got {_shown(value)}")
        return None
    return {k: v for k, v in value.items() if k != _BLOCK}


def _map(key_re: re.Pattern, key_kind: str, convert_value: Callable) -> Check:
    value_check = _scalar(convert_value)

    def check(value: Any, path: Path_, errors: list[str]) -> Any:
        data = _unwrap(value, path, errors)
        if data is None:
            return _SKIP
        out = {}
        for key, item in data.items():
            if not key_re.fullmatch(key):
                _error(errors, path, f'invalid {key_kind} "{_short(key)}"')
            elif item is not None:
                out[key] = value_check(item, (*path, f'"{key}"'), errors)
        return out

    return check


def _unknown_key(key: str, known: Any, path: Path_, errors: list[str]) -> None:
    close = difflib.get_close_matches(key, list(known), n=1)
    hint = f' (did you mean "{close[0]}"?)' if close else ""
    _error(errors, path, f'unknown key "{_short(key)}"{hint}')


def _block(spec: dict[str, Check], after: Callable | None = None) -> Check:
    def check(value: Any, path: Path_, errors: list[str]) -> Any:
        data = _unwrap(value, path, errors)
        if data is None:
            return _SKIP
        out: dict = {}
        for key, item in data.items():
            if key not in spec:
                _unknown_key(key, spec, path, errors)
            elif item is not None:  # null は未指定と同じ
                out[key] = spec[key](item, (*path, key), errors)
        if after:
            after(out, path, errors)
        return out

    return check


_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_PARAM_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_HOSTNAME_RE = re.compile(
    r"(?=.{1,253}\.?\Z)[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?"
)


def _to_header_value(value: Any) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    text = _to_str(value)
    if "\r" in text or "\n" in text:
        raise ValueError("header value must not contain CR or LF")
    return text


def _to_header_name(value: Any) -> str:
    text = _to_str(value)
    if not _TOKEN_RE.fullmatch(text):
        raise ValueError(f"invalid header name {_shown(value)}")
    return text


def _to_cidr(value: Any) -> str:
    text = _to_str(value).strip()
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError(f"invalid IP address or CIDR: {_shown(value)}") from None
    return text


def _to_ssrf_entry(value: Any) -> str:
    text = _to_str(value).strip()
    # 数字とドットだけのものは、壊れた IPv4 をホスト名として通さない
    if _HOSTNAME_RE.fullmatch(text) and not re.fullmatch(r"[0-9.]+", text):
        return text
    try:
        return _to_cidr(text)
    except ValueError:
        raise ValueError(
            f"expected an IP address, CIDR or hostname, got {_shown(value)}"
        ) from None


def _to_upstream(value: Any) -> str:
    text = _to_name(value)
    try:
        parts = urlsplit(text)
        valid = (
            parts.scheme in ("http", "https")
            and bool(parts.hostname)
            and parts.port != 0
            and not any(c.isspace() for c in text)
        )
    except ValueError:  # 不正なポートや IPv6 表記
        valid = False
    if not valid:
        raise ValueError(f"must be an http(s) URL with a host, got {_shown(value)}")
    return text


def _to_fastcgi_address(value: Any) -> str:
    text = _to_name(value)
    if text.startswith("unix:"):
        if text[5:].startswith("/"):
            return text
    else:
        match = re.fullmatch(r"(\[[0-9A-Fa-f:.%\w]+\]|[^\s:/\[\]]+):(\d{1,5})", text)
        if match and 1 <= int(match[2]) <= 65535:
            return text
    raise ValueError(f'must be "unix:/path" or "host:port", got {_shown(value)}')


def _to_front_controller(value: Any) -> str:
    text = _to_name(value)
    if not text.startswith("/"):
        raise ValueError(f'must start with "/", got {_shown(value)}')
    return text


def _to_extension(value: Any) -> str:
    text = _to_name(value).strip()
    if not text.startswith(".") or "/" in text:
        raise ValueError(f'must be an extension like ".php", got {_shown(value)}')
    return text


def _to_param_value(value: Any) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return _to_str(value)


def _require(out: dict, keys: tuple[str, ...], path: Path_, errors: list[str]) -> None:
    for key in keys:
        if key not in out:
            _error(errors, path, f'missing required key "{key}"')


def _required(*keys: str) -> Callable:
    return lambda out, path, errors: _require(out, keys, path, errors)


def _security_after(out: dict, path: Path_, errors: list[str]) -> None:
    # 制限したつもりの設定が、誰にでも公開されたまま動くのを防ぐ
    allowed = out.get("ip_allow")
    if (
        isinstance(allowed, list)
        and allowed
        and _SKIP not in allowed
        and out.get("deny_all") is not True
    ):
        _error(errors, (*path, "ip_allow"), "has no effect without deny_all = true")


def _tls_after(out: dict, path: Path_, errors: list[str]) -> None:
    if out.get("enabled") is True:
        _require(out, ("cert", "key"), path, errors)


STR = _scalar(_to_str)
NAME = _scalar(_to_name)
BOOL = _scalar(_to_bool)
TTL = _duration(positive=False)
TIMEOUT = _duration(positive=True)
PORT = _int(1, 65535)

HEADERS = _block(
    {
        "add": _map(_TOKEN_RE, "header name", _to_header_value),
        "set": _map(_TOKEN_RE, "header name", _to_header_value),
        "remove": _list(_scalar(_to_header_name)),
    }
)

LOGGING = _block(
    {
        "level": _enum(LOG_LEVELS, str.upper),
        "app_name": NAME,
        "log_dir": NAME,
        "error_log_file": NAME,
        "access_log_file": NAME,
        "max_bytes": _size(1),
        "backup_count": _int(0),
        "access_format": STR,
        "access_datefmt": STR,
        "access_logger_name": NAME,
        "output": STR,
        "format": STR,
    }
)


def _to_compression_method(value: Any) -> str:
    text = _to_str(value).strip().lower()
    if text not in SUPPORTED_COMPRESSION_METHODS:
        raise ValueError(
            f"must be one of {', '.join(SUPPORTED_COMPRESSION_METHODS)}; "
            f"got {_shown(value)}"
        )
    return text


_compression_list = _list(_scalar(_to_compression_method))


def _compression(value: Any, path: Path_, errors: list[str]) -> Any:
    # 空リストは「圧縮なし」ではなく既定値に戻ってしまう
    if value == []:
        return _error(errors, path, "must not be empty (omit it for the default)")
    return _compression_list(value, path, errors)


GLOBAL = _block(
    {
        "worker_processes": _int(1),
        "max_connections": _int(1),
        "max_connections_per_ip": _int(1),
        "timeout": TIMEOUT,
        "timeout_keepalive": TIMEOUT,
        "graceful_timeout": TTL,
        "ban_list_file": NAME,
        "max_body_size": _size(1),
        "compression_methods": _compression,
        "logging": LOGGING,
        "file_cache": _block(
            {"max_size": _size(), "max_file_size": _size(), "revalidate": TTL}
        ),
        "response_cache": _block({"max_size": _size(), "max_object_size": _size()}),
        "admin": _block({"enabled": BOOL, "socket": NAME}),
        "global": _block({"ban_list_file": NAME}),
    }
)

TLS = _block(
    {
        "enabled": BOOL,
        "cert": NAME,
        "key": NAME,
        "min_version": _enum(
            TLS_VERSIONS,
            lambda v: v.strip().upper().replace("_", ".").replace("-", "."),
        ),
    },
    _tls_after,
)

HTTP3 = _block(
    {
        "enabled": BOOL,
        "port": PORT,
        "advertise": BOOL,
        "alt_svc_max_age": _int(0),
    }
)

BACKEND = _block(
    {
        "upstream": _scalar(_to_upstream),
        "timeout": TIMEOUT,
        "headers": HEADERS,
        "rewrite_url": NAME,
        "ssrf_allow": _list(_scalar(_to_ssrf_entry)),
    },
    _required("upstream"),
)

FASTCGI = _block(
    {
        "address": _scalar(_to_fastcgi_address),
        "root": NAME,
        "index": NAME,
        "front_controller": _scalar(_to_front_controller),
        "script_extensions": _list(_scalar(_to_extension)),
        "params": _map(_PARAM_RE, "parameter name", _to_param_value),
        "connect_timeout": TIMEOUT,
        "timeout": TIMEOUT,
        "max_connections": _int(1),
        "keep_alive": BOOL,
        "check_script": BOOL,
    },
    _required("address"),
)

CACHE = _block(
    {
        "enabled": BOOL,
        "default_ttl": TTL,
        "max_ttl": TTL,
        "stale_while_revalidate": TTL,
        "stale_if_error": TTL,
        "include_query": BOOL,
        "bypass_cookies": _list(NAME),
    }
)


def _redirect_code(value: Any) -> int:
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value)
    if type(value) is not int or value not in REDIRECT_CODES:
        raise ValueError(
            f"must be one of {', '.join(map(str, REDIRECT_CODES))}; got {_shown(value)}"
        )
    return value


# 空の http3 / cache ブロックは from_dict では「未指定」扱いになるが、書いた以上は有効にする
def _enabled_block(check: Check) -> Check:
    def wrapped(value: Any, path: Path_, errors: list[str]) -> Any:
        out = check(value, path, errors)
        return {"enabled": True} if out == {} else out

    return wrapped


_REQUIRED_BLOCK = {
    "proxy": "backend",
    "fastcgi": "fastcgi",
    "raw": "respond",
    "redirect": "redirect",
}


def _route_after(out: dict, path: Path_, errors: list[str]) -> None:
    kind = out.get("type", "static")
    if isinstance(kind, _Bad):
        return
    needed = _REQUIRED_BLOCK.get(kind)
    if needed and needed not in out:
        _error(errors, path, f'route type "{kind}" requires a "{needed}" block')
    if "cache" in out and kind not in _ORIGIN_TYPES:
        _error(errors, path, '"cache" is only allowed on proxy and fastcgi routes')


ROUTE_SPEC: dict[str, Check] = {
    "type": _enum(ROUTE_TYPES, str),
    "methods": _list(_enum(HTTP_METHODS, str.upper)),
    "index": _list(STR),
    "autoindex": BOOL,
    "cache_control": _scalar(_to_header_value),
    "headers": HEADERS,
    "backend": BACKEND,
    "respond": _block(
        {"status": _int(200, 599), "body": STR}, _required("status", "body")
    ),
    "security": _block(
        {"deny_all": BOOL, "ip_allow": _list(_scalar(_to_cidr))}, _security_after
    ),
    "redirect": _block(
        {
            "url": NAME,
            "code": _scalar(_redirect_code),
        },
        _required("url", "code"),
    ),
    "fastcgi": FASTCGI,
    "cache": _enabled_block(CACHE),
    "allow_dotfiles": BOOL,
}
ROUTE = _block(ROUTE_SPEC, _route_after)


SERVER_SPEC: dict[str, Check] = {
    "host": NAME,
    "port": PORT,
    "root": NAME,
    "tls": TLS,
    "headers": HEADERS,
    "http2": BOOL,
    "http3": _enabled_block(HTTP3),
}


def _labelled(
    value: Any, kind: str, path: Path_, errors: list[str]
) -> Iterator[tuple[str | None, Any]]:
    """server / route の並びを (ラベル, 本体) にする。ラベル無しブロックは None。"""
    if isinstance(value, _Bad):
        _error(errors, (*path, kind), value.message)
        return
    for entry in value if isinstance(value, list) else [value]:
        if not isinstance(entry, dict):
            _error(errors, (*path, kind), f"expected a block, got {_shown(entry)}")
        elif _BLOCK in entry:
            yield None, entry
        else:
            yield from entry.items()


def _check_routes(
    entries: list[tuple[str | None, Any]], path: Path_, errors: list[str]
) -> list[dict]:
    routes: list[dict] = []
    seen: set[str] = set()
    for label, body in entries:
        if label is None or not label.strip():
            _error(errors, (*path, "route"), 'a path label is required: route "/path"')
            continue
        normalized = normalize_route_path(label)
        route_path = (*path, f'route "{_short(label)}"')
        if normalized in seen:
            _error(errors, route_path, f'duplicate route path "{normalized}"')
        seen.add(normalized)
        # route "a" "b" {} は本体が 1 段深くなる
        if isinstance(body, dict) and len(body) == 1:
            key, inner = next(iter(body.items()))
            if key not in ROUTE_SPEC and isinstance(inner, dict) and _BLOCK in inner:
                _error(errors, route_path, "route takes exactly one label")
                continue
        route = ROUTE(body, route_path, errors)
        if isinstance(route, dict):
            routes.append({normalized: route})
    return routes


def _check_server(
    name: str, body: Any, extra_routes: list, errors: list[str]
) -> dict | None:
    path: Path_ = (f'server "{_short(name)}"',)
    data = _unwrap(body, path, errors)
    if data is None:
        return None

    entries = list(extra_routes)
    out: dict = {}
    for key, item in data.items():
        if key == "route" and item is not None:
            entries.extend(_labelled(item, "route", path, errors))
        elif key not in SERVER_SPEC and key != "route":
            _unknown_key(key, [*SERVER_SPEC, "route"], path, errors)
        elif item is not None:
            out[key] = SERVER_SPEC[key](item, (*path, key), errors)
    routes = _check_routes(entries, path, errors)
    out["route"] = routes

    tls, http3 = out.get("tls"), out.get("http3")
    if isinstance(http3, dict) and http3.get("enabled", True) is True:
        if not isinstance(tls, _Bad) and (tls or {}).get("enabled") is not True:
            _error(errors, (*path, "http3"), "requires tls.enabled = true")
    if "root" not in out:
        for entry in routes:
            for route_path, route in entry.items():
                kind = route.get("type", "static")
                fastcgi = route.get("fastcgi")
                if kind == "static":
                    message = 'static route requires "root" in the server block'
                elif (
                    kind == "fastcgi"
                    and isinstance(fastcgi, dict)
                    and fastcgi.get("check_script", True) is True
                ):
                    # fastcgi.root があっても、スクリプトの解決には server.root を使う
                    message = (
                        'requires "root" in the server block or check_script = false'
                    )
                else:
                    continue
                _error(errors, (*path, f'route "{route_path}"'), message)
    return out


def _check_ports(servers: dict[str, dict], errors: list[str]) -> None:
    tcp: dict[int, str] = {}
    udp: dict[int, str] = {}
    for name, server in servers.items():
        port = server.get("port", 80)
        if isinstance(port, _Bad):
            continue
        http3 = server.get("http3")
        claims = [(tcp, "port", port)]
        if isinstance(http3, dict) and http3.get("enabled", True) is True:
            claims.append((udp, "HTTP/3 UDP port", http3.get("port", port)))
        for used, kind, number in claims:
            if isinstance(number, _Bad):
                continue
            if number in used:
                _error(
                    errors,
                    (f'server "{_short(name)}"',),
                    f'{kind} {number} is already used by server "{used[number]}"',
                )
            used.setdefault(number, name)


def _validate(data: dict, errors: list[str]) -> dict:
    for key in data:
        if key not in ("global", "server", "route"):
            _unknown_key(key, ("global", "server", "route"), (), errors)

    global_settings: Any = {}
    if data.get("global") is not None:
        global_settings = GLOBAL(data["global"], ("global",), errors)

    top_routes: list = []
    if data.get("route") is not None:
        top_routes = list(_labelled(data["route"], "route", (), errors))

    declared: list[tuple[str, Any]] = []
    raw_servers = data.get("server")
    if raw_servers is not None:
        for name, body in _labelled(raw_servers, "server", (), errors):
            declared.append(("default" if name is None else name, body))

    if not declared:
        _error(errors, (), "at least one server block is required")
    if top_routes and len(declared) != 1:
        _error(
            errors,
            (),
            "top-level route blocks require exactly one server "
            f"(found {len(declared)})",
        )

    servers: dict[str, dict] = {}
    seen: set[str] = set()
    for name, body in declared:
        if not name.strip():
            _error(errors, ("server",), "server name must not be empty")
        if name in seen:
            _error(errors, (f'server "{_short(name)}"',), "duplicate server name")
        seen.add(name)
        extra = top_routes if len(declared) == 1 else []
        server = _check_server(name, body, extra, errors)
        if server is not None:
            servers[name] = server
    _check_ports(servers, errors)
    return {"global": global_settings, "server": servers}


# ---------------------------------------------------------------------------
# 公開 API
# ---------------------------------------------------------------------------


def parse_config(text: str, source: str = "<config>") -> dict:
    """検証と正規化をした dict を返す。JSON にして読み直しても同じ設定になる。

    JSON の文字列は展開しない (HCL で解決済みの値をそのまま持つため)。
    """
    text = text.removeprefix("\ufeff").replace("\r\n", "\n")
    parse = _parse_json if text.lstrip().startswith("{") else _parse_hcl
    try:
        data, errors = parse(text, source)
        result = _validate(data, errors)
    except RecursionError:
        raise ConfigError([f"{source}: configuration is nested too deeply"]) from None
    if errors:
        raise ConfigError(errors)
    return result


def load_config(path: str | Path) -> AppConfig:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError([f"{path}: cannot read config file: {e}"]) from e
    return AppConfig.load(parse_config(text, str(path)))


def _unreadable(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            f.read(1)
    except (OSError, ValueError) as e:
        return getattr(e, "strerror", None) or str(e)
    return None


def check_files(config: AppConfig) -> list[str]:
    """ファイルシステムに依存する確認。問題をメッセージで返す。"""
    problems: list[str] = []

    ban_list = config.global_settings.ban_list_file
    if ban_list and (reason := _unreadable(ban_list)):
        problems.append(f"global > ban_list_file: cannot read {ban_list!r}: {reason}")

    for server in config.servers:
        where = f'server "{server.name}"'
        if server.root and not os.path.isdir(server.root):
            problems.append(f"{where} > root: not a directory: {server.root!r}")
        if server.tls.enabled:
            for key, path in (("cert", server.tls.cert), ("key", server.tls.key)):
                if reason := _unreadable(path):
                    problems.append(
                        f"{where} > tls > {key}: cannot read {path!r}: {reason}"
                    )
        for route in server.routes:
            fastcgi = route.fastcgi
            # check_script = false の root は FastCGI 側のホストにある
            if fastcgi and fastcgi.root and fastcgi.check_script:
                if not os.path.isdir(fastcgi.root):
                    problems.append(
                        f'{where} > route "{route.path}" > fastcgi > root: '
                        f"not a directory: {fastcgi.root!r}"
                    )
    return problems


def _ignores_case(directory: str) -> bool:
    """大文字と小文字を区別しないファイルシステムか。中身の 1 つで確かめる。"""
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                other = entry.name.swapcase()
                if other != entry.name:
                    path = os.path.join(directory, other)
                    return os.path.exists(path) and os.path.samefile(path, entry.path)
    except OSError:
        pass
    return False


def file_warnings(config: AppConfig) -> list[str]:
    """起動はできるが、知らないと危険な状態をメッセージで返す。"""
    warnings: list[str] = []
    for server in config.servers:
        protected = [
            route.path
            for route in server.routes
            if route.security is not None and route.security.deny_all
        ]
        if protected and server.root and _ignores_case(server.root):
            warnings.append(
                f'server "{server.name}" > root: {server.root!r} ignores letter case, '
                f"but routes do not; {', '.join(protected)} can be bypassed "
                "with a different spelling. Use a case-sensitive file system"
            )
    return warnings
