"""request-target の正規化。

ルーティングとアクセス制御は decoded、upstream への転送は raw を使う。
両者を同じセグメント列から作り、制御をすり抜ける解釈のずれを防ぐ。
"""

import re
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

from .protocol import HttpError

_ENCODED_SEPARATOR_RE = re.compile(r"%2f|%5c", re.IGNORECASE)


@dataclass(frozen=True)
class RequestTarget:
    decoded: str  # percent-decode 済み。末尾スラッシュなし ("/" を除く)
    raw_segments: tuple[str, ...]  # エンコードされたままのセグメント
    trailing_slash: bool
    query: str

    @property
    def raw_path(self) -> str:
        return self.raw_path_after(0)

    def raw_path_after(self, count: int) -> str:
        """decoded の先頭 count セグメントを除いた、エンコード済みのパス。

        ルートは %2F も区切りとみなして選ぶので、除くときも同じ数え方をする。
        raw のセグメント数で数えると "/api%2Fx/admin" が "/admin" になる。
        """
        rest = self.raw_segments
        while count > 0 and rest:
            parts = [part for part in _ENCODED_SEPARATOR_RE.split(rest[0]) if part]
            if len(parts) <= count:
                count -= len(parts)
                rest = rest[1:]
            else:
                rest = ("%2F".join(parts[count:]), *rest[1:])
                count = 0
        path = "/" + "/".join(rest)
        return path + "/" if rest and self.trailing_slash else path


def extract_absolute_uri_path(target: str) -> str:
    """absolute-form なら authority より後ろだけを返す。"""
    if target.startswith("/"):
        return target
    scheme_idx = target.find("://")
    if scheme_idx <= 0:
        raise HttpError(400, "INVALID_REQUEST_TARGET")
    rest = target[scheme_idx + 3 :]
    for idx, char in enumerate(rest):
        if char == "/":
            return rest[idx:]
        if char in "?#":
            return "/" + rest[idx:]
    return "/"


def _decode_segment(raw: str) -> str:
    if "%" not in raw:
        return raw
    decoded = unquote_to_bytes(raw).decode("utf-8", errors="surrogateescape")
    if "\x00" in decoded:
        raise HttpError(400, "NUL_IN_PATH")
    return decoded


def parse_target(target: str) -> RequestTarget:
    """request-target を分解する。ルートより上に出るパスは HttpError(400)。"""
    target = extract_absolute_uri_path(target or "/")
    target = target.partition("#")[0]
    path, _, query = target.partition("?")

    raw_parts = path.split("/")
    raw_segments: list[str] = []
    decoded_segments: list[str] = []
    for raw in raw_parts:
        decoded = _decode_segment(raw)
        if decoded in ("", "."):
            continue
        if decoded == "..":
            if not raw_segments:
                raise HttpError(400, "PATH_ESCAPES_ROOT")
            raw_segments.pop()
            decoded_segments.pop()
            continue
        if "/" in decoded or "\\" in decoded:
            # %2F や %5C の中に dot segment を隠すと、upstream だけが解釈してしまう
            inner = decoded.replace("\\", "/").split("/")
            if ".." in inner or "." in inner:
                raise HttpError(400, "ENCODED_DOT_SEGMENT")
        # ブラウザは "/\\host" を別ホストと解釈するので、"\\" のまま外へ出さない
        raw_segments.append(raw.replace("\\", "%5C"))
        decoded_segments.append(decoded)

    # "%2Fadmin" のようなセグメントも、復号後の区切りとしてルートと照合する
    joined = "/".join(decoded_segments).replace("\\", "/")
    decoded_path = "/" + "/".join(part for part in joined.split("/") if part)
    last = _decode_segment(raw_parts[-1])
    return RequestTarget(
        decoded=decoded_path,
        raw_segments=tuple(raw_segments),
        trailing_slash=bool(raw_segments) and last in ("", ".", ".."),
        query=query,
    )
