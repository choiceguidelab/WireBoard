"""주소 형식을 엄격하게 확인한다."""
import ipaddress
import re
from urllib.parse import SplitResult, urlsplit

_LEADING = "".join(map(chr, range(0x21)))       # 앞의 제어 문자와 빈칸. 브라우저도 버린다
_BRACKETED = re.compile(r"\[([0-9A-Fa-f:.]{2,45})\](?::[0-9]*)?")


def split_url(url: str) -> SplitResult:
    """URL 을 나눈다. 주소 형식이 맞지 않으면 ValueError."""
    parts = urlsplit(url.lstrip(_LEADING))
    host = parts.netloc.rpartition("@")[2]
    if "[" in parts.netloc or "]" in parts.netloc:
        m = _BRACKETED.fullmatch(host)
        if not m or parts.netloc.count("[") != 1 or parts.netloc.count("]") != 1:
            raise ValueError("Invalid IPv6 URL")
        ipaddress.IPv6Address(m[1])
    return parts


_WRAPPED = re.compile(r"(?:(view-source|blob|filesystem):[\x00-\x20]*)+", re.I)       # 겹쳐 있으면 하나만 적는다
_WEB = re.compile(r"(https?|wss?|ftp):/*", re.I)            # 브라우저는 빗금의 수와 상관없이 읽는다
_OTHER = re.compile(r"([a-z][a-z0-9+.-]*):(//)?", re.I)
_CONTENT = {"data", "javascript", "mailto", "tel", "sms", "file", "about"}
# 글자를 %3F 처럼 바꾸거나, 그것을 %253F 처럼 또 바꾼 것도 같은 글자로 본다
_CUT = re.compile(r"[?#]|%(?:25)*(?:3f|23)", re.I)
_VALUES = re.compile(r"(?:;|%(?:25)*3b)[^/]*", re.I)               # 조각마다 붙는 ;이름=값
_AT, _COLON = re.compile(r"@|%(?:25)*40", re.I), re.compile(r":|%(?:25)*3a", re.I)
_HOST = re.compile(r"[\w.-]+(?::\d*)?|\[[^\[\]/@]*\](?::\d*)?|")
HIDDEN = "…"                                                # 읽을 수 없어 적지 않은 부분


def plain_text(value) -> str:
    """파일에서 읽은 글자. 글자가 아니면 빈 값이고, 짝이 없는 유니코드 글자는 \\ufffd 로 바꾼다."""
    return re.sub("[\ud800-\udfff]", "\ufffd", value) if isinstance(value, str) else ""


def _without_login(part: str) -> str:
    """경로 한 조각에 든 이름:비밀번호@ 를 뺀다. 마지막 @ 를 찾고 그 앞에 : 이 있으면 @ 까지 자른다."""
    at = None
    for at in _AT.finditer(part):
        pass
    return part[at.end():] if at and _COLON.search(part, 0, at.start()) else part


def public_url(url: str) -> tuple[str, str]:
    """(보여 줘도 되는 주소, ? 뒤의 값). 주소에서 로그인 값과 ? # ; 뒤의 값을 뺀다. 보통이 아닌 모양은 읽을 수 있는 데까지만 남긴다."""
    rest = re.sub(r"[\t\r\n]", "", url.lstrip(_LEADING)).replace("\\", "/")
    prefix = ""
    if m := _WRAPPED.match(rest):
        prefix, rest = f"{m[1].lower()}:", rest[m.end():]
    m = _CUT.search(rest)
    head, tail = (rest[:m.start()], rest[m.start():]) if m else (rest, "")
    query = tail[1:].split("#", 1)[0] if tail.startswith("?") else ""
    if m := _WEB.match(head):
        scheme, head = f"{m[1].lower()}://", head[m.end():]
    elif head.startswith("//"):
        scheme, head = "//", head[2:]
    elif (m := _OTHER.match(head)) and (m[2] or not re.match(r"\d*(?:/|$)", head[m.end():])):
        if not m[2]:                    # data:, mailto: 처럼 뒤가 모두 내용인 것
            name = m[1].lower()
            if re.fullmatch(r"about:[a-z]+", head, re.I):
                return prefix + head, ""
            if name in _CONTENT or "@" not in head.partition("/")[0]:
                return f"{prefix}{name}:{HIDDEN}", ""
            scheme = ""                 # 이름:비밀번호@서버
        else:
            scheme, head = f"{m[1].lower()}://", head[m.end():]
    else:
        scheme = ""
    host, slash, path = head.partition("/")
    if scheme or "@" in host:
        host = _VALUES.sub("", host.rpartition("@")[2])
        if not _HOST.fullmatch(host):
            host = HIDDEN
    parts = [_without_login(_VALUES.sub("", x)) for x in path.split("/")]
    for i in range(1, len(parts)):
        if not parts[i - 1]:            # 경로에 든 다른 주소의 // 뒤
            parts[i] = parts[i].rpartition("@")[2]
    path = "/".join(parts)
    return prefix + scheme + host + slash + path, query


def url_path(public: str) -> str:
    """public_url 로 정리한 주소에서 서버 이름을 뺀 경로."""
    m = re.match(r"(?:[a-z-]+:)?(?:[a-z][a-z0-9+.-]*:)?//[^/]*(/.*)?$", public, re.I | re.S)
    return (m[1] or "/") if m else public
