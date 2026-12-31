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
