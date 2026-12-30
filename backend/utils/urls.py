"""주소(URL) 나누기. 파이썬 버전이 달라도 같은 것을 받아들이고 같은 것을 거절한다."""
import ipaddress
import re
from urllib.parse import SplitResult, urlsplit

_LEADING = "".join(map(chr, range(0x21)))       # 앞의 제어 문자와 빈칸. 브라우저도 버린다
_BRACKETED = re.compile(r"\[([0-9A-Fa-f:.]{2,45})\](?::[0-9]*)?")


def split_url(url: str) -> SplitResult:
    """urlsplit 과 같다. 다만 대괄호 안이 올바른 IPv6 가 아니면 ValueError.

    파이썬 3.10.11 의 urlsplit 은 [아무 글자] 도 호스트로 받아들인다. 뒤에 나온 버전은 거절한다.
    """
    parts = urlsplit(url.lstrip(_LEADING))
    host = parts.netloc.rpartition("@")[2]
    if "[" in parts.netloc or "]" in parts.netloc:
        m = _BRACKETED.fullmatch(host)
        if not m or parts.netloc.count("[") != 1 or parts.netloc.count("]") != 1:
            raise ValueError("Invalid IPv6 URL")
        ipaddress.IPv6Address(m[1])
    return parts
