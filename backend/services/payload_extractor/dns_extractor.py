"""DNSExtractor — DNS 페이로드 파싱 (minimal binary parser)."""
import socket
import struct
from dataclasses import dataclass, field
from typing import List, Optional

_QTYPE_MAP = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
              15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
_MAX_LABEL, _MAX_NAME = 63, 255         # RFC 1035 2.3.4
_MAX_POINTERS = 16


@dataclass
class DNSResult:
    query_name: Optional[str] = None
    query_type: Optional[str] = None
    response_ips: List[str] = field(default_factory=list)
    is_nxdomain: bool = False


class DNSExtractor:
    def extract(self, payload: bytes) -> Optional[DNSResult]:
        if len(payload) < 12:
            return None
        try:
            return self._parse(payload)
        except Exception:
            return None

    def _parse(self, data: bytes) -> Optional[DNSResult]:
        txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", data, 0)
        rcode = flags & 0x000F
        is_response = bool(flags & 0x8000)

        result = DNSResult(is_nxdomain=(is_response and rcode == 3))

        offset = 12
        name_at = None
        for _ in range(qdcount):
            start, offset = offset, _skip_name(data, offset)
            if offset + 4 > len(data):
                break
            name_at = start
            qtype, qclass = struct.unpack_from("!HH", data, offset)
            offset += 4
            result.query_type = _QTYPE_MAP.get(qtype, str(qtype))
        if name_at is not None:         # 여러 개면 마지막 것만 쓴다
            result.query_name = _read_name(data, name_at)

        for _ in range(ancount):
            if offset >= len(data):
                break
            offset = _skip_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", data, offset)
            offset += 10
            if offset + rdlen > len(data):
                break
            rdata = data[offset:offset + rdlen]
            offset += rdlen
            if rtype == 1 and rdlen == 4:
                result.response_ips.append(socket.inet_ntoa(rdata))
            elif rtype == 28 and rdlen == 16:
                result.response_ips.append(socket.inet_ntop(socket.AF_INET6, rdata))

        return result


def _skip_name(data: bytes, offset: int) -> int:
    """이름 하나를 지난 자리. 포인터는 이름의 끝이라 따라가지 않는다."""
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length
    return len(data)


def _read_name(data: bytes, offset: int) -> str:
    """이름 하나. 형식에 맞지 않으면 ValueError (RFC 1035 4.1.4: 포인터는 앞에 나온 이름만 가리킨다)."""
    labels, size, hops, start = [], 0, 0, offset
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return ".".join(labels)
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            hops += 1
            if offset >= start or hops > _MAX_POINTERS:
                raise ValueError("DNS name pointer")
            start = offset
            continue
        end = offset + 1 + length
        size += 1 + length
        if end > len(data) or size > _MAX_NAME or length > _MAX_LABEL:
            break
        labels.append(data[offset + 1:end].decode("ascii", errors="replace"))
        offset = end
    raise ValueError("DNS name")
