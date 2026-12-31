"""pcap, pcapng 파일에서 패킷 기록을 차례로 꺼낸다.

파일이 중간에서 깨졌거나 잘렸으면 거기까지 꺼내고 stats 에 남긴다. 조용히 끝내면 다 읽은 것처럼 보이기 때문이다.
"""
from __future__ import annotations

import struct

_PCAPNG = b"\x0a\x0d\x0d\x0a"
_PCAP = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
         b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
_MAX_RECORD = 16 * 1024 * 1024      # 이보다 큰 기록은 길이가 깨진 것이다 (libpcap 의 상한은 256KB)
ETHERNET = 1


def read_records(f, stats: dict):
    """(시각, 데이터, 링크 종류) 를 차례로 준다. 형식 자체를 알 수 없으면 ValueError.

    stats 에 남기는 값: cut = 이 바이트 자리부터 읽지 못함, damaged = 건너뛴 기록 수.
    """
    head = f.read(4)
    if head == _PCAPNG:
        return _pcapng(f, stats)
    if head in _PCAP:
        return _pcap(f, stats, *_PCAP[head])
    raise ValueError("invalid capture header")


def _pcap(f, stats, order, divisor):
    rest = f.read(20)
    if len(rest) < 20:
        raise ValueError("capture header is cut off")
    link = struct.unpack(order + "I", rest[16:20])[0] & 0x0FFFFFFF
    unpack, at = struct.Struct(order + "IIII").unpack, 24
    while True:
        head = f.read(16)
        if not head:
            return
        if len(head) < 16:
            break
        sec, frac, size, _ = unpack(head)
        if size > _MAX_RECORD:
            break
        data = f.read(size)
        if data:
            yield sec + frac / divisor, data, link
        elif size == 0:
            stats["damaged"] = stats.get("damaged", 0) + 1      # 내용 없이 머리만 있는 기록
        if len(data) < size:
            break
        at += 16 + size
    stats["cut"] = at


def _pcapng(f, stats):
    order, at, first = _section(f, 4), 0, True
    interfaces: list[tuple[int, float, int]] = []       # (링크 종류, 시각의 눈금, 더할 초)
    f.seek(0)
    while True:
        head = f.read(8)
        if not head:
            break
        if len(head) < 8:
            stats["cut"] = at
            break
        if head[:4] == _PCAPNG:
            order = _section(f, 8) or order
            f.seek(at + 8)
            interfaces = []
        kind, size = struct.unpack(order + "II", head)
        if size < 12 or size % 4 or size > _MAX_RECORD:
            stats["cut"] = at
            break
        body = f.read(size - 8)
        if len(body) < size - 8 or body[-4:] != head[4:]:       # 길이는 앞뒤에 똑같이 적힌다
            stats["cut"] = at
            break
        at += size
        body = body[:-4]
        if kind == 1 and len(body) >= 8:
            interfaces.append((struct.unpack_from(order + "H", body)[0], *_clock(order, body[8:])))
        elif kind in (2, 6) and len(body) >= 20:
            which, high, low, captured = struct.unpack_from(order + ("IIII" if kind == 6 else "HxxIII"), body)
            if which >= len(interfaces) or 20 + captured > len(body) or not captured:
                if not interfaces and first:
                    raise ValueError("no interface description before the first packet")
                stats["damaged"] = stats.get("damaged", 0) + 1
                continue
            link, tick, offset = interfaces[which]
            first = False
            yield offset + ((high << 32) | low) / tick, body[20:20 + captured], link
        elif kind in (1, 2, 3, 6):          # 3 은 시각이 없는 기록이라 순서를 알 수 없다
            stats["damaged"] = stats.get("damaged", 0) + 1
    if not interfaces and first:
        raise ValueError("no packets in the capture")


def _section(f, skip: int) -> str:
    """구역 머리의 바이트 순서. 읽은 자리는 부른 쪽에서 되돌린다."""
    mark = f.read(12 - skip)[-4:]
    if mark == b"\x4d\x3c\x2b\x1a":
        return "<"
    if mark == b"\x1a\x2b\x3c\x4d":
        return ">"
    if skip == 4:
        raise ValueError("unknown byte order")
    return ""


def _clock(order: str, options: bytes) -> tuple[float, int]:
    """인터페이스에 적힌 시각의 눈금(1초를 몇으로 나누는지)과 더할 초."""
    tick, offset, i = 1e6, 0, 0
    while i + 4 <= len(options):
        code, n = struct.unpack_from(order + "HH", options, i)
        value = options[i + 4:i + 4 + n]
        if code == 0 or len(value) < n:
            break
        if code == 9 and n == 1:
            tick = float((2 if value[0] & 0x80 else 10) ** (value[0] & 0x7F))
        elif code == 14 and n == 8:
            offset = struct.unpack(order + "q", value)[0]
        i += 4 + (n + 3) // 4 * 4
    return tick, offset
