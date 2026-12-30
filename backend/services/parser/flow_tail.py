"""저장 상한(연결당 200개) 뒤의 패킷에서 재전송을 센다. 패킷은 저장하지 않는다.

연결 하나가 쓰는 메모리는 고정이다: 방향별 빈자리 16개, 최근 패킷 요약 32개, 숫자 몇 개.
"""
from __future__ import annotations

from collections import deque

_MAX_HOLES = 16
_MAX_RECENT = 32
_DUP_S = 0.010      # 같은 패킷이 이 안에 또 보이면 중복 캡처(미러링, any 인터페이스)
_REORDER_S = 0.020  # 빈자리가 이보다 빨리 채워지면 손실이 아니라 순서가 바뀐 것

_M32 = 0xFFFFFFFF


def _gt(a: int, b: int) -> bool:
    return 0 < ((a - b) & _M32) < 0x80000000


class FlowTail:
    """add() 는 그 패킷이 다시 보낸 데이터면 True. data·resent 는 만든 뒤에 본 것만 센다."""

    __slots__ = ("data", "resent", "top", "holes", "recent", "closed")

    def __init__(self, stored: list):
        self.top: dict[str, int | None] = {"fwd": None, "rev": None}
        self.holes = {"fwd": deque(maxlen=_MAX_HOLES), "rev": deque(maxlen=_MAX_HOLES)}  # (시작, 끝, 본 시각)
        self.recent: deque = deque(maxlen=_MAX_RECENT)
        self.closed = {"fwd": False, "rev": False}      # window 0 을 알린 상태
        self.data = self.resent = 0
        for p in stored:
            self.add(p)
        self.data = self.resent = 0

    def add(self, p) -> bool:
        if p.proto != "TCP" or "RST" in p.flags:
            return False
        d, seq = p.direction, p.seq
        if "SYN" in p.flags:
            self.top[d] = (seq + 1) & _M32
            self.holes[d].clear()
            self.closed[d] = False
            return False
        self.closed[d] = p.window == 0
        n = max(p.payload_len, p.wire_payload_len)
        if n <= 0:
            return False
        top = self.top[d]
        peer_closed = self.closed["rev" if d == "fwd" else "fwd"]
        if n == 1 and top is not None and (seq == (top - 1) & _M32 or peer_closed):
            return False                                # keep-alive, zero-window probe
        key = (d, seq, p.ack, p.flags, n, p.ip_id, p.window)
        behind = top is not None and _gt(top, seq)
        if behind and any(k == key and 0 <= p.ts - ts < _DUP_S for k, ts in self.recent):
            return False
        self.recent.append((key, p.ts))
        self.data += 1
        end = (seq + n) & _M32
        resent = False
        if behind:
            resent = not peer_closed and self._fill(d, seq, end, p.ts)
        elif top is not None and seq != top:
            self.holes[d].append((top, seq, p.ts))
        if top is None or _gt(end, top):
            self.top[d] = end
        self.resent += resent
        return resent

    def _fill(self, d: str, seq: int, end: int, ts: float) -> bool:
        """지나간 자리에 온 데이터가 다시 보낸 것인가. 빈자리를 채웠으면 남은 자리만 남긴다."""
        holes = self.holes[d]
        for i, (a, b, seen) in enumerate(holes):
            if not _gt(a, seq) and _gt(b, seq):
                del holes[i]
                if _gt(seq, a):
                    holes.append((a, seq, seen))
                if _gt(b, end):
                    holes.append((end, b, seen))
                return ts - seen >= _REORDER_S
        return True
