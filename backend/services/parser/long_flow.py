"""앞 200개 뒤에 이어지는 통신을 연결마다(DNS 는 질의마다) 따로 모은다.

세션 화면이 쓰는 저장(세션당 앞 200개)은 그대로 두고, 판정에 쓸 것만 여기에 둔다. 정상으로 끝난 연결과 질의는
세기만 하고 버리고, 문제가 있거나 판단하지 못한 것만 남긴다. 모두 합친 메모리는 Budget 으로 묶는다.
"""
from __future__ import annotations

import struct
from array import array
from collections import Counter
from types import SimpleNamespace

from services.parser.flow_tail import FlowTail, PortReuse
from services.payload_extractor.dns_extractor import DNSExtractor

_MAX_PACKETS = 200          # 연결 하나에서 그대로 두는 패킷 수. 그 뒤는 FlowTail 이 요약한다
KEEP_SAME = 5               # 모양이 같은 문제는 한 세션에서 이만큼만 남기고 나머지는 센다
_KEEP_QUERIES = 300
BASE_BYTES = 3_000          # 세션마다 드는 기본 값
_TAIL_BYTES = 18_500        # 재어 본 값 (읽는 중 약 18KB)
_FORGET_S = 30.0            # DNS 질의의 답을 기다리는 가장 긴 시간
_SAME_LOOKUP_S = 15.0
_extractor = DNSExtractor()


class Budget:
    """캡처 하나의 판정용 보관이 쓰는 메모리의 상한. 넘으면 새로 보관하지 않고 못 봤다고 알린다."""

    LIMIT = 256 * 1024 * 1024

    def __init__(self, limit: int | None = None):
        self.left = self.LIMIT if limit is None else limit

    def take(self, n: int) -> bool:
        if n > self.left:
            return False
        self.left -= n
        return True

    def give(self, n: int) -> None:
        self.left += n


def _size(p) -> int:
    return 520 + len(p.payload_hex)


class Part:
    """남겨 둔 연결 하나."""

    __slots__ = ("packets", "tail", "end", "base", "shape", "size", "cut")

    def __init__(self, packets, tail, end, base, shape=None, size=0, cut=False):
        self.packets, self.tail, self.end = packets, tail, end      # end: 다음 연결이 시작된 시각. None 이면 캡처의 끝
        self.base = base            # 첫 패킷의 저장 순번. 저장되지 않은 연결이면 None
        self.shape, self.size = shape, size
        self.cut = cut              # 한도에 걸려 여기까지만 봄


class LongFlow:
    """TCP 세션 하나의 200개째부터."""

    def __init__(self, stored: list, ends: tuple, budget: Budget):
        self.budget = budget
        self.session = SimpleNamespace(session_id="", src_ip=ends[0], dst_ip=ends[1], src_port=ends[2], dst_port=ends[3], meta=None)
        self.parts: list[Part] = []
        self.same: Counter = Counter()          # 모양 -> 그 모양의 연결 수
        self.last_ts: dict = {}                 # 모양 -> 마지막으로 본 시각
        self.ok = self.connected = 0            # 버린 연결 가운데 정상인 것, 연결된 것
        self.dropped = 0                        # 세기만 하고 버린 연결
        self.data = self.resent = 0
        self.unseen = False                     # 한도에 걸려 뒷부분을 보지 못함
        self.head = 0                           # 상한에 걸릴 때 이어지던 연결의 저장 순번
        self._fresh()
        self.replaying = True
        for p in stored:
            self._append(p)
        self.replaying = False
        self.head_ts = self.cur[0].ts
        self.base = self.head

    def _fresh(self) -> None:
        self.reuse, self.maybe_at, self.synack = PortReuse(), None, None
        self.cur, self.tail, self.size, self.base = [], None, 0, None

    def add(self, p) -> None:
        if self.unseen:
            return
        if self.tail is None:
            if not self._pay(_size(p)):
                return
            self._append(p)
            if len(self.cur) > _MAX_PACKETS:
                if not self._pay(_TAIL_BYTES):
                    return
                more, self.cur = self.cur[_MAX_PACKETS:], self.cur[:_MAX_PACKETS]
                self.tail = FlowTail(self.cur)
                for q in more:
                    self._follow(q)
            return
        self._follow(p)

    def _follow(self, p) -> None:
        tail = self.tail
        if tail is None:                        # 바로 앞 패킷에서 새 연결로 넘어갔다
            self._append(p)
            return
        tail.add(p)
        if tail.reopened:
            later = tail.syns + ([] if any(q is p for q in tail.syns) else [p])
            self._close(self.cur, tail, later[0].ts)
            self._fresh()
            for q in later:
                if self._pay(_size(q)):
                    self._append(q)

    def _pay(self, n: int) -> bool:
        if self.budget.take(n):
            self.size += n
            return True
        if self.cur:                        # 본 데까지는 판정한다
            self.parts.append(Part(self.cur[:_MAX_PACKETS], self.tail, self.cur[-1].ts, self.base, cut=True))
        self.unseen, self.cur, self.tail = True, [], None
        return False

    def _append(self, p) -> None:
        cut = self._boundary(p)
        self.cur.append(p)
        if cut:
            old, new = self.cur[:cut], self.cur[cut:]
            if self.replaying:
                self.head += cut
            else:
                size, self.size = self.size, sum(map(_size, new))
                self._close(old, None, new[0].ts, size - self.size)
                self.base = None
            self.cur = new

    def _boundary(self, p) -> int | None:
        """p 를 보고 새 연결이 시작된 것을 알았으면 그 연결의 첫 패킷 자리."""
        flags, here = p.flags, len(self.cur)
        if "SYN" in flags and "ACK" not in flags:
            what = self.reuse.judge(p)
            if what == "maybe" and self.maybe_at is None:
                self.maybe_at = here
            elif what == "maybe" and p.seq != self.cur[self.maybe_at].seq:
                cut = self.maybe_at             # 앞의 SYN 은 답 없이 끝난 연결이고, 또 새로 접속했다
                self._begin(p)
                return cut
            elif what == "new":
                cut = here if self.maybe_at is None else self.maybe_at
                self._begin(p)
                return cut
            elif what == "again" and self.reuse.syn is None:
                self.reuse.start(p)
            return None
        if self.maybe_at is not None:
            m, cut = self.cur[self.maybe_at], self.maybe_at
            follows = (m.seq + 1) & 0xFFFFFFFF
            if p.direction != m.direction and p.ack == follows and ("SYN" in flags or "RST" in flags) \
                    or "SYN" not in flags and "RST" not in flags and p.direction == m.direction and p.seq == follows:
                self._begin(m)
                self._feed(p)
                return cut
            if "SYN" not in flags and "RST" not in flags and p.direction == m.direction:
                self.maybe_at = None            # 앞 연결이 이어진다. SYN 은 길 잃은 옛 패킷이었다
        if "SYN" in flags and self.synack not in (None, p.seq) and self.reuse.open \
                and (self.reuse.syn is None or p.ack != (self.reuse.syn[1] + 1) & 0xFFFFFFFF):
            self.reuse, self.synack, self.maybe_at = PortReuse(), p.seq, None        # 새 연결의 SYN 이 캡처에 없다
            return here
        self._feed(p)
        return None

    def _begin(self, syn) -> None:
        self.reuse.start(syn)
        self.maybe_at = self.synack = None

    def _feed(self, p) -> None:
        if "SYN" in p.flags and self.synack is None:
            self.synack = p.seq
        self.reuse.feed(p)

    def _close(self, packets, tail, end, size=None) -> None:
        """끝난 연결 하나를 판정해 보고, 남길지 세기만 할지 정한다."""
        from services.diagnosis.tcp_rules import analyze_part  # noqa: PLC0415  (순환 참조를 피한다)
        size = self.size if size is None else size
        if tail is not None:
            tail.finish()
        r = analyze_part(self.session, packets, tail, end, {}, first=False)
        flags = (r.one_way, r.mid_capture, r.capture_loss, r.unclear, r.truncated, bool(r.syn_lost))
        shape = None if r.judged and r.connected_n and not r.observations and not any(flags) else \
            (tuple(sorted({(o.kind, o.confidence, o.side) for o in r.observations})), flags, r.judged)
        if shape is not None:
            self.same[shape] += 1
            self.last_ts[shape] = packets[-1].ts
            if self.same[shape] <= KEEP_SAME:
                self.parts.append(Part(packets, tail, end, self.base, shape, size))
                return
        self.budget.give(size)
        self.dropped += r.connections
        self.ok += r.fine_n
        self.connected += r.connected_n
        self.data += r.data_packets
        self.resent += len(r.retransmits) + r.tail_resent

    def finish(self) -> None:
        if self.unseen:
            return
        if self.tail is not None:
            self.tail.finish()
            if self.tail.reopened:              # 마지막에 온 SYN 은 답을 받지 못한 새 연결이었다
                later = self.tail.syns
                self._close(self.cur, self.tail, later[0].ts)
                self._fresh()
                self.cur = later
        elif self.maybe_at is not None:
            old, new = self.cur[:self.maybe_at], self.cur[self.maybe_at:]
            self._close(old, None, new[0].ts)
            self.cur, self.base = new, None
        self.parts.append(Part(self.cur, self.tail, None, self.base))
        self.cur, self.tail, self.reuse = [], None, None


class Query:
    """저장되지 않은 DNS 질의 하나."""

    __slots__ = ("key", "fwd", "sent", "reply", "replies")

    def __init__(self, key, fwd, ts):
        self.key, self.fwd, self.sent = key, fwd, array("d", (ts,))
        self.reply, self.replies = None, 0      # reply: (시각, rcode, 주소들)


class LongDns:
    """한 포트로 오래 쓰는 UDP DNS 의 200개째부터."""

    def __init__(self, stored: list, budget: Budget):
        self.budget = budget
        self.kept: list[Query] = []
        self.pending: dict[tuple, Query] = {}   # 답을 기다리는 질의
        self.late: dict[tuple, Query] = {}      # 저장된 부분에서 답을 받지 못한 질의의 뒷이야기
        self.late_at: dict[tuple, float] = {}   # 그 질의를 마지막으로 보낸 시각. 지우면 더 잇지 않는다
        self.answered: dict[tuple, Query] = {}  # 남긴 질의 중 답을 받은 것. 답이 또 오는지 본다
        self.good: dict[str, array] = {}        # 이름 -> 답을 얻은 시각들
        self.bad_at: dict[str, float] = {}      # 이름 -> 답 없이 끝난 마지막 질의의 시각
        self.ips: set = set()
        self.total = self.lost = self.folded = 0        # 버린 질의 수, 그중 사라진 것, 답을 받은 것
        self.more = 0                           # 남기지 못한 문제 질의 수
        self.more_until = 0.0
        self.unseen = False
        for p in stored:
            got = read_dns(p)
            if got and not got[1]:
                self.late[got[0]] = Query(got[0], p.direction == "fwd", p.ts)
                del self.late[got[0]].sent[:]
                self.late_at[got[0]] = p.ts
            elif got:
                self.late.pop(got[0], None)
                self.late_at.pop(got[0], None)
        self._pay(500 * len(self.late))

    def add(self, p) -> None:
        if self.unseen:
            return
        got = read_dns(p)
        if got is None:
            return
        key, is_reply, rcode, ips = got
        q = self.late[key] if key in self.late_at else self.pending.get(key)
        if not is_reply:
            if q is not None and q.reply is None and p.ts - (q.sent[-1] if q.sent else self.late_at[key]) > _SAME_LOOKUP_S:
                if self.late_at.pop(key, None) is None:
                    self._keep(self.pending.pop(key))
                q = None                        # 한참 뒤에 같은 번호로 또 물은 것은 새 질의다
            elif q is not None and q.reply is not None:
                self.late_at.pop(key, None)
            if q is not None and q.reply is None:
                if (not q.sent or p.ts - q.sent[-1] > 0.01) and self._pay(8):
                    q.sent.append(p.ts)
                return
            if not self._pay(500 + len(key[1])):
                return
            self.pending[key] = Query(key, p.direction == "fwd", p.ts)
            while self.pending:
                old = next(iter(self.pending.values()))
                if p.ts - old.sent[-1] < _FORGET_S and len(self.pending) < 4096:
                    break
                self._keep(self.pending.pop(old.key))
            return
        if q is None:
            q = self.answered.get(key)
            if q is not None and p.ts - q.reply[0] > 0.01:
                q.replies += 1
            return
        if q.reply is not None:
            q.replies += p.ts - q.reply[0] > 0.01
            return
        q.reply, q.replies = (p.ts, rcode, ips), 1
        if self.pending.pop(key, None) is None:
            return                              # 저장된 질의의 답
        name = key[1]
        if rcode == 0 and len(q.sent) == 1 and p.ts - q.sent[0] < 1.0 and q.sent[0] - self.bad_at.get(name, -1e9) > _SAME_LOOKUP_S \
                and not any(o.key[1] == name for o in self.pending.values()):
            self.total += 1
            self.folded += 1
            if name not in self.good and not self._pay(200 + len(name)) or not self._pay(8):
                return
            self.budget.give(500 + len(name))
            self.good.setdefault(name, array("d")).append(p.ts)
            if len(self.ips) < 10_000:
                self.ips.update(ips)
            return
        self._keep(q)

    def _pay(self, n: int) -> bool:
        if not self.budget.take(n):
            self.unseen = True
        return not self.unseen

    def _keep(self, q: Query) -> None:
        if q.reply is None:
            self.bad_at[q.key[1]] = q.sent[-1]
        if len(self.kept) < _KEEP_QUERIES:
            self.kept.append(q)
            if q.reply is not None:
                self.answered[q.key] = q
            return
        self.budget.give(500 + len(q.key[1]) + 8 * (len(q.sent) - 1))
        self.total += len(q.sent)
        self.lost += len(q.sent) - (q.reply is not None)
        self.folded += q.reply is not None
        self.more += 1
        self.more_until = q.sent[-1]

    def finish(self) -> None:
        for q in () if self.unseen else self.pending.values():
            self._keep(q)
        self.pending, self.answered, self.bad_at, self.late_at = {}, {}, {}, {}


def read_dns(p, tcp: bool = False):
    """(질의를 가리키는 값, 답인가, rcode, 주소들). DNS 가 아니면 None."""
    try:
        data = bytes.fromhex(p.payload_hex)
    except ValueError:
        return None
    if tcp:
        data = data[2:]                         # TCP DNS 는 앞에 길이 2바이트
    if len(data) < 12:
        return None
    txid, flags = struct.unpack_from("!HH", data, 0)
    res = _extractor.extract(data)
    if not res or not res.query_name:
        return None
    return (txid, res.query_name.lower(), res.query_type or ""), bool(flags & 0x8000), flags & 0x0F, res.response_ips
