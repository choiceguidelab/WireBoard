"""앞 200개 뒤에 이어지는 통신을 연결마다(DNS 는 질의마다) 따로 모은다.

세션 화면이 쓰는 저장(세션당 앞 200개)은 그대로 두고, 판정에 쓸 것만 여기에 둔다. 정상으로 끝난 연결과 질의는
세기만 하고 버리고, 문제가 있거나 판단하지 못한 것만 남긴다. 모두 합친 메모리는 Budget 으로 묶는다.
"""
from __future__ import annotations

import struct
from array import array
from collections import Counter, deque
from types import SimpleNamespace

from services.parser.flow_tail import FlowTail, PortReuse
from services.payload_extractor.dns_extractor import DNSExtractor

_MAX_PACKETS = 200          # 연결 하나에서 그대로 두는 패킷 수. 그 뒤는 FlowTail 이 요약한다
KEEP_SAME = 5               # 모양이 같은 문제는 한 세션에서 이만큼만 남기고 나머지는 센다
_KEEP_QUERIES = 300
_KEEP_KIND = 20
_KEEP_SILENT = 200          # 답을 받지 못한 접속을 하나씩 적는 수
BASE_BYTES = 4_000          # 세션마다 드는 기본 값
_TAIL_BYTES = 18_500        # 재어 본 값 (읽는 중 약 18KB)
_FORGET_S = 30.0            # DNS 질의의 답을 기다리는 가장 긴 시간
_SAME_LOOKUP_S = 15.0
ASK_PORTS = {123, 161, 500, 1812, 1813}         # 답이 와야 정상인 UDP 서비스
ASK_TIMES, ASK_WAIT_S = 3, 3.0                  # 잘 되던 통신에서 이만큼 이어서 답이 없으면 끊긴 것으로 본다
_NAME_BYTES = 200           # 이름 하나를 열쇠로 적어 두는 데 드는 값
_IP_BYTES = 130
_extractor = DNSExtractor()


class Budget:
    """캡처 하나의 판정용 보관이 쓰는 메모리의 상한. 넘으면 새로 보관하지 않고 못 봤다고 알린다."""

    LIMIT = 256 * 1024 * 1024
    MAX_IPS = 100_000       # 이름의 답으로 얻은 주소는 캡처 전체에서 이만큼만 적는다

    def __init__(self, limit: int | None = None):
        self.left = self.LIMIT if limit is None else limit
        self.ips_left = self.MAX_IPS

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
        self.rest = None                        # 세기만 하고 버린 연결들의 수 (FlowResult)
        self.starts, self.silent = array("d"), array("d")        # 끝난 접속들의 FlowResult.starts, silent (넷씩 이어서)
        self.in_row = False                     # 바로 앞의 접속이 답을 받지 못함
        self.given_up: deque = deque(maxlen=16)         # 답 없이 끝난 접속이 기다리던 확인 번호
        self.late_reply = 0
        self.unseen = False                     # 한도에 걸려 뒷부분을 보지 못함
        self.head = 0                           # 상한에 걸릴 때 이어지던 연결의 저장 순번
        self._fresh()
        self.replaying = True
        for p in stored:
            self._append(p)
        self.replaying = False
        if self.head:
            self._remember(stored[:self.head], None, self.cur[0].ts)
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
        if self.given_up and "SYN" in flags and "ACK" in flags and p.ack in self.given_up:
            self.given_up.remove(p.ack)
            self.late_reply += 1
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
        size = self.size if size is None else size
        if tail is not None:
            tail.finish()
        r = self._remember(packets, tail, end, first=False)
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
        r.tail_resent += len(r.retransmits)
        if self.rest is None:
            self.rest = type(r)()
        self.rest.add_counts(r)

    def _remember(self, packets, tail, end, first=True):
        """끝난 연결을 판정하고, 답을 받지 못한 접속이 이어지는지 적어 둔다."""
        from services.diagnosis.tcp_rules import analyze_part  # noqa: PLC0415  (순환 참조를 피한다)
        r = analyze_part(self.session, packets, tail, end, {}, first=first, final=False)
        if r.silent and not r.starts and self.in_row and len(self.silent) >= 4 * _KEEP_SILENT:
            self.silent[-3] = r.silent[-1][1]           # 연결된 적 없이 길게 이어지면 마지막 것에 합친다
            self.silent[-1] += len(r.silent)
        elif self.budget.take(8 * len(r.starts) + 32 * len(r.silent)):
            self.starts.extend(r.starts)
            for one in r.silent:
                self.silent.extend(one)
        self.in_row = bool(r.silent) and not r.starts
        self.late_reply += r.late_reply_n
        if r.silent and packets[-1].ts == r.silent[-1][1]:
            self.given_up.append((packets[-1].seq + 1) & 0xFFFFFFFF)
        return r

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
        self.cur, self.tail, self.reuse, self.given_up = [], None, None, ()


class Query:
    """저장되지 않은 DNS 질의 하나."""

    __slots__ = ("key", "fwd", "sent", "reply", "replies", "size")

    def __init__(self, key, fwd, ts):
        self.key, self.fwd, self.sent = key, fwd, array("d", (ts,))
        self.reply, self.replies = None, 0      # reply: (시각, rcode, 주소들)
        self.size = 0                           # 한도에서 뺀 값


def _trouble(q: Query) -> str:
    """질의 하나가 어떤 결론이 될지. 문제가 아니면 빈 글자."""
    if q.reply is None:
        return "dns_no_response"
    kind = {2: "dns_servfail", 3: "dns_nxdomain", 5: "dns_refused"}.get(q.reply[1], "")
    return kind or ("dns_slow" if q.reply[0] - q.sent[0] >= 1.0 else "")


class LongDns:
    """한 포트로 오래 쓰는 UDP DNS 의 200개째부터."""

    def __init__(self, stored: list, budget: Budget):
        self.budget = budget
        self.kept: list[Query] = []
        self.pending: dict[tuple, Query] = {}   # 답을 기다리는 질의
        self.asking: Counter = Counter()        # 이름 -> 답을 기다리는 질의 수
        self.unread = Unread()
        self.last_key: dict[int, tuple] = {}    # 번호 -> 그 번호로 마지막에 물은 것
        self.late: dict[tuple, Query] = {}      # 저장된 부분에서 답을 받지 못한 질의의 뒷이야기
        self.late_at: dict[tuple, float] = {}   # 그 질의를 마지막으로 보낸 시각. 지우면 더 잇지 않는다
        self.answered: dict[tuple, Query] = {}  # 남긴 질의 중 답을 받은 것. 답이 또 오는지 본다
        self.good: dict[str, array] = {}        # 이름 -> 답을 얻은 시각들
        self.bad_at: dict[str, float] = {}      # 이름 -> 답 없이 끝난 마지막 질의의 시각
        self.ips: set = set()
        self.ips_cut = False                    # 주소의 상한에 걸려 적지 못한 것이 있다
        self.found: dict[str, tuple] = {}       # 이름 -> 처음 얻은 주소들. 이름으로 찾을 때 쓴다
        self.total = self.lost = self.folded = 0        # 버린 질의 수, 그중 사라진 것, 답을 받은 것
        self.kinds: Counter = Counter()         # 종류 -> 남긴 질의 수
        self.more: dict[str, list] = {}         # 종류 -> 남기지 못한 문제 질의 [수, 마지막 시각, 이름들]
        self.unseen = False
        for p in stored:
            got = read_dns(p)
            if got is None:
                self.unread.add(p, {})
            if got and not got[1]:
                self.late[got[0]] = Query(got[0], p.direction == "fwd", p.ts)
                del self.late[got[0]].sent[:]
                self.late_at[got[0]] = p.ts
            elif got:
                self.late.pop(got[0], None)
                self.late_at.pop(got[0], None)
        self._pay(sum(500 + len(key[1]) for key in self.late))
        waiting, self.unread = self.unread.waiting, Unread()       # 저장된 부분의 수는 따로 센다
        self.unread.waiting = waiting
        self.last_key.update((key[0], key) for key in self.late)

    def add(self, p) -> None:
        if self.unseen:
            return
        got = read_dns(p)
        if got is None:
            code = reply_code(p)
            if code is None or code[0] not in self.last_key:
                self.unread.add(p, self.last_key)
                return
            got = self.last_key[code[0]], True, code[1], []
        key, is_reply, rcode, ips = got
        q = self.late[key] if key in self.late_at else self.pending.get(key)
        if is_reply and q is None and self.unread.waiting:         # 질의의 이름은 깨졌지만 답의 이름은 읽힌다
            self.unread.answer(key[0], rcode, p.ts)
        if not is_reply:
            if q is not None and q.reply is None and p.ts - (q.sent[-1] if q.sent else self.late_at[key]) > _SAME_LOOKUP_S:
                if self.late_at.pop(key, None) is None:
                    self._keep(self._done(key))
                q = None                        # 한참 뒤에 같은 번호로 또 물은 것은 새 질의다
            elif q is not None and q.reply is not None:
                self.late_at.pop(key, None)
            if q is not None and q.reply is None:
                if (not q.sent or p.ts - q.sent[-1] > 0.01) and self._pay(8, q):
                    q.sent.append(p.ts)
                return
            q = Query(key, p.direction == "fwd", p.ts)
            if not self._pay(500 + len(key[1]), q):
                return
            self.pending[key] = q
            self.last_key[key[0]] = key
            self.asking[key[1]] += 1
            while self.pending:
                old = next(iter(self.pending.values()))
                if p.ts - old.sent[-1] < _FORGET_S and len(self.pending) < 4096:
                    break
                self._keep(self._done(old.key))
            return
        if q is None:
            q = self.answered.get(key)
            if q is not None and p.ts - q.reply[0] > 0.01:
                q.replies += 1
            return
        if q.reply is not None:
            q.replies += p.ts - q.reply[0] > 0.01
            return
        stored = key not in self.pending
        if stored and not self._pay(_IP_BYTES * len(ips), q):
            return
        q.reply, q.replies = (p.ts, rcode, ips), 1
        if stored:
            return                              # 저장된 질의의 답
        self._done(key)
        name = key[1]
        if rcode == 0 and len(q.sent) == 1 and p.ts - q.sent[0] < 1.0 and q.sent[0] - self.bad_at.get(name, -1e9) > _SAME_LOOKUP_S \
                and not self.asking[name]:
            self.total += 1
            self.folded += 1
            self.budget.give(q.size)
            if name not in self.good and not self._pay(_NAME_BYTES + len(name)) or not self._pay(8):
                return
            self.good.setdefault(name, array("d")).append(p.ts)
            if ips and name not in self.found and self._pay(_IP_BYTES * len(ips)):
                self.found[name] = tuple(ips)
            new = [ip for ip in dict.fromkeys(ips) if ip not in self.ips][:min(10_000 - len(self.ips), self.budget.ips_left)]
            self.ips_cut |= len(new) < sum(ip not in self.ips for ip in set(ips))
            if new and self._pay(_IP_BYTES * len(new)):
                self.budget.ips_left -= len(new)
                self.ips.update(new)
            return
        if self._pay(_IP_BYTES * len(ips), q):
            self._keep(q)

    def _done(self, key: tuple) -> Query:
        """더 기다리지 않는 질의를 꺼낸다."""
        self.asking[key[1]] -= 1
        if not self.asking[key[1]]:
            del self.asking[key[1]]
        if self.last_key.get(key[0]) == key:
            del self.last_key[key[0]]
        return self.pending.pop(key)

    def _pay(self, n: int, q: Query | None = None) -> bool:
        if not self.budget.take(n):
            self.unseen = True
            return False
        if q is not None:
            q.size += n
        return True

    def _keep(self, q: Query) -> None:
        name = q.key[1]
        if q.reply is None and (name in self.bad_at or self._pay(_NAME_BYTES + len(name))):
            self.bad_at[name] = q.sent[-1]
        kind = _trouble(q)
        if len(self.kept) < _KEEP_QUERIES or self.kinds[kind] < _KEEP_KIND:        # 뒤늦게 나타난 종류도 말할 수 있게
            self.kept.append(q)
            self.kinds[kind] += 1
            if q.reply is not None:
                self.answered[q.key] = q
            return
        self.budget.give(q.size)
        self.total += len(q.sent)
        self.lost += len(q.sent) - (q.reply is not None)
        self.folded += q.reply is not None
        if not kind:
            return
        more = self.more.setdefault(kind, [0, 0.0, set()])
        more[0], more[1] = more[0] + 1, q.sent[-1]
        if name not in more[2] and self._pay(_NAME_BYTES + len(name)):
            more[2].add(name)

    def finish(self) -> None:
        for q in () if self.unseen else [*self.pending.values()]:
            self._keep(q)
        self.budget.give(sum(_NAME_BYTES + len(name) for name in self.bad_at))
        self.pending, self.asking, self.answered, self.bad_at, self.late_at = {}, Counter(), {}, {}, {}


class Asks:
    """답이 와야 정상인 UDP 통신 하나에서, 답을 받던 때와 답이 끊긴 때. 쓰는 메모리는 고정이다."""

    __slots__ = ("events", "answered", "asks", "sends", "first", "last", "before", "body", "total", "open", "lost", "reply")
    _MAX_EVENTS = 100

    def __init__(self, stored: list = ()):
        self.events: list[tuple] = []           # (답이 있었는가, 처음, 끝, 서로 다른 요청 수, 보낸 수)
        self.answered = 0
        self.asks = self.sends = 0              # 답을 기다리는 요청: 서로 다른 것, 다시 보낸 것까지
        self.first = self.last = self.before = 0.0      # 처음, 마지막, 마지막 바로 앞의 것을 보낸 시각
        self.body = None
        # 어쩌다 답을 받지 못한 요청. 여러 개를 한꺼번에 보내기도 하므로 답의 수로 짝을 맞춘다
        self.total = 0                          # 서로 다른 요청의 수
        self.open: dict[str, list] = {}         # 답을 기다리는 요청. 내용 -> [처음, 마지막, 보낸 수]
        self.lost: list[tuple] = []             # 답을 받지 못한 요청 (처음, 마지막, 보낸 수, 요청 수)
        self.reply = None
        for p in stored:
            self.add(p)

    def add(self, p) -> None:
        if p.direction == "fwd":
            same = p.payload_hex == self.body
            if self.sends and same and p.ts - self.last < 0.01:
                return                          # 중복 캡처
            if not self.sends:
                self.first = p.ts
            self.asks += not same or not self.sends
            self.sends += 1
            self.before, self.last, self.body = self.last, p.ts, p.payload_hex
            mine = self.open.get(p.payload_hex)
            if mine:
                mine[1], mine[2] = p.ts, mine[2] + 1
                return
            while self.open:
                key, oldest = next(iter(self.open.items()))
                if p.ts - oldest[1] < ASK_WAIT_S and len(self.open) < 64:
                    break
                self._lose(*self.open.pop(key))
            self.open[p.payload_hex] = [p.ts, p.ts, 1]
            self.total += 1
            return
        if self.open:
            self.open.popitem()
        elif p.payload_hex == self.reply:
            return                              # 다시 보낸 요청에 답이 또 왔다
        elif self.lost and p.ts - self.lost[-1][1] < _FORGET_S:
            a, b, sends, n = self.lost.pop()    # 늦게라도 답이 왔다
            if n > 1:
                self.lost.append((a, b, sends - 1, n - 1))
        self.reply = p.payload_hex
        if self.asks > ASK_TIMES and self.before - self.first >= 1 and p.ts - self.first >= ASK_WAIT_S and len(self.events) < self._MAX_EVENTS:
            self.events.append((False, self.first, self.before, self.asks - 1, self.sends - 1))     # 답은 마지막 요청의 것이다
        self.asks = self.sends = 0
        self.answered += 1
        if self.events and self.events[-1][0]:
            self.events[-1] = (True, self.events[-1][1], p.ts, 0, 0)
        elif len(self.events) <= self._MAX_EVENTS:
            self.events.append((True, p.ts, p.ts, 0, 0))

    def _lose(self, first: float, last: float, sends: int) -> None:
        n = 1
        if len(self.lost) >= self._MAX_EVENTS:
            first, _, before, n = self.lost.pop()
            sends, n = sends + before, n + 1
        self.lost.append((first, last, sends, n))

    def finish(self) -> list[tuple]:
        return self.events + ([(False, self.first, self.last, self.asks, self.sends)] if self.sends else [])


def read_dns(p, tcp: bool = False):
    """(질의를 가리키는 값, 답인가, rcode, 주소들). DNS 가 아니면 None."""
    try:
        data = bytes.fromhex(p.payload_hex)
    except ValueError:
        return None
    if tcp:
        data = data[2:]                         # TCP DNS 는 앞에 길이 2바이트
    if not _is_dns(data):
        return None
    txid, flags = struct.unpack_from("!HH", data, 0)
    res = _extractor.extract(data)
    name = res.query_name if res else None
    if not name:
        return None
    return (txid, name.lower(), res and res.query_type or ""), bool(flags & 0x8000), flags & 0x0F, res.response_ips if res else []


def _is_dns(data: bytes) -> bool:
    """머리가 DNS 의 모양인가 (RFC 1035 4.1.1, 6895 2): 아는 명령, 빈 자리는 0, 질문은 하나, 질의에는 답이 없다."""
    if len(data) < 12 or data[2] >> 3 & 15 not in (0, 1, 2, 4, 5) or data[3] & 0x40:
        return False
    questions, answers, _, extra = struct.unpack_from("!HHHH", data, 4)
    return questions <= 1 and (bool(data[2] & 0x80) or questions == 1 and extra <= 4 and (answers == 0 or data[2] >> 3 & 15 in (4, 5)))


def _dns_bytes(p, tcp: bool) -> bytes:
    """DNS 머리부터의 내용. TCP 는 길이 2바이트를 떼고, 이어지는 조각이면 빈 값."""
    data = bytes.fromhex(p.payload_hex) if p.payload_hex else b""
    if tcp:
        return data[2:] if len(data) >= 6 and 12 <= int.from_bytes(data[:2], "big") <= 65_535 else b""
    return data


def _looks_like_dns(data: bytes, cut: bool) -> bool:
    """짧게 저장돼 머리(12바이트)도 다 없으면, 있는 데까지만 본다."""
    if cut and 4 <= len(data) < 12:
        return data[2] >> 3 & 15 in (0, 1, 2, 4, 5) and not data[3] & 0x40
    return _is_dns(data)


class Unread:
    """한 통신에서 read_dns 가 읽지 못한 패킷. 이름을 읽지 못해도 번호로 답과 짝을 지어, 답을 받았는지는 센다."""

    __slots__ = ("other", "broken", "fine", "errors", "waiting")

    def __init__(self):
        self.other = self.broken = self.fine = 0        # DNS 가 아닌 패킷, 이름이 깨진 질의, 그중 정상 답을 받은 것
        self.errors: dict[int, list] = {}               # 답 코드 -> [수, 처음, 마지막]
        self.waiting: dict[int, int] = {}               # 답을 기다리는 번호 -> 보낸 수

    def add(self, p, last_key: dict, tcp: bool = False) -> None:
        """last_key: 번호 -> 읽은 질의. 같은 번호로 새로 물었으면 앞의 것과 답을 짝짓지 않는다."""
        data, cut = _dns_bytes(p, tcp), p.wire_payload_len > p.payload_len
        if not data:
            return
        if not _looks_like_dns(data, cut):
            self.other += not tcp                       # TCP 는 이어지는 조각이라 머리가 없을 수 있다
            return
        if data[2] & 0x80:
            self.answer(*reply_code(p, tcp), p.ts)
            return
        res = _extractor.extract(data)
        txid = int.from_bytes(data[:2], "big")
        if res is None or res.query_name is None:       # 이름이 빈 질의는 루트를 묻는 정상 질의다
            self.broken += 1
            self.waiting[txid] = self.waiting.get(txid, 0) + 1
            last_key.pop(txid, None)
            if len(self.waiting) > 4096:
                del self.waiting[next(iter(self.waiting))]

    def answer(self, txid: int, rcode: int, ts: float) -> None:
        sent = self.waiting.pop(txid, 0)
        if not sent:
            return
        if rcode == 0:
            self.fine += sent
            return
        seen = self.errors.setdefault(rcode, [0, ts, ts])
        seen[0], seen[2] = seen[0] + 1, ts


def reply_code(p, tcp: bool = False) -> tuple[int, int] | None:
    """이름을 읽지 못한 패킷이 DNS 의 답이면 (번호, 답 코드). 질문을 빼고 오류만 돌려주는 서버도 있다."""
    data = _dns_bytes(p, tcp)
    if len(data) < 4 or not data[2] & 0x80 or not _looks_like_dns(data[:12], p.wire_payload_len > p.payload_len):
        return None
    return int.from_bytes(data[:2], "big"), data[3] & 0x0F
