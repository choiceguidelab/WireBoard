"""TCP 연결의 상태를 패킷을 저장하지 않고 따라간다.

파서가 연결당 앞 200개만 저장하므로, 그 뒤의 손실·멈춤·끝난 모습을 여기서 요약한다.
연결 하나가 쓰는 메모리는 고정이다: 방향별 빈자리 16개, 최근 데이터 요약 32개, 숫자 수십 개.
방향은 파서와 같이 "fwd"/"rev" 다. 판정은 하지 않고 본 사실만 남긴다.
"""
from __future__ import annotations

import re
from collections import deque

from services.parser.reply_time import METHODS, Waits, server_time

_MAX_HOLES = 16
_MAX_RECENT = 32
_DUP_S = 0.010          # 같은 패킷이 이 안에 또 보이면 중복 캡처(미러링, any 인터페이스)
_DUP_ACKS = 3           # 빠른 재전송을 일으키는 중복 ACK 수 (RFC 5681 3.2)
_RTO_MIN_S = 0.2        # 흔한 운영체제의 가장 짧은 재전송 타이머. 이보다 늦으면 타이머로 다시 보낸 것
STALL_S = 1.0           # 재전송을 기다린 시간이 이보다 길 때만 멈춤으로 센다 (RFC 6298 의 최소 타이머)
_RETRY_S = 3.5          # 첫 SYN 재전송은 늦어도 이 안에 온다 (RFC 6298 의 옛 기본값 3초)
_QUIET_S = 30.0         # 끝난 모습 없이 이만큼 조용했으면 앞 연결은 끝난 것으로 본다
_REQUEST_MIN = 80       # 이보다 작은 데이터는 암호화된 제어 메시지일 수 있어 요청으로 보지 않는다

_LENGTH_RE = re.compile(rb"\r\ncontent-length: *(\d{1,15})\r\n", re.I)

_METHODS = {m[:4].hex() for m in METHODS}
_M32 = 0xFFFFFFFF
_OTHER = {"fwd": "rev", "rev": "fwd"}


def _gt(a: int, b: int) -> bool:
    return 0 < ((a - b) & _M32) < 0x80000000


class PortReuse:
    """같은 주소와 포트에 온 SYN 이 새 연결인지, 지금 연결의 재전송인지, 늦게 도착한 옛 패킷인지 가린다.

    시작 순번만으로는 모른다. 새 연결도 같은 순번으로 시작할 수 있어, 앞 연결이 어디까지 갔는지를 함께 본다.
    """

    __slots__ = ("syn", "open", "ended", "last_ts", "client_id", "ids_vary", "refused", "syn_ts", "syn_gap")

    def __init__(self):
        self.syn = None             # (방향, 순번, IP ID)
        self.open = False           # 연결 맺기를 지나 통신을 시작함
        self.ended = False          # 그 뒤 FIN 이나 RST 를 봄
        self.last_ts = None
        self.client_id = None
        self.ids_vary = False       # 보내는 쪽이 패킷마다 IP ID 를 바꾼다 = ID 로 같은 패킷인지 알 수 있다

        self.refused = False        # 통신을 시작하기 전에 RST 를 봄
        self.syn_ts, self.syn_gap = None, 0.0           # 마지막 SYN 과, 그 앞 SYN 과의 간격

    def judge(self, p) -> str:
        """SYN 하나를 본다. again: 재전송, late: 옛 패킷, new: 새 연결, maybe: 뒤를 더 봐야 앎."""
        same = self.syn is not None and self.syn[:2] == (p.direction, p.seq)
        if not self.open:
            if same:
                # 재전송 간격은 두 배씩 늘어난다. 거부당한 뒤의 재시도는 곧바로 한다. 그보다 한참 뒤면 새로 접속한 것이다
                wait = p.ts - (self.last_ts if self.refused else self.syn_ts)
                if wait > (_RETRY_S if self.refused else max(_RETRY_S, self.syn_gap * 2.5)):
                    return "new"
                self.syn_ts, self.syn_gap = p.ts, max(self.syn_gap, p.ts - self.syn_ts)
                return "again"
            return "again" if self.last_ts is None else "new"
        if same and self.ids_vary and p.ip_id and p.ip_id == self.syn[2]:
            return "late"
        if self.ended:
            return "new"
        if same and not self.ids_vary and p.ts - self.last_ts < _QUIET_S:
            return "late"
        return "maybe"

    def start(self, p) -> None:
        self.__init__()
        self.syn, self.last_ts, self.client_id = (p.direction, p.seq, p.ip_id), p.ts, p.ip_id
        self.syn_ts = p.ts

    def feed(self, p) -> None:
        """SYN 이 아닌 패킷과 SYN-ACK."""
        flags = p.flags
        self.last_ts = p.ts
        if "SYN" in flags:
            return
        if self.syn is None or p.direction == self.syn[0]:
            if p.ip_id != self.client_id and self.client_id is not None:
                self.ids_vary = True
            self.client_id = p.ip_id
        if "RST" in flags:
            self.ended |= self.open
            self.refused = not self.open
            return
        if self.syn is None or p.payload_len > 0 or p.direction == self.syn[0] and near(p.seq, self.syn[1]):
            self.open = True
        if "FIN" in flags and self.open:
            self.ended = True


def near(seq: int, base: int) -> bool:
    """seq 가 base 에서 시작한 연결의 순번으로 볼 만한가."""
    return (seq - base) & _M32 < 0x40000000


class _Side:
    """한쪽이 보낸 것에 대한 상태."""

    __slots__ = ("top", "acked", "holes", "dup_acks", "rtt", "timing", "progress", "recovering", "stuck", "probes",
                 "mss", "closed", "opened", "closed_max", "asked", "request", "waits", "last_id", "id_up", "id_one", "id_odd", "fin", "promised", "missing", "waiting",
                 "unanswered", "http")

    def __init__(self):
        self.top = None             # 보낸 데이터의 끝
        self.acked = None           # 상대가 확인해 준 위치
        self.holes = deque(maxlen=_MAX_HOLES)   # (시작, 끝, 본 시각, 빈자리 다음 패킷의 IP ID, 그때의 중복 ACK 수)
        self.dup_acks = 0           # 상대가 보낸 중복 ACK 누계
        self.rtt = None             # 캡처 지점에서 이쪽까지 왕복 (이쪽이 확인해 주는 데 걸린 가장 짧은 시간)
        self.timing = None          # 왕복을 재는 중인 상대 데이터 (끝, 시각)
        self.progress = None        # 새 데이터가 나가거나 확인이 늘어난 마지막 시각
        self.recovering = False     # 확인되지 않은 데이터를 다시 보내는 중
        self.stuck = None           # 확인되지 않은 채 다시 보낸 데이터 [seq, 횟수, 첫 시각, 마지막 시각, 크기]
        self.probes = (0, 0.0)      # 답을 못 받은 keep-alive (횟수, 첫 시각)
        self.mss = 0
        self.closed = None          # window 0 을 알린 시각
        self.opened = False         # window 가 0 이 아닌 적이 있음
        self.closed_max = (0.0, 0.0)            # (가장 길게 닫힌 시간, 시작 시각)
        self.asked = None           # 이쪽의 답을 기다리는 상대 데이터 [처음 보낸 시각, 끝, 받았다고 한 시각, 답을 세기 시작할 시각, 다시 보낸 수]
        self.request = b""          # 그 요청의 앞부분
        self.waits = Waits()        # 이쪽이 오래 걸린 답들
        self.last_id = None
        self.id_up = self.id_one = self.id_odd = 0      # IP ID 가 조금 늘어난 횟수 / 그중 꼭 1 / 아닌 횟수
        self.missing = False        # 이쪽이 보냈는데 캡처에 안 보인 데이터가 있다는 흔적을 봄
        self.waiting = None         # 답을 못 받은 채 마지막으로 보낸 데이터의 시각
        self.unanswered = (0.0, 0.0)            # 답 없이 기다리다 이쪽이 먼저 닫음 (기다린 시간, 보낸 시각)
        self.http = False           # HTTP 요청을 보냄
        self.promised = None        # HTTP 가 약속한 본문 (남은 바이트, 전체 바이트)
        self.fin = False


class FlowTail:
    """add() 는 그 패킷이 다시 보낸 데이터면 True."""

    __slots__ = ("sides", "recent", "data", "resent", "stalls", "stall_total", "stall_max", "stall_at",
                 "rst", "after_rst", "last_data", "first_ts", "last_ts", "stored_ts", "http_error", "reopened", "idle", "run",
                 "reuse", "maybe", "syns", "next_at", "live")

    def __init__(self, stored: list = ()):
        self.recent: deque = deque(maxlen=_MAX_RECENT)
        self.first_ts = None
        self.last_ts = self.stored_ts = 0.0
        self.reopened = False               # 같은 포트로 새 연결이 시작됨 → 요약이 섞인다
        self.reuse = PortReuse()
        self.maybe = None                  # 새 연결일 수 있는 SYN. 뒤의 패킷을 봐야 안다
        self.syns: list = []               # 새 연결의 것으로 보이는 SYN. 그 연결을 따로 볼 때 쓴다
        self.next_at = None                # 새 연결이 시작된 시각. 그 뒤는 보지 않는다
        self.live = False                  # 저장된 앞부분을 다 읽음
        self._reset()
        for p in stored:
            self.add(p)
        self.live = bool(stored)
        # 저장된 앞부분은 패킷으로 직접 판정한다. 뒷부분에서 따로 볼 것만 0 부터 센다
        self.stored_ts = self.last_ts
        self.data = self.resent = 0
        self.http_error = None
        for s in self.sides.values():
            s.waits, s.closed_max = Waits(), (0.0, 0.0)

    def _reset(self) -> None:
        self.sides = {"fwd": _Side(), "rev": _Side()}
        self.data = self.resent = 0
        self.stalls, self.stall_total, self.stall_max, self.stall_at = 0, 0.0, 0.0, 0.0
        self.rst = None                     # (방향, 시각, TTL, 앞서 FIN 이 있었나)
        self.after_rst = False              # RST 를 보낸 쪽의 패킷이 또 옴
        self.last_data = None               # (방향, 크기, PSH, 시각)
        self.run = 0                        # 같은 쪽이 이어서 보낸 데이터 패킷 수
        self.idle = 0.0                     # 마지막 새 데이터 전에 양쪽이 모두 조용했던 시간
        self.http_error = None              # (코드, 시각)

    def _start_over(self, p) -> bool:
        """새 연결이 시작됐다. 저장된 부분이면 처음부터 다시 세고, 그 뒤면 앞 연결의 요약을 여기서 닫는다(True)."""
        self.maybe = None
        if self.live:
            self.reopened, self.next_at = True, p.ts
            return True
        self._reset()
        self.reuse.start(p)
        self.first_ts = p.ts
        self.sides[p.direction].top = (p.seq + 1) & _M32
        return False

    def finish(self) -> "FlowTail":
        """다 읽은 뒤 세는 데만 쓰던 것을 버린다."""
        if self.maybe is not None:
            self._start_over(self.maybe)
        self.recent.clear()
        for s in self.sides.values():
            s.holes.clear()
            if s.closed is not None:
                s.closed_max = max(s.closed_max, (self.last_ts - s.closed, s.closed))
        return self

    def add(self, p) -> bool:
        if p.proto != "TCP":
            return False
        d, ts, seq, flags = p.direction, p.ts, p.seq, p.flags
        if self.reopened:
            return False                    # 새 연결의 패킷을 앞 연결의 요약에 섞지 않는다
        if "SYN" in flags and "ACK" not in flags:
            what = self.reuse.judge(p)
            if what == "maybe" and self.maybe is not None and p.seq != self.maybe.seq:
                self.syns.append(p)             # 앞의 SYN 은 답 없이 끝난 연결이고, 또 새로 접속했다
                if self._start_over(self.maybe):
                    return False
                self.syns.clear()
                self._start_over(p)
            elif what == "maybe":
                self.maybe = self.maybe or p
                if len(self.syns) < 16:
                    self.syns.append(p)
                return False
            if what == "late":
                return False
            if what == "new":
                self.syns.append(p)
                if self._start_over(p):
                    return False
                self.syns.clear()
            if what == "again" and self.reuse.syn is None:
                self.reuse.start(p)
        else:
            if self.maybe is not None:
                m = self.maybe
                if "SYN" in flags or "RST" in flags and d != m.direction:
                    if d != m.direction and p.ack == (m.seq + 1) & _M32 and self._start_over(m):
                        return False
                elif d == m.direction and "RST" not in flags and seq != (m.seq + 1) & _M32:
                    self.syns.clear()
                    self.maybe = None       # 앞 연결이 이어진다. SYN 은 길 잃은 옛 패킷이었다
            self.reuse.feed(p)
        me, peer = self.sides[d], self.sides[_OTHER[d]]
        if self.first_ts is None:
            self.first_ts = ts
        quiet, self.last_ts = max(0.0, ts - self.last_ts), max(self.last_ts, ts)

        if "RST" in flags:
            if self.rst is None:
                self.rst = (d, ts, p.ttl, me.fin or peer.fin)
            return False
        if self.rst is not None and ts - self.rst[1] >= _DUP_S:
            if d == self.rst[0]:
                self.after_rst = True
            elif self.after_rst:            # 상대가 RST 를 무시하고 통신을 이어 감
                self.rst, self.after_rst = None, False

        if "SYN" in flags:
            again = me.top == (seq + 1) & _M32
            me.top = (seq + 1) & _M32
            peer.timing = None if again else (me.top, ts)
            if "ACK" in flags:
                self.rst = None             # 거부당한 뒤 다시 시도해 연결됨
                self._ack(d, me, peer, p.ack, ts, False)
            me.progress = peer.progress = ts
            return False

        n = p.payload_len if p.payload_len > p.wire_payload_len else p.wire_payload_len
        jump = 0 if me.last_id is None else (p.ip_id - me.last_id) & 0xFFFF
        if jump and jump < 0xFF00:          # 조금 뒤로 간 것은 순서가 바뀐 패킷이라 세지 않는다
            if jump <= 256:
                me.id_up += 1
                me.id_one += jump == 1
                # 이 연결만의 IP ID 가 건너뛰었다: 그사이 보낸 패킷이 캡처에 없다. 확인(ACK)만 사라져도
                # 건너뛰므로 이쪽이 데이터를 보내던 중일 때만 데이터가 사라진 것으로 본다
                if jump > 1 and me.id_one >= 20 and me.id_one * 10 >= (me.id_up + me.id_odd) * 9 \
                        and self.last_data and self.last_data[0] == d:
                    me.missing = True
            else:
                me.id_odd += 1
        if jump < 0xFF00:
            me.last_id = p.ip_id
        peer.probes = (0, 0.0)              # 이쪽이 살아 있다
        top = me.top
        fin = "FIN" in flags
        if n <= 1 and not fin and top is not None and seq == (top - 1) & _M32:
            me.probes = (me.probes[0] + 1, me.probes[1] or ts)
            return False
        if "ACK" in flags:
            self._ack(d, me, peer, p.ack, ts, n == 0 and not fin and p.window != 0)
        if p.window:
            me.opened = True
            if me.closed is not None:
                me.closed_max = max(me.closed_max, (ts - me.closed, me.closed))
                me.closed = None
                peer.progress = ts          # 받는 쪽이 막은 시간은 손실로 멈춘 시간이 아니다
        elif me.opened and me.closed is None:
            me.closed = ts
        if fin:
            if me.waiting is not None and not me.fin:
                me.unanswered = (ts - me.waiting, me.waiting)
            me.fin = True
        if n <= 0 and top is not None and _gt(seq, top):
            me.missing = True               # 순번이 캡처에서 본 데이터보다 앞서 있다
        if n <= 0 or (n == 1 and peer.closed is not None):
            return False

        behind = top is not None and _gt(top, seq)
        key = (d, seq, n, p.ip_id, p.ack)
        if behind:
            for k, t, dups in self.recent:
                # 그사이 중복 ACK 가 쌓였으면 중복 캡처가 아니라 빠른 재전송이다
                if k == key and 0 <= ts - t < _DUP_S and me.dup_acks - dups < _DUP_ACKS:
                    return False
        self.recent.append((key, ts, me.dup_acks))
        self.data += 1
        if n > me.mss:
            me.mss = n
        self.run = self.run + 1 if self.last_data and self.last_data[0] == d else 1
        self.last_data = (d, n, "PSH" in flags, ts)
        me.waiting, peer.waiting = ts, None
        peer.unanswered = (0.0, 0.0)            # 닫은 뒤에라도 답이 왔다
        end = (seq + n) & _M32

        if behind:
            if peer.closed is not None or not self._sent_again(me, seq, end, ts, p.ip_id):
                return False
            self.resent += 1
            peer.timing = None                  # 다시 보낸 것으로는 왕복을 재지 않는다
            if peer.asked and peer.asked[1] == end:
                peer.asked[4] += 1
                if peer.asked[2] is None:       # 앞의 것을 받았다는 말이 없었으면 마지막에 보낸 것부터 센다
                    peer.asked[3] = ts
            else:
                peer.asked = None
            if me.acked is None or not _gt(me.acked, seq):
                me.recovering = True
                if me.stuck and me.stuck[0] == seq:
                    me.stuck[1] += 1
                    me.stuck[3] = ts
                else:
                    me.stuck = [seq, 1, ts, ts, n]
            else:
                me.missing = True       # 이미 받은 것을 또 보냄 = 상대의 확인을 못 받고 있다
            return True

        self.idle = quiet
        if top is not None and seq != top:
            me.holes.append((top, seq, ts, p.ip_id, me.dup_acks))
            me.asked = None
        if me.missing:
            # 못 본 데이터가 있었다. 지금 온 것은 캡처 지점 전에 사라진 것을 다시 보내거나 이어 보낸 것이다.
            # 받는 쪽에서 뜬 캡처에서는 이런 재전송이 새 데이터처럼 보인다
            me.recovering = True
        me.missing = False
        self._progress(me, ts)
        if not peer.recovering and (peer.top is None or peer.acked == peer.top):
            peer.progress = ts                  # 상대는 보낼 것이 없었다. 쉰 시간을 멈춘 시간에 넣지 않는다
        if me.promised:
            me.promised = (me.promised[0] - ((end - (seq if top is None else top)) & _M32), me.promised[1])
        me.top = end
        if peer.timing is None:
            peer.timing = (end, ts)
        if me.asked is not None:                # 상대의 요청에 대한 첫 답
            first, _, got, asked, copies = me.asked
            if ts - asked >= STALL_S:
                served = server_time(ts - asked, got - asked if got is not None and got < ts else None, me.rtt)
                if served is not None:
                    if served >= STALL_S and (copies == 1 or asked == first and copies):
                        self.resent = max(0, self.resent - copies)      # 답이 늦어 다시 보낸 요청이지 손실이 아니다
                    me.waits.add(served, ts - first, first, me.rtt, me.request, bytes.fromhex(p.payload_hex), n)
            me.asked = None
        else:
            me.waits.more(n)
        peer.waits.next_request()
        # 작은 데이터만으로는 요청으로 보지 않지만, 큰 요청의 작은 끝 조각은 요청의 일부다
        if peer.asked is not None:
            peer.asked = [ts, end, None, ts, 0]
        elif n >= _REQUEST_MIN or p.payload_hex[:8] in _METHODS:
            peer.request, peer.asked = bytes.fromhex(p.payload_hex), [ts, end, None, ts, 0]
        if not me.http and p.payload_hex[:8] in _METHODS:
            me.http = True
        if p.payload_hex.startswith("485454502f312e"):      # "HTTP/1."
            self._http(me, bytes.fromhex(p.payload_hex), n, ts)
            if p.payload_hex[18:24] == "313031":            # 101: WebSocket 등으로 바뀌어 더는 요청·답이 아니다
                peer.http = False
        return False

    def _http(self, me, head: bytes, n: int, ts: float) -> None:
        if head[9:10] == b"5" and self.http_error is None:
            self.http_error = (head[9:12].decode("ascii", "replace"), ts)
        size = _LENGTH_RE.search(head)
        me.promised = None
        if size and head[9:10] == b"2":
            # 저장된 앞부분에 헤더의 끝이 없으면 이 패킷의 데이터가 모두 본문이라고 쳐서 남은 양을 적게 잡는다
            body = head.find(b"\r\n\r\n")
            me.promised = (int(size[1]) - (n - body - 4 if body >= 0 else n), int(size[1]))

    def _ack(self, d, me, peer, ack: int, ts: float, pure: bool) -> None:
        """d 쪽이 상대(peer)의 데이터를 ack 까지 받았다고 했다."""
        if me.asked is not None and me.asked[2] is None and not _gt(me.asked[1], ack):
            me.asked[2] = ts
        if peer.acked is None or _gt(ack, peer.acked):
            if me.timing and not _gt(me.timing[0], ack):
                took = ts - me.timing[1]
                me.rtt = took if me.rtt is None else min(me.rtt, took)
                me.timing = None
            if peer.acked is not None:
                self._progress(peer, ts)
            peer.acked = ack
            if peer.stuck and _gt(ack, peer.stuck[0]):
                peer.stuck = None
        elif pure and ack == peer.acked:
            peer.dup_acks += 1

    def _progress(self, side, ts: float) -> None:
        if side.recovering and side.progress is not None and ts - side.progress >= STALL_S:
            took = ts - side.progress
            self.stalls += 1
            self.stall_total += took
            if took > self.stall_max:
                self.stall_max, self.stall_at = took, side.progress
        side.recovering = False
        side.progress = ts

    def _sent_again(self, me, seq: int, end: int, ts: float, ip_id: int) -> bool:
        """지나간 자리에 온 데이터가 다시 보낸 것인가, 순서만 바뀐 것인가."""
        for i, (a, b, seen, id_after, dups) in enumerate(me.holes):
            if _gt(a, seq) or not _gt(b, seq):
                continue
            del me.holes[i]
            if _gt(seq, a):
                me.holes.append((a, seq, seen, id_after, dups))
            if _gt(b, end):
                me.holes.append((end, b, seen, id_after, dups))
            waited = ts - seen
            # 보낸 순서: 연결 안에서 IP ID 가 꾸준히 늘면, 빈자리 다음 패킷보다 먼저 보냈는지 알 수 있다
            sent_later = None
            if me.id_up >= 8 and me.id_odd * 10 <= me.id_up:
                sent_later = 0 < (ip_id - id_after) & 0xFFFF < 0x8000
                if not sent_later:
                    return False
            # 다시 보내려면 빠졌다는 소식이 갔다 와야 한다. 왕복보다 빨리 왔으면 순서가 바뀐 것이다
            if me.rtt is not None and waited < me.rtt * 0.8:
                return False
            return bool(sent_later) or waited >= _RTO_MIN_S \
                or (me.rtt is not None and me.dup_acks - dups >= _DUP_ACKS)
        return True         # 빈자리가 아니면 이미 본 데이터다
