"""TCP 연결 하나를 패킷 순서대로 읽어 어느 단계에서 멈췄는지 판정한다 (TLS·HTTP 포함).

기존 network_health 의 규칙과 다른 점:
- 첫 패킷 방향이 아니라 SYN 을 보낸 쪽을 클라이언트로 본다.
- 무응답을 "네트워크 문제"로 단정하지 않는다. 어디서 버려졌는지는 한 지점 캡처로 알 수 없다.
- 재전송된 SYN 부터 잰 시간을 왕복 시간으로 쓰지 않는다.
- 중복 캡처, keep-alive, 캡처가 놓친 패킷을 재전송이나 무응답으로 세지 않는다.
"""
from __future__ import annotations

from services.diagnosis.messages import say
from services.diagnosis.model import (
    ABORT_S, AT_END, BIG_SEGMENT, DUP_WINDOW_S, HALT_S, HIGH_RTT_S, IDLE_S, SILENT, SLOW_CONNECT_S, SLOW_RESPONSE_S, TWICE, WAIT_S,
    FlowResult, Obs, Target, drop_duplicates, has, payload, payload_len,
)
from services.diagnosis.wording import who
from services.parser.flow_tail import STALL_S, FlowTail, PortReuse, near
from services.parser.long_flow import KEEP_SAME, LongFlow, Part
from services.parser.reply_time import DB_PORTS, Waits, asks_to_wait, http_path, server_time, within_limit
from services.payload_extractor.tls_extractor import _ALERT_DESC as ALERT_NAMES

_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
_INTERACTIVE_PORTS = {22, 23, 3389, 5900}      # 사람이 입력하는 통신: 늦은 답이 정상
_ONE_WAY_TCP_PORTS = {514, 601, 1514, 5044, 6514, 9997}  # 로그 전송: 답이 없는 것이 정상
_IGNORED_ALERTS = {0, 90, 100}                 # close_notify, user_canceled, no_renegotiation
_TLS_SMALL = 80  # 이보다 작은 암호화 데이터는 종료 알림·HTTP/2 제어일 수 있어 요청으로 보지 않는다

_RESEND_S = 0.2     # 흔한 운영체제의 가장 짧은 재전송 타이머

_M32 = 0xFFFFFFFF


def _gt(a: int, b: int) -> bool:
    """TCP 순번 비교 a > b (32비트 순환)."""
    return 0 < ((a - b) & _M32) < 0x80000000


def _client_direction(pkts, session) -> str:
    """클라이언트가 보낸 패킷의 방향."""
    for _, p in pkts:
        if has(p, "SYN"):
            if has(p, "ACK"):
                return "rev" if p.direction == "fwd" else "fwd"
            return p.direction
    # 연결 시작이 없으면 포트로 추정: 잘 알려진(낮은) 포트가 서버
    return "rev" if 0 < session.src_port < session.dst_port and session.src_port < 10000 else "fwd"


def _split_attempts(pkts, first: bool = True) -> list[list]:
    """같은 주소와 포트를 다시 쓴 연결을 나눈다. 늦게 도착한 옛 패킷은 어느 연결에도 넣지 않는다.

    first=False: 앞에 다른 연결이 있던 포트라, 처음부터 옛 패킷이 섞일 수 있다.
    """
    if first and not any(has(p, "SYN") and not has(p, "ACK") for _, p in pkts[1:]) and \
            len({p.seq for _, p in pkts if has(p, "SYN") and has(p, "ACK")}) <= 1:
        return [pkts]
    attempts, cur, reuse = [], [], PortReuse()
    top = synack = None             # 지금 연결에서 클라이언트가 보낸 끝, 서버의 시작 순번
    for n, item in enumerate(pkts):
        p = item[1]
        if has(p, "SYN") and not has(p, "ACK"):
            what = reuse.judge(p)
            if what == "late" or what == "maybe" and _goes_on(pkts[n + 1:], p):
                continue
            if what != "again":
                attempts.append(cur)
                cur, synack = [], None
            if what != "again" or reuse.syn is None:
                reuse.start(p)
                top = (p.seq + 1) & _M32
            cur.append(item)
            continue
        if has(p, "SYN"):
            if synack is not None and p.seq != synack and reuse.open and (reuse.syn is None or p.ack != (reuse.syn[1] + 1) & _M32):
                attempts.append(cur)        # 두 번째 연결의 SYN 이 캡처에 없다
                cur, reuse = [], PortReuse()
                top = p.ack
            elif (attempts or not first) and reuse.syn and p.ack != (reuse.syn[1] + 1) & _M32:
                continue
            synack = p.seq if synack is None or not cur else synack
        elif (attempts or not first) and reuse.syn and _is_old(p, reuse.syn, top, synack):
            continue
        reuse.feed(p)
        if reuse.syn and p.direction == reuse.syn[0] and not has(p, "RST"):
            end = (p.seq + payload_len(p)) & _M32
            top = end if _gt(end, top) else top
        cur.append(item)
    attempts.append(cur)
    return [a for a in attempts if a]


def _goes_on(later, syn) -> bool:
    """새 연결일 수 있는 SYN 뒤에도 앞 연결이 그대로 이어지는가. 그러면 SYN 은 길 잃은 옛 패킷이다."""
    for _, p in later:
        if p.direction != syn.direction and has(p, "ACK") and (has(p, "SYN") or has(p, "RST")):
            return p.ack != (syn.seq + 1) & _M32
        if p.direction == syn.direction and has(p, "SYN") and p.seq != syn.seq:
            return False            # 앞 연결이 이어지지 않은 채 또 새로 접속했다
        if p.direction == syn.direction and not has(p, "SYN") and not has(p, "RST"):
            return p.seq != (syn.seq + 1) & _M32
    return False


def _is_old(p, syn, top, synack) -> bool:
    """다시 쓴 포트에서, 앞 연결의 패킷이 새 연결 뒤에 도착한 것인가."""
    if p.direction == syn[0]:
        return not near(p.seq, syn[1]) or synack is None and _gt(p.seq, top)
    if synack is not None:
        return not near(p.seq, synack)
    return has(p, "ACK") and (not near(p.ack, syn[1]) or _gt(p.ack, top))


def _tls_records(p):
    """패킷 앞에서 시작하는 TLS 레코드 (종류, 길이, 본문 앞부분). 저장이 잘린 곳에서 멈춘다."""
    data, off = payload(p), 0
    while off + 5 <= len(data) and data[off] in (0x14, 0x15, 0x16, 0x17) and data[off + 1] == 3:
        size = (data[off + 3] << 8) | data[off + 4]
        yield data[off], size, data[off + 5:off + 5 + size]
        off += 5 + size


class _Conn:
    """연결 하나를 한 번 훑어 모은 사실."""

    def __init__(self, items, client_dir: str, capture_end: float):
        items, self.after_rst, ignored = _cut_at_server_rst(items, client_dir)
        self.items, self.capture_end = items, capture_end
        self.gave_up = False            # 뒤에 같은 포트로 또 접속했다. 그러면 capture_end 는 그 시각이다
        self.track = counter = FlowTail()
        self.client_dir = client_dir
        self.syn: list = []
        self.synack: list = []
        self.client_ack = None          # SYN-ACK 뒤 클라이언트의 첫 패킷
        self.rst = self.fin_c = self.fin_s = None
        self.seen = {"c": False, "s": False}
        self.data: list = []            # (순번, 패킷, 방향) 새 데이터만
        self.rtx: dict = {"c": {}, "s": {}}      # 방향 -> 순번(seq) -> [(idx, p)]
        self.loss: list[int] = []
        self.not_lost: list[int] = []            # 서버가 늦게 답해 다시 보낸 요청
        self.top = {"c": None, "s": None}        # 지금까지 본 데이터의 끝
        self.acked = {"c": None, "s": None}      # 상대가 확인해 준 위치
        self.first_ack = {"c": None, "s": None}
        self.ack_rtt: list[float] = []
        self.ack_rtt_c: list[float] = []         # 캡처 지점과 클라이언트 사이
        self.ttl_s: set[int] = set()
        self.zero: dict = {"c": None, "s": None}
        self.zero_done: list = []       # (방향, 시작 idx, 시작 ts, 끝 ts)
        self.gap = {"c": None, "s": None}        # 빠진 자리 (시작 seq, 다음 패킷 idx)
        starts = {"c": {}, "s": {}}
        win_seen = {d: any(p.window for _, p in items if self._d(p, client_dir) == d) for d in "cs"}

        for i, p in items:
            d = self._d(p, client_dir)
            o = "s" if d == "c" else "c"
            self.seen[d] = True
            if counter.add(p):
                self.loss.append(i)
            if has(p, "RST"):
                if self.rst is None and not (ignored and d == "s"):
                    self.rst = (i, p, d)
                continue
            if d == "s":
                self.ttl_s.add(p.ttl)
            if has(p, "SYN"):
                (self.synack if has(p, "ACK") else self.syn).append((i, p))
                self.top[d] = (p.seq + 1) & _M32
                if has(p, "ACK"):
                    self.acked[o] = p.ack
                    self.rst = None     # 거부당한 뒤 다시 시도해 연결됨
                continue
            if d == "c" and has(p, "ACK") and self.client_ack is None:
                self.client_ack = (i, p)
            if has(p, "ACK"):
                if self.first_ack[o] is None:
                    self.first_ack[o] = p.ack
                if self.acked[o] is None or _gt(p.ack, self.acked[o]):
                    self.acked[o] = p.ack
                    for seq_end, ts in list(starts[o].items()):
                        if not _gt(seq_end, p.ack):
                            if seq_end == p.ack:
                                (self.ack_rtt if d == "s" else self.ack_rtt_c).append(p.ts - ts)
                            del starts[o][seq_end]
            if win_seen[d] and not has(p, "FIN"):
                if p.window == 0 and self.zero[d] is None:
                    self.zero[d] = (i, p.ts)
                elif p.window and self.zero[d] is not None:
                    self.zero_done.append((d, *self.zero[d], p.ts, True))
                    self.zero[d] = None

            n = payload_len(p)
            if n > 0:
                end = (p.seq + n) & _M32
                top = self.top[d]
                probe = top is not None and n <= 1 and p.seq in ((top - 1) & _M32, top) \
                    and (p.seq != top or self.zero[o] is not None)
                if not probe:
                    if top is not None and _gt(top, p.seq):
                        # 이미 지나간 자리: 본 적 있으면 재전송, 처음이면 빈자리를 채운 것
                        seen_before = any(q.seq == p.seq for _, q, dd in self.data[-60:] if dd == d) \
                            or p.seq in self.rtx[d]
                        if (seen_before or self.loss[-1:] == [i]) and self.zero[o] is None:
                            self.rtx[d].setdefault(p.seq, []).append((i, p))
                        if not seen_before:
                            self.data.append((i, p, d))
                        if self.gap[d] and p.seq == self.gap[d][0]:
                            self.gap[d] = None
                    else:
                        if top is not None and _gt(p.seq, top) and self.gap[d] is None:
                            self.gap[d] = (top, i)
                        self.data.append((i, p, d))
                        starts[d][end] = p.ts
                    if top is None or _gt(end, top):
                        self.top[d] = end
            if has(p, "FIN"):
                if d == "c":
                    self.fin_c = self.fin_c or (i, p)
                else:
                    self.fin_s = self.fin_s or (i, p)

        self.data_count = counter.data
        counter.finish()
        if self.after_rst:
            self.ttl_s.add(self.after_rst[1].ttl)
        self.last_ts = items[-1][1].ts
        for d in "cs":
            if self.zero[d] is not None:
                self.zero_done.append((d, *self.zero[d], self.last_ts, False))

    @staticmethod
    def _d(p, client_dir):
        return "c" if p.direction == client_dir else "s"

    def earlier(self, idx: int):
        """idx 앞의 (순번, 패킷, 방향). RST 는 뺀다."""
        return [(i, p, self._d(p, self.client_dir)) for i, p in self.items if i < idx and not has(p, "RST")]

    def unseen(self, d: str) -> bool:
        """상대가 확인해 준 데이터가 캡처에 없다 = 캡처가 놓쳤다."""
        base = self.top[d] if self.top[d] is not None else self.first_ack[d]
        ack = self.acked[d]
        # FIN 이 순번 1 을 쓰므로 1 차이는 정상
        return base is not None and ack is not None and _gt(ack, (base + 1) & _M32)

    def rtt(self) -> float | None:
        """캡처 지점과 서버 사이의 왕복 시간."""
        # SYN 을 다시 보냈으면 어느 SYN 의 답인지 몰라 왕복 시간으로 쓰지 않는다
        # 다만 뒤에 잰 왕복과 맞는 SYN 이 있으면 그 SYN 의 답이다
        k = self._answered_syn()
        if k is not None:
            return self.synack[0][1].ts - self.syn[k][1].ts
        return min(self.ack_rtt) if self.ack_rtt else None

    @property
    def sure_rtt(self) -> bool:
        return self._answered_syn() is not None

    def _answered_syn(self) -> int | None:
        """첫 수락(SYN-ACK)이 몇 번째 SYN 의 답인지. 알 수 없으면 None."""
        if not self.synack:
            return None
        at = self.synack[0][1].ts
        waits = [at - p.ts for _, p in self.syn if p.ts <= at]
        if len(waits) <= 1:
            return 0 if waits else None
        if not self.ack_rtt:
            return 0 if len(self.synack) >= len(self.syn) else None         # 서버가 SYN 마다 답했다
        rtt = min(self.ack_rtt)
        k = min(range(len(waits)), key=lambda n: abs(waits[n] - rtt))
        return k if abs(waits[k] - rtt) <= max(0.2 * rtt, 0.05) else None

    def syn_story(self) -> tuple[int, int, float]:
        """다시 보낸 SYN 을 (답을 받지 못한 수, 왕복이 길어 일찍 다시 보낸 수, 연결되기까지 걸린 시간) 으로 나눈다."""
        if len(self.syn) < 2 or not self.synack or self.syn[-1][1].ts - self.syn[0][1].ts < _RESEND_S:
            return 0, 0, 0.0        # 타이머로 다시 보낸 것이라기에는 너무 붙어 있다
        at = self.synack[0][1].ts
        before = sum(1 for _, p in self.syn if p.ts <= at)
        after = len(self.syn) - before
        k = self._answered_syn()
        lost = before - 1 if k is None else k
        end = at
        if after:
            # 수락이 지나간 뒤의 SYN: 수락이 돌아가는 길이 길면 정상이고, 아니면 수락이 사라진 것이다
            back = self.client_ack[1].ts - at if self.client_ack else 0.0
            if not self.ack_rtt_c or min(self.ack_rtt_c) < back * 0.8:
                lost += after
                end = max((p.ts for _, p in self.synack if not self.client_ack or p.ts <= self.client_ack[1].ts), default=at)
        end = max(end, self.syn[min(lost, len(self.syn) - 1)][1].ts)     # 사라진 SYN 을 다시 보낸 때보다 먼저 연결될 수는 없다
        return lost, len(self.syn) - 1 - lost, end - self.syn[0][1].ts

    @property
    def path_rtt(self) -> float:
        """양 끝 사이의 왕복: 캡처 지점에서 서버까지와 클라이언트까지를 더한 값."""
        k = self._answered_syn()
        ahead = self.synack[0][1].ts - self.syn[k][1].ts if k is not None else min(self.ack_rtt, default=0.0)
        return ahead + (self.client_ack[1].ts - self.synack[0][1].ts if self.client_ack else 0.0)

    def acked_at(self, request, before: int) -> float | None:
        """요청부터 서버가 받았다고 따로 확인한 때까지. 확인이 답(순번 before)에 실려 왔으면 None."""
        end = (request.seq + payload_len(request)) & _M32
        for i, p in self.items:
            if i >= before:
                return None
            if p.ts >= request.ts and self._d(p, self.client_dir) == "s" and has(p, "ACK") and not _gt(end, p.ack):
                return p.ts - request.ts
        return None

    def stuck(self, d: str):
        """끝까지 확인받지 못하고 2번 넘게 다시 보낸 데이터."""
        for seq, sent in self.rtx[d].items():
            if len(sent) >= 2 and (self.acked[d] is None or not _gt(self.acked[d], seq)):
                return seq, sent
        return None

    def close(self) -> tuple[float, str | None]:
        """(끝난 시각, 먼저 끝낸 쪽). 열려 있으면 캡처 끝."""
        ends = [(x[1].ts, w) for x, w in ((self.fin_c, "c"), (self.fin_s, "s")) if x]
        if self.rst:
            ends.append((self.rst[1].ts, self.rst[2]))
        return min(ends) if ends else (self.capture_end, None)


def _cut_at_server_rst(items, client_dir):
    """(RST 까지의 패킷, 그 뒤에 온 첫 서버 패킷, 클라이언트가 RST 를 무시했는지).

    연결을 끊은 쪽은 더 보내지 않는다. 서버 주소의 RST 뒤에 서버 패킷이 또 오면 RST 는 중간 장비가
    끼워 넣은 것일 수 있으므로, 그 뒤의 답을 '서버가 답했다'고 읽지 않도록 여기서 끊는다.
    """
    k = next((n for n, (_, p) in enumerate(items) if has(p, "RST") and p.direction != client_dir), None)
    if k is None:
        return items, None, False
    later = items[k + 1:]
    n = next((n for n, (_, p) in enumerate(later) if p.direction != client_dir and not has(p, "RST")), None)
    if n is None or any(has(p, "SYN") and p.direction == client_dir for _, p in later):
        return items, None, False       # 더 온 것이 없거나, 클라이언트가 새로 시도함
    if any(p.direction == client_dir and not has(p, "RST") for _, p in later[n + 1:]):
        return items, None, True        # 클라이언트가 RST 를 무시하고 통신을 이어 감
    return items[:k + 1], later[n], False


def _rst_evidence(c, note: str) -> list[tuple[int, str]]:
    return [(c.rst[0], note)] + ([(c.after_rst[0], say("ev.after_rst"))] if c.after_rst else [])


def _rst_side(conn: _Conn, server_ttls: set[int]) -> tuple[str, str, bool]:
    return _rst_origin(conn.rst[1].ttl, conn.ttl_s or server_ttls, conn.after_rst is not None)


def _rst_origin(ttl: int, server_ttls: set[int], more_came: bool) -> tuple[str, str, bool]:
    """서버 주소로 온 RST 를 서버가 보냈는지 TTL 과 순서로 가늠한다. (쪽, 설명, TTL 로 확인했는지)"""
    known = {t for t in server_ttls if t}
    if not ttl or not known:
        return "server", say("rst.no_baseline"), False
    if min(abs(ttl - k) for k in known) <= 2:
        if more_came:
            return "unknown", say("rst.same_ttl_late", ttl=ttl), False
        return "server", say("rst.same_ttl", ttl=ttl), True
    return "network", say("rst.other_ttl_late" if more_came else "rst.other_ttl", ttl=ttl,
                          known=", ".join(map(str, sorted(known)))), False


def analyze_tcp(session, packets: list, capture_end: float, server_ttls: dict[str, set[int]]) -> FlowResult:
    """세션 하나를 연결마다 판정해 합친다. 저장되지 않은 뒷부분의 연결도 같은 규칙으로 본다."""
    long = next((p.flow_tail for p in reversed(packets) if isinstance(p.flow_tail, LongFlow)), None)
    if long is None:
        unseen = session.packet_count > len(packets)
        tail = FlowTail(packets).finish() if unseen else None
        res = analyze_part(session, packets, tail, packets[-1].ts if unseen else capture_end, server_ttls)
        res.unseen = unseen
        res.unclear |= res.unseen
        return res
    res = FlowResult(unseen=long.unseen, unclear=long.unseen, last_index=len(packets) - 1)
    parts = [Part(packets[:long.head], None, long.head_ts, 0)] if long.head else []
    last_of = {p.shape: p for p in long.parts if p.shape is not None}
    for n, part in enumerate(parts + long.parts):
        end = capture_end if part.end is None else part.end
        tail = FlowTail(part.packets).finish() if part.cut and part.tail is None else part.tail
        one = analyze_part(session, part.packets, tail, end, server_ttls, first=n == 0, final=part.end is None or part.cut)
        _relocate(one, part, packets)
        for o in one.observations:
            o.info["conn"] = (n, o.info["conn"])
        left = long.same[part.shape] - KEEP_SAME if part.shape is not None and last_of[part.shape] is part else 0
        if left > 0:                    # 남기지 않고 세기만 한 같은 모양의 연결
            for kind in {o.kind for o in one.observations}:
                o = next(o for o in one.observations if o.kind == kind)
                o.info["more"], o.info["more_until"] = left, long.last_ts[part.shape]
        res.absorb(one)
    if long.rest is not None:
        long.rest.judged_n = long.rest.connections      # 남긴 것과 같은 모양이거나 정상인 연결이다
        res.add_counts(long.rest)
        res.judged = True
    ended = part.end is not None and not part.cut       # 마지막 묶음도 끝난 접속이면 이미 적혀 있다
    res.starts = [*long.starts] + ([] if ended else one.starts)
    res.silent = [*zip(*[iter(long.silent)] * 4)] + ([] if ended else one.silent)
    res.late_reply_n = long.late_reply
    return res


def _relocate(one: FlowResult, part: Part, stored: list) -> None:
    """연결 안의 순번을 세션에 저장된 순번으로 바꾼다. 저장되지 않은 패킷은 열어 볼 수 없으므로 마지막 저장 패킷을 가리킨다."""
    last = len(stored) - 1

    def place(i: int) -> int | None:
        return None if part.base is None or part.base + i > last else part.base + i

    places = [place(i) for i in one.retransmits]
    one.retransmits = [i for i in places if i is not None]
    one.tail_resent += places.count(None)
    one.syn_lost = [last if place(i) is None else place(i) for i in one.syn_lost]
    for o in one.observations:
        kept = [(place(i), note) for i, note in o.evidence if place(i) is not None]
        if len(kept) == len(o.evidence):
            o.evidence = kept
            continue
        times = [part.packets[i].ts for i, _ in o.evidence if i < len(part.packets)]
        o.evidence = kept + [(last, say("ev.last_stored"))]
        if "at" not in o.info:
            o.info["span"] = min(times), max(times)
            later = min(times) - stored[-1].ts
            o.why.append(say("why.after_stored", seconds=later) if later >= 0.05 else say("why.right_after_stored"))


def analyze_part(session, packets: list, tail: FlowTail | None, end_ts: float, server_ttls: dict[str, set[int]],
                 first: bool = True, final: bool = True) -> FlowResult:
    """이어진 패킷 묶음 하나. tail 은 묶음에 담지 못한 뒷부분의 요약이다. final=False: 뒤에 같은 포트로 또 접속했다."""
    res = FlowResult(truncated=tail is not None, last_index=len(packets) - 1)
    pkts, res.duplicates = drop_duplicates(packets)
    if not pkts:
        return res
    attempts = _split_attempts(pkts, first)
    for n, items in enumerate(attempts):
        last = n == len(attempts) - 1
        end = end_ts if last else attempts[n + 1][0][1].ts
        client_dir = _client_direction(items, session)
        ends = ((session.src_ip, session.src_port), (session.dst_ip, session.dst_port))
        (cip, cport), (sip, sport) = ends if client_dir == "fwd" else ends[::-1]
        target = Target(cip, cport, sip, sport, "TCP")
        cut = tail is not None and last
        # 연결마다 따로 판정한 뒤 합친다. 한쪽의 결과가 다른 쪽을 덮지 않는다
        one = FlowResult(target=target, last_index=res.last_index)
        conn = _Conn(items, client_dir, end)
        conn.gave_up = not (last and final)
        if cut and tail.reuse.open and not (conn.synack or conn.data or conn.client_ack):
            one.unclear = True          # 연결 맺기의 결과가 저장되지 않은 곳에 있다
        else:
            _judge(conn, one, target, session, cut, server_ttls.get(sip, set()))
            if cut and one.connected:
                one.data_packets += tail.data
                one.tail_resent = tail.resent
                judge_track(tail, one, session, client_dir, end, conn.ttl_s, stored=False)
        silent = next((o for o in one.observations if o.kind == "tcp_no_response"), None)
        if one.connected:
            one.starts = [items[0][1].ts]
        elif silent:
            one.silent = [(conn.syn[0][1].ts, conn.syn[-1][1].ts, AT_END if silent.info.get("edge") else TWICE if silent.info.get("quick") else SILENT, 1)]
        if silent and not last:
            follows = (conn.syn[-1][1].seq + 1) & _M32
            one.late_reply_n = int(any(p.ack == follows and p.ts >= end and has(p, "SYN") and has(p, "ACK") for _, p in pkts))
        for o in one.observations:
            o.info.setdefault("until", items[-1][1].ts)
            o.info["conn"] = n
        res.absorb(one.count())
    return res


def _judge(c: _Conn, res: FlowResult, target: Target, session,
           truncated: bool, server_ttls: set[int]) -> None:
    started = bool(c.syn or c.synack)
    stages = {"tcp": "unknown", "tls": "not_seen", "response": "not_seen", "teardown": "not_seen"}

    def add(kind, stage, confidence, side="unknown", why=(), evidence=(), **info):
        st = dict(stages)
        if stage:
            st[stage] = "failed"
        res.observations.append(Obs(
            kind, target, session.session_id, confidence, side, stage, list(why),
            list(evidence), st, {"sni": (session.meta or {}).get("tls_sni"), **info}, c.items[0][1].ts))

    res.mid_capture |= not started
    res.capture_loss |= c.unseen("c") or c.unseen("s")

    # ── 1. 연결 맺기 ────────────────────────────────────────────────────────
    if started and not c.synack:
        if c.client_ack or c.data:
            # 서버의 SYN-ACK 없이 다음 단계로 넘어갔다 = 연결은 됐고 한쪽 방향만 캡처됨
            stages["tcp"] = "not_seen"
            if not c.seen["s"]:
                res.one_way = True
                add("one_way", None, "inconclusive",
                    why=[say("why.one_way")],
                    evidence=[(c.syn[0][0], say("ev.syn")), (c.items[-1][0], say("ev.one_way_goes_on"))])
                return
        else:
            _judge_no_synack(c, res, add, server_ttls)
            return
    elif c.synack and not c.client_ack and not c.data and not c.rst and not c.fin_c:
        i, p = c.synack[0]
        if len(c.synack) >= 2 or len(c.syn) >= 2 and c.syn[-1][1].ts > p.ts:
            res.judged = True
            add("synack_not_acked", "tcp", "likely",
                why=[say("why.synack_not_acked", n=len(c.synack))],
                evidence=[(i, say("ev.synack_server"))] + [(j, say("ev.synack_again")) for j, _ in c.synack[1:4]])
        return
    elif not c.seen["c"] or not c.seen["s"]:
        res.one_way = True
        return

    stages["tcp"] = "ok" if c.synack else "not_seen"
    res.judged = res.connected = True

    # ── 2. 손실 집계 (engine 이 같은 구간끼리 합쳐 판단) ───────────────────
    res.data_packets += c.data_count
    res.retransmits += c.loss
    lost, early, took = c.syn_story()
    if lost:
        res.retransmits += [i for i, _ in c.syn[1:lost + 1]]
        res.data_packets += lost
        res.syn_lost += [i for i, _ in c.syn[1:lost + 1]]
        res.connect_delay = max(res.connect_delay, took)

    rtt = c.rtt()
    if started and len(c.syn) == 1 and c.synack and rtt is not None and rtt >= HIGH_RTT_S:
        add("high_latency", None, "likely", "network",
            why=[say("why.high_latency", ms=rtt * 1000)],
            evidence=[(c.syn[0][0], say("ev.syn")), (c.synack[0][0], say("ev.synack"))], seconds=rtt)

    elif early and c.path_rtt >= HIGH_RTT_S:
        add("high_latency", None, "likely", "network",
            why=[say("why.path_rtt", ms=c.path_rtt * 1000),
                 say("why.syn_early", n=early)],
            evidence=[(c.syn[0][0], say("ev.syn"))] + [(i, say("ev.syn_early")) for i, _ in c.syn[1:4]]
            + [(c.synack[0][0], say("ev.synack"))], seconds=c.path_rtt)

    if lost:
        if took >= SLOW_CONNECT_S:
            add("slow_connect", "tcp", "likely",
                why=[say("why.slow_connect", n=lost, seconds=took)],
                evidence=[(c.syn[0][0], say("ev.syn_first"))] + [(i, say("ev.syn_again")) for i, _ in c.syn[1:4]]
                + [(c.synack[0][0], say("ev.synack"))], seconds=took, lost=lost)

    tls = _TlsView(c)
    end_ts, closer = c.close()
    where = "tls" if tls.hello and not tls.done else "response"
    if tls.done:
        stages["tls"] = "ok"

    # ── 3. 데이터가 전달되지 않고 멈춤 ─────────────────────────────────────
    if not truncated:
        for d in "cs":
            hit = c.stuck(d)
            if hit is None:
                continue
            _, sent = hit
            size = payload_len(sent[0][1])
            sender = who(d)
            first = next((i for i, p, dd in c.data if dd == d and p.seq == sent[0][1].seq), sent[0][0])
            ev = [(first, say("ev.sent", who=sender, size=size))] + [(i, say("ev.same_again")) for i, _ in sent[:4]]
            if size >= BIG_SEGMENT:
                add("large_packet_stall", where, "likely", "network",
                    why=[say("why.large_stall", who=sender, size=size, n=len(sent)),
                         say("why.small_ok" if c.synack else "why.no_setup")],
                    evidence=ev, direction=d)
            else:
                add("data_not_acked", where, "likely",
                    why=[say("why.data_not_acked", who=sender, size=size, n=len(sent))],
                    evidence=ev, direction=d)
            res.retransmits = [i for i in res.retransmits if i not in c.loss]  # 같은 원인을 손실로 또 세지 않는다
            return
        for d in "cs":
            if c.gap[d] and c.acked[d] == c.gap[d][0] \
                    and c.capture_end - _ts_of(c, c.gap[d][1]) >= WAIT_S:
                add("missing_data", where, "likely", "network",
                    why=[say("why.missing_data", who=who(d))],
                    evidence=[(c.gap[d][1], say("ev.after_gap"))], direction=d)
                return

    # ── 4. 받는 쪽이 버퍼가 차서 멈춤 ──────────────────────────────────────
    for d, i, ts0, ts1, reopened in c.zero_done:
        if ts1 - ts0 >= SLOW_RESPONSE_S:
            add("zero_window", "response", "confirmed", "client" if d == "c" else "server",
                why=[say("why.window_reopened" if reopened else "why.window_closed", who=who(d), seconds=ts1 - ts0)],
                evidence=[(i, say("ev.zero_window"))], seconds=ts1 - ts0)
            break

    # ── 5. 손실로 멈춘 시간, 답 없는 keep-alive ────────────────────────────
    if not truncated and judge_track(c.track, res, session, c.client_dir, c.capture_end, c.ttl_s, stored=True):
        return

    # ── 6. TLS ─────────────────────────────────────────────────────────────
    if tls.hello and not tls.done:
        if _judge_tls(c, tls, add, stages, truncated, server_ttls, end_ts, closer):
            return
        if tls.failed_to_judge:
            res.judged = False
            return

    # ── 7. 서버 응답 ───────────────────────────────────────────────────────
    _judge_response(c, tls, add, stages, truncated, server_ttls, end_ts, closer, rtt, target)
    if c.not_lost and any(o.kind == "slow_response" for o in res.observations):
        res.retransmits = [i for i in res.retransmits if i not in c.not_lost]       # 늦은 답을 손실로 또 세지 않는다


def _ts_of(c: _Conn, idx: int) -> float:
    return next(p.ts for i, p in c.items if i == idx)


def _judge_no_synack(c: _Conn, res: FlowResult, add, server_ttls) -> None:
    i0, _ = c.syn[0]
    resent = c.syn[1:]
    if c.rst and c.rst[2] == "s":
        res.judged = True
        side, note, sure = _rst_side(c, server_ttls)
        add("tcp_refused", "tcp", "confirmed" if sure else "likely", side,
            why=[say("why.refused"), note],
            evidence=[(i0, say("ev.syn"))] + _rst_evidence(c, say("ev.refused")))
        return
    ev = [(i0, say("ev.syn"))] + [(i, say("ev.syn_no_reply")) for i, _ in resent[:4]]
    waited = c.capture_end - c.syn[-1][1].ts
    # 한 번 다시 보내자마자 캡처가 끝났으면 다음 것에 답이 왔을 수 있다. 첫 요청부터 기다린 시간으로 본다
    if resent and (c.gave_up or c.capture_end - c.syn[0][1].ts >= WAIT_S):
        res.judged = True
        add("tcp_no_response", "tcp", "confirmed",
            why=[say("why.syn_resent", n=len(c.syn)),
                 say("why.syn_resent_sure")], evidence=ev)
    elif waited >= WAIT_S:
        res.judged = True
        add("tcp_no_response", "tcp", "likely",
            why=[say("why.syn_waited", seconds=waited)], evidence=ev)
    elif c.gave_up:
        # 바로 뒤에 순번만 바꾼 SYN 이 또 보이는 것은 중간 장비가 고쳐 보낸 것일 수 있다. 연결되지 않을 때만 말한다 (engine)
        quick = waited < DUP_WINDOW_S
        res.judged = not quick
        add("tcp_no_response", "tcp", "inconclusive" if quick else "likely",
            why=[say("why.syn_gave_up", seconds=waited)], evidence=ev, quick=quick, gave_up=True)
    else:
        add("tcp_no_response", "tcp", "inconclusive",
            why=[say("why.syn_edge")], evidence=ev, edge=True)


class _TlsView:
    """암호화되지 않은 TLS 단계만 읽는다."""

    def __init__(self, c: _Conn):
        self.hello = self.server_hello = None
        self.client_go_on = self.done = False
        self.alert = None               # (idx, 방향, 코드, 치명 여부)
        self.failed_to_judge = False
        self.other_reply = None
        self.hidden_alert = None        # 서버 답 뒤 클라이언트가 보낸 짧은 암호화 기록 = 암호화된 오류 알림으로 보임
        for i, p, d in c.data:
            if d == "s" and self.hello and not self.server_hello and payload(p).startswith(b"HTTP/"):
                self.other_reply = i
            for kind, size, body in _tls_records(p):
                if kind == 0x16 and d == "c" and body[:1] == b"\x01" and not self.client_go_on:
                    self.hello, self.server_hello = (i, p), None   # 재협상 요청 뒤의 두 번째 ClientHello 포함
                elif kind == 0x16 and d == "s" and body[:1] == b"\x02":
                    self.server_hello = (i, p)
                elif d == "c" and self.server_hello and (kind == 0x16 or kind == 0x17 and size >= 40):
                    # 1.2 는 키 교환, 1.3 은 암호화된 Finished(53바이트 이상)를 보내면 협상을 이어 간 것이다
                    self.client_go_on = True
                elif kind in (0x15, 0x17) and d == "c" and self.server_hello and size != 2 and not self.client_go_on:
                    self.hidden_alert = i
                elif kind == 0x15 and size == 2 and len(body) == 2 and body[1] not in _IGNORED_ALERTS \
                        and (body[0] == 2 or self.alert is None):
                    self.alert = (i, d, body[1], body[0] == 2)
        self.done = self.client_go_on and not (self.alert and self.alert[3])


def _judge_tls(c, tls, add, stages, truncated, server_ttls, end_ts, closer) -> bool:
    """TLS 단계에서 문제를 찾으면 True. 판단할 수 없으면 tls.failed_to_judge 를 켠다."""
    hi, hp = tls.hello
    hello_ev = (hi, say("ev.client_hello"))
    stages["tls"] = "unknown"

    if tls.alert and (tls.alert[3] or closer):
        i, d, code, _ = tls.alert
        name = ALERT_NAMES.get(code, f"alert_{code}")
        # side 는 거절을 보낸 쪽이다. 고칠 쪽이라는 뜻이 아니다. 앞서 온 같은 쪽 패킷과 TTL 이 같을 때만 적는다.
        ttl = next(p.ttl for k, p in c.items if k == i)
        before = {p.ttl for k, p, dd in c.earlier(i) if dd == d and p.ttl}
        same = bool(ttl and before) and min(abs(ttl - b) for b in before) <= 2
        side = ("client" if d == "c" else "server") if same else "unknown"
        add("tls_alert", "tls", "confirmed", side,
            why=[say("why.tls_alert", who=who(d), alert=name, code=code),
                 say("why.alert_ttl_same" if same else "why.alert_ttl_unknown", who=who(d))],
            evidence=[hello_ev, (i, say("ev.tls_alert", alert=name))], alert=name, alert_from=d)
        return True
    if tls.other_reply is not None:
        add("tls_wrong_protocol", "tls", "confirmed", "unknown",
            why=[say("why.tls_plain")],
            evidence=[hello_ev, (tls.other_reply, say("ev.plain_reply"))])
        return True
    if c.unseen("s") or truncated:
        tls.failed_to_judge = True      # 서버 답이 있었는데 캡처가 놓쳤을 수 있다
        return False

    if tls.server_hello is None:
        waited = end_ts - hp.ts
        if c.rst and c.rst[2] == "s":
            side, note, _ = _rst_side(c, server_ttls)
            add("tls_reset", "tls", "likely", side,
                why=[say("why.tls_reset"), note],
                evidence=[hello_ev] + _rst_evidence(c, say("ev.reset")))
            return True
        if closer == "s":
            add("tls_closed", "tls", "likely", "server",
                why=[say("why.tls_closed")],
                evidence=[hello_ev, (c.fin_s[0], say("ev.server_closed"))])
            return True
        if waited >= WAIT_S:
            acked = c.acked["c"] is not None and _gt(c.acked["c"], hp.seq)
            add("tls_no_reply", "tls", "likely", "unknown",
                why=[say("why.tls_no_reply", seconds=waited),
                     say("why.request_acked" if acked else "why.request_not_acked")],
                evidence=[hello_ev])
            return True
    elif closer:
        by = who(closer)
        ev = c.rst[0] if c.rst and c.rst[1].ts == end_ts else (c.fin_c if closer == "c" else c.fin_s)[0]
        forced = c.rst is not None and c.rst[1].ts == end_ts
        why = [say("why.tls_unfinished", who=by)]
        proof = [hello_ev, (tls.server_hello[0], say("ev.server_hello"))]
        if tls.hidden_alert is not None:
            why.append(say("why.tls_hidden_alert"))
            proof.append((tls.hidden_alert, say("ev.hidden_alert")))
        elif not forced:
            why.append(say("why.tls_quiet"))
        add("tls_unfinished", "tls", "likely" if forced or tls.hidden_alert is not None else "inconclusive", "unknown",
            why=why, evidence=proof + [(ev, say("ev.cut_by", who=by))],
            closer=closer)
        return True
    tls.failed_to_judge = True
    return False


def _session_tickets(data) -> set[int]:
    """TLS 1.3 서버가 악수 직후 요청과 무관하게 보내는 세션 티켓의 순번. 첫 답으로 세면 느린 응답을 놓친다.

    같은 크기의 작은 기록 두 개이고, 첫 개가 요청보다 먼저 왔거나 둘이 붙어서 온 경우만 티켓으로 본다.
    """
    found: list[tuple[int, int, int]] = []      # (순번, 크기, 그때까지 클라이언트 요청 수)
    asked = 0
    for i, p, d in data:
        sizes = [size for kind, size, _ in _tls_records(p) if kind == 0x17]
        if d == "c":
            # 협상 마무리(0x14 로 시작하는 묶음)는 요청이 아니다
            asked += payload_len(p) >= _TLS_SMALL and payload(p)[:1] != b"\x14"
            continue
        if len(sizes) == 1 and payload_len(p) == 2 * (sizes[0] + 5):
            sizes *= 2          # 페이로드는 앞부분만 저장되므로 두 번째 기록은 길이로 안다
        found += [(i, size, asked) for size in sizes]
        if len(found) >= 2:
            break
    if len(found) < 2:
        return set()
    (i, a, n1), (j, b, n2) = found[:2]
    return {i, j} if a == b and 50 <= a <= 600 and (n1 == 0 or n1 == n2) else set()


def _judge_response(c, tls, add, stages, truncated, server_ttls, end_ts, closer, rtt, target) -> None:
    encrypted = tls.done
    start = _pos(c, tls.server_hello[0]) if encrypted and tls.server_hello else 0

    def is_request(p) -> bool:
        return payload_len(p) >= _TLS_SMALL if encrypted else True

    waits, pending, answered, request = Waits(), None, False, b""
    # 서버 답(ServerHello) 묶음에 이어진 인증서 등은 빼고, 클라이언트가 협상을 마친 뒤부터 본다
    after = next((n for n in range(start + 1, len(c.data)) if c.data[n][2] == "c"), len(c.data)) if encrypted else 0
    tickets = _session_tickets(c.data[after:]) if encrypted else set()
    ticket_last, unknown = False, None
    for i, p, d in c.data[start:]:
        if d == "c":
            if pending is None:
                request = b"" if encrypted else payload(p)
                waits.next_request()
            pending, ticket_last = (i, p), False
            continue
        if i in tickets:
            ticket_last = True
            continue
        body = payload(p)
        if not encrypted and body.startswith(b"HTTP/1.") and body[9:10] == b"5" and body[9:12].isdigit():
            code = body[9:12].decode()
            add("http_error", "response", "confirmed", "server",
                why=[say("why.http_error", code=code)],
                evidence=([(pending[0], say("ev.request"))] if pending else []) + [(i, say("ev.http", code=code))], code=code)
        if pending:
            wait = p.ts - pending[1].ts
            asked, copies = _asked_again(c, pending[1], i, p.ts)
            if p.ts - asked.ts >= SLOW_RESPONSE_S and is_request(pending[1]) and p.seq not in c.rtx["s"]:
                got = c.acked_at(asked, i)
                known = rtt if c.sure_rtt or rtt is None or rtt < wait * 0.8 else None
                served = server_time(p.ts - asked.ts, got, known)
                if served is not None:
                    if served >= SLOW_RESPONSE_S and (len(copies) == 1 or asked is pending[1]):
                        c.not_lost += copies
                    waits.add(served, wait, pending[1].ts, known, request, payload(p), payload_len(p), (pending[0], i))
                elif unknown is None or wait > unknown[0]:
                    unknown = (wait, pending[0], i)
            pending = None
        else:
            waits.more(payload_len(p))
        answered = True
    if pending and ticket_last:
        pending = None          # 티켓이 아니라 짧은 답이었을 수도 있으므로 '답이 없다'고 하지 않는다
    if answered:
        stages["response"] = "ok"

    if target.dport not in _INTERACTIVE_PORTS and not c.unseen("s"):
        said = slow_reply(waits, target.dport)
        if said:
            conf, side, why, (i, j, _), info = said
            add("slow_response", "response", conf, side, why=why, evidence=[(i, say("ev.request")), (j, say("ev.reply"))], **info)
        elif unknown:
            wait, i, j = unknown
            add("slow_response", "response", "inconclusive", "unknown",
                why=[say("why.first_reply", seconds=wait),
                     say("why.no_rtt")],
                evidence=[(i, say("ev.request")), (j, say("ev.reply"))], seconds=wait)

    fin_before_rst = c.rst and any(f and f[1].ts <= c.rst[1].ts for f in (c.fin_c, c.fin_s))
    if truncated:
        stages["teardown"] = "unknown"
        return
    stages["teardown"] = "ok" if (c.fin_c or c.fin_s) else ("unknown" if c.rst else "not_seen")
    if c.unseen("s"):
        return

    # 답을 못 받고 끝난 마지막 요청
    if pending and is_request(pending[1]) and not (c.fin_c and c.fin_c[1].ts < pending[1].ts):
        i, p = pending
        wait = max(0.0, end_ts - p.ts)
        http = payload(p).startswith(_HTTP_METHODS)
        first = not answered
        ask = [(i, say("ev.unanswered"))]
        idle = p.ts - max([q.ts for k, q in c.items if k < i], default=p.ts)
        conf = "likely" if first or http or encrypted else _reset_confidence(payload_len(p), idle, target.dport)
        if c.rst and c.rst[2] == "s" and not fin_before_rst and conf:
            side, note, _ = _rst_side(c, server_ttls)
            why = [say("why.reset_on_request"), note]
            why.append(_idle_text(idle))
            add("reset_on_request", "response", conf, side, why=why,
                evidence=ask + _rst_evidence(c, say("ev.reset")), idle=idle)
        elif closer == "s" and (first or http):
            add("closed_without_reply", "response", "likely" if http else "inconclusive", "server",
                why=[say("why.closed_without_reply")],
                evidence=ask + [((c.fin_s or c.rst)[0], say("ev.server_closed"))])
        elif wait >= WAIT_S and target.dport not in _ONE_WAY_TCP_PORTS | _INTERACTIVE_PORTS \
                and (first or http or closer == "c"):
            acked = c.acked["c"] is not None and _gt(c.acked["c"], p.seq)
            # 기다리는 통신(롱 폴링)은 캡처가 끝날 때 늘 답을 기다리는 중이다
            holding = waits.is_holding(target.dport in DB_PORTS) or asks_to_wait(request) or closer is None and within_limit(request, wait)
            sure = (http or encrypted or closer == "c") and (http or first or encrypted) and not holding
            add("no_reply", "response", "likely" if sure else "inconclusive",
                "server" if acked and sure else "unknown",
                why=[say("why.no_reply", seconds=wait),
                     say("why.request_acked" if acked else "why.request_not_acked")]
                + ([say("why.client_gave_up")] if closer == "c" else [])
                + ([MAYBE_HELD] if holding else []),
                evidence=ask, seconds=wait, waits=waits, path=http_path(request))
        else:
            stages["response"] = "unknown"
        return

    # 데이터를 주고받는 도중의 강제 종료
    if c.rst and not fin_before_rst and c.data and c.data[-1][2] == "s":
        i, p, _ = c.data[-1]
        by_server = c.rst[2] == "s"
        cut, proof = _cut_short(c.track, "rev" if c.client_dir == "fwd" else "fwd")
        if cut or (by_server and c.rst[1].ts - p.ts < ABORT_S):
            side, note, _ = _rst_side(c, server_ttls) if by_server else ("client", say("rst.by_client"), True)
            add("reset_mid_transfer", "teardown", "likely" if by_server and cut else "inconclusive", side,
                why=[proof or _ABORTED, note],
                evidence=[(i, say("ev.last_data"))] + _rst_evidence(c, say("ev.reset")), by="s" if by_server else "c")


def _asked_again(c: _Conn, request, before: int, until: float):
    """(답을 기다린 시간을 셀 요청, 다시 보낸 것의 순번들). 서버가 다시 보내기 전에 받았다고 했으면 첫 요청부터 센다."""
    copies = [(i, p) for i, p in c.rtx["c"].get(request.seq, ()) if i < before and p.ts <= until]
    if not copies:
        return request, []
    got = c.acked_at(request, copies[0][0])
    return request if got is not None else copies[-1][1], [i for i, _ in copies]


def _pos(c: _Conn, idx: int) -> int:
    return next((n for n, x in enumerate(c.data) if x[0] == idx), 0)


_ABORTED = say("why.aborted")


MAYBE_HELD = say("held.maybe")
HINT = say("why.hint")


def slow_reply(waits: Waits, port: int):
    """늦은 답을 어떻게 말할지: (확실함, 쪽, 근거, 증거 순번, 문장에 쓸 값). 없으면 None."""
    db = port in DB_PORTS
    item, held, hint = waits.judge(db)
    if item is None:
        return None
    served, delay, asked, rtt, i, j = item
    why = [say("why.served", delay=delay, seconds=served)]
    if rtt is None:
        why.append(say("why.served_from_ack"))
    else:
        why.append(say("why.served_rtt", ms=rtt * 1000))
    path = next((p for p, a in waits.asked.items() if a.worst is item), None)
    info = {"seconds": served, "rtt": rtt, "held": bool(held), "db": db, "hint": hint, "waits": waits, "path": path}
    if held:
        return "inconclusive", "unknown", why + [say(held[0], **held[1])], (i, j, asked), info
    if db:
        why.append(say("why.db"))
    elif hint:
        why.append(HINT)
    return "likely", "server", why, (i, j, asked), info


def _idle_text(idle: float) -> str:
    if idle < 1:
        return say("why.idle_none")
    return say("why.idle_long" if idle >= IDLE_S else "why.idle", seconds=idle)


def _reset_confidence(size: int, idle: float, port: int) -> str:
    """HTTP·TLS 가 아닌 통신에서, 앞서 답을 받던 연결의 요청에 RST 가 왔을 때의 확실함. 빈 값 = 말하지 않음.

    몇 바이트짜리는 종료 명령일 수 있고, 거기에 RST 로 답하는 서버도 흔하다.
    """
    if size < 20:
        return "inconclusive" if idle >= IDLE_S else ""
    if idle >= IDLE_S:
        return "likely"
    if port in _INTERACTIVE_PORTS:
        return ""
    return "likely" if size >= _TLS_SMALL else "inconclusive"


def _cut_short(t: FlowTail, d: str) -> tuple[bool, str]:
    """d 쪽의 전송이 중간에 끊겼다는 증거. (있는지, 근거 문장)"""
    side = t.sides[d]
    if side.promised and side.promised[0] > 0:
        left, total = side.promised
        return True, say("why.promised", total=total, left=left)
    if side.promised is None and t.last_data and t.last_data[0] == d:
        # 끝 조각은 대개 가득 차지 않고 PSH 가 붙는다
        _, size, push, _ = t.last_data
        if size >= BIG_SEGMENT and (not push or size == side.mss):
            return True, say("why.full_segment")
    return False, ""


def judge_track(t: FlowTail, res: FlowResult, session, client_dir: str, capture_end: float,
                server_ttls: set[int], stored: bool) -> bool:
    """추적기 요약으로 멈춤과 끝난 모습을 판정한다. 연결이 멈추거나 끊긴 채 끝났으면 True.

    stored=True 면 모든 패킷이 저장된 연결이라, 패킷으로 직접 판정하는 것(RST, 느린 답 등)은 여기서 보지 않는다.
    """
    target = res.target
    server_dir = "rev" if client_dir == "fwd" else "fwd"
    name = {client_dir: who("c"), server_dir: who("s")}
    code = {client_dir: "c", server_dir: "s"}

    def add(kind, stage, conf, side, why, ts, **info):
        st = {"tcp": "ok", "response": "ok"}
        if stage:
            st[stage] = "failed"
        if stored:
            note = say("ev.first_packet")
        else:
            note = say("ev.last_stored")
            later = ts - t.stored_ts
            why = why + [say("why.after_stored", seconds=later) if later >= 0.05 else say("why.right_after_stored")]
        res.observations.append(Obs(kind, target, session.session_id, conf, side, stage, why,
                                    [(0 if stored else res.last_index, note)], st, {**info, "at": ts}, ts))

    # 재전송을 기다리느라 멈춘 시간. 비율이 낮아도 사용자는 이 시간을 그대로 느낀다
    span = max(t.last_ts - (t.first_ts or 0.0), 0.001)
    if t.stall_max >= 3 or (t.stall_total >= 2 and t.stall_total / span >= 0.1):
        add("loss_stall", None, "likely", "network",
            [say("why.loss_stall", seconds=t.stall_total, count=t.stalls, span=span,
                 percent=round(min(1.0, t.stall_total / span) * 100), longest=t.stall_max),
             say("why.loss_rate_low", n=len(res.retransmits) + (0 if stored else t.resent))
             if (len(res.retransmits) + t.resent) < 0.02 * max(1, res.data_packets) else
             say("why.nothing_moved")],
            t.stall_at, seconds=t.stall_total, count=t.stalls)

    # ── 답 없는 keep-alive: 상대가 사라짐 ──
    for d in (client_dir, server_dir):
        n, since = t.sides[d].probes
        if n >= 3 and t.last_ts - since >= WAIT_S:
            other = server_dir if d == client_dir else client_dir
            add("peer_silent", "response", "likely", "unknown",
                [say("why.peer_silent", who=name[d], n=n, other=name[other], seconds=max(t.last_ts, since) - since)],
                since, count=n, who=code[other])
            return True
    if stored:
        return False

    # ── 여기부터는 저장되지 않은 뒷부분만 ──
    s = t.sides[server_dir]
    said = slow_reply(s.waits, target.dport) if target.dport not in _INTERACTIVE_PORTS else None
    if said:
        conf, side, why, (_, _, asked), info = said
        add("slow_response", "response", conf, side, why, asked, **info)
    if t.http_error:
        add("http_error", "response", "confirmed", "server",
            [say("why.http_error", code=t.http_error[0])], t.http_error[1], code=t.http_error[0])
    for d in (client_dir, server_dir):
        took, since = t.sides[d].closed_max
        if took >= SLOW_RESPONSE_S:
            add("zero_window", "response", "confirmed", "client" if d == client_dir else "server",
                [say("why.window_reopened", who=name[d], seconds=took)],
                since, seconds=took)

    for d in (client_dir, server_dir):
        st = t.sides[d].stuck
        if st and st[1] >= 2 and st[3] - (t.sides[d].progress or st[2]) >= STALL_S:
            add("data_not_acked", "response", "likely", "unknown",
                [say("why.data_not_acked", who=name[d], size=st[4], n=st[1])],
                st[2], direction=code[d])
            return True

    # 다 보낸 요청에 답이 없음
    me = t.sides[client_dir]
    waited = me.unanswered if me.fin else \
        (capture_end - me.waiting, me.waiting) if me.waiting is not None and not t.rst else (0.0, 0.0)
    if me.http and waited[0] >= WAIT_S and (t.sides[client_dir].acked is not None) and not me.recovering:
        holding = s.waits.is_holding(target.dport in DB_PORTS) or asks_to_wait(s.request) or not me.fin and within_limit(s.request, waited[0])
        add("no_reply", "response", "inconclusive" if holding else "likely", "unknown" if holding else "server",
            [say("why.no_reply_all_sent", seconds=waited[0]), say("why.data_acked")]
            + ([say("why.client_gave_up")] if me.fin else [])
            + ([MAYBE_HELD] if holding else []), waited[1],
            seconds=waited[0], waits=s.waits, path=http_path(s.request))
        return True

    if t.last_data is None:
        return False
    d, size, _, ts = t.last_data
    unfinished, proof = _cut_short(t, d)
    if t.rst and not t.rst[3]:
        by = t.rst[0]
        asked = _reset_confidence(size, t.idle, target.dport) if by == server_dir and d == client_dir and t.run <= 4 else ""
        if asked:
            side, note, _ = _rst_origin(t.rst[2], server_ttls, t.after_rst)
            add("reset_on_request", "response", asked, side,
                [say("why.reset_on_request"), note, _idle_text(t.idle)], t.rst[1], idle=t.idle)
            return True
        uploading = d == client_dir and size >= _TLS_SMALL
        if by == server_dir and (unfinished or uploading or t.rst[1] - ts < ABORT_S and d == server_dir):
            side, note, _ = _rst_origin(t.rst[2], server_ttls, t.after_rst)
            add("reset_mid_transfer", "teardown", "likely" if unfinished or uploading else "inconclusive", side,
                [proof or (say("why.uploading") if uploading else _ABORTED), note], t.rst[1], by="s", direction=code[d])
            return True
        if by == client_dir and d == server_dir and unfinished:
            add("reset_mid_transfer", "teardown", "inconclusive", "client",
                [proof, say("rst.by_client")],
                t.rst[1], by="c", direction="s")
            return True
    elif not t.rst and unfinished and not (t.sides["fwd"].fin or t.sides["rev"].fin) \
            and capture_end - t.last_ts >= HALT_S:
        add("transfer_halted", "response", "inconclusive", "unknown",
            [say("why.halted", who=name[d], seconds=capture_end - t.last_ts),
             say("why.halted_no_close")], ts, direction=code[d])
        return True
    return False
