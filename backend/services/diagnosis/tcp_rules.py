"""TCP 연결 하나를 패킷 순서대로 읽어 어느 단계에서 멈췄는지 판정한다 (TLS·HTTP 포함).

기존 network_health 의 규칙과 다른 점:
- 첫 패킷 방향이 아니라 SYN 을 보낸 쪽을 클라이언트로 본다.
- 무응답을 "네트워크 문제"로 단정하지 않는다. 어디서 버려졌는지는 한 지점 캡처로 알 수 없다.
- 재전송된 SYN 부터 잰 시간을 왕복 시간으로 쓰지 않는다.
- 중복 캡처, keep-alive, 캡처가 놓친 패킷을 재전송이나 무응답으로 세지 않는다.
"""
from __future__ import annotations

from services.diagnosis.model import (
    ABORT_S, BIG_SEGMENT, HALT_S, HIGH_RTT_S, IDLE_S, SLOW_CONNECT_S, SLOW_RESPONSE_S, WAIT_S,
    FlowResult, Obs, Target, drop_duplicates, has, payload, payload_len,
)
from services.parser.flow_tail import STALL_S, FlowTail, PortReuse, near
from services.parser.reply_time import DB_PORTS, Waits, asks_to_wait, http_path, server_time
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


def _split_attempts(pkts) -> list[list]:
    """같은 주소와 포트를 다시 쓴 연결을 나눈다. 늦게 도착한 옛 패킷은 어느 연결에도 넣지 않는다."""
    if not any(has(p, "SYN") and not has(p, "ACK") for _, p in pkts[1:]) and \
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
            elif attempts and reuse.syn and p.ack != (reuse.syn[1] + 1) & _M32:
                continue
            synack = p.seq if synack is None or not cur else synack
        elif attempts and reuse.syn and _is_old(p, reuse.syn, top, synack):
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
        if has(p, "SYN") and has(p, "ACK") and p.direction != syn.direction:
            return p.ack != (syn.seq + 1) & _M32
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
    return [(c.rst[0], note)] + ([(c.after_rst[0], "RST 뒤에 도착한 서버 패킷")] if c.after_rst else [])


def _rst_side(conn: _Conn, server_ttls: set[int]) -> tuple[str, str, bool]:
    return _rst_origin(conn.rst[1].ttl, conn.ttl_s or server_ttls, conn.after_rst is not None)


def _rst_origin(ttl: int, server_ttls: set[int], more_came: bool) -> tuple[str, str, bool]:
    """서버 주소로 온 RST 를 서버가 보냈는지 TTL 과 순서로 가늠한다. (쪽, 설명, TTL 로 확인했는지)"""
    known = {t for t in server_ttls if t}
    if not ttl or not known:
        return "server", "RST 가 서버 주소에서 왔습니다. 비교할 다른 서버 패킷이 없어 실제로 누가 보냈는지는 확인하지 못했습니다.", False
    late = " RST 뒤에 서버의 패킷이 또 도착했습니다. 끊은 쪽은 더 보내지 않으므로 서버가 끊었다고 보기 어렵습니다." \
        if more_came else ""
    if min(abs(ttl - k) for k in known) <= 2:
        if late:
            return "unknown", f"RST 의 TTL({ttl})은 서버의 다른 패킷과 같지만,{late}", False
        return "server", f"RST 의 TTL({ttl})이 같은 서버의 다른 패킷과 같아 서버가 보낸 것으로 보입니다.", True
    return "network", (f"RST 의 TTL({ttl})이 같은 서버의 다른 패킷({', '.join(map(str, sorted(known)))})과 "
                       f"달라 중간 장비가 보낸 것으로 보입니다.{late}"), False


def analyze_tcp(session, packets: list, capture_end: float, server_ttls: dict[str, set[int]]) -> FlowResult:
    res = FlowResult(truncated=session.packet_count > len(packets), last_index=len(packets) - 1)
    pkts, res.duplicates = drop_duplicates(packets)
    if not pkts:
        return res
    attempts = _split_attempts(pkts)
    tail = next((p.flow_tail for p in reversed(packets) if p.flow_tail), None) if res.truncated else None
    for n, items in enumerate(attempts):
        last = n == len(attempts) - 1
        end = capture_end if last else attempts[n + 1][0][1].ts
        client_dir = _client_direction(items, session)
        ends = ((session.src_ip, session.src_port), (session.dst_ip, session.dst_port))
        (cip, cport), (sip, sport) = ends if client_dir == "fwd" else ends[::-1]
        target = Target(cip, cport, sip, sport, "TCP")
        cut = res.truncated and last
        if cut and tail and tail.next_at is not None:
            end = max(tail.next_at, items[-1][1].ts)
        # 연결마다 따로 판정한 뒤 합친다. 한쪽의 결과가 다른 쪽을 덮지 않는다
        one = FlowResult(target=target, last_index=res.last_index)
        conn = _Conn(items, client_dir, end)
        if cut and tail and tail.reuse.open and not (conn.synack or conn.data or conn.client_ack):
            one.unclear = True          # 연결 맺기의 결과가 저장되지 않은 곳에 있다
        else:
            _judge(conn, one, target, session, cut, server_ttls.get(sip, set()))
            if cut and tail and one.connected:
                one.data_packets += tail.data
                one.tail_resent = tail.resent
                judge_track(tail, one, session, client_dir, end, conn.ttl_s, stored=False)
            one.unclear |= cut and n > 0 and not one.judged
        one.unclear |= cut and tail is not None and tail.reopened
        for o in one.observations:
            o.info.setdefault("until", items[-1][1].ts)
        res.absorb(one, first=n == 0)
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
                    why=["클라이언트가 연결 뒤 단계까지 진행했는데 서버 쪽 패킷은 하나도 없습니다."],
                    evidence=[(c.syn[0][0], "연결 요청"), (c.items[-1][0], "응답이 안 보이는데 계속 진행")])
                return
        else:
            _judge_no_synack(c, res, add, server_ttls)
            return
    elif c.synack and not c.client_ack and not c.data and not c.rst and not c.fin_c:
        i, p = c.synack[0]
        if len(c.synack) >= 2 or len(c.syn) >= 2 and c.syn[-1][1].ts > p.ts:
            res.judged = True
            add("synack_not_acked", "tcp", "likely",
                why=[f"서버는 연결을 받아들였지만(SYN-ACK {len(c.synack)}번) 클라이언트의 확인이 없습니다."],
                evidence=[(i, "서버의 연결 수락")] + [(j, "다시 보낸 SYN-ACK") for j, _ in c.synack[1:4]])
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
            why=[f"연결 요청부터 수락까지 {rtt * 1000:.0f} ms 걸렸습니다."],
            evidence=[(c.syn[0][0], "연결 요청"), (c.synack[0][0], "연결 수락")], seconds=rtt)

    elif early and c.path_rtt >= HIGH_RTT_S:
        add("high_latency", None, "likely", "network",
            why=[f"네트워크 왕복이 {c.path_rtt * 1000:.0f} ms 입니다.",
                 f"다시 보낸 연결 요청(SYN) {early}개는 사라진 것이 아닙니다. 답이 돌아오기 전에 재전송 타이머가 먼저 울려 다시 보낸 것입니다."],
            evidence=[(c.syn[0][0], "연결 요청")] + [(i, "답이 오기 전에 다시 보낸 요청") for i, _ in c.syn[1:4]]
            + [(c.synack[0][0], "연결 수락")], seconds=c.path_rtt)

    if lost:
        if took >= SLOW_CONNECT_S:
            add("slow_connect", "tcp", "likely",
                why=[f"연결 요청(SYN) {lost}개에 답이 없어 다시 보냈고, 첫 요청부터 {took:.1f}초 만에 수락됐습니다."],
                evidence=[(c.syn[0][0], "첫 연결 요청")] + [(i, "다시 보낸 요청") for i, _ in c.syn[1:4]]
                + [(c.synack[0][0], "연결 수락")], seconds=took, lost=lost)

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
            sender = "클라이언트" if d == "c" else "서버"
            first = next((i for i, p, dd in c.data if dd == d and p.seq == sent[0][1].seq), sent[0][0])
            ev = [(first, f"{sender}가 보낸 {size}바이트")] + [(i, "같은 데이터를 다시 보냄") for i, _ in sent[:4]]
            if size >= BIG_SEGMENT:
                add("large_packet_stall", where, "likely", "network",
                    why=[f"연결은 됐지만 {sender}가 보낸 큰 패킷({size}바이트)이 {len(sent)}번 다시 보내도 확인되지 않았습니다.",
                         "작은 패킷으로 이뤄진 연결 맺기는 통과했습니다." if c.synack else "연결 맺기는 캡처에 없습니다."],
                    evidence=ev, direction=d)
            else:
                add("data_not_acked", where, "likely",
                    why=[f"{sender}가 보낸 데이터({size}바이트)를 {len(sent)}번 다시 보냈지만 상대의 확인이 없습니다."],
                    evidence=ev, direction=d)
            res.retransmits = [i for i in res.retransmits if i not in c.loss]  # 같은 원인을 손실로 또 세지 않는다
            return
        for d in "cs":
            if c.gap[d] and c.acked[d] == c.gap[d][0] \
                    and c.capture_end - _ts_of(c, c.gap[d][1]) >= WAIT_S:
                sender = "서버" if d == "s" else "클라이언트"
                add("missing_data", where, "likely", "network",
                    why=[f"{sender}가 보낸 데이터 중간이 비었고, 받는 쪽이 빈 자리 앞까지만 확인한 채 멈췄습니다."],
                    evidence=[(c.gap[d][1], "앞부분이 빠진 채 도착한 데이터")], direction=d)
                return

    # ── 4. 받는 쪽이 버퍼가 차서 멈춤 ──────────────────────────────────────
    for d, i, ts0, ts1, reopened in c.zero_done:
        if ts1 - ts0 >= SLOW_RESPONSE_S:
            who = "클라이언트" if d == "c" else "서버"
            add("zero_window", "response", "confirmed", "client" if d == "c" else "server",
                why=[f"{who}가 수신 버퍼가 가득 찼다고(window 0) 알린 뒤 {ts1 - ts0:.1f}초 동안 "
                     + ("다시 받지 못했습니다." if reopened else "풀리지 않은 채 캡처가 끝났습니다.")],
                evidence=[(i, "수신 버퍼 가득 참 알림")], seconds=ts1 - ts0)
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


def _ts_of(c: _Conn, idx: int) -> float:
    return next(p.ts for i, p in c.items if i == idx)


def _judge_no_synack(c: _Conn, res: FlowResult, add, server_ttls) -> None:
    i0, _ = c.syn[0]
    resent = c.syn[1:]
    if c.rst and c.rst[2] == "s":
        res.judged = True
        side, note, sure = _rst_side(c, server_ttls)
        add("tcp_refused", "tcp", "confirmed" if sure else "likely", side,
            why=["연결 요청에 바로 RST(거부)가 돌아왔습니다.", note],
            evidence=[(i0, "연결 요청")] + _rst_evidence(c, "거부 응답"))
        return
    ev = [(i0, "연결 요청")] + [(i, "답이 없어 다시 보낸 요청") for i, _ in resent[:4]]
    waited = c.capture_end - c.syn[-1][1].ts
    if resent:
        res.judged = True
        add("tcp_no_response", "tcp", "confirmed",
            why=[f"연결 요청(SYN)을 {len(c.syn)}번 보냈지만 수락도 거부도 없습니다.",
                 "클라이언트가 다시 보냈으므로 답을 받지 못한 것은 확실합니다."], evidence=ev)
    elif waited >= WAIT_S:
        res.judged = True
        add("tcp_no_response", "tcp", "likely",
            why=[f"연결 요청(SYN) 뒤 {waited:.0f}초 동안 수락도 거부도 없습니다."], evidence=ev)
    else:
        add("tcp_no_response", "tcp", "inconclusive",
            why=["연결 요청 직후 캡처가 끝나 답이 늦은 것인지 없는 것인지 알 수 없습니다."], evidence=ev, edge=True)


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
    hello_ev = (hi, "TLS 시작 요청(ClientHello)")
    stages["tls"] = "unknown"

    if tls.alert and (tls.alert[3] or closer):
        i, d, code, _ = tls.alert
        name = ALERT_NAMES.get(code, f"alert_{code}")
        who = "클라이언트" if d == "c" else "서버"
        # side 는 거절을 보낸 쪽이다. 고칠 쪽이라는 뜻이 아니다. 앞서 온 같은 쪽 패킷과 TTL 이 같을 때만 적는다.
        ttl = next(p.ttl for k, p in c.items if k == i)
        before = {p.ttl for k, p, dd in c.earlier(i) if dd == d and p.ttl}
        same = bool(ttl and before) and min(abs(ttl - b) for b in before) <= 2
        side = ("client" if d == "c" else "server") if same else "unknown"
        add("tls_alert", "tls", "confirmed", side,
            why=[f"{who} 주소에서 TLS 오류 알림 {name}({code})을 보내고 협상을 중단했습니다.",
                 f"알림의 TTL 이 {who}의 앞선 패킷과 같습니다." if same else
                 f"알림의 TTL 이 {who}의 앞선 패킷과 다르거나 비교할 패킷이 없어, 실제로 누가 보냈는지는 확인하지 못했습니다."],
            evidence=[hello_ev, (i, f"TLS 오류 알림: {name}")], alert=name, alert_from=d)
        return True
    if tls.other_reply is not None:
        add("tls_wrong_protocol", "tls", "confirmed", "unknown",
            why=["TLS 로 접속했는데 서버가 암호화되지 않은 HTTP 로 답했습니다."],
            evidence=[hello_ev, (tls.other_reply, "암호화되지 않은 답")])
        return True
    if c.unseen("s") or truncated:
        tls.failed_to_judge = True      # 서버 답이 있었는데 캡처가 놓쳤을 수 있다
        return False

    if tls.server_hello is None:
        waited = end_ts - hp.ts
        if c.rst and c.rst[2] == "s":
            side, note, _ = _rst_side(c, server_ttls)
            add("tls_reset", "tls", "likely", side,
                why=["TLS 시작 요청 직후 연결이 강제로 끊겼습니다(RST).", note],
                evidence=[hello_ev] + _rst_evidence(c, "강제 종료"))
            return True
        if closer == "s":
            add("tls_closed", "tls", "likely", "server",
                why=["서버가 TLS 시작 요청에 답하지 않고 연결을 닫았습니다."],
                evidence=[hello_ev, (c.fin_s[0], "서버가 연결을 닫음")])
            return True
        if waited >= WAIT_S:
            acked = c.acked["c"] is not None and _gt(c.acked["c"], hp.seq)
            add("tls_no_reply", "tls", "likely", "unknown",
                why=[f"TLS 시작 요청 뒤 {waited:.0f}초 동안 서버의 답(ServerHello)이 없습니다.",
                     "요청이 도착했다는 확인(ACK)은 왔습니다." if acked else "요청이 도착했다는 확인(ACK)도 없습니다."],
                evidence=[hello_ev])
            return True
    elif closer:
        by = "클라이언트" if closer == "c" else "서버"
        ev = c.rst[0] if c.rst and c.rst[1].ts == end_ts else (c.fin_c if closer == "c" else c.fin_s)[0]
        forced = c.rst is not None and c.rst[1].ts == end_ts
        why = [f"서버가 답(ServerHello)한 뒤 협상이 끝나기 전에 {by}가 연결을 끊었습니다."]
        proof = [hello_ev, (tls.server_hello[0], "서버의 답(ServerHello)")]
        if tls.hidden_alert is not None:
            why.append("끊기 직전에 암호화된 오류 알림으로 보이는 짧은 데이터를 보냈습니다.")
            proof.append((tls.hidden_alert, "암호화된 오류 알림으로 보임"))
        elif not forced:
            why.append("오류 알림이나 강제 종료 없이 조용히 닫혀, 실패인지 접속 확인만 한 것인지 알 수 없습니다.")
        add("tls_unfinished", "tls", "likely" if forced or tls.hidden_alert is not None else "inconclusive", "unknown",
            why=why, evidence=proof + [(ev, f"{by}가 끊음")],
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
                why=[f"서버가 HTTP {code} 오류로 답했습니다."],
                evidence=([(pending[0], "요청")] if pending else []) + [(i, f"HTTP {code} 응답")], code=code)
        if pending:
            wait = p.ts - pending[1].ts
            if wait >= SLOW_RESPONSE_S and is_request(pending[1]) and pending[1].seq not in c.rtx["c"] \
                    and p.seq not in c.rtx["s"]:
                got = c.acked_at(pending[1], i)
                known = rtt if c.sure_rtt or rtt is None or rtt < wait * 0.8 else None
                served = server_time(wait, got, known)
                if served is not None:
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
            add("slow_response", "response", conf, side, why=why, evidence=[(i, "요청"), (j, "첫 답")], **info)
        elif unknown:
            wait, i, j = unknown
            add("slow_response", "response", "inconclusive", "unknown",
                why=[f"요청을 보내고 첫 답까지 {wait:.1f}초 걸렸습니다.",
                     "네트워크 왕복 시간을 잴 수 있는 패킷이 없어 비교하지 못했습니다."],
                evidence=[(i, "요청"), (j, "첫 답")], seconds=wait)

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
        ask = [(i, "답을 받지 못한 요청")]
        idle = p.ts - max([q.ts for k, q in c.items if k < i], default=p.ts)
        conf = "likely" if first or http or encrypted else _reset_confidence(payload_len(p), idle, target.dport)
        if c.rst and c.rst[2] == "s" and not fin_before_rst and conf:
            side, note, _ = _rst_side(c, server_ttls)
            why = ["요청을 보낸 뒤 답 대신 강제 종료(RST)가 왔습니다.", note]
            why.append(_idle_text(idle))
            add("reset_on_request", "response", conf, side, why=why,
                evidence=ask + _rst_evidence(c, "강제 종료"), idle=idle)
        elif closer == "s" and (first or http):
            add("closed_without_reply", "response", "likely" if http else "inconclusive", "server",
                why=["서버가 요청에 답하지 않고 연결을 닫았습니다."],
                evidence=ask + [((c.fin_s or c.rst)[0], "서버가 연결을 닫음")])
        elif wait >= WAIT_S and target.dport not in _ONE_WAY_TCP_PORTS | _INTERACTIVE_PORTS \
                and (first or http or closer == "c"):
            acked = c.acked["c"] is not None and _gt(c.acked["c"], p.seq)
            # 기다리는 통신(롱 폴링)은 캡처가 끝날 때 늘 답을 기다리는 중이다
            holding = waits.is_holding(target.dport in DB_PORTS) or asks_to_wait(request)
            sure = (http or encrypted or closer == "c") and (http or first or encrypted) and not holding
            add("no_reply", "response", "likely" if sure else "inconclusive",
                "server" if acked and sure else "unknown",
                why=[f"요청을 보낸 뒤 {wait:.0f}초 동안 답이 없습니다.",
                     "요청이 도착했다는 확인(ACK)은 왔습니다." if acked else "요청이 도착했다는 확인(ACK)도 없습니다."]
                + (["기다리던 클라이언트가 먼저 연결을 끊었습니다."] if closer == "c" else [])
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
            side, note, _ = _rst_side(c, server_ttls) if by_server else ("client", "RST 를 클라이언트가 보냈습니다.", True)
            add("reset_mid_transfer", "teardown", "likely" if by_server and cut else "inconclusive", side,
                why=[proof or _ABORTED, note],
                evidence=[(i, "마지막 데이터")] + _rst_evidence(c, "강제 종료"), by="s" if by_server else "c")


def _pos(c: _Conn, idx: int) -> int:
    return next((n for n, x in enumerate(c.data) if x[0] == idx), 0)


_ABORTED = ("데이터를 보낸 직후 닫는 인사(FIN) 없이 바로 끊었습니다(RST). "
            "다 보낸 뒤 급히 닫은 것인지 보내다 끊긴 것인지는 알 수 없습니다.")


MAYBE_HELD = "새 소식이 생길 때까지 답을 늦추는 통신일 수 있습니다."
HINT = "주소에 기다리는 통신에서 쓰는 이름이나 값이 있지만, 답의 모양과 걸린 시간이 그렇지 않아 느린 답으로 봅니다."


def slow_reply(waits: Waits, port: int):
    """늦은 답을 어떻게 말할지: (확실함, 쪽, 근거, 증거 순번, 문장에 쓸 값). 없으면 None."""
    db = port in DB_PORTS
    item, held, hint = waits.judge(db)
    if item is None:
        return None
    served, delay, asked, rtt, i, j = item
    why = [f"요청을 보내고 첫 답까지 {delay:.1f}초 걸렸고, 그중 서버가 쓴 시간이 {served:.1f}초입니다."]
    if rtt is None:
        why.append("요청을 받았다는 확인(ACK)이 온 뒤부터 잰 시간입니다. 네트워크 왕복은 잴 수 없었습니다.")
    else:
        why.append(f"같은 연결의 네트워크 왕복은 {rtt * 1000:.0f} ms 이고, 요청을 다시 보낸 흔적이 없습니다.")
    path = next((p for p, a in waits.asked.items() if a.worst is item), None)
    info = {"seconds": served, "rtt": rtt, "held": bool(held), "db": db, "hint": hint, "waits": waits, "path": path}
    if held:
        return "inconclusive", "unknown", why + [held], (i, j, asked), info
    if db:
        why.append("데이터베이스 포트이고 일정한 간격으로 기다린 모양이 아니어서 느린 질의일 가능성이 더 큽니다.")
    elif hint:
        why.append(HINT)
    return "likely", "server", why, (i, j, asked), info


def _idle_text(idle: float) -> str:
    text = f"요청 전에 쉰 시간은 {idle:.0f}초입니다." if idle >= 1 else "쉰 시간 없이 이어진 요청입니다."
    if idle >= IDLE_S:
        text += " 서버나 중간 장비가 오래 쉰 세션을 정리했을 수 있습니다."
    return text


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
        return True, f"약속한 {total:,}바이트(Content-Length) 중 {left:,}바이트가 오지 않은 채 연결이 강제로 끊겼습니다(RST)."
    if side.promised is None and t.last_data and t.last_data[0] == d:
        # 끝 조각은 대개 가득 차지 않고 PSH 가 붙는다
        _, size, push, _ = t.last_data
        if size >= BIG_SEGMENT and (not push or size == side.mss):
            return True, "가득 찬 조각을 보내던 중에 연결이 강제로 끊겼습니다(RST)."
    return False, ""


def judge_track(t: FlowTail, res: FlowResult, session, client_dir: str, capture_end: float,
                server_ttls: set[int], stored: bool) -> bool:
    """추적기 요약으로 멈춤과 끝난 모습을 판정한다. 연결이 멈추거나 끊긴 채 끝났으면 True.

    stored=True 면 모든 패킷이 저장된 연결이라, 패킷으로 직접 판정하는 것(RST, 느린 답 등)은 여기서 보지 않는다.
    """
    target = res.target
    server_dir = "rev" if client_dir == "fwd" else "fwd"
    name = {client_dir: "클라이언트", server_dir: "서버"}
    code = {client_dir: "c", server_dir: "s"}

    def add(kind, stage, conf, side, why, ts, **info):
        st = {"tcp": "ok", "response": "ok"}
        if stage:
            st[stage] = "failed"
        if stored:
            note = "이 연결의 첫 패킷"
        else:
            note = "저장된 마지막 패킷. 문제는 이 뒤에 있음"
            why = why + [f"저장된 패킷이 끝나고 {max(0.0, ts - t.stored_ts):.1f}초 뒤의 일이라 해당 패킷을 열어 볼 수는 없습니다."]
        res.observations.append(Obs(kind, target, session.session_id, conf, side, stage, why,
                                    [(0 if stored else res.last_index, note)], st, info, ts))

    # 재전송을 기다리느라 멈춘 시간. 비율이 낮아도 사용자는 이 시간을 그대로 느낀다
    span = max(t.last_ts - (t.first_ts or 0.0), 0.001)
    if t.stall_max >= 3 or (t.stall_total >= 2 and t.stall_total / span >= 0.1):
        add("loss_stall", None, "likely", "network",
            [f"사라진 데이터를 다시 보내기까지 기다린 시간이 모두 {t.stall_total:.1f}초({t.stalls}번)입니다. "
             f"전체 {span:.1f}초의 {min(1.0, t.stall_total / span):.0%}이고 가장 길게는 {t.stall_max:.1f}초입니다.",
             f"데이터 패킷 중 다시 보낸 것은 {len(res.retransmits) + (0 if stored else t.resent)}개뿐이라 비율로는 드러나지 않습니다."
             if (len(res.retransmits) + t.resent) < 0.02 * max(1, res.data_packets) else
             "그동안 새 데이터도, 받았다는 확인도 없었습니다."],
            t.stall_at, seconds=t.stall_total, count=t.stalls)

    # ── 답 없는 keep-alive: 상대가 사라짐 ──
    for d in (client_dir, server_dir):
        n, since = t.sides[d].probes
        if n >= 3 and t.last_ts - since >= WAIT_S:
            other = server_dir if d == client_dir else client_dir
            add("peer_silent", "response", "likely", "unknown",
                [f"{name[d]}가 상대가 살아 있는지 확인하는 패킷(keep-alive)을 {n}번 보냈지만 "
                 f"{name[other]}의 답이 {max(t.last_ts, since) - since:.0f}초 동안 없습니다."],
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
            [f"서버가 HTTP {t.http_error[0]} 오류로 답했습니다."], t.http_error[1], code=t.http_error[0])
    for d in (client_dir, server_dir):
        took, since = t.sides[d].closed_max
        if took >= SLOW_RESPONSE_S:
            add("zero_window", "response", "confirmed", "client" if d == client_dir else "server",
                [f"{name[d]}가 수신 버퍼가 가득 찼다고(window 0) 알린 뒤 {took:.1f}초 동안 받지 못했습니다."],
                since, seconds=took)

    for d in (client_dir, server_dir):
        st = t.sides[d].stuck
        if st and st[1] >= 2 and st[3] - (t.sides[d].progress or st[2]) >= STALL_S:
            add("data_not_acked", "response", "likely", "unknown",
                [f"{name[d]}가 보낸 데이터({st[4]}바이트)를 {st[1]}번 다시 보냈지만 상대의 확인이 없습니다."],
                st[2], direction=code[d])
            return True

    # 다 보낸 요청에 답이 없음
    me = t.sides[client_dir]
    waited = me.unanswered if me.fin else \
        (capture_end - me.waiting, me.waiting) if me.waiting is not None and not t.rst else (0.0, 0.0)
    if me.http and waited[0] >= WAIT_S and (t.sides[client_dir].acked is not None) and not me.recovering:
        holding = s.waits.is_holding(target.dport in DB_PORTS) or asks_to_wait(s.request)
        add("no_reply", "response", "inconclusive" if holding else "likely", "unknown" if holding else "server",
            [f"요청을 다 보낸 뒤 {waited[0]:.0f}초 동안 답이 없습니다.", "보낸 데이터가 도착했다는 확인(ACK)은 왔습니다."]
            + (["기다리던 클라이언트가 먼저 연결을 끝냈습니다."] if me.fin else [])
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
                ["요청을 보낸 뒤 답 대신 강제 종료(RST)가 왔습니다.", note, _idle_text(t.idle)], t.rst[1], idle=t.idle)
            return True
        uploading = d == client_dir and size >= _TLS_SMALL
        if by == server_dir and (unfinished or uploading or t.rst[1] - ts < ABORT_S and d == server_dir):
            side, note, _ = _rst_origin(t.rst[2], server_ttls, t.after_rst)
            add("reset_mid_transfer", "teardown", "likely" if unfinished or uploading else "inconclusive", side,
                [proof or ("클라이언트가 데이터를 보내던 중에 연결이 강제로 끊겼습니다(RST)." if uploading else _ABORTED), note], t.rst[1], by="s", direction=code[d])
            return True
        if by == client_dir and d == server_dir and unfinished:
            add("reset_mid_transfer", "teardown", "inconclusive", "client",
                [proof, "RST 를 클라이언트가 보냈습니다."],
                t.rst[1], by="c", direction="s")
            return True
    elif not t.rst and unfinished and not (t.sides["fwd"].fin or t.sides["rev"].fin) \
            and capture_end - t.last_ts >= HALT_S:
        add("transfer_halted", "response", "inconclusive", "unknown",
            [f"{name[d]}의 전송이 끝나는 모양 없이 멎고 {capture_end - t.last_ts:.0f}초 동안 아무 패킷도 없습니다.",
             "연결을 닫는 패킷도 없어 다 보낸 것인지 멈춘 것인지 알 수 없습니다."], ts, direction=code[d])
        return True
    return False
