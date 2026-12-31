"""DNS 조회 판정: 무응답, 서버 오류(SERVFAIL·REFUSED), 없는 이름(NXDOMAIN), 느린 답을 구분한다.

기존 dns_matcher 는 통계용이라 세션·패킷 번호가 없다. 이름 해석은 같은 DNSExtractor 를 쓴다.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from services.diagnosis.gather import Gather
from services.diagnosis.messages import say
from services.diagnosis.model import DUP_WINDOW_S, SLOW_CONNECT_S, SLOW_RESPONSE_S, WAIT_S, Obs, Target, is_lossy
from services.diagnosis.wording import captured
from services.parser.long_flow import LongDns, Unread, read_dns, reply_code

_ADDRESS_TYPES = ("A", "AAAA")
_RESEND_S = 0.3                  # 이보다 뒤에 같은 것을 또 물으면 답이 없어 다시 물은 것이다
_SAME_LOOKUP_S = 15.0            # 답 없는 질의 뒤 이 안에 또 물으면 한 번의 조회로 본다
# 정상 PC 도 늘 없는 이름을 묻는다: 자동 프록시 탐색, 검색 접미사, 역방향 조회 등
MANY_NAMES = 20                  # 한 서버가 없다고 한 이름이 이보다 많으면 결론 하나로 묶는다
_NOISE_PREFIXES = ("wpad", "isatap", "_")
_NOISE_SUFFIXES = (".arpa", ".local", ".lan", ".home")


@dataclass(slots=True)
class _Query:
    session_id: str
    target: Target
    name: str
    qtype: str
    sent: list = field(default_factory=list)     # [(idx, ts)]
    reply: tuple | None = None                   # (idx, ts, rcode, ips)
    until: float = 0.0                           # 이 질의의 답을 볼 수 있었던 끝 시각
    replies: int = 0                             # 중복 캡처를 뺀 답의 수
    last_index: int = 0                          # 세션의 마지막 저장 패킷
    stored_ts: float = 0.0


@dataclass
class DnsResult:
    resolved: dict = field(default_factory=dict)         # DNS 로 얻은 (물은 쪽, 주소) -> 답까지 걸린 밀리초. 모르면 None
    named: dict = field(default_factory=dict)            # 주소 -> 처음 그 주소를 얻은 이름
    looked: Counter = field(default_factory=Counter)     # 세션 -> 답을 받은 조회 수
    judged: set = field(default_factory=set)             # 답을 확인했거나 무응답을 확인한 세션
    unjudged: set = field(default_factory=set)
    answered: dict = field(default_factory=lambda: defaultdict(int))        # 서버 -> 답한 질의 수
    broken: int = 0                                      # 이름의 형식이 잘못돼 읽지 못한 질의 수
    vague: set = field(default_factory=set)              # 그것이 모두 실패면 결론이 달라질 세션
    ips_cut: bool = False                                # 답에 든 주소를 다 적지 못했다
    other: set = field(default_factory=set)              # 53번 포트를 쓰지만 DNS 가 아닌 패킷이 있는 세션


@dataclass
class _Pair:
    """PC 하나와 DNS 서버 하나 사이에서 읽은 질의와 읽지 못한 질의."""
    asked: int = 0
    broken: int = 0
    fine: int = 0               # 이름은 읽지 못했지만 정상으로 답을 받은 것
    seen: list = field(default_factory=list)


def _mark_vague(pairs: dict[tuple, _Pair], out: DnsResult) -> None:
    """이름을 읽지 못한 질의가 모두 실패였다고 쳤을 때 손실 기준을 넘으면, 문제가 없다고 할 수 없다.

    여러 PC 나 서버로 흩어져도 놓치지 않게 쌍, PC, 서버, 캡처 전체로 센다.
    """
    def scopes(client, server):
        return (client, server), (client, None), (None, server), (None, None)

    # SERVFAIL 과 REFUSED 는 결론으로 말하므로 뺀다
    told = {key: sum(u.errors[c][0] for *_, u in pair.seen for c in (2, 5) if c in u.errors) for key, pair in pairs.items()}
    sums: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
    for key, pair in pairs.items():
        for where in set(scopes(*key)):
            sums[where][0] += pair.broken - pair.fine - told[key]
            sums[where][1] += pair.asked + pair.broken
    lossy = {where for where, (n, total) in sums.items() if is_lossy(n, total)}
    for key, pair in pairs.items():
        if not lossy.isdisjoint(scopes(*key)):
            out.vague |= {s.session_id for s, *_, u in pair.seen if u.broken > u.fine}


def _tell_errors(pair: _Pair, out: DnsResult, gather: Gather) -> None:
    """이름을 읽지 못한 질의에 온 오류. 서버가 실패했다고 말한 것이므로, 읽은 이름처럼 하나라도 결론으로 말한다."""
    for rcode, kind in ((2, "dns_servfail"), (5, "dns_refused")):
        failed = [(x, u.errors[rcode]) for *x, u in pair.seen if rcode in u.errors]
        n = sum(e[0] for _, e in failed)
        for (s, t, pkts), (count, first, last) in failed:
            out.judged.add(s.session_id)
            at = next((i for i, p in enumerate(pkts) if p.ts == first), len(pkts) - 1)
            gather.add(Obs(kind, t, s.session_id, "confirmed", "server", "dns", [say("why.dns_error_unread", server=t.server, n=n)],
                           [(at, say("ev.dns_reply" if pkts[at].ts == first else "ev.last_stored"))], {"dns": "failed"},
                           {"conn": first, "more": count - 1, "span": (first, last)}, first))


def analyze_dns(sessions: list, packet_map: dict, capture_end: float, gather: Gather) -> DnsResult:
    queries: list[_Query] = []
    out = DnsResult()
    good: dict[tuple, list] = defaultdict(list)             # (물은 쪽, 이름) -> 주소를 얻은 시각들
    answers: dict[str, list] = defaultdict(list)            # 서버 -> 답한 시각들
    totals: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])        # (물은 쪽, 서버) -> [질의, 답을 받지 못한 질의]
    more: dict[str, LongDns] = {}
    pairs: dict[tuple, _Pair] = defaultdict(_Pair)
    for s in sessions:
        if 53 not in (s.src_port, s.dst_port) or s.protocol not in ("UDP", "TCP"):
            continue
        pkts = packet_map.get(s.session_id, [])
        found, long, unread = _read_session(s, pkts, capture_end)
        queries += found
        t = _target(s, s.dst_port == 53)
        pair = pairs[(t.client, t.server)]
        pair.asked += len(found)
        if long is not None:
            pair.asked += long.total
            out.ips_cut |= long.ips_cut
        for u in [unread] + ([long.unread] if long is not None else []):
            out.broken += u.broken
            pair.broken += u.broken
            pair.fine += u.fine
            if u.broken:
                pair.seen.append((s, t, pkts, u))
            if u.other:
                out.other.add(s.session_id)
        if long is not None and long.total:
            more[s.session_id] = long
            totals[(t.client, t.server)][0] += long.total
            totals[(t.client, t.server)][1] += long.lost
            out.answered[t.server] += long.folded
            for name, times in long.good.items():
                good[(t.client, name)] += times
                answers[t.server] += times
            for ip in long.ips:
                out.resolved.setdefault((t.client, ip))
            for name, ips in long.found.items():
                for ip in ips:
                    out.named.setdefault(ip, name)
            out.looked[s.session_id] += long.folded
            if long.folded:
                out.judged.add(s.session_id)

    lookups: dict[tuple, list[_Query]] = defaultdict(list)
    for q in queries:
        t = q.target
        lookups[(t.client, q.name, q.qtype, t.server)].append(q)
        if q.reply:
            out.judged.add(q.session_id)
            for ip in q.reply[3]:
                out.resolved.setdefault((t.client, ip), round((q.reply[1] - q.sent[0][1]) * 1000, 3))
                out.named.setdefault(ip, q.name)
            out.looked[q.session_id] += 1
            out.answered[t.server] += 1
            answers[t.server].append(q.reply[1])
            if q.reply[2] == 0:
                good[(t.client, q.name)].append(q.reply[1])
    for times in (*good.values(), *answers.values()):
        times.sort()
    names: dict[str, set[str]] = defaultdict(set)
    for client, name in good:
        names[client].add(name)
    ordered: dict[str, list[str]] = {}

    def in_order(client: str) -> list[str]:
        if client not in ordered:
            ordered[client] = sorted(names[client])
        return ordered[client]

    for q in queries:
        times = [t for _, t in q.sent]
        asked = 1 + sum(b - a > DUP_WINDOW_S for a, b in zip(times, times[1:]))
        total = totals[(q.target.client, q.target.server)]
        total[0] += asked
        total[1] += asked - (1 if q.reply else 0)
    del queries
    seen: Counter = Counter()                               # 세션 -> 지금까지의 관찰 수
    where: dict[tuple, tuple] = {}                          # (세기만 한 질의가 있는 세션, 종류) -> 마지막 관찰의 묶음
    missing: dict[tuple, set] = defaultdict(set)            # (서버, 확실함) -> 없다고 한 이름들

    for (client, name, qtype, server), qs in lookups.items():
        shown = {"name": captured(name), "type": qtype}
        for mine in _episodes(qs):
            asks = sorted(((ts, q, idx) for q in mine for idx, ts in q.sent), key=lambda x: x[0])
            began, last = asks[0][0], mine[-1]
            # 같은 조회를 다른 서버나 다른 종류로 물어 이름을 얻었는지
            got = _next(good[(client, name)], began - 1)
            ok_elsewhere = got is not None and got <= asks[-1][0] + _SAME_LOOKUP_S

            def add(kind, conf, side, why, evidence, rep=last, **info):
                times = [ts for _, _, ts in evidence]
                ev = [(idx, note) for idx, note, _ in evidence if idx >= 0]
                if len(ev) < len(evidence):         # 저장되지 않은 질의는 열어 볼 수 없다
                    ev.append((rep.last_index, say("ev.last_stored")))
                    later = max(0.0, min(times) - rep.stored_ts)
                    why = why + [say("why.after_stored", seconds=later) if later >= 0.05 else say("why.right_after_stored")]
                    info["span"] = min(times), max(times)
                if kind == "dns_nxdomain":
                    known = missing[(server, conf)]
                    if name in known or len(known) < MANY_NAMES:
                        known.add(name)
                    else:
                        info["many"] = True
                sid = rep.session_id
                seen[sid] += 1
                o = Obs(kind, rep.target, sid, conf, side, "dns", why, ev, {"dns": "failed"},
                        {"name": name, "qtype": qtype, "ok_elsewhere": ok_elsewhere, "conn": seen[sid], **info}, began)
                _weigh_loss(o, totals)
                gather.add(o)
                if sid in more:
                    where[(sid, kind)] = gather.key(o)

            if last.reply is None:
                until = asks[-1][1].until
                waited = until - asks[-1][0]
                retries = sum(1 for a, b in zip(asks, asks[1:]) if b[0] - a[0] > _RESEND_S)
                if until < capture_end and waited < WAIT_S:
                    retries = 0
                rep = mine[0]
                # 같은 패킷 목록 안의 번호만 증거로 연결할 수 있다
                ev = [(idx, say("ev.dns_no_answer"), ts) for ts, q, idx in asks if q.session_id == rep.session_id][:4]
                if retries:
                    conf, why = "confirmed", say("why.dns_no_answer", **shown, n=retries + 1)
                elif waited >= WAIT_S:
                    conf, why = "likely", say("why.dns_waited", **shown, seconds=waited)
                else:
                    conf, why = "inconclusive", say("why.dns_edge", **shown)
                if conf != "inconclusive":
                    out.judged.update(q.session_id for q in mine)
                    if qtype not in _ADDRESS_TYPES or ok_elsewhere and answers[server]:
                        conf = "inconclusive"    # 주소는 얻었으므로 접속 실패의 원인이라고 할 수 없다
                else:
                    out.unjudged.update(q.session_id for q in mine)
                got, info = _next(good[(client, name)], began), {}
                if got is not None and SLOW_RESPONSE_S <= got - began <= _SAME_LOOKUP_S * 2:
                    info = {"seconds": got - began, "lost_at": (client, server)}        # 다른 질의로 이름을 얻기까지 늦어진 시간
                add("dns_no_response", conf, "unknown", [why], ev, rep, server_dead=_next(answers[server], began) is None,
                    edge=not retries and waited < WAIT_S, **info)
                continue

            idx, ts, rcode, _ = last.reply
            ev = [(last.sent[0][0], say("ev.dns_query"), last.sent[0][1]), (idx, say("ev.dns_reply"), ts)]
            if rcode in (2, 5) and not ok_elsewhere and qtype in _ADDRESS_TYPES:
                kind = "dns_servfail" if rcode == 2 else "dns_refused"
                add(kind, "confirmed", "server", [say(f"why.{kind}", **shown)], ev)
            elif rcode == 3 and qtype in _ADDRESS_TYPES and not _is_noise(name, names[client], in_order(client)):
                busy = len(names[client]) >= 5 and sum(len(q.sent) for q in qs) == 1
                add("dns_nxdomain", "inconclusive" if busy else "confirmed", "unknown",
                    [say("why.dns_nxdomain", name=shown["name"])]
                    + ([say("why.dns_background")] if busy else []), ev)
            else:
                _, took, lost = _delay(last, mine)
                if took < SLOW_RESPONSE_S:
                    continue
                why = [say("why.dns_slow", **shown, seconds=took)]
                if lost:
                    n, last_wait = lost
                    why = [say("why.dns_lost", **shown, n=n, seconds=took),
                           say("why.dns_lost_quick", ms=last_wait * 1000)]
                    ev = [(i, say("ev.dns_no_answer" if t < ts - last_wait - _RESEND_S / 2 else "ev.dns_again"), t)
                          for i, t in last.sent][:4] + ev[1:]
                add("dns_slow", "likely", "unknown", why, ev, seconds=took, lost=lost[0] if lost else 0,
                    **({"lost_at": (client, server)} if lost else {}))
    for (sid, kind), key in where.items():      # 남기지 않고 세기만 한 문제 질의
        if kind in more[sid].more:
            gather.count(key, *more[sid].more[kind])
    _mark_vague(pairs, out)
    for pair in pairs.values():
        _tell_errors(pair, out, gather)
    out.unjudged -= out.judged
    return out


def _target(s, fwd: bool) -> Target:
    a, b = (s.src_ip, s.src_port), (s.dst_ip, s.dst_port)
    c, v = (a, b) if fwd else (b, a)
    return Target(*c, *v, s.protocol)


def _read_session(s, pkts: list, capture_end: float) -> tuple[list[_Query], LongDns | None, Unread]:
    """세션 하나의 질의들과, 읽지 못한 패킷. 저장되지 않은 뒷부분의 것은 순번이 -1 이다."""
    long = next((p.flow_tail for p in reversed(pkts) if isinstance(p.flow_tail, LongDns)), None)
    # 앞부분만 본 세션이면 그 뒤에 온 답은 볼 수 없다
    until = pkts[-1].ts if pkts and s.packet_count > len(pkts) and (long is None or long.unseen) else capture_end
    out: list[_Query] = []
    by_id: dict[tuple, _Query] = {}
    unread = Unread()
    last_key: dict[int, tuple] = {}         # 번호 -> 그 번호로 마지막에 물은 것
    sent: set[tuple] = set()                # 읽지 못한 TCP 조각. 재전송을 두 번 세지 않는다

    def new(key, fwd) -> _Query:
        q = by_id[key] = _Query(s.session_id, _target(s, fwd), key[1], key[2], until=until, last_index=len(pkts) - 1, stored_ts=pkts[-1].ts)
        out.append(q)
        return q

    for idx, p in enumerate(pkts):
        got = read_dns(p, s.protocol == "TCP")
        if got is None:
            tcp = s.protocol == "TCP"
            if tcp and (not p.payload_len or (p.direction, p.seq, p.payload_len) in sent):
                continue                    # 확인만 보냈거나 다시 보낸 것
            sent.add((p.direction, p.seq, p.payload_len))
            code = reply_code(p, tcp)
            if code is None or code[0] not in last_key:
                unread.add(p, last_key, tcp)
                continue
            got = last_key[code[0]], True, code[1], []
        key, is_reply, rcode, ips = got
        if not is_reply:
            last_key[key[0]] = key
        elif unread.waiting and key not in by_id:
            unread.answer(key[0], rcode, p.ts)
        q = by_id.get(key)
        if not is_reply:
            # 답을 받은 뒤나 한참 뒤에 같은 번호로 또 물은 것은 새 질의다
            if q is None or q.reply and p.ts - q.reply[1] > _RESEND_S or not q.reply and p.ts - q.sent[-1][1] > _SAME_LOOKUP_S:
                q = new(key, p.direction == "fwd")
            q.sent.append((idx, p.ts))
        elif q is not None:
            if q.reply is None:
                q.reply, q.replies = (idx, p.ts, rcode, ips), 1
            elif p.ts - q.reply[1] > DUP_WINDOW_S:
                q.replies += 1
    if long is None:
        return out, None, unread
    for key, e in [*long.late.items(), *((e.key, e) for e in long.kept)]:
        q = by_id.get(key) if key in long.late and long.late[key] is e else None
        q = q or new(key, e.fwd)
        q.sent += [(-1, ts) for ts in e.sent]
        if e.reply:
            q.reply, q.replies = (-1, *e.reply), e.replies
    return [q for q in out if q.sent], long, unread


def _episodes(qs: list[_Query]) -> list[list[_Query]]:
    """같은 이름을 물은 질의들을 조회마다 나눈다. 답 없이 끝난 질의 뒤에 곧 다시 물은 것까지가 한 번의 조회다."""
    out: list[list[_Query]] = []
    for q in sorted(qs, key=lambda q: q.sent[0][1]):
        if out and out[-1][-1].reply is None and q.sent[0][1] - out[-1][-1].sent[-1][1] <= _SAME_LOOKUP_S:
            out[-1].append(q)
        else:
            out.append([q])
    return out


def _next(times: list, ts: float) -> float | None:
    """ts 부터 처음 나오는 시각."""
    i = bisect_left(times, ts)
    return times[i] if i < len(times) else None


def _weigh_loss(o: Obs, totals: dict[tuple, list[int]]) -> None:
    """질의가 어쩌다 한두 개 사라졌지만 이름을 얻은 것은 참고로만 알린다. 비율이 높으면 문제다."""
    key = o.info.get("lost_at")
    if key is not None:
        total, lost = totals[key]
        rate = lost / total
        o.info["note"] = not (is_lossy(lost, total) or o.info["seconds"] >= SLOW_CONNECT_S and rate > 0.05)
        o.why.append(say("why.dns_loss_rate", server=key[1], total=total, n=lost, rate=rate))


def _delay(q: _Query, mine: list[_Query]) -> tuple[_Query, float, tuple[int, float] | None]:
    """(질의, 첫 질의부터 답까지, 사라진 질의가 있으면 (그 수, 마지막 질의부터 답까지)).

    다시 물을 때 번호나 포트를 바꾸는 PC 도 있어, 바로 앞에서 답 없이 끝난 같은 이름의 질의를 이어서 본다.
    """
    ts = q.reply[1]
    sent = [t for _, t in q.sent if t <= ts]
    start = sent[0]
    for t, other in sorted(((x.sent[0][1], x) for x in mine if x is not q and x.reply is None), key=lambda x: -x[0]):
        if 0 <= start - t <= _SAME_LOOKUP_S:
            sent += [y for _, y in other.sent if y <= ts]
            start = t
    sent.sort()
    asks = [t for i, t in enumerate(sent) if i == 0 or t - sent[i - 1] > _RESEND_S]
    wait = ts - asks[-1]
    # 서버가 느려서 늦은 것이면 다시 물은 만큼 답도 여러 번 온다
    lost = (len(asks) - 1, wait) if len(asks) > 1 and wait < _RESEND_S and q.replies == 1 else None
    return q, ts - start, lost


def _is_noise(name: str, good: set[str], ordered: list[str]) -> bool:
    """good: 그 PC 가 주소를 얻은 이름들. ordered: 그것을 차례로 늘어놓은 것."""
    if "." not in name or name.startswith(_NOISE_PREFIXES) or name.endswith(_NOISE_SUFFIXES):
        return True
    # 검색 접미사를 붙여 본 조회: www.example.com.corp.example → www.example.com 은 성공
    at = name.find(".")
    while at >= 0:
        if name[:at] in good:
            return True
        at = name.find(".", at + 1)
    k = bisect_left(ordered, name + ".")
    return k < len(ordered) and ordered[k].startswith(name + ".")
