"""DNS 조회 판정: 무응답, 서버 오류(SERVFAIL·REFUSED), 없는 이름(NXDOMAIN), 느린 답을 구분한다.

기존 dns_matcher 는 통계용이라 세션·패킷 번호가 없다. 이름 해석은 같은 DNSExtractor 를 쓴다.
"""
from __future__ import annotations

import struct
from collections import defaultdict
from dataclasses import dataclass, field

from services.diagnosis.model import DUP_WINDOW_S, SLOW_CONNECT_S, SLOW_RESPONSE_S, WAIT_S, Obs, Target, is_lossy, payload
from services.diagnosis.wording import clean
from services.payload_extractor.dns_extractor import DNSExtractor

_extractor = DNSExtractor()
_ADDRESS_TYPES = ("A", "AAAA")
_RESEND_S = 0.3                  # 이보다 뒤에 같은 것을 또 물으면 답이 없어 다시 물은 것이다
_SAME_LOOKUP_S = 15.0            # 답 없는 질의 뒤 이 안에 또 물으면 한 번의 조회로 본다
# 정상 PC 도 늘 없는 이름을 묻는다: 자동 프록시 탐색, 검색 접미사, 역방향 조회 등
_NOISE_PREFIXES = ("wpad", "isatap", "_")
_NOISE_SUFFIXES = (".arpa", ".local", ".lan", ".home")


@dataclass
class _Query:
    session_id: str
    target: Target
    name: str
    qtype: str
    sent: list = field(default_factory=list)     # [(idx, ts)]
    reply: tuple | None = None                   # (idx, ts, rcode, ips)
    until: float = 0.0                           # 이 질의의 답을 볼 수 있었던 끝 시각
    replies: int = 0                             # 중복 캡처를 뺀 답의 수


def analyze_dns(sessions: list, packet_map: dict, capture_end: float):
    """(관찰 목록, 이름→주소 해석 결과 {(client, ip)}, 답을 확인한 세션, 판단 못 한 세션)."""
    queries: list[_Query] = []
    for s in sessions:
        if 53 not in (s.src_port, s.dst_port) or s.protocol not in ("UDP", "TCP"):
            continue
        by_id: dict[tuple, _Query] = {}
        pkts = packet_map.get(s.session_id, [])
        # 앞부분만 저장된 세션이면 그 뒤에 온 답은 볼 수 없다
        until = pkts[-1].ts if pkts and s.packet_count > len(pkts) else capture_end
        for idx, p in enumerate(pkts):
            data = payload(p)
            if s.protocol == "TCP":
                data = data[2:]                  # TCP DNS 는 앞에 길이 2바이트
            if len(data) < 12:
                continue
            txid, flags = struct.unpack_from("!HH", data, 0)
            res = _extractor.extract(data)
            if not res or not res.query_name:
                continue
            key = (txid, res.query_name.lower(), res.query_type)
            if not flags & 0x8000:
                fwd = p.direction == "fwd"
                q = by_id.get(key)
                if q is None:
                    a, b = (s.src_ip, s.src_port), (s.dst_ip, s.dst_port)
                    c, v = (a, b) if fwd else (b, a)
                    q = by_id[key] = _Query(s.session_id, Target(*c, *v, s.protocol), key[1], res.query_type or "", until=until)
                    queries.append(q)
                q.sent.append((idx, p.ts))
            elif key in by_id:
                q = by_id[key]
                if q.reply is None:
                    q.reply = (idx, p.ts, flags & 0x0F, res.response_ips)
                    q.replies = 1
                elif p.ts - q.reply[1] > DUP_WINDOW_S:
                    q.replies += 1

    resolved = {(q.target.client, ip) for q in queries if q.reply for ip in q.reply[3]}
    judged = {q.session_id for q in queries if q.reply}
    unjudged: set[str] = set()
    observations: list[Obs] = []

    lookups: dict[tuple, list[_Query]] = defaultdict(list)
    server_answers: dict[str, int] = defaultdict(int)
    good_names: dict[str, set[str]] = defaultdict(set)
    for q in queries:
        lookups[(q.target.client, q.name, q.qtype)].append(q)
        if q.reply:
            server_answers[q.target.server] += 1
            if q.reply[2] == 0:
                good_names[q.target.client].add(q.name)

    for (client, name, qtype), qs in lookups.items():
        ok_elsewhere = name in good_names[client]
        shown = clean(name)
        sent = sorted(((ts, q, idx) for q in qs for idx, ts in q.sent), key=lambda x: x[0])
        for server in dict.fromkeys(q.target.server for q in qs):
            mine = [q for q in qs if q.target.server == server]
            rep = mine[0]
            asks = [(ts, q, idx) for ts, q, idx in sent if q.target.server == server]
            answered = [q for q in mine if q.reply]

            def add(kind, conf, side, why, evidence, **info):
                observations.append(Obs(
                    kind, rep.target, rep.session_id, conf, side, "dns", why, evidence,
                    {"dns": "failed"}, {"name": name, "qtype": qtype, "ok_elsewhere": ok_elsewhere, **info},
                    asks[0][0]))

            if not answered:
                retries = sum(1 for a, b in zip(asks, asks[1:]) if b[0] - a[0] > _RESEND_S)
                until = asks[-1][1].until
                waited = until - asks[-1][0]
                if until < capture_end and waited < WAIT_S:
                    retries = 0
                # 같은 패킷 목록 안의 번호만 증거로 연결할 수 있다
                ev = [(idx, "답이 없는 DNS 질의") for _, q, idx in asks if q.session_id == rep.session_id][:4]
                if retries:
                    conf, why = "confirmed", f"{shown} ({qtype}) 를 {retries + 1}번 물었지만 답이 없습니다."
                elif waited >= WAIT_S:
                    conf, why = "likely", f"{shown} ({qtype}) 를 묻고 {waited:.0f}초 동안 답이 없습니다."
                else:
                    conf, why = "inconclusive", f"{shown} ({qtype}) 질의 직후 캡처가 끝났습니다."
                if conf != "inconclusive":
                    judged.update(q.session_id for q in mine)
                    if qtype not in _ADDRESS_TYPES or (ok_elsewhere and server_answers[server]):
                        conf = "inconclusive"    # 주소는 얻었으므로 접속 실패의 원인이라고 할 수 없다
                else:
                    unjudged.update(q.session_id for q in mine)
                got = min((q.reply[1] for q in qs if q.reply and q.reply[2] == 0 and q.reply[1] >= asks[0][0]), default=None)
                info = {}
                if got is not None and SLOW_RESPONSE_S <= got - asks[0][0] <= _SAME_LOOKUP_S * 2:
                    info["seconds"] = got - asks[0][0]      # 다른 질의로 이름을 얻기까지 늦어진 시간
                    info["lost_at"] = (client, server)
                add("dns_no_response", conf, "unknown", [why], ev, server_dead=not server_answers[server], **info,
                    edge=not retries and waited < WAIT_S)
                continue

            last = answered[-1]
            idx, ts, rcode, _ = last.reply
            rep = last
            ev = [(last.sent[0][0], "DNS 질의"), (idx, "DNS 답")]
            if rcode in (2, 5) and not ok_elsewhere and qtype in _ADDRESS_TYPES:
                code = "SERVFAIL" if rcode == 2 else "REFUSED"
                add("dns_" + code.lower(), "confirmed", "server",
                    [f"DNS 서버가 {shown} ({qtype}) 조회에 {code} 로 답했습니다."], ev)
            elif rcode == 3 and qtype in _ADDRESS_TYPES and not _is_noise(name, good_names[client]):
                busy = len(good_names[client]) >= 5 and len(asks) == 1
                add("dns_nxdomain", "inconclusive" if busy else "confirmed", "unknown",
                    [f"DNS 서버가 {shown} 은 없는 이름이라고 답했습니다(NXDOMAIN)."]
                    + (["같은 PC 의 다른 조회는 모두 정상이라 배경 조회일 수 있습니다."] if busy else []), ev)
            else:
                rep, took, lost = max((_delay(q, mine) for q in answered), key=lambda x: x[1])
                if took < SLOW_RESPONSE_S:
                    continue
                idx, ts = rep.reply[:2]
                ev = [(rep.sent[0][0], "DNS 질의"), (idx, "DNS 답")]
                why = [f"{shown} ({qtype}) 조회에 {took:.1f}초 걸렸습니다."]
                if lost:
                    n, last_wait = lost
                    why = [f"{shown} ({qtype}) 를 물은 질의 {n}개에 답이 없어 다시 물었습니다. 첫 질의부터 답까지 {took:.1f}초 걸렸습니다.",
                           f"다시 물은 질의의 답은 {last_wait * 1000:.0f} ms 만에 왔습니다. DNS 서버가 느린 것보다 앞선 질의나 그 답이 사라진 것으로 보입니다."]
                    ev = [(i, "답을 받지 못한 DNS 질의" if t < ts - last_wait - _RESEND_S / 2 else "다시 물은 DNS 질의")
                          for i, t in rep.sent][:4] + ev[1:]
                add("dns_slow", "likely", "unknown", why, ev, seconds=took, lost=lost[0] if lost else 0,
                    **({"lost_at": (client, server)} if lost else {}))
    return _weigh_loss(observations, queries), resolved, judged, unjudged - judged


def _weigh_loss(observations: list[Obs], queries: list[_Query]) -> list[Obs]:
    """질의가 어쩌다 한두 개 사라진 것은 SYN 과 같은 기준으로 본다: 3초 넘게 늦었거나, 비율이 손실 기준을 넘을 때만 말한다."""
    total: dict[tuple, int] = defaultdict(int)
    lost: dict[tuple, int] = defaultdict(int)
    for q in queries:
        times = [t for _, t in q.sent]
        asked = 1 + sum(b - a > DUP_WINDOW_S for a, b in zip(times, times[1:]))
        key = (q.target.client, q.target.server)
        total[key] += asked
        lost[key] += asked - (1 if q.reply else 0)
    out = []
    for o in observations:
        key = o.info.get("lost_at")
        if key:
            if o.info["seconds"] < SLOW_CONNECT_S and not is_lossy(lost[key], total[key]):
                continue
            o.why.append(f"이 PC 가 DNS 서버 {key[1]} 에 보낸 질의 {total[key]}개 중 답을 받지 못한 것은 {lost[key]}개({lost[key] / total[key]:.1%})입니다.")
        out.append(o)
    return out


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


def _is_noise(name: str, good: set[str]) -> bool:
    if "." not in name or name.startswith(_NOISE_PREFIXES) or name.endswith(_NOISE_SUFFIXES):
        return True
    # 검색 접미사를 붙여 본 조회: www.example.com.corp.example → www.example.com 은 성공
    return any(name.startswith(g + ".") or g.startswith(name + ".") for g in good)
