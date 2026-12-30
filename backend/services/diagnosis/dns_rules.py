"""DNS 조회 판정: 무응답, 서버 오류(SERVFAIL·REFUSED), 없는 이름(NXDOMAIN), 느린 답을 구분한다.

기존 dns_matcher 는 통계용이라 세션·패킷 번호가 없다. 이름 해석은 같은 DNSExtractor 를 쓴다.
"""
from __future__ import annotations

import struct
from collections import defaultdict
from dataclasses import dataclass, field

from services.diagnosis.model import DUP_WINDOW_S, SLOW_RESPONSE_S, WAIT_S, Obs, Target, payload
from services.diagnosis.wording import clean
from services.payload_extractor.dns_extractor import DNSExtractor

_extractor = DNSExtractor()
_ADDRESS_TYPES = ("A", "AAAA")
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


def analyze_dns(sessions: list, packet_map: dict, capture_end: float):
    """(관찰 목록, 이름→주소 해석 결과 {(client, ip)}, 답을 확인한 세션, 판단 못 한 세션)."""
    queries: list[_Query] = []
    for s in sessions:
        if 53 not in (s.src_port, s.dst_port) or s.protocol not in ("UDP", "TCP"):
            continue
        by_id: dict[tuple, _Query] = {}
        for idx, p in enumerate(packet_map.get(s.session_id, [])):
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
                    q = by_id[key] = _Query(s.session_id, Target(*c, *v, s.protocol), key[1], res.query_type or "")
                    queries.append(q)
                q.sent.append((idx, p.ts))
            elif key in by_id:
                if by_id[key].reply is None:
                    by_id[key].reply = (idx, p.ts, flags & 0x0F, res.response_ips)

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
                retries = sum(1 for a, b in zip(asks, asks[1:]) if b[0] - a[0] > max(DUP_WINDOW_S, 0.3))
                waited = capture_end - asks[-1][0]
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
                add("dns_no_response", conf, "unknown", [why], ev, server_dead=not server_answers[server],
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
            elif ts - last.sent[0][1] >= SLOW_RESPONSE_S:
                took = ts - last.sent[0][1]
                add("dns_slow", "likely", "unknown", [f"{shown} ({qtype}) 조회에 {took:.1f}초 걸렸습니다."], ev,
                    seconds=took)
    return observations, resolved, judged, unjudged - judged


def _is_noise(name: str, good: set[str]) -> bool:
    if "." not in name or name.startswith(_NOISE_PREFIXES) or name.endswith(_NOISE_SUFFIXES):
        return True
    # 검색 접미사를 붙여 본 조회: www.example.com.corp.example → www.example.com 은 성공
    return any(name.startswith(g + ".") or g.startswith(name + ".") for g in good)
