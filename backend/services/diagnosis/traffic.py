"""첫 화면이 그리는 데 쓰는 값: 문제를 찾지 못한 통신과 판단하지 못한 통신의 묶음, 시간 띠, 비교할 연결, PC 목록.

이미 끝난 판정을 모으기만 한다. 결론과 status 는 여기서 바뀌지 않는다. 수에는 모두 상한이 있다.
"""
from __future__ import annotations

import ipaddress
from bisect import bisect_left
from collections import Counter, defaultdict

from services.diagnosis.model import DUP_WINDOW_S, STAGES, has, payload
from services.diagnosis.spans import Spans
from services.diagnosis.wording import clean
from services.parser.har_parser import plain_ip
from services.parser.reply_time import METHODS

MAX_GROUPS = 20         # 상대마다 나눈 묶음
MAX_SPANS = 200
MAX_PCS = 200
_EXAMPLES = 20          # 묶음을 대표할 연결을 이 안에서 고른다
_NEAR = 8               # 비교할 연결을 시각이 가까운 이만큼 안에서 고른다
_NAMES = 50


def _to_many(server: str) -> bool:
    """멀티캐스트나 브로드캐스트. 답을 기다리지 않는다."""
    try:
        return ipaddress.ip_address(server).is_multicast or server.endswith(".255")
    except ValueError:
        return False


def _kind(s, dns=None) -> str:
    """dns: 판정 결과. 주면 53번 포트라도 DNS 가 아닌 통신을 가려낸다."""
    if 53 in (s.src_port, s.dst_port) and (dns is None or dns.looked.get(s.session_id) or s.protocol == "UDP" and s.session_id not in dns.other):
        return "dns"
    return {"TCP": "tcp", "UDP": "udp"}.get(s.protocol, "ping")


def _ends(s, r) -> tuple[str, str, int]:
    """(물은 쪽, 서버, 포트)."""
    if r is not None and r.target is not None and s.protocol == "TCP":
        return r.target.client, r.target.server, r.target.dport
    if s.src_port == 53 and s.dst_port != 53:
        return s.dst_ip, s.src_ip, 53
    return s.src_ip, s.dst_ip, s.dst_port


def measure(s, pkts: list, dns=None) -> dict[str, tuple[str, float | None]]:
    """저장된 패킷에서 잰 단계별 (결과, 걸린 밀리초). 결과는 ok, not_seen, unused(그 단계를 쓰지 않음)."""
    out: dict[str, tuple[str, float | None]] = {name: ("not_seen", None) for name in STAGES}

    def after(i: int, ok) -> int | None:
        return next((n for n in range(i, len(pkts)) if ok(pkts[n])), None)

    def ms(a: int, b: int) -> float:
        return round(max(0.0, pkts[b].ts - pkts[a].ts) * 1000, 3)

    if s.protocol != "TCP":
        for name in STAGES:
            out[name] = "unused", None
        reply = after(1, lambda p: p.direction != pkts[0].direction) if pkts else None
        out["dns" if _kind(s, dns) == "dns" else "response"] = ("not_seen", None) if reply is None else ("ok", ms(0, reply))
        return out
    syn = after(0, lambda p: has(p, "SYN") and not has(p, "ACK"))
    asker = pkts[syn].direction if syn is not None else "fwd"
    synack = None if syn is None else after(syn + 1, lambda p: has(p, "SYN") and has(p, "ACK"))
    if synack is not None:
        sent = [p.ts for p in pkts[syn:synack] if has(p, "SYN") and not has(p, "ACK")]
        out["tcp"] = "ok", ms(syn, synack), sum(b - a > DUP_WINDOW_S for a, b in zip(sent, sent[1:]))       # 답이 없어 다시 보낸 수
    ask = after(synack or 0, lambda p: p.payload_len > 0 and p.direction == asker)
    first = payload(pkts[ask])[:2] if ask is not None else b""
    reply = None if ask is None else after(ask + 1, lambda p: p.payload_len > 0 and p.direction != asker)
    if first == b"\x16\x03":
        sent = after(ask + 1, lambda p: p.direction == asker and p.payload_hex.startswith("1703"))     # 협상을 마쳐야 보낸다
        if sent is not None:
            out["tls"] = "ok", None                         # 암호화돼 있어 답까지의 시간은 따로 재지 않는다
            if after(sent + 1, lambda p: p.direction != asker and p.payload_len > 0) is not None:
                out["response"] = "ok", None
    elif first:
        if syn is not None and first[0] not in range(0x14, 0x18):       # 중간부터 잡힌 암호화 통신은 안 쓴 것이 아니다
            out["tls"] = "unused", None
        if reply is not None:
            out["response"] = "ok", ms(ask, reply)
    if after((synack or 0) + 1, lambda p: has(p, "FIN") or has(p, "RST")) is not None:
        out["teardown"] = "ok", None
    return out


def _app(kind: str, found: dict, pkts: list) -> str | None:
    """내용에서 확인한 것만. 포트로 짐작하지 않는다."""
    if kind == "dns":
        return "dns" if found["dns"][0] == "ok" else None
    for p in pkts:
        data = payload(p)
        if data[:2] == b"\x16\x03":
            return "tls"
        if data.startswith(METHODS):
            return "http"
        if data:
            return None
    return None


def _stages(found: dict) -> list[dict]:
    return [{"name": n, "result": "not_seen" if found[n][0] == "unused" else found[n][0], "ms": found[n][1], "unused": found[n][0] == "unused",
             "resent": found[n][2] if len(found[n]) > 2 else 0} for n in STAGES]


class _Group:
    __slots__ = ("n", "clients", "names", "examples", "first", "last", "packets", "resent", "pings")

    def __init__(self):
        self.n, self.clients, self.names, self.examples = 0, set(), Counter(), []
        self.first = self.last = None
        self.resent = 0                                 # SYN 을 다시 보내고서야 연결된 수
        self.pings: list[int] | None = [0, 0]           # 보낸 핑과 답을 받은 핑. 다 저장하지 않은 것이 있으면 모른다
        self.packets: list[int] | None = [0, 0]         # 물은 쪽이 보낸 수와 받은 수. 저장하지 않은 것이 있으면 모른다


class Traffic:
    """세션 하나씩 받아 상대마다 묶는다."""

    def __init__(self, packet_map: dict, dns, har: bool, count_packets: bool = False):
        self.packet_map, self.dns, self.har = packet_map, dns, har
        self.groups: dict[tuple, _Group] = defaultdict(_Group)
        self.spans, self.kinds = Spans(MAX_SPANS), Counter()
        self.count_packets = count_packets

    def add(self, s, ends: tuple, n: int, timed: bool, resent: int = 0, pings: tuple | None = None) -> None:
        client, server, port = ends
        kind = "har" if self.har else _kind(s, self.dns)
        meta = s.meta or {}
        name = next((str(meta[k]) for k in ("hostname", "tls_sni", "quic_sni") if meta.get(k)), "") if kind != "dns" else ""
        g = self.groups[(kind, server, port, s.protocol, name if self.har else "")]
        g.n += n
        g.resent += resent
        g.pings = [g.pings[0] + pings[0], g.pings[1] + pings[1]] if g.pings is not None and pings else None
        g.clients.add(client)
        self.kinds[kind] += n
        if name and (name in g.names or len(g.names) < _NAMES):
            g.names[name] += 1
        if self.count_packets and g.packets is not None:
            pkts = self.packet_map.get(s.session_id) or []
            if s.packet_count > len(pkts):
                g.packets = None
            else:
                sent = sum((p.direction == "fwd") == (s.src_ip == client) for p in pkts)
                g.packets = [g.packets[0] + sent, g.packets[1] + len(pkts) - sent]
        if len(g.examples) < _EXAMPLES:
            g.examples.append(s)
        if timed:
            self.spans.add(s.start_ts, s.end_ts)
            g.first = s.start_ts if g.first is None else min(g.first, s.start_ts)
            g.last = s.end_ts if g.last is None else max(g.last, s.end_ts)

    def _one(self, key: tuple, g: _Group) -> dict:
        kind, server, port, proto, _ = key
        best, found = None, None
        for s in g.examples:
            x = _measure_har(s) if self.har else measure(s, self.packet_map.get(s.session_id) or [], self.dns)
            if best is None or _score(x) > _score(found):
                best, found = s, x
        clients = {plain_ip(c) for c in g.clients} - {""}
        client = best.dst_ip if best.src_ip == server else best.src_ip
        if kind != "dns" and (client, server) in self.dns.resolved:
            found["dns"] = "ok", self.dns.resolved[(client, server)]
        if g.pings and g.pings[0] != g.pings[1]:       # 첫 답이 어느 핑의 답인지 알 수 없다
            found["response"] = found["response"][0], None
        name, source = (g.names.most_common(1)[0][0], "seen") if g.names else (self.dns.named.get(server, ""), "dns")
        return {"kind": kind, "clients_total": len(clients), "client": next(iter(clients)) if len(clients) == 1 else "",
                "server": _server(best) if self.har else plain_ip(server), "port": 0 if kind == "ping" else port, "proto": proto,
                "name": clean(name) if name else "", "name_source": source if name else "", "names_total": len(g.names),
                "connections": g.n, "resent": g.resent, "app": None if self.har else _app(kind, found, self.packet_map.get(best.session_id) or []),
                "packets": {"out": g.packets[0], "in": g.packets[1]} if self.count_packets and g.packets else None,
                "pings": {"sent": g.pings[0], "answered": g.pings[1]} if g.pings else None, "first_seen": g.first, "last_seen": g.last, "session_id": best.session_id, "stages": _stages(found)}

    def as_json(self) -> dict:
        order = sorted(self.groups.items(), key=lambda x: (x[0][0] == "dns", -x[1].n, x[0][1:]))
        clients = set().union(*(g.clients for g in self.groups.values())) - {""}
        return {"connections": sum(g.n for g in self.groups.values()), "clients_total": len(clients),
                "servers_total": len({k[4] or k[1] for k in self.groups}), "groups_total": len(order), "kinds": dict(self.kinds),
                "groups": [self._one(k, g) for k, g in order[:MAX_GROUPS]], "spans": self.spans.pairs()}


def _score(found: dict | None) -> int:
    return sum((x[0] == "ok") + (x[1] is not None) for x in (found or {}).values())


def _server(s) -> str:
    return plain_ip((s.meta or {}).get("server_ip")) or ("" if s.confidence == "low" else plain_ip(s.dst_ip))


def _measure_har(s) -> dict:
    times = (s.meta or {}).get("timings") or {}
    out = {name: ("not_seen", None) for name in STAGES}
    for name, field in (("dns", "dns"), ("tcp", "connect"), ("tls", "ssl"), ("response", "wait")):
        v = times.get(field)
        if isinstance(v, (int, float)) and v > 0:
            out[name] = "ok", round(float(v), 3)
    return out


class _Pool:
    """비교할 만한 연결들. 시각순으로 두고 가까운 것을 찾는다."""

    def __init__(self):
        self.by: dict[tuple, list] = defaultdict(list)
        self.sorted: set = set()

    def add(self, s, ends: tuple, kind: str) -> None:
        client, server, port = ends
        for key in ((kind, "server", server, port), (kind, "client", client), (kind, "any")):
            self.by[key].append((s.start_ts, s.session_id, s))

    def near(self, key: tuple, ts: float, packet_map: dict):
        items = self.by.get(key)
        if not items:
            return None
        if key not in self.sorted:
            items.sort(key=lambda x: x[:2])
            self.sorted.add(key)
        k = bisect_left(items, (ts,))
        close = sorted(items[max(0, k - _NEAR):k + _NEAR], key=lambda x: abs(x[0] - ts))[:_NEAR]
        return max((s for *_, s in close), key=lambda s: _score(measure(s, packet_map[s.session_id])))


def _compare(pool: _Pool, rep, ts: float, packet_map: dict, ends_of) -> dict | None:
    """고른 문제와 나란히 볼, 문제를 찾지 못한 연결. 같은 서버, 같은 PC, 가까운 시각의 순으로 찾는다."""
    t = rep.target
    kind = "dns" if rep.kind.startswith("dns_") or t.dport == 53 else {"TCP": "tcp", "UDP": "udp"}.get(t.proto)
    if kind is None:
        return None
    for relation, key in (("same_server", (kind, "server", t.server, t.dport)), ("same_client", (kind, "client", t.client)), ("nearby", (kind, "any"))):
        s = pool.near(key, ts, packet_map)
        if s is not None:
            client, server, port = ends_of(s)
            return {"relation": relation, "session_id": s.session_id, "client": plain_ip(client), "server": plain_ip(server), "port": port, "proto": s.protocol}
    return None


def collect(capture, flows: dict, troubled: set, pings: set, dns, findings: list[dict], hit: set | None, lost_pings: dict, told: set) -> tuple[dict, list]:
    """(traffic, 결론마다의 비교할 연결). troubled: 어떤 관찰이든 있던 세션. hit: 찾은 세션만 볼 때. lost_pings: 답이 일부 빠져 판단하지 못한 핑. told: 찾은 세션 가운데 결론이 말한 것."""
    har, packet_map = capture.source_type == "har", capture.packet_map or {}
    normal, unjudged = Traffic(packet_map, dns, har), Traffic(packet_map, dns, har, count_packets=not har)
    pcs, pool, silent = Counter(), _Pool(), []
    timed = not any((s.meta or {}).get("time_unknown") for s in capture.sessions)

    def ends_of(s):
        return _ends(s, flows.get(s.session_id))

    for s in capture.sessions:
        sid, r = s.session_id, flows.get(s.session_id)
        ends = ends_of(s)
        if not har:
            pcs[ends[0]] += 1
        strange = not har and sid in dns.other              # 53번 포트를 쓰지만 DNS 가 아니다
        fine = not strange and (sid in pings or r is not None and r.judged and not (r.error or r.unclear or r.flawed))
        if sid in troubled or r is not None and r.flawed or not fine and r is None and sid not in lost_pings:
            # 결론에도 줄에도 없는 것: 답이 없는 UDP, 캡처의 끝에 걸린 요청
            if hit and sid in hit and sid not in told and (r is None or not r.judged):
                silent.append((s, ends))
            continue
        if fine and not har and packet_map.get(sid):
            pool.add(s, ends, _kind(s, dns))
        if hit is None or sid in hit:
            n = dns.looked.get(sid, 1) if not har and _kind(s, dns) == "dns" else max(r.fine_n if fine else r.connections, 1) if r is not None else 1
            (normal if fine else unjudged).add(s, ends, n, timed and not har, r.late_n if r is not None else 0, lost_pings.get(sid))
    # 답이 없는 UDP 는 원래 그런 통신일 수 있어 판단하지 못한다. 찾은 통신이면 말한다. 여러 대에게 한꺼번에 보내는 것은 그것만 찾았을 때 말한다
    alone = not normal.groups and not unjudged.groups and not told and all(_to_many(e[1]) for _, e in silent)
    for s, ends in silent:
        if alone or not _to_many(ends[1]):
            unjudged.add(s, ends, 1, timed and not har)
    compare = [None if har or "_of" not in f or f["kind"] == "one_way" else _compare(pool, f["_of"][0], f["_of"][0].ts, packet_map, ends_of) for f in findings]
    known = [(n, a) for ip, n in pcs.items() if (a := plain_ip(ip))]
    known.sort(key=lambda x: (-x[0], ":" in x[1], ipaddress.ip_address(x[1])))
    return {"normal": normal.as_json(), "unjudged": unjudged.as_json(), "pcs": [a for _, a in known[:MAX_PCS]], "pcs_total": len(known)}, compare
