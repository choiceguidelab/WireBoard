"""캡처 전체를 읽어 "진단 결과 약속" 형태의 결론 목록을 만든다.

/api/analyze 의 자동 대상 IP 와 무관하게 모든 세션을 본다. 형태의 뜻은 docs/diagnosis-api.md.
"""
from __future__ import annotations

import ipaddress
import logging
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, replace

from services.analytics.network_health import _is_one_way_by_design
from services.attack_detector.beacon_detector import BeaconDetector
from services.attack_detector.bruteforce_detector import BruteForceDetector
from services.attack_detector.ddos_detector import DDoSDetector
from services.attack_detector.dos_detector import DoSDetector
from services.attack_detector.exfiltration_detector import ExfiltrationDetector
from services.attack_detector.portscan_detector import PortScanDetector
from services.diagnosis import wording
from services.diagnosis.commands import command
from services.diagnosis.dns_rules import DnsResult, analyze_dns
from services.diagnosis.gather import ATTEMPTS, CONF_RANK, MANY_CODES, MANY_PATHS, MAX_GROUPS, Gather, Rest, order
from services.diagnosis.messages import Msg, say
from services.diagnosis.model import (
    AT_END, MAX_EVIDENCE, SILENT, STAGES, TWICE, WAIT_S, FlowResult, Obs, Target, drop_duplicates, has, is_lossy, payload,
)
from services.diagnosis.search import search, tell_unjudged
from services.diagnosis.spans import Spans
from services.diagnosis.tcp_rules import HINT, MAYBE_HELD, analyze_tcp
from services.diagnosis.traffic import collect, measure
from services.parser.har_parser import plain_ip
from services.parser.long_flow import ASK_PORTS, ASK_TIMES, ASK_WAIT_S, Asks, LongDns
from services.parser.reply_time import HELD_SHAPE, Paths, Waits, http_path
from utils.urls import url_path

logger = logging.getLogger(__name__)

MAX_FINDINGS = 50
_MAX_NAMES = 20         # 결론 하나에 적는 이름의 수
_FOLD_PORTS = 20        # 한 서버의 이만큼 많은 포트에서 실패하면 하나로 묶는다 (PortScanDetector 기준과 같음)
_FOLD_HOSTS = 5         # 한 클라이언트가 이만큼 많은 서버에서 답을 못 받으면 공통 원인으로 묶는다

# CommFailureDetector 는 뺀다. 같은 연결 실패를 이 엔진이 증거와 함께 더 정확히 말한다.
_SECURITY_DETECTORS = (PortScanDetector, BeaconDetector, BruteForceDetector,
                       DDoSDetector, DoSDetector, ExfiltrationDetector)


@dataclass
class Judged:
    """캡처 하나의 끝난 판정. 찾는 글자가 달라도 같으므로 다시 계산하지 않고 쓴다."""
    flows: dict
    findings: list[dict]
    limits: list[Msg]
    partial_keys: set[str]
    status: str
    partial: bool
    unread: bool
    unclear: set            # 다 보지 못한 세션
    troubled: set           # 어떤 관찰이든 있던 세션
    pings: set
    lost_pings: dict        # 답이 일부 빠졌지만 문제라고 할 만큼은 아닌 핑 세션 -> (보낸 수, 답을 받은 수). 다 저장하지 않았으면 None
    dns: DnsResult
    ok_counts: Counter
    clock: "_Clock"
    capture_time: tuple
    judged: int
    unjudged: int


def diagnose(capture, query: str | None = None) -> dict:
    """query: 신고받은 주소나 이름. 주면 그 통신에서 찾은 결과를 search 에 더한다."""
    return answer(capture, judge(capture), query)


def judge(capture) -> Judged:
    sessions = capture.sessions
    packet_map = capture.packet_map or {}
    stats = getattr(capture, "capture_stats", None) or {}
    with_packets = [s for s in sessions if packet_map.get(s.session_id)]
    capture_end = max((packet_map[s.session_id][-1].ts for s in with_packets), default=0.0)
    capture_end = max([capture_end] + [s.end_ts for s in with_packets])

    flows: dict[str, FlowResult] = {}
    clock, spread = _Clock(sessions, packet_map), _Spread(set())
    gather, tries = Gather(_gather_key, clock.span, _room_key), _Tries()
    hand_over = _HandOver(gather, tries, paths := Paths(), spread)
    udp_silent = ping_ok = 0
    pings: set = set()
    lost_pings: dict = {}
    dns = DnsResult()
    hurt: Counter = Counter()
    ok_counts: Counter = Counter()      # (서버, 포트) -> 문제를 찾지 못한 연결(DNS 는 답을 받은 질의) 수

    if capture.source_type == "har":
        baselines = _har_baselines(sessions)
        har_waits = _har_waits(sessions, baselines, packet_map)
        for s in sessions:
            flows[s.session_id] = r = _analyze_har(s, baselines, har_waits, packet_map)
            hand_over(r)
    else:
        ttls = _server_ttls(with_packets, packet_map)
        icmp = _icmp_errors(with_packets, packet_map)
        dns = analyze_dns(with_packets, packet_map, capture_end, gather)
        dns_ok, dns_unknown = dns.judged, dns.unjudged
        ok_counts.update({(server, 53): n for server, n in dns.answered.items()})
        for s in with_packets:
            pkts = packet_map[s.session_id]
            if s.protocol == "TCP":
                try:
                    r = analyze_tcp(s, pkts, capture_end, ttls)
                except Exception:  # 깨진 세션 하나가 전체 진단을 막지 않는다. 숨기지 않고 한계에 적는다
                    logger.exception("세션 진단 오류: %s", s.session_id)
                    r = FlowResult(error=True)
                _apply_icmp(r, icmp)
            elif s.protocol == "UDP":
                r = _analyze_udp(s, pkts, capture_end, icmp, dns_ok, dns_unknown)
                udp_silent += r is None
            else:
                r = None                # ICMP 등은 다른 세션의 증거로만 쓴다
            if r is not None:
                flows[s.session_id] = r
                hand_over(r)
        ok_counts.update(_udp_stopped(with_packets, packet_map, flows, capture_end, gather))
        ping_obs, pings, lost_pings = _ping(with_packets, packet_map)
        ping_ok = len(pings)
        for o in ping_obs:
            gather.add(o)
        hurt = _loss(flows, gather)
    for r in flows.values():
        if r.connected and r.target:
            ok_counts[(r.target.server, r.target.dport)] += r.fine_n if r.connections else not r.flawed
            spread.ok_clients.add(r.target.client)
    ok_counts.subtract(hurt)
    observations = gather.take()
    if capture.source_type != "har":
        observations += _silent_tries(flows, tries, packet_map, capture_end, gather, spread)
        _join_waits(observations, paths.proven())

    _fold(observations, spread)
    # 캡처가 끝나는 순간에 걸린 요청은 어느 캡처에나 있다. 달리 볼 것이 없을 때만 결론으로 말한다.
    edge = 0
    if any(r.judged for r in flows.values()):
        kept = [o for o in observations if not (o.info.get("edge") and o.kind in ("tcp_no_response", "dns_no_response"))]
        edge = _how_many(observations) - _how_many(kept)
        observations = kept
    findings = _group(observations)
    findings.sort(key=lambda f: f["_order"])
    security = [] if capture.source_type == "har" else _security(sessions, packet_map, findings)

    judged = sum(1 for r in flows.values() if r.judged)
    unjudged = sum(1 for r in flows.values() if not r.judged)
    no_packets = 0 if capture.source_type == "har" else len(sessions) - len(with_packets)
    unjudged += no_packets

    # 못 본 세션이나 구간이 있으면 '문제없음'이라고 할 수 없다
    unread = any(stats.get(k) is not None and (k == "cut" or stats[k]) for k in _UNREAD_STATS)
    dns_cut = {s.session_id for s in with_packets if 53 in (s.src_port, s.dst_port) and _is_partly_read(s, packet_map[s.session_id])} \
        if capture.source_type != "har" else set()
    # 읽지 못한 질의가 모두 실패였다고 쳐도 문제라고 할 비율이 아니면 결론은 바뀌지 않는다(PC 와 서버마다 본다). DNS 가 아닌 통신은 세션의 절반을 넘을 때만 본다
    vague = {"limit.dns_unread"} if dns.vague else set()
    if len(dns.other) * 2 > len(sessions):
        vague.add("limit.not_dns")
    unclear = unread or bool(dns_cut or vague or gather.dropped.n) or any(r.unclear or r.error for r in flows.values())
    real = [f for f in findings if f["category"] == "failure"]         # 참고는 전체 판정을 바꾸지 않는다
    if any(f["confidence"] != "inconclusive" for f in real):
        status = "problem"
    elif real or unclear or unjudged > judged or (judged == 0 and (not ping_ok or unjudged or udp_silent)):
        status = "inconclusive"
    else:
        status = "no_problem_found"

    limits = _limits(flows, stats, no_packets, udp_silent, judged, unjudged, capture, dns,
                     len(dns_cut), sum(1 for s in with_packets if s.session_id in dns_cut and s.protocol == "UDP"))
    if judged == 0 and not ping_ok:
        limits.append(say("limit.nothing_judged"))
    elif judged == 0:
        limits.append(say("limit.only_ping"))
    if gather.dropped.n:
        limits.append(say("limit.groups", n=gather.dropped.n))
    if edge:
        limits.append(say("limit.edge", n=edge))
    findings += security
    return Judged(flows=flows, findings=findings, limits=limits, partial_keys=_PARTIAL_LIMITS | vague, status=status, partial=unclear, unread=unread,
                  unclear=dns_cut | dns.vague | gather.dropped.sessions | (dns.other if "limit.not_dns" in vague else set()),
                  troubled=set().union(*gather.sessions.values()), pings=pings, lost_pings=lost_pings, dns=dns, ok_counts=ok_counts, clock=clock,
                  capture_time=_capture_time(sessions, with_packets), judged=judged, unjudged=unjudged)


def answer(capture, j: Judged, query: str | None = None) -> dict:
    """끝난 판정으로 응답을 만든다. j 를 바꾸지 않는다."""
    findings, limits, flows, dns = j.findings, list(j.limits), j.flows, j.dns
    found = None
    if query is not None:
        found = search(query, capture, findings, flows, unread=j.unread, unclear=j.unclear, unnamed=bool(dns.broken), strange=dns.other, pings=j.pings)
    if len(findings) > MAX_FINDINGS:
        limits.append(say("limit.findings_cut", total=len(findings), n=MAX_FINDINGS))
        # 찾은 주소의 결론은 잘린 뒤쪽에 있어도 담는다
        keep = list(range(MAX_FINDINGS)) + [i for i in dict.fromkeys([*(found or {}).get("findings", []), *(found or {}).get("notes", [])]) if i >= MAX_FINDINGS][:MAX_FINDINGS]
        findings = [findings[i] for i in keep]
        if found:
            place = {old: new for new, old in enumerate(keep)}
            for k in ("findings", "notes", "by_address"):
                found[k] = [place[i] for i in found[k] if i in place]
    hit, again = (found.pop("_hit"), found.pop("_again", [])) if found else (None, [])
    told = set().union(*(f["_sessions"] & hit for f in j.findings if f["category"] != "security")) if hit else set()
    traffic, compare = collect(capture, flows, j.troubled, j.pings, dns, findings, hit, j.lost_pings, told)
    if hit:
        tell_unjudged(found, traffic, again)
    start, end = j.capture_time
    findings = [{**_finding(*f["_of"], j.ok_counts, dns.resolved, j.clock, flows), "compare": x} if "_of" in f else {k: v for k, v in f.items() if k[0] != "_"}
                for f, x in zip(findings, compare)]
    out = {
        "status": j.status,
        "partial": j.partial,
        "capture": {"start": start, "end": end},
        "capture_limits": limits,
        "limits": [{**m.as_json(), "partial": m.key in j.partial_keys} for m in limits],
        "coverage": {"sessions": len(capture.sessions), "judged": j.judged, "not_judged": j.unjudged,
                     "connections": sum(r.connections or 1 for r in flows.values())},
        "findings": findings,
        "traffic": traffic,
        "next_steps": [] if j.status == "problem" or capture.source_type == "har" else [command("recapture_blank")],
    }
    if found:
        out["search"] = found
    return _with_messages(out)


# WireBoard 가 다 읽거나 판단하지 못한 것. 나머지 한계는 캡처 자체의 사정이다
_UNREAD_STATS = ("cut", "damaged", "fallback", "skipped_entries", "dropped_flow_packets")
_PARTIAL_LIMITS = {"limit.dropped", "limit.unclear", "limit.error", "limit.cut", "limit.damaged", "limit.fallback", "limit.skipped_entries",
                   "limit.dns_truncated", "limit.memory", "limit.groups"}
_TEXT_FIELDS = ("title", "text", "note", "why", "cannot_tell", "notices")


def _with_messages(value):
    """한국어 문장 옆에 같은 뜻의 문구 키와 값을 <이름>_msg 로 붙인다."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            out[k] = _with_messages(v)
            if k in _TEXT_FIELDS and isinstance(v, (Msg, list)):
                out[k + "_msg"] = [m.as_json() for m in v] if isinstance(v, list) else v.as_json()
        return out
    if isinstance(value, list):
        return [_with_messages(v) for v in value]
    return value


_KNOWN_TIME = 946_684_800.0     # 2000-01-01. 이보다 앞이면 날짜가 아니라 캡처 시작부터 센 초다


def _real_time(ts: float) -> float | None:
    return round(ts, 6) if ts >= _KNOWN_TIME else None


def _capture_time(sessions, with_packets) -> tuple[float | None, float | None]:
    """캡처의 처음과 끝(UTC 초). 자료에 날짜가 없으면 None."""
    known = [s for s in with_packets if not (s.meta or {}).get("time_unknown")]
    if not known or len(known) < len(with_packets):
        return None, None
    start, end = _real_time(min(s.start_ts for s in known)), _real_time(max(s.end_ts for s in known))
    return (start, end) if start and end else (None, None)


# 답이 없는 채 끝난 것은 마지막으로 다시 시도한 때까지가 그 일이 있던 시간이다
_UNTIL_LAST_TRY = {"tcp_no_response", "client_wide", "many_hosts", "many_ports", "one_way", "udp_no_response", "icmp_blocked",
                   "synack_not_acked"}


class _Clock:
    """관찰 하나가 있던 시각(UTC 초)."""

    def __init__(self, sessions, packet_map):
        self.sessions = {s.session_id: s for s in sessions}
        self.packet_map = packet_map

    def span(self, o: Obs) -> tuple[float, float] | None:
        s = self.sessions.get(o.session_id)
        if s is None or (s.meta or {}).get("time_unknown"):
            return None
        if "span" in o.info:            # 저장되지 않은 연결이나 질의의 일
            a, b = o.info["span"]
            return a, max(b, o.info.get("until", b) if o.kind in _UNTIL_LAST_TRY else b, o.info.get("more_until", b))
        at = o.info.get("at")
        if at is not None:              # 저장되지 않은 뒷부분의 일은 요약에 적힌 시각을 쓴다
            return at, min(max(s.end_ts, at), at + (o.info.get("seconds") or 0.0))
        pkts = self.packet_map.get(o.session_id) or []
        times = [pkts[i].ts for i, _ in o.evidence if 0 <= i < len(pkts)] or [s.start_ts]
        # 포트를 다시 쓴 세션이면 세션의 끝이 아니라 그 연결의 끝까지다
        return min(times), max(max(times), o.info.get("until", s.end_ts) if o.kind in _UNTIL_LAST_TRY else 0.0)

    def spans(self, obs: list[Obs], rests: list[Rest]) -> list[list[float]]:
        """시간 띠에 그릴 구간들. 겹치는 것은 합치고, 많으면 가까운 것끼리 잇는다."""
        out = Spans()
        for o in obs:
            for x in o.info.get("spans") or [self.span(o)]:
                if x:
                    out.add(*x)
        for rest in rests:
            for a, b in rest.spans.pairs():
                out.add(a, b)
        return out.pairs()

    def seen(self, obs: list[Obs], rests: list[Rest]) -> tuple[float | None, float | None]:
        spans = [x for x in map(self.span, obs) if x]
        spans += [(x.last if x.first is None else x.first, x.last) for x in rests if x.last is not None]
        if not spans:
            return None, None
        return _real_time(min(a for a, _ in spans)), _real_time(max(b for _, b in spans))


# ── 세션 전체에서 미리 모으는 것 ─────────────────────────────────────────────

def _server_ttls(sessions, packet_map) -> dict[str, set[int]]:
    """IP 별로 RST 가 아닌 TCP 패킷의 TTL. 거부를 누가 보냈는지 비교하는 데 쓴다."""
    out: dict[str, set[int]] = defaultdict(set)
    for s in sessions:
        if s.protocol != "TCP":
            continue
        for p in packet_map[s.session_id]:
            if "RST" not in p.flags and p.ttl:
                out[s.src_ip if p.direction == "fwd" else s.dst_ip].add(p.ttl)
    return out


def _icmp_errors(sessions, packet_map) -> dict[tuple, dict]:
    """ICMP/ICMPv6 오류를 원래 통신 (보낸 쪽, 포트, 받는 쪽, 포트) 으로 찾게 한다."""
    out: dict[tuple, dict] = {}
    for s in sessions:
        if s.protocol not in ("ICMP", "ICMP6"):
            continue
        for idx, p in enumerate(packet_map[s.session_id]):
            kind = _ICMP4.get(p.flags) if s.protocol == "ICMP" else _ICMP6.get(p.flags)
            if kind is None and p.flags.startswith("3/") and s.protocol == "ICMP":
                kind = "unreachable"
            if kind is None:
                continue
            raw = payload(p)
            # 파서에 따라 앞의 예약 4바이트가 붙어 있기도 하다
            ver = 4 if s.protocol == "ICMP" else 6
            inner = next((raw[o:] for o in (4, 0) if len(raw) > o and raw[o] >> 4 == ver), b"")
            if ver == 4 and len(inner) >= 20:
                l4, proto = inner[(inner[0] & 15) * 4:], inner[9]
                src, dst = inner[12:16], inner[16:20]
            elif ver == 6 and len(inner) >= 40:
                l4, proto, src, dst = inner[40:], inner[6], inner[8:24], inner[24:40]
            else:
                continue
            if proto not in (6, 17) or len(l4) < 4:
                continue
            key = ("TCP" if proto == 6 else "UDP", str(ipaddress.ip_address(src)), int.from_bytes(l4[:2], "big"),
                   str(ipaddress.ip_address(dst)), int.from_bytes(l4[2:4], "big"))
            out.setdefault(key, {"kind": kind, "from": s.src_ip if p.direction == "fwd" else s.dst_ip,
                                 "session_id": s.session_id, "idx": idx})
    return out


_ICMP4 = {"3/0": "net_unreachable", "3/1": "host_unreachable", "3/3": "port_unreachable", "3/4": "too_big",
          "3/9": "prohibited", "3/10": "prohibited", "3/13": "prohibited", "11/0": "ttl_expired"}
_ICMP6 = {"1/0": "net_unreachable", "1/1": "prohibited", "1/3": "host_unreachable", "1/4": "port_unreachable",
          "2/0": "too_big", "3/0": "ttl_expired"}


def _apply_icmp(r: FlowResult, icmp: dict) -> None:
    """무응답·멈춤에 ICMP 오류가 맞물리면 원인을 확정한다. 성공한 연결의 ICMP 는 무시한다."""
    for o in r.observations:
        t = o.target
        fwd = icmp.get(("TCP", t.client, t.sport, t.server, t.dport))
        rev = icmp.get(("TCP", t.server, t.dport, t.client, t.sport))
        if o.kind == "tcp_no_response" and fwd and fwd["kind"] != "too_big":
            o.kind, o.confidence = "icmp_blocked", "confirmed"
            o.side = _icmp_side(fwd, t)
            o.why.append(_icmp_why(fwd))
            o.info["icmp"] = fwd
            r.judged = True
        elif o.kind == "large_packet_stall":
            ev = fwd if o.info.get("direction") == "c" else rev
            if ev and ev["kind"] == "too_big":
                o.confidence = "confirmed"
                o.why.append(say("why.icmp_too_big", **{"from": ev["from"]}))
                o.info["icmp"] = ev


def _icmp_why(ev: dict) -> Msg:
    return say("why.icmp", reason=wording.icmp_reason(ev["kind"]), **{"from": ev["from"]})


def _icmp_side(ev: dict, t: Target) -> str:
    if ev["from"] == t.server:
        return "server"
    # 마지막 라우터의 host unreachable 은 서버가 꺼진 것일 수도 있어 단정하지 않는다
    return "unknown" if ev["kind"] == "host_unreachable" else "network"


# ── TCP 가 아닌 세션 ─────────────────────────────────────────────────────────

def _analyze_udp(s, pkts, capture_end, icmp, dns_ok, dns_unknown) -> FlowResult | None:
    """None = 답이 없는 것이 정상일 수 있어 판단 대상에서 뺀 세션."""
    t = Target(s.src_ip, s.src_port, s.dst_ip, s.dst_port, "UDP")
    r = FlowResult(target=t)
    if s.session_id in dns_ok or s.session_id in dns_unknown:
        r.judged = s.session_id in dns_ok
        # DNS 무응답도 ICMP 가 있으면 아래에서 원인이 더해진다
    both = any(p.direction == "rev" for p in pkts)
    if both:
        r.judged = True
        return r
    err = icmp.get(("UDP", t.client, t.sport, t.server, t.dport))
    # 33434~ 포트의 ICMP 는 traceroute 의 정상 동작
    if err and err["kind"] not in ("too_big", "ttl_expired") and not 33434 <= t.dport <= 33534:
        r.judged = True
        r.observations.append(Obs(
            "udp_icmp", t, s.session_id, "confirmed", _icmp_side(err, t), "dns" if t.dport == 53 else "response",
            [_icmp_why(err)],
            [(0, say("ev.udp_unanswered"))], info={"icmp": err}, ts=s.start_ts))
        return r
    if s.session_id in dns_ok or s.session_id in dns_unknown:
        return r
    if t.dport in ASK_PORTS and not _is_one_way_by_design(s):
        return r                # 같은 상대가 다른 때에 답했는지까지 봐야 한다 (_udp_stopped)
    return None


def _udp_stopped(sessions, packet_map, flows, capture_end: float, gather: Gather) -> Counter:
    """답이 와야 하는 UDP 통신에서 답이 없는 것. 요청마다 포트가 달라도 같은 두 주소와 포트끼리 이어서 본다. 답을 받은 수를 돌려준다.

    답이 한 번도 없었거나 이어서 끊겼으면 문제다. 어쩌다 답을 받지 못한 요청은 접속과 같은 비율 기준으로 나눈다.
    """
    talks, answered = defaultdict(list), Counter()
    for s in sessions:
        if s.protocol != "UDP" or s.dst_port not in ASK_PORTS or _is_one_way_by_design(s):
            continue
        pkts = packet_map[s.session_id]
        asks = pkts[-1].flow_tail if isinstance(pkts[-1].flow_tail, Asks) else Asks(pkts)
        if s.packet_count > len(pkts) and asks is not pkts[-1].flow_tail:
            flows[s.session_id].unseen = flows[s.session_id].unclear = True         # 한도에 걸려 뒷부분을 보지 못했다
        answered[(s.dst_ip, s.dst_port)] += asks.answered
        talks[(s.src_ip, s.dst_ip, s.dst_port)].append((s, asks))
    sent: dict[str, list] = {}              # 지금 보는 통신의 세션 -> 보낸 패킷들의 (시각, 순번)

    def tell(s, first: float, last: float, sends: int, why: list, note: bool = False, until: float = 0.0, spans: list | None = None) -> None:
        """until: 같은 세션의 뒤 것까지 한 번에 말할 때, 그 마지막 시각."""
        r, pkts = flows[s.session_id], packet_map[s.session_id]
        if r.flawed:                    # ICMP 로 이유를 이미 말했다
            return
        r.judged = True
        if s.session_id not in sent:
            sent[s.session_id] = sorted((p.ts, i) for i, p in enumerate(pkts) if p.direction == "fwd")
        mine, k = sent[s.session_id], bisect_left(sent[s.session_id], (first,))
        ev = [(i, say("ev.unanswered")) for ts, i in mine[k:k + 3] if ts <= last]
        if not ev:
            ev = [(len(pkts) - 1, say("ev.last_stored"))]
            why = why + [say("why.after_stored", seconds=max(first - pkts[-1].ts, 0.1))]
        gather.add(Obs("udp_no_response", Target(s.src_ip, s.src_port, s.dst_ip, s.dst_port, "UDP"), s.session_id, "likely", "unknown",
                       "response", list(why), ev, info={"span": (first, last), "until": max(last, until), "more": sends - 1, "conn": first, "note": note, "spans": spans}, ts=first))

    for (_, server, port), mine in talks.items():
        sent.clear()
        ok = sum(asks.answered for _, asks in mine)
        told: set[str] = set()
        if not ok:
            for s, asks in mine:
                if s.packet_count >= 2 and (capture_end - s.end_ts >= WAIT_S or s.end_ts - s.start_ts >= WAIT_S):
                    tell(s, s.start_ts, s.end_ts, s.packet_count, [say("why.udp_no_response", port=port, n=s.packet_count)])
                    told.add(s.session_id)
        spans = []
        for run, seconds, n in _udp_runs(mine, capture_end, port):
            why = [say("why.udp_stopped", port=port, n=n, seconds=seconds)]
            if answered[(server, port)]:
                why.append(say("why.udp_answered", n=answered[(server, port)]))
            spans.append((run[0][0], run[-1][1]))
            by_session = defaultdict(list)
            for first, last, _, sends, _, s in run:
                if s.session_id not in told:
                    by_session[s.session_id].append((first, last, sends, s))
            for xs in by_session.values():
                tell(xs[0][3], *xs[0][:2], sum(x[2] for x in xs), why, until=max(x[1] for x in xs), spans=_merge([x[:2] for x in xs]))
        if not ok:
            continue
        spans = _merge(spans)
        n, total = sum(x[2] for _, asks in mine for x in _unanswered(asks, port, capture_end)), sum(asks.total for _, asks in mine)
        often = is_lossy(n, total) or n >= 2 and n / total > 0.05
        why = [say("why.udp_rare", port=port, total=total, n=n)]
        for s, asks in mine:
            # 끊긴 구간의 것은 위에서 말했다
            xs = [x for x in _unanswered(asks, port, capture_end) if not (k := bisect_right(spans, (x[0], float("inf")))) or x[0] > spans[k - 1][1]]
            if xs:
                tell(s, *min(xs)[:2], sum(x[2] for x in xs), why, not often, max(x[1] for x in xs), _merge([x[:2] for x in xs]))
    return answered


def _unanswered(asks: Asks, port: int, capture_end: float):
    """어쩌다 답을 받지 못한 요청마다 (처음, 마지막, 요청 수)."""
    for first, last, _, count in asks.lost:
        yield first, last, count
    for first, last, _ in asks.open.values():
        if capture_end - last >= WAIT_S and port not in _ASKS_A_PERSON:
            yield first, last, 1


def _merge(spans: list[tuple]) -> list[tuple]:
    """겹치는 구간을 합쳐 시간순으로 늘어놓는다."""
    out: list[tuple] = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1] = out[-1][0], max(b, out[-1][1])
        else:
            out.append((a, b))
    return out


_ASKS_A_PERSON = (1812, 1813)       # RADIUS 는 사람이 승인할 때까지 같은 요청을 되풀이하는 일이 있다


def _udp_runs(mine: list[tuple], capture_end: float, port: int) -> list[tuple]:
    """이어서 답이 없던 구간마다 (답 없던 것들, 걸린 시간, 요청 수)."""
    events = sorted(((*e[1:], e[0], s) for s, asks in mine for e in asks.finish()), key=lambda e: e[:2])
    out, run, alive = [], [], float("-inf")

    def close(until: float, last: bool) -> None:
        n, sends = sum(e[2] for e in run), sum(e[3] for e in run)
        if run and until - run[0][0] >= ASK_WAIT_S and (n >= ASK_TIMES or last and sends >= 2 and port not in _ASKS_A_PERSON):
            out.append((run, until - run[0][0], n if n >= ASK_TIMES else sends))

    for e in events:
        first, last, _, _, ok, _ = e
        if ok:
            if last > (run[0][0] if run else alive):
                close(max(first, run[-1][1]) if run else first, False)
                run = []
            alive = max(alive, last)
        elif first >= alive:            # 그동안 다른 요청은 답을 받았으면 끊긴 것이 아니다
            run.append(e)
    close(capture_end, True)
    return out


def _ping(sessions, packet_map) -> tuple[list[Obs], set[str], dict]:
    """(답이 빠진 핑, 모두 답을 받은 핑 세션들, 판단하지 못한 핑 세션 -> (보낸 수, 답을 받은 수)). 요청과 답은 같은 내용(번호 포함)으로 짝짓는다."""
    out, answered, unsure = [], set(), {}
    for s in sessions:
        if s.protocol not in ("ICMP", "ICMP6"):
            continue
        ask, reply = ("8/0", "0/0") if s.protocol == "ICMP" else ("128/0", "129/0")
        pkts, _ = drop_duplicates(packet_map[s.session_id])
        asks = [(i, p) for i, p in pkts if p.flags == ask]
        replies = [p for _, p in pkts if p.flags == reply]
        if not asks:
            continue
        got = {p.payload_hex for p in replies}
        missing = [i for i, p in asks if p.payload_hex not in got]
        n = max(len(missing), len(asks) - len(replies))
        if n == 0:
            # 저장 상한을 넘긴 핑은 뒷부분의 답을 확인하지 못했다
            if s.packet_count <= len(packet_map[s.session_id]):
                answered.add(s.session_id)
            else:
                unsure[s.session_id] = None
        elif n >= 3:
            t = Target(s.src_ip, 0, s.dst_ip, 0, s.protocol)
            out.append(Obs("ping_no_reply", t, s.session_id, "inconclusive", "unknown", None,
                           [say("why.ping", total=len(asks), n=n)],
                           [(i, say("ev.ping")) for i in (missing or [asks[-1][0]])[:3]], ts=s.start_ts))
        else:
            unsure[s.session_id] = (len(asks), len(asks) - n) if s.packet_count <= len(packet_map[s.session_id]) else None
    return out, answered, unsure


class _HandOver:
    """세션 하나의 관찰을 모으는 곳으로 옮긴다."""

    def __init__(self, gather: Gather, tries: "_Tries", paths: Paths, spread: "_Spread"):
        self.gather, self.tries, self.paths, self.spread = gather, tries, paths, spread
        self.variants: dict[tuple, set] = defaultdict(set)      # 묶을 범위 -> 지금까지 나온 번호, 주소, PC

    def _is_new(self, where: tuple, value, limit: int) -> bool:
        """이미 많이 나온 종류에 또 새것인가."""
        seen = self.variants[where]
        if value in seen or len(seen) < limit:
            seen.add(value)
            return False
        return True

    def __call__(self, r: FlowResult) -> None:
        for o in r.observations:
            t = o.target
            if o.kind == "tcp_no_response":
                continue
            if o.kind == "tcp_refused":
                self.spread.add(t.client, t.server, t.dport, refused=True)
                o.info["scan"] = len(self.spread.ports[(t.client, t.server)]) > _FOLD_PORTS       # 반드시 하나로 묶인다
                o.info["crowd"] = self._is_new((t.server, t.dport), t.client, MANY_PATHS)
            elif o.kind in ("slow_response", "no_reply") and "waits" in o.info:
                where = t.server, t.dport
                self.paths.add(t.client, where, o.info.pop("waits"))
                o.info["waited"] = True
                if self._is_new((*where, "path"), o.info.get("path"), MANY_PATHS):
                    o.info["path"] = None
            elif code := o.info.get("alert") or o.info.get("code"):
                o.info["many"] = self._is_new(_many_of(o), code, MANY_CODES)
            self.gather.add(o)
        self.tries.add([o for o in r.observations if o.kind == "tcp_no_response"])
        r.flawed, r.observations = bool(r.observations), []


def _gather_key(o: Obs) -> tuple:
    """묶은 뒤의 처리(_fold, _join_waits)까지 같게 되는 것끼리 모은다."""
    if o.info.get("scan"):
        return _room_key(o)
    extra = "*" if o.info.get("crowd") else o.target.client if o.kind in ATTEMPTS else o.info.get("path") if o.info.get("waited") else None
    return (*_group_key(o), o.confidence, bool(o.info.get("note")), bool(o.info.get("edge")), extra)


def _room_key(o: Obs) -> tuple:
    """어느 결론이 될지. 묶음의 수를 세는 데 쓴다."""
    return ("many_ports", o.target.client, o.target.server) if o.info.get("scan") else _group_key(o)


def _how_many(observations: list[Obs]) -> int:
    return sum(1 + (o.info["rest"].obs if "rest" in o.info else 0) for o in observations)


def _join_waits(observations: list[Obs], proven: set[tuple]) -> None:
    """요청마다 연결을 새로 맺는 롱 폴링: 다른 연결에서 확인한 근거로 이 연결의 늦은 답도 다시 본다."""
    for o in observations:
        if not o.info.get("waited") or o.confidence != "likely" or ((o.target.server, o.target.dport), o.info.get("path")) not in proven:
            continue
        o.confidence, o.side = "inconclusive", "unknown"
        if o.kind == "slow_response":
            o.info["held"] = True
            o.why = [w for w in o.why if w != HINT] + [say(HELD_SHAPE[0])]
        else:
            o.why.append(MAYBE_HELD)


def _har_ms(s, name: str) -> float | None:
    v = ((s.meta or {}).get("timings") or {}).get(name)
    return float(v) if isinstance(v, (int, float)) and v >= 0 else None


def _har_baselines(sessions) -> dict[str, list[tuple[float, str]]]:
    """호스트별로 왕복 시간보다 짧을 수 없는 값들: 연결 시간과, 다른 요청의 첫 답까지 걸린 시간."""
    out: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for s in sessions:
        host = (s.meta or {}).get("hostname")
        for name in ("connect", "wait"):
            v = _har_ms(s, name)
            if v and (s.meta or {}).get("status_code"):
                out[host].append((v, s.session_id if name == "wait" else ""))
    return {h: sorted(v)[:2] for h, v in out.items()}      # 자기 자신을 빼고도 하나가 남게 둘을 둔다


def _har_waits(sessions, baselines: dict, packet_map: dict) -> dict[tuple, Waits]:
    """(호스트, 주소)별로 늦은 답을 시간순으로 모아, 되풀이해 기다리는 통신인지 본다."""
    out: dict[tuple, Waits] = defaultdict(Waits)
    for s in sorted(sessions, key=lambda x: x.start_ts):
        wait, base = _har_ms(s, "wait"), _har_base(s, baselines)
        if wait is not None and (s.meta or {}).get("status_code"):
            request, reply = _har_text(s, packet_map)
            out[(s.meta.get("hostname"), http_path(request))].add(
                (wait - (base or 0)) / 1000, wait / 1000, s.start_ts, None, request, reply, _har_size(s))
    return out


def _har_base(s, baselines: dict) -> float | None:
    # 연결을 다시 쓴 요청에는 연결 시간이 없다. 같은 서버의 다른 요청과 비교한다
    return next((v for v, sid in baselines.get((s.meta or {}).get("hostname"), []) if sid != s.session_id), None)


def _har_size(s) -> int:
    meta = s.meta or {}
    return max(meta.get("resp_size") or 0, meta.get("content_size") or 0)


def _har_text(s, packet_map: dict) -> tuple[bytes, bytes]:
    """패킷과 같은 규칙으로 보도록 요청과 답의 첫 줄 모양을 만든다."""
    meta = s.meta or {}
    pkts = packet_map.get(s.session_id)
    # 기다릴 시간은 ? 뒤에 적힌다. meta 의 주소에는 그 값이 없으므로 요청의 첫 줄에서 읽는다
    line = payload(pkts[0]).split(b"\r\n", 1)[0] if pkts else f"{meta.get('method') or 'GET'} {url_path(str(meta.get('url') or ''))} -".encode("utf-8", "replace")
    return ((line.rpartition(b" ")[0] + b" HTTP/1.1")[:512] if len(line) < 1024 else line[:512],
            f"HTTP/1.1 {meta.get('status_code')} \r\ncontent-type: {meta.get('mime') or ''}".encode("utf-8", "replace")[:256])


def _analyze_har(s, baselines: dict, waits: dict, packet_map: dict) -> FlowResult:
    """HAR 은 브라우저가 적은 기록이라 패킷이 없다. HTTP 상태와 단계별 시간만 본다."""
    meta = s.meta or {}
    # 클라이언트 주소는 기록에 없고, 이름으로 접속한 서버의 dst_ip 는 파서가 채운 자리 값이다. 기록에 적힌 주소가 있으면 그것을 쓴다
    t = Target("", 0, plain_ip(meta.get("server_ip")) or ("" if s.confidence == "low" else plain_ip(s.dst_ip)), s.dst_port, "TCP")
    r = FlowResult(target=t, judged=True)
    host = wording.captured(meta.get("hostname") or t.server) if meta.get("hostname") or t.server else say("har.unknown_host")
    try:
        code = int(meta.get("status_code") or 0)
    except (TypeError, ValueError):
        code = 0

    def add(kind, conf, side, why, ev, **info):
        r.observations.append(Obs(kind, t, s.session_id, conf, side, "response", why, ev,
                                  info={"har": True, "host": host, **info}, ts=s.start_ts))

    if code == 0:
        r.judged = False
        add("har_no_status", "inconclusive", "unknown",
            [say("why.har_no_status", host=host)],
            [(0, say("ev.har_no_status"))])
    elif 500 <= code < 600:
        add("http_error", "confirmed", "server", [say("why.har_error", host=host, code=str(code))],
            [(0, say("ev.request")), (1, say("ev.http", code=str(code)))], code=str(code))
    else:
        r.connected = True
        wait = _har_ms(s, "wait")
        if wait is not None and wait >= 1000:
            base = _har_base(s, baselines)
            seconds, ev = wait / 1000, [(0, say("ev.request")), (1, say("ev.reply"))]
            text = say("why.har_wait", host=host, seconds=seconds)
            request, reply = _har_text(s, packet_map)
            same = waits[(meta.get("hostname"), http_path(request))]
            _, held, _ = same.judge()
            shape = Waits.kind(seconds - (base or 0) / 1000, request, reply, _har_size(s))
            mine = same.asked.get(http_path(request))
            if shape == "held" or shape in ("reached", "named", "limited", "big") and mine and mine.proven:
                held = HELD_SHAPE
            elif same.worst is None:
                held = None
            hint = shape != "plain"
            if base is None and not held:
                add("slow_response", "inconclusive", "unknown", [text, say("why.har_alone")],
                    ev, seconds=seconds)
            elif held:
                add("slow_response", "inconclusive", "unknown", [text, say(held[0], **held[1])], ev, seconds=seconds, held=True)
            elif wait - base >= 1000:
                add("slow_response", "likely", "server",
                    [text, say("why.har_fastest", ms=base)] + ([HINT] if hint else []), ev, hint=hint, seconds=seconds, fastest=base)
    return r


class _Tries:
    """답을 받지 못한 접속의 관찰. 접속마다의 시각은 FlowResult.silent 에 있으므로, 문장과 증거로 쓸 몇 개만 남긴다."""

    def __init__(self):
        self.kept: dict[str, list[Obs]] = {}            # 세션 -> 관찰들
        self.example: Obs | None = None
        self.key_of: dict[str, tuple] = {}              # 세션 -> (물은 쪽, 서버, 포트)
        self.seen: Counter = Counter()

    def add(self, obs: list[Obs]) -> None:
        if not obs:
            return
        t, sid = obs[0].target, obs[0].session_id
        self.key_of[sid] = t.client, t.server, t.dport
        self.example = self.example or replace(obs[0], info={})
        # 한 결론이 될 수 있는 범위마다 증거로 쓸 만큼만. 나머지는 말해야 할 때 다시 만든다 (_stand_in)
        shapes = {(where, o.confidence, bool(o.info.get("edge"))) for o in obs for where in (
            (t.client, t.server, t.dport), (t.client, t.server), (t.server, t.dport))}
        if len(self.kept) < MAX_GROUPS and all(self.seen[x] < MAX_EVIDENCE * 8 for x in shapes) and \
                any(self.seen[x] < MAX_EVIDENCE for x in shapes if len(x[0]) == 3):
            self.kept[sid] = obs
        self.seen.update(shapes)


def _sort_tries(asked: list[tuple], starts: list[float], total: int, capture_end: float, reached: bool) -> tuple[dict, int, int, bool]:
    """한 PC 가 한 서버와 포트에 한 접속 중 답이 없던 것을 나눈다. (세션 -> 어떻게 말할지 -> 접속들, 답이 없던 수, 모두, 잦은가)

    같은 서버와 포트에 3초 안에 다시 접속해 성공했고 그런 일이 드물면 참고다. 다시 연결되지 않았으면 한 번이라도 문제다.
    """
    asked.sort()
    n = int(sum(count for _, _, how, count, _ in asked if how == SILENT))
    of = max(total, n)              # 양쪽이 번갈아 접속한 세션은 한쪽 이름으로만 세어 있다
    often = is_lossy(n, of) or n >= 2 and n / of > 0.05
    found: dict[str, dict[str, list]] = {}
    for run, seconds, back in _silent_runs(asked, sorted(starts), capture_end):
        tried = int(sum(x[3] for x in run))
        begun = tried >= 3 and run[-1][0] - run[0][0] >= 1      # 막 시작된 장애일 수 있다
        # 연결된 적이 없는 서버에 다시 보내기까지 했으면, 증상을 확인하고 바로 멈춘 캡처일 수 있다
        short = not reached and any(x[1] > x[0] for x in run)
        for first, last, how, count, sid in run:
            if back is None and seconds < WAIT_S:
                what = "begun" if begun else "short" if short else "edge"
            elif how == AT_END and (first == run[-1][0] or run[0][2] == AT_END):
                what = "edge"           # 이미 끊긴 뒤라면 마지막 하나만 끝에 걸린 것이다
            elif back and how == TWICE:     # 연결된 접속 바로 앞의 것은 같은 요청이 두 번 잡힌 것이다
                continue
            else:
                what = "note" if back and not often else "failed"
            found.setdefault(sid, {}).setdefault(what, []).append((first, last, tried, seconds, int(count), back))
    return found, n, of, often


def _silent_tries(flows, waiting: _Tries, packet_map, capture_end: float, gather: Gather, spread: "_Spread") -> list[Obs]:
    """답을 받지 못한 접속을 말한다. 포트를 다시 썼는지는 상관없다. 결론마다 증거로 쓸 만큼만 관찰로 만들고 나머지는 센다."""
    if not waiting.key_of:
        return []
    starts, total, tries, reached = defaultdict(list), Counter(), defaultdict(list), set()
    for sid, r in flows.items():
        if r.target is None:
            continue
        key = r.target.client, r.target.server, r.target.dport
        starts[key] += r.starts
        total[key] += r.connections
        if r.connected:
            reached.add(key[1:])
        if sid in waiting.key_of:
            tries[waiting.key_of[sid]] += [(*x, sid) for x in r.silent]

    def sort(key):
        return _sort_tries(tries[key], starts.get(key, []), total[key], capture_end, key[1:] in reached)

    # 여러 포트나 서버로 흩어진 실패는 하나로 묶이므로, 관찰을 만들기 전에 얼마나 흩어졌는지부터 센다
    for key in tries:
        if any("failed" in x for x in sort(key)[0].values()):
            spread.add(*key)
    out: list[Obs] = []
    told: dict[tuple, list[Obs]] = {}
    rests: dict[tuple, Rest] = {}
    for key in tries:
        client, server, port = key
        found, n, of, often = sort(key)
        fold = spread.fold("tcp_no_response", client, server)
        for sid, groups in sorted(found.items(), key=lambda x: x[0] not in waiting.kept):       # 남긴 관찰이 있는 세션부터
            r = flows[sid]
            r.judged |= "failed" in groups
            for what, group in groups.items():
                where = (fold[0], client, server if fold[0] == "many_ports" else "") if fold and what != "note" else (server, port)
                unsure = what in ("edge", "begun", "short")
                place = where, what, any(x[1] > x[0] for x in group)
                obs = told.get(place, [])
                if len({o.session_id for o in obs}) >= MAX_EVIDENCE or place not in told and not gather.room(("tcp_no_response", where, what), "note" if what == "note" else unsure):
                    rest = rests.setdefault(place, Rest()) if obs else gather.dropped
                    rest.count(sid, r.target, sum(x[4] for x in group), (group[0][0], max(x[1] for x in group)), [x[:2] for x in group])
                    continue
                kept = waiting.kept.get(sid) or [_stand_in(waiting.example, sid, r, key, group[0], packet_map, capture_end)]
                new = _silent_obs(kept, group, what)
                for o in new:
                    if what == "note" or what == "failed" and often:
                        o.why.append(say("why.syn_silent_rate", total=of, n=n))
                    if r.late_reply_n and "gave_up" in o.info and what in ("note", "failed"):
                        o.why.append(say("why.syn_late_reply", n=r.late_reply_n))
                told.setdefault(place, []).extend(new)
                out += new
    for place, rest in rests.items():
        told[place][0].info["rest"] = rest
    return out


def _stand_in(like: Obs, sid: str, r: FlowResult, key: tuple, one: tuple, packet_map, capture_end: float) -> Obs:
    """관찰을 남기지 않은 접속을 말해야 할 때 다시 만든다."""
    first, last = one[:2]
    pkts = packet_map[sid]
    syns = [i for i, p in enumerate(pkts) if first <= p.ts <= last and has(p, "SYN") and not has(p, "ACK")]
    if last > first:
        why = [say("why.syn_resent", n=max(2, len(syns))), say("why.syn_resent_sure")]
    else:
        why = [say("why.syn_waited", seconds=capture_end - last)]
    ev = [(i, say("ev.syn_no_reply" if n else "ev.syn")) for n, i in enumerate(syns[:5])] or [(len(pkts) - 1, say("ev.last_stored"))]
    return replace(like, target=Target(key[0], r.target.sport, key[1], key[2], "TCP"), session_id=sid, ts=first, why=why, evidence=ev,
                   confidence="confirmed" if last > first else "likely", info={"conn": (first, last), "span": (first, last), "until": last, "edge": first == last and capture_end - last < WAIT_S})


def _silent_runs(asked: list[tuple], starts: list[float], capture_end: float):
    """사이에 연결된 접속이 없는 것끼리 묶는다. (묶음, 첫 요청부터 연결되기까지 걸린 시간, 곧 연결되었는가). 캡처 끝까지 연결되지 않았으면 마지막은 None"""
    runs: dict[tuple, list] = defaultdict(list)
    for x in asked:
        k = bisect_left(starts, x[1])
        # 다른 접속이 되는 동안에도 계속 다시 보내던 것은 따로 본다
        runs[(k, x[0] if k and starts[k - 1] > x[0] else None)].append(x)
    for (k, _), run in runs.items():
        seconds = (starts[k] if k < len(starts) else capture_end) - run[0][0]
        yield run, seconds, seconds <= WAIT_S if k < len(starts) else None


def _silent_obs(kept: list[Obs], group: list[tuple], what: str) -> list[Obs]:
    """group 의 접속들을 말하는 관찰. 남겨 두지 않은 접속은 마지막 관찰에 수로 더한다."""
    by_first = {x[0]: x for x in group}
    obs = [o for o in kept if o.ts in by_first]
    if not obs:                     # 같은 모양의 다른 접속만 남아 있다
        first, last = group[0][:2]
        like = kept[-1]
        obs = [replace(like, ts=first, why=list(like.why), info={**like.info, "conn": (first, last), "span": (first, last), "until": last})]
    for o in obs:
        o.info.pop("more", None)
        cut_off = o.info.get("edge")
        o.info["note"], o.info["edge"] = what == "note", what == "edge"
        _, last, n, seconds, _, back = by_first[o.ts]
        if what in ("edge", "begun", "short"):
            o.confidence, o.info["stopped_early"] = "inconclusive", what != "edge"
            o.why = [say("why.syn_edge") if what == "edge" else say("why.syn_silent_end", n=n) if what == "begun" else
                     say("why.syn_short", n=max(2, len(o.evidence)), seconds=seconds)]
        elif back is not None and (what == "note" or o.confidence != "confirmed" and n == 1):
            # 그 요청을 캡처의 끝까지 기다린 것이 아니다. 다시 연결될 때까지의 시간을 말한다
            o.confidence = o.confidence if o.confidence == "confirmed" else "likely"
            o.why = [say("why.syn_reconnected", seconds=seconds)]
        elif "gave_up" in o.info or cut_off:
            o.confidence = "likely"
            if cut_off or n >= 2 and seconds >= WAIT_S:
                o.why[0] = say("why.syn_silent_run", n=n, seconds=seconds)
    total = sum(x[4] for x in group)
    if total > len(obs):
        obs[-1].info.update(more=total - len(obs), more_until=group[-1][1], spans=[x[:2] for x in group])
    return obs


def _loss(flows, gather: Gather) -> Counter:
    """재전송을 같은 두 주소끼리 합쳐, 우연한 한두 번이 아닐 때만 결론으로 만든다. (서버, 포트)별로 손실이 있던 연결 수를 돌려준다.

    사라진 SYN 의 비율은 접속을 시도한 수로, 데이터의 비율은 데이터 패킷 수로 따로 센다.
    """
    explained = set().union(*(gather.sessions.get(k, ()) for k in (
        "large_packet_stall", "data_not_acked", "missing_data", "zero_window", "loss_stall", "peer_silent")))
    slow_connects = set(gather.sessions.get("slow_connect", ()))
    pairs: dict[tuple, list] = defaultdict(list)
    for sid, r in flows.items():
        if r.target and r.connected_n:
            pairs[(r.target.client, r.target.server)].append((sid, r))
    hurt = Counter()
    late: list[tuple] = []              # SYN 을 다시 보내고서 연결된 세션들
    often = {(r.target.server, r.target.dport) for sid, r in flows.items() if sid in slow_connects}         # 연결이 늦다고 말할 (서버, 포트)
    for items in pairs.values():
        connected = sum(r.connected_n for _, r in items)
        tries = [(sid, r) for sid, r in items if r.syn_n]
        syn = sum(r.syn_n for _, r in tries)
        items = [(sid, r) for sid, r in items if r.data_packets and sid not in explained]
        tail = sum(r.tail_resent for _, r in items)
        in_data = sum(r.syn_n for _, r in items)
        resent = sum(len(r.retransmits) for _, r in items) + tail
        total = sum(r.data_packets for _, r in items)

        if not is_lossy(resent - in_data, total - in_data):
            # 데이터 손실이 아니라 연결이 늦어진 것으로 말한다
            late += tries
            if is_lossy(syn, connected + syn) or is_lossy(resent, total):
                often |= {(r.target.server, r.target.dport) for _, r in tries if r.late_n}
            continue
        syn_text = [say("why.syn_lost", n=syn, connections=sum(r.late_n for _, r in tries), seconds=max(r.connect_delay for _, r in tries))] if syn else []
        for sid, r in items:
            if r.retransmits or r.tail_resent:
                hurt[(r.target.server, r.target.dport)] += r.resent_fine
                stored = [(i, say("ev.resent")) for i in sorted(r.retransmits)[:3]]
                gather.add(Obs(
                    "packet_loss", r.target, sid, "likely", "network", None,
                    [say("why.loss", total=total, n=resent, rate=resent / total)]
                    + syn_text
                    + ([say("why.loss_tail", n=tail)] if tail else []),
                    stored or [(r.last_index, say("ev.last_stored_loss"))],
                    {"tcp": "ok"}, {"count": resent, "rate": resent / total, "more": max(r.resent_n, 1) - 1}, 0.0))
    # 한 서버와 포트의 연결이 늦다고 말할 때는, 드물게 겪은 PC 도 함께 센다. PC 마다 따로 세면 겪은 PC 가 빠진다
    by_port: dict[tuple, list] = defaultdict(lambda: [0, 0, 0.0])           # [사라진 SYN, 늦은 연결, 가장 긴 시간]
    late = [(sid, r, (r.target.server, r.target.dport)) for sid, r in late if (r.target.server, r.target.dport) in often]
    for _, r, where in late:
        x = by_port[where]
        x[0], x[1], x[2] = x[0] + r.syn_n, x[1] + r.late_n, max(x[2], r.connect_delay)
    for sid, r, where in late:
        n = r.late_fine if sid in slow_connects else r.late_n
        if n:
            hurt[where] += r.late_fine
            lost, connections, longest = by_port[where]
            gather.add(Obs(
                "slow_connect", r.target, sid, "likely", "unknown", "tcp", [say("why.syn_lost", n=lost, connections=connections, seconds=longest)],
                [(i, say("ev.syn_again")) for i in r.syn_lost[:4]],
                {"tcp": "ok"}, {"seconds": r.connect_delay, "lost": r.syn_n, "more": n - 1}, 0.0))
    return hurt


# ── 묶기 ─────────────────────────────────────────────────────────────────────

class _Spread:
    """실패한 접속이 얼마나 많은 포트와 서버로 흩어졌는가."""

    def __init__(self, ok_clients: set[str]):
        self.ok_clients = ok_clients
        self.ports: dict[tuple, set] = defaultdict(set)         # (물은 쪽, 서버) -> 포트들
        self.servers: dict[str, set] = defaultdict(set)         # 물은 쪽 -> 답이 없던 서버들
        self.dports: dict[str, set] = defaultdict(set)          # 물은 쪽 -> 답이 없던 포트들

    def add(self, client: str, server: str, port: int, refused: bool = False) -> None:
        self.ports[(client, server)].add(port)
        if not refused:
            self.servers[client].add(server)
            self.dports[client].add(port)

    def fold(self, kind: str, client: str, server: str) -> tuple[str, int] | None:
        """하나로 묶을 종류와 수. 이미 묶을 만큼 실패한 상대라면 캡처 끝에 걸린 요청도 같은 묶음이다."""
        ports = len(self.ports.get((client, server), ()))
        if ports >= _FOLD_PORTS:
            return "many_ports", ports
        servers = len(self.servers.get(client, ()))
        if kind != "tcp_no_response" or servers < _FOLD_HOSTS:
            return None
        if client not in self.ok_clients and len(self.dports[client]) <= 3:
            return "client_wide", servers
        return ("many_hosts", servers) if servers >= _FOLD_PORTS else None


def _fold(observations: list[Obs], spread: _Spread) -> None:
    """실패가 많은 포트·서버로 흩어지면 하나로 묶는다. 스캔 한 번이 결론 수백 개가 되지 않게."""
    for o in observations:
        if o.kind not in ATTEMPTS or o.info.get("note") or o.info.get("crowd"):
            continue
        fold = spread.fold(o.kind, o.target.client, o.target.server)
        if fold:
            o.kind, o.info["count"] = fold
            o.side = "unknown"
            o.confidence = "likely" if o.kind == "client_wide" else "inconclusive"


def _group_key(o: Obs) -> tuple:
    t = o.target
    if o.kind == "many_ports":
        return o.kind, t.client, t.server
    if o.kind in ("client_wide", "many_hosts"):
        return o.kind, t.client
    if o.kind == "packet_loss":
        return o.kind, t.client, t.server
    if o.kind == "dns_no_response":
        return o.kind, t.server, o.confidence == "inconclusive"
    if o.kind in ("dns_servfail", "dns_refused"):       # 서버의 오류다. 이름마다 나누지 않는다
        return o.kind, t.server, o.confidence
    if o.kind == "dns_nxdomain":
        return o.kind, t.server, None if o.info.get("many") else o.info["name"], o.confidence
    if o.kind == "one_way":
        return (o.kind,)
    extra = "*" if o.info.get("many") else o.info.get("alert") or o.info.get("code") or (o.info.get("icmp") or {}).get("kind") or ""
    return o.kind, t.server, o.info.get("host"), t.dport, t.proto, extra, o.side, o.confidence == "inconclusive"


def _is_partly_read(s, pkts: list) -> bool:
    """DNS 세션에서 보지 못한 질의가 있는가."""
    long = pkts[-1].flow_tail
    return s.packet_count > len(pkts) and not (isinstance(long, LongDns) and not long.unseen)


def _group(observations: list[Obs]) -> list[dict]:
    """결론이 될 묶음들. 순서를 정하고 찾는 데 쓸 값만 담는다. 문장과 증거는 낼 것만 _finding 이 만든다."""
    groups: dict[tuple, list[Obs]] = defaultdict(list)
    many = {_many_of(o) for o in observations if o.info.get("many")}
    for o in observations:
        if many and _many_of(o) in many:
            o.info["many"] = True
        groups[(*_group_key(o), bool(o.info.get("note")))].append(o)
    # ICMP 로 원인이 밝혀진 DNS 무응답을 두 번 말하지 않는다
    icmp_dns = {o.target.server for o in observations if o.kind == "udp_icmp" and o.target.dport == 53}
    out = []
    for obs in groups.values():
        obs.sort(key=order)
        rep = obs[0]
        if rep.kind == "dns_no_response" and rep.target.server in icmp_dns:
            continue
        rests = [o.info["rest"] for o in obs if "rest" in o.info]
        # 포트를 다시 쓴 세션은 연결마다, DNS 는 조회마다 센다
        affected = len({(o.session_id, o.info.get("conn")) for o in obs}) + sum(o.info.get("more", 0) for o in obs) + sum(x.n for x in rests)
        note = bool(rep.info.get("note"))
        out.append({
            "kind": rep.kind, "category": "info" if note else "failure", "confidence": rep.confidence, "_of": (rep, obs, rests, affected),
            "_sessions": {o.session_id for o in obs}.union(*(x.sessions for x in rests)),
            "_names": {o.info["name"] for o in obs if o.info.get("name")}.union(*(x.names for x in rests)),
            # 확실한 것 먼저, 그 안에서는 못 쓰는 문제 > 느린 문제, 그다음 영향 세션 수
            "_order": (note, rep.confidence == "inconclusive", wording.SEVERITY[rep.kind], -affected, CONF_RANK[rep.confidence], rep.ts)})
    return out


def _many_of(o: Obs) -> tuple:
    """종류가 너무 많으면 하나로 묶을 범위: 같은 서버와 포트의 오류 번호, 같은 서버가 없다고 한 이름."""
    return o.kind, o.target.server, o.target.dport, o.info.get("host"), o.confidence if o.kind == "dns_nxdomain" else ""


def _addresses(values) -> list[str]:
    return sorted({v for v in map(plain_ip, values) if v}, key=lambda v: (":" in v, ipaddress.ip_address(v)))


def _finding(rep: Obs, obs: list[Obs], rests: list[Rest], affected: int, ok_counts: dict, resolved: dict, clock: _Clock, flows: dict) -> dict:
    t = rep.target
    note = bool(rep.info.get("note"))
    clients = {o.target.client for o in obs}.union(*(x.clients for x in rests))
    raw_names = dict.fromkeys(n for o in obs if (n := o.info.get("name")))
    for x in rests:
        raw_names.update(dict.fromkeys(sorted(x.names)))
    names = list(dict.fromkeys(map(wording.clean, raw_names)))
    codes = list(dict.fromkeys(c for o in obs if (c := o.info.get("alert") or o.info.get("code"))))
    codes += sorted(set().union(*(x.codes for x in rests)) - set(codes))
    text = wording.describe(rep, codes=codes, clients=len(clients), names=names, total=len(raw_names))

    why = list(rep.why)
    if affected > 1 and rep.kind != "packet_loss":
        why.append(say("why.same_shape", n=affected))
    folded = rep.kind in ("many_ports", "client_wide", "many_hosts")
    ok = None if folded else ok_counts.get((t.server, t.dport), 0)
    if rep.stage == "tcp" and ok:
        why.append(say("why.on_time" if rep.kind == "slow_connect" else "why.sometimes_ok", n=ok))
    if rep.kind == "dns_no_response" and rep.info.get("ok_elsewhere"):
        late = rep.info.get("seconds")
        why.append(say("why.dns_elsewhere_late", seconds=late) if late else say("why.dns_elsewhere"))

    evidence = [{"session_id": rep.session_id, "packet_index": i, "note": n} for i, n in rep.evidence]
    if rep.info.get("icmp"):
        ev = rep.info["icmp"]
        evidence.append({"session_id": ev["session_id"], "packet_index": ev["idx"],
                         "note": say("ev.icmp", reason=wording.icmp_reason(ev["kind"]))})
    seen = {rep.session_id}
    for o in obs[1:]:                       # 남는 자리는 다른 세션의 첫 증거로 채운다
        if len(evidence) >= MAX_EVIDENCE:
            break
        if o.session_id not in seen and o.evidence:
            seen.add(o.session_id)
            evidence.append({"session_id": o.session_id, "packet_index": o.evidence[0][0],
                             "note": say("ev.other_session", note=o.evidence[0][1])})

    stages = {name: "not_seen" for name in STAGES}
    if (t.client, t.server) in resolved:
        stages["dns"] = "ok"
    stages.update(rep.stages)
    if rep.stage:
        stages[rep.stage] = "failed"
    ms = _stage_times(rep, stages, resolved, clock, flows)
    resent = ms.pop("resent", 0)
    first, last = clock.seen(obs, rests)
    same_port = len({o.target.sport for o in obs}.union(*(x.sports for x in rests))) == 1
    return {
        "kind": rep.kind,
        "category": "info" if note else "failure",
        "title": text["title"],
        "failed_stage": rep.stage,
        "side": rep.side,
        "confidence": rep.confidence,
        "why": why,
        "endpoints": {"src": plain_ip(t.client), "sport": t.sport if same_port else 0,
                      "dst": plain_ip(t.server), "dport": 0 if folded else t.dport,
                      "proto": t.proto},
        "stages": [{"name": n, "result": stages[n], "ms": ms.get(n), "unused": n in ms and ms[n] is None, "resent": resent if n == "tcp" else 0} for n in STAGES],
        "evidence": evidence[:MAX_EVIDENCE],
        "cannot_tell": text["cannot_tell"],
        "next_steps": text["next_steps"],
        "affected_sessions": affected,
        "ok_count": ok,
        "names": names[:_MAX_NAMES],
        "names_total": len(raw_names),
        "clients": _addresses(clients),
        "servers": _addresses(o.target.server for o in obs),
        "first_seen": first,
        "last_seen": last,
        "spans": clock.spans(obs, rests) if first is not None else [],
    }


def _stage_times(rep: Obs, stages: dict, resolved: dict, clock: _Clock, flows: dict) -> dict:
    """단계 -> 대표 세션에서 잰 밀리초. None 은 그 단계를 쓰지 않은 것. 잴 수 없으면 넣지 않는다."""
    out, t, r = {}, rep.target, flows.get(rep.session_id)
    if rep.stage and rep.info.get("seconds") and rep.kind in ("slow_response", "slow_connect", "dns_slow"):
        out[rep.stage] = round(rep.info["seconds"] * 1000, 3)
    if stages["dns"] == "ok" and resolved.get((t.client, t.server)) is not None:
        out["dns"] = resolved[(t.client, t.server)]
    if t.proto == "UDP":
        out.update((name, None) for name in ("tcp", "tls") if stages[name] == "not_seen")
    s = clock.sessions.get(rep.session_id)
    if s is None or s.protocol != "TCP" or rep.info.get("har") or r is None or r.connections > 1 or not clock.packet_map.get(rep.session_id):
        return out                  # 포트를 다시 쓴 세션이면 어느 연결의 시간인지 알 수 없다
    found = measure(s, clock.packet_map[rep.session_id])
    if stages["tcp"] == "ok" and found["tcp"][1] is not None:
        out.setdefault("tcp", found["tcp"][1])
        out["resent"] = found["tcp"][2]
    if stages["tls"] == "not_seen" and found["tls"][0] == "unused":
        out["tls"] = None
    return out


# ── 보안 신호 ────────────────────────────────────────────────────────────────

def _security(sessions, packet_map, findings) -> list[dict]:
    """공격 탐지기를 모든 세션에 돌린다. 정상 업무와 구분할 근거가 없어 항상 '판단 불가'로 낸다."""
    out = []
    folded = {plain_ip(f["_of"][0].target.client) for f in findings if f["kind"] == "many_ports"}
    for cls in _SECURITY_DETECTORS:
        try:
            res = cls().detect(sessions)
        except Exception as exc:  # 탐지기 하나의 오류가 진단을 막지 않는다
            logger.warning("진단 중 탐지기 오류: %s %s", cls.__name__, exc)
            continue
        if res is None or (res.attack_type == "PortScan" and res.src_ip in folded):
            continue
        related = [s for s in sessions if s.src_ip == res.src_ip] if res.src_ip else []
        first = related[0] if related else None
        src = plain_ip(res.src_ip)
        text = wording.security(res.attack_type, src)
        out.append({
            "kind": "security_" + res.attack_type.lower(),
            "category": "security",
            "title": text["title"],
            "failed_stage": None, "side": "unknown", "confidence": "inconclusive",
            "why": [say("why.security", rule=res.attack_type, detail=wording.captured(res.description))],
            "endpoints": {"src": src, "sport": 0, "dst": "", "dport": 0,
                          "proto": first.protocol if first else ""},
            "stages": [{"name": n, "result": "unknown", "ms": None, "unused": False, "resent": 0} for n in STAGES],
            "evidence": [{"session_id": s.session_id, "packet_index": 0, "note": say("ev.security")}
                         for s in related if packet_map.get(s.session_id)][:3],
            "cannot_tell": text["cannot_tell"], "next_steps": text["next_steps"],
            "affected_sessions": len(related),
            "names": [], "names_total": 0,
            "clients": [src] if src else [], "servers": [],
            "first_seen": _real_time(min((s.start_ts for s in related), default=0.0)),
            "last_seen": _real_time(max((s.end_ts for s in related), default=0.0)),
            "spans": [], "compare": None,
            "_sessions": {s.session_id for s in related}, "_names": set(),
        })
    return out


# ── 캡처 한계 ────────────────────────────────────────────────────────────────

def _limits(flows, stats, no_packets, udp_silent, judged, unjudged, capture, dns, dns_cut, dns_memory) -> list[Msg]:
    rs = list(flows.values())
    out: list[Msg] = []

    def count(pred):
        return sum(1 for r in rs if pred(r))

    if stats.get("cut") is not None:
        out.append(say("limit.cut"))
    if n := stats.get("damaged"):
        out.append(say("limit.damaged", n=n))
    if stats.get("fallback"):
        out.append(say("limit.fallback"))
    if n := stats.get("skipped_entries"):
        out.append(say("limit.skipped_entries", n=n))
    if capture.source_type == "har":
        return out + [say("limit.har")]
    # DNS 의 뒷부분은 따로 모으므로, 보지 못했다면 한도에 걸린 것이다. TCP 로 물은 것만 앞부분만 저장된다
    if n := count(lambda r: r.unseen) + dns_memory:
        out.append(say("limit.memory", n=n))
    if n := dns_cut - dns_memory:
        out.append(say("limit.dns_truncated", n=n))
    if dns.ips_cut:
        out.append(say("limit.dns_addresses"))
    if dns.broken:
        out.append(say("limit.dns_unread", n=dns.broken))
    if dns.other:
        out.append(say("limit.not_dns", n=len(dns.other)))
    if no_packets:
        out.append(say("limit.no_packets", n=no_packets))
    if n := count(lambda r: r.error):
        out.append(say("limit.error", n=n))
    if n := count(lambda r: r.mid_capture):
        out.append(say("limit.mid_capture", n=n))
    if n := count(lambda r: r.one_way):
        out.append(say("limit.one_way", n=n))
    if n := count(lambda r: r.truncated):
        out.append(say("limit.truncated", n=n))
    if n := count(lambda r: r.unclear and not r.unseen):
        out.append(say("limit.unclear", n=n))
    if n := count(lambda r: r.capture_loss):
        out.append(say("limit.capture_loss", n=n))
    if n := sum(r.duplicates for r in rs):
        out.append(say("limit.duplicates", n=n))
    if n := stats.get("truncated_packets"):
        out.append(say("limit.snaplen", n=n))
    if n := stats.get("dropped_flow_packets"):
        out.append(say("limit.dropped", n=n))
    if udp_silent:
        out.append(say("limit.udp_silent", n=udp_silent))
    if judged and unjudged > judged:
        out.append(say("limit.mostly_unjudged", total=judged + unjudged, n=unjudged))
    return out
