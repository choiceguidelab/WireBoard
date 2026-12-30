"""캡처 전체를 읽어 "진단 결과 약속" 형태의 결론 목록을 만든다.

/api/analyze 의 자동 대상 IP 와 무관하게 모든 세션을 본다. 형태의 뜻은 docs/diagnosis-api.md.
"""
from __future__ import annotations

import ipaddress
import logging
from collections import defaultdict
from urllib.parse import urlsplit

from services.analytics.network_health import _is_one_way_by_design
from services.attack_detector.beacon_detector import BeaconDetector
from services.attack_detector.bruteforce_detector import BruteForceDetector
from services.attack_detector.ddos_detector import DDoSDetector
from services.attack_detector.dos_detector import DoSDetector
from services.attack_detector.exfiltration_detector import ExfiltrationDetector
from services.attack_detector.portscan_detector import PortScanDetector
from services.diagnosis import wording
from services.diagnosis.dns_rules import analyze_dns
from services.diagnosis.model import (
    MAX_EVIDENCE, STAGES, WAIT_S, FlowResult, Obs, Target, drop_duplicates, is_lossy, payload,
)
from services.diagnosis.tcp_rules import HINT, MAYBE_HELD, analyze_tcp
from services.parser.har_parser import plain_ip
from services.parser.reply_time import HELD_SHAPE, Waits, http_path, proven_paths

logger = logging.getLogger(__name__)

MAX_FINDINGS = 50
_FOLD_PORTS = 20        # 한 서버의 이만큼 많은 포트에서 실패하면 하나로 묶는다 (PortScanDetector 기준과 같음)
_FOLD_HOSTS = 5         # 한 클라이언트가 이만큼 많은 서버에서 답을 못 받으면 공통 원인으로 묶는다
_UDP_REQUEST_PORTS = {123, 161, 500, 1812, 1813}   # 답이 와야 정상인 UDP 서비스
_CONF_RANK = {"confirmed": 0, "likely": 1, "inconclusive": 2}

# CommFailureDetector 는 뺀다. 같은 연결 실패를 이 엔진이 증거와 함께 더 정확히 말한다.
_SECURITY_DETECTORS = (PortScanDetector, BeaconDetector, BruteForceDetector,
                       DDoSDetector, DoSDetector, ExfiltrationDetector)


def diagnose(capture) -> dict:
    sessions = capture.sessions
    packet_map = capture.packet_map or {}
    stats = getattr(capture, "capture_stats", None) or {}
    with_packets = [s for s in sessions if packet_map.get(s.session_id)]
    capture_end = max((packet_map[s.session_id][-1].ts for s in with_packets), default=0.0)
    capture_end = max([capture_end] + [s.end_ts for s in with_packets])

    flows: dict[str, FlowResult] = {}
    observations: list[Obs] = []
    resolved: set = set()
    udp_silent = ping_ok = 0

    if capture.source_type == "har":
        baselines = _har_baselines(sessions)
        har_waits = _har_waits(sessions, baselines)
        for s in sessions:
            flows[s.session_id] = r = _analyze_har(s, baselines, har_waits)
            observations += r.observations
    else:
        ttls = _server_ttls(with_packets, packet_map)
        icmp = _icmp_errors(with_packets, packet_map)
        dns_obs, resolved, dns_ok, dns_unknown = analyze_dns(with_packets, packet_map, capture_end)
        observations += dns_obs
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
                observations += r.observations
        ping_obs, ping_ok = _ping(with_packets, packet_map)
        observations += ping_obs
        observations += _loss(flows, observations)
        _join_waits(observations)

    ok_targets: dict[tuple, int] = defaultdict(int)
    ok_clients: set[str] = set()
    for r in flows.values():
        if r.connected and r.target:
            ok_targets[(r.target.server, r.target.dport)] += 1
            ok_clients.add(r.target.client)

    observations = _fold(observations, ok_clients)
    # 캡처가 끝나는 순간에 걸린 요청은 어느 캡처에나 있다. 달리 볼 것이 없을 때만 결론으로 말한다.
    edge = 0
    if any(r.judged for r in flows.values()):
        kept = [o for o in observations if not (o.info.get("edge") and o.kind in ("tcp_no_response", "dns_no_response"))]
        edge = len(observations) - len(kept)
        observations = kept
    findings = _group(observations, ok_targets, resolved)
    findings.sort(key=lambda f: f.pop("_order"))
    security = [] if capture.source_type == "har" else _security(sessions, packet_map, findings)

    judged = sum(1 for r in flows.values() if r.judged)
    unjudged = sum(1 for r in flows.values() if not r.judged)
    no_packets = 0 if capture.source_type == "har" else len(sessions) - len(with_packets)
    unjudged += no_packets

    # 못 본 세션이나 구간이 있으면 '문제없음'이라고 할 수 없다
    unclear = any(r.unclear or r.error for r in flows.values()) or bool(stats.get("dropped_flow_packets"))
    if any(f["confidence"] != "inconclusive" for f in findings):
        status = "problem"
    elif findings or unclear or unjudged > judged or (judged == 0 and (not ping_ok or unjudged or udp_silent)):
        status = "inconclusive"
    else:
        status = "no_problem_found"

    limits = _limits(flows, stats, no_packets, udp_silent, judged, unjudged, capture)
    if judged == 0 and not ping_ok:
        limits.append("판단할 만큼 양쪽이 다 보이는 통신이 없습니다.")
    elif judged == 0:
        limits.append("핑만 답을 받은 것을 확인했습니다. 서비스 접속이 되는지는 이 캡처로 알 수 없습니다.")
    if edge:
        limits.append(f"요청 {edge}개는 보낸 직후 캡처가 끝나 답이 있었는지 알 수 없습니다.")
    findings += security
    if len(findings) > MAX_FINDINGS:
        limits.append(f"결론이 {len(findings)}개라 영향이 큰 {MAX_FINDINGS}개만 담았습니다.")
        findings = findings[:MAX_FINDINGS]
    return {
        "status": status,
        "capture_limits": limits,
        "coverage": {"sessions": len(sessions), "judged": judged, "not_judged": unjudged},
        "findings": findings,
    }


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
            o.why.append(f"{fwd['from']} 이(가) ICMP 로 전달 불가를 알렸습니다: {wording.ICMP_TEXT[fwd['kind']]}.")
            o.info["icmp"] = fwd
            r.judged = True
        elif o.kind == "large_packet_stall":
            ev = fwd if o.info.get("direction") == "c" else rev
            if ev and ev["kind"] == "too_big":
                o.confidence = "confirmed"
                o.why.append(f"{ev['from']} 이(가) 패킷이 너무 크다고 ICMP 로 알렸지만 보내는 쪽이 크기를 줄이지 않았습니다.")
                o.info["icmp"] = ev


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
            [f"{err['from']} 이(가) ICMP 로 전달 불가를 알렸습니다: {wording.ICMP_TEXT[err['kind']]}."],
            [(0, "답을 받지 못한 UDP 요청")], info={"icmp": err}, ts=s.start_ts))
        return r
    if s.session_id in dns_ok or s.session_id in dns_unknown:
        return r
    if t.dport in _UDP_REQUEST_PORTS and not _is_one_way_by_design(s):
        if len(pkts) >= 2 and capture_end - pkts[-1].ts >= WAIT_S or pkts[-1].ts - pkts[0].ts >= WAIT_S:
            r.judged = True
            r.observations.append(Obs(
                "udp_no_response", t, s.session_id, "likely", "unknown", "response",
                [f"답이 와야 하는 UDP {t.dport} 요청을 {len(pkts)}번 보냈지만 답이 없습니다."],
                [(i, "답이 없는 요청") for i in range(min(3, len(pkts)))], ts=s.start_ts))
        return r
    return None


def _ping(sessions, packet_map) -> tuple[list[Obs], int]:
    """(답이 빠진 핑, 모두 답을 받은 핑 세션 수). 요청과 답은 같은 내용(번호 포함)으로 짝짓는다."""
    out, answered = [], 0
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
            answered += s.packet_count <= len(packet_map[s.session_id])
        elif n >= 3:
            t = Target(s.src_ip, 0, s.dst_ip, 0, s.protocol)
            out.append(Obs("ping_no_reply", t, s.session_id, "inconclusive", "unknown", None,
                           [f"핑 {len(asks)}번 중 {n}번 답이 없습니다."],
                           [(i, "답이 없는 핑") for i in (missing or [asks[-1][0]])[:3]], ts=s.start_ts))
    return out, answered


def _join_waits(observations: list[Obs]) -> None:
    """요청마다 연결을 새로 맺는 롱 폴링: 다른 연결에서 확인한 근거로 이 연결의 늦은 답도 다시 본다."""
    slow = [o for o in observations if o.kind in ("slow_response", "no_reply") and "waits" in o.info]

    def where(o: Obs) -> tuple:
        return o.target.server, o.target.dport

    proven = proven_paths([(o.target.client, where(o), o.info["waits"]) for o in slow])
    for o in slow:
        if o.confidence != "likely" or (where(o), o.info.get("path")) not in proven:
            continue
        o.confidence, o.side = "inconclusive", "unknown"
        if o.kind == "slow_response":
            o.info["held"] = True
            o.why = [w for w in o.why if w != HINT] + [HELD_SHAPE]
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


def _har_waits(sessions, baselines: dict) -> dict[tuple, Waits]:
    """(호스트, 주소)별로 늦은 답을 시간순으로 모아, 되풀이해 기다리는 통신인지 본다."""
    out: dict[tuple, Waits] = defaultdict(Waits)
    for s in sorted(sessions, key=lambda x: x.start_ts):
        wait, base = _har_ms(s, "wait"), _har_base(s, baselines)
        if wait is not None and (s.meta or {}).get("status_code"):
            request, reply = _har_text(s)
            out[(s.meta.get("hostname"), http_path(request))].add(
                (wait - (base or 0)) / 1000, wait / 1000, s.start_ts, None, request, reply, _har_size(s))
    return out


def _har_base(s, baselines: dict) -> float | None:
    # 연결을 다시 쓴 요청에는 연결 시간이 없다. 같은 서버의 다른 요청과 비교한다
    return next((v for v, sid in baselines.get((s.meta or {}).get("hostname"), []) if sid != s.session_id), None)


def _har_size(s) -> int:
    meta = s.meta or {}
    return max(meta.get("resp_size") or 0, meta.get("content_size") or 0)


def _har_text(s) -> tuple[bytes, bytes]:
    """패킷과 같은 규칙으로 보도록 요청과 답의 첫 줄 모양을 만든다."""
    meta = s.meta or {}
    url = urlsplit(str(meta.get("url") or ""))
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    return (f"{meta.get('method') or 'GET'} {path} HTTP/1.1".encode("utf-8", "replace")[:512],
            f"HTTP/1.1 {meta.get('status_code')} \r\ncontent-type: {meta.get('mime') or ''}".encode("utf-8", "replace")[:256])


def _analyze_har(s, baselines: dict, waits: dict) -> FlowResult:
    """HAR 은 브라우저가 적은 기록이라 패킷이 없다. HTTP 상태와 단계별 시간만 본다."""
    meta = s.meta or {}
    # 클라이언트 주소는 기록에 없고, 이름으로 접속한 서버의 dst_ip 는 파서가 채운 자리 값이다. 기록에 적힌 주소가 있으면 그것을 쓴다
    t = Target("", 0, plain_ip(meta.get("server_ip")) or ("" if s.confidence == "low" else s.dst_ip), s.dst_port, "TCP")
    r = FlowResult(target=t, judged=True)
    host = wording.clean(meta.get("hostname") or t.server or "알 수 없는 서버")
    try:
        code = int(meta.get("status_code") or 0)
    except (TypeError, ValueError):
        code = 0

    def add(kind, conf, side, why, ev, **info):
        r.observations.append(Obs(kind, t, s.session_id, conf, side, "response", [why], ev,
                                  info={"har": True, "host": host, **info}, ts=s.start_ts))

    if code == 0:
        r.judged = False
        add("har_no_status", "inconclusive", "unknown",
            f"{host} 요청에 HTTP 상태가 기록되지 않았습니다. 접속 실패, 사용자 취소, 브라우저 차단이 모두 이렇게 남습니다.",
            [(0, "상태가 없는 요청")])
    elif 500 <= code < 600:
        add("http_error", "confirmed", "server", f"{host} 서버가 HTTP {code} 오류로 답했습니다.",
            [(0, "요청"), (1, f"HTTP {code} 응답")], code=str(code))
    else:
        r.connected = True
        wait = _har_ms(s, "wait")
        if wait is not None and wait >= 1000:
            base = _har_base(s, baselines)
            seconds, ev = wait / 1000, [(0, "요청"), (1, "첫 답")]
            text = f"{host} 이(가) 요청을 받고 첫 답까지 {seconds:.1f}초 걸렸습니다."
            request, reply = _har_text(s)
            same = waits[(meta.get("hostname"), http_path(request))]
            _, held, _ = same.judge()
            shape = Waits.kind(seconds - (base or 0) / 1000, request, reply, _har_size(s))
            mine = same.asked.get(http_path(request))
            if shape == "held" or shape in ("reached", "named", "limited", "big") and mine and mine.proven:
                held = HELD_SHAPE
            elif same.worst is None:
                held = ""
            hint = shape != "plain"
            if base is None and not held:
                add("slow_response", "inconclusive", "unknown", text + " 비교할 다른 요청이나 연결 시간이 없습니다.",
                    ev, seconds=seconds)
            elif held:
                add("slow_response", "inconclusive", "unknown", f"{text} {held}", ev, seconds=seconds, held=True)
            elif wait - base >= 1000:
                add("slow_response", "likely", "server",
                    text + f" 같은 서버로 가장 빨리 오간 것은 {base:.0f} ms 입니다." + (f" {HINT}" if hint else ""), ev, hint=hint, seconds=seconds, fastest=base)
    return r


def _loss(flows, observations) -> list[Obs]:
    """재전송을 같은 두 주소끼리 합쳐, 우연한 한두 번이 아닐 때만 결론으로 만든다."""
    explained = {o.session_id for o in observations
                 if o.kind in ("large_packet_stall", "data_not_acked", "missing_data", "zero_window", "loss_stall", "peer_silent")}
    slow_connects = {o.session_id for o in observations if o.kind == "slow_connect"}
    pairs: dict[tuple, list] = defaultdict(list)
    for sid, r in flows.items():
        if r.target and r.data_packets and sid not in explained:
            pairs[(r.target.client, r.target.server)].append((sid, r))
    out = []
    for items in pairs.values():
        tail = sum(r.tail_resent for _, r in items)
        resent = sum(len(r.retransmits) for _, r in items) + tail
        total = sum(r.data_packets for _, r in items)
        if not is_lossy(resent, total):
            continue
        syn = sum(r.syn_resent for _, r in items)
        late = [(sid, r) for sid, r in items if r.syn_resent]
        worst = max((r.connect_delay for _, r in late), default=0.0)
        syn_text = f"연결 요청(SYN) {syn}개가 답을 받지 못해 다시 보냈고, 그 때문에 연결 {len(late)}개가 늦어졌습니다. 가장 늦은 것은 {worst:.1f}초입니다."
        if not is_lossy(resent - syn, total - syn):
            # 비율을 넘긴 것은 SYN 이다. 데이터 손실이 아니라 연결이 늦어진 것으로 말한다
            for sid, r in late:
                if sid not in slow_connects:
                    out.append(Obs(
                        "slow_connect", r.target, sid, "likely", "unknown", "tcp", [syn_text],
                        [(i, "다시 보낸 연결 요청") for i in sorted(r.retransmits)[:r.syn_resent][:4]],
                        {"tcp": "ok"}, {"seconds": r.connect_delay, "lost": r.syn_resent}, 0.0))
            continue
        for sid, r in items:
            if r.retransmits or r.tail_resent:
                stored = [(i, "다시 보낸 패킷") for i in sorted(r.retransmits)[:3]]
                out.append(Obs(
                    "packet_loss", r.target, sid, "likely", "network", None,
                    [f"데이터 패킷 {total}개 중 {resent}개({resent / total:.1%})가 다시 보낸 것입니다."]
                    + ([syn_text] if syn else [])
                    + ([f"그중 {tail}개는 저장되지 않은 뒷부분에서 센 것이라 패킷을 열어 볼 수 없습니다."] if tail else []),
                    stored or [(r.last_index, "저장된 마지막 패킷. 다시 보낸 패킷은 이 뒤에 있음")],
                    {"tcp": "ok"}, {"count": resent, "rate": resent / total}, 0.0))
    return out


# ── 묶기 ─────────────────────────────────────────────────────────────────────

def _fold(observations: list[Obs], ok_clients: set[str]) -> list[Obs]:
    """실패가 많은 포트·서버로 흩어지면 하나로 묶는다. 스캔 한 번이 결론 수백 개가 되지 않게."""
    attempts = [o for o in observations if o.kind in ("tcp_no_response", "tcp_refused")]
    ports, hosts = defaultdict(set), defaultdict(set)
    for o in attempts:
        if o.confidence == "inconclusive":
            continue
        ports[(o.target.client, o.target.server)].add(o.target.dport)
        if o.kind == "tcp_no_response":
            hosts[o.target.client].add((o.target.server, o.target.dport))
    for o in attempts:
        t = o.target
        n_ports = len(ports[(t.client, t.server)])
        # 이미 묶을 만큼 실패한 상대라면 캡처 끝에 걸린 요청도 같은 묶음이다
        targets = hosts[t.client]
        n_hosts = len({h for h, _ in targets})
        if n_ports >= _FOLD_PORTS:
            o.kind, o.info["count"] = "many_ports", n_ports
        elif o.kind == "tcp_no_response" and n_hosts >= _FOLD_HOSTS and t.client not in ok_clients \
                and len({p for _, p in targets}) <= 3:
            o.kind, o.info["count"] = "client_wide", n_hosts
        elif o.kind == "tcp_no_response" and n_hosts >= _FOLD_PORTS:
            o.kind, o.info["count"] = "many_hosts", n_hosts
        else:
            continue
        o.side = "unknown"
        o.confidence = "likely" if o.kind == "client_wide" else "inconclusive"
    return observations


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
    if o.kind in ("dns_nxdomain", "dns_servfail", "dns_refused"):
        return o.kind, t.server, o.info["name"], o.confidence
    if o.kind == "one_way":
        return (o.kind,)
    extra = o.info.get("alert") or o.info.get("code") or (o.info.get("icmp") or {}).get("kind") or ""
    return o.kind, t.server, o.info.get("host"), t.dport, t.proto, extra, o.side, o.confidence == "inconclusive"


def _group(observations: list[Obs], ok_targets: dict, resolved: set) -> list[dict]:
    groups: dict[tuple, list[Obs]] = defaultdict(list)
    for o in observations:
        groups[_group_key(o)].append(o)
    # ICMP 로 원인이 밝혀진 DNS 무응답을 두 번 말하지 않는다
    icmp_dns = {o.target.server for o in observations if o.kind == "udp_icmp" and o.target.dport == 53}
    out = []
    for obs in groups.values():
        obs.sort(key=lambda o: (_CONF_RANK[o.confidence], -o.info.get("seconds", 0), o.ts))
        rep = obs[0]
        if rep.kind == "dns_no_response" and rep.target.server in icmp_dns:
            continue
        out.append(_finding(rep, obs, ok_targets, resolved))
    return out


def _finding(rep: Obs, obs: list[Obs], ok_targets: dict, resolved: set) -> dict:
    t = rep.target
    affected = len({o.session_id for o in obs})
    clients = {o.target.client for o in obs}
    names = list(dict.fromkeys(wording.clean(o.info["name"]) for o in obs if o.info.get("name")))
    text = wording.describe(rep, affected=affected, clients=len(clients), names=names)

    why = list(rep.why)
    if affected > 1 and rep.kind != "packet_loss":
        why.append(f"같은 모양이 세션 {affected}개에서 보입니다.")
    ok = ok_targets.get((t.server, t.dport), 0)
    if rep.stage == "tcp" and ok and rep.kind not in ("many_ports", "client_wide", "many_hosts"):
        why.append(f"같은 서버와 포트로 성공한 연결도 {ok}개 있어 항상 실패하는 것은 아닙니다.")
    if rep.kind == "dns_no_response" and rep.info.get("ok_elsewhere"):
        late = rep.info.get("seconds")
        why.append(f"다른 질의가 답을 받아 이름은 결국 해석됐지만, 첫 질의부터 {late:.1f}초 늦어졌습니다." if late else
                   "다른 질의가 답을 받아 이름은 결국 해석됐습니다.")

    evidence = [{"session_id": rep.session_id, "packet_index": i, "note": n} for i, n in rep.evidence]
    if rep.info.get("icmp"):
        ev = rep.info["icmp"]
        evidence.append({"session_id": ev["session_id"], "packet_index": ev["idx"],
                         "note": f"ICMP: {wording.ICMP_TEXT[ev['kind']]}"})
    seen = {rep.session_id}
    for o in obs[1:]:                       # 남는 자리는 다른 세션의 첫 증거로 채운다
        if len(evidence) >= MAX_EVIDENCE:
            break
        if o.session_id not in seen and o.evidence:
            seen.add(o.session_id)
            evidence.append({"session_id": o.session_id, "packet_index": o.evidence[0][0],
                             "note": o.evidence[0][1] + " (다른 세션)"})

    stages = {name: "not_seen" for name in STAGES}
    if (t.client, t.server) in resolved:
        stages["dns"] = "ok"
    stages.update(rep.stages)
    if rep.stage:
        stages[rep.stage] = "failed"
    same_port = len({o.target.sport for o in obs}) == 1
    return {
        "kind": rep.kind,
        "category": "failure",
        "title": text["title"],
        "failed_stage": rep.stage,
        "side": rep.side,
        "confidence": rep.confidence,
        "why": why,
        "endpoints": {"src": t.client, "sport": t.sport if same_port else 0,
                      "dst": t.server, "dport": 0 if rep.kind in ("many_ports", "client_wide", "many_hosts") else t.dport,
                      "proto": t.proto},
        "stages": [{"name": n, "result": stages[n]} for n in STAGES],
        "evidence": evidence[:MAX_EVIDENCE],
        "cannot_tell": text["cannot_tell"],
        "next_steps": text["next_steps"],
        "affected_sessions": affected,
        # 확실한 것 먼저, 그 안에서는 못 쓰는 문제 > 느린 문제, 그다음 영향 세션 수
        "_order": (rep.confidence == "inconclusive", wording.SEVERITY[rep.kind], -affected,
                   _CONF_RANK[rep.confidence], rep.ts),
    }


# ── 보안 신호 ────────────────────────────────────────────────────────────────

def _security(sessions, packet_map, findings) -> list[dict]:
    """공격 탐지기를 모든 세션에 돌린다. 정상 업무와 구분할 근거가 없어 항상 '판단 불가'로 낸다."""
    out = []
    folded = {f["endpoints"]["src"] for f in findings if f["kind"] == "many_ports"}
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
        text = wording.security(res.attack_type, res.src_ip)
        out.append({
            "kind": "security_" + res.attack_type.lower(),
            "category": "security",
            "title": text["title"],
            "failed_stage": None, "side": "unknown", "confidence": "inconclusive",
            "why": [f"탐지 규칙 {res.attack_type}: {res.description}"],
            "endpoints": {"src": res.src_ip, "sport": 0, "dst": "", "dport": 0,
                          "proto": first.protocol if first else ""},
            "stages": [{"name": n, "result": "unknown"} for n in STAGES],
            "evidence": [{"session_id": s.session_id, "packet_index": 0, "note": "이 주소가 시작한 통신"}
                         for s in related if packet_map.get(s.session_id)][:3],
            "cannot_tell": text["cannot_tell"], "next_steps": text["next_steps"],
            "affected_sessions": len(related),
        })
    return out


# ── 캡처 한계 ────────────────────────────────────────────────────────────────

def _limits(flows, stats, no_packets, udp_silent, judged, unjudged, capture) -> list[str]:
    rs = list(flows.values())
    out: list[str] = []

    def count(pred):
        return sum(1 for r in rs if pred(r))

    if capture.source_type == "har":
        return ["브라우저 기록(HAR)이라 패킷이 없습니다. 재전송, 왕복 시간, 연결 거부는 볼 수 없습니다."]
    if no_packets:
        out.append(f"세션 {no_packets}개는 패킷 내용이 없는 요약 로그라 판단하지 못했습니다. "
                   "FortiGate 는 verbose 3 이상(16진수 포함)으로 뜨면 볼 수 있습니다.")
    if n := count(lambda r: r.error):
        out.append(f"TCP 연결 {n}개는 분석 중 오류가 나 판단하지 못했습니다.")
    if n := count(lambda r: r.mid_capture):
        out.append(f"TCP 연결 {n}개는 캡처 전에 시작돼 연결 과정과 왕복 시간을 볼 수 없습니다.")
    if n := count(lambda r: r.one_way):
        out.append(f"TCP 연결 {n}개는 한쪽 방향만 보입니다. 반대쪽 패킷이 다른 경로로 갔거나 캡처 필터에서 빠졌습니다.")
    if n := count(lambda r: r.truncated):
        out.append(f"긴 TCP 연결 {n}개는 앞 200개 패킷만 저장됩니다. 그 뒤는 손실, 멈춤, 끊긴 모습을 요약해 판정했고 "
                   "패킷을 열어 볼 수는 없습니다.")
    if n := count(lambda r: r.unclear):
        out.append(f"TCP 연결 {n}개는 저장되지 않은 뒷부분에서 같은 포트로 새 연결이 시작돼 판단하지 못했습니다.")
    if n := count(lambda r: r.capture_loss):
        out.append(f"TCP 연결 {n}개에서 상대가 받았다고 한 데이터가 캡처에 없습니다. 캡처 장비가 패킷을 놓쳤습니다.")
    if n := sum(r.duplicates for r in rs):
        out.append(f"같은 패킷이 두 번 잡힌 것 {n}개를 빼고 판단했습니다(미러링 또는 any 인터페이스 캡처).")
    if n := stats.get("truncated_packets"):
        out.append(f"패킷 {n}개는 뒷부분이 잘려 저장됐습니다(snaplen). TLS·DNS·HTTP 내용을 다 읽지 못했을 수 있습니다.")
    if n := stats.get("dropped_flow_packets"):
        out.append(f"세션 수가 상한(5만 개)을 넘어 패킷 {n}개를 읽지 않았습니다.")
    if udp_silent:
        out.append(f"UDP 통신 {udp_silent}개는 답이 없지만, 원래 답이 없는 통신일 수 있어 문제로 세지 않았습니다.")
    if judged and unjudged > judged:
        out.append(f"세션 {judged + unjudged}개 중 {unjudged}개는 근거가 모자라 판단하지 못했습니다.")
    return out
