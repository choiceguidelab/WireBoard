"""신고받은 주소나 이름이 캡처에 있는지, 그 통신에 문제가 있는지 찾는다.

일부만 보고 "없음"이나 "문제 없음"이라고 하지 않는다. 다 보지 못했으면 inconclusive 로 답한다.
"""
from __future__ import annotations

import re

from services.diagnosis.commands import address, command
from services.diagnosis.messages import say
from services.diagnosis.model import payload
from services.diagnosis.wording import captured
from services.payload_extractor.dns_extractor import DNSExtractor
from utils.urls import split_url

_dns = DNSExtractor()
_HOST_RE = re.compile(rb"\r\nhost: *([^\r\n:]+)(?::\d+)?\r\n", re.I)
_HOST_PACKETS = 6       # HTTP 의 Host 는 첫 요청에 있다


def parse_query(text: str) -> tuple[str | None, str, int, str]:
    """(주소, 이름, 포트, 경로). 주소면 표준 표기로 바꾸고, 아니면 이름으로 본다. 포트를 적지 않았으면 0, 경로를 적지 않았으면 빈 값."""
    text = text.strip()
    if ip := address(text):
        return ip, "", 0, ""
    try:
        url = split_url(text if "://" in text else "//" + text)
        host, port = url.hostname or "", url.port or 0
    except ValueError:
        return None, text.lower(), 0, ""
    return address(host), host.lower().rstrip("."), port, url.path.rstrip("/")


def search(query: str, capture, findings: list[dict], flows: dict, partial: bool) -> dict:
    ip, name, port, path = parse_query(query)
    judged = {sid for sid, r in flows.items() if r.judged}
    sessions = capture.sessions
    unnamed = False
    if ip:
        hit = {s.session_id for s in sessions if _has_address(s, ip, port, capture.source_type)}
    else:
        hit, unnamed = _by_name(name, port, capture)

    if path and capture.source_type == "har":       # 기록에는 전체 주소가 있으므로 그 요청만 본다
        hit = {s.session_id for s in sessions if s.session_id in hit
               and split_url(str((s.meta or {}).get("url") or "")).path.rstrip("/") == path}

    def related(f: dict) -> bool:
        if f["category"] != "failure":      # 보안 신호는 장애 판정에 넣지 않는다
            return False
        return not f["_sessions"].isdisjoint(hit)

    rows = [i for i, f in enumerate(findings) if related(f)]
    shown = captured(query.strip())
    known = [s for s in sessions if s.session_id in hit]
    steps = []
    if rows:
        result, title = "finding", say("search.finding")
    elif hit & judged and not _mostly_unseen(hit, flows):
        result, title = "no_problem", say("search.no_problem")
    elif hit:
        result, title = "inconclusive", say("search.unjudged", text=shown)
    elif partial:
        result, title = "inconclusive", say("search.incomplete", text=shown)
    elif unnamed:
        result, title = "inconclusive", say("search.unnamed", text=shown)
    else:
        result, title = "not_in_capture", say("search.not_in_capture", text=shown)
    if result in ("not_in_capture", "inconclusive") and capture.source_type != "har":
        steps = [command("recapture_host", ip or name)]
    return {"result": result, "title": title, "findings": rows, "sessions": len(known),
            "judged": len(hit & judged), "next_steps": steps}


def _mostly_unseen(hit: set[str], flows: dict) -> bool:
    """캡처 전체의 판정과 같은 기준: 못 본 구간이 있거나, 판단하지 못한 통신이 더 많다."""
    rs = [flows[sid] for sid in hit if sid in flows]
    return any(r.unclear or r.error for r in rs) or sum(not r.judged for r in rs) > sum(r.judged for r in rs)


def _has_address(s, ip: str, port: int, source: str) -> bool:
    if source == "har":                     # 기록에 적힌 주소만. 파서가 채운 자리 값은 주소가 아니다
        real = (s.meta or {}).get("server_ip") or ("" if s.confidence == "low" else s.dst_ip)
        return real == ip and (not port or s.dst_port == port)
    return any(address(a) == ip and (not port or p == port) for a, p in ((s.src_ip, s.src_port), (s.dst_ip, s.dst_port)))


def _same_name(seen: str, asked: str) -> bool:
    """이름 전체가 같거나, 앞부분만 적은 짧은 이름(erp → erp.example.com)이면 같은 것으로 본다."""
    seen = seen.lower().rstrip(".")
    return bool(asked) and (seen == asked or "." not in asked and seen.startswith(asked + "."))


def _by_name(name: str, port: int, capture) -> tuple[set[str], bool]:
    """(그 이름의 세션, 이름이 보이지 않는 세션이 있는가). DNS 로 얻은 주소로 간 통신도 그 이름의 통신이다."""
    packet_map = capture.packet_map or {}
    hit: set[str] = set()
    resolved: set[tuple[str, str]] = set()      # (물은 쪽, 얻은 주소)
    known: set[tuple[str, str]] = set()         # 다른 이름으로 얻은 것까지
    rest = []
    for s in capture.sessions:
        meta = s.meta or {}
        pkts = packet_map.get(s.session_id) or []
        if 53 in (s.src_port, s.dst_port):
            for p in pkts:
                data = payload(p)
                res = _dns.extract(data[2:] if s.protocol == "TCP" else data)
                if not res or not res.query_name:
                    continue
                client = s.src_ip if s.dst_port == 53 else s.dst_ip
                pairs = {(client, ip) for ip in res.response_ips}
                known |= pairs
                if _same_name(res.query_name, name):
                    resolved |= pairs
                    if port in (0, 53):
                        hit.add(s.session_id)
            continue
        seen = [str(meta[k]) for k in ("hostname", "tls_sni", "quic_sni") if meta.get(k)]
        seen += [m[1].decode("ascii", "replace").strip() for p in pkts[:_HOST_PACKETS] if (m := _HOST_RE.search(payload(p)))]
        rest.append((s, seen))
    unnamed = False
    for s, seen in rest:
        if port and port not in (s.src_port, s.dst_port):
            continue
        if any(_same_name(x, name) for x in seen) or not seen and (s.src_ip, s.dst_ip) in resolved:
            hit.add(s.session_id)
        elif not seen and (s.src_ip, s.dst_ip) not in known:
            unnamed = True
    return hit, unnamed
