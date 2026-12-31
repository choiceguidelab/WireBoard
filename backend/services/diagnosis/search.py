"""신고받은 주소나 이름이 캡처에 있는지, 그 통신에 문제가 있는지 찾는다.

일부만 보고 "없음"이나 "문제 없음"이라고 하지 않는다. 다 보지 못했으면 inconclusive 로 답한다.
"""
from __future__ import annotations

import ipaddress
import re

from services.diagnosis.commands import address, command, step
from services.diagnosis.messages import say
from services.diagnosis.model import payload
from services.diagnosis.wording import captured
from services.parser.long_flow import LongDns
from services.payload_extractor.dns_extractor import DNSExtractor
from utils.urls import public_url, split_url, url_path

_dns = DNSExtractor()
_HOST_RE = re.compile(rb"\r\nhost: *([^\r\n:]+)(?::\d+)?\r\n", re.I)
_LABEL_RE = re.compile(r"[\w-]{1,63}")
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


def parse_range(text: str):
    """198.51.100.0/24 같은 대역. 대역이 아니면 None."""
    base, slash, bits = text.strip().partition("/")
    if not slash or not bits.isascii() or not bits.isdigit() or address(base) is None:
        return None
    try:
        return ipaddress.ip_network(f"{address(base)}/{int(bits)}", strict=False)
    except ValueError:
        return None


def _is_name(name: str) -> bool:
    """이름으로 쓸 수 있는 글자인지. 끝에 글자가 없으면 잘못 적은 주소나 범위(198.51.100.1-20)다."""
    labels = name.split(".")
    return all(_LABEL_RE.fullmatch(x) for x in labels) and any(ch.isalpha() for ch in labels[-1])


def _is_broken_range(text: str) -> bool:
    """주소 뒤에 / 와 숫자를 적었지만 대역이 아닌 것. 192.0.2.1/login 같은 URL 은 아니다."""
    base, slash, rest = text.partition("/")
    return bool(slash) and address(base) is not None and not any(ch.isalpha() for ch in rest) and bool(rest)


def search(query: str, capture, findings: list[dict], flows: dict, unread: bool, unclear: set[str], unnamed: bool = False, strange: set[str] = frozenset(), pings: set[str] = frozenset()) -> dict:
    """unread: 파일에서 읽지 못한 부분이 있다(누구의 통신인지 모른다). unclear: 앞부분만 본 세션. unnamed: 이름을 읽지 못한 질의가 있다. strange: 53번 포트를 쓰지만 DNS 가 아니어서 판단하지 못한 세션. pings: 모두 답을 받은 핑."""
    net = parse_range(query)
    ip, name, port, path = parse_query(query) if net is None else (None, "", 0, "")
    judged = {sid for sid, r in flows.items() if r.judged and sid not in strange} | set(pings)
    sessions = capture.sessions
    text = query.strip()
    if net is None and (not ip and not _is_name(name) or not text.isprintable() or _is_broken_range(text)):
        return _answer("unsupported", say("search.unsupported", text=captured(query.strip())),
                       steps=[command("recapture_host", text)] if capture.source_type != "har" else [])
    direct = None               # 이름으로 찾았을 때, 그 이름이 직접 보인 세션
    if net is not None:
        hit = {s.session_id for s in sessions if any(ipaddress.ip_address(a) in net for a in _addresses(s, capture.source_type))}
    elif ip:
        hit = {s.session_id for s in sessions if _has_address(s, ip, port, capture.source_type)}
    else:
        hit, direct, hidden = _by_name(name, port, capture, {s.session_id for s in sessions} - judged)
        unnamed |= hidden

    if path and capture.source_type == "har":       # 기록에는 전체 주소가 있으므로 그 요청만 본다
        path = url_path(public_url(text if "://" in text else "//" + text)[0]).rstrip("/")
        hit = {s.session_id for s in sessions if s.session_id in hit and url_path(str((s.meta or {}).get("url") or "")).rstrip("/") == path}

    def related(category: str) -> list[int]:
        return [i for i, f in enumerate(findings) if f["category"] == category and not f["_sessions"].isdisjoint(hit)
                and (direct is None or not f["kind"].startswith("dns_") or _asked(f, name))]

    def by_name(i: int) -> bool:
        f = findings[i]
        return _asked(f, name) if f["kind"].startswith("dns_") else not f["_sessions"].isdisjoint(direct)

    rows, notes = related("failure"), related("info")       # 보안 신호와 참고는 장애 판정에 넣지 않는다
    linked = []
    if direct is not None:      # 그 이름에 직접 일어난 일이 먼저다. 같은 주소의 다른 일은 뒤에 두고 따로 알린다
        linked = [i for i in rows + notes if not by_name(i)]
        if rows:
            rows = [i for i in rows + notes if i not in linked] + [i for i in rows if i in linked]
    shown = captured(query.strip())
    if any(findings[i]["confidence"] != "inconclusive" and findings[i]["category"] == "failure" for i in rows):
        result, title = "finding", say("search.finding")
    elif rows:
        result, title = "inconclusive", say("search.undecided", text=shown)
    elif hit & judged and (unread or hit & unclear or _partly_seen(hit, flows, capture)):
        result, title = "inconclusive", say("search.partly_read", text=shown)
    elif hit & judged:
        result, title = "no_problem", say("search.no_problem")
    elif hit:
        result, title = "inconclusive", say("search.unjudged", text=shown)
    elif unread:
        result, title = "inconclusive", say("search.incomplete", text=shown)
    elif unnamed and name:
        result, title = "inconclusive", say("search.unnamed", text=shown)
    else:
        result, title = "not_in_capture", say("search.not_in_capture", text=shown)
    again = [step(say("step.pick_address")) if net is not None else command("recapture_host", ip or name)] if capture.source_type != "har" and not rows else []
    out = _answer(result, title, rows, len(hit), len(hit & judged), again if result in ("not_in_capture", "inconclusive") else [], notes, linked, hit or None)
    out["_again"] = again
    return out


def tell_unjudged(found: dict, traffic: dict, again: list) -> None:
    """판단하지 못한 통신을 제목에서 말한다. 화면의 줄과 같은 수(traffic)를 쓴다. 하나라도 있으면 no_problem 이라고 하지 않는다."""
    part = traffic["unjudged"]
    found["unjudged"] = n = part["connections"]
    if not n:
        return
    if found["result"] == "no_problem":
        servers = {g["server"] for g in part["groups"]}
        if again and again[0]["command_status"] == "blocked" and len(servers) == 1:         # 이름으로 찾았다. 그 이름의 서버로 만든다
            again = [command("recapture_host", *servers)]
        found.update(result="inconclusive", title=say("search.some_unjudged", n=n), next_steps=again)
    elif getattr(found["title"], "key", "") == "search.unjudged" and set(part["kinds"]) == {"ping"} and len(part["groups"]) == part["groups_total"] and all(g["pings"] for g in part["groups"]):
        found["title"] = say("search.pings", **{k: sum(g["pings"][k] for g in part["groups"]) for k in ("sent", "answered")})


def _answer(result: str, title, rows=(), sessions: int = 0, judged: int = 0, steps=(), notes=(), linked=(), hit=None) -> dict:
    return {"result": result, "title": title, "findings": list(rows), "notes": list(notes), "by_address": list(linked), "sessions": sessions, "judged": judged, "unjudged": 0, "next_steps": list(steps), "_hit": hit}


def _partly_seen(hit: set[str], flows: dict, capture) -> bool:
    """내용이 없는 통신이나 못 본 구간이 있다."""
    if capture.source_type != "har" and any(not capture.packet_map.get(sid) for sid in hit):
        return True
    return any(flows[sid].unclear or flows[sid].error for sid in hit if sid in flows)


def _addresses(s, source: str) -> list[str]:
    if source == "har":                     # 기록에 적힌 주소만. 파서가 채운 자리 값은 주소가 아니다
        real = (s.meta or {}).get("server_ip") or ("" if s.confidence == "low" else s.dst_ip)
        return [real] if address(real) else []
    return [a for a in (address(s.src_ip), address(s.dst_ip)) if a]


def _has_address(s, ip: str, port: int, source: str) -> bool:
    if source == "har":
        return ip in _addresses(s, source) and (not port or s.dst_port == port)
    return any(address(a) == ip and (not port or p == port) for a, p in ((s.src_ip, s.src_port), (s.dst_ip, s.dst_port)))


def _same_name(seen: str, asked: str) -> bool:
    """이름 전체가 같거나, 앞부분만 적은 짧은 이름(erp → erp.example.com)이면 같은 것으로 본다."""
    seen = seen.lower().rstrip(".")
    return bool(asked) and (seen == asked or "." not in asked and seen.startswith(asked + "."))


def _asked(f: dict, name: str) -> bool:
    return any(_same_name(x, name) for x in f["_names"])


def _by_name(name: str, port: int, capture, loose: set[str]) -> tuple[set[str], set[str], bool]:
    """(그 이름의 세션, 그중 이름이 직접 보인 세션, 이름이 보이지 않는 세션이 있는가). loose: 판단하지 못한 세션. 53번 포트라도 그 이름의 서버로 간 것이면 담는다. DNS 로 얻은 주소로 간 통신도 그 이름의 통신이다."""
    packet_map = capture.packet_map or {}
    hit: set[str] = set()
    resolved: set[tuple[str, str]] = set()      # (물은 쪽, 얻은 주소)
    known: set[tuple[str, str]] = set()         # 다른 이름으로 얻은 것까지
    rest = []

    def note(s, seen: str, ips) -> None:
        client = s.src_ip if s.dst_port == 53 else s.dst_ip
        pairs = {(client, ip) for ip in ips}
        known.update(pairs)
        if _same_name(seen, name):
            resolved.update(pairs)
            if port in (0, 53):
                hit.add(s.session_id)

    for s in capture.sessions:
        meta = s.meta or {}
        pkts = packet_map.get(s.session_id) or []
        if 53 in (s.src_port, s.dst_port):
            if s.session_id in loose:
                rest.append((s, None))
            for p in pkts:
                data = payload(p)
                res = _dns.extract(data[2:] if s.protocol == "TCP" else data)
                if not res or not res.query_name:
                    continue
                note(s, res.query_name, res.response_ips)
            long = pkts[-1].flow_tail if pkts else None
            if isinstance(long, LongDns):       # 저장되지 않은 뒷부분
                for x in long.good:
                    note(s, x, long.found.get(x, ()))
                for q in long.kept:
                    note(s, q.key[1], q.reply[2] if q.reply else ())
            continue
        seen = [str(meta[k]) for k in ("hostname", "tls_sni", "quic_sni") if meta.get(k)]
        seen += [m[1].decode("ascii", "replace").strip() for p in pkts[:_HOST_PACKETS] if (m := _HOST_RE.search(payload(p)))]
        rest.append((s, seen))
    direct, unnamed = set(hit), False
    for s, seen in rest:            # seen 이 None 이면 53번 포트라 이름을 이미 봤다
        if port and port not in (s.src_port, s.dst_port):
            continue
        if any(_same_name(x, name) for x in seen or ()):
            hit.add(s.session_id)
            direct.add(s.session_id)
        elif not seen and not resolved.isdisjoint(ways := ((s.src_ip, s.dst_ip), (s.dst_ip, s.src_ip))):      # 도중부터 잡힌 통신은 서버가 앞에 올 수 있다
            hit.add(s.session_id)
        elif seen == [] and known.isdisjoint(ways):
            unnamed = True
    return hit, direct, unnamed
