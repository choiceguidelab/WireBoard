"""결론의 제목, 이 캡처로 알 수 없는 것, 다음에 할 일을 고른다. 문장은 messages/ 에 있다.

도메인 이름은 캡처에서 온 믿을 수 없는 값이다. 화면에는 clean() 을 거치고, 명령에는 넣지 않는다.
"""
from __future__ import annotations

from services.diagnosis.commands import address, command, step
from services.diagnosis.messages import KO, Captured, Msg, say
from services.diagnosis.model import Obs

# 0 = 아예 못 씀, 1 = 쓰다가 실패, 2 = 느림, 3 = 참고
SEVERITY = {
    "tcp_no_response": 0, "tcp_refused": 0, "icmp_blocked": 0, "synack_not_acked": 0, "client_wide": 0,
    "dns_no_response": 0, "dns_servfail": 0, "dns_refused": 0, "udp_icmp": 0, "udp_no_response": 0,
    "tls_alert": 0, "tls_wrong_protocol": 0, "tls_reset": 0, "tls_closed": 0, "tls_no_reply": 0, "tls_unfinished": 0,
    "large_packet_stall": 0, "data_not_acked": 0, "missing_data": 0,
    "no_reply": 1, "reset_on_request": 1, "closed_without_reply": 1, "http_error": 1, "reset_mid_transfer": 1,
    "dns_nxdomain": 1,
    "loss_stall": 1, "peer_silent": 1, "slow_connect": 2, "transfer_halted": 3,
    "zero_window": 2, "slow_response": 2, "packet_loss": 2, "high_latency": 2, "dns_slow": 2,
    "many_ports": 3, "many_hosts": 3, "one_way": 3, "ping_no_reply": 3, "har_no_status": 3,
}

_MAX_NAME = 120
# 글자로 분류되지만 화면에 아무것도 그리지 않는 것 (한글 채움 문자, 점자 빈칸, 결합 문자 등)
_INVISIBLE = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0, 0x1D159} | set(range(0xFE00, 0xFE10)) \
    | set(range(0x180B, 0x1810)) | set(range(0xE0100, 0xE01F0))
_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def clean(text) -> str:
    """제어 문자, 방향을 바꾸는 문자, 보이지 않는 문자를 \\u202e 같은 보이는 표기로 바꾸고 120자에서 자른다."""
    def show(ch: str) -> str:
        n = ord(ch)
        if ch.isprintable() and n not in _INVISIBLE:
            return ch
        return _ESCAPES.get(ch) or (f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}")
    text = str(text)
    out = "".join(show(ch) for ch in text[:_MAX_NAME + 1])
    return out if len(out) <= _MAX_NAME else out[:_MAX_NAME] + "…"


def captured(text) -> Captured:
    return Captured(clean(text))


def who(code: str) -> Msg:
    return say("who.server" if code in ("s", "server") else "who.client")


def icmp_reason(kind: str) -> Msg:
    return say(f"icmp.{kind}")


def _hp(ip: str, port: int) -> str:
    host = f"[{ip}]" if ":" in ip else ip
    return f"{host}:{port}" if port else ip


def _todo(key: str, **params) -> dict:
    return step(say(key, **params))


def _result(title: Msg, cannot_tell: list, next_steps: list) -> dict:
    return {"title": title, "cannot_tell": [say(c) if type(c) is str else c for c in cannot_tell],
            "next_steps": next_steps}


def describe(o: Obs, clients: int, names: list[str], codes: list[str] = (), total: int = 0) -> dict:
    t, k, info = o.target, o.kind, o.info
    client, server, port = t.client, t.server, t.dport
    unsure = o.confidence == "inconclusive"
    sender = who(info.get("direction", "c"))
    to = _hp(server, port)
    path = say("path.one", client=client, to=to) if clients <= 1 else say("path.many", client=client, others=clients - 1, to=to)
    name = say("names.many", name=Captured(names[0]), others=max(total, len(names)) - 1) if max(total, len(names)) > 1 else \
        say("names.one", name=Captured(names[0])) if names else say("names.unread")
    har = bool(info.get("har"))
    if har:
        path = say("path.browser", host=info["host"])

    # FortiGate, 서버의 tcpdump, 그 밖의 확인 순서. IPv6 는 debug flow 틀이 없어 넣지 않는다
    flow = [command("policy_flow", server, port=port)] if ":" not in (address(server) or "") else []
    sniffer = command("sniffer", client, server, port)
    dump = command("tcpdump_udp" if t.proto == "UDP" else "tcpdump", client, server, port)
    log = _todo("step.server_log", server=server, client=client)
    pcap = _todo("step.take_pcap")
    if har:                     # 기록만 있는 자료라 명령은 만들지 않는다
        flow, sniffer, dump = [], pcap, pcap
        log = _todo("step.server_log_har", host=info["host"])
    blocked_on_path = flow + [sniffer, dump]

    def title(suffix: str = "", **params) -> Msg:
        return say(f"{k}.title{suffix}", **params)

    if k == "tcp_no_response":
        return _result(title(".once" if info.get("note") else ".unsure" if unsure else "", path=path), ["cannot.where_dropped"],
                       ([_todo("step.capture_longer"), command("recapture", client, server, port)] if info.get("stopped_early") else blocked_on_path)
                       + [command("connect", server, port=port)])
    if k == "tcp_refused":
        if o.side == "network":
            return _result(title(".network", path=path), ["cannot.which_device_refused", "cannot.who_reset"],
                           blocked_on_path + [_todo("step.firewall_log")])
        return _result(title(path=path), ["cannot.refused_reason"], flow + [sniffer, command("listening", port=port)])
    if k == "icmp_blocked":
        ev = info["icmp"]
        return _result(say("icmp_blocked.title", path=path, **{"from": ev["from"]}, reason=icmp_reason(ev["kind"])),
                       ["cannot.icmp_reason"], flow + [sniffer, _todo("step.device_policy", **{"from": ev["from"]})])
    if k == "synack_not_acked":
        return _result(title(path=path), ["cannot.synack_arrived"], blocked_on_path + [_todo("step.asymmetric")])
    if k == "client_wide":
        return _result(title(client=client, count=info["count"]), ["cannot.client_wide"],
                       [command("sniffer_hosts", client, server), _todo("step.gateway", client=client)])
    if k == "many_ports":
        return _result(title(client=client, server=server, count=info["count"]), ["cannot.many_ports"],
                       [command("sniffer_hosts", client, server), _todo("step.scan_tool", client=client)])
    if k == "many_hosts":
        return _result(title(client=client, count=info["count"]), ["cannot.many_hosts"], [command("syn_sent", client=client)])
    if k == "one_way":
        return _result(title(path=path), ["cannot.one_way"],
                       [command("recapture", client, server, port), _todo("step.one_way")])

    if k.startswith("dns_"):
        nslookup = command("nslookup", server)
        pcs = say("who.many_from", client=client, others=clients - 1) if clients > 1 else say("who.one_from")
        if k == "dns_no_response":
            late = info.get("seconds")
            if unsure:
                head = title(".late", pcs=pcs, names=name, seconds=late) if late else title(".unsure", pcs=pcs, names=name)
            else:
                head = title(".server" if info.get("server_dead") else ".some", server=server, names=name,
                             **({"clients": say("who.many", client=client, others=clients - 1) if clients > 1 else say("who.one", client=client)} if info.get("server_dead") else {"pcs": pcs}))
            return _result(head, ["cannot.where_dropped"], blocked_on_path + [nslookup])
        if k == "dns_slow":
            head = title(".lost" if info.get("lost") else "", pcs=pcs, names=name, server=server, seconds=info["seconds"])
            if info.get("lost"):
                return _result(head, ["cannot.dns_lost"], [sniffer, dump, nslookup])
            return _result(head, ["cannot.dns_slow"], [nslookup])
        head = title(pcs=pcs, names=name, server=server)
        if k == "dns_nxdomain":
            return _result(head, ["cannot.nxdomain"], [nslookup, _todo("step.dns_name")])
        return _result(head, ["cannot.servfail" if k == "dns_servfail" else "cannot.dns_refused"],
                       [nslookup, _todo("step.dns_log", server=server)])
    if k == "udp_icmp":
        ev = info["icmp"]
        return _result(title(".dns" if port == 53 else "", path=path, reason=icmp_reason(ev["kind"]), **{"from": ev["from"]}),
                       ["cannot.udp_icmp"], flow + [sniffer, _todo("step.udp_service", server=server, port=port)])
    if k == "udp_no_response":
        return _result(title(".once" if info.get("note") else "", path=path), ["cannot.where_dropped", "cannot.udp_ignored"], blocked_on_path)
    if k == "ping_no_reply":
        return _result(title(client=client, server=server), ["cannot.ping"], [command("sniffer_hosts", client, server)])

    openssl = command("openssl", server, port=port)
    if k == "tls_alert":
        hint = f"step.tls.{info['alert']}"
        head = title(".many", path=path, alerts=", ".join(codes[:3]), count=len(codes)) if info.get("many") else \
            title(path=path, who=who(info["alert_from"]), alert=info["alert"])
        return _result(head,
                       ["cannot.tls_which_side", "cannot.tls_middlebox"],
                       [openssl, _todo(hint if hint in KO else "step.tls.other")])
    if k == "tls_wrong_protocol":
        return _result(title(path=path), ["cannot.tls_wrong_protocol"], [openssl])
    if k == "tls_reset":
        return _result(title(path=path), ["cannot.tls_reset", "cannot.who_reset"], blocked_on_path + [openssl])
    if k in ("tls_closed", "tls_no_reply"):
        return _result(title(path=path), [f"cannot.{k}"], [sniffer, dump, openssl])
    if k == "tls_unfinished":
        return _result(title(".unsure" if unsure else "", path=path), ["cannot.tls_unfinished"], [sniffer, dump, openssl])

    receiver = client if info.get("direction") == "s" else server
    if k == "large_packet_stall":
        sure = o.confidence == "confirmed"
        return _result(title(".sure" if sure else "", path=path, who=sender),
                       ["cannot.icmp_arrived"] if sure else ["cannot.mtu_where", "cannot.mtu_or_all"],
                       [sniffer, command("ping_big", receiver), _todo("step.tunnel_mtu")])
    if k == "data_not_acked":
        return _result(title(path=path, who=sender), ["cannot.where_dropped", "cannot.receiver_died"], [sniffer, dump])
    if k == "missing_data":
        return _result(title(path=path, who=sender), ["cannot.where_lost", "cannot.maybe_mtu"],
                       [sniffer, dump, command("ping_big", receiver)])

    if k == "no_reply":
        by_server = o.side == "server"
        return _result(title(".server" if by_server else "", path=path),
                       ["cannot.why_server" if by_server else "cannot.where_dropped", "cannot.no_reply_normal"],
                       [log, dump] if by_server else [sniffer, dump, log])
    if k == "reset_on_request":
        return _result(title(path=path), ["cannot.reset_reason", "cannot.who_reset"], blocked_on_path + [log])
    if k == "closed_without_reply":
        return _result(title(path=path), ["cannot.why_server"], [log])
    if k == "http_error":
        head = title(".many", path=path, codes=", ".join(codes[:3]), count=len(codes)) if info.get("many") else title(path=path, code=info["code"])
        return _result(head, ["cannot.http_error"], [log])
    if k == "slow_response":
        return _slow_response(o, path, title, log, dump, pcap)
    if k == "zero_window":
        side = who(o.side)
        return _result(title(path=path, seconds=info["seconds"], who=side), [say("cannot.zero_window", who=side)],
                       [_todo("step.resources", who=side, address=server if o.side == "server" else client)])
    if k == "loss_stall":
        return _result(title(path=path, seconds=info["seconds"], count=info["count"]), ["cannot.where_lost_both"],
                       [_todo("step.counters"), command("pathping", server)])
    if k == "slow_connect":
        return _result(title(path=path, seconds=info["seconds"], lost=info["lost"]), ["cannot.syn_lost"],
                       [sniffer, dump, command("listen_queue", server=server)])
    if k == "peer_silent":
        gone = who(info["who"])
        return _result(title(path=path, who=gone), [say("cannot.peer_silent", who=gone)],
                       [sniffer, dump, _todo("step.session_timeout")])
    if k == "transfer_halted":
        return _result(title(path=path, who=sender), ["cannot.halted"], [sniffer, dump, log])
    if k == "packet_loss":
        return _result(title(client=client, server=server, rate=info["rate"]), ["cannot.where_lost_both"],
                       [_todo("step.counters"), command("pathping", server)])
    if k == "high_latency":
        return _result(title(path=path, ms=info["seconds"] * 1000), ["cannot.latency_where", "cannot.latency_server"],
                       [command("pathping", server)])
    if k == "reset_mid_transfer":
        by = "network" if o.side == "network" else "client" if info["by"] == "c" else "server"
        return _result(title(".sending" if info.get("direction") == "c" else ".receiving", path=path, by=say(f"by.{by}")),
                       ["cannot.reset_mid"], [sniffer, dump, log])
    if k == "har_no_status":
        return _result(title(host=info["host"]), ["cannot.har_no_status"], [pcap])
    raise KeyError(k)


def _slow_response(o: Obs, path: Msg, title, log: dict, dump: dict, pcap: dict) -> dict:
    t, info = o.target, o.info
    sec, rtt, fastest = info["seconds"], info.get("rtt"), info.get("fastest")
    if info.get("held"):
        return _result(title(".held", path=path, seconds=sec), ["cannot.held"], [_todo("step.held"), log])
    if o.confidence == "inconclusive":
        return _result(title(".unsure", path=path, seconds=sec), ["cannot.slow_no_har" if info.get("har") else "cannot.slow_no_rtt"],
                       [pcap if info.get("har") else command("recapture", t.client, t.server, t.dport)])
    if info.get("db"):
        head = title(".db", path=path, seconds=sec) if rtt is None else title(".db_rtt", path=path, seconds=sec, ms=rtt * 1000)
        return _result(head, ["cannot.db"], [_todo("step.db", server=t.server), log])
    if info.get("har"):
        head = title(".har", path=path, seconds=sec, ms=fastest)
    else:
        head = title("", path=path, seconds=sec) if rtt is None else title(".rtt", path=path, seconds=sec, ms=rtt * 1000)
    return _result(head, ["cannot.why_server", "cannot.maybe_held_hint" if info.get("hint") else "cannot.maybe_held"],
                   [log] if info.get("har") else [log, dump])


def security(attack_type: str, src: str) -> dict:
    subject = src or say("security.many_sources")
    key = f"security.{attack_type.lower()}.title"
    head = say(key, **({} if attack_type == "DDoS" else {"src": subject})) if key in KO else \
        say("security.other.title", src=subject, rule=attack_type)
    return _result(head, ["cannot.security"], [_todo("step.security", src=subject)])
