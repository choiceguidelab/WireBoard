"""결론의 문장, 이 캡처로 알 수 없는 것, 다음에 할 일.

도메인 이름은 캡처에서 온 믿을 수 없는 값이다. 화면에는 clean() 을 거치고, 명령에는 넣지 않는다.
"""
from __future__ import annotations

import ipaddress
import re

from services.diagnosis.model import Obs

ICMP_TEXT = {
    "net_unreachable": "그 네트워크로 가는 길이 없음",
    "host_unreachable": "서버에 닿을 수 없음",
    "port_unreachable": "포트가 닫혀 있음",
    "prohibited": "정책으로 차단됨",
    "ttl_expired": "경로 중간에서 수명(TTL)이 다함. 경로가 돌고 있을 수 있음",
    "too_big": "패킷이 너무 큼(MTU 초과)",
    "unreachable": "전달할 수 없음",
}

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

_WHERE_DROPPED = "어디서 버려졌는지(방화벽, 경로, 서버). 서버 쪽에서도 동시에 캡처해야 알 수 있습니다."
_WHO_RESET = "RST 를 실제로 보낸 장비. TTL 과 도착 순서로 추정할 뿐 이 캡처로 확정할 수 없습니다."
_WHY_SERVER = "서버 안의 원인(프로그램, DB, 자원 부족). 서버 로그가 필요합니다."


def clean(text) -> str:
    """제어 문자와 방향을 바꾸는 유니코드를 뺀다. 화면의 글자를 속이지 못하게."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))[:253]


def _hp(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _step(text: str, command: str = "") -> dict:
    return {"text": text, "command": command}


NO_COMMAND = "주소나 포트를 확인할 수 없어 명령을 만들지 않았습니다."

# 이름: (어디서 무엇을 하는지, 명령 틀). 바뀌는 자리는 주소(ip, other, host)와 포트뿐이다
_COMMANDS = {
    "sniffer": ("FortiGate CLI: 들어온 쪽과 나간 쪽 인터페이스에 모두 보이는지 확인. 100개를 잡으면 멈추고, 먼저 멈추려면 Ctrl+C. 통신이 적을 때 실행하세요. 시각은 UTC",
                "diagnose sniffer packet any 'host {ip} and host {other}{and_port}' 4 100 a"),
    "connect": ("Windows PowerShell(클라이언트): 같은 접속을 다시 확인",
                "Test-NetConnection -ComputerName {ip} -Port {port}"),
    "ping_big": ("Windows PowerShell: 큰 패킷이 지나가는지 확인. 실패하면 크기를 줄여 가며 통과하는 값을 찾기", "ping -f -l 1472 {ip}"),
    "ping_big6": ("Windows PowerShell: 큰 패킷이 지나가는지 확인. 실패하면 크기를 줄여 가며 통과하는 값을 찾기", "ping -6 -l 1452 {ip}"),
    "openssl": ("Linux: TLS 협상을 직접 해 보기. 도메인마다 설정이 다른 서버면 뒤에 -servername 과 도메인을 붙이기",
                "openssl s_client -connect {host}:{port}"),
    "nslookup": ("Windows PowerShell: 같은 DNS 서버에 직접 물어보기. <도메인> 자리에 확인할 이름을 넣기", "nslookup '<도메인>' {ip}"),
    "pathping": ("Windows PowerShell: 느려지거나 손실이 시작되는 구간 찾기", "pathping -n {ip}"),
    "listening": ("서버의 Linux 셸: 그 포트를 열고 있는 프로그램이 있는지 확인", "ss -ltn 'sport = :{port}'"),
}
_NEEDS_PORT = {"connect", "openssl", "listening"}
_ADDRESS_RE = re.compile(r"[0-9a-f.:]{2,45}")


def _address(value) -> str | None:
    """주소로 해석해 표준 표기로 다시 쓴 값. 주소가 아니거나 다른 글자가 남으면 None."""
    try:
        text = str(ipaddress.ip_address(value)) if isinstance(value, str) else ""
    except ValueError:
        return None
    return text if _ADDRESS_RE.fullmatch(text) else None


def command(name: str, ip, other=None, port=0) -> dict:
    """복사용 명령은 모두 여기서 만든다 (docs/security/SECURITY_REQUIREMENTS.md 의 C 항목).

    정해진 틀에 확인한 주소와 포트만 넣는다. 하나라도 확인하지 못하면 명령을 만들지 않는다.
    """
    addr = _address(ip)
    peer = _address(other) if name == "sniffer" else ""
    port_ok = type(port) is int and (0 < port <= 65535 or (port == 0 and name not in _NEEDS_PORT))
    if addr is None or peer is None or not port_ok:
        return _step(NO_COMMAND)
    if name == "ping_big" and ":" in addr:
        name = "ping_big6"
    text, template = _COMMANDS[name]
    return _step(text, template.format(ip=addr, other=peer, port=port, and_port=f" and port {port}" if port else "",
                                       host=f"[{addr}]" if ":" in addr else addr))


def describe(o: Obs, affected: int, clients: int, names: list[str]) -> dict:
    t, k = o.target, o.kind
    to = _hp(t.server, t.dport)
    who = t.client if clients <= 1 else f"{t.client} 외 {clients - 1}곳"
    path = f"{who} → {to}"
    unsure = o.confidence == "inconclusive"
    sender = "서버" if o.info.get("direction") == "s" else "클라이언트"
    name = names[0] if names else ""
    more = f" 외 {len(names) - 1}개" if len(names) > 1 else ""
    peer = t.client if o.info.get("direction") == "s" else t.server

    capture_both = command("sniffer", t.client, t.server, t.dport)
    openssl = command("openssl", t.server, port=t.dport)
    nslookup = command("nslookup", t.server)
    server_log = _step(f"서버 {t.server} 의 로그에서 {t.client} 의 요청 시각을 확인")
    if o.info.get("har"):       # 브라우저 기록에는 실제 주소가 없다
        path = f"브라우저 → {clean(o.info['host'])}"
        server_log = _step(f"{clean(o.info['host'])} 서버의 로그에서 이 요청의 시각을 확인")
        capture_both = _step("같은 상황에서 패킷 캡처(pcap)를 함께 뜨기")

    if k == "tcp_no_response":
        title = f"{path} 연결 요청에 대한 답이 캡처가 끝날 때까지 보이지 않습니다." if unsure else \
            f"{path} 접속 실패. 연결 요청에 응답이 없습니다."
        return _t(title, [_WHERE_DROPPED], [command("connect", t.server, port=t.dport), capture_both])
    if k == "tcp_refused":
        if o.side == "network":
            return _t(f"{path} 접속 실패. 중간 장비가 연결을 거부한 것으로 보입니다.",
                      ["어느 장비가 거부했는지", _WHO_RESET], [capture_both, _step("경로에 있는 방화벽의 차단 로그 확인")])
        return _t(f"{path} 접속 실패. 서버 쪽에서 연결을 거부했습니다.",
                  ["서비스가 꺼진 것인지, 서버나 앞단 방화벽의 정책이 거부한 것인지"],
                  [command("listening", t.server, port=t.dport), capture_both])
    if k == "icmp_blocked":
        ev = o.info["icmp"]
        return _t(f"{path} 접속 실패. {ev['from']} 이(가) 전달할 수 없다고 알렸습니다({ICMP_TEXT[ev['kind']]}).",
                  ["그 장비가 왜 막거나 전달하지 못했는지. 장비의 정책과 라우팅을 봐야 합니다."],
                  [_step(f"{ev['from']} 장비의 정책과 라우팅 확인"), capture_both])
    if k == "synack_not_acked":
        return _t(f"{path} 접속 실패. 서버는 수락했지만 클라이언트의 확인이 없습니다.",
                  ["수락 응답이 클라이언트까지 갔는지. 클라이언트 쪽에서도 캡처해야 알 수 있습니다."],
                  [_step("돌아오는 경로가 가는 경로와 같은지(비대칭 라우팅) 확인"), capture_both])
    if k == "client_wide":
        return _t(f"{t.client} 에서 나가는 접속이 서버 {o.info['count']}곳에서 모두 응답이 없습니다.",
                  ["서버들의 문제일 가능성은 낮지만, 어느 구간에서 막혔는지는 이 캡처로 알 수 없습니다."],
                  [_step(f"{t.client} 의 기본 게이트웨이, 정책, NAT 를 먼저 확인"), command("sniffer", t.client, t.server)])
    if k == "many_ports":
        return _t(f"{t.client} 이(가) {t.server} 의 서로 다른 포트 {o.info['count']}개에 접속하려다 실패했습니다.",
                  ["포트 점검이나 스캔인지, 서버가 꺼져 여러 서비스가 함께 실패한 것인지"],
                  [_step(f"{t.client} 이(가) 어떤 장비이고 점검 도구를 돌렸는지 확인"), command("sniffer", t.client, t.server)])
    if k == "many_hosts":
        return _t(f"{t.client} 이(가) 서버 {o.info['count']}곳에 접속하려 했지만 응답이 없습니다.",
                  ["네트워크 점검이나 스캔인지, 실제 업무 접속이 실패한 것인지"],
                  [_step(f"{t.client} 에서 어떤 프로그램이 접속하는지 확인(Windows)", "netstat -ano | findstr SYN_SENT")])
    if k == "one_way":
        return _t(f"{path} 통신이 한쪽 방향만 보입니다.",
                  ["연결이 정상인지. 반대 방향 패킷이 이 캡처에 없습니다."],
                  [_step("오가는 경로가 다른지(비대칭 라우팅), 캡처 필터가 한쪽만 잡는지 확인"), capture_both])

    if k == "dns_no_response":
        dead = o.info.get("server_dead")
        title = f"DNS 서버 {t.server} 이(가) {t.client} 의 질의에 답하지 않습니다 ({name}{more})." if dead else \
            f"DNS 서버 {t.server} 이(가) 일부 이름에만 답하지 않습니다 ({name}{more})."
        if unsure:
            late = o.info.get("seconds")
            title = f"DNS 질의 {name}{more} 에 대한 답이 보이지 않습니다." + (
                f" 다른 질의로 이름을 얻기까지 {late:.1f}초 늦어졌습니다." if late else "")
        return _t(title, [_WHERE_DROPPED], [nslookup, command("sniffer", t.client, t.server, 53)])
    if k in ("dns_servfail", "dns_refused"):
        code = "SERVFAIL" if k == "dns_servfail" else "REFUSED"
        cause = "DNS 서버가 왜 실패했는지(상위 DNS 무응답, DNSSEC 오류 등)" if k == "dns_servfail" else \
            "DNS 서버가 왜 거절했는지(허용 목록, 재귀 조회 금지 등)"
        return _t(f"{name} 이름 해석 실패. DNS 서버 {t.server} 이(가) {code} 로 답했습니다.", [cause],
                  [nslookup, _step(f"DNS 서버 {t.server} 의 로그와 상위 DNS 상태 확인")])
    if k == "dns_nxdomain":
        return _t(f"{name} 이름 해석 실패. DNS 서버 {t.server} 이(가) 없는 이름이라고 답했습니다.",
                  ["이름을 잘못 적은 것인지, DNS 에 등록이 빠진 것인지"],
                  [_step("이름 철자와 DNS 등록 여부 확인"), nslookup])
    if k == "dns_slow" and o.info.get("lost"):
        return _t(f"{name}{more} 이름 해석이 {o.info['seconds']:.1f}초 늦어졌습니다. DNS 서버 {t.server} 로 보낸 질의나 그 답이 사라져 다시 물었습니다.",
                  ["질의가 사라졌는지 답이 사라졌는지, 어느 구간이나 장비에서 버려졌는지"],
                  [command("sniffer", t.client, t.server, 53), nslookup])
    if k == "dns_slow":
        return _t(f"{name}{more} 이름 해석이 느립니다. DNS 서버 {t.server} 의 답까지 {o.info['seconds']:.1f}초 걸렸습니다.",
                  ["DNS 서버가 느린 것인지, 상위 DNS 나 경로가 느린 것인지"], [nslookup])
    if k == "udp_icmp":
        ev = o.info["icmp"]
        what = "DNS 질의 실패" if t.dport == 53 else "UDP 통신 실패"
        return _t(f"{path} {what}. {ev['from']} 이(가) 전달할 수 없다고 알렸습니다({ICMP_TEXT[ev['kind']]}).",
                  ["그 장비나 서버가 왜 전달하지 못했는지"], [_step(f"{t.server} 의 UDP {t.dport} 서비스와 경로의 정책 확인")])
    if k == "udp_no_response":
        return _t(f"{path} (UDP) 요청에 답이 없습니다.",
                  [_WHERE_DROPPED, "서버가 인증 값이 틀린 요청을 일부러 무시한 것인지"], [capture_both])
    if k == "ping_no_reply":
        return _t(f"{t.client} → {t.server} 핑에 답이 없거나 일부만 왔습니다.",
                  ["서버가 꺼졌는지, 핑만 막아 둔 것인지. 핑 무응답만으로 장애라고 할 수 없습니다."],
                  [command("sniffer", t.client, t.server)])

    if k == "tls_alert":
        frm = "클라이언트" if o.info["alert_from"] == "c" else "서버"
        hint = {
            "certificate_expired": "서버 인증서의 만료일과 클라이언트 PC 의 시계 확인",
            "unknown_ca": "서버가 중간 인증서까지 보내는지, 방화벽의 SSL 검사 인증서가 클라이언트에 설치됐는지 확인",
            "protocol_version": "양쪽이 허용하는 TLS 버전 비교",
            "handshake_failure": "양쪽이 허용하는 암호 방식과 TLS 버전 비교",
            "unrecognized_name": "서버에 그 도메인 설정이 있는지 확인",
        }.get(o.info["alert"], "알림을 보낸 쪽의 TLS 설정과 로그 확인")
        return _t(f"{path} TLS 협상 실패. {frm} 쪽에서 {o.info['alert']} 오류로 거절했습니다.",
                  ["양쪽 설정 중 어느 쪽을 고쳐야 하는지",
                   "중간 장비가 TLS 를 대신 처리하고 있다면 실제로 거절한 것은 그 장비일 수 있습니다."],
                  [_step(hint), openssl])
    if k == "tls_wrong_protocol":
        return _t(f"{path} TLS 협상 실패. 이 포트는 TLS 가 아닌 HTTP 로 답합니다.",
                  ["접속 주소(https/포트)가 잘못된 것인지, 서버 설정이 잘못된 것인지"], [openssl])
    if k.startswith("tls_"):
        tail = {
            "tls_reset": "TLS 시작 직후 연결이 강제로 끊겼습니다.",
            "tls_closed": "서버가 TLS 시작 요청에 답하지 않고 연결을 닫았습니다.",
            "tls_no_reply": "TLS 시작 요청에 서버의 답이 없습니다.",
            "tls_unfinished": "서버가 답한 뒤 협상이 끝나기 전에 연결이 끊겼습니다.",
        }[k]
        cannot = {
            "tls_reset": "도메인(SNI) 차단인지, 서버가 거절한 것인지",
            "tls_closed": "서버가 닫은 이유. 서버 로그가 필요합니다.",
            "tls_no_reply": "서버가 답하지 않은 것인지, 서버의 답이 오다가 버려진 것인지",
            "tls_unfinished": "끊은 이유. 인증서 거부일 수 있지만 TLS 1.3 은 오류 알림도 암호화돼 보이지 않습니다.",
        }[k]
        head = "TLS 협상이 끝나는 모습이 보이지 않습니다." if unsure else "TLS 협상 실패."
        return _t(f"{path} {head} {tail}", [cannot] + ([_WHO_RESET] if k == "tls_reset" else []), [openssl, capture_both])

    if k == "large_packet_stall":
        return _t(f"{path} 연결은 됐지만 {sender}가 보낸 큰 패킷이 전달되지 않습니다. MTU 문제로 보입니다."
                  if o.confidence == "confirmed" else
                  f"{path} 연결은 됐지만 {sender}가 보낸 큰 패킷이 전달되지 않습니다. MTU 문제일 수 있습니다.",
                  ["어느 구간에서 큰 패킷이 버려지는지", "크기 때문인지, 그때부터 모든 패킷이 막힌 것인지"]
                  if o.confidence != "confirmed" else ["ICMP 알림이 보내는 쪽까지 도착했는지"],
                  [command("ping_big", peer), _step("경로에 VPN·터널이 있으면 그 구간의 MTU 와 MSS 조정 설정 확인")])
    if k == "data_not_acked":
        return _t(f"{path} 연결은 됐지만 {sender}가 보낸 데이터가 확인되지 않은 채 멈췄습니다.",
                  [_WHERE_DROPPED, "받는 쪽이 갑자기 멈춘 것인지"], [capture_both])
    if k == "missing_data":
        return _t(f"{path} 연결은 됐지만 {sender}가 보낸 데이터 일부가 도착하지 않아 멈췄습니다.",
                  ["어느 구간에서 빠졌는지", "큰 패킷만 빠지는 MTU 문제인지"], [command("ping_big", peer), capture_both])

    if k == "no_reply":
        tail = "요청을 받고도 서버가 답하지 않습니다." if o.side == "server" else "요청에 답이 없습니다."
        return _t(f"{path} 연결은 됐지만 {tail}", [_WHY_SERVER if o.side == "server" else _WHERE_DROPPED,
                                              "원래 답이 없는 통신인지"], [server_log, capture_both])
    if k == "reset_on_request":
        return _t(f"{path} 연결은 됐지만 요청을 보내자 강제로 끊겼습니다.",
                  ["끊은 이유(유휴 세션 정리, 보안 장비 차단, 서버 프로그램 오류)", _WHO_RESET], [server_log, capture_both])
    if k == "closed_without_reply":
        return _t(f"{path} 서버가 요청에 답하지 않고 연결을 닫았습니다.", [_WHY_SERVER], [server_log])
    if k == "http_error":
        return _t(f"{path} 서버가 HTTP {o.info['code']} 오류로 답했습니다.",
                  ["답한 서버 자체의 오류인지, 그 뒤에 있는 다른 서버의 오류인지"], [server_log])
    if k == "slow_response":
        sec, rtt, fastest = o.info["seconds"], o.info.get("rtt"), o.info.get("fastest")
        if o.info.get("held"):
            return _t(f"{path} 서버의 첫 답이 {sec:.1f}초 걸렸습니다. 일부러 답을 늦추는 통신일 수 있어 느리다고 단정하지 않습니다.",
                      ["서버가 느린 것인지, 새 소식이 생길 때까지 일부러 기다리게 한 것인지. 캡처에서는 같은 모양입니다."],
                      [_step("이 접속이 알림이나 실시간 갱신에 쓰이는 것인지 프로그램 담당자에게 확인"), server_log])
        if unsure:
            return _t(f"{path} 요청을 보내고 첫 답까지 {sec:.1f}초 걸렸습니다.",
                      ["네트워크가 느린지 서버가 느린지. "
                       + ("같은 서버로 간 다른 요청이 없어 비교하지 못했습니다." if o.info.get("har") else "연결 시작부터 캡처해야 비교할 수 있습니다.")], [capture_both])
        beside = f" (네트워크 왕복 {rtt * 1000:.0f} ms)" if rtt is not None else \
            f" (같은 서버의 가장 빠른 요청은 {fastest:.0f} ms)" if fastest is not None else ""
        what = "서버의 첫 답이" if o.info.get("har") else "서버가 첫 답을 만드는 데"
        if o.info.get("db"):
            return _t(f"{path} 서버(DB)가 첫 답을 만드는 데 {sec:.1f}초 걸렸습니다{beside}. 느린 질의일 가능성이 큽니다.",
                      ["질의 자체가 느린 것인지, 다른 작업의 잠금을 기다린 것인지, 일부러 알림을 기다리게 한 것인지"],
                      [_step(f"DB 서버 {t.server} 의 느린 질의 기록과 잠금 대기를 이 시각으로 확인"), server_log])
        return _t(f"{path} {what} {sec:.1f}초 걸렸습니다{beside}.",
                  [_WHY_SERVER, "일부러 늦게 답하는 통신(알림 대기 등)인지. "
                   + ("주소는 비슷하지만 답의 모양은 그렇지 않습니다." if o.info.get("hint") else "그런 흔적은 보이지 않았습니다.")],
                  [server_log])
    if k == "zero_window":
        frm = "서버" if o.side == "server" else "클라이언트"
        return _t(f"{path} 전송이 {o.info['seconds']:.1f}초 멈췄습니다. {frm}가 데이터를 처리하지 못해 받기를 멈췄습니다.",
                  [f"{frm} 프로그램이 왜 데이터를 늦게 읽는지"],
                  [_step(f"{frm}({t.server if o.side == 'server' else t.client})의 CPU·메모리와 프로그램 상태 확인")])
    if k == "loss_stall":
        return _t(f"{path} 전송이 모두 {o.info['seconds']:.1f}초 멈췄습니다({o.info['count']}번). 사라진 패킷을 다시 보내기를 기다린 시간입니다.",
                  ["어느 구간에서 사라졌는지. 양 끝에서 동시에 캡처해야 알 수 있습니다."],
                  [_step("경로에 있는 인터페이스의 오류·드롭 카운터 확인"),
                   command("pathping", t.server)])
    if k == "slow_connect":
        return _t(f"{path} 연결이 {o.info['seconds']:.1f}초 늦어졌습니다. 연결 요청(SYN) {o.info['lost']}개가 답을 받지 못해 다시 보냈습니다.",
                  ["앞선 요청이나 그 답이 경로에서 사라졌는지, 서버가 바빠 받지 못했는지"],
                  [_step(f"서버 {t.server} 의 연결 대기열이 넘쳤는지 확인(Linux)", "nstat -az TcpExtListenDrops TcpExtListenOverflows"),
                   capture_both])
    if k == "peer_silent":
        gone = "서버" if o.info["who"] == "s" else "클라이언트"
        return _t(f"{path} 통신 도중 {gone}의 답이 끊겼습니다.",
                  [f"{gone}가 꺼진 것인지, 중간에서 세션이 정리되거나 길이 끊긴 것인지"],
                  [_step("방화벽의 세션 유지 시간과 그 시각의 세션 종료 로그 확인"), capture_both])
    if k == "transfer_halted":
        return _t(f"{path} {sender}의 전송이 끝나는 모습 없이 조용해졌습니다.",
                  ["다 보낸 것인지 중간에 멈춘 것인지"], [server_log, capture_both])
    if k == "packet_loss":
        return _t(f"{t.client} ↔ {t.server} 사이에서 패킷을 다시 보낸 비율이 {o.info['rate']:.1%} 입니다. 손실이 의심됩니다.",
                  ["어느 구간에서 빠졌는지. 양 끝에서 동시에 캡처해야 알 수 있습니다."],
                  [_step("경로에 있는 인터페이스의 오류·드롭 카운터 확인"),
                   command("pathping", t.server)])
    if k == "high_latency":
        return _t(f"{path} 네트워크 왕복 시간이 {o.info['seconds'] * 1000:.0f} ms 로 깁니다.",
                  ["어느 구간이 느린지. 위성·해외 회선이면 정상일 수 있습니다.", "서버가 연결 수락을 늦게 한 것인지"],
                  [command("pathping", t.server)])
    if k == "reset_mid_transfer":
        by = "클라이언트" if o.info["by"] == "c" else "서버 쪽"
        doing = "보내던" if o.info.get("direction") == "c" else "받던"
        if o.side == "network":
            by = "중간 장비로 보이는 곳"
        return _t(f"{path} 데이터를 {doing} 중 {by}에서 연결을 강제로 끊었습니다.",
                  ["사용자가 취소한 것인지, 프로그램이나 중간 장비가 끊은 것인지"], [server_log, capture_both])
    if k == "har_no_status":
        return _t(f"{clean(o.info['host'])} 요청이 끝났는지 알 수 없습니다. HTTP 상태가 없습니다.",
                  ["접속 실패인지, 사용자 취소인지, 브라우저 확장 프로그램의 차단인지"],
                  [_step("같은 상황에서 패킷 캡처(pcap)를 함께 뜨기")])
    raise KeyError(k)


def security(attack_type: str, src: str) -> dict:
    who = src or "여러 주소"
    title = {
        "PortScan": f"{who} 이(가) 한 서버의 많은 포트에 접속했습니다. 포트 스캔과 비슷한 모양입니다.",
        "Beacon": f"{who} 이(가) 일정한 간격으로 같은 곳에 접속합니다.",
        "BruteForce": f"{who} 의 접속이 짧은 시간에 여러 번 실패했습니다. 로그인 반복 시도와 비슷한 모양입니다.",
        "DDoS": "한 서버로 많은 주소에서 패킷이 몰렸습니다.",
        "DoS": f"{who} 이(가) 한 서버로 작은 패킷을 아주 많이 보냈습니다.",
        "Exfiltration": f"{who} 이(가) 외부로 많은 데이터를 보냈습니다.",
    }.get(attack_type, f"{who}: {attack_type} 규칙에 걸린 통신이 있습니다.")
    return _t(title, ["공격인지 정상 업무인지. 모니터링, 백업, 자동 재시도도 같은 모양을 만듭니다."],
              [_step(f"{who} 이(가) 어떤 장비이고 무엇을 하는 프로그램인지 확인")])


def _t(title: str, cannot_tell: list[str], next_steps: list[dict]) -> dict:
    return {"title": title, "cannot_tell": cannot_tell, "next_steps": next_steps}
