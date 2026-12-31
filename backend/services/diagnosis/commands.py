"""복사용 명령은 모두 여기서 만든다 (docs/security/SECURITY_REQUIREMENTS.md 의 C 와 M).

정해진 틀에 확인한 주소와 포트만 넣는다. 하나라도 확인하지 못하면 명령을 만들지 않는다.
"""
from __future__ import annotations

import ipaddress
import re
from typing import NamedTuple

from services.diagnosis.messages import CATALOG, KO, Msg, say


class _Template(NamedTuple):
    where: str              # fortigate | linux_server | linux | windows
    text: str               # 무엇을 하는지 (문구 키)
    command: str            # 바뀌는 자리는 주소(ip, peer)와 port, 둘을 합친 endpoint 뿐이다
    notices: tuple = ()
    stop: str = ""
    only_v4: bool = False
    connects: bool = False  # 그 주소로 직접 접속하는 명령. 거르기만 하는 명령(sniffer, tcpdump)과 다르다


_CAPTURE = ("notice.capture", "notice.nat")
_TEMPLATES = {
    # 앞줄은 끄기, 지우기, 필터, 준비만 하고 실제로 시작하는 줄이 맨 뒤에 온다 (M3)
    "policy_flow": _Template("fortigate", "step.policy_flow",
                             "diagnose debug disable\ndiagnose debug flow filter clear\ndiagnose debug flow filter addr {ip}\n"
                             "diagnose debug flow filter port {port}\ndiagnose debug flow trace start 100\ndiagnose debug enable",
                             ("notice.debug_flow",), "diagnose debug flow trace stop\ndiagnose debug disable", True),
    "sniffer": _Template("fortigate", "step.sniffer",
                         "diagnose sniffer packet any 'host {ip} and host {peer} and port {port}' 4 100 a", _CAPTURE),
    "sniffer_hosts": _Template("fortigate", "step.sniffer",
                               "diagnose sniffer packet any 'host {ip} and host {peer}' 4 100 a", _CAPTURE),
    "recapture": _Template("fortigate", "step.recapture",
                           "diagnose sniffer packet any 'host {ip} and host {peer} and port {port}' 6 1000 a", _CAPTURE),
    "recapture_host": _Template("fortigate", "step.recapture", "diagnose sniffer packet any 'host {ip}' 6 1000 a", _CAPTURE),
    "recapture_blank": _Template("fortigate", "step.recapture_blank", "diagnose sniffer packet any 'host <PC IP>' 6 1000 a", _CAPTURE),
    "tcpdump": _Template("linux_server", "step.server_dump",
                         "tcpdump -c 100 -ni any host {ip} and host {peer} and tcp port {port}", _CAPTURE),
    "tcpdump_udp": _Template("linux_server", "step.server_dump",
                             "tcpdump -c 100 -ni any host {ip} and host {peer} and udp port {port}", _CAPTURE),
    "connect": _Template("windows", "step.connect", "Test-NetConnection -ComputerName {ip} -Port {port}", connects=True),
    "ping_big": _Template("windows", "step.ping_big", "ping -f -l 1472 {ip}", connects=True),
    "ping_big6": _Template("windows", "step.ping_big", "ping -6 -l 1452 {ip}", connects=True),
    "openssl": _Template("linux", "step.openssl", "openssl s_client -connect {endpoint}", connects=True),
    "nslookup": _Template("windows", "step.nslookup", f"nslookup '{KO['step.nslookup.blank']}' {{ip}}", connects=True),
    "pathping": _Template("windows", "step.pathping", "pathping -n {ip}", connects=True),
    "listening": _Template("linux_server", "step.listening", "ss -ltn 'sport = :{port}'"),
    "syn_sent": _Template("windows", "step.syn_sent", "netstat -ano | findstr SYN_SENT"),
    "listen_queue": _Template("linux_server", "step.listen_queue", "nstat -az TcpExtListenDrops TcpExtListenOverflows"),
}
_ADDRESS_RE = re.compile(r"[0-9a-f.:]{2,45}")


# 한 대의 장비를 가리키지 않거나 명령을 실행하는 컴퓨터 자신을 가리키는 주소.
# 파이썬 버전마다 ipaddress 의 분류가 조금씩 달라 직접 적는다
_NOT_A_HOST = [ipaddress.IPv4Network((0, 8))] + [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "::/96", "ff00::/8")]
_MAPPED = ipaddress.ip_network("::ffff:0:0/96")
_LINK_LOCAL = ipaddress.ip_network("fe80::/10")


def address(value) -> str | None:
    """주소로 해석해 표준 표기로 다시 쓴 값. 주소가 아니거나 다른 글자가 남으면 None."""
    try:
        text = str(ipaddress.ip_address(value)) if isinstance(value, str) else ""
    except ValueError:
        return None
    return text if _ADDRESS_RE.fullmatch(text) else None


def host_address(value) -> str | None:
    """명령에 넣을 수 있는 주소: 장비 한 대를 가리키는 것만."""
    text = address(value)
    if text is None:
        return None
    ip = ipaddress.ip_address(text)
    if ip.version == 6 and ip in _MAPPED:
        ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None if any(ip.version == n.version and ip in n for n in _NOT_A_HOST) else text


def step(text: Msg, command: str = "", status: str = "none", where: str = "", stop: str = "", notices=()) -> dict:
    """다음에 할 일 하나. status: ok = 명령 있음, none = 원래 명령이 없는 일, blocked = 값을 확인하지 못해 만들지 않음."""
    return {"text": text, "command": command, "command_status": status, "where": where,
            "stop_command": stop, "notices": list(notices)}


def in_language(text: str, lang: str) -> str:
    """명령에서 사람이 채울 자리의 이름을 그 언어로 바꾼다. 화면의 say.ts 에도 같은 규칙이 있다."""
    return text.replace(KO["step.nslookup.blank"], CATALOG[lang]["step.nslookup.blank"])


def command(name: str, ip=None, peer=None, port=None, **words) -> dict:
    """틀에 있는 자리의 값을 모두 여기서 다시 확인한다. words 는 설명 문장에 들어갈 값이다."""
    if name == "ping_big" and ":" in (address(ip) or ""):
        name = "ping_big6"
    t = _TEMPLATES[name]
    text = say(t.text, **words)
    values = {"ip": host_address(ip), "peer": host_address(peer)}
    # 포트가 없는 통신은 값이 0 으로 오므로 0 은 확인 실패다
    values["port"] = port if type(port) is int and 1 <= port <= 65535 else None
    v6 = ":" in (values["ip"] or "")
    needed = {"ip", "port"} if "{endpoint}" in t.command else {k for k in values if "{" + k + "}" in t.command}
    bad_address = any(values[k] is None for k in needed - {"port"}) or t.only_v4 and v6
    bad_port = "port" in needed and values["port"] is None
    if bad_address or bad_port:
        reason = "notice.blocked" if not bad_port else "notice.blocked_both" if bad_address else "notice.blocked_port"
        return step(text, status="blocked", where=t.where, notices=[say(reason)])
    if t.connects and v6 and ipaddress.ip_address(values["ip"]) in _LINK_LOCAL:
        return step(text, status="blocked", where=t.where, notices=[say("notice.link_local")])
    # 대괄호는 셸에서 다른 뜻이 있어 따옴표로 감싼다
    values["endpoint"] = f"'[{values['ip']}]:{values['port']}'" if v6 else f"{values['ip']}:{values['port']}"
    return step(text, t.command.format(**values), "ok", t.where, t.stop, [say(n) for n in t.notices])
