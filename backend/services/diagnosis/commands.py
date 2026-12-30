"""복사용 명령은 모두 여기서 만든다 (docs/security/SECURITY_REQUIREMENTS.md 의 C 와 M).

정해진 틀에 확인한 주소와 포트만 넣는다. 하나라도 확인하지 못하면 명령을 만들지 않는다.
"""
from __future__ import annotations

import ipaddress
import re
from typing import NamedTuple

from services.diagnosis.messages import Msg, say


class _Template(NamedTuple):
    where: str              # fortigate | linux_server | linux | windows
    text: str               # 무엇을 하는지 (문구 키)
    command: str            # 바뀌는 자리는 주소(ip, peer, host)와 port 뿐이다
    notices: tuple = ()
    stop: str = ""
    only_v4: bool = False


_CAPTURE, _DUMP = ("notice.capture",), ("notice.capture", "notice.nat")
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
                         "tcpdump -c 100 -ni any host {ip} and host {peer} and tcp port {port}", _DUMP),
    "tcpdump_udp": _Template("linux_server", "step.server_dump",
                             "tcpdump -c 100 -ni any host {ip} and host {peer} and udp port {port}", _DUMP),
    "connect": _Template("windows", "step.connect", "Test-NetConnection -ComputerName {ip} -Port {port}"),
    "ping_big": _Template("windows", "step.ping_big", "ping -f -l 1472 {ip}"),
    "ping_big6": _Template("windows", "step.ping_big", "ping -6 -l 1452 {ip}"),
    "openssl": _Template("linux", "step.openssl", "openssl s_client -connect {host}:{port}"),
    "nslookup": _Template("windows", "step.nslookup", "nslookup '<도메인>' {ip}"),
    "pathping": _Template("windows", "step.pathping", "pathping -n {ip}"),
    "listening": _Template("linux_server", "step.listening", "ss -ltn 'sport = :{port}'"),
    "syn_sent": _Template("windows", "step.syn_sent", "netstat -ano | findstr SYN_SENT"),
    "listen_queue": _Template("linux_server", "step.listen_queue", "nstat -az TcpExtListenDrops TcpExtListenOverflows"),
}
_ADDRESS_RE = re.compile(r"[0-9a-f.:]{2,45}")


def address(value) -> str | None:
    """주소로 해석해 표준 표기로 다시 쓴 값. 주소가 아니거나 다른 글자가 남으면 None."""
    try:
        text = str(ipaddress.ip_address(value)) if isinstance(value, str) else ""
    except ValueError:
        return None
    return text if _ADDRESS_RE.fullmatch(text) else None


def step(text: Msg, command: str = "", status: str = "none", where: str = "", stop: str = "", notices=()) -> dict:
    """다음에 할 일 하나. status: ok = 명령 있음, none = 원래 명령이 없는 일, blocked = 값을 확인하지 못해 만들지 않음."""
    return {"text": text, "command": command, "command_status": status, "where": where,
            "stop_command": stop, "notices": list(notices)}


def command(name: str, ip=None, peer=None, port=None, **words) -> dict:
    """틀에 있는 자리의 값을 모두 여기서 다시 확인한다. words 는 설명 문장에 들어갈 값이다."""
    if name == "ping_big" and ":" in (address(ip) or ""):
        name = "ping_big6"
    t = _TEMPLATES[name]
    text = say(t.text, **words)
    values = {"ip": address(ip), "peer": address(peer)}
    # 포트가 없는 통신은 값이 0 으로 오므로 0 은 확인 실패다
    values["port"] = port if type(port) is int and 1 <= port <= 65535 else None
    values["host"] = f"[{values['ip']}]" if values["ip"] and ":" in values["ip"] else values["ip"]
    needed = [k for k in values if "{" + k + "}" in t.command]
    if any(values[k] is None for k in needed) or t.only_v4 and ":" in values["ip"]:
        return step(text, status="blocked", where=t.where, notices=[say("notice.blocked")])
    return step(text, t.command.format(**{k: values[k] for k in needed}), "ok", t.where, t.stop, [say(n) for n in t.notices])
