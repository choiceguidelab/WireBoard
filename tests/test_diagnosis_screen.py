# -*- coding: utf-8 -*-
"""첫 화면에 필요한 API 항목과 복사용 명령의 보안 기준(docs/security/SECURITY_REQUIREMENTS.md 의 C, M, 확인 표)."""
import ast
import json
import re
import struct
from pathlib import Path

import pytest
from test_diagnosis import (  # noqa: F401
    ALERT, C, D, GET, OK200, RST, S, SYN, T0, Cap, Conn, _check_messages, client_hello, dns, only, run, web,
)
from test_diagnosis_lost import late_syn

from services.diagnosis.commands import _TEMPLATES, command
from services.diagnosis.messages import CATALOG, EN, KO, render, say
from services.diagnosis.wording import clean

SOURCE = Path(__file__).parent.parent / "backend" / "services"
V6 = "2001:db8::20"


def failed(out):
    return [f for f in out["findings"] if f["category"] == "failure"]


# ── 문구 ─────────────────────────────────────────────────────────────────────

class TestCatalog:
    def test_same_keys_and_values_in_both_languages(self):
        assert list(KO) == list(EN)
        for key in KO:
            assert set(re.findall(r"\{(\w+)", KO[key])) == set(re.findall(r"\{(\w+)", EN[key])), key
            assert not re.search("[가-힣]", EN[key]), key

    def test_code_and_catalog_agree(self):
        """코드가 쓰는 키는 모두 있고, 아무도 쓰지 않는 문구는 없다."""
        code = "\n".join(p.read_text(encoding="utf-8") for d in ("diagnosis", "parser") for p in (SOURCE / d).glob("*.py"))
        used = set(re.findall(r'"((?:why|ev|rst|held|cannot|step|notice|limit|search|who|path|names|har|by|security)\.[\w.]+)"', code))
        assert not {k for k in used if k not in KO and k + ".title" not in KO}
        built = ("where.", "icmp.", "by.", "security.", "step.tls.", "cannot.tls_", "why.dns_")
        assert not {k for k in KO if k not in used and not k.startswith(built) and ".title" not in k}

    def test_no_sentences_outside_the_catalog(self):
        for p in (SOURCE / "diagnosis").glob("*.py"):
            tree = ast.parse(p.read_text(encoding="utf-8"))
            docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
            logs = {id(a) for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(getattr(n.func, "value", None), "id", "") == "logger"
                    for a in n.args}
            for n in ast.walk(tree):
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs | logs:
                    assert not re.search("[가-힣]", n.value.replace("<도메인>", "")), (p.name, n.lineno, n.value)

    @pytest.mark.parametrize("n,want", [(1, "1 packet was"), (3, "3 packets were")])
    def test_plural(self, n, want):
        assert want in render("en", "limit.snaplen", {"n": n})

    def test_format(self):
        params = json.loads(json.dumps(say("why.promised", total=1500000, left=1000).as_json()))["params"]
        assert "1,500,000" in render("en", "why.promised", params)
        assert "3.6%" in render("en", "why.loss", {"total": 1037, "n": 37, "rate": 37 / 1037})
        assert set(CATALOG) == {"ko", "en"}


# ── 명령 (C, M) ──────────────────────────────────────────────────────────────

GOOD = {"ip": "192.0.2.10", "peer": "198.51.100.20", "port": 443, "client": "192.0.2.10", "server": S}
EVIL = ["'", '"', "`", ";", "|", "&", "$(x)", "%x%", "\n", "\r\nreboot", "\t", "\u202e", "\u200b", "\u2028", " ", "\0", "<b>", "=1+1"]


class TestCommandRules:
    @pytest.mark.parametrize("name", list(_TEMPLATES))
    def test_only_checked_values_enter_the_template(self, name):
        t = _TEMPLATES[name]
        ok = command(name, **GOOD)
        assert ok["command_status"] == "ok" and ok["where"] in ("fortigate", "linux_server", "linux", "windows")
        want = t.command.replace("{ip}", "192.0.2.10").replace("{endpoint}", "192.0.2.10:443").replace("{peer}", S).replace("{port}", "443")
        assert ok["command"] == want and not ok["command"].endswith("\n") and not ok["stop_command"].endswith("\n")
        assert ("{" not in ok["command"]) and (name == "policy_flow" or "\n" not in ok["command"])
        assert set(re.findall(r"\{(\w+)\}", t.command)) <= {"ip", "peer", "endpoint", "port"}

    @pytest.mark.parametrize("name", list(_TEMPLATES))
    @pytest.mark.parametrize("bad", ["", None, 3405803856, "host", "999.1.1.1", "192.0.2.1/24", "fe80::1%eth0", "x;reboot", "::1]:1",
                                     "１９２.0.2.1", "192.0.2.01", *(f"192.0.2.1{x}" for x in EVIL), *(f"{x}192.0.2.1" for x in EVIL)])
    def test_bad_address_blocks_the_whole_command(self, name, bad):
        t = _TEMPLATES[name].command
        for slot, holes in (("ip", ("{ip}", "{endpoint}")), ("peer", ("{peer}",))):
            got = command(name, **{**GOOD, slot: bad})
            if any(h in t for h in holes):
                assert (got["command"], got["stop_command"], got["command_status"]) == ("", "", "blocked"), (name, slot)
                assert [m.key for m in got["notices"]] == ["notice.blocked"]
            else:
                assert got["command_status"] == "ok"

    @pytest.mark.parametrize("name", list(_TEMPLATES))
    @pytest.mark.parametrize("port", [0, -1, 65536, 10 ** 9, None, True, 443.0, "443", "443; reboot", "4\n43"])
    def test_bad_port_blocks_the_whole_command(self, name, port):
        got = command(name, **{**GOOD, "port": port})
        assert bool(got["command"]) == (not re.search("{port}|{endpoint}", _TEMPLATES[name].command))
        if not got["command"]:
            assert [m.key for m in got["notices"]] == ["notice.blocked_port"]
            assert [m.key for m in command(name, **{**GOOD, "ip": "x", "port": port})["notices"]] == [
                "notice.blocked_both" if name != "listening" else "notice.blocked_port"]

    @pytest.mark.parametrize("name", [n for n, t in _TEMPLATES.items() if re.search("{ip}|{peer}|{endpoint}", t.command)])
    @pytest.mark.parametrize("ip", ["0.0.0.0", "0.1.2.3", "127.0.0.1", "127.9.9.9", "224.0.0.1", "239.255.255.250", "255.255.255.255", "::", "::1",
                                    "ff02::1", "ff0e::1:2", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::ffff:224.0.0.1", "::127.0.0.1"])
    def test_addresses_that_are_not_one_device(self, name, ip):
        for slot in ("ip", "peer"):
            if slot == "ip" or "{peer}" in _TEMPLATES[name].command:
                got = command(name, **{**GOOD, slot: ip})
                assert (got["command"], got["command_status"], got["notices"][0].key) == ("", "blocked", "notice.blocked"), slot

    @pytest.mark.parametrize("ip", ["192.0.2.0", "198.51.100.255", "203.0.113.1", "2001:db8::1", "169.254.10.20"])
    def test_ordinary_addresses(self, ip):
        assert command("sniffer_hosts", ip, S)["command_status"] == command("pathping", ip)["command_status"] == "ok"

    def test_link_local(self):
        """거르기만 하는 명령에는 쓸모가 있지만, 직접 접속하는 명령은 네트워크 카드까지 적어야 동작한다."""
        for name in ("sniffer", "sniffer_hosts", "recapture_host", "tcpdump"):
            assert "fe80::1" in command(name, "fe80::1", "fe80::2", 443)["command"]
        for name in ("connect", "ping_big", "openssl", "nslookup", "pathping"):
            got = command(name, "fe80::1", port=443)
            assert (got["command"], got["command_status"], got["notices"][0].key) == ("", "blocked", "notice.link_local")

    @pytest.mark.parametrize("port", [1, 65535])
    def test_port_limits(self, port):
        assert command("connect", S, port=port)["command"].endswith(f" {port}")

    def test_only_read_only_commands(self):
        allowed = ("diagnose sniffer packet any ", "diagnose debug ", "tcpdump -c 100 ", "Test-NetConnection ", "ping -", "openssl s_client ",
                   "nslookup ", "pathping ", "ss -ltn ", "netstat ", "nstat ")
        for t in _TEMPLATES.values():
            for line in (t.command + ("\n" + t.stop if t.stop else "")).split("\n"):
                assert line.startswith(allowed), line
            if "sniffer" in t.command:
                assert re.search(r" (4 100|6 1000) a$", t.command)

    def test_captures_explain_how_to_stop(self):
        for name, t in _TEMPLATES.items():
            if "sniffer" in t.command or "tcpdump" in t.command:
                keys = [m.key for m in command(name, **GOOD)["notices"]]
                assert keys == ["notice.capture", "notice.nat"]

    def test_debug_flow_bundle(self):
        """M1~M6: 줄 수와 순서가 고정이고, 켜는 줄이 맨 뒤이며, 끄는 명령은 따로 준다."""
        got = command("policy_flow", S, port=443)
        assert got["command"] == ("diagnose debug disable\ndiagnose debug flow filter clear\ndiagnose debug flow filter addr 198.51.100.20\n"
                                  "diagnose debug flow filter port 443\ndiagnose debug flow trace start 100\ndiagnose debug enable")
        assert got["stop_command"] == "diagnose debug flow trace stop\ndiagnose debug disable"
        assert [m.key for m in got["notices"]] == ["notice.debug_flow"]

    def test_debug_flow_is_not_made_for_ipv6(self):
        got = command("policy_flow", V6, port=443)
        assert (got["command"], got["stop_command"], got["command_status"]) == ("", "", "blocked")


def pcapng(cap):
    def block(kind, body):
        body += bytes(-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 65535))
    for ts, p in sorted(cap.pkts, key=lambda x: x[0]):
        us = round(ts * 1e6)
        out += block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(p), len(p)) + p)
    return out


def text_log(cap):
    """FortiGate sniffer verbose 6 모양의 글자 로그."""
    out = []
    for ts, p in sorted(cap.pkts, key=lambda x: x[0]):
        out.append(f"{ts - T0:.6f} port1 in 192.0.2.10.50000 -> 198.51.100.20.443: psh 1 ack 1")
        for i in range(0, len(p), 16):
            row = p[i:i + 16].hex()
            out.append(f"0x{i:04x}\t " + " ".join(row[j:j + 4] for j in range(0, len(row), 4)) + "\t................")
        out.append("")
    return "\n".join(out).encode()


NAMES = [x + "a" for x in ("'", '"', "`", ";", "|", "&", "$(x)", "%x%")] + [
    "a\nreboot", "a\r\n[결론] 정상", "<b>a</b>", "<img src=x>", "=1+1", "+1", "@x", "a\u202eb", "a\u200bb", "a\u2028b", "x" * 60]


class TestTableOfHostileNames:
    """확인 표: 이름 자리에 무엇을 넣어도 명령에는 나타나지 않고, 보이지 않는 글자는 보이게 바뀐다."""

    def check(self, out, name):
        fs = failed(out)
        assert fs, out
        for f in fs:
            for s in f["next_steps"]:
                for text in (s["command"], s["stop_command"]):
                    rest = re.sub(r"<도메인>|<PC IP>|\d+\.\d+\.\d+\.\d+", "", text)
                    assert name not in rest and "reboot" not in text and rest.isprintable() or "debug" in text
                    assert text.count("\n") in ((5,) if s["stop_command"] and text == s["command"] else (1,) if text else (0,)) or "\n" not in text
        shown = json.dumps(out, ensure_ascii=False).replace("\\\\", "")
        assert not any(ch in shown for ch in "\u202e\u200b\u2028")
        for f in fs:
            assert all("\n" not in t for t in (f["title"], *f["why"], *f["cannot_tell"], *(e["note"] for e in f["evidence"])))

    @pytest.mark.parametrize("name", NAMES)
    @pytest.mark.parametrize("wrap,file", [(lambda c: c, "t.pcap"), (pcapng, "t.pcapng"), (text_log, "t.txt")])
    def test_packets(self, run, name, wrap, file):  # noqa: F811
        raw = name.encode()
        q = struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + bytes([len(raw)]) + raw + b"\x07example\x03com\0" + struct.pack(">HH", 1, 1)
        cap = Cap()
        for t in (0, 1, 3):
            cap.udp(t, C, 40000, D, 53, q)
        c = Conn(cap, 5, 50001); c.c(5.02, client_hello(raw)); c.s(5.04, ALERT(40)); c.close(5.05)
        c = Conn(cap, 6, 50002, 80); c.c(6.02, b"GET /" + raw + b" HTTP/1.1\r\nHost: " + raw + b"\r\n\r\n")
        c.s(6.05, b"HTTP/1.1 503 " + raw + b"\r\n\r\n"); c.close(6.1)
        out = run(wrap(cap), file)
        assert {"dns_no_response", "tls_alert", "http_error"} <= {f["kind"] for f in failed(out)}
        self.check(out, name)

    @pytest.mark.parametrize("name", NAMES + ["user:pw@example.com"])
    def test_har(self, run, name):  # noqa: F811
        e = [{"startedDateTime": "2026-01-01T00:00:00Z", "time": 50, "serverIPAddress": name, "timings": {"wait": 50, name: 1},
              "request": {"method": name, "url": f"https://{name}/a?token=x", "headers": [{"name": name, "value": name}]},
              "response": {"status": 503, "statusText": name, "headers": [], "content": {"mimeType": name}}}]
        e.append({**e[0], "request": {**e[0]["request"], "url": "https://b.example.com/"}})
        out = run(json.dumps({"log": {"entries": e}}).encode(), "t.har")
        self.check(out, name)           # 주소로 읽을 수 없는 항목은 파서가 건너뛴다
        assert "token" not in json.dumps(out) and "user:pw" not in json.dumps(out)

    def test_long_name_is_cut_and_marked(self):
        assert clean("x" * 10000) == "x" * 120 + "…" and clean("x" * 120) == "x" * 120
        assert len(clean("\u202e" * 10000)) == 121

    @pytest.mark.parametrize("ch,shown", [("\n", "\\n"), ("\u202e", "\\u202e"), ("\u200b", "\\u200b"), ("\u2028", "\\u2028"), ("\x1b", "\\u001b"),
                                          ("\u3164", "\\u3164"), ("\ufeff", "\\ufeff"), ("\U000e0041", "\\U000e0041"), ("\ud800", "\\ud800"),
                                          ("\U000e0100", "\\U000e0100"), ("\U000e01ef", "\\U000e01ef"), ("\U0001d159", "\\U0001d159")])
    def test_invisible_letters_are_shown(self, ch, shown):
        assert clean(f"a{ch}b") == f"a{shown}b"


# ── 다음에 할 일 ─────────────────────────────────────────────────────────────

def no_answer(cap, t=0.0, client=C, server=S, port=443, sp=50000):
    for a in (0, 1, 3):
        cap.tcp(t + a, client, sp, server, port, SYN, 5)


class TestNextSteps:
    def test_fortigate_first_then_server(self, run):  # noqa: F811
        cap = Cap(); no_answer(cap)
        steps = only(run(cap))["next_steps"]
        assert [s["where"] for s in steps] == ["fortigate", "fortigate", "linux_server", "windows"]
        assert "debug flow" in steps[0]["command"] and steps[0]["stop_command"]
        assert steps[2]["command"] == f"tcpdump -c 100 -ni any host {C} and host {S} and tcp port 443"
        assert all(s["command_status"] == "ok" for s in steps)

    def test_order_everywhere(self, run):  # noqa: F811
        """어느 결론에서도 FortiGate 명령 뒤에 서버 명령이 온다."""
        cap = Cap(); no_answer(cap); no_answer(cap, 5, port=8443, sp=50001)
        c = Conn(cap, 10, 50002); c.c(10.1, client_hello(), ack=False); c.s(10.2, flags=RST)
        cap.udp(20, C, 40000, D, 53, dns(1, "a.example.com")); cap.udp(21, C, 40000, D, 53, dns(1, "a.example.com"))
        late_syn(cap, 30, [1, 3], 50003)
        out = run(cap)
        assert len(failed(out)) >= 4
        for f in failed(out):
            where = [s["where"] for s in f["next_steps"]]
            if "fortigate" in where:
                n = where.count("fortigate")
                assert where[:n] == ["fortigate"] * n, f["kind"]

    def test_udp_uses_udp_filter(self, run):  # noqa: F811
        cap = Cap()
        for t in (0, 1, 3):
            cap.udp(t, C, 40000, D, 53, dns(1, "a.example.com"))
        web(cap, 10)
        assert f"tcpdump -c 100 -ni any host {C} and host {D} and udp port 53" in [s["command"] for s in only(run(cap))["next_steps"]]

    def test_no_command_and_blocked_are_different(self, run):  # noqa: F811
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); c.s(.05, OK200.replace(b"200 OK", b"503 No")); c.close(.1)
        log = only(run(cap))["next_steps"][0]
        assert (log["command_status"], log["where"], log["command"], log["notices"]) == ("none", "", "", [])

    def test_har_has_no_commands_and_no_apology(self, run):  # noqa: F811
        e = [{"startedDateTime": "2026-01-01T00:00:00Z", "time": 50, "serverIPAddress": S, "timings": {"wait": 50},
              "request": {"method": "GET", "url": "https://a.example.com/", "headers": []}, "response": {"status": s, "headers": []}}
             for s in (503, 0)]
        for f in run(json.dumps({"log": {"entries": e}}).encode(), "t.har")["findings"]:
            assert {s["command_status"] for s in f["next_steps"]} == {"none"}

    def test_quiet_capture_says_how_to_capture_again(self, run):  # noqa: F811
        cap = Cap(); web(cap)
        assert [s["command"] for s in run(cap)["next_steps"]] == ["diagnose sniffer packet any 'host <PC IP>' 6 1000 a"]

    def test_ipv6_has_no_debug_flow(self):
        from services.diagnosis.model import Obs, Target
        from services.diagnosis.wording import describe
        got = describe(Obs("tcp_no_response", Target("2001:db8::10", 50000, V6, 443, "TCP"), "x", "confirmed"), clients=1, names=[])
        assert [s["where"] for s in got["next_steps"]] == ["fortigate", "linux_server", "windows"]
        assert "[2001:db8::20]:443" in got["title"]


# ── 시각, 일부만 분석 ────────────────────────────────────────────────────────

class TestTime:
    def test_capture_and_finding(self, run):  # noqa: F811
        cap = Cap(); web(cap); no_answer(cap, 100); web(cap, 200, 50010)
        out = run(cap); f = only(out)
        assert out["capture"]["start"] == T0 and out["capture"]["end"] == pytest.approx(T0 + 200.0701, abs=.001)
        assert (f["first_seen"], f["last_seen"]) == (T0 + 100, T0 + 103)

    @pytest.mark.parametrize("before", [0, 120])
    def test_event_inside_a_long_connection(self, run, before):  # noqa: F811
        """연결이 시작된 때가 아니라 일이 있던 때를 적는다. 저장되지 않은 뒷부분도 같다."""
        cap = Cap(); c = Conn(cap, dp=80); t = 1.0
        for _ in range(before):
            c.c(t, GET); c.s(t + .02, OK200); t += 1
        c.c(500, GET); c.s(504, OK200); c.close(900)
        f = only(run(cap))
        assert f["kind"] == "slow_response"
        assert f["first_seen"] == pytest.approx(T0 + 500, abs=.1) and f["last_seen"] == pytest.approx(T0 + 504, abs=.1)

    def test_reused_port(self, run):  # noqa: F811
        """포트를 다시 쓴 세션에서도 문제가 있던 연결의 시각만 적는다."""
        cap = Cap(); no_answer(cap); c = Conn(cap, 300, 50000, 80, server="203.0.113.5"); c.close(301)
        for a in (0, 1, 3):
            cap.tcp(600 + a, C, 50001, S, 443, SYN, 5)
        web(cap, 700, 50002)
        c = Conn(cap, 900, 50000, 443); c.c(900.1, client_hello()); c.s(900.2, ALERT(40)); c.close(900.3)
        seen = {f["kind"]: (f["first_seen"] - T0, f["last_seen"] - T0) for f in failed(run(cap))}
        assert seen["tcp_no_response"] == (0, 603) and seen["tls_alert"][0] == pytest.approx(900.1, abs=.01)

    def test_many_sessions(self, run):  # noqa: F811
        cap = Cap()
        for i in range(4):
            no_answer(cap, i * 50, client=f"192.0.2.{10 + i}")
        f = only(run(cap))
        assert (f["first_seen"], f["last_seen"]) == (T0, T0 + 153)
        assert f["clients"] == [f"192.0.2.{10 + i}" for i in range(4)] and f["servers"] == [S]

    def test_unknown_when_the_file_has_no_date(self, run):  # noqa: F811
        cap = Cap(); no_answer(cap)
        out = run(text_log(cap), "t.txt")
        assert out["capture"] == {"start": None, "end": None} and only(out)["first_seen"] is None

    @pytest.mark.parametrize("started,known", [("2026-01-01T00:00:00Z", True), ("", False), ("x", False)])
    def test_har(self, run, started, known):  # noqa: F811
        e = [{"startedDateTime": started, "time": 50, "timings": {"wait": 50}, "response": {"status": 503, "headers": []},
              "request": {"method": "GET", "url": "https://a.example.com/", "headers": []}}]
        out = run(json.dumps({"log": {"entries": e}}).encode(), "t.har")
        assert (out["capture"]["start"] is not None) == known == (only(out)["first_seen"] is not None)


class TestPartial:
    def diagnose(self, cap, query=None, **stats):
        from services.diagnosis import diagnose
        from services.parser.pcap_parser import PcapParser
        from store.session_store import ParsedCapture
        sessions, pkts = PcapParser().parse(cap.bytes())
        out = diagnose(ParsedCapture(sessions=sessions, source_type="pcap", packet_map=pkts, capture_stats=stats), query)
        _check_messages(out)
        return out

    def test_session_limit(self):
        cap = Cap(); web(cap)
        out = self.diagnose(cap, dropped_flow_packets=5)
        assert out["partial"] and out["status"] == "inconclusive"
        assert [x["key"] for x in out["limits"] if x["partial"]] == ["limit.dropped"]

    def test_found_problem_stays(self):
        cap = Cap(); no_answer(cap)
        out = self.diagnose(cap, dropped_flow_packets=5)
        assert out["partial"] and out["status"] == "problem"

    def test_the_capture_itself_is_not_partial(self, run):  # noqa: F811
        """중복 제거나 캡처 전에 시작된 연결은 한도가 아니다."""
        cap = Cap(); web(cap); c = Conn(cap, dp=80, sp=50009, handshake=False); c.c(1, GET); c.s(1.1, OK200); c.close(2)
        cap.pkts += [(t + .00005, p) for t, p in cap.pkts]
        out = run(cap)
        assert out["limits"] and not out["partial"]

    def test_not_found_in_a_partial_capture_is_undecided(self):
        cap = Cap(); web(cap)
        assert self.diagnose(cap, "192.0.2.77", dropped_flow_packets=5)["search"]["result"] == "inconclusive"
        assert self.diagnose(cap, "192.0.2.77")["search"]["result"] == "not_in_capture"


# ── 신고 주소 찾기 ───────────────────────────────────────────────────────────

@pytest.fixture
def ask(api_client):
    def _ask(cap, *queries, name="t.pcap"):
        data = cap.bytes() if isinstance(cap, Cap) else cap
        j = api_client.post("/api/upload", files={"file": (name, data)}).json()
        out = []
        for q in queries:
            r = api_client.get(f"/api/diagnosis/{j['upload_id']}", params={"q": q}, headers={"X-Upload-Token": j["capture_token"]})
            assert r.status_code == 200, r.text
            _check_messages(r.json())
            out.append(r.json())
        return out
    return _ask


class TestSearch:
    def capture(self):
        cap = Cap()
        for i in range(3):
            no_answer(cap, i, client=f"192.0.2.{10 + i}")
        web(cap, 5, client="192.0.2.30", server="203.0.113.80")
        return cap

    def test_every_address_in_a_group(self, ask):
        for out in ask(self.capture(), "192.0.2.10", "192.0.2.11", " 192.0.2.12 ", S, f"{S}:443", f"https://{S}/login"):
            s = out["search"]
            assert s["result"] == "finding" and [out["findings"][i]["kind"] for i in s["findings"]] == ["tcp_no_response"]

    def test_traffic_without_problems(self, ask):
        for out in ask(self.capture(), "192.0.2.30", "203.0.113.80", "203.0.113.80:80"):
            assert (out["search"]["result"], out["search"]["findings"], out["search"]["sessions"]) == ("no_problem", [], 1)
            assert out["status"] == "problem"       # 다른 통신의 문제를 이 신고의 원인처럼 말하지 않는다

    def test_not_in_capture(self, ask):
        """192.0.2.1 은 192.0.2.10 과 다르다."""
        for q, out in zip(qs := ["192.0.2.1", "192.0.2.100", f"{S}:8443", V6], ask(self.capture(), *qs)):
            s = out["search"]
            assert s["result"] == "not_in_capture" and not s["findings"], q
            assert s["next_steps"][0]["command_status"] == "ok"

    @pytest.mark.parametrize("q", ["x;reboot", "999.1.1.1", "192.0.2.1'", "$(x)", "192.0.2.1\nreboot", "[::1", "http://[", "::::", ":", "/", "%", "a" * 1900,
                                   "\u202e1.2.0.291", "[192.0.2.1]:99999", "192.0.2.10:99999999"])
    def test_strange_letters_never_make_a_command(self, ask, q):
        s = ask(self.capture(), q)[0]["search"]
        assert s["result"] == "unsupported"
        assert [(x["command"], x["command_status"]) for x in s["next_steps"]] == [("", "blocked")]
        assert "\u202e" not in s["title"] and "\n" not in s["title"]

    @pytest.mark.parametrize("q", ["0.0.0.0", "127.0.0.1", "224.0.0.251", "255.255.255.255", "::1", "ff02::1"])
    def test_no_command_for_addresses_that_are_not_one_device(self, ask, q):
        s = ask(self.capture(), q)[0]["search"]
        assert s["result"] == "not_in_capture" and [x["command_status"] for x in s["next_steps"]] == ["blocked"]

    def test_empty_query_is_no_query(self, ask):
        assert all("search" not in o for o in ask(self.capture(), "", "  "))

    def test_too_long(self, api_client):
        j = api_client.post("/api/upload", files={"file": ("t.pcap", self.capture().bytes())}).json()
        r = api_client.get(f"/api/diagnosis/{j['upload_id']}", params={"q": "x" * 3000}, headers={"X-Upload-Token": j["capture_token"]})
        assert r.status_code == 422

    def test_name_from_dns_sni_and_host(self, ask):
        cap = Cap()
        cap.udp(0, C, 40000, D, 53, dns(1, "erp.example.com")); cap.udp(.01, D, 53, C, 40000, dns(1, "erp.example.com", 0, S))
        no_answer(cap, 1)
        c = Conn(cap, 6, 50005, server="203.0.113.44"); c.c(6.02, client_hello(b"pay.example.net")); c.s(6.04, ALERT(40)); c.close(6.05)
        web(cap, 7, 50006, server="203.0.113.80")
        kinds = []
        for out in ask(cap, "erp.example.com", "ERP.example.com.", "erp", "https://erp.example.com:443/x?y", "pay.example.net", "www.example.com"):
            kinds.append((out["search"]["result"], [out["findings"][i]["kind"] for i in out["search"]["findings"]]))
        assert kinds == [("finding", ["tcp_no_response"])] * 4 + [("finding", ["tls_alert"]), ("no_problem", [])]

    def test_unknown_name(self, ask):
        """이름이 안 보이는 통신이 남아 있으면 '없음'이라고 하지 않는다."""
        cap = Cap(); web(cap)
        assert ask(cap, "erp.example.com")[0]["search"]["result"] == "not_in_capture"
        no_answer(cap, 5, sp=50009)
        assert ask(cap, "erp.example.com")[0]["search"]["result"] == "inconclusive"

    def test_traffic_that_cannot_be_judged(self, ask):
        cap = Cap(); web(cap); cap.udp(1, C, 40000, "203.0.113.99", 9999, b"x")
        c = Conn(cap, dp=80, sp=50020, server="203.0.113.98", handshake=False); c.c(1, b"x" * 200, ack=False); c.c(2, b"x" * 200, ack=False)
        for out in ask(cap, "203.0.113.99", "203.0.113.98"):
            s = out["search"]
            assert s["result"] in ("inconclusive", "finding") and (s["findings"] or s["sessions"])

    def test_security_signal_is_not_a_problem(self, ask):
        cap = Cap()
        for i in range(30):
            web(cap, i * 60, 50000 + i)
        out = ask(cap, C)[0]
        assert any(f["category"] == "security" for f in out["findings"]) and out["search"]["result"] == "no_problem"

    def test_finding_beyond_the_list_limit(self, ask):
        cap = Cap()
        for i in range(70):         # 서버마다 다른 결론 70개. 정상 접속이 있어 하나로 묶이지 않는다
            c = Conn(cap, i, 51000 + i, 80, server=f"203.0.113.{i + 1}"); c.c(i + .02, GET)
            c.s(i + .05, OK200.replace(b"200 OK", b"503 No")); c.close(i + .1)
        seen = set()
        for i, out in enumerate(ask(cap, *(f"203.0.113.{i + 1}" for i in range(0, 70, 3)))):
            s = out["search"]
            assert s["result"] == "finding" and len(s["findings"]) == 1
            f = out["findings"][s["findings"][0]]
            assert f["servers"] == [f"203.0.113.{i * 3 + 1}"]
            seen.add(len(out["findings"]))
        assert seen == {50, 51}

    def test_har(self, ask):
        def entry(url, status, ip=None):
            return {"startedDateTime": "2026-01-01T00:00:00Z", "time": 50, "timings": {"wait": 50}, "serverIPAddress": ip,
                    "request": {"method": "GET", "url": url, "headers": []}, "response": {"status": status, "headers": []}}
        data = json.dumps({"log": {"entries": [
            entry("https://shop.example.com/api/a?x=1", 503, S), entry("https://shop.example.com/api/b", 200, S),
            entry("https://cdn.example.net/x", 200)]}}).encode()
        want = {"shop.example.com": "finding", "https://shop.example.com/api/a?token=1": "finding", "shop.example.com/api/b": "no_problem",
                "https://shop.example.com/none": "not_in_capture", "cdn.example.net": "no_problem", S: "finding",
                "198.18.0.1": "not_in_capture", "127.0.0.1": "not_in_capture"}
        for (q, result), out in zip(want.items(), ask(data, *want, name="t.har")):
            assert out["search"]["result"] == result, q
            assert not any(s["command"] for s in out["search"]["next_steps"])


def test_old_fields_are_unchanged(run):  # noqa: F811
    """#21 의 필드는 그대로 두고 더하기만 했다."""
    cap = Cap(); no_answer(cap)
    out = run(cap)
    assert {"status", "capture_limits", "coverage", "findings"} <= set(out) and all(isinstance(x, str) for x in out["capture_limits"])
    assert {"kind", "category", "title", "failed_stage", "side", "confidence", "why", "endpoints", "stages", "evidence", "cannot_tell",
            "next_steps", "affected_sessions"} <= set(only(out))
    assert "_sessions" not in only(out) and "_order" not in only(out)


class TestAddressFields:
    """주소 칸에는 해석한 주소만 넣고, 아니면 비운다."""

    @pytest.mark.parametrize("text", ["fe80::1%eth0", "fe80::1%<b>x", "fe80::1%a b"])
    @pytest.mark.parametrize("server_ip", [None, "fe80::2%eth0"])
    def test_har(self, text, server_ip):
        from models.session import SessionModel
        from services.diagnosis import diagnose
        from store.session_store import ParsedCapture
        s = SessionModel(session_id="00000000-0000-4000-8000-000000000001", src_ip="127.0.0.1", dst_ip=text, src_port=1, dst_port=443, protocol="TCP",
                         start_ts=T0, end_ts=T0 + 1, bytes_sent=0, bytes_recv=0, packet_count=1, payload_length=0,
                         meta={"hostname": "a.example.com", "status_code": 503, "url": "https://a.example.com/", "server_ip": server_ip})
        for q in (None, "a.example.com", text):
            out = diagnose(ParsedCapture(sessions=[s], source_type="har"), q)
            f = only(out)
            assert (f["endpoints"]["dst"], f["servers"], f["clients"]) == ("", [], []) and "a.example.com" in f["title"]
            assert "%" not in json.dumps({**out, "search": None})

    def test_security_signal(self, monkeypatch):
        from models.session import SessionModel
        from services.attack_detector.base import AttackResult
        from services.diagnosis import diagnose, engine
        from store.session_store import ParsedCapture
        ip = "fe80::1%<b>\u202ex"

        class Detector:
            def detect(self, sessions):
                return AttackResult(attack_type="PortScan", severity="high", mitre_id="T1046", src_ip=ip, description=f"{ip} scanned")
        monkeypatch.setattr(engine, "_SECURITY_DETECTORS", (Detector,))
        s = SessionModel(session_id="00000000-0000-4000-8000-000000000001", src_ip=ip, dst_ip="192.0.2.1", src_port=1, dst_port=443, protocol="TCP",
                         start_ts=T0, end_ts=T0 + 1, bytes_sent=0, bytes_recv=0, packet_count=1, payload_length=0)
        f = diagnose(ParsedCapture(sessions=[s], source_type="fortigate"))["findings"][0]
        assert f["endpoints"]["src"] == "" and f["clients"] == [] and "<b>" not in f["title"] and "\u202e" not in str(f["why"])


def test_query_is_not_written_to_the_console():
    """주소 줄을 통째로 적는 서버 기록은 끄고, 앱의 기록(경로만)은 남긴다."""
    root = Path(__file__).parent.parent
    for name in ("launcher.py", "backend/main.py"):
        calls = [n for n in ast.walk(ast.parse((root / name).read_text(encoding="utf-8-sig"))) if isinstance(n, ast.Call)
                 and ast.unparse(n.func) == "uvicorn.run"]
        assert calls and all(any(k.arg == "access_log" and k.value.value is False for k in c.keywords) for c in calls), name


def test_app_log_keeps_the_path_only(ask, capsys):
    ask(TestSearch().capture(), "192.0.2.123")
    text = capsys.readouterr().out
    assert "/api/diagnosis/" in text and "192.0.2.123" not in text
