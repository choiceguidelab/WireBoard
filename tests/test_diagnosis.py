# -*- coding: utf-8 -*-
"""진단 API 시험 — 합성 pcap 을 업로드해 결론을 확인한다. 주소는 문서용 대역만 쓴다."""
import json
import socket
import struct

import pytest

C, S, R, D = "192.0.2.10", "198.51.100.20", "203.0.113.1", "198.51.100.53"
T0 = 1_700_000_000.0
SYN, FIN, RST, PSH, ACK = 2, 1, 4, 8, 16


class Cap:
    """시각 순서대로 패킷을 쌓는 작은 pcap 생성기."""

    def __init__(self):
        self.pkts, self.n = [], 0

    def raw(self, t, src, dst, proto, l4, ttl=64, ipid=None, snap=None):
        self.n += 1
        ipid = self.n if ipid is None else ipid
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), ipid & 0xFFFF, 0x4000, ttl, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
        self.pkts.append((T0 + t, (b"\x02" * 12 + b"\x08\x00" + ip + l4)[:snap]))

    def tcp(self, t, src, sp, dst, dp, flags, seq=0, ack=0, data=b"", win=8192, **k):
        self.raw(t, src, dst, 6, struct.pack(">HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                                             0x50, flags, win, 0, 0) + data, **k)

    def udp(self, t, src, sp, dst, dp, data=b"x", **k):
        self.raw(t, src, dst, 17, struct.pack(">HHHH", sp, dp, 8 + len(data), 0) + data, **k)

    def icmp(self, t, src, dst, typ, code, inner_src, isp, inner_dst, idp, proto=6):
        inner = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 60, proto, 0, socket.inet_aton(inner_src),
                            socket.inet_aton(inner_dst)) + struct.pack(">HHI", isp, idp, 0)
        self.raw(t, src, dst, 1, struct.pack(">BBHI", typ, code, 0, 0) + inner)

    def bytes(self):
        out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
        for ts, p in sorted(self.pkts, key=lambda x: x[0]):
            us = round(ts * 1e6)
            out.append(struct.pack("<IIII", us // 1_000_000, us % 1_000_000, len(p), len(p)) + p)
        return b"".join(out)


class Conn:
    """정상 TCP 연결의 순번을 관리한다. c()/s() 는 데이터를 보내고 상대가 바로 확인한다."""

    def __init__(self, cap, t=0.0, sp=50000, dp=443, rtt=0.01, client=C, server=S, handshake=True, sttl=60):
        self.cap, self.sp, self.dp, self.rtt, self.cl, self.sv = cap, sp, dp, rtt, client, server
        self.cs, self.ss, self.sttl = 1001, 5001, sttl
        if handshake:
            cap.tcp(t, client, sp, server, dp, SYN, 1000)
            cap.tcp(t + rtt, server, dp, client, sp, SYN | ACK, 5000, 1001, ttl=sttl)
            cap.tcp(t + rtt + .0001, client, sp, server, dp, ACK, 1001, 5001)

    def c(self, t, data=b"", flags=PSH | ACK, ack=True, **k):
        self.cap.tcp(t, self.cl, self.sp, self.sv, self.dp, flags, self.cs, self.ss, data, **k)
        self.cs += len(data)
        if ack and data:
            self.s(t + self.rtt, flags=ACK, ack=False)

    def s(self, t, data=b"", flags=PSH | ACK, ack=True, ttl=None, **k):
        self.cap.tcp(t, self.sv, self.dp, self.cl, self.sp, flags, self.ss, self.cs, data, ttl=ttl or self.sttl, **k)
        self.ss += len(data)
        if ack and data:
            self.c(t + .0001, flags=ACK, ack=False)

    def close(self, t):
        self.c(t, flags=FIN | ACK, ack=False)
        self.cs += 1
        self.s(t + self.rtt, flags=FIN | ACK, ack=False)
        self.ss += 1
        self.c(t + self.rtt + .0001, flags=ACK, ack=False)


GET = b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"
OK200 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def rec(kind, body):
    return bytes([kind, 3, 3]) + struct.pack(">H", len(body)) + body


def client_hello(sni=b"www.example.com", pad=0):
    name = struct.pack(">HBH", len(sni) + 3, 0, len(sni)) + sni
    ext = struct.pack(">HH", 0, len(name)) + name + struct.pack(">HH", 21, pad) + bytes(pad)
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
    return rec(0x16, b"\x01" + struct.pack(">I", len(body))[1:] + body)


SERVER_HELLO = rec(0x16, b"\x02\x00\x00\x28" + b"\x03\x03" + bytes(32) + b"\x00\x13\x01\x00\x00\x00")
APP = lambda n=200: rec(0x17, bytes(n))
ALERT = lambda code: rec(0x15, bytes([2, code]))


def dns(txid, name, rcode=None, ip=None, qtype=1):
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00" + struct.pack(">HH", qtype, 1)
    flags = 0x0100 if rcode is None else 0x8180 | rcode
    ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip) if ip else b""
    return struct.pack(">HHHHHH", txid, flags, 1, 1 if ip else 0, 0, 0) + q + ans


def web(cap, t=0.0, sp=50000, **k):
    """정상 HTTP 접속 하나."""
    c = Conn(cap, t, sp, 80, **k)
    c.c(t + .02, GET)
    c.s(t + .05, OK200)
    c.close(t + .06)
    return c


@pytest.fixture
def run(api_client):
    def _run(cap, name="t.pcap"):
        data = cap.bytes() if isinstance(cap, Cap) else cap
        up = api_client.post("/api/upload", files={"file": (name, data, "application/octet-stream")})
        assert up.status_code == 200, up.text
        j = up.json()
        h = {"X-Upload-Token": j["capture_token"]}
        r = api_client.get(f"/api/diagnosis/{j['upload_id']}", headers=h)
        assert r.status_code == 200, r.text
        out = r.json()
        _check_contract(out, api_client, j["upload_id"], h)
        return out
    return _run


def _check_messages(value):
    """모든 문장에 문구 키가 있고, 키로 만든 한국어가 그 문장과 같고, 영어에는 한국어가 섞이지 않는다."""
    from services.diagnosis.messages import render
    if isinstance(value, list):
        for v in value:
            _check_messages(v)
    if not isinstance(value, dict):
        return
    for k, v in value.items():
        if k in ("title", "text", "note", "why", "cannot_tell", "notices") and (k + "_msg") in value or k == "capture_limits":
            msgs = value["limits"] if k == "capture_limits" else value[k + "_msg"]
            texts, msgs = (v, msgs) if isinstance(v, list) else ([v], [msgs])
            assert [render("ko", m["key"], m["params"]) for m in msgs] == texts
            for m in msgs:
                english = render("en", m["key"], m["params"])
                assert english and not any("가" <= ch <= "힣" for ch in english), english
        elif not k.endswith("_msg") and k != "limits":
            assert k not in ("title", "why", "cannot_tell", "note", "notices"), f"문구 키가 없는 문장: {k}"
            _check_messages(v)


def _check_contract(out, client, uid, h):
    """모든 시험이 약속한 형태와 증거 연결을 함께 확인한다."""
    assert out["status"] in ("problem", "no_problem_found", "inconclusive")
    if out["status"] == "inconclusive":
        assert out["capture_limits"] or any(f["category"] == "failure" for f in out["findings"])
    _check_messages(out)
    assert out["partial"] == any(x["partial"] for x in out["limits"]) and len(out["limits"]) == len(out["capture_limits"])
    assert not (out["partial"] and out["status"] == "no_problem_found")
    for f in out["findings"]:
        assert f["first_seen"] is None or out["capture"]["start"] <= f["first_seen"] <= f["last_seen"] <= out["capture"]["end"]
        assert all(s["command_status"] == ("ok" if s["command"] else s["command_status"]) and bool(s["where"]) == bool(
            s["command_status"] != "none") for s in f["next_steps"])
        assert f["title"] and f["why"] and f["cannot_tell"] and f["next_steps"]
        assert f["failed_stage"] in ("dns", "tcp", "tls", "response", "teardown", None)
        assert f["side"] in ("client", "server", "network", "unknown")
        assert f["confidence"] in ("confirmed", "likely", "inconclusive")
        assert [s["name"] for s in f["stages"]] == ["dns", "tcp", "tls", "response", "teardown"]
        assert {s["result"] for s in f["stages"]} <= {"ok", "failed", "not_seen", "unknown"}
        assert all(s["ms"] is None or s["ms"] >= 0 and not s["unused"] for s in f["stages"])
        assert len(f["spans"]) <= 50 and all(out["capture"]["start"] - .01 <= a <= b <= out["capture"]["end"] + .01 for a, b in f["spans"])
        assert set(f["endpoints"]) == {"src", "sport", "dst", "dport", "proto"}
        if f["category"] == "failure":
            assert f["evidence"] and f["affected_sessions"] >= 1
        # 문장의 수와 항목의 수가 같다
        for m in f["why_msg"]:
            n = m["params"].get("n")
            assert m["key"] not in ("why.sometimes_ok", "why.on_time") or n == f["ok_count"], (f["title"], f["why"], f["ok_count"])
            assert m["key"] != "why.same_shape" or n == f["affected_sessions"]
            assert m["key"] != "why.syn_lost" or f["kind"] != "slow_connect" or m["params"]["connections"] <= f["affected_sessions"]
        assert f["category"] == "security" or f["ok_count"] is None or f["ok_count"] >= 0
        if f["compare"]:
            assert client.get(f"/api/flow/{uid}", params={"session_id": f["compare"]["session_id"]}, headers=h).json()["packets"]
            assert f["compare"]["session_id"] not in {e["session_id"] for e in f["evidence"]}
        for e in f["evidence"]:
            flow = client.get(f"/api/flow/{uid}", params={"session_id": e["session_id"]}, headers=h).json()
            assert 0 <= e["packet_index"] < len(flow["packets"])


    for part in (out["traffic"]["normal"], out["traffic"]["unjudged"]):
        assert len(part["groups"]) == min(part["groups_total"], 20) and len(part["spans"]) <= 200
        assert sum(part["kinds"].values()) == part["connections"] >= sum(g["connections"] for g in part["groups"])
        assert all([s["name"] for s in g["stages"]] == ["dns", "tcp", "tls", "response", "teardown"] for g in part["groups"])


def only(out):
    fs = [f for f in out["findings"] if f["category"] == "failure"]
    assert len(fs) == 1, [f["title"] for f in fs]
    return fs[0]


def expect(f, kind, stage, side, conf):
    assert (f["kind"], f["failed_stage"], f["side"], f["confidence"]) == (kind, stage, side, conf), f


# ── 문제라고 하면 안 되는 것 ──────────────────────────────────────────────────

class TestNoFalseAlarm:
    def clean(self, out):
        assert out["status"] == "no_problem_found", out["findings"]
        assert [f for f in out["findings"] if f["category"] == "failure"] == []

    def test_normal_web_and_dns(self, run):
        cap = Cap()
        for i in range(5):
            cap.udp(i, C, 40000 + i, D, 53, dns(i, "www.example.com"))
            cap.udp(i + .01, D, 53, C, 40000 + i, dns(i, "www.example.com", 0, S))
            web(cap, i + .1, 50000 + i)
        self.clean(run(cap))

    def test_normal_tls(self, run):
        cap = Cap(); c = Conn(cap)
        c.c(.02, client_hello()); c.s(.04, SERVER_HELLO + APP(900)); c.c(.06, APP(53)); c.c(.07, APP())
        c.s(.1, APP(500)); c.c(.2, APP(19)); c.close(.2)
        self.clean(run(cap))

    def test_tls12_with_short_finished(self, run):
        """TLS 1.2 ChaCha20 은 키 교환 37바이트, Finished 32바이트로 짧다."""
        cap = Cap(); c = Conn(cap); c.c(.02, client_hello()); c.s(.04, SERVER_HELLO)
        c.c(.06, rec(0x16, b"\x10" + bytes(36)) + rec(0x14, b"\x01") + rec(0x16, bytes(32)))
        c.s(.08, rec(0x14, b"\x01") + rec(0x16, bytes(32))); c.c(.09, APP()); c.s(.1, APP()); c.close(.2)
        self.clean(run(cap))

    def test_idle_http2_after_response(self, run):
        """응답 뒤 작은 제어 데이터를 보내고 오래 쉬는 연결은 '답 없음'이 아니다."""
        cap = Cap(); c = Conn(cap)
        c.c(.02, client_hello()); c.s(.04, SERVER_HELLO + APP(900)); c.c(.06, APP(53)); c.c(.07, APP())
        c.s(.1, APP(500)); c.c(.2, APP(26)); web(cap, 60)
        self.clean(run(cap))

    def test_mirrored_duplicates_are_not_loss(self, run):
        """FortiGate any 캡처처럼 같은 패킷이 두 번(TTL 만 다르게) 잡혀도 재전송이 아니다."""
        cap = Cap(); web(cap)
        for i in range(8):
            web(cap, 1 + i, 51000 + i)
        for ts, p in list(cap.pkts):
            cap.pkts.append((ts + .0002, p[:22] + bytes([p[22] - 1]) + p[23:]))
        out = run(cap)
        self.clean(out)
        assert any("두 번" in x for x in out["capture_limits"])

    def test_keepalive_is_not_loss(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); c.s(.05, OK200)
        for i in range(6):
            cap.tcp(10 + i * 10, C, c.sp, S, 80, ACK, c.cs - 1, c.ss, b"\x00")
            c.s(10.01 + i * 10, flags=ACK)
        self.clean(run(cap))

    def test_one_retransmission_is_not_a_problem(self, run):
        cap = Cap(); c = Conn(cap, dp=80)
        c.c(.02, GET, ack=False); c.cs -= len(GET); c.c(.3, GET); c.s(.35, OK200); c.close(.4)
        self.clean(run(cap))

    def test_client_reset_after_close(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); c.s(.05, OK200)
        c.s(.06, flags=FIN | ACK); c.c(.07, flags=RST)
        self.clean(run(cap))

    def test_syslog_without_reply(self, run):
        cap = Cap(); web(cap)
        for i in range(10):
            cap.udp(i, C, 40000, S, 514, b"<13>log")
        self.clean(run(cap))

    def test_log_shipping_over_tcp(self, run):
        cap = Cap(); c = Conn(cap, dp=6514)
        for i in range(10):
            c.c(i, b"<13>log")
        self.clean(run(cap))

    def test_background_nxdomain(self, run):
        cap = Cap(); web(cap)
        for i, n in enumerate(["wpad.corp.example", "10.2.0.192.in-addr.arpa", "printer"]):
            cap.udp(i, C, 41000 + i, D, 53, dns(i, n)); cap.udp(i + .01, D, 53, C, 41000 + i, dns(i, n, 3))
        # 검색 접미사를 붙인 조회가 실패한 뒤 원래 이름은 성공
        cap.udp(4, C, 42000, D, 53, dns(9, "www.example.com.corp.example"))
        cap.udp(4.01, D, 53, C, 42000, dns(9, "www.example.com.corp.example", 3))
        cap.udp(4.02, C, 42001, D, 53, dns(10, "www.example.com"))
        cap.udp(4.03, D, 53, C, 42001, dns(10, "www.example.com", 0, S))
        self.clean(run(cap))

    def test_successful_pmtud(self, run):
        """MTU 알림을 받고 크기를 줄여 성공했으면 정상 동작이다."""
        cap = Cap(); c = Conn(cap, dp=80)
        cap.tcp(.02, C, c.sp, S, 80, ACK, c.cs, c.ss, GET + bytes(1400))
        cap.icmp(.03, R, C, 3, 4, C, c.sp, S, 80)
        c.c(.04, GET + bytes(1000)); c.c(.05, bytes(400)); c.s(.1, OK200); c.close(.2)
        self.clean(run(cap))

    def test_periodic_checks_do_not_change_status(self, run):
        """일정한 간격의 정상 접속은 보안 신호로만 남고 장애로 세지 않는다."""
        cap = Cap()
        for i in range(10):
            web(cap, i * 60, 50000 + i)
        out = run(cap)
        self.clean(out)
        assert [f["kind"] for f in out["findings"]] == ["security_beacon"]
        assert out["findings"][0]["confidence"] == "inconclusive"


# ── TCP 연결 ────────────────────────────────────────────────────────────────

class TestConnect:
    def test_no_response(self, run):
        cap = Cap()
        for t in (0, 1, 3, 7):
            cap.tcp(t, C, 50000, S, 443, SYN, 1000)
        out = run(cap); f = only(out)
        assert out["status"] == "problem"
        expect(f, "tcp_no_response", "tcp", "unknown", "confirmed")   # 어디서 버려졌는지는 모른다
        assert f["title"] == "192.0.2.10 → 198.51.100.20:443 접속 실패. 연결 요청에 응답이 없습니다."
        assert f["endpoints"] == {"src": C, "sport": 50000, "dst": S, "dport": 443, "proto": "TCP"}
        assert [e["packet_index"] for e in f["evidence"]] == [0, 1, 2, 3]
        assert any(C in s["command"] and S in s["command"] for s in f["next_steps"])

    def test_capture_ends_right_after_syn(self, run):
        cap = Cap(); cap.tcp(0, C, 50000, S, 443, SYN, 1000)
        out = run(cap)
        assert out["status"] == "inconclusive"
        assert only(out)["confidence"] == "inconclusive"

    def test_syn_at_the_end_of_a_normal_capture(self, run):
        cap = Cap(); web(cap); web(cap, 1, 50001); cap.tcp(2, C, 50002, S, 80, SYN, 9)
        out = run(cap)
        assert out["status"] == "no_problem_found" and not out["findings"]
        assert any("직후 캡처가 끝나" in x for x in out["capture_limits"])

    def test_refused(self, run):
        cap = Cap(); cap.tcp(0, C, 50000, S, 8443, SYN, 1000)
        cap.tcp(.01, S, 8443, C, 50000, RST | ACK, 0, 1001, ttl=60)
        expect(only(run(cap)), "tcp_refused", "tcp", "server", "likely")

    @pytest.mark.parametrize("ttl,side,conf", [(60, "server", "confirmed"), (254, "network", "likely")])
    def test_who_sent_the_reset(self, run, ttl, side, conf):
        cap = Cap(); web(cap)
        cap.tcp(1, C, 50001, S, 8443, SYN, 1000)
        cap.tcp(1.01, S, 8443, C, 50001, RST | ACK, 0, 1001, ttl=ttl)
        expect(only(run(cap)), "tcp_refused", "tcp", side, conf)

    def test_blocked_with_icmp(self, run):
        cap = Cap()
        for t in (0, 1, 3):
            cap.tcp(t, C, 50000, S, 443, SYN, 1000)
        cap.icmp(.01, R, C, 3, 13, C, 50000, S, 443)
        f = only(run(cap))
        expect(f, "icmp_blocked", "tcp", "network", "confirmed")
        assert R in f["title"] and any("ICMP" in e["note"] for e in f["evidence"])

    def test_asymmetric_route_is_not_failure(self, run):
        """SYN-ACK 이 안 보여도 클라이언트가 계속 진행했으면 실패가 아니다."""
        cap = Cap()
        cap.tcp(0, C, 50000, S, 443, SYN, 1000); cap.tcp(.02, C, 50000, S, 443, ACK, 1001, 5001)
        cap.tcp(.03, C, 50000, S, 443, PSH | ACK, 1001, 5001, GET); cap.tcp(9, C, 50000, S, 443, FIN | ACK, 1042, 6000)
        out = run(cap)
        assert out["status"] == "inconclusive"
        expect(only(out), "one_way", None, "unknown", "inconclusive")

    def test_synack_not_acknowledged(self, run):
        cap = Cap(); cap.tcp(0, C, 50000, S, 443, SYN, 1000)
        for t in (.01, 1, 3):
            cap.tcp(t, S, 443, C, 50000, SYN | ACK, 5000, 1001)
        expect(only(run(cap)), "synack_not_acked", "tcp", "unknown", "likely")

    def test_reused_port_keeps_both_attempts(self, run):
        """같은 포트로 다시 접속해 성공해도 앞의 실패를 놓치지 않는다."""
        cap = Cap()
        for t in (0, 1, 3):
            cap.tcp(t, C, 50000, S, 80, SYN, 77)
        web(cap, 30)
        f = only(run(cap))
        expect(f, "tcp_no_response", "tcp", "unknown", "confirmed")
        assert any("항상 실패하는 것은 아닙니다" in w for w in f["why"])

    def test_capture_starts_with_synack(self, run):
        """첫 패킷이 서버 것이어도 클라이언트를 뒤집지 않는다."""
        cap = Cap()
        cap.tcp(0, S, 80, C, 50000, SYN | ACK, 5000, 1001); c = Conn(cap, dp=80, handshake=False)
        c.c(.001, flags=ACK); c.c(.02, GET); c.s(.05, b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
        assert only(run(cap))["endpoints"]["src"] == C


# ── 연결 뒤 ─────────────────────────────────────────────────────────────────

class TestAfterConnect:
    def test_slow_server(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); c.s(3.02, OK200); c.close(3.1)
        f = only(run(cap))
        expect(f, "slow_response", "response", "server", "likely")
        assert "3.0초" in f["title"]

    def test_slow_without_handshake_blames_nobody(self, run):
        cap = Cap(); c = Conn(cap, dp=80, handshake=False)
        c.c(.02, GET, ack=False); c.s(3.02, OK200)
        expect(only(run(cap)), "slow_response", "response", "unknown", "inconclusive")

    def test_request_without_reply(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); c.c(30, flags=FIN | ACK)
        expect(only(run(cap)), "no_reply", "response", "server", "likely")

    def test_reset_on_request(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); c.s(.05, flags=RST | ACK)
        expect(only(run(cap)), "reset_on_request", "response", "server", "likely")

    def test_reset_from_middlebox(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); c.s(.05, flags=RST | ACK, ttl=254)
        expect(only(run(cap)), "reset_on_request", "response", "network", "likely")

    def test_injected_reset_does_not_hide_behind_real_reply(self, run):
        cap = Cap(); c = Conn(cap, dp=80, rtt=.04); c.c(.05, GET, ack=False)
        c.s(.054, flags=RST | ACK, ttl=250); c.s(.09, OK200, ack=False); c.c(.091, flags=RST)
        expect(only(run(cap)), "reset_on_request", "response", "network", "likely")

    def test_injected_reset_before_synack(self, run):
        cap = Cap(); cap.tcp(0, C, 50000, S, 443, SYN, 1000)
        cap.tcp(.004, S, 443, C, 50000, RST | ACK, 0, 1001, ttl=250)
        cap.tcp(.04, S, 443, C, 50000, SYN | ACK, 5000, 1001, ttl=52); cap.tcp(.041, C, 50000, S, 443, RST, 1001)
        expect(only(run(cap)), "tcp_refused", "tcp", "network", "likely")

    def test_refused_then_accepted_on_same_port(self, run):
        """첫 시도는 거부, 같은 포트의 재시도는 성공. 앞의 RST 를 뒤 연결의 종료로 보지 않는다."""
        cap = Cap(); cap.tcp(0, C, 50000, S, 80, SYN, 1000); cap.tcp(.01, S, 80, C, 50000, RST | ACK, 0, 1001, ttl=60)
        web(cap, .5)
        assert not [f for f in run(cap)["findings"] if f["kind"] == "reset_on_request"]

    def test_reset_after_idle(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); c.s(.05, OK200)
        c.c(3700, GET, ack=False); c.s(3700.01, flags=RST)
        f = only(run(cap))
        expect(f, "reset_on_request", "response", "server", "likely")   # 쉰 시간은 쪽을 바꾸지 않는다
        assert any("쉰" in w for w in f["why"])

    def db_pair(self, cap, idle, ask=60, end="reset", sp=50000, before=1):
        """HTTP 도 TLS 도 아닌 통신: 답을 받고 쉰 뒤 다시 요청."""
        c = Conn(cap, dp=1433, sp=sp)
        t = .02
        for _ in range(before):
            c.c(t, b"Q" * 60); c.s(t + .02, b"R" * 200); t += .1
        t += idle
        c.c(t, b"Q" * ask, ack=False)
        if end == "reset":
            c.s(t + .012, flags=RST)
        elif end == "reply":
            c.s(t + .02, b"R" * 200); c.close(t + 1)
        elif end == "bye":          # 끝내는 인사를 보내고 바로 닫음. 서버가 RST 로 답하는 것은 흔하다
            c.c(t + .0001, flags=FIN | ACK); c.s(t + .012, flags=RST)
        return t

    @pytest.mark.parametrize("before", [1, 100])        # 저장 상한 안쪽과 바깥쪽
    @pytest.mark.parametrize("idle", [31, 300, 4000])
    def test_reset_after_idle_on_any_protocol(self, run, idle, before):
        cap = Cap(); self.db_pair(cap, idle, before=before)
        out = run(cap); f = only(out)
        assert out["status"] == "problem"
        expect(f, "reset_on_request", "response", "server", "likely")   # 쉰 시간은 쪽을 바꾸지 않는다
        assert any(f"{idle}초" in w and "쉰" in w for w in f["why"])

    @pytest.mark.parametrize("before", [1, 100])
    @pytest.mark.parametrize("kind", ["reply", "bye"])
    def test_idle_connection_that_ends_well(self, run, kind, before):
        cap = Cap(); self.db_pair(cap, 300, end=kind, before=before)
        assert run(cap)["status"] == "no_problem_found"

    @pytest.mark.parametrize("before", [1, 100])
    def test_short_farewell_after_idle_is_undecided(self, run, before):
        """몇 바이트짜리 종료 명령에 RST 가 온 것일 수도 있어 장애라고 하지 않는다."""
        cap = Cap(); self.db_pair(cap, 300, ask=5, before=before)
        assert run(cap)["status"] == "inconclusive"

    def test_reset_of_idle_connection_without_request(self, run):
        """요청 없이 쉬던 연결을 서버가 RST 로 정리하는 것은 정상 동작이다."""
        cap = Cap(); c = Conn(cap, dp=1433); c.c(.02, b"Q" * 60); c.s(.05, b"R" * 200); c.s(600, flags=RST)
        assert run(cap)["status"] == "no_problem_found"

    def test_http_503(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); c.s(.05, b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
        expect(only(run(cap)), "http_error", "response", "server", "confirmed")

    @pytest.mark.parametrize("icmp,conf", [(False, "likely"), (True, "confirmed")])
    def test_large_packets_stall(self, run, icmp, conf):
        cap = Cap(); c = Conn(cap, dp=80); big = GET + bytes(1400)
        for t in (.02, .3, .9, 2.1):
            cap.tcp(t, C, c.sp, S, 80, PSH | ACK, c.cs, c.ss, big)
        if icmp:
            cap.icmp(.03, R, C, 3, 4, C, c.sp, S, 80)
        f = only(run(cap))
        expect(f, "large_packet_stall", "response", "network", conf)
        assert "MTU" in f["title"] and "ping -f -l 1472 198.51.100.20" in [s["command"] for s in f["next_steps"]]

    def test_large_response_stall_points_at_client_path(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET)
        for t in (.05, .4, 1.0, 2.2):
            cap.tcp(t, S, 80, C, c.sp, ACK, c.ss, c.cs, b"HTTP/1.1 200 OK\r\n" + bytes(1400), ttl=60)
        f = only(run(cap))
        assert f["kind"] == "large_packet_stall" and f"ping -f -l 1472 {C}" in [s["command"] for s in f["next_steps"]]

    def test_missing_server_data(self, run):
        """캡처 지점 앞에서 큰 응답이 사라지고 끝부분만 도착."""
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET)
        cap.tcp(.05, S, 80, C, c.sp, PSH | ACK, c.ss + 1460, c.cs, b"tail", ttl=60)
        cap.tcp(.051, C, c.sp, S, 80, ACK, c.cs, c.ss); cap.tcp(20, C, c.sp, S, 80, FIN | ACK, c.cs, c.ss)
        expect(only(run(cap)), "missing_data", "response", "network", "likely")

    def test_packet_loss(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET)
        for i in range(30):
            t = .1 + i * .1
            if i % 5 == 0:
                c.s(t, bytes(1000), ack=False); c.ss -= 1000
                c.s(t + .05, bytes(1000))
            else:
                c.s(t, bytes(1000))
        c.close(5)
        f = only(run(cap))
        expect(f, "packet_loss", None, "network", "likely")
        assert "6개" in f["why"][0]

    @pytest.mark.parametrize("who", ["client", "server"])
    def test_zero_window(self, run, who):
        cap = Cap(); c = Conn(cap, dp=80)
        side = c.c if who == "client" else c.s
        c.c(.02, GET); c.s(.05, OK200)
        side(.1, flags=ACK, win=0); side(4, flags=ACK, win=8192); c.close(5)
        expect(only(run(cap)), "zero_window", "response", who, "confirmed")

    def test_reset_mid_transfer(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET)
        for i in range(5):
            c.s(.05 + i * .01, bytes(1400), flags=ACK)
        c.s(.2, flags=RST | ACK)
        expect(only(run(cap)), "reset_mid_transfer", "teardown", "server", "likely")

    def test_capture_drop_is_not_blamed_on_server(self, run):
        """클라이언트가 응답을 받았다고 확인했으면 캡처가 놓친 것이지 무응답이 아니다."""
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET)
        cap.tcp(.1, C, c.sp, S, 80, ACK, c.cs, c.ss + 5000); cap.tcp(20, C, c.sp, S, 80, FIN | ACK, c.cs, c.ss + 5000)
        out = run(cap)
        assert not [f for f in out["findings"] if f["category"] == "failure"]
        assert any("캡처 장비가" in x for x in out["capture_limits"])


# ── TLS ─────────────────────────────────────────────────────────────────────

class TestLongFlows:
    """앞 200개 패킷만 저장해도 그 뒤의 손실을 센다."""

    def upload(self, lose=(), n=1000, late=.03, dup=False, start=0.0):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); t = .1
        for i in range(n):
            t += .001
            c.c(t, bytes(1000), ack=i % 2 == 0)
            if i in lose:
                cap.tcp(t + late, C, c.sp, S, 80, ACK, c.cs - 1000, c.ss, bytes(1000))
        c.s(t + .1, OK200); c.close(t + .2)
        if dup:
            cap.pkts += [(ts + .0002, p) for ts, p in cap.pkts]
        return cap

    @pytest.mark.parametrize("lose", [range(7, 1000, 25), range(300, 1000, 20)])
    def test_loss_beyond_stored_packets(self, run, lose):
        out = run(self.upload(set(lose)))
        f = only(out)
        expect(f, "packet_loss", None, "network", "likely")
        assert out["status"] == "problem" and f"{len(lose)}개" in f["why"][0]

    def test_loss_before_the_capture_point(self, run):
        """캡처 지점 전에 사라진 조각은 빈자리가 나중에 채워지는 것으로 보인다."""
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); t = .1
        for i in range(1000):
            t += .001
            if i % 25 == 7:
                cap.tcp(t + .03, S, 80, C, c.sp, ACK, c.ss, c.cs, bytes(1000), ttl=60,
                        ipid=cap.n + 60); c.ss += 1000       # 30ms 뒤에 보낸 것이라 IP ID 도 뒤다
            else:
                c.s(t, bytes(1000))
        c.close(t + 1)
        expect(only(run(cap)), "packet_loss", None, "network", "likely")

    @pytest.mark.parametrize("dup", [False, True])
    def test_clean_long_flow(self, run, dup):
        assert run(self.upload(dup=dup))["status"] == "no_problem_found"

    def test_reordering_is_not_loss(self, run):
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); t = .1
        for i in range(500):
            t += .001; c.s(t, bytes(1000), ack=False); c.s(t - .0005, bytes(1000), ack=False)
        c.close(t + 1)
        assert run(cap)["status"] == "no_problem_found"

    def test_captured_gaps_are_not_loss(self, run):
        """캡처가 놓친 조각은 받는 쪽이 이미 확인했고 다시 오지 않는다."""
        cap = Cap(); c = Conn(cap, dp=80); c.c(.02, GET); t = .1
        for i in range(1000):
            t += .001
            if i % 10 == 7:
                c.ss += 1000
            else:
                c.s(t, bytes(1000))
        c.close(t + 1)
        assert not [f for f in run(cap)["findings"] if f["kind"] == "packet_loss"]

    def test_counter_memory_is_bounded(self):
        from models.packet import PacketRecord
        from services.parser.flow_tail import FlowTail
        t = FlowTail()
        for i in range(20000):      # 홀수 조각만 와서 빈자리가 끝없이 생기는 연결
            t.add(PacketRecord(ts=i * .001, direction="fwd", proto="TCP", seq=i * 2000, ack=1, flags="ACK",
                               length=1054, payload_len=1000, payload_hex="", ip_id=i & 0xFFFF))
        assert t.data == 20000 and t.resent == 0
        assert all(len(s.holes) <= 16 for s in t.sides.values()) and len(t.recent) <= 32
        t.finish()
        assert not t.recent and not any(s.holes for s in t.sides.values())     # 다 읽은 뒤에는 요약만 남는다

    def test_stored_packets_do_not_grow(self):
        from services.parser.pcap_parser import PcapParser
        sessions, pkts = PcapParser().parse(self.upload().bytes())
        assert [len(v) for v in pkts.values()] == [200] and sessions[0].packet_count > 1000


class TestTls:
    def test_expired_certificate(self, run):
        cap = Cap(); c = Conn(cap); c.c(.02, client_hello()); c.s(.04, SERVER_HELLO); c.c(.06, ALERT(45)); c.close(.07)
        f = only(run(cap))
        expect(f, "tls_alert", "tls", "client", "confirmed")   # 거절을 보낸 쪽. 고칠 쪽이라는 뜻은 아니다
        assert "certificate_expired" in f["title"]
        assert "openssl s_client -connect 198.51.100.20:443" in [s["command"] for s in f["next_steps"]]

    def test_server_rejection_names_the_sender(self, run):
        cap = Cap(); c = Conn(cap); c.c(.02, client_hello()); c.s(.04, ALERT(40)); c.close(.05)
        f = only(run(cap))
        expect(f, "tls_alert", "tls", "server", "confirmed")
        assert any("중간 장비" in x for x in f["cannot_tell"])

    @pytest.mark.parametrize("case", ["other_ttl", "no_baseline"])
    def test_rejection_sender_unknown_without_evidence(self, run, case):
        """TTL 이 서버와 다르거나 비교할 서버 패킷이 없으면 보낸 쪽을 말하지 않는다."""
        cap = Cap(); c = Conn(cap, handshake=case == "other_ttl")
        c.c(.02, client_hello(), ack=False); c.s(.04, ALERT(40), ttl=250, ack=False); c.c(.05, flags=RST)
        f = only(run(cap))
        expect(f, "tls_alert", "tls", "unknown", "confirmed")
        assert any("중간 장비" in x for x in f["cannot_tell"])

    def test_reset_after_client_hello(self, run):
        cap = Cap(); c = Conn(cap); c.c(.02, client_hello()); c.s(.04, flags=RST | ACK, ttl=128)
        expect(only(run(cap)), "tls_reset", "tls", "network", "likely")

    @pytest.mark.parametrize("ttl,side", [(61, "network"), (52, "unknown")])
    def test_reset_before_the_real_server_reply(self, run, ttl, side):
        """RST 뒤에 진짜 서버의 답이 오면 '서버가 답한 뒤 끊었다'가 아니다."""
        cap = Cap(); c = Conn(cap, rtt=.04, sttl=52)
        c.c(.05, client_hello(), ack=False)
        cap.tcp(.054, S, 443, C, c.sp, RST | ACK, c.ss, c.cs, ttl=ttl, win=0)
        c.s(.09, flags=ACK); c.s(.092, SERVER_HELLO + APP(900), ack=False); c.c(.0921, flags=RST, win=0)
        f = only(run(cap))
        expect(f, "tls_reset", "tls", side, "likely")
        text = " ".join(f["why"])
        assert "답한 뒤" not in f["title"] + text and "RST 뒤에" in text
        assert any("확정" in x for x in f["cannot_tell"])
        order = [e["packet_index"] for e in f["evidence"]]
        assert order == sorted(order) and len(order) == 3

    def test_no_server_hello(self, run):
        cap = Cap(); c = Conn(cap); c.c(.02, client_hello()); c.c(10, flags=FIN | ACK)
        expect(only(run(cap)), "tls_no_reply", "tls", "unknown", "likely")

    def test_encrypted_alert_is_not_asserted(self, run):
        """TLS 1.3 클라이언트가 인증서를 거부하면 이유가 암호화된다. 이유를 단정하지 않는다."""
        cap = Cap(); c = Conn(cap); c.c(.02, client_hello()); c.s(.04, SERVER_HELLO + APP(900))
        c.c(.06, APP(19)); c.close(.07)
        f = only(run(cap))
        expect(f, "tls_unfinished", "tls", "unknown", "likely")
        assert any("TLS 1.3" in x for x in f["cannot_tell"])

    def test_quiet_close_after_server_hello_is_undecided(self, run):
        cap = Cap(); c = Conn(cap); c.c(.02, client_hello()); c.s(.04, SERVER_HELLO); c.close(.07)
        out = run(cap)
        assert out["status"] == "inconclusive"
        expect(only(out), "tls_unfinished", "tls", "unknown", "inconclusive")

    @pytest.mark.parametrize("together", [True, False])
    def test_slow_reply_behind_session_tickets(self, run, together):
        """TLS 1.3 세션 티켓을 첫 답으로 세면 느린 응답을 놓친다."""
        cap = Cap(); c = Conn(cap); c.c(.02, client_hello()); c.s(.04, SERVER_HELLO + APP(900))
        done = rec(0x14, b"\x01") + APP(69)
        if together:
            c.c(.06, done + APP(100)); c.s(.08, APP(250) + APP(250))
        else:
            c.c(.06, done); c.s(.08, APP(250)); c.c(.081, APP(100)); c.s(.09, APP(250))
        c.s(2.5, APP(500)); c.close(2.6)
        expect(only(run(cap)), "slow_response", "response", "server", "likely")

    def test_short_equal_replies_are_not_unanswered(self, run):
        cap = Cap(); c = Conn(cap); c.c(.02, client_hello()); c.s(.04, SERVER_HELLO + APP(900))
        c.c(.06, rec(0x14, b"\x01") + APP(69)); c.c(.07, APP(100)); c.s(.09, APP(120) + APP(120))
        c.c(20, flags=FIN | ACK)
        assert run(cap)["status"] == "no_problem_found"

    def test_large_client_hello_stall(self, run):
        cap = Cap(); c = Conn(cap)
        for t in (.02, .3, .9):
            cap.tcp(t, C, c.sp, S, 443, PSH | ACK, c.cs, c.ss, client_hello(pad=1200))
        expect(only(run(cap)), "large_packet_stall", "tls", "network", "likely")


# ── DNS · UDP ───────────────────────────────────────────────────────────────

class TestDns:
    def ask(self, cap, name, rcode=None, n=1, t=0.0, sp=40000, server=D, ip=None):
        for i in range(n):
            cap.udp(t + i * 5, C, sp + i, server, 53, dns(sp + i, name))
            if rcode is not None:
                cap.udp(t + i * 5 + .02, server, 53, C, sp + i, dns(sp + i, name, rcode, ip))

    def test_no_answer(self, run):
        cap = Cap(); self.ask(cap, "app.example.com", n=3)
        f = only(run(cap))
        expect(f, "dns_no_response", "dns", "unknown", "confirmed")
        assert "app.example.com" in f["title"] and f["endpoints"]["dst"] == D

    @pytest.mark.parametrize("rcode,kind,side", [(2, "dns_servfail", "server"), (5, "dns_refused", "server"),
                                                 (3, "dns_nxdomain", "unknown")])
    def test_error_answers_are_told_apart(self, run, rcode, kind, side):
        cap = Cap(); self.ask(cap, "app.example.com", rcode)
        expect(only(run(cap)), kind, "dns", side, "confirmed")

    def test_dead_primary_with_working_secondary(self, run):
        cap = Cap(); self.ask(cap, "app.example.com", n=2)
        self.ask(cap, "app.example.com", 0, t=11, sp=43000, server="198.51.100.54", ip=S)
        f = only(run(cap))
        assert f["kind"] == "dns_no_response" and any("결국 해석" in w for w in f["why"])

    def test_dns_stage_is_ok_when_resolved(self, run):
        cap = Cap(); self.ask(cap, "app.example.com", 0, ip=S)
        for t in (1, 2, 4):
            cap.tcp(t, C, 50000, S, 443, SYN, 1000)
        assert only(run(cap))["stages"][0] == {"name": "dns", "result": "ok", "ms": 20.0, "unused": False, "resent": 0}

    def test_dns_port_closed_reported_once(self, run):
        cap = Cap(); self.ask(cap, "app.example.com", n=2)
        for i in range(2):
            cap.icmp(i * 5 + .01, D, C, 3, 3, C, 40000 + i, D, 53, proto=17)
        expect(only(run(cap)), "udp_icmp", "dns", "server", "confirmed")

    @pytest.mark.parametrize("name", ["app.example.com", "a;calc&|x.example.com", "-x.example.com"])
    def test_commands_hold_only_addresses_and_ports(self, run, name):
        """명령에는 확인된 주소와 포트만. 이름이 필요한 자리는 사용자가 채운다."""
        cap = Cap(); self.ask(cap, name, n=3)
        cap2 = Cap(); c = Conn(cap2); c.c(.02, client_hello(name.encode())); c.s(.04, ALERT(40)); c.close(.05)
        for cp, want in ((cap, f"nslookup '<도메인>' {D}"), (cap2, f"openssl s_client -connect {S}:443")):
            commands = [s["command"] for s in only(run(cp))["next_steps"]]
            assert want in commands
            assert not any("example" in x or "calc" in x for x in commands)


class TestCommands:
    @pytest.mark.parametrize("bad", ["fe80::1%eth0;calc", "192.0.2.1 & calc", "", "host", "192.0.2.1\n", None])
    def test_no_command_from_a_bad_address(self, bad):
        from services.diagnosis.wording import command
        for name in ("sniffer", "connect", "ping_big", "openssl", "nslookup", "pathping"):
            step = command(name, bad, "198.51.100.20", 443)
            assert (step["command"], step["command_status"]) == ("", "blocked") and "명령을 만들지 않" in step["notices"][0], name

    @pytest.mark.parametrize("port", [-1, 65536, "443; calc", None, True])
    def test_no_command_from_a_bad_port(self, port):
        from services.diagnosis.wording import command
        for name in ("connect", "openssl", "listening"):
            assert command(name, "192.0.2.1", port=port)["command"] == "", name

    def test_addresses_are_rewritten_in_standard_form(self):
        from services.diagnosis.wording import command
        assert command("connect", "2001:DB8:0:0::1", port=443)["command"] == \
            "Test-NetConnection -ComputerName 2001:db8::1 -Port 443"
        assert command("openssl", "2001:db8::1", port=443)["command"] == "openssl s_client -connect '[2001:db8::1]:443'"

    def test_every_command_says_where_to_run(self):
        from services.diagnosis.wording import command
        for name in ("sniffer", "connect", "ping_big", "openssl", "nslookup", "pathping", "listening"):
            step = command(name, "192.0.2.1", "192.0.2.2", 443) if name == "sniffer" else command(name, "192.0.2.1", port=443)
            assert step["command"] and step["where"] in ("windows", "linux", "linux_server", "fortigate"), name


# ── 모든 세션을 본다 ────────────────────────────────────────────────────────

class TestScope:
    def test_sees_failure_outside_busiest_host(self, run):
        """자동 대상 IP(가장 바쁜 주소) 밖의 장애도 찾는다."""
        cap = Cap()
        for i in range(60):
            web(cap, i * .2, 50000 + i)
        for t in (0, 1, 3):
            cap.tcp(t, "203.0.113.50", 40000, "203.0.113.60", 1433, SYN, 5)
        f = only(run(cap))
        assert f["kind"] == "tcp_no_response" and f["endpoints"]["dst"] == "203.0.113.60"

    def test_scan_is_one_finding(self, run):
        cap = Cap(); web(cap)
        for i in range(120):
            cap.tcp(i * .01, "203.0.113.9", 40000 + i, S, 1 + i, SYN, 5)
            cap.tcp(i * .01 + .001, S, 1 + i, "203.0.113.9", 40000 + i, RST | ACK, 0, 6)
        cap.tcp(1.3, "203.0.113.9", 41000, S, 121, SYN, 5)   # 캡처 끝에 걸린 요청도 같은 묶음
        f = only(run(cap))
        assert (f["kind"], f["confidence"], f["affected_sessions"]) == ("many_ports", "inconclusive", 121)

    def test_client_cannot_reach_anything(self, run):
        cap = Cap()
        for i in range(8):
            for t in (0, 1, 3):
                cap.tcp(t + i * .1, C, 50000 + i, f"203.0.113.{20 + i}", 443, SYN, 5)
        f = only(run(cap))
        assert f["kind"] == "client_wide" and "8곳" in f["title"]

    def test_same_failure_from_many_clients_is_merged(self, run):
        cap = Cap()
        for i in range(10):
            for t in (0, 1, 3):
                cap.tcp(t, f"192.0.2.{20 + i}", 50000, S, 443, SYN, 5)
        f = only(run(cap))
        assert f["affected_sessions"] == 10 and "외 9대" in f["title"] and len(f["evidence"]) <= 6

    def test_blocked_comes_before_slow(self, run):
        cap = Cap()
        for i in range(5):
            c = Conn(cap, i, 50000 + i, 80); c.c(i + .02, GET); c.s(i + 3, OK200); c.close(i + 3.1)
        for t in (0, 1, 3):
            cap.tcp(t, C, 60000, "203.0.113.60", 443, SYN, 5)
        assert [f["kind"] for f in run(cap)["findings"] if f["category"] == "failure"] == ["tcp_no_response", "slow_response"]


class TestPing:
    def ping(self, cap, n, lost=(), t=0.0):
        for i in range(n):
            body = struct.pack(">HH", 7, i) + b"abcdefgh"
            cap.raw(t + i, C, S, 1, struct.pack(">BBH", 8, 0, 0) + body)
            if i not in lost:
                cap.raw(t + i + .01, S, C, 1, struct.pack(">BBH", 0, 0, 0) + body)

    def test_all_answered(self, run):
        cap = Cap(); self.ping(cap, 20)
        out = run(cap)
        assert out["status"] == "no_problem_found" and not out["findings"]
        assert any("핑만" in x for x in out["capture_limits"])      # 서비스까지 정상이라는 말은 아니다

    @pytest.mark.parametrize("lost", [{3, 4, 5}, set(range(20))])
    def test_missing_replies_are_not_ok(self, run, lost):
        cap = Cap(); self.ping(cap, 20, lost)
        out = run(cap)
        assert out["status"] == "inconclusive" and f"{len(lost)}번" in only(out)["why"][0]

    def test_ping_does_not_cover_for_unseen_service(self, run):
        """핑이 된다고 한쪽 방향만 보이는 접속까지 문제없다고 하지 않는다."""
        cap = Cap(); self.ping(cap, 5)
        cap.udp(1, C, 40000, S, 9999, b"hello")
        assert run(cap)["status"] == "inconclusive"

    def test_syslog_only_is_undecided(self, run):
        """syslog 는 도착했는지 확인할 방법이 없다. 막혀 있어도 똑같이 보인다."""
        cap = Cap()
        for i in range(20):
            cap.udp(i, C, 40000, S, 514, b"<13>log")
        assert run(cap)["status"] == "inconclusive"


class TestLimits:
    def test_text_log_without_packets(self, run, tcpdump_text):
        out = run(tcpdump_text.encode(), "t.txt")
        assert out["status"] == "inconclusive" and out["coverage"]["judged"] == 0
        assert any("요약 로그" in x for x in out["capture_limits"])

    def test_mid_capture_and_long_flow(self, run):
        cap = Cap(); c = Conn(cap, dp=80, handshake=False); c.c(.02, GET)
        for i in range(250):
            c.s(.1 + i * .01, bytes(500))
        out = run(cap)
        assert out["status"] == "no_problem_found"
        assert any("캡처 전에" in x for x in out["capture_limits"]) and any("200개" in x for x in out["capture_limits"])

    def test_snaplen_does_not_fake_gaps(self, run):
        """헤더만 저장한 캡처에서도 순번을 바르게 읽는다."""
        cap = Cap()
        for i in range(5):
            c = Conn(cap, i, 50000 + i, 80); c.c(i + .02, GET)
            for j in range(10):
                c.s(i + .05 + j * .01, bytes(1400))
            c.close(i + .5)
        cap.pkts = [(t, p[:60]) for t, p in cap.pkts]
        out = run(cap)
        assert out["status"] == "no_problem_found", out["findings"]
        assert any("snaplen" in x for x in out["capture_limits"])

    def test_har(self, run):
        def e(host, status, wait):
            return {"startedDateTime": "2026-01-01T00:00:00Z", "time": wait, "timings": {"connect": 10, "wait": wait},
                    "request": {"method": "GET", "url": f"https://{host}/", "headers": [{"name": "a", "value": "b"}]},
                    "response": {"status": status, "headers": [{"name": "a", "value": "b"}]}}
        har = {"log": {"entries": [e("a.example.com", 200, 20), e("b.example.com", 502, 20), e("c.example.com", 200, 5000)]}}
        out = run(json.dumps(har).encode(), "t.har")
        assert [f["kind"] for f in out["findings"]] == ["http_error", "slow_response"]
        assert "b.example.com" in out["findings"][0]["title"]


    def test_malformed_flags(self, run):
        cap = Cap(); cap.tcp(0, C, 50000, S, 443, SYN | RST, 1); cap.tcp(1, C, 50000, S, 443, ACK, 2)
        assert run(cap)["status"] == "inconclusive"

    def test_one_broken_session_does_not_hide_others(self, run, monkeypatch):
        from services.diagnosis import engine
        real = engine.analyze_tcp

        def flaky(s, *a):
            if s.src_port == 50001:
                raise ValueError("boom")
            return real(s, *a)
        monkeypatch.setattr(engine, "analyze_tcp", flaky)
        cap = Cap(); web(cap, sp=50001)
        for t in (0, 1, 3):
            cap.tcp(t, C, 50000, S, 443, SYN, 1)
        out = run(cap)
        assert only(out)["kind"] == "tcp_no_response" and any("오류가 나" in x for x in out["capture_limits"])


class TestHar:
    def entry(self, i, wait, connect=-1, host="shop.example.com", status=200):
        return {"startedDateTime": f"2026-01-01T00:00:{i:02d}Z", "time": wait, "timings": {"connect": connect, "wait": wait},
                "request": {"method": "GET", "url": f"https://{host}/{i}", "headers": [{"name": "a", "value": "b"}]},
                "response": {"status": status, "headers": [{"name": "a", "value": "b"}]}}

    def har(self, run, *entries):
        return run(json.dumps({"log": {"entries": list(entries)}}).encode(), "t.har")

    @pytest.mark.parametrize("first", [12, -1])     # 연결 시간이 한 번 있거나 아예 없음
    def test_slow_request_on_reused_connection(self, run, first):
        e = [self.entry(i, 60 + i, first if i == 0 else -1) for i in range(10)] + [self.entry(20, 4200)]
        f = only(self.har(run, *e))
        expect(f, "slow_response", "response", "server", "likely")
        assert "4.2초" in f["title"] and "shop.example.com" in f["title"]

    def test_slow_with_nothing_to_compare(self, run):
        """비교할 값이 하나도 없으면 네트워크와 서버를 가르지 않는다."""
        f = only(self.har(run, self.entry(0, 4200)))
        expect(f, "slow_response", "response", "unknown", "inconclusive")

    def test_far_site_is_not_a_slow_server(self, run):
        """모든 답이 비슷하게 늦으면 먼 서버일 뿐 이 요청만의 문제가 아니다."""
        out = self.har(run, *[self.entry(i, 700 + i * 40) for i in range(9)])
        assert not [f for f in out["findings"] if f["confidence"] != "inconclusive"]

    def test_other_host_is_not_a_baseline(self, run):
        out = self.har(run, self.entry(0, 20, 5, "fast.example.com"), self.entry(1, 3000, host="far.example.com"))
        assert only(out)["confidence"] == "inconclusive"

    def test_normal_har(self, run):
        assert self.har(run, *[self.entry(i, 50 + i * 10, 12 if i == 0 else -1) for i in range(20)])["status"] == "no_problem_found"

    def test_placeholder_addresses_are_not_shown(self, run):
        out = self.har(run, *[self.entry(i, 50, 12) for i in range(3)], self.entry(4, 4000, 12), self.entry(5, 50, 12, status=503),
                       self.entry(6, 0, status=0))
        text = json.dumps([{k: f[k] for k in ("title", "why", "cannot_tell", "next_steps", "endpoints")} for f in out["findings"]])
        assert len(out["findings"]) == 3 and "127.0.0.1" not in text and "198.18." not in text
        assert not any(s["command"] for f in out["findings"] for s in f["next_steps"])

    def test_real_address_in_url_is_kept(self, run):
        f = only(self.har(run, self.entry(0, 20, 5, "198.51.100.20", 503)))
        assert f["endpoints"]["dst"] == "198.51.100.20" and f["endpoints"]["src"] == "" and "127.0.0.1" not in f["title"]


class TestApi:
    def test_errors(self, api_client):
        assert api_client.get("/api/diagnosis/nope").status_code == 400
        assert api_client.get("/api/diagnosis/550e8400-e29b-41d4-a716-446655440000").status_code == 404

    def test_token_and_no_store(self, api_client):
        cap = Cap(); web(cap)
        j = api_client.post("/api/upload", files={"file": ("t.pcap", cap.bytes())}).json()
        url = f"/api/diagnosis/{j['upload_id']}"
        assert api_client.get(url).status_code == 403
        r = api_client.get(url, headers={"X-Upload-Token": j["capture_token"]})
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
