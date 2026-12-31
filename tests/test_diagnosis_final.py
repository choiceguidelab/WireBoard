# -*- coding: utf-8 -*-
"""배포 전 마지막 묶음: 크기에 비례하는 계산, 짧게 저장한 DNS, TCP 로 물은 DNS, DNS 오류 세기, Prefer 머리글."""
import struct
import time
from types import SimpleNamespace

import pytest
from test_diagnosis import ACK, C, D, S, Cap, Conn, client_hello, dns, only, run, web  # noqa: F401
from test_diagnosis_release import fine
from test_diagnosis_reuse import start
from test_diagnosis_screen import ask, failed  # noqa: F401
from test_diagnosis_tries import query

from services.diagnosis.engine import _loss, judge
from services.diagnosis.gather import Gather
from services.diagnosis.model import FlowResult, Target
from services.parser.pcap_parser import PcapParser

LONG = "a-rather-long-host-name-for-this-test.branch-office.example.com"


def grows(make, small=1000):
    """크기가 4배일 때 시간이 몇 배인가. 비례하면 4, 제곱이면 16 에 가깝다.

    다른 일로 바쁜 컴퓨터에서도 흔들리지 않게 둘을 번갈아 재고 가장 빠른 것을 쓴다."""
    work, best = (make(small), make(small * 4)), [9e9, 9e9]
    for _ in range(7):
        for i, data in enumerate(work):
            began = time.perf_counter(); data(); best[i] = min(best[i], time.perf_counter() - began)
    return best[1] / best[0]


def test_loss_grows_with_the_size():
    def make(n):
        flows = {}
        for i in range(n):
            r = flows[str(i)] = FlowResult(target=Target(C, i, S, 80 + i % 3, "TCP"), judged=True, connected=True, data_packets=4, retransmits=[1, 2], syn_lost=[1], connect_delay=1.0 + i % 3)
            r.count()
        return lambda: _loss(flows, Gather(lambda o: (o.kind, o.target.dport), lambda o: None))
    assert grows(make) < 9


def test_missing_names_grow_with_the_size():
    def make(n):
        cap = Cap()
        for i in range(n):
            for k, (name, rcode) in enumerate(((f"h{i}.example.com", 0), (f"h{i}.example.net", 3))):
                cap.udp(i * .02 + k * .01, C, 20000 + i, D, 53, dns(i, name)); cap.udp(i * .02 + k * .01 + .004, D, 53, C, 20000 + i, dns(i, name, rcode, None if rcode else S))
        p = PcapParser(); sessions, packets = p.parse(cap.bytes())
        return lambda: judge(SimpleNamespace(sessions=sessions, packet_map=packets, source_type="pcap", capture_stats={}))
    assert grows(make) < 9


@pytest.mark.parametrize("name,noise", [("www.example.com.corp.example", True), ("example.com", False), ("www.example", True), ("www.example.com.x", True), ("xample.com", False),
                                        ("www.example.comx", False), ("www.example.net", False), ("a.www.example.com", False)])
def test_search_suffixes_are_not_missing_names(run, name, noise):  # noqa: F811
    cap = Cap()
    for i, (n, rcode) in enumerate([("www.example.com", 0), (name, 3), ("zz.example.org", 0)]):
        cap.udp(i * 20, C, 40000 + i, D, 53, dns(i, n)); cap.udp(i * 20 + .02, D, 53, C, 40000 + i, dns(i, n, rcode, None if rcode else S))
    web(cap, 90); assert bool(failed(run(cap))) != noise


class TestShortPackets:
    """패킷을 짧게 저장한 캡처(tcpdump -s 96)에서 이름이 잘린 질의도, 답을 받았는지는 번호로 센다."""

    def cap(self, n, reply, snap=96, fixed=False, ok=0):
        cap = Cap()
        for i in range(ok):
            cap.udp(i * .5, C, 30000 + i, D, 53, dns(i, "ok.example.com"), snap=snap); cap.udp(i * .5 + .02, D, 53, C, 30000 + i, dns(i, "ok.example.com", 0, S), snap=snap)
        for i in range(n):
            sp = 45000 if fixed else 45000 + i
            cap.udp(500 + i * 4, C, sp, D, 53, dns(1000 + i, f"h{i}.{LONG}"), snap=snap)
            if reply is not None:
                cap.udp(500.02 + i * 4, D, 53, C, sp, dns(1000 + i, f"h{i}.{LONG}", reply, None if reply else S), snap=snap)
        web(cap, 520 + n * 4)
        return cap

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("snap", [96, 68, 50])
    @pytest.mark.parametrize("n,rcode,kind", [(1, 2, "dns_servfail"), (30, 2, "dns_servfail"), (30, 5, "dns_refused"), (260, 2, "dns_servfail")])
    def test_errors_are_problems(self, run, n, rcode, kind, snap, fixed):  # noqa: F811
        out = run(self.cap(n, rcode, snap, fixed)); f = only(out)
        assert (out["status"], f["kind"], f["affected_sessions"]) == ("problem", kind, n) and "읽지 못한 이름" in f["title"]

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("n", [5, 30, 260])
    def test_no_answer_is_undecided(self, run, ask, n, fixed):  # noqa: F811
        cap = self.cap(n, None, fixed=fixed); out = run(cap)
        assert (out["status"], out["partial"]) == ("inconclusive", True)
        assert ask(cap, D)[0]["search"]["result"] == "inconclusive"

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("snap", [96, 68, 50])
    @pytest.mark.parametrize("n", [5, 260])
    def test_answered_is_fine(self, run, n, snap, fixed):  # noqa: F811
        out = run(self.cap(n, 0, snap, fixed, ok=5)); fine(out); assert not out["partial"]

    def test_one_error_among_many(self, run):  # noqa: F811
        """읽은 이름의 오류처럼, 하나라도 말한다."""
        assert only(run(self.cap(1, 2, ok=400)))["affected_sessions"] == 1


class TestOverTcp:
    """TCP 로 물은 DNS 도 UDP 와 똑같이 센다."""

    def cap(self, n, reply, resend=False):
        cap = Cap()
        for i in range(n):
            c = Conn(cap, i * 5, 40000 + i, 53, server=D); q = struct.pack(">H", 5000 + i) + query(b"\x3fabc")[2:]
            c.c(i * 5 + .02, struct.pack(">H", len(q)) + q)
            if resend:
                cap.tcp(i * 5 + .3, C, 40000 + i, D, 53, 24, c.cs - len(q) - 2, c.ss, struct.pack(">H", len(q)) + q)
            if reply is not None:
                c.s(i * 5 + .5, struct.pack(">H", len(q)) + q[:2] + bytes([0x81, 0x80 | reply]) + q[4:])
            c.close(i * 5 + .6)
        web(cap, n * 5 + 20)
        return cap

    @pytest.mark.parametrize("resend", [True, False])
    @pytest.mark.parametrize("n,rcode,kind", [(1, 2, "dns_servfail"), (20, 2, "dns_servfail"), (20, 5, "dns_refused")])
    def test_errors(self, run, n, rcode, kind, resend):  # noqa: F811
        f, = [f for f in failed(run(self.cap(n, rcode, resend))) if f["kind"].startswith("dns_")]
        assert (f["kind"], f["affected_sessions"], f["endpoints"]["proto"]) == (kind, n, "TCP")

    def test_unread_is_told(self, run):  # noqa: F811
        out = run(self.cap(20, 1)); x, = [x for x in out["limits"] if x["key"] == "limit.dns_unread"]
        assert (x["params"]["n"], x["partial"], out["status"]) == (20, True, "inconclusive")

    def test_answered(self, run):  # noqa: F811
        fine(run(self.cap(20, 0)))

    @pytest.mark.parametrize("size", [100, 900])
    def test_long_answers_are_not_queries(self, run, size):  # noqa: F811
        """답이 여러 조각으로 이어져도 읽지 못한 질의로 세지 않는다."""
        cap = Cap(); c = Conn(cap, 0, 40000, 53, server=D); q = dns(7, "example.com", qtype=252)
        c.c(.02, struct.pack(">H", len(q)) + q); a = dns(7, "example.com", 0, S) + bytes(range(256)) * 8
        a = struct.pack(">H", len(a)) + a
        for k in range(0, len(a), size):
            c.s(.05 + k * .0001, a[k:k + size])
        c.close(1); web(cap, 20); assert not [x for x in run(cap)["limits"] if x["key"] in ("limit.dns_unread", "limit.not_dns")]


@pytest.mark.parametrize("unread", [1, 3])
def test_unread_errors_count_like_read_ones(run, unread):  # noqa: F811
    cap = Cap()
    for i in range(300):
        cap.udp(i, C, 30000 + i, D, 53, dns(i, f"h{i}.example.com")); cap.udp(i + .02, D, 53, C, 30000 + i, dns(i, f"h{i}.example.com", 0, S))
    for i in range(unread):
        q = struct.pack(">H", 5000 + i) + query(b"\x3fabc")[2:]
        cap.udp(310 + i, C, 41000 + i, D, 53, q); cap.udp(310.02 + i, D, 53, C, 41000 + i, q[:2] + b"\x81\x82" + q[4:])
    cap.udp(320, C, 42000, D, 53, dns(9, "bad.example.com")); cap.udp(320.02, D, 53, C, 42000, dns(9, "bad.example.com", 2))
    web(cap, 340); f = only(run(cap))
    assert (f["kind"], f["affected_sessions"], f["names"]) == ("dns_servfail", unread + 1, ["bad.example.com"])


@pytest.mark.parametrize("port", [53, 443])
def test_tls_on_any_port_keeps_its_start(port):
    """TLS 의 시작은 포트와 상관없이 길게 남긴다. 이름과 암호 방식이 뒤에 있다."""
    hello = client_hello() + b"\0" * 700
    cap = Cap(); c = Conn(cap, 0, 50000, port); c.c(.02, hello); _, packets = PcapParser().parse(cap.bytes())
    assert max(len(p.payload_hex) for ps in packets.values() for p in ps) == 2 * min(len(hello), 1024)


@pytest.mark.parametrize("clients", [1, 2, 5])
def test_every_client_is_told(run, clients):  # noqa: F811
    cap = Cap()
    for i in range(clients):
        for a in (0, 1, 3):
            cap.udp(i * 6 + a, f"192.0.2.{20 + i}", 40000 + i, D, 53, dns(i, "app.example.com"))
    web(cap, 60); f = only(run(cap)); others = f"외 {clients - 1}대"
    assert (others in f["title"]) == (clients > 1) and "192.0.2.20" in f["title"] and len(f["clients"]) == clients


class TestPrefer:
    """RFC 7240 의 Prefer: wait 에 적힌 시간도 기다릴 시간이다."""

    def cap(self, header, waited, reply=False, pad=0):
        cap = Cap(); c = start(cap, 0, (1000, 5000), 50000)
        c.c(.02, b"GET /items HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: " + b"p" * pad + b"\r\n" + header + b"\r\n\r\n"); cap.tcp(.03, S, 80, C, 50000, ACK, c.ss, c.cs)
        if reply:
            c.s(waited, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); c.close(waited + .1); waited += 1
        web(cap, waited, 50001, server="203.0.113.9")
        return cap

    @pytest.mark.parametrize("pad", [0, 300])
    @pytest.mark.parametrize("header", [b"Prefer: wait=60", b"prefer: respond-async, wait=60", b'Prefer: wait="60"'])
    def test_still_waiting(self, run, header, pad):  # noqa: F811
        assert run(self.cap(header, 20, pad=pad))["status"] == "inconclusive"
        assert run(self.cap(header, 90, pad=pad))["status"] == "problem"

    def test_answered_at_the_limit(self, run):  # noqa: F811
        assert not [f for f in failed(run(self.cap(b"Prefer: wait=30", 30, reply=True))) if f["confidence"] != "inconclusive"]

    @pytest.mark.parametrize("header", [b"Prefer: return=minimal", b"X-Prefer: wait=60", b"Prefer: wait=2", b"Preferred: wait=60"])
    def test_others(self, run, header):  # noqa: F811
        assert run(self.cap(header, 20))["status"] == "problem"
