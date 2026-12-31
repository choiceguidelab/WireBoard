# -*- coding: utf-8 -*-
"""접속을 시도한 수로 세는 것들: 같은 포트에서 되풀이된 무응답, 첫 SYN 이 사라진 연결의 비율, 손실이 없던 연결의 수."""
import random

import pytest
from test_diagnosis import ACK, C, D, OK200, S, SYN, T0, Cap, Conn, dns, only, run, web  # noqa: F401
from test_diagnosis_long import brief
from test_diagnosis_lost import late_syn
from test_diagnosis_reuse import GET, OneId, good, start
from test_diagnosis_screen import ask, failed  # noqa: F401

from services.parser.long_flow import Budget


def tries(cap, answers, gap, t=0.0, sp=50000, dp=80):
    """answers: 접속마다 답이 있었는가. 접속마다 시작 순번이 다르다."""
    rnd = random.Random(7)
    for ok in answers:
        isn = rnd.getrandbits(32), rnd.getrandbits(32)
        if ok:
            good(cap, t, isn, sp, dp)
        else:
            cap.tcp(t, C, sp, S, dp, SYN, isn[0])
        t += gap
    return t


def notes(out):
    return [f for f in out["findings"] if f["category"] == "info"]


class TestSilentTries:
    @pytest.mark.parametrize("make", [Cap, OneId])
    @pytest.mark.parametrize("gap", [.1, .5, 1.0, 1.7, 2.9, 3.5])
    @pytest.mark.parametrize("before,n", [(0, 5), (0, 40), (0, 150), (0, 1000), (100, 5), (100, 500), (3, 150)])
    def test_never_answered(self, run, ask, before, n, gap, make):  # noqa: F811
        """클라이언트가 곧 포기하고 같은 포트로 또 접속해도 답이 없는 것은 문제다."""
        n = max(n, int(3.1 / gap) + 2)            # 적어도 3초는 이어지게
        cap = make(); tries(cap, [True] * before + [False] * n, gap)
        out = run(cap); f = only(out)
        assert (out["status"], f["kind"], f["failed_stage"], f["side"]) == ("problem", "tcp_no_response", "tcp", "unknown")
        # 캡처의 끝에 걸린 마지막 접속 하나만 빼고 센다
        assert (f["affected_sessions"], f["ok_count"]) == (n - 1, before)
        assert f["first_seen"] - T0 == pytest.approx(before * gap, abs=.01)
        assert [x["params"]["n"] for x in out["limits"] if x["key"] == "limit.edge"] == [1] and not out["partial"]
        for _ in range(2):
            assert ask(cap, S)[0]["search"]["result"] == "finding"

    @pytest.mark.parametrize("gap", [.5, 1.0, 2.9])
    def test_goes_silent_in_the_middle(self, run, gap):  # noqa: F811
        cap = Cap(); t = tries(cap, [True] * 60 + [False] * 30 + [True] * 60, gap); web(cap, t + 5, 60000)
        f = only(run(cap))
        assert (f["kind"], f["affected_sessions"], f["ok_count"]) == ("tcp_no_response", 30, 121)

    @pytest.mark.parametrize("gap", [.5, 1.0, 2.0, 2.9])
    @pytest.mark.parametrize("total,every,said", [(10, 5, True), (100, 10, True), (600, 25, True), (1000, 200, False), (300, 300, False)])
    def test_now_and_then(self, run, gap, total, every, said):  # noqa: F811
        """따로따로 답을 받지 못한 접속은 비율이 높을 때만 문제다."""
        cap = Cap(); t = tries(cap, [i % every != every // 2 for i in range(total)], gap); web(cap, t + 5, 60000)
        out = run(cap); n = total // every
        f = only(out) if said else notes(out)[0]
        assert out["status"] == ("problem" if said else "no_problem_found") and not (notes(out) if said else failed(out))
        assert (f["kind"], f["affected_sessions"], f["ok_count"]) == ("tcp_no_response", n, total - n + 1)
        assert any(f"중 {n}번" in w for w in f["why"])

    @pytest.mark.parametrize("make", [Cap, OneId])
    @pytest.mark.parametrize("gap", [.2, 1.0, 2.0])
    def test_second_try_connects(self, run, gap, make):  # noqa: F811
        cap = make(); tries(cap, [False, True], gap); web(cap, 30, 60000)
        out = run(cap)
        assert out["status"] == "no_problem_found" and not failed(out) and "어쩌다" in notes(out)[0]["title"]

    def test_late_acceptance_is_told(self, run):  # noqa: F811
        """답이 클라이언트가 기다린 시간보다 늦게 온다."""
        cap = Cap()
        for i in range(300):
            cap.tcp(i * .5, C, 50000, S, 80, SYN, 1000 + i * 70000)
            cap.tcp(i * .5 + .7, S, 80, C, 50000, SYN | ACK, 5000 + i * 90000, 1001 + i * 70000, ttl=60)
        web(cap, 400, 60000, server="203.0.113.9")
        f = only(run(cap))
        assert f["kind"] == "tcp_no_response" and any("새로 접속한 뒤에야" in w for w in f["why"])


class TestStillFine:
    """새 규칙이 정상 통신을 문제라고 하지 않는다."""

    def fine(self, out):
        assert out["status"] == "no_problem_found" and not failed(out) and not notes(out), [f["title"] for f in out["findings"]]

    @pytest.mark.parametrize("make", [Cap, OneId])
    @pytest.mark.parametrize("gap", [.5, 1.0, 2.9, 10])
    @pytest.mark.parametrize("n", [1, 20, 21, 22, 300])
    @pytest.mark.parametrize("last", ["answered", "syn", "syn_twice"])
    def test_checks_until_the_capture_ends(self, run, n, gap, make, last):  # noqa: F811
        cap = make(); t = tries(cap, [True] * n, gap)
        if last != "answered":
            cap.tcp(t, C, 50000, S, 80, SYN, 5)
        self.fine(run(cap))

    @pytest.mark.parametrize("n", [10, 25, 100])
    def test_one_syn_is_sent_again(self, run, n):  # noqa: F811
        """접속마다 다시 보내는 일은 드물다. 한 번은 문제가 아니다."""
        cap, t = Cap(), 0.0
        for i in range(n):
            start(cap, t, (1000 + i * 70000, 5000 + i * 90000), syns=(0, 1) if i == n // 2 else (0,)).close(t + 1.2); t += 5
        self.fine(run(cap))

    @pytest.mark.parametrize("n", [3, 30, 150])
    def test_device_rewrites_the_syn(self, run, n):  # noqa: F811
        """순번을 바꿔 보내는 장비의 양쪽을 함께 잡으면 접속마다 SYN 이 둘로 보인다."""
        cap = Cap()
        for i in range(n):
            cap.tcp(i * 5 - .0002, C, 50000 + i, S, 80, SYN, 777_000_000 + i)
            good(cap, i * 5, (1000, 5000), 50000 + i)
        self.fine(run(cap))


def reply(cap, t, sp, size, lost, dp=443, rtt=.01):
    """연결 하나. lost 이면 첫 SYN 이 사라져 1초 늦게 맺어진다."""
    if lost:
        cap.tcp(t, C, sp, S, dp, SYN, 1000)
    c = Conn(cap, t + lost, sp, dp, rtt); u = t + lost + .03
    c.c(u, GET); u += .02
    for i in range(0, size, 1400):
        c.s(u, bytes(min(1400, size - i))); u += .0005
    c.close(u + .02)


class TestLostSynRate:
    @pytest.mark.parametrize("size", [300, 5_000, 20_000, 60_000])
    @pytest.mark.parametrize("n", [12, 40, 120])
    @pytest.mark.parametrize("ports", ["new", "same"])
    def test_a_quarter_is_late(self, run, n, size, ports):  # noqa: F811
        """사라진 SYN 의 비율은 응답의 크기와 상관없이 접속한 수로 센다."""
        cap = Cap()
        for i in range(n):
            reply(cap, i * 3, 20000 + i if ports == "new" else 20000, size, i % 4 == 1)
        out = run(cap); f = only(out)
        assert (out["status"], f["kind"], f["affected_sessions"], f["ok_count"]) == ("problem", "slow_connect", n // 4, n - n // 4)
        assert f"SYN) {n // 4}개" in f["why"][0]

    @pytest.mark.parametrize("size", [300, 20_000])
    @pytest.mark.parametrize("n,lost", [(30, 1), (30, 2), (100, 4), (500, 9)])
    def test_a_few_are_not_a_problem(self, run, n, lost, size):  # noqa: F811
        cap = Cap()
        for i in range(n):
            reply(cap, i * 3, 20000 + i, size if n < 500 else 300, i < lost)
        TestStillFine().fine(run(cap))


class TestLossCounts:
    @pytest.mark.parametrize("ports", ["new", "same"])
    @pytest.mark.parametrize("n,bad", [(8, 3), (40, 12), (60, 60)])
    def test_connections_with_loss_are_not_ok(self, run, n, bad, ports):  # noqa: F811
        cap = Cap()
        for i in range(n):
            c = Conn(cap, i * 5, 20000 + i if ports == "new" else 20000, 80); c.c(i * 5 + .02, GET)
            for k in range(6):
                seq = c.ss; c.s(i * 5 + .05 + k * .3, OK200)
                if i < bad and k < 3:
                    cap.tcp(i * 5 + .28 + k * .3, S, 80, C, c.sp, 24, seq, c.cs, OK200, ttl=60)
            c.close(i * 5 + 2.5)
        f = only(run(cap))
        assert (f["kind"], f["affected_sessions"], f["ok_count"]) == ("packet_loss", bad, n - bad)


def query(name: bytes):
    return b"\0\7\1\0\0\1\0\0\0\0\0\0" + name + b"\0\1\0\1"


class TestDnsNames:
    @pytest.mark.parametrize("name", [b"\xc0\xff", b"\x50" + b"a" * 80 + b"\0"])
    @pytest.mark.parametrize("n", [1, 230])
    def test_malformed_names_are_counted(self, run, name, n):  # noqa: F811
        cap = Cap(); web(cap)
        for i in range(n):
            cap.udp(1 + i * .1, C, 40000, D, 53, query(name))
        out = run(cap)
        assert [x["params"]["n"] for x in out["limits"] if x["key"] == "limit.dns_unread" and x["partial"]] == [n]
        assert out["status"] == "inconclusive" and out["partial"]

    def test_names_and_answers(self):
        from services.payload_extractor.dns_extractor import DNSExtractor
        read = DNSExtractor().extract
        assert read(dns(7, "www.example.com", 0, S)).response_ips == [S]
        assert read(dns(7, "www.example.com", 0, S)).query_name == "www.example.com"
        two = b"\0\7\1\0\0\2\0\0\0\0\0\0\3www\7example\3com\0\0\1\0\1\4mail\xc0\x10\0\x1c\0\1"
        assert (read(two).query_name, read(two).query_type) == ("mail.example.com", "AAAA")

    @pytest.mark.parametrize("n", [1, 150])
    def test_root_and_long_names_are_ordinary(self, run, n):  # noqa: F811
        """이름이 빈 루트 질의와, 길어서 뒤가 저장되지 않은 이름."""
        cap = Cap(); web(cap); long = ".".join(["a" * 40] * 4) + ".example.com"
        for i in range(n):
            t = 1 + i
            cap.udp(t, C, 40000, D, 53, query(b"\0")); cap.udp(t + .01, D, 53, C, 40000, b"\0\7\x81\x80" + query(b"\0")[4:])
            cap.udp(t + .1, C, 40000, D, 53, dns(9, long)); cap.udp(t + .12, D, 53, C, 40000, dns(9, long, 0, S))
        TestStillFine().fine(run(cap))

    def test_long_name_without_an_answer(self, run):  # noqa: F811
        cap = Cap(); web(cap); cap.udp(1, C, 40000, D, 53, dns(9, ".".join(["a" * 40] * 4))); web(cap, 20, 50001)
        assert run(cap)["status"] == "inconclusive"


class TestDnsMemory:
    def flow(self, n, ips=1):
        cap = Cap()
        for i in range(n):
            q = dns(7, f"h{i}.example.com"); a = b"".join(b"\xc0\x0c\0\1\0\1\0\0\0<\0\4" + bytes([198, 51, 100, (i * ips + k) % 256]) for k in range(ips))
            cap.udp(i, C, 40000, D, 53, q)
            cap.udp(i + .02, D, 53, C, 40000, q[:2] + b"\x81\x80\0\1" + bytes([0, ips]) + q[8:] + a)
        web(cap, n + 5)
        return cap

    def test_the_reason_is_the_memory_limit(self, run, monkeypatch):  # noqa: F811
        for limit in (0, 20_000):
            monkeypatch.setattr(Budget, "LIMIT", limit)
            out = run(self.flow(600)); keys = {x["key"]: x for x in out["limits"]}
            assert keys["limit.memory"]["params"]["n"] == 1 and keys["limit.memory"]["partial"] and "limit.dns_truncated" not in keys
            assert out["partial"] and out["status"] == "inconclusive"

    def test_over_tcp_only_the_beginning_is_stored(self, run):  # noqa: F811
        cap = Cap(); c = Conn(cap, 0, 50000, 53)
        for i in range(150):
            q = dns(7, f"h{i}.example.com"); r = dns(7, f"h{i}.example.com", 0, S)
            c.c(1 + i, bytes([0, len(q)]) + q); c.s(1.02 + i, bytes([0, len(r)]) + r)
        c.close(200)
        keys = [x["key"] for x in run(cap)["limits"]]
        assert "limit.dns_truncated" in keys and "limit.memory" not in keys

    def test_everything_kept_is_paid_for(self, monkeypatch):
        """주소와, 답이 없던 이름도 한도에서 뺀다."""
        from services.parser.pcap_parser import PcapParser
        monkeypatch.setattr(Budget, "MAX_IPS", 50)
        budgets = []

        class Spy(Budget):
            def __init__(self, *a):
                super().__init__(*a); budgets.append(self)
        monkeypatch.setattr("services.parser.pcap_parser.Budget", Spy)
        used = []
        for cap in (self.flow(200), self.flow(200, ips=4)):
            _, pkts = PcapParser().parse(cap.bytes()); b = budgets[-1]
            long = max((p.flow_tail for v in pkts.values() for p in v if hasattr(p.flow_tail, "ips")), key=lambda x: len(x.ips))
            assert len(long.ips) == 50 and b.ips_left == 0 and not long.unseen
            used.append(b.LIMIT - b.left)
        assert used[0] >= 50 * 100 + 100 * 200


def test_no_edge_text_for_repeats(run):  # noqa: F811
    cap = Cap(); tries(cap, [False] * 3, 1.0); web(cap, 30, 60000)
    assert "limit.edge" not in [x["key"] for x in run(cap)["limits"]]


def test_same_answer_twice(ask):  # noqa: F811
    """한 캡처를 되풀이해 진단해도 결과가 같다."""
    cap = Cap(); tries(cap, [True] * 90 + [False] * 90, 1.0)
    late_syn(cap, 300, [1.0], 60000)
    a, b, c = ask(cap, S, S, "example.com")
    assert a == b and brief(a) == brief(c)
