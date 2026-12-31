# -*- coding: utf-8 -*-
"""사라진 DNS 질의와 연결 요청(SYN): 무엇이 사라져 얼마나 늦어졌는지 말하는지 훑는다."""
import pytest
from test_diagnosis import D, GET, OK200, SYN, C, Cap, Conn, S, dns, only, run, web  # noqa: F401

NAME = "www.example.com"


def lookup(cap, asks, reply_at, t=0.0, same_id=True, server=D, name=NAME, extra=(), sp=40000):
    """asks 시각마다 묻고 마지막 질의의 답이 reply_at 에 온다. extra: 더 온 답."""
    for i, a in enumerate(asks):
        k = 0 if same_id else i
        cap.udp(t + a, C, sp + k, server, 53, dns(7 + k, name))
    k = 0 if same_id else len(asks) - 1
    for r in (reply_at, *extra):
        cap.udp(t + r, server, 53, C, sp + k, dns(7 + k, name, 0, S))


class TestLostDns:
    @pytest.mark.parametrize("same_id", [True, False])
    @pytest.mark.parametrize("rtt", [.001, .03, .2])
    @pytest.mark.parametrize("asks,n", [([0, 5], 1), ([0, 1, 3], 2), ([0, 1, 2, 4, 8], 4)])
    def test_says_what_was_lost_and_how_long(self, run, same_id, rtt, asks, n):  # noqa: F811
        cap = Cap(); lookup(cap, asks, asks[-1] + rtt, same_id=same_id); web(cap, 20)
        f = only(run(cap))
        assert (f["kind"], f["confidence"], f["side"]) == ("dns_slow", "likely", "unknown")
        assert "사라져" in f["title"] and f"{asks[-1] + rtt:.1f}초" in f["title"] and "느립니다" not in f["title"]
        assert f"질의 {n}개" in f["why"][0] and any("사라졌는지" in x for x in f["cannot_tell"])

    @pytest.mark.parametrize("asks,reply,extra", [([0], 2.5, ()), ([0, 1], 2.5, (3.5,)), ([0, 1], 1.1, (2.1,))])
    def test_slow_server_is_still_slow(self, run, asks, reply, extra):  # noqa: F811
        """다시 물은 만큼 답이 여러 번 오거나 마지막 질의의 답도 늦으면 서버가 느린 것이다."""
        cap = Cap(); lookup(cap, asks, reply, extra=extra); web(cap, 20)
        f = only(run(cap))
        assert f["kind"] == "dns_slow" and "느립니다" in f["title"] and "사라" not in f["title"]

    def lookups(self, cap, total, lost, retry, same_id=True, server2=None, fixed=False):
        """질의 total 개 중 처음 lost 개만 retry 초 뒤에 다시 물어 답을 받는다."""
        for i in range(total):
            t, n, sp = i * 12.0, f"h{i}.example.com", 30000 if fixed else 20000 + i * 2
            if i < lost and server2:
                cap.udp(t, C, sp, D, 53, dns(7, n)); lookup(cap, [0], .02, t=t + retry, server=server2, name=n, sp=sp)
            elif i < lost:
                lookup(cap, [0, retry], retry + .02, t=t, name=n, same_id=same_id, sp=sp)
            else:
                lookup(cap, [0], .02, t=t, name=n, sp=sp)

    @pytest.mark.parametrize("fixed", [False, True])
    @pytest.mark.parametrize("kind", ["same_id", "new_id", "other_server"])
    @pytest.mark.parametrize("total,lost,retry,said", [
        (40, 1, 1, False), (40, 1, 5, False), (100, 2, 1, False), (100, 2, 5, False), (300, 5, 2, False), (300, 1, 5, False),     # 드물다
        (300, 12, 1, True), (20, 4, 1, True), (4, 3, 1, True), (2, 1, 5, True)])                                                 # 비율이 높다
    def test_rare_retries_are_only_a_note(self, run, total, lost, retry, said, kind, fixed):  # noqa: F811
        """드물게 다시 물어 이름을 얻은 것은 참고로만 알리고, 전체 판정은 바꾸지 않는다."""
        cap = Cap(); self.lookups(cap, total, lost, retry, kind == "same_id", "198.51.100.54" if kind == "other_server" else None, fixed)
        web(cap, total * 12 + 20); out = run(cap)
        f, = [f for f in out["findings"] if f["category"] != "security"]
        assert f["category"] == ("failure" if said else "info")
        assert out["status"] == ("no_problem_found" if not said else "inconclusive" if kind == "other_server" else "problem")
        assert any(f"답을 받지 못한 것은 {lost}개" in w and "%" in w for w in f["why"]) and f"{retry}.0초" in str(f["title"] + str(f["why"]))
        assert f["affected_sessions"] == lost

    @pytest.mark.parametrize("fixed", [False, True])
    @pytest.mark.parametrize("total,lost", [(40, 1), (100, 2), (400, 200)])
    def test_no_answer_at_all_is_a_problem(self, run, total, lost, fixed):  # noqa: F811
        cap = Cap()
        for i in range(total):
            lookup(cap, [0, 1, 3], 3.02 if i < total - lost else 1e6, t=i * 40, name=f"h{i}.example.com", sp=30000 if fixed else 20000 + i) \
                if i >= total - lost else lookup(cap, [0], .02, t=i * 40, name=f"h{i}.example.com", sp=30000 if fixed else 20000 + i)
        cap.pkts = [(t, p) for t, p in cap.pkts if t < cap.pkts[0][0] + 500_000]
        web(cap, total * 40 + 20); out = run(cap)
        assert out["status"] == "problem" and [(f["kind"], f["category"], f["affected_sessions"]) for f in out["findings"]
                                                if f["category"] != "security"] == [
            ("dns_no_response", "failure", lost)]

    @pytest.mark.parametrize("total", [99, 100, 101, 150])
    @pytest.mark.parametrize("first", [0, 1])
    def test_one_long_dns_flow(self, run, total, first):  # noqa: F811
        """한 포트로 계속 물으면 앞 200개 패킷만 저장된다. 저장이 끝난 자리의 질의를 답이 없다고 하지 않는다."""
        cap = Cap()
        if first:
            cap.udp(-1, D, 53, C, 40000, dns(9999, NAME, 0, S))
        for i in range(total):
            lookup(cap, [0], .02, t=i * 2.0, name=f"h{i}.example.com")
        web(cap, 900)
        assert not run(cap)["findings"]

    def test_duplicate_capture_is_not_a_retry(self, run):  # noqa: F811
        cap = Cap()
        for t in (0, .0001):
            cap.udp(t, C, 40000, D, 53, dns(1, NAME)); cap.udp(t + .02, D, 53, C, 40000, dns(1, NAME, 0, S))
        web(cap, 5)
        assert run(cap)["status"] == "no_problem_found"

    def test_asking_again_later_is_another_lookup(self, run):  # noqa: F811
        cap = Cap(); lookup(cap, [0], .02); lookup(cap, [0], .02, t=600); web(cap, 700)
        assert run(cap)["status"] == "no_problem_found"

    def test_second_server_answers(self, run):  # noqa: F811
        """첫 DNS 서버가 답하지 않아 둘째 서버로 이름을 얻은 경우에도 늦어진 시간을 적는다."""
        cap = Cap(); cap.udp(0, C, 40000, D, 53, dns(1, NAME)); lookup(cap, [5], 5.02, server="198.51.100.54"); web(cap, 20)
        f = only(run(cap))
        assert f["kind"] == "dns_no_response" and any("5.0초 늦어졌습니다" in w for w in f["why"])


def late_syn(cap, t, resend, sp, rtt=.01, more=0):
    """resend 시각마다 SYN 을 다시 보낸 뒤 연결된다."""
    for a in (0, *resend[:-1]):
        cap.tcp(t + a, C, sp, S, 80, SYN, 1000)
    c = Conn(cap, t + resend[-1], sp, 80, rtt)
    u = t + resend[-1] + .1
    for _ in range(1 + more):
        c.c(u, GET); c.s(u + rtt * 2, OK200); u += .1
    c.close(u)


class TestLostSyn:
    @pytest.mark.parametrize("rtt", [.001, .04, .3])
    @pytest.mark.parametrize("n,more", [(3, 0), (4, 3), (12, 10)])
    def test_connections_delayed_by_one_second(self, run, rtt, n, more):  # noqa: F811
        cap = Cap()
        for i in range(n):
            late_syn(cap, i * 5, [1.0], 50000 + i, rtt, more)
        f = only(run(cap))
        assert (f["kind"], f["failed_stage"], f["affected_sessions"]) == ("slow_connect", "tcp", n), f["title"]
        assert f"{1 + rtt:.1f}초 늦어졌습니다" in f["title"] and "SYN" in f["title"] and "비율" not in str(f)
        assert f"SYN) {n}개" in f["why"][0]

    @pytest.mark.parametrize("resend,sec", [([1, 3], "3.0"), ([1, 3, 7], "7.0")])
    def test_one_connection(self, run, resend, sec):  # noqa: F811
        cap = Cap(); late_syn(cap, 0, resend, 50000)
        f = only(run(cap))
        assert f["kind"] == "slow_connect" and f"{sec}초 늦어졌습니다" in f["title"] and f"SYN) {len(resend)}개" in f["title"]

    def test_not_said_twice(self, run):  # noqa: F811
        cap = Cap()
        for i in range(4):
            late_syn(cap, i * 10, [1, 3], 50000 + i)
        assert only(run(cap))["kind"] == "slow_connect"

    def test_one_lost_syn_among_many_is_quiet(self, run):  # noqa: F811
        cap = Cap(); late_syn(cap, 0, [1], 50000)
        for i in range(30):
            web(cap, 5 + i, 50100 + i)
        assert run(cap)["status"] == "no_problem_found"

    def test_data_loss_also_mentions_syn(self, run):  # noqa: F811
        cap = Cap(); late_syn(cap, 0, [1], 50001)
        c = Conn(cap, 5, dp=80); t = 5.1
        for i in range(40):
            seq = c.ss
            c.s(t, bytes(500), ack=False)
            if i % 5 == 0:
                cap.tcp(t + .25, S, 80, C, 50000, 24, seq, c.cs, bytes(500), ttl=60)
            c.c(t + .3, flags=16); t += .4
        c.close(t)
        f = only(run(cap))
        assert f["kind"] == "packet_loss" and any("SYN" in w and "1.0초" in w for w in f["why"])


class TestLongRoundTrip:
    """왕복이 첫 재전송 타이머(1초)보다 길면 SYN 이 사라지지 않아도 다시 보낸다. 원인은 긴 왕복이다."""

    def talk(self, cap, rtt, sp=50000, t=0.0, at="client", answers=True, data=3, server_wait=0.0):
        """at: 캡처한 곳. answers: 서버가 다시 온 SYN 에도 답하는가."""
        ahead = rtt if at == "client" else .0005
        back = .0002 if at == "client" else rtt
        syns = [a for a in (0, 1, 3) if a < rtt]
        for a in syns:
            cap.tcp(t + a, C, sp, S, 80, SYN, 1000)
        for a in syns if answers else syns[:1]:
            cap.tcp(t + a + ahead, S, 80, C, sp, SYN | 16, 5000, 1001, ttl=60)
        c = Conn(cap, t, sp, 80, handshake=False)
        u = t + ahead + back
        cap.tcp(u, C, sp, S, 80, 16, 1001, 5001)
        for _ in range(data):
            c.c(u + .001, GET, ack=False); u += .001 + ahead + server_wait
            cap.tcp(u, S, 80, C, sp, 24, c.ss, c.cs, OK200, ttl=60); c.ss += len(OK200); u += back
            cap.tcp(u, C, sp, S, 80, 16, c.cs, c.ss)
        c.close(u + .1)
        return cap

    @pytest.mark.parametrize("answers", [True, False])
    @pytest.mark.parametrize("at", ["client", "server"])
    @pytest.mark.parametrize("rtt", [1.05, 1.3, 1.9, 2.6, 3.4])
    @pytest.mark.parametrize("n", [1, 5])
    def test_the_cause_is_the_round_trip(self, run, rtt, at, answers, n):  # noqa: F811
        cap = Cap()
        for i in range(n):
            self.talk(cap, rtt, 50000 + i, i * 60, at, answers)
        f = only(run(cap))
        assert (f["kind"], f["side"], f["affected_sessions"]) == ("high_latency", "network", n), f["title"]
        assert f"{rtt * 1000:.0f}"[:2] in f["title"] and any("사라진 것이 아닙니다" in w for w in f["why"])
        assert "받지 못해" not in str(f)

    @pytest.mark.parametrize("rtt", [.02, .3, .7])
    def test_really_lost_on_a_shorter_path(self, run, rtt):  # noqa: F811
        cap = Cap()
        for i in range(4):
            late_syn(cap, i * 20, [1, 3], 50000 + i, rtt, more=2)
        assert {f["kind"] for f in run(cap)["findings"]} == {"slow_connect"}

    def test_really_lost_on_a_long_path(self, run):  # noqa: F811
        """왕복 1.3초에서 앞의 SYN 두 개가 정말 사라지면 3초 뒤 SYN 의 답이다."""
        cap = Cap()
        for a in (0, 1, 3):
            cap.tcp(a, C, 50000, S, 80, SYN, 1000)
        cap.tcp(4.3, S, 80, C, 50000, SYN | 16, 5000, 1001, ttl=60)
        c = Conn(cap, dp=80, handshake=False); cap.tcp(4.3002, C, 50000, S, 80, 16, 1001, 5001)
        c.c(4.31, GET, ack=False); c.s(5.61, OK200); c.close(6)
        f = [f for f in run(cap)["findings"] if f["kind"] == "slow_connect"]
        assert f and "SYN) 2개" in f[0]["title"] and "4.3초" in f[0]["title"]

    def test_lost_acceptance_seen_at_the_server(self, run):  # noqa: F811
        """서버 쪽 캡처에서 수락(SYN-ACK)이 돌아가다 사라진 것은 긴 왕복이 아니다."""
        cap = Cap()
        for a in (0, 1, 3):
            cap.tcp(a, C, 50000, S, 80, SYN, 1000); cap.tcp(a + .0005, S, 80, C, 50000, SYN | 16, 5000, 1001, ttl=60)
        cap.tcp(3.03, C, 50000, S, 80, 16, 1001, 5001)
        c = Conn(cap, dp=80, handshake=False); t = 3.04
        for _ in range(3):
            c.c(t, GET, ack=False); c.s(t + .001, OK200, ack=False); c.c(t + .031, flags=16); t += .04
        c.close(t)
        f = only(run(cap))
        assert f["kind"] == "slow_connect" and "3.0초" in f["title"]

    @pytest.mark.parametrize("ack_at", [.005, .0099, .5, 1.5])
    def test_packets_in_an_odd_order(self, run, ack_at):  # noqa: F811
        """확인이 수락보다 먼저 잡힌 캡처에서도 판정이 멈추지 않는다."""
        cap = Cap(); cap.tcp(0, C, 50000, S, 80, SYN, 1000); cap.tcp(ack_at, C, 50000, S, 80, 16, 1001, 5001)
        for a in (.01, 1.01):
            cap.tcp(a, S, 80, C, 50000, SYN | 16, 5000, 1001, ttl=60)
        cap.tcp(1, C, 50000, S, 80, SYN, 1000)
        c = Conn(cap, dp=80, handshake=False); c.c(2, GET); c.s(2.1, OK200, ack=False)
        assert not any("오류" in x for x in run(cap)["capture_limits"])
