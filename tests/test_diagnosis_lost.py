# -*- coding: utf-8 -*-
"""사라진 DNS 질의와 연결 요청(SYN): 무엇이 사라져 얼마나 늦어졌는지 말하는지 훑는다."""
import pytest
from test_diagnosis import D, GET, OK200, SYN, C, Cap, Conn, S, dns, only, run, web  # noqa: F401

NAME = "www.example.com"


def lookup(cap, asks, reply_at, t=0.0, same_id=True, server=D, name=NAME, extra=()):
    """asks 시각마다 묻고 마지막 질의의 답이 reply_at 에 온다. extra: 더 온 답."""
    for i, a in enumerate(asks):
        k = 0 if same_id else i
        cap.udp(t + a, C, 40000 + k, server, 53, dns(7 + k, name))
    k = 0 if same_id else len(asks) - 1
    for r in (reply_at, *extra):
        cap.udp(t + r, server, 53, C, 40000 + k, dns(7 + k, name, 0, S))


class TestLostDns:
    @pytest.mark.parametrize("same_id", [True, False])
    @pytest.mark.parametrize("rtt", [.001, .03, .2])
    @pytest.mark.parametrize("asks,n", [([0, 1], 1), ([0, 5], 1), ([0, 1, 3], 2), ([0, 1, 2, 4, 8], 4)])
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
