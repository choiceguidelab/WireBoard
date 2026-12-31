# -*- coding: utf-8 -*-
"""첫 화면에 연결하기 전에 고친 판정과 문장."""
import socket

import pytest
from test_diagnosis import ACK, C, D, OK200, S, SYN, T0, Cap, Conn, dns, only, run, web  # noqa: F401
from test_diagnosis_reuse import BAD, GET, OneId, good
from test_diagnosis_screen import ask, failed  # noqa: F401
from test_diagnosis_tries import TestStillFine, query, reply

fine = TestStillFine().fine


class TestCaptureEnd:
    """접속 요청을 다시 보낸 순간 캡처가 끝난 것은 실패가 아니다."""

    def cap(self, make, n, ports, asks, tail):
        cap = make()
        for i in range(n):
            good(cap, i * 5, (1000 + i * 70000, 5000 + i * 90000), 50000 + (i if ports == "new" else 0))
        for a in asks:
            cap.tcp(n * 5 + a, C, 50000 + (n if ports == "new" else 0), S, 80, SYN, 77_000_000)
        if tail:                # 다른 통신이 조금 더 이어짐
            web(cap, n * 5 + asks[-1] + tail, 60000, server="203.0.113.9")
        return cap

    @pytest.mark.parametrize("make", [Cap, OneId])
    @pytest.mark.parametrize("ports", ["new", "same"])
    @pytest.mark.parametrize("n", [1, 5, 60])
    @pytest.mark.parametrize("asks,tail", [((0, 1), 0), ((0, 1), .5), ((0, .5, 1.5), 0), ((0,), 1)])
    def test_ends_while_trying_again(self, run, make, ports, n, asks, tail):  # noqa: F811
        out = run(self.cap(make, n, ports, asks, tail)); fine(out)
        assert [x["params"]["n"] for x in out["limits"] if x["key"] == "limit.edge"] == [1]

    @pytest.mark.parametrize("ports", ["new", "same"])
    @pytest.mark.parametrize("n", [0, 5, 60])
    @pytest.mark.parametrize("asks,tail", [((0, 1), 3), ((0, 1, 3), 0), ((0, 1, 3, 7), 0), ((0,), 4)])
    def test_waited_long_enough(self, run, ports, n, asks, tail):  # noqa: F811
        f = only(run(self.cap(Cap, n, ports, asks, tail)))
        assert (f["kind"], f["affected_sessions"]) == ("tcp_no_response", 1)

    def test_nothing_else_to_judge(self, run):  # noqa: F811
        assert run(self.cap(Cap, 0, "new", (0, 1), 0))["status"] == "inconclusive"


def attempts(cap, answers, gap, ports, resend=()):
    """answers: 접속마다 답이 있었는가. resend: 답이 없을 때 다시 보내는 때."""
    for i, ok in enumerate(answers):
        isn, sp = (1000 + i * 70000, 5000 + i * 90000), 20000 + (i if ports == "new" else 0)
        if ok:
            good(cap, i * gap, isn, sp)
        else:
            for a in (0, *resend):
                cap.tcp(i * gap + a, C, sp, S, 80, SYN, isn[0])
    return len(answers) * gap


class TestReconnected:
    """답이 없던 접속은 포트가 아니라 곧 다시 연결됐는지로 나눈다."""

    def both(self, run, *args, **k):  # noqa: F811
        out = []
        for ports in ("same", "new"):
            cap = Cap(); t = attempts(cap, *args, ports=ports, **k); web(cap, t + 20, 60000, server="203.0.113.9"); out.append(run(cap))
        a, b = ([(f["kind"], f["category"], f["confidence"], f["affected_sessions"], f["ok_count"], f["title"]) for f in x["findings"]
                 if f["category"] != "security"] for x in out)
        assert a == b and out[0]["status"] == out[1]["status"]
        return out[0]

    @pytest.mark.parametrize("gap,resend", [(.5, ()), (1, ()), (2.9, ()), (2.5, (1,))])
    @pytest.mark.parametrize("n,every,said", [(2, 2, False), (40, 40, False), (300, 60, False), (10, 5, True), (300, 20, True)])
    def test_soon(self, run, n, every, said, gap, resend):  # noqa: F811
        """드물면 참고, 잦으면 문제. 기준은 포트를 다시 쓸 때와 같다."""
        out = self.both(run, [i % every != every - 2 for i in range(n)], gap, resend=resend)
        assert out["status"] == ("problem" if said else "no_problem_found")
        f, = [f for f in out["findings"] if f["category"] != "security"]
        assert (f["category"], f["affected_sessions"], f["ok_count"]) == ("failure" if said else "info", n // every, n - n // every)

    @pytest.mark.parametrize("answers,gap,resend", [
        ([True] * 100 + [False] + [True] * 100, 10, ()), ([True] * 100 + [False] + [True] * 5, 3.5, ()),
        ([True] * 100 + [False], 5, ()), ([True] * 100 + [False] + [True] * 50, 20, (1, 3, 7))])
    def test_not_reconnected(self, run, answers, gap, resend):  # noqa: F811
        """다시 연결되지 않았으면 한 번이라도 문제다."""
        f = only(self.both(run, answers, gap, resend=resend))
        assert (f["kind"], f["affected_sessions"], f["ok_count"]) == ("tcp_no_response", 1, len(answers) - 1)

    @pytest.mark.parametrize("before", [150, 400])
    def test_both_kinds_in_one_capture(self, run, before):  # noqa: F811
        """드물게 다시 연결된 것과, 끝에 이어서 실패한 것은 따로 말한다."""
        answers = [i not in (50, 120) for i in range(before)] + [False] * 7 + [True]
        out = self.both(run, answers, 1.0)
        by = {f["category"]: f for f in out["findings"] if f["category"] != "security"}
        assert by["failure"]["affected_sessions"] >= 7 and by["failure"]["affected_sessions"] + by.get("info", {"affected_sessions": 0})["affected_sessions"] == 9
        assert by["failure"]["last_seen"] > by["failure"]["first_seen"]

    def test_still_trying_while_others_connect(self, run):  # noqa: F811
        """다른 접속이 되는 동안에도 계속 다시 보내던 접속은 실패다."""
        cap = Cap()
        for i in range(100):
            good(cap, i * .5, (1000, 5000), 20000 + i)
        for a in (0, 1, 3, 7, 15):
            cap.tcp(10.2 + a, C, 30000, S, 80, SYN, 5)
        f = only(run(cap))
        assert (f["kind"], f["confidence"], f["affected_sessions"]) == ("tcp_no_response", "confirmed", 1)


def vpn(i=0):
    """DNS 가 아닌 148바이트 접속 패킷."""
    return b"\1\0\0\0" + bytes([(i * 37 + k * 91 + 200) % 256 for k in range(144)])


class TestPort53:
    """읽지 못한 것이 적으면 한계로만 적고 판정을 바꾸지 않는다."""

    def cap(self, asks, extra, fixed=True):
        """extra: (내용, 개수, 답도 있는가)."""
        cap = Cap(); web(cap)
        for i in range(asks):
            sp = 40000 if fixed else 10000 + i
            cap.udp(i, C, sp, D, 53, dns(i, f"h{i}.example.com")); cap.udp(i + .02, D, 53, C, sp, dns(i, f"h{i}.example.com", 0, S))
        data, n, both = extra
        for i in range(n):
            sp = 40000 if fixed and data != "vpn" else 45000 + i
            cap.udp(.5 + i * .1, C, sp, D, 53, vpn(i) if data == "vpn" else data)
            if both:
                cap.udp(.52 + i * .1, D, 53, C, sp, vpn(i + 9))
        web(cap, asks + 10, 50001)
        return cap

    def limit(self, out):
        return [(x["key"], x["params"]["n"], x["partial"]) for x in out["limits"] if x["key"] in ("limit.dns_unread", "limit.not_dns")]

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("asks,n", [(1, 1), (30, 2), (400, 1), (1000, 15)])
    def test_a_few_broken_queries(self, run, ask, asks, n, fixed):  # noqa: F811
        cap = self.cap(asks, (query(b"\x3fabc"), n, False), fixed)
        out = run(cap); fine(out)
        assert self.limit(out) == [("limit.dns_unread", n, False)] and not out["partial"]
        a, b = ask(cap, "h0.example.com", "nowhere.example.com")
        assert (a["search"]["result"], b["search"]["result"]) == ("no_problem", "inconclusive")

    @pytest.mark.parametrize("asks,n", [(0, 3), (30, 3), (400, 12)])
    def test_many_broken_queries(self, run, asks, n):  # noqa: F811
        out = run(self.cap(asks, (query(b"\x3fabc"), n, False)))
        assert self.limit(out) == [("limit.dns_unread", n, True)] and out["partial"] and out["status"] == "inconclusive"

    @pytest.mark.parametrize("both", [True, False])
    @pytest.mark.parametrize("asks,n", [(0, 1), (10, 2), (1000, 1)])
    def test_other_traffic_on_the_port(self, run, asks, n, both):  # noqa: F811
        out = run(self.cap(asks, ("vpn", n, both))); fine(out)
        assert self.limit(out) == [("limit.not_dns", n, False)] and not out["partial"]

    def test_mostly_other_traffic(self, run):  # noqa: F811
        out = run(self.cap(0, ("vpn", 5, True)))
        assert self.limit(out) == [("limit.not_dns", 5, True)] and out["status"] == "inconclusive"

    def test_real_failure_is_still_told(self, run):  # noqa: F811
        cap = self.cap(50, ("vpn", 1, False)); cap.udp(0, C, 41000, D, 53, dns(9, "dead.example.com")); cap.udp(2, C, 41000, D, 53, dns(9, "dead.example.com"))
        out = run(cap)
        assert out["status"] == "problem" and only(out)["kind"] == "dns_no_response"


class TestSlowReplyWithResend:
    """답이 늦어 요청을 다시 보낸 것은 손실이 아니라 느린 답이다."""

    def cap(self, n, slow, again=(.3,), reply=5.0, ack="after", long=0, rounds=1):
        """앞의 slow 개는 again 때 요청을 다시 보내고 reply 초 뒤에 답을 받는다. long: 앞서 정상으로 주고받은 횟수."""
        cap = Cap()
        for i in range(n):
            t = i * 8.0; c = Conn(cap, t, 20000 + i, 80); u = t + .02
            for _ in range(long if i < slow else 0):
                c.c(u, GET); c.s(u + .02, OK200); u += .005
            u += .1
            if i >= slow:
                c.c(u, GET); c.s(u + .03, OK200); c.close(u + .1); continue
            seq = c.cs; c.c(u, GET, ack=ack == "first")
            for a in again:
                cap.tcp(u + a, C, c.sp, S, 80, 24, seq, c.ss, GET)
                if ack != "none":
                    c.s(u + a + .01, flags=ACK, ack=False)
            c.s(u + reply, OK200); c.close(u + reply + .1)
        return cap

    @pytest.mark.parametrize("long", [0, 60])
    @pytest.mark.parametrize("ack", ["first", "after"])
    @pytest.mark.parametrize("n,slow", [(6, 6), (20, 6), (200, 6), (200, 200)])
    def test_told_as_slow(self, run, n, slow, ack, long):  # noqa: F811
        if long and n == slow:
            n = slow = 6
        f = only(run(self.cap(n, slow, ack=ack, long=long)))
        assert (f["kind"], f["side"], f["confidence"], f["affected_sessions"], f["ok_count"]) == ("slow_response", "server", "likely", slow, n - slow)
        assert "5.0초" in str(f["why"]) or "4.7초" in str(f["why"])

    @pytest.mark.parametrize("again,reply", [((.3,), .33), ((.3, .9), .93), ((1.0,), 1.03), ((1.0, 3.0), 3.03)])
    @pytest.mark.parametrize("long", [0, 60])
    def test_lost_request_is_not_a_slow_server(self, run, again, reply, long):  # noqa: F811
        """다시 보내자마자 답이 오면 요청이 사라진 것이다."""
        out = run(self.cap(8, 8, again, reply, ack="none", long=long))
        assert "slow_response" not in {f["kind"] for f in failed(out)}

    def test_real_loss_is_still_counted(self, run):  # noqa: F811
        cap = self.cap(20, 6)
        for i in range(12):
            c = Conn(cap, 300 + i * 5, 30000 + i, 80); c.c(300.02 + i * 5, GET); seq = c.ss; c.s(300.05 + i * 5, OK200)
            for a in (.3, .6):
                cap.tcp(300.05 + a + i * 5, S, 80, C, 30000 + i, 24, seq, c.cs, OK200, ttl=60)
            c.close(301 + i * 5)
        assert {f["kind"] for f in failed(run(cap))} == {"slow_response", "packet_loss"}


class TestSameNumbers:
    """문장의 수와 항목의 수가 같다. 모든 결론은 _check_contract 가 함께 본다."""

    @pytest.mark.parametrize("ports", ["new", "same"])
    @pytest.mark.parametrize("n,every", [(40, 4), (12, 3), (9, 3)])
    def test_connected_on_time(self, run, n, every, ports):  # noqa: F811
        cap = Cap()
        for i in range(n):
            reply(cap, i * 3, 20000 + (i if ports == "new" else 0), 300, i % every == 1)
        f = only(run(cap)); ok = n - n // every
        assert f["ok_count"] == ok and f"제때 연결된 접속은 {ok}개" in f["why"][-1] and not any("성공한 연결" in w for w in f["why"])

    @pytest.mark.parametrize("bad", list(BAD))
    def test_every_kind_of_failure(self, run, bad):  # noqa: F811
        """한 서버와 포트에 정상, 그 실패, 늦은 답이 섞여 있다."""
        cap = Cap()
        for i in range(20):
            isn = 1000 + i * 70000, 5000 + i * 90000
            (BAD[bad] if i % 7 == 3 else BAD["slow_reply"] if i % 7 == 5 else good)(cap, i * 60, isn, 20000 + i, 80)
        for f in failed(run(cap)):
            assert f["ok_count"] == 14 or bad == "slow_reply"

    def test_two_ports(self, run):  # noqa: F811
        cap = Cap()
        for i in range(24):
            reply(cap, i * 3, 20000 + i, 300, i % 3 == 1, dp=80 if i % 2 else 443)
        for f in failed(run(cap)):
            assert (f["affected_sessions"], f["ok_count"]) == (4, 8) and "연결 4개가" in f["why"][0]


@pytest.mark.parametrize("fixed", [True, False])
@pytest.mark.parametrize("rcode,kind", [(2, "dns_servfail"), (5, "dns_refused")])
def test_one_server_error_is_one_finding(run, fixed, rcode, kind):  # noqa: F811
    cap = Cap()
    for i in range(500):
        sp, bad = 30000 if fixed else 1024 + i, 300 <= i < 360
        cap.udp(i * 1.5, C, sp, D, 53, dns(i, f"h{i}.example.com"))
        cap.udp(i * 1.5 + .02, D, 53, C, sp, dns(i, f"h{i}.example.com", rcode if bad else 0, None if bad else S))
    web(cap, 800); f = only(run(cap))
    assert (f["kind"], f["affected_sessions"]) == (kind, 60) and "외 59개" in f["title"]


class TestSearchByName:
    """이름으로 찾으면 그 이름에 직접 일어난 일이 먼저다."""

    def cap(self, late=5.0, refused=8, fixed=True, n=60, at=20, rcode=None):
        cap = Cap()
        for i in range(n):
            sp, q = 30000 if fixed else 10000 + i, dns(i, f"v{i}.example.com")
            cap.udp(i * 20, C, sp, D, 53, q); t = i * 20 + .02
            if i == at and late:
                cap.udp(i * 20 + late, C, sp, D, 53, q); t += late
            bad = i == at and rcode
            cap.udp(t, D, 53, C, sp, dns(i, f"v{i}.example.com", rcode if bad else 0, None if bad else S))
        for i in range(refused):
            BAD["refused"](cap, n * 20 + i, (1000, 5000), 40000 + i, 1433)
        web(cap, n * 20 + 30, server="203.0.113.9")
        return cap

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("n,at", [(60, 20), (300, 250)])
    def test_own_delay_comes_first(self, ask, fixed, n, at):  # noqa: F811
        out, = ask(self.cap(fixed=fixed, n=n, at=at), f"v{at}.example.com"); s, fs = out["search"], out["findings"]
        assert (s["result"], [fs[i]["kind"] for i in s["findings"]]) == ("finding", ["dns_slow", "tcp_refused"])
        assert [fs[i]["kind"] for i in s["by_address"]] == ["tcp_refused"] and [fs[i]["kind"] for i in s["notes"]] == ["dns_slow"]

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("n,at", [(60, 20), (300, 250)])
    def test_other_names_are_left_out(self, ask, fixed, n, at):  # noqa: F811
        """같은 포트로 물은 다른 이름의 실패는 이 이름의 일이 아니다."""
        cap = self.cap(late=0, refused=0, fixed=fixed, n=n, at=at, rcode=2)
        a, b = ask(cap, f"v{at}.example.com", f"v{at - 1}.example.com")
        assert [a["findings"][i]["kind"] for i in a["search"]["findings"]] == ["dns_servfail"] and a["search"]["by_address"] == []
        assert (b["search"]["result"], b["search"]["findings"]) == ("no_problem", [])

    def test_only_the_address_failed(self, ask):  # noqa: F811
        """이름은 잘 얻었고 그 주소로 접속하지 못했다."""
        out, by_ip = ask(self.cap(late=0), "v3.example.com", S); s = out["search"]
        assert s["result"] == "finding" and s["findings"] == s["by_address"] and out["findings"][s["findings"][0]]["kind"] == "tcp_refused"
        assert by_ip["search"]["by_address"] == [] and by_ip["search"]["result"] == "finding"

    def test_name_seen_in_the_traffic(self, ask):  # noqa: F811
        cap = Cap(); cap.udp(0, C, 30000, D, 53, dns(1, "www.example.com")); cap.udp(.02, D, 53, C, 30000, dns(1, "www.example.com", 0, S))
        BAD["server_error"](cap, 1, (1000, 5000), 40000, 80); BAD["refused"](cap, 5, (1000, 5000), 40001, 1433); web(cap, 20, server="203.0.113.9")
        out, = ask(cap, "www.example.com"); s, fs = out["search"], out["findings"]
        assert [fs[i]["kind"] for i in s["findings"]] == ["http_error", "tcp_refused"] and [fs[i]["kind"] for i in s["by_address"]] == ["tcp_refused"]


class TestUdpStops:
    """답이 잘 오던 UDP 통신이 도중에 끊긴다."""

    def cap(self, answers, fixed=True, gap=10.0, port=161, retry=(), rtt=.004, same=False):
        cap = Cap()
        for i, ok in enumerate(answers):
            sp, q = 40000 + (0 if fixed else i), b"ask" + bytes(4 if same else [i >> 8, i & 255, 7, 7])
            for a in (0, *(retry if not ok else ())):
                cap.udp(i * gap + a, C, sp, S, port, q)
            if ok:
                cap.udp(i * gap + rtt, S, port, C, sp, b"re" + q)
        web(cap, len(answers) * gap + 5, server="203.0.113.9")
        return cap

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("port", [123, 161, 1812])
    @pytest.mark.parametrize("ok,bad", [(30, 30), (200, 100), (1000, 500), (150, 4)])
    def test_until_the_end(self, run, ok, bad, port, fixed):  # noqa: F811
        f = only(run(self.cap([True] * ok + [False] * bad, fixed, port=port)))
        assert (f["kind"], f["affected_sessions"], f["ok_count"]) == ("udp_no_response", bad, ok)
        assert f["first_seen"] - T0 == pytest.approx(ok * 10, abs=.1) and f"요청 {ok}개에 답했습니다" in str(f["why"])

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("ok", [20, 200])
    def test_comes_back(self, run, ok, fixed):  # noqa: F811
        f = only(run(self.cap([True] * ok + [False] * 12 + [True] * 50, fixed)))
        assert (f["kind"], f["affected_sessions"], f["ok_count"]) == ("udp_no_response", 12, ok + 50)
        assert f["last_seen"] - T0 == pytest.approx((ok + 11) * 10, abs=.1)

    @pytest.mark.parametrize("fixed", [True, False])
    def test_retries_at_the_end(self, run, fixed):  # noqa: F811
        assert only(run(self.cap([True] * 40 + [False], fixed, retry=(1, 2))))["kind"] == "udp_no_response"

    @pytest.mark.parametrize("n", [40, 400])
    @pytest.mark.parametrize("fixed,retry", [(True, ()), (False, ()), (True, (1, 2))])
    def test_now_and_then_is_fine(self, run, n, fixed, retry):  # noqa: F811
        """요청 하나가 어쩌다 답을 받지 못하거나, 캡처가 요청 직후에 끝난다."""
        fine(run(self.cap([i % 15 != 7 for i in range(n - 1)] + [True], fixed, retry=retry)))
        cap = self.cap([True] * n, fixed); cap.pkts = cap.pkts[:-20]; cap.udp(n * 10, C, 40000 if fixed else 50001, S, 161, b"last"); fine(run(cap))

    def test_waiting_for_a_person(self, run):  # noqa: F811
        """RADIUS 인증이 사람의 승인을 기다리는 동안 같은 요청을 되풀이한다."""
        cap = self.cap([True] * 20, port=1812)
        for a in range(0, 15, 3):
            cap.udp(215 + a, C, 40000, S, 1812, b"wait")
        web(cap, 240, server="203.0.113.9"); fine(run(cap))

    def test_from_the_start(self, run):  # noqa: F811
        f = only(run(self.cap([False] * 60)))
        assert (f["kind"], f["affected_sessions"], f["ok_count"]) == ("udp_no_response", 60, 0)


@pytest.mark.parametrize("limit,told", [(50, True), (100_000, False)])
def test_too_many_addresses_are_told(run, monkeypatch, limit, told):  # noqa: F811
    """이름을 얻은 접속의 DNS 단계가 '안 보임'이 되는 이유를 알린다."""
    monkeypatch.setattr("services.parser.long_flow.Budget.MAX_IPS", limit)
    cap = Cap()
    for i in range(300):
        ip = f"203.0.113.{i % 250}"
        cap.udp(i, C, 30000, D, 53, dns(i, f"h{i}.example.com")); cap.udp(i + .02, D, 53, C, 30000, dns(i, f"h{i}.example.com", 0, ip))
    BAD["refused"](cap, 400, (1000, 5000), 40000, 80); web(cap, 410)
    out = run(cap)
    assert ("limit.dns_addresses" in [x["key"] for x in out["limits"]]) == told and not out["partial"]


class TestJustBegun:
    """정상이 이어지다가 캡처 끝까지 연달아 답이 없으면, 드문 무응답과 구분해 판단 불가로 알린다."""

    @pytest.mark.parametrize("ports", ["new", "same"])
    @pytest.mark.parametrize("before", [5, 100, 400])
    @pytest.mark.parametrize("n,gap", [(3, 1.0), (3, .6), (4, .7), (6, .5)])
    def test_told_as_undecided(self, run, before, n, gap, ports):  # noqa: F811
        cap = Cap(); attempts(cap, [True] * before + [False] * n, gap, ports)
        out = run(cap); f = only(out)
        assert (out["status"], f["kind"], f["confidence"]) == ("inconclusive", "tcp_no_response", "inconclusive")
        assert (f["affected_sessions"], f["ok_count"]) == (n, before) and f"이어서 {n}번" in f["why"][0]

    @pytest.mark.parametrize("ports", ["new", "same"])
    @pytest.mark.parametrize("n,gap", [(1, 1.0), (2, 1.0), (2, 2.5)])
    def test_one_try_at_the_end_is_fine(self, run, n, gap, ports):  # noqa: F811
        cap = Cap(); attempts(cap, [True] * 100 + [False] * n, gap, ports); fine(run(cap))

    def test_opened_together(self, run):  # noqa: F811
        """브라우저처럼 여러 개를 한꺼번에 연 순간 캡처가 끝난다."""
        cap = Cap(); attempts(cap, [True] * 30, 1.0, "new")
        for i in range(6):
            cap.tcp(30 + i * .01, C, 40000 + i, S, 80, SYN, 1000)
        web(cap, 31, 60000, server="203.0.113.9"); fine(run(cap))

    @pytest.mark.parametrize("ports", ["new", "same"])
    def test_long_enough_is_a_failure(self, run, ports):  # noqa: F811
        cap = Cap(); attempts(cap, [True] * 100 + [False] * 5, 1.0, ports)
        f = only(run(cap))
        assert (f["kind"], f["confidence"], f["affected_sessions"], f["ok_count"]) == ("tcp_no_response", "likely", 4, 100)


class TestGather:
    """관찰은 증거로 쓸 만큼만 남기고 세지만, 결론의 값은 빠짐없이 맞다."""

    def test_only_a_few_are_kept(self):
        from services.diagnosis.gather import Gather
        from services.diagnosis.model import MAX_EVIDENCE, Obs, Target
        g = Gather(lambda o: (o.kind,), lambda o: (o.ts, o.ts + 1))
        for i in range(1000):
            g.add(Obs("slow_response", Target(f"192.0.2.{i % 200}", i, S, 80, "TCP"), f"s{i // 2}", "likely", info={"conn": i, "seconds": i % 777}, ts=i))
        kept = g.take(); rest, = [o.info["rest"] for o in kept if "rest" in o.info]
        assert len(kept) == MAX_EVIDENCE and max(o.info["seconds"] for o in kept) == 776 and len({o.session_id for o in kept}) == MAX_EVIDENCE
        assert rest.n + len(kept) == 1000 and len(rest.clients | {o.target.client for o in kept}) == 200
        assert (min(rest.first, *[o.ts for o in kept]), max(rest.last, *[o.ts + 1 for o in kept])) == (0, 1000)

    @pytest.mark.parametrize("bad", ["refused", "slow_reply", "no_answer", "tls_alert", "stuck", "slow_connect"])
    def test_many_connections(self, run, bad):  # noqa: F811
        cap = Cap()
        for i in range(120):
            BAD[bad](cap, i * 3, (1000 + i, 5000), 10000 + i, 80)
        cap.pkts = [(t, p.replace(socket.inet_aton(C), socket.inet_aton(f"192.0.2.{10 + int((t - T0) // 3) % 40}"))) for t, p in cap.pkts] \
            if bad in ("refused", "tls_alert") else cap.pkts
        f = only(run(cap))
        assert f["affected_sessions"] == 120 and len(f["clients"]) == (40 if bad in ("refused", "tls_alert") else 1)
        assert f["first_seen"] - T0 < .1 and 119 * 3 <= f["last_seen"] - T0 < 119 * 3 + 20 and f["endpoints"]["sport"] == 0

    @pytest.mark.parametrize("n,findings", [(5, 5), (20, 20), (21, 1), (300, 1)])
    def test_many_missing_names(self, run, n, findings):  # noqa: F811
        cap = Cap(); web(cap, 700)
        for i in range(n):
            cap.udp(i * 2, C, 30000, D, 53, dns(i, f"none{i}.example.com")); cap.udp(i * 2 + .02, D, 53, C, 30000, dns(i, f"none{i}.example.com", 3))
        fs = [f for f in run(cap)["findings"] if f["kind"] == "dns_nxdomain"]
        assert len(fs) == findings and sum(f["affected_sessions"] for f in fs) == n
        assert findings > 1 or f"외 {n - 1}개" in fs[0]["title"]
