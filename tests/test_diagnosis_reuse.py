# -*- coding: utf-8 -*-
"""같은 주소와 포트를 다시 쓴 연결. 포트를 다르게 했을 때와 같은 결론이 나와야 한다."""
import re

import pytest
from test_diagnosis import (  # noqa: F401
    ACK, ALERT, APP, C, FIN, GET, OK200, PSH, RST, S, SERVER_HELLO, SYN, Cap, Conn, client_hello, only, run, web,
)

SAME, OTHER = (1000, 5000), (900_000, 7_000_000)        # (클라이언트, 서버) 시작 순번


class OneId(Cap):
    """모든 패킷의 IP ID 가 같은 장비."""

    def raw(self, *a, ipid=None, **k):
        super().raw(*a, ipid=7, **k)


def start(cap, t, isn, sp=50000, dp=80, rtt=.01, syns=(0,)):
    """SYN 을 syns 때마다 보내고 마지막 것에 연결된다."""
    c = Conn(cap, t, sp, dp, rtt, handshake=False)
    c.cs, c.ss = isn[0] + 1, isn[1] + 1
    for a in syns:
        cap.tcp(t + a, C, sp, S, dp, SYN, isn[0])
    u = t + syns[-1]
    cap.tcp(u + rtt, S, dp, C, sp, SYN | ACK, isn[1], isn[0] + 1, ttl=60)
    cap.tcp(u + rtt + .0001, C, sp, S, dp, ACK, isn[0] + 1, isn[1] + 1)
    return c


def good(cap, t, isn, sp=50000, dp=80, end="fin", rounds=1):
    c = start(cap, t, isn, sp, dp); t += .03
    for _ in range(rounds):
        c.c(t, GET); c.s(t + .03, OK200); t += .05
    if end == "fin":
        c.close(t)
    elif end == "server_fin":
        c.s(t, flags=FIN | ACK, ack=False); c.ss += 1; c.c(t + .001, flags=ACK, ack=False)
        c.c(t + .01, flags=FIN | ACK, ack=False); c.cs += 1; c.s(t + .02, flags=ACK, ack=False)
    elif end == "rst":
        c.c(t, flags=RST | ACK, ack=False)
    return t + .05


def no_answer(cap, t, isn, sp, dp):
    for a in (0, 1, 3, 7, 15):
        cap.tcp(t + a, C, sp, S, dp, SYN, isn[0])


def refused(cap, t, isn, sp, dp):
    cap.tcp(t, C, sp, S, dp, SYN, isn[0]); cap.tcp(t + .01, S, dp, C, sp, RST | ACK, 0, isn[0] + 1, ttl=60)


def tls_reset(cap, t, isn, sp, dp):
    c = start(cap, t, isn, sp, dp); c.c(t + .02, client_hello()); c.s(t + .04, flags=RST | ACK, ack=False)


def tls_alert(cap, t, isn, sp, dp):
    c = start(cap, t, isn, sp, dp); c.c(t + .02, client_hello()); c.s(t + .04, ALERT(40)); c.close(t + .06)


def tls_silent(cap, t, isn, sp, dp):
    c = start(cap, t, isn, sp, dp); c.c(t + .02, client_hello()); c.c(t + 20, flags=FIN | ACK, ack=False)


def no_reply(cap, t, isn, sp, dp):
    c = start(cap, t, isn, sp, dp); c.c(t + .02, GET); c.c(t + 20, flags=FIN | ACK, ack=False)


def reset_on_request(cap, t, isn, sp, dp):
    c = start(cap, t, isn, sp, dp); c.c(t + .02, GET, ack=False); c.s(t + .04, flags=RST | ACK, ack=False)


def slow_reply(cap, t, isn, sp, dp):
    c = start(cap, t, isn, sp, dp); c.c(t + .02, GET); c.s(t + 6.4, OK200); c.close(t + 7)


def server_error(cap, t, isn, sp, dp):
    c = start(cap, t, isn, sp, dp); c.c(t + .02, GET); c.s(t + .05, OK200.replace(b"200 OK", b"503 No")); c.close(t + 1)


def slow_connect(cap, t, isn, sp, dp):
    c = start(cap, t, isn, sp, dp, syns=(0, 1, 3)); c.c(t + 3.1, GET); c.s(t + 3.2, OK200); c.close(t + 4)


def stuck(cap, t, isn, sp, dp):
    c = start(cap, t, isn, sp, dp); c.c(t + .02, GET); c.s(t + .05, bytes(1400), ack=False)
    for a in (.3, .9, 2.1, 4.5):
        cap.tcp(t + a, S, dp, C, sp, PSH | ACK, isn[1] + 1, c.cs, bytes(1400), ttl=60)


BAD = {f.__name__: f for f in (no_answer, refused, tls_reset, tls_alert, tls_silent, no_reply, reset_on_request, slow_reply, server_error,
                              slow_connect, stuck)}


def kinds(out):
    return sorted((f["kind"], f["side"], f["confidence"]) for f in out["findings"])


def pad(cap):
    """캡처가 충분히 이어지게 다른 정상 접속을 둔다."""
    for i in range(3):
        web(cap, 4000 + i, 51000 + i)


@pytest.mark.parametrize("make", [Cap, OneId])
@pytest.mark.parametrize("isn", [SAME, OTHER])
@pytest.mark.parametrize("bad", list(BAD))
class TestSecondConnection:
    def both(self, run, build):  # noqa: F811
        """(포트를 다시 쓴 캡처의 결과, 포트만 다르게 한 캡처의 결과)."""
        out = []
        for sp in (50000, 50001):
            cap = build(sp); pad(cap); out.append(run(cap))
        reused, apart = out
        assert apart["status"] == "problem"
        assert (reused["status"], kinds(reused)) == ("problem", kinds(apart)), [f["title"] for f in reused["findings"]]
        assert [re.sub("5000[01]", "", f["title"]) for f in reused["findings"]] == [re.sub("5000[01]", "", f["title"]) for f in apart["findings"]]
        return reused

    @pytest.mark.parametrize("gap,end", [(.5, "rst"), (1, "fin"), (30, "fin"), (30, "server_fin"), (120, "fin"), (300, "rst")])
    def test_failure_after_success(self, run, bad, isn, make, gap, end):  # noqa: F811
        def build(sp):
            cap = make(); t = good(cap, 0, SAME, end=end); BAD[bad](cap, t + gap, isn, sp, 80); return cap
        self.both(run, build)

    @pytest.mark.parametrize("gap", [40, 300])
    def test_failure_after_a_connection_that_went_quiet(self, run, bad, isn, make, gap):  # noqa: F811
        def build(sp):
            cap = make(); t = good(cap, 0, SAME, end="none"); BAD[bad](cap, t + gap, isn, sp, 80); return cap
        self.both(run, build)

    @pytest.mark.parametrize("gap", [40, 300])
    def test_success_after_failure(self, run, bad, isn, make, gap):  # noqa: F811
        if bad in ("no_answer", "refused") and isn == SAME:
            return          # 같은 순번으로 다시 보내다 연결된 것은 한 번의 접속이다
        def build(sp):
            cap = make(); BAD[bad](cap, 0, SAME, 50000, 80); good(cap, gap, isn, sp); return cap
        self.both(run, build)

    @pytest.mark.parametrize("size", [30, 37, 38, 39, 40, 90])
    def test_around_the_storage_limit(self, run, bad, isn, make, size):  # noqa: F811
        """200패킷 상한 앞뒤. 볼 수 없으면 판단 불가로 하고, 문제없음이라고 하지 않는다."""
        cap = make(); t = good(cap, 0, SAME, rounds=size); BAD[bad](cap, t + 5, isn, 50000, 80); pad(cap)
        out = run(cap)
        if size == 30:
            assert out["status"] == "problem"
        assert out["status"] == "problem" and any(f["confidence"] != "inconclusive" for f in out["findings"]) or out["status"] == "inconclusive"
        if size == 90:
            assert out["status"] == "inconclusive" and any("새 연결" in x for x in out["capture_limits"])


@pytest.mark.parametrize("isn", [SAME, OTHER])
class TestNoFalseAlarm:
    @pytest.mark.parametrize("make", [Cap, OneId])
    @pytest.mark.parametrize("gap", [.5, 1, 30, 300])
    @pytest.mark.parametrize("end", ["fin", "server_fin", "rst"])
    @pytest.mark.parametrize("times", [2, 4])
    def test_ordinary_reuse(self, run, isn, make, gap, end, times):  # noqa: F811
        cap, t = make(), 0
        for i in range(times):
            t = good(cap, t, (isn[0] + i * (isn != SAME) * 64000, isn[1] + i * (isn != SAME) * 64000), end=end) + gap
        out = run(cap)
        assert out["status"] == "no_problem_found", [f["title"] for f in out["findings"]]

    def test_ordinary_reuse_after_the_limit(self, run, isn):  # noqa: F811
        cap = Cap(); t = good(cap, 0, SAME, rounds=90); good(cap, t + 5, isn); pad(cap)
        assert run(cap)["status"] == "inconclusive"

    @pytest.mark.parametrize("rounds,at", [(3, .06), (3, .11), (90, .06), (90, 3.02), (90, 4.31)])
    @pytest.mark.parametrize("answer", [True, False])
    def test_stray_syn_inside_a_connection(self, run, isn, rounds, at, answer):  # noqa: F811
        """늦게 도착한 옛 SYN. 서버는 지금 연결의 확인만 다시 보내고, 통신은 그대로 이어진다."""
        cap = Cap(); good(cap, 0, SAME, rounds=rounds)
        first = 1 if isn == SAME else None           # 지금 연결의 SYN 이 늦게 한 번 더 온 것이면 IP ID 도 같다
        cap.tcp(at, C, 50000, S, 80, SYN, isn[0], ipid=first)
        pad(cap)
        assert run(cap)["status"] == "no_problem_found"

    @pytest.mark.parametrize("after", [.02, .8, 20])
    def test_late_copy_after_the_end(self, run, isn, after):  # noqa: F811
        """끝난 뒤에 도착한 앞 연결의 SYN 사본."""
        if isn == OTHER:
            return
        for rounds in (2, 90):
            cap = Cap(); t = good(cap, 0, SAME, rounds=rounds); cap.tcp(t + after, C, 50000, S, 80, SYN, 1000, ipid=1); pad(cap)
            assert run(cap)["status"] == "no_problem_found", rounds

    @pytest.mark.parametrize("late", ["server_fin", "server_data", "client_ack", "client_data"])
    @pytest.mark.parametrize("when", [-.005, .005, .0095, .015, .035])
    def test_old_packets_after_the_new_syn(self, run, isn, late, when):  # noqa: F811
        """앞 연결이 다시 보낸 패킷이 새 연결의 맺기 앞뒤에 섞여도 새 연결의 것으로 보지 않는다."""
        if isn == SAME and when > .01:
            return          # 두 방향의 순번이 모두 같으면 구분할 방법이 없다
        cap = Cap(); t = good(cap, 0, SAME) + 1; good(cap, t, isn)
        cs, ss = 1001 + len(GET), 5001 + len(OK200)
        if late == "server_fin":
            cap.tcp(t + when, S, 80, C, 50000, FIN | ACK, ss, cs + 1, ttl=60)
        elif late == "server_data":
            cap.tcp(t + when, S, 80, C, 50000, PSH | ACK, 5001, cs, OK200, ttl=60)
        elif late == "client_ack":
            cap.tcp(t + when, C, 50000, S, 80, ACK, cs + 1, ss + 1)
        else:
            cap.tcp(t + when, C, 50000, S, 80, PSH | ACK, 1001, 5001, GET)
        out = run(cap)
        assert out["status"] == "no_problem_found", [f["title"] for f in out["findings"]]

    def test_time_wait_handshake(self, run, isn):  # noqa: F811
        """서버가 앞 연결의 확인으로 답하고, 클라이언트가 RST 를 보낸 뒤 다시 시도해 연결된다."""
        cap = Cap(); t = good(cap, 0, SAME) + 1
        cs, ss = 1001 + len(GET) + 1, 5001 + len(OK200) + 1
        cap.tcp(t, C, 50000, S, 80, SYN, OTHER[0]); cap.tcp(t + .01, S, 80, C, 50000, ACK, ss, cs, ttl=60)
        cap.tcp(t + .0101, C, 50000, S, 80, RST, cs); good(cap, t + 1, OTHER)
        out = run(cap)
        assert out["status"] == "no_problem_found", [f["title"] for f in out["findings"]]

    def test_resent_syn(self, run, isn):  # noqa: F811
        cap = Cap(); t = good(cap, 0, SAME)
        c = start(cap, t + 5, isn, syns=(0, 1)); c.c(t + 6.1, GET); c.s(t + 6.2, OK200); c.close(t + 7); pad(cap)
        assert run(cap)["status"] == "no_problem_found"


class TestSentences:
    def zero(self, out):
        for f in out["findings"]:
            for text in (f["title"], *f["why"]):
                assert not re.search(r"(?<![\d.])0(\.0)?초", text), text

    @pytest.mark.parametrize("step", [.012, .05, .15, .25, .5])
    def test_syns_in_quick_succession(self, run, step):  # noqa: F811
        """거의 동시에 온 SYN 여러 개를 '0.0초 늦어졌다'고 하지 않는다."""
        cap = Cap()
        for i in range(4):
            c = start(cap, i * 5, SAME, 50000 + i, syns=tuple(step * k for k in range(4)))
            c.c(i * 5 + 3, GET); c.s(i * 5 + 3.1, OK200); c.close(i * 5 + 3.2)
        out = run(cap); self.zero(out)
        assert out["status"] == ("problem" if step * 3 >= .2 else "no_problem_found")

    @pytest.mark.parametrize("bad", list(BAD))
    @pytest.mark.parametrize("isn", [SAME, OTHER])
    @pytest.mark.parametrize("rounds", [1, 39, 60])
    def test_reuse(self, run, bad, isn, rounds):  # noqa: F811
        cap = Cap(); t = good(cap, 0, SAME, rounds=rounds); BAD[bad](cap, t + 1, isn, 50000, 80); pad(cap)
        self.zero(run(cap))


def test_first_connection_keeps_its_own_tail(run):  # noqa: F811
    """상한 뒤에서 난 앞 연결의 문제는, 그 뒤에 포트를 다시 써도 남는다."""
    cap = Cap(); c = start(cap, 0, SAME); t = .1
    for _ in range(90):
        c.c(t, GET); c.s(t + .03, OK200); t += .05
    c.c(t, GET); c.s(t + 8, OK200); c.close(t + 9); good(cap, t + 30, OTHER); pad(cap)
    out = run(cap)
    assert out["status"] == "problem" and [f["kind"] for f in out["findings"]] == ["slow_response"]
    assert any("새 연결" in x for x in out["capture_limits"])


def test_second_connection_without_its_syn(run):  # noqa: F811
    """두 번째 연결의 SYN 이 캡처에서 빠져도 앞 연결과 섞지 않는다."""
    cap = Cap(); t = good(cap, 0, SAME) + 5; good(cap, t, OTHER)
    cap.pkts = [(a, p) for a, p in cap.pkts if not (abs(a - cap.pkts[0][0] - t) < .001)]
    assert run(cap)["status"] == "no_problem_found"
