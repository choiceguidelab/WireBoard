# -*- coding: utf-8 -*-
"""첫 화면에 연결하기 전에 고친 판정과 문장."""
import pytest
from test_diagnosis import C, S, SYN, Cap, only, run, web  # noqa: F401
from test_diagnosis_reuse import OneId, good
from test_diagnosis_screen import failed  # noqa: F401
from test_diagnosis_tries import TestStillFine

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
