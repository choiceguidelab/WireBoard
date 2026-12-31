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
