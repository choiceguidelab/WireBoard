# -*- coding: utf-8 -*-
"""같은 포트로 오래 이어지는 통신. 연결과 질의를 포트마다 나눴을 때와 같은 결론, 같은 횟수가 나와야 한다."""
import re

import pytest
from test_diagnosis import C, D, S, SYN, T0, Cap, dns, only, run, web  # noqa: F401
from test_diagnosis_lost import lookup
from test_diagnosis_reuse import BAD, GET, OK200, OneId, good, pad, start
from test_diagnosis_screen import ask, failed  # noqa: F401

from services.parser.long_flow import KEEP_SAME, Budget


def checks(outcomes, fixed, make=Cap, gap=10.0, same_isn=True, sp=50000):
    """outcomes: 연결마다 정상이면 None, 아니면 BAD 의 이름."""
    cap, t = make(), 0.0
    for i, bad in enumerate(outcomes):
        isn = (1000, 5000) if same_isn else (1000 + i * 70000, 5000 + i * 90000)
        port = sp if fixed else 1024 + i
        if bad:
            BAD[bad](cap, t, isn, port, 80)
        else:
            good(cap, t, isn, port)
        t += gap + (30 if bad else 0)
    for i in range(3):
        web(cap, t + i, 65000 + i, server="203.0.113.200")
    return cap


def brief(out):
    return out["status"], out["partial"], sorted((f["kind"], f["side"], f["confidence"], f["affected_sessions"], f["ok_count"]) for f in failed(out))


class TestTcp:
    def same(self, run, *args, **k):  # noqa: F811
        reused, apart = run(checks(*args, fixed=True, **k)), run(checks(*args, fixed=False, **k))
        assert brief(reused) == brief(apart), [f["title"] for f in reused["findings"]]
        return reused

    @pytest.mark.parametrize("n", [20, 21, 22, 60, 300])
    @pytest.mark.parametrize("make", [Cap, OneId])
    @pytest.mark.parametrize("same_isn", [True, False])
    def test_ordinary_checks(self, run, n, make, same_isn):  # noqa: F811
        assert brief(self.same(run, [None] * n, make=make, same_isn=same_isn)) == ("no_problem_found", False, [])

    @pytest.mark.parametrize("make", [Cap, OneId])
    @pytest.mark.parametrize("bad", list(BAD))
    @pytest.mark.parametrize("n,at", [(30, (24, 25)), (30, (19,)), (30, (18, 20)), (60, (59,)), (60, (0, 30, 58))])
    def test_failures_anywhere(self, run, bad, n, at, make):  # noqa: F811
        out = self.same(run, [bad if i in at else None for i in range(n)], make=make)
        assert out["status"] == "problem"

    def test_counts(self, run):  # noqa: F811
        """같은 포트로 10번 연결해 2번 거절."""
        out = self.same(run, [None, None, "refused", None, None, None, "refused", None, None, None])
        f = only(out)
        assert (f["affected_sessions"], f["ok_count"]) == (2, 8) and any("성공한 연결도 8개" in w for w in f["why"])

    @pytest.mark.parametrize("n", [KEEP_SAME - 1, KEEP_SAME + 5, 150])
    def test_counts_beyond_what_is_kept(self, run, n):  # noqa: F811
        f = only(self.same(run, [None] * 40 + ["refused", None] * n))
        assert (f["affected_sessions"], f["ok_count"]) == (n, 40 + n)
        assert f["last_seen"] - T0 == pytest.approx(40 * 10 + (n - 1) * 50, abs=1)

    @pytest.mark.parametrize("lead", [1, 12, 25, 70])
    @pytest.mark.parametrize("first", ["stuck", "tls_silent", "no_answer", "refused"])
    @pytest.mark.parametrize("second", ["refused", "no_answer", "tls_reset"])
    def test_one_failure_right_after_another(self, run, lead, first, second):  # noqa: F811
        """끝난 모습 없이 멎은 연결 뒤에 바로 거절당한 접속."""
        self.same(run, [None] * lead + [first, second, second, None], same_isn=False)

    def test_acceptance_without_its_syn(self, run):  # noqa: F811
        """상한 뒤에서 길 잃은 SYN 다음에, SYN 이 캡처에 없는 새 연결의 수락이 와도 멈추지 않는다."""
        cap, t = Cap(), 0
        for _ in range(25):
            t = good(cap, t, (1000, 5000)) + 1
        t = good(cap, t, (1000, 5000), rounds=3, end="none")
        cap.tcp(t + 1, C, 50000, S, 80, SYN, 99_000_000)
        cap.tcp(t + 2, S, 80, C, 50000, SYN | 16, 88_000_000, 77_000_001, ttl=60)
        cap.tcp(t + 2.01, C, 50000, S, 80, 16, 77_000_001, 88_000_001)
        pad(cap)
        assert not any("오류" in x for x in run(cap)["capture_limits"])

    def test_different_failures_are_all_kept(self, run):  # noqa: F811
        out = self.same(run, [None] * 30 + ["refused"] * 60 + list(BAD))
        assert len({f["kind"] for f in out["findings"]}) >= 9

    def test_evidence_can_be_opened(self, run):  # noqa: F811
        f = only(run(checks([None] * 40 + ["refused"], fixed=True)))
        assert [(e["packet_index"], e["note"]) for e in f["evidence"]] == [(199, "저장된 마지막 패킷. 문제는 이 뒤에 있음")]
        assert any("열어 볼 수는 없습니다" in w for w in f["why"]) and f["first_seen"] - T0 == pytest.approx(400, abs=.1)

    @pytest.mark.parametrize("rounds", [70, 300])
    def test_one_really_long_connection_among_short_ones(self, run, rounds):  # noqa: F811
        """긴 연결의 처리는 그대로이고, 앞뒤의 짧은 연결도 본다."""
        for bad in (None, "refused"):
            cap, t = Cap(), 0
            for i in range(25):
                t = good(cap, t, (1000, 5000)) + 5
            t = good(cap, t, (1000, 5000), rounds=rounds) + 5
            for i in range(25):
                t = good(cap, t, (1000, 5000)) + 5
            if bad:
                BAD[bad](cap, t, (1000, 5000), 50000, 80)
            pad(cap); out = run(cap)
            assert out["status"] == ("problem" if bad else "no_problem_found")
            assert any("긴 TCP 연결 1개" in x for x in out["capture_limits"])

    def test_loss_is_added_up(self, run):  # noqa: F811
        """버린 연결의 재전송도 비율에 들어간다."""
        out = []
        for fixed in (True, False):
            cap = checks([None] * 60, fixed)
            for i in range(60):         # 요청을 0.3초 뒤에 한 번 더
                port = 50000 if fixed else 1024 + i
                cap.tcp(i * 10 + .031, C, port, S, 80, 24, 1001, 5001, b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
                cap.tcp(i * 10 + .055, C, port, S, 80, 24, 1001, 5001, b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
            out.append(sorted(f["kind"] for f in failed(run(cap))))
        assert out[0] == out[1]

    def test_session_view_is_unchanged(self):
        from services.parser.pcap_parser import PcapParser
        sessions, pkts = PcapParser().parse(checks([None] * 60, True).bytes())
        s = max(sessions, key=lambda s: s.packet_count)
        assert s.packet_count > 500 and len(pkts[s.session_id]) == 200 and len(sessions) == 4


class TestDns:
    def flow(self, answers, fixed, gap=2.0, name=lambda i: f"h{i}.example.com"):
        cap = Cap()
        for i, a in enumerate(answers):
            sp = 30000 if fixed else 1024 + i
            if a == "ok":
                lookup(cap, [0], .02, t=i * gap, name=name(i), sp=sp)
            elif a == "slow":
                lookup(cap, [0], 1.7, t=i * gap, name=name(i), sp=sp)
            else:
                cap.udp(i * gap, C, sp, D, 53, dns(7, name(i)))
                if a:
                    cap.udp(i * gap + .02, D, 53, C, sp, dns(7, name(i), a))
        web(cap, len(answers) * gap + 60, 65000)
        return cap

    def same(self, run, *args, **k):  # noqa: F811
        reused, apart = run(self.flow(*args, fixed=True, **k)), run(self.flow(*args, fixed=False, **k))
        assert brief(reused) == brief(apart), [f["title"] for f in reused["findings"]]
        return reused

    @pytest.mark.parametrize("n", [99, 100, 101, 110, 600])
    @pytest.mark.parametrize("one_name", [False, True])
    def test_ordinary(self, run, n, one_name):  # noqa: F811
        out = self.same(run, ["ok"] * n, **({"name": lambda i: "a.example.com"} if one_name else {}))
        assert brief(out) == ("no_problem_found", False, [])

    @pytest.mark.parametrize("gap", [2.0, 20.0])
    @pytest.mark.parametrize("one_name", [False, True])
    def test_server_stops_answering(self, run, gap, one_name):  # noqa: F811
        out = self.same(run, ["ok"] * 200 + [None] * 200, gap=gap, **({"name": lambda i: "a.example.com"} if one_name else {}))
        f = only(out)
        assert (out["status"], f["kind"], f["ok_count"]) == ("problem", "dns_no_response", 200)
        assert "질의에 답하지 않습니다" in f["title"]
        assert f["first_seen"] - T0 == pytest.approx(200 * gap, abs=.1)

    @pytest.mark.parametrize("bad,kind", [(2, "dns_servfail"), (5, "dns_refused"), (3, "dns_nxdomain"), ("slow", "dns_slow")])
    @pytest.mark.parametrize("at", [98, 99, 100, 101, 250])
    def test_failure_anywhere(self, run, bad, kind, at):  # noqa: F811
        out = self.same(run, ["ok"] * at + [bad] * 3 + ["ok"] * 40)
        assert {f["kind"] for f in failed(out)} == {kind}

    def test_same_number_used_again(self, run):  # noqa: F811
        """한참 뒤에 같은 번호로 같은 이름을 물은 것은 다시 보낸 질의가 아니다."""
        assert not run(self.flow(["ok"] * 150, True, gap=40, name=lambda i: "a.example.com"))["findings"]

    def test_many_failures_are_counted(self, run):  # noqa: F811
        f = only(self.same(run, ["ok"] * 50 + [None] * 900, gap=20))
        assert f["affected_sessions"] == 900


class TestMemoryLimit:
    @pytest.fixture
    def tiny(self, monkeypatch):
        monkeypatch.setattr(Budget, "LIMIT", 30_000)

    def test_not_fine_when_the_rest_was_not_seen(self, run, tiny):  # noqa: F811
        for cap in (checks([None] * 25 + ["slow_reply"] * 200, True), checks([None] * 30 + list(BAD) * 5, True)):
            out = run(cap)
            assert out["partial"] and "limit.memory" in [x["key"] for x in out["limits"]] and out["status"] in ("inconclusive", "problem")

    def test_found_problems_stay(self, run, tiny):  # noqa: F811
        out = run(checks([None] * 25 + ["refused"] + ["slow_reply"] * 200, True))
        assert out["partial"] and out["status"] == "problem" and "tcp_refused" in {f["kind"] for f in out["findings"]}

    def test_long_connections(self, run, tiny):  # noqa: F811
        """긴 연결 여럿의 요약이 한도를 넘어도 앞부분의 판정은 남는다."""
        cap = Cap()
        for i in range(5):
            good(cap, i * 10, (1000, 5000), 50000 + i, rounds=80)
        out = run(cap)
        assert out["partial"] and out["status"] == "inconclusive"
        assert 0 < next(x for x in out["limits"] if x["key"] == "limit.memory")["params"]["n"] <= 5

    @pytest.mark.parametrize("many", [3, 6])
    def test_problem_in_the_part_that_was_read(self, run, tiny, many):  # noqa: F811
        """한도에 걸린 긴 연결에서도, 읽은 데까지 찾은 문제는 남는다."""
        cap = Cap()
        for i in range(many):
            c = start(cap, i * 100, (1000, 5000), 50000 + i); t = i * 100 + .1
            c.c(t, GET); c.s(t + 6, OK200); t += 7
            for _ in range(120):
                c.c(t, GET); c.s(t + .03, OK200); t += .05
            c.close(t)
        out = run(cap); f = only(out)
        assert out["partial"] and (f["kind"], f["affected_sessions"]) == ("slow_response", many)

    def test_ordinary_traffic_costs_nothing(self, run, tiny):  # noqa: F811
        """정상으로 끝난 연결과 질의는 쌓이지 않는다."""
        cap = checks([None] * 400, True)
        for i in range(400):
            lookup(cap, [0], .02, t=i * 2.0, name="a.example.com")
        out = run(cap)
        assert (out["status"], out["partial"]) == ("no_problem_found", False)

    def test_dns(self, run, tiny):  # noqa: F811
        cap = Cap()
        for i in range(400):
            cap.udp(i, C, 30000, D, 53, dns(i, f"h{i}.example.com")); cap.udp(i + .02, D, 53, C, 30000, dns(i, f"h{i}.example.com", 0 if i < 100 else 2))
        web(cap, 500); out = run(cap)
        assert out["partial"] and any(f["kind"] == "dns_servfail" for f in out["findings"])


class TestNotes:
    def capture(self):
        cap = Cap()
        for i in range(60):
            lookup(cap, [0, 1] if i == 30 else [0], 1.02 if i == 30 else .02, t=i * 5.0, name=f"h{i}.example.com", sp=20000 + i)
        web(cap, 400)
        return cap

    def test_status_and_search(self, ask):  # noqa: F811
        for q in (C, D, "h30.example.com"):
            out = ask(self.capture(), q)[0]
            f = out["findings"][0]
            assert (out["status"], f["category"], f["kind"]) == ("no_problem_found", "info", "dns_slow")
            assert (out["search"]["result"], out["search"]["findings"], out["search"]["notes"]) == ("no_problem", [], [0])

    def test_after_real_problems(self, run):  # noqa: F811
        cap = self.capture()
        for a in (0, 1, 3):
            cap.tcp(410 + a, C, 50001, S, 443, SYN, 5)
        out = run(cap)
        assert [f["category"] for f in out["findings"]][:2] == ["failure", "info"] and out["status"] == "problem"


def test_sentences_have_no_zero_seconds(run):  # noqa: F811
    for n in (18, 19, 20, 40):
        for bad in BAD:
            for f in run(checks([None] * n + [bad], True))["findings"]:
                assert not re.search(r"(?<![\d.])0(\.0)?초", str((f["title"], f["why"]))), (n, bad, f["why"])
