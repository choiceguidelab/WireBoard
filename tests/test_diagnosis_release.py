# -*- coding: utf-8 -*-
"""배포 전에 고친 판정: 짧은 재현 캡처, 기다리는 요청, UDP 의 드문 무응답, 53번 포트 찾기, 결론의 이름과 묶음."""
import struct

import pytest
from test_diagnosis import ACK, C, D, OK200, S, SYN, T0, Cap, Conn, dns, only, run, web  # noqa: F401
from test_diagnosis_ready import attempts, vpn
from test_diagnosis_reuse import BAD, GET, good, start  # noqa: F401
from test_diagnosis_screen import ask, failed  # noqa: F401
from test_diagnosis_tries import TestStillFine, notes, query  # noqa: F401

fine = TestStillFine().fine


class TestShortCapture:
    """접속이 안 되는 것을 보고 바로 캡처를 멈춘다."""

    def cap(self, n=1, asks=(0, 1), end=2.4, before=0, other=20):
        cap = Cap()
        for i in range(other):
            web(cap, i, 50000 + i, server="203.0.113.9")
        for i in range(before):
            good(cap, 5 + i, (1000, 5000), 51000 + i)
        for i in range(n):
            for a in asks:
                cap.tcp(20 + i * .01 + a, C, 40000 + i, S, 80, SYN, 1000 + i)
        web(cap, 20 + end - .1, 60000, server="203.0.113.9")
        return cap

    @pytest.mark.parametrize("n", [1, 4])
    @pytest.mark.parametrize("asks,end", [((0, 1), 1.2), ((0, 1), 2.4), ((0, .3, .9), 2.4), ((0, .5), 2.9)])
    def test_told_as_undecided(self, run, ask, n, asks, end):  # noqa: F811
        cap = self.cap(n, asks, end); out = run(cap); f = only(out)
        assert (out["status"], f["kind"], f["confidence"], f["affected_sessions"]) == ("inconclusive", "tcp_no_response", "inconclusive", n)
        assert "10초 이상" in f["next_steps"][0]["text"] and "하나도 없습니다" in f["why"][0]
        assert ask(cap, S)[0]["search"]["result"] == "inconclusive"

    @pytest.mark.parametrize("asks,before", [((0, 1), 1), ((0, 1), 5), ((0,), 0), ((0,), 5)])
    def test_as_before(self, run, asks, before):  # noqa: F811
        """앞에 성공한 접속이 있거나, 다시 보내기도 전에 끝났다."""
        fine(run(self.cap(1, asks, before=before)))

    def test_long_enough(self, run):  # noqa: F811
        assert run(self.cap(1, (0, 1, 3), 5))["status"] == "problem"


@pytest.mark.parametrize("rare", [True, False])
@pytest.mark.parametrize("ports", ["new", "same"])
@pytest.mark.parametrize("resend", [(), (.5,)])
def test_time_until_reconnected(run, rare, ports, resend):  # noqa: F811
    """1초 뒤 다시 연결됐으면 그 시간을 말한다. 캡처의 끝까지 잰 시간이 아니다."""
    cap = Cap(); attempts(cap, [i != 5 for i in range(60 if rare else 8)] + ([] if rare else [False, True]), 1.0, ports, resend)
    web(cap, 90, 60000, server="203.0.113.9"); f, = [f for f in run(cap)["findings"] if f["category"] != "security"]
    assert f["category"] == ("info" if rare else "failure") and (not rare or f["why"][0].endswith("1.00초 뒤에 다시 접속해 연결됐습니다."))
    assert not any(f"{x}초 동안" in str(f["why"]) for x in range(5, 95))


class TestStillWaiting:
    """기다릴 시간이 적힌 요청이 그 시간 안에 캡처가 끝난 것은 느린 서버라고 할 수 없다."""

    def cap(self, path, waited, close=False, before=0):
        cap = Cap(); c = Conn(cap, 0, 50000, 80); t = .02
        for _ in range(before):
            c.c(t, GET); c.s(t + .02, OK200); t += .05
        c.c(t, b"GET " + path + b" HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
        if close:
            c.close(t + waited)
        web(cap, t + waited, 60000, server="203.0.113.9")
        return cap

    @pytest.mark.parametrize("before", [0, 60])
    @pytest.mark.parametrize("path,waited", [(b"/api?wait=25", 8), (b"/api?wait=25", 24), (b"/x?a=1&timeout=30000", 20), (b"/kv?wait=5m", 200), (b"/x?wait=60s", 30)])
    def test_undecided(self, run, path, waited, before):  # noqa: F811
        f = only(run(self.cap(path, waited, before=before)))
        assert (f["kind"], f["confidence"], f["side"]) == ("no_reply", "inconclusive", "unknown")

    @pytest.mark.parametrize("before", [0, 60])
    @pytest.mark.parametrize("path,waited", [(b"/api?wait=25", 40), (b"/api", 8), (b"/api?wait=5", 20), (b"/x?timeout=5000", 20)])
    def test_problem(self, run, path, waited, before):  # noqa: F811
        """기다릴 시간을 넘겼거나, 그런 말이 없는 요청."""
        assert only(run(self.cap(path, waited, before=before)))["confidence"] == "likely"


class TestUdpNowAndThen:
    """어쩌다 답을 받지 못한 UDP 요청은 접속과 같은 비율로 나누고, 포트에 따라 달라지지 않는다."""

    def cap(self, answers, fixed, gap=10.0, retry=(), port=161, burst=1, reorder=False):
        cap = Cap()
        for i, ok in enumerate(answers):
            for k in range(burst):
                sp, q = 40000 + (0 if fixed else i * burst + k), b"ask%d.%d" % (i, k)
                for a in (0, *(retry if not ok else ())):
                    cap.udp(i * gap + a + k * .001, C, sp, S, port, q)
                if ok:
                    cap.udp(i * gap + .05 + (burst - k if reorder else k) * .001, S, port, C, sp, b"re" + q)
        web(cap, len(answers) * gap + 5, server="203.0.113.9")
        return cap

    def both(self, run, *args, **k):  # noqa: F811
        a, b = ([(f["kind"], f["category"], f["affected_sessions"], f["ok_count"], f["title"], f["why"]) for f in run(self.cap(*args, fixed=x, **k))["findings"]
                 if f["category"] != "security"] for x in (True, False))
        assert a == b
        return a

    @pytest.mark.parametrize("gap,retry", [(10, ()), (10, (1, 2)), (4, ()), (1, ())])
    @pytest.mark.parametrize("n,every,said", [(100, 100, False), (40, 40, False), (400, 100, False), (40, 10, True), (400, 25, True), (6, 3, True)])
    def test_same_ratio_as_connections(self, run, n, every, said, gap, retry):  # noqa: F811
        (kind, category, affected, ok, _, why), = self.both(run, [i % every != 1 for i in range(n)], gap=gap, retry=retry)
        assert (kind, category, affected, ok) == ("udp_no_response", "failure" if said else "info", n // every, n - n // every)
        assert f"{n}개 중 {n // every}개" in why[0]

    @pytest.mark.parametrize("reorder", [True, False])
    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("burst", [2, 7, 60])
    def test_several_at_once(self, run, burst, fixed, reorder):  # noqa: F811
        """여러 요청을 한꺼번에 보내고 답도 몰아서 받는다."""
        fine(run(self.cap([True] * 60, fixed, burst=burst, reorder=reorder)))

    @pytest.mark.parametrize("fixed", [True, False])
    def test_answered_after_a_retry(self, run, fixed):  # noqa: F811
        cap = self.cap([True] * 30, fixed)
        for a, x in ((0, b"late"), (1, b"late"), (2, b"late")):
            cap.udp(302 + a, C, 40000 if fixed else 45000, S, 161, x)
        cap.udp(304.1, S, 161, C, 40000 if fixed else 45000, b"relate"); web(cap, 330, server="203.0.113.9"); fine(run(cap))

    def test_one_observation_a_session(self, run, monkeypatch):  # noqa: F811
        """세션마다 관찰은 하나만 만들고 나머지는 센다. 수와 시각은 그대로다."""
        from services.diagnosis.gather import Gather
        seen, add = [], Gather.add
        monkeypatch.setattr(Gather, "add", lambda self, o: (seen.append(o.kind), add(self, o))[1])
        cap = Cap()
        for i in range(8):
            for r in range(3):
                for k in range(10):
                    cap.udp(r * 5 + i * .01 + k * .0001, C, 40000 + i, S, 161, b"%d.%d.%d" % (i, r, k))
                cap.udp(r * 5 + i * .01 + .1, S, 161, C, 40000 + i, b"re%d.%d" % (i, r))
        web(cap, 30, server="203.0.113.9"); f = only(run(cap))
        assert (seen.count("udp_no_response"), f["affected_sessions"], f["ok_count"]) == (8, 216, 24)
        assert f["last_seen"] - f["first_seen"] == pytest.approx(10.07, abs=.02)


@pytest.mark.parametrize("others,expected", [(1, "inconclusive"), (12, "no_problem")])
def test_search_for_what_could_not_be_read(ask, others, expected):  # noqa: F811
    """53번 포트의 DNS 아닌 통신이 대부분이라 전체가 판단 불가면, 그 주소로 찾아도 판단 불가다."""
    cap = Cap()
    for i in range(5):
        cap.udp(i, C, 45000 + i, D, 53, vpn(i)); cap.udp(i + .02, D, 53, C, 45000 + i, vpn(i + 9))
    for i in range(others):
        web(cap, 10 + i, 50000 + i)
    a, b = ask(cap, D, S)
    assert a["search"]["result"] == expected and b["search"]["result"] == "no_problem"


class TestNames:
    def cap(self, bad, fixed, ok=30):
        """bad: (답 코드 또는 None, 개수) 들."""
        cap, i = Cap(), 0
        for rcode, n in [(0, ok), *bad]:
            for k in range(n):
                sp, q = 30000 if fixed else 1024 + i, f"x{rcode}-{k}.example.com"
                cap.udp(i * 20, C, sp, D, 53, dns(i, q))
                if rcode is not None:
                    cap.udp(i * 20 + .02, D, 53, C, sp, dns(i, q, rcode, None if rcode else S))
                i += 1
        web(cap, i * 20 + 40, 60000)
        return cap

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("rcode,n", [(2, 1), (2, 7), (2, 700), (5, 60), (None, 700), (3, 400)])
    def test_listed_with_the_total(self, run, rcode, n, fixed):  # noqa: F811
        f = only(run(self.cap([(rcode, n)], fixed)))
        assert (len(f["names"]), f["names_total"], f["affected_sessions"]) == (min(n, 20), n, n)
        assert len(set(f["names"])) == len(f["names"]) and f["names"][0] in f["title"]

    @pytest.mark.parametrize("fixed", [True, False])
    def test_each_kind_has_its_own(self, run, fixed):  # noqa: F811
        """한 포트에서 오래 이어져 일부만 남겨도, 종류마다 수와 이름이 맞다."""
        out = run(self.cap([(2, 400), (5, 350), (None, 330)], fixed))
        assert {f["kind"]: (f["affected_sessions"], f["names_total"]) for f in failed(out)} == {
            "dns_servfail": (400, 400), "dns_refused": (350, 350), "dns_no_response": (330, 330)}

    def test_others_have_none(self, run):  # noqa: F811
        cap = Cap(); BAD["refused"](cap, 0, (1000, 5000), 50000, 80); web(cap, 5)
        f = only(run(cap)); assert (f["names"], f["names_total"]) == ([], 0)


class TestUnreadNames:
    """이름을 읽지 못한 질의는 PC 와 서버마다 따지고, 답을 받았는지는 번호로 본다."""
    B = "198.51.100.54"

    def cap(self, n, reply=None, good_n=1000, fixed=True, one_server=False, bare=False):
        """D 는 정상, B 에는 읽지 못할 질의 n 개. reply: 답 코드. bare: 질문을 뺀 답."""
        cap = Cap(); server = D if one_server else self.B
        for i in range(good_n):
            cap.udp(i, C, 30000, D, 53, dns(i, f"h{i}.example.com")); cap.udp(i + .02, D, 53, C, 30000, dns(i, f"h{i}.example.com", 0, S))
        for i in range(n):
            sp, q = (31000 if fixed else 40000 + i), struct.pack(">H", 5000 + i) + query(b"\x3fabc")[2:]
            cap.udp(i + .5, C, sp, server, 53, q)
            if reply is not None:
                cap.udp(i + .52, server, 53, C, sp, q[:2] + bytes([0x81, 0x80 | reply]) + (b"\0" * 8 if bare else q[4:]))
        web(cap, max(good_n, n) + 10)
        return cap

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("n", [3, 20, 300])
    def test_one_silent_server(self, run, ask, n, fixed):  # noqa: F811
        cap = self.cap(n, fixed=fixed); out = run(cap)
        assert out["status"] == "inconclusive" and out["partial"]
        assert [ask(cap, x)[0]["search"]["result"] for x in (self.B, D)] == ["inconclusive", "no_problem"]

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("n,one_server", [(20, False), (300, False), (2, False), (15, True)])
    def test_answered_or_few(self, run, n, one_server, fixed):  # noqa: F811
        out = run(self.cap(n, 0 if n > 15 else None, fixed=fixed, one_server=one_server)); fine(out)
        assert not out["partial"] and [x["params"]["n"] for x in out["limits"] if x["key"] == "limit.dns_unread"] == [n]

    @pytest.mark.parametrize("bare", [True, False])
    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("n,rcode,kind", [(20, 2, "dns_servfail"), (300, 2, "dns_servfail"), (20, 5, "dns_refused")])
    def test_errors_are_failures(self, run, n, rcode, kind, fixed, bare):  # noqa: F811
        f = only(run(self.cap(n, rcode, fixed=fixed, bare=bare)))
        assert (f["kind"], f["affected_sessions"], f["names"]) == (kind, n, []) and "읽지 못한 이름" in f["title"]
        assert f["last_seen"] - f["first_seen"] == pytest.approx(n - 1, abs=.1)

    def test_other_errors(self, run):  # noqa: F811
        """형식 오류(FORMERR) 답도 이름을 얻지 못한 것이다."""
        assert run(self.cap(20, 1))["status"] == "inconclusive"

    @pytest.mark.parametrize("n", [5, 250])
    @pytest.mark.parametrize("fixed", [True, False])
    def test_error_without_the_question(self, run, n, fixed):  # noqa: F811
        """질문을 빼고 오류만 돌려주는 서버. 이름은 질의에서 안다."""
        cap = Cap()
        for i in range(n):
            sp = 30000 if fixed else 20000 + i
            cap.udp(i * 20, C, sp, D, 53, dns(i, f"h{i}.example.com")); cap.udp(i * 20 + .02, D, 53, C, sp, struct.pack(">HHHHHH", i, 0x8182, 0, 0, 0, 0))
        web(cap, n * 20 + 20); f = only(run(cap))
        assert (f["kind"], f["affected_sessions"], f["names_total"]) == ("dns_servfail", n, n)


@pytest.mark.parametrize("reply", [None, 2])
@pytest.mark.parametrize("clients,servers", [(40, 1), (1, 40), (40, 40)])
def test_unread_names_across_pairs(run, ask, clients, servers, reply):  # noqa: F811
    """읽지 못한 질의는 PC 와 서버의 쌍뿐 아니라 PC, 서버, 전체로도 센다."""
    cap = Cap()
    for i in range(80):
        client, server = f"192.0.2.{10 + i % clients}", f"198.51.100.{60 + i % servers}"
        q = struct.pack(">H", 5000 + i) + query(b"\x3fabc")[2:]
        cap.udp(i * .1, client, 40000 + i, server, 53, q)
        if reply:
            cap.udp(i * .1 + .02, server, 53, client, 40000 + i, q[:2] + bytes([0x81, 0x80 | reply]) + q[4:])
    web(cap, 30, server="203.0.113.9"); out = run(cap)
    assert out["status"] == "inconclusive" and out["partial"]
    assert [x["search"]["result"] for x in ask(cap, "192.0.2.10", "198.51.100.60", "203.0.113.9")] == ["inconclusive", "inconclusive", "no_problem"]


@pytest.mark.parametrize("over", ["udp", "tcp"])
@pytest.mark.parametrize("n,rcode,kind", [(n, *x) for n in (100, 118, 150, 200, 249) for x in ((2, "dns_servfail"), (5, "dns_refused"), (3, "dns_nxdomain"), (0, None))])
def test_long_names(run, ask, n, rcode, kind, over):  # noqa: F811
    """이름이 길어도 질의의 종류와 이름을 끝까지 읽는다."""
    name = ".".join(["a" * 40] * (n // 41) + ["b" * (n % 41 or 1), "example", "com"])[-n:].lstrip(".")
    cap = Cap(); web(cap)
    for i in range(3):
        q, a = dns(i, name), dns(i, name, rcode, None if rcode else S)
        if over == "udp":
            cap.udp(5 + i * 20, C, 40000 + i, D, 53, q); cap.udp(5.02 + i * 20, D, 53, C, 40000 + i, a)
        else:
            c = Conn(cap, 5 + i * 20, 40000 + i, 53, server=D)
            c.c(5.02 + i * 20, struct.pack(">H", len(q)) + q); c.s(5.04 + i * 20, struct.pack(">H", len(a)) + a); c.close(5.06 + i * 20)
    web(cap, 80, 50001); out = run(cap)
    if kind is None:
        fine(out)
    else:
        f = only(out); assert (f["kind"], f["affected_sessions"], f["names_total"]) == (kind, 3, 1)
        assert ask(cap, name)[0]["search"]["result"] == "finding"


def test_names_that_look_alike_are_counted(run):  # noqa: F811
    """화면에 줄여 쓰면 같아지는 이름도 따로 센다."""
    cap = Cap()
    for i in range(4):
        name = ".".join(["a" * 60] * 2 + [f"n{i}", "example", "com"])
        cap.udp(i * 20, C, 40000 + i, D, 53, dns(i, name)); cap.udp(i * 20 + .02, D, 53, C, 40000 + i, dns(i, name, 2))
    web(cap, 90); f = only(run(cap))
    assert (f["names_total"], f["affected_sessions"], len(f["names"])) == (4, 4, 1) and "3개" in f["title"]


@pytest.mark.parametrize("text", ["timeoutMs=30000", "timeout_ms=30000", "waitMs=30000", "wait_seconds=30", "timeoutSeconds=30", "maxWait=30", "maxWait=30000",
                                  "max_wait_ms=30000", "waitTimeSeconds=30", "wait_s=30", "timeout=30s"])
def test_time_limit_names(run, text):  # noqa: F811
    """기다릴 시간을 적는 여러 이름. 단위까지 읽는다."""
    for waited, expected in ((12, "inconclusive"), (45, "problem")):
        cap = Cap(); c = start(cap, 0, (1000, 5000), 50000)
        c.c(.02, f"GET /api/messages?{text}&x=1 HTTP/1.1\r\nHost: a.example.com\r\n\r\n".encode()); cap.tcp(.03, S, 80, C, 50000, ACK, c.ss, c.cs)
        web(cap, waited, 50001, server="203.0.113.9"); assert run(cap)["status"] == expected, waited


@pytest.mark.parametrize("text", ["timeoutMs=30", "wait_seconds=5", "timeoutSeconds=1", "waiting=30", "mytimeoutMs=30000"])
def test_time_limit_already_over(run, text):  # noqa: F811
    cap = Cap(); c = start(cap, 0, (1000, 5000), 50000)
    c.c(.02, f"GET /api/messages?{text} HTTP/1.1\r\nHost: a.example.com\r\n\r\n".encode()); cap.tcp(.03, S, 80, C, 50000, ACK, c.ss, c.cs)
    web(cap, 12, 50001, server="203.0.113.9"); assert run(cap)["status"] == "problem"


def answer(cap, t, sp, code, dp=80):
    c = start(cap, t, (1000, 5000), sp, dp); c.c(t + .02, GET); c.s(t + .05, b"HTTP/1.1 %d X\r\nContent-Length: 0\r\n\r\n" % code); c.close(t + .1)


class TestGroups:
    @pytest.mark.parametrize("codes,findings", [(3, 3), (5, 5), (6, 1), (60, 1)])
    def test_many_codes_are_one_finding(self, run, codes, findings):  # noqa: F811
        cap = Cap()
        for i in range(codes * 3):
            answer(cap, i, 20000 + i, 500 + i % codes)
        web(cap, codes * 3 + 5, 60000, server="203.0.113.9")
        fs = failed(run(cap))
        assert len(fs) == findings and sum(f["affected_sessions"] for f in fs) == codes * 3
        assert findings > 1 or f"{codes}종" in fs[0]["title"] and "500, 501, 502" in fs[0]["title"]

    def test_many_alerts_are_one_finding(self, run):  # noqa: F811
        from test_diagnosis import ALERT, client_hello
        cap = Cap(); codes = [40, 42, 43, 44, 45, 46, 48, 70, 71]
        for i, code in enumerate(codes * 2):
            c = start(cap, i, (1000, 5000), 20000 + i, 443); c.c(i + .02, client_hello()); c.s(i + .04, ALERT(code)); c.close(i + .06)
        f = only(run(cap))
        assert (f["kind"], f["affected_sessions"]) == ("tls_alert", 18) and "9종" in f["title"]

    @pytest.fixture
    def small(self, monkeypatch):
        monkeypatch.setattr("services.diagnosis.gather.MAX_GROUPS", 70)

    @pytest.mark.parametrize("kind", ["refused", "no_answer"])
    @pytest.mark.parametrize("n,cut", [(60, 0), (100, 30)])
    def test_too_many_groups_are_told(self, run, ask, small, kind, n, cut):  # noqa: F811
        """상대가 너무 많으면 다 말하지 못했다고 알리고, 빠진 주소를 찾아도 문제없다고 하지 않는다."""
        cap, ips = Cap(), []
        for i in range(n):
            ips.append(f"203.0.113.{i}"); client = f"192.0.2.{10 + i % 100}"
            for a in (0, 1, 3) if kind == "no_answer" else (0,):
                cap.tcp(i + a, client, 20000 + i, ips[i], 80 + i, SYN, 1000)
            if kind == "refused":
                cap.tcp(i + .01, ips[i], 80 + i, client, 20000 + i, 20, 0, 1001, ttl=60)
        web(cap, n + 20); out = run(cap)
        assert out["status"] == "problem" and len(out["findings"]) == 50 and out["partial"] == bool(cut)
        assert [x["params"]["n"] for x in out["limits"] if x["key"] == "limit.groups"] == ([cut] if cut else [])
        assert next(x for x in out["limits"] if x["key"] == "limit.findings_cut")["params"]["total"] == n - cut
        a, b = ask(cap, ips[55], ips[-1])
        assert a["search"]["result"] == "finding" and len(a["findings"]) == 51 and ips[55] in a["findings"][a["search"]["findings"][0]]["title"]
        assert b["search"]["result"] == ("inconclusive" if cut else "finding")

    def test_notes_do_not_take_the_place(self, run, small):  # noqa: F811
        """참고가 아무리 많아도 장애를 말할 자리는 남는다."""
        cap = Cap()
        for i in range(80):                             # 참고: 한 번 답이 없다가 곧 연결된 접속
            server = f"203.0.113.{i + 1}"
            for k in range(30):
                web(cap, k * 10 + i * .01, 20000 + i * 40 + k, server=server)
            cap.tcp(304 + i * .01, C, 10000 + i, server, 80, SYN, 1000); web(cap, 305 + i * .01, 11000 + i, server=server)
        for i in range(60):
            for a in (0, 1, 3):
                cap.tcp(320 + i * .01 + a, f"192.0.2.{20 + i}", 30000 + i, f"198.51.100.{100 + i}", 443, SYN, 1000)
        web(cap, 360, 60000, server="203.0.113.1"); out = run(cap)
        assert len(failed(out)) == 50 and next(x for x in out["limits"] if x["key"] == "limit.groups")["params"]["n"] == 10

    @pytest.mark.parametrize("kind", ["refused", "no_answer"])
    def test_scan_is_one_group(self, run, small, kind):  # noqa: F811
        cap = Cap()
        for i in range(300):
            BAD[kind](cap, i * .1, (1000, 5000), 40000, 1 + i)
        web(cap, 100, server="203.0.113.9"); out = run(cap); f, = failed(out)
        assert (f["kind"], f["affected_sessions"], out["partial"]) == ("many_ports", 300, False) and "300개" in f["title"]

    @pytest.mark.parametrize("kind", ["refused", "no_answer"])
    def test_many_clients_are_one_group(self, run, small, kind):  # noqa: F811
        cap = Cap()
        for i in range(240):
            client = f"192.0.2.{i + 5}"
            for a in (0, 1, 3) if kind == "no_answer" else (0,):
                cap.tcp(i * .1 + a, client, 20000 + i, S, 80, SYN, 1000)
            if kind == "refused":
                cap.tcp(i * .1 + .01, S, 80, client, 20000 + i, 20, 0, 1001, ttl=60)
        web(cap, 60, server="203.0.113.9"); f = only(run(cap))
        assert (f["affected_sessions"], len(f["clients"])) == (240, 240)
