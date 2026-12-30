# -*- coding: utf-8 -*-
"""느린 답 판정을 훑는다: 왕복 시간 x 서버가 쓴 시간, 그리고 일부러 늦추는 답(롱 폴링)."""
import json

import pytest
from test_diagnosis import ACK, APP, GET, OK200, RST, SERVER_HELLO, Cap, Conn, client_hello, only
from test_diagnosis_sweep import kinds, run  # noqa: F401

RTTS = [.001, .02, .1, .2, .3]


def slow(out):
    return [f for f in out["findings"] if f["kind"] == "slow_response"]


def talk(rtt, waits, req=GET, reply=OK200, tls=False, gap=.5, ack=True, before=0, cap=None, sp=50000, hold_last=0.0):
    """요청마다 waits 초 뒤에 답한다. ack: 서버가 요청을 받자마자 따로 확인해 준다. before: 앞에 정상 왕복을 채운다."""
    cap = cap or Cap()
    c = Conn(cap, dp=443 if tls else 80, rtt=rtt, sp=sp)
    t = rtt * 2
    if tls:
        c.c(t, client_hello()); c.s(t + rtt * 1.1, SERVER_HELLO + APP(900)); t += rtt * 2.5
        c.c(t, APP(53)); t += rtt * 1.5 + .001
        req, reply = APP(300), APP(400)
    for _ in range(before):
        c.c(t, req); c.s(t + rtt * 1.05, reply); t += rtt * 2.2 + .001
    for w in waits:
        c.c(t, req, ack=ack)
        t += rtt + w
        c.s(t, reply)
        t += gap
    if hold_last:
        c.c(t, req); t += hold_last
        return cap, c, t
    c.close(t + rtt)
    return cap, c, t


@pytest.mark.parametrize("before", [0, 60])          # 저장 상한 안쪽과 바깥쪽
@pytest.mark.parametrize("rtt", RTTS)
class TestServerTimeSweep:
    @pytest.mark.parametrize("tls", [False, True])
    @pytest.mark.parametrize("server", [1.1, 1.5, 2.2, 5, 12])
    def test_slow_server_at_any_distance(self, run, rtt, before, server, tls):  # noqa: F811
        f = only(run(talk(rtt, [server], tls=tls, before=before)[0]))
        assert (f["kind"], f["side"], f["confidence"]) == ("slow_response", "server", "likely")
        assert f"{server:.1f}초" in f["title"] and f"{rtt * 1000:.0f} ms" in f["title"] and "빠릅니다" not in str(f)

    @pytest.mark.parametrize("server", [0, .1, .4, .8])
    def test_far_or_ordinary_server(self, run, rtt, before, server):  # noqa: F811
        assert run(talk(rtt, [server] * 5, before=before)[0])["status"] == "no_problem_found"

    def test_reply_carries_the_ack(self, run, rtt, before):  # noqa: F811
        """따로 온 확인이 없어도 연결 맺기에서 잰 왕복을 뺀다."""
        f = only(run(talk(rtt, [2], ack=False, before=before)[0]))
        assert f["kind"] == "slow_response" and "2.0초" in f["title"]


class TestServerTimeEdges:
    def test_congested_path_is_not_the_server(self, run):  # noqa: F811
        """요청의 확인도 그만큼 늦게 왔으면 서버가 아니라 길이 밀린 것이다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=.02); c.c(.1, GET, ack=False)
        c.s(1.6, flags=ACK); c.s(1.65, OK200); c.close(2)
        assert "slow_response" not in kinds(run(cap))

    def test_no_handshake_but_ack_seen(self, run):  # noqa: F811
        """중간부터 뜬 캡처라도 요청의 확인이 따로 왔으면 그 뒤가 서버의 시간이다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=.2, handshake=False); c.c(.1, GET); c.s(3.3, OK200); c.close(4)
        f = only(run(cap))
        assert (f["side"], f["confidence"]) == ("server", "likely") and "3.0초" in f["title"]


POLL = b"GET /api/poll?since=1 HTTP/1.1\r\nHost: www.example.com\r\n\r\n"
EMPTY = b"HTTP/1.1 204 No Content\r\n\r\n"


@pytest.mark.parametrize("before", [0, 60])
@pytest.mark.parametrize("rtt", [.001, .1, .3])
class TestHeldReplies:
    """서버가 일부러 답을 늦추는 통신. 느린 서버라고 단정하지 않고, 늦었다는 사실은 숨기지 않는다."""

    def undecided(self, out):
        assert out["status"] == "inconclusive", out["findings"]
        f = only(out)
        assert (f["kind"], f["side"], f["confidence"]) == ("slow_response", "unknown", "inconclusive")
        assert "일부러" in f["title"] and any("일부러" in x for x in f["cannot_tell"])
        return f

    @pytest.mark.parametrize("req,reply", [
        (POLL, OK200), (GET.replace(b"/", b"/feed?timeout=30", 1), OK200), (GET, EMPTY),
        (GET.replace(b"/", b"/long-polling", 1), OK200),
        (GET, b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")])
    @pytest.mark.parametrize("wait", [4, 25])
    def test_http_says_so(self, run, rtt, before, req, reply, wait):  # noqa: F811
        self.undecided(run(talk(rtt, [wait] * 2, req, reply, before=before)[0]))

    @pytest.mark.parametrize("waits", [[30.0] * 3, [25.0], [7, 13, 4, 9], [55, 60, 41]])
    def test_encrypted_poll(self, run, rtt, before, waits):  # noqa: F811
        """내용이 안 보이면 모양으로 본다: 답을 받자마자 다시 묻기, 길고 딱 떨어지는 대기."""
        self.undecided(run(talk(rtt, waits, tls=True, gap=.01, before=before)[0]))

    def test_request_still_waiting(self, run, rtt, before):  # noqa: F811
        """캡처가 끝날 때 롱 폴링이 답을 기다리는 중인 것은 '답 없음'이 아니다."""
        cap, c, t = talk(rtt, [20, 20], POLL, before=before, hold_last=15)
        c.c(t, flags=ACK)
        out = run(cap)
        assert out["status"] == "inconclusive" and all(f["confidence"] == "inconclusive" for f in out["findings"])


@pytest.mark.parametrize("before", [0, 60])
class TestSlowServerIsNotExcused:
    @pytest.mark.parametrize("tls", [False, True])
    @pytest.mark.parametrize("waits,gap", [([4.0] * 3, .5), ([2.1, 6.3, 3.7], 1), ([9.3], 1), ([17.4], 1), ([3, 3.1], .01)])
    def test_plain_slow_replies(self, run, before, tls, waits, gap):  # noqa: F811
        f = only(run(talk(.02, waits, tls=tls, gap=gap, before=before)[0]))
        assert (f["side"], f["confidence"]) == ("server", "likely")

    def test_batch_over_different_pages(self, run, before):  # noqa: F811
        """바로 이어 요청해도 주소가 매번 다르면 되풀이해 기다리는 통신이 아니다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=.02); t = .1
        for i in range(before + 5):
            w = 0 if i < before else 3 + i % 3
            c.c(t, b"GET /item/%d HTTP/1.1\r\nHost: a\r\n\r\n" % i); t += .02 + w; c.s(t, OK200); t += .005
        c.close(t + 1)
        assert only(run(cap))["confidence"] == "likely"

    def test_slow_page_next_to_a_poll(self, run, before):  # noqa: F811
        """같은 연결에 롱 폴링이 섞여 있어도 진짜 느린 요청은 말한다."""
        cap, c, t = talk(.02, [25, 25], POLL, before=before, hold_last=.001)
        c.s(t, OK200); c.c(t + 1, GET); c.s(t + 5, OK200); c.close(t + 6)
        assert [f["confidence"] for f in slow(run(cap))] == ["likely"]


PAGE = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 9000\r\n\r\n" + b"<p>" * 300
REPORT = b"HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nContent-Length: 9000\r\n\r\n"


def http(path, method=b"GET"):
    return method + b" " + path + b" HTTP/1.1\r\nHost: www.example.com\r\n\r\n"


@pytest.mark.parametrize("before", [0, 60])
@pytest.mark.parametrize("wait", [4, 17.3, 30])
class TestNameAloneIsNotEnough:
    """주소에 poll 이나 timeout= 이 있어도 답이 화면이나 보고서면 느린 답이다."""

    def likely(self, f):
        assert (f["side"], f["confidence"]) == ("server", "likely"), f

    @pytest.mark.parametrize("path", [b"/poll/123", b"/poll?id=7", b"/survey/poll", b"/events/2026", b"/notifications"])
    @pytest.mark.parametrize("n", [1, 3])
    def test_page(self, run, before, wait, path, n):  # noqa: F811
        self.likely(only(run(talk(.02, [wait + i for i in range(n)], http(path), PAGE, before=before)[0])))

    @pytest.mark.parametrize("path", [b"/report?timeout=60", b"/export?wait=300", b"/report?timeout=60000&x=1"])
    def test_report_in_pieces(self, run, before, wait, path):  # noqa: F811
        """헤더가 먼저 작게 오고 본문이 뒤따라도 답 전체의 크기로 본다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=.02); t = .1
        for _ in range(before):
            c.c(t, GET); c.s(t + .03, OK200); t += .1
        c.c(t, http(path)); t += wait + .02
        c.s(t, REPORT)
        for i in range(8):
            c.s(t + .001 * (i + 1), b"1,2,3\r\n" * 150)
        c.close(t + 1)
        self.likely(only(run(cap)))

    def test_small_report_that_beats_its_own_limit(self, run, before, wait):  # noqa: F811
        f = only(run(talk(.02, [wait + .3], http(b"/report?timeout=200"), before=before)[0]))
        self.likely(f)
        assert any("기다리는 통신" in w for w in f["why"])

    def test_dead_poll_page(self, run, before, wait):  # noqa: F811
        """답이 없는 설문 페이지를 기다리는 통신이라고 넘기지 않는다."""
        cap, c, t = talk(.02, [], http(b"/poll/123"), before=before, hold_last=wait + 5)
        c.c(t, flags=ACK)
        f = only(run(cap))
        assert (f["kind"], f["confidence"]) == ("no_reply", "likely")


@pytest.mark.parametrize("path", [b"/x?timeout=20", b"/x?timeout=20000", b"/x?wait=20s", b"/x?a=1&block=20000&b=2"])
def test_limit_reached_is_a_held_reply(run, path):  # noqa: F811
    assert only(run(talk(.02, [20.3], http(path))[0]))["confidence"] == "inconclusive"


NEWS = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[1]"
BIG_NEWS = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1300\r\n\r\n" + b"n" * 1300


@pytest.mark.parametrize("before", [0, 60])
class TestMixedLongPoll:
    """정한 시간을 다 채운 답과 소식이 와서 일찍 온 답이 섞인, 가장 흔한 롱 폴링."""

    def undecided(self, out):
        assert out["status"] == "inconclusive", [f["title"] for f in out["findings"]]

    @pytest.mark.parametrize("path", [b"/feed?timeout=30", b"/v1/kv/a?index=7&wait=30s", b"/sync?since=9&timeout=30000", b"/api/poll?timeout=30"])
    @pytest.mark.parametrize("waits", [[30, 12.4], [12.4, 30], [30.1, 3.2, 17.9, 30.1, 8.8], [1.4, 5, 30.05], [21, 30, 29.8], [6.6, 30.2, 2, 2, 25]])
    @pytest.mark.parametrize("gap", [.01, 3])
    def test_one_connection(self, run, before, path, waits, gap):  # noqa: F811
        self.undecided(run(talk(.03, waits, http(path), NEWS, gap=gap, before=before)[0]))

    @pytest.mark.parametrize("path", [b"/feed?timeout=30", b"/feed?wait=30s"])
    @pytest.mark.parametrize("waits", [[30, 12.4], [12.4, 30, 4], [3.1, 12.4, 6.6]])
    @pytest.mark.parametrize("close", [True, False])
    def test_a_new_connection_each_time(self, run, before, path, waits, close):  # noqa: F811
        """마지막 것이 기다리는 중에 캡처가 끝나도 같다."""
        cap, t = Cap(), 0.0
        for i, w in enumerate(waits):
            c = Conn(cap, t, 50000 + i, 80, .03); t += .07
            for _ in range(before if i == 0 or 30 in waits else 0):      # 앞을 채우면 바로 다시 묻는 모양이 아니다
                c.c(t, GET); c.s(t + .04, OK200); t += .06
            c.c(t, http(path)); t += .03 + w; c.s(t, NEWS); c.close(t + .001); t += .05
        if not close:
            c = Conn(cap, t, 50100, 80, .03); c.c(t + .1, http(path)); web = Conn(cap, t + 14, 50101, 80); web.close(t + 15)
        self.undecided(run(cap))

    def test_news_may_be_large(self, run, before):  # noqa: F811
        """그 주소가 시간을 다 채우고 빈 답을 준 적이 있으면, 소식이 커도 기다리는 통신이다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=.03); t = .1
        for _ in range(before):
            c.c(t, GET); c.s(t + .04, OK200); t += .1
        for w, body in ((30, NEWS), (12.4, BIG_NEWS)):
            c.c(t, http(b"/feed?timeout=30")); t += .03 + w; c.s(t, body); c.s(t + .001, b"n" * 1300); t += .02
        c.close(t + 1)
        self.undecided(run(cap))

    @pytest.mark.parametrize("gap", [.01, 3])
    @pytest.mark.parametrize("reply", [PAGE, BIG_NEWS + b"x" * 900])
    def test_slow_reports_still_show(self, run, before, reply, gap):  # noqa: F811
        f = only(run(talk(.03, [12.4, 28, 17], http(b"/report?timeout=60"), reply, gap=gap, before=before)[0]))
        assert f["confidence"] == "likely"

    def test_a_poll_does_not_excuse_another_page(self, run, before):  # noqa: F811
        """같은 연결의 다른 주소까지 덮지 않는다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=.03); t = .1
        for _ in range(before):
            c.c(t, GET); c.s(t + .04, OK200); t += .1
        for path, w in ((b"/feed?timeout=30", 30), (b"/feed?timeout=30", 9), (b"/report?timeout=60", 14.6), (b"/feed?timeout=30", 30)):
            c.c(t, http(path)); t += .03 + w; c.s(t, NEWS); t += .02
        c.close(t + 1)
        f = only(run(cap))
        assert f["confidence"] == "likely" and "14.6초" in f["title"]

    def test_gateway_timeout_is_not_a_poll(self, run, before):  # noqa: F811
        """정한 시간 끝에 온 504 는 시간을 채운 답이 아니라 실패다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=.03); t = .1
        for _ in range(before):
            c.c(t, GET); c.s(t + .04, OK200); t += .1
        for w, body in ((30, b"HTTP/1.1 504 Gateway Timeout\r\n\r\n"), (12.4, NEWS)):
            c.c(t, http(b"/report?timeout=30")); t += .03 + w; c.s(t, body); t += 5
        c.close(t + 1)
        assert {f["kind"]: f["confidence"] for f in run(cap)["findings"]} == {"http_error": "confirmed", "slow_response": "likely"}


@pytest.mark.parametrize("path", [b"/pollution", b"/pollen?x=1", b"/polls/3", b"/x?a=timeout"])
def test_similar_words(run, path):  # noqa: F811
    assert only(run(talk(.02, [12, 13.1], http(path), gap=2)[0]))["confidence"] == "likely"


QUERY = b"\x03" + b"SELECT * FROM orders WHERE note LIKE 'x'"


@pytest.mark.parametrize("before", [0, 60])
@pytest.mark.parametrize("port", [1433, 1521, 3306, 5432, 6379, 27017])
class TestDatabase:
    def talk(self, port, waits, req=QUERY, gap=.005, before=0):
        cap = Cap(); c = Conn(cap, dp=port, rtt=.01); t = .1
        for _ in range(before):
            c.c(t, QUERY * 3); c.s(t + .02, b"R" * 90); t += .1
        for w in waits:
            c.c(t, req * 3 if req is QUERY else req); t += .01 + w; c.s(t, b"R" * 90); t += gap
        c.close(t + 1)
        return cap

    @pytest.mark.parametrize("waits", [[7, 13, 4, 9], [25.4], [2.2, 41, 3.3], [30.0], [22, 27, 35, 24]])
    def test_irregular_is_a_slow_query(self, run, before, port, waits):  # noqa: F811
        out = run(self.talk(port, waits, before=before))
        f = only(out)
        assert out["status"] == "problem" and (f["kind"], f["confidence"]) == ("slow_response", "likely")
        assert "느린 질의일 가능성" in f["title"] and "알림" in str(f["cannot_tell"])

    def test_regular_waits_are_undecided(self, run, before, port):  # noqa: F811
        assert only(run(self.talk(port, [10.0] * 4, before=before)))["confidence"] == "inconclusive"

    @pytest.mark.parametrize("req", [
        b"*3\r\n$5\r\nBLPOP\r\n$4\r\njobs\r\n$1\r\n0\r\n".ljust(90), "WAITFOR (RECEIVE * FROM q), TIMEOUT 60000".encode("utf-16le"),
        b"*6\r\n$5\r\nXREAD\r\n$5\r\nBLOCK\r\n$1\r\n0\r\n".ljust(90), b"BEGIN DBMS_AQ.DEQUEUE(queue_name => 'q'); END;".ljust(90),
        (86).to_bytes(3, "little") + b"\0\x12" + bytes(85), b"\0" * 20 + b"hello\0topologyVersion\0" + bytes(60)])
    def test_commands_that_wait(self, run, before, port, req):  # noqa: F811
        assert only(run(self.talk(port, [7, 13, 4], req, before=before)))["confidence"] == "inconclusive"

    def test_notification_after_listen(self, run, before, port):  # noqa: F811
        """LISTEN 은 바로 답이 오고, 한참 뒤의 알림은 요청 없이 온다. 늦은 답이 아니다."""
        cap = Cap(); c = Conn(cap, dp=port, rtt=.01); t = .1
        for _ in range(before + 1):
            c.c(t, b"Q\0\0\0\x10LISTEN jobs;\0"); c.s(t + .02, b"C\0\0\0\x0bLISTEN\0Z\0\0\0\x05I"); t += .1
        for gap in (37, 12, 95):
            t += gap; c.s(t, b"A\0\0\0\x10" + b"jobs" * 30)
        c.close(t + 1)
        assert run(cap)["status"] == "no_problem_found"


@pytest.mark.parametrize("before", [1, 60])
class TestResetSide:
    @pytest.mark.parametrize("ttl,side", [(60, "server"), (250, "network")])
    def test_side_does_not_depend_on_idle_time(self, run, before, ttl, side):  # noqa: F811
        seen = set()
        for idle in (.5, 5, 29, 31, 300, 7200):
            cap = Cap(); c = Conn(cap, dp=80); t = .02
            for _ in range(before):
                c.c(t, GET); c.s(t + .02, OK200); t += .1
            c.c(t + idle, GET * 3, ack=False); c.s(t + idle + .012, flags=RST, ttl=ttl)
            f = only(run(cap))
            seen.add((f["kind"], f["side"], f["confidence"]))
            assert any("쉰" in w and (f"{idle:.0f}초" in w or idle < 1) for w in f["why"]), f["why"]
        assert seen == {("reset_on_request", side, "likely")}


class TestHarServerAddress:
    def har(self, api_client, ip, **timings):
        e = [{"startedDateTime": f"2026-01-01T00:00:0{i}Z", "time": w, "serverIPAddress": ip,
              "timings": {"connect": -1, "wait": w, **timings},
              "request": {"method": "GET", "url": "https://shop.example.com/a", "headers": [{"name": "a", "value": "b"}]},
              "response": {"status": 200, "headers": [{"name": "a", "value": "b"}]}} for i, w in enumerate((50, 60, 4200))]
        j = api_client.post("/api/upload", files={"file": ("t.har", json.dumps({"log": {"entries": e}}).encode())}).json()
        return only(api_client.get(f"/api/diagnosis/{j['upload_id']}", headers={"X-Upload-Token": j["capture_token"]}).json())

    @pytest.mark.parametrize("ip,want", [("203.0.113.80", "203.0.113.80"), ("2001:DB8:0::80", "2001:db8::80"),
                                         ("[2001:DB8:0::80]", "2001:db8::80")])
    def test_real_address_is_used(self, api_client, ip, want):
        f = self.har(api_client, ip)
        assert f["endpoints"]["dst"] == want and f["endpoints"]["src"] == ""
        assert not any(s["command"] for s in f["next_steps"])

    @pytest.mark.parametrize("ip", ["fe80::1%eth0", "fe80::1%25eth0", "[2001:db8::1", "2001:db8::1]", "[[2001:db8::1]]", "[2001:db8::1%eth0]",
                                    "[203.0.113.80]", "[2001:db8::1]:443", "[]", "[", "[ 2001:db8::1 ]", "203.0.113.80; calc", " 203.0.113.80", "",
                                    "203.0.113.80\n", "shop.example.com", "203.0.113.999", "3405803856", 3405803856, None,
                                    ["203.0.113.80"], {"a": 1}, True, "0x7f.1", "x" * 10000])
    def test_anything_else_is_left_blank(self, api_client, ip):
        f = self.har(api_client, ip)
        assert f["endpoints"]["dst"] == "" and f["kind"] == "slow_response"


class TestHarHeldReplies:
    def har(self, api_client, entries):
        e, t = [], 0
        for url, wait, extra in entries:
            e.append({"startedDateTime": f"2026-01-01T00:{int(t) // 60:02d}:{t % 60:06.3f}Z", "time": wait,
                      "timings": {"connect": 10, "wait": wait},
                      "request": {"method": "GET", "url": url, "headers": [{"name": "a", "value": "b"}]},
                      "response": {"status": 200, "headers": [{"name": "a", "value": "b"}], **extra}})
            t += wait / 1000 + .01
        j = api_client.post("/api/upload", files={"file": ("t.har", json.dumps({"log": {"entries": e}}).encode())}).json()
        return api_client.get(f"/api/diagnosis/{j['upload_id']}", headers={"X-Upload-Token": j["capture_token"]}).json()

    @pytest.mark.parametrize("entries", [
        [("https://a.example.com/poll", 25000, {})],
        [("https://a.example.com/x?timeout=30", 30200, {})],
        [("https://a.example.com/x", 9000, {"content": {"mimeType": "text/event-stream"}})],
        [("https://a.example.com/inbox", w, {}) for w in (7000, 12000, 9000)]])
    def test_held(self, api_client, entries):
        fs = slow(self.har(api_client, entries))
        assert fs and all(f["confidence"] == "inconclusive" and "일부러" in f["title"] for f in fs)

    def test_really_slow(self, api_client):
        fs = slow(self.har(api_client, [(f"https://a.example.com/item/{i}", 3000 + i * 700, {}) for i in range(4)]))
        assert fs and all(f["confidence"] == "likely" for f in fs)

    @pytest.mark.parametrize("url,wait,extra", [
        ("https://a.example.com/poll/12", 14000, {"content": {"mimeType": "text/html; charset=utf-8"}}),
        ("https://a.example.com/poll/12", 30000, {"content": {"mimeType": "text/html"}}),
        ("https://a.example.com/report?timeout=60", 14000, {"bodySize": -1, "content": {"size": 90000, "mimeType": "text/csv"}}),
        ("https://a.example.com/report?timeout=60", 14000, {"content": {"size": "x", "mimeType": "application/json"}})])
    def test_name_alone_is_not_enough(self, api_client, url, wait, extra):
        fs = slow(self.har(api_client, [(url, wait, extra)]))
        assert [f["confidence"] for f in fs] == ["likely"] and any("기다리는 통신" in w for w in fs[0]["why"])

    @pytest.mark.parametrize("waits", [(30100, 12400), (12400, 30100, 4000)])
    def test_mixed(self, api_client, waits):
        fs = slow(self.har(api_client, [("https://a.example.com/feed?timeout=30", w, {}) for w in waits]))
        assert fs and all(f["confidence"] == "inconclusive" for f in fs)

    def test_parallel_requests_are_not_a_loop(self, api_client):
        """같은 주소로 나란히 물은 것은 답을 받고 다시 물은 것이 아니다."""
        e = [{"startedDateTime": f"2026-01-01T00:00:00.{i}00Z", "time": 5000, "timings": {"connect": 10, "wait": 5000 + i * 300},
              "request": {"method": "GET", "url": "https://a.example.com/x", "headers": []},
              "response": {"status": 200, "headers": []}} for i in range(4)]
        j = api_client.post("/api/upload", files={"file": ("t.har", json.dumps({"log": {"entries": e}}).encode())}).json()
        fs = slow(api_client.get(f"/api/diagnosis/{j['upload_id']}", headers={"X-Upload-Token": j["capture_token"]}).json())
        assert fs and all(f["confidence"] == "likely" for f in fs)


def test_commands_follow_the_screen_spec():
    from services.diagnosis.wording import command
    assert command("sniffer", "192.0.2.1", "192.0.2.2", 443)["command"] == \
        "diagnose sniffer packet any 'host 192.0.2.1 and host 192.0.2.2 and port 443' 4 100 a"
    assert command("nslookup", "192.0.2.53")["command"] == "nslookup '<도메인>' 192.0.2.53"
    for name in ("nslookup", "ping_big", "pathping", "connect"):
        for ip in ("192.0.2.1", "2001:db8::1"):
            assert "Windows PowerShell" in command(name, ip, port=443)["text"], name
