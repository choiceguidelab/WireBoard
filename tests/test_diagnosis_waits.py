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

    @pytest.mark.parametrize("ip,want", [("203.0.113.80", "203.0.113.80"), ("2001:DB8:0::80", "2001:db8::80")])
    def test_real_address_is_used(self, api_client, ip, want):
        f = self.har(api_client, ip)
        assert f["endpoints"]["dst"] == want and f["endpoints"]["src"] == ""
        assert not any(s["command"] for s in f["next_steps"])

    @pytest.mark.parametrize("ip", ["fe80::1%eth0", "fe80::1%25eth0", "[2001:db8::1]", "203.0.113.80; calc", " 203.0.113.80", "",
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
        [("https://a.example.com/x?timeout=30", 28000, {})],
        [("https://a.example.com/x", 9000, {"content": {"mimeType": "text/event-stream"}})],
        [("https://a.example.com/inbox", w, {}) for w in (7000, 12000, 9000)]])
    def test_held(self, api_client, entries):
        fs = slow(self.har(api_client, entries))
        assert fs and all(f["confidence"] == "inconclusive" and "일부러" in f["title"] for f in fs)

    def test_really_slow(self, api_client):
        fs = slow(self.har(api_client, [(f"https://a.example.com/item/{i}", 3000 + i * 700, {}) for i in range(4)]))
        assert fs and all(f["confidence"] == "likely" for f in fs)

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
