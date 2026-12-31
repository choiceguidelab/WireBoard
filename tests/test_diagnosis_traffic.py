# -*- coding: utf-8 -*-
"""첫 화면이 그리는 값: 정상 통신과 판단하지 못한 통신의 묶음, 단계별 시간, 시간 띠, 비교할 연결, PC 목록."""
import json

import pytest
from test_diagnosis import ACK, APP, C, D, PSH, S, SERVER_HELLO, SYN, Cap, Conn, client_hello, dns, only, run, web  # noqa: F401
from test_diagnosis_ready import vpn
from test_diagnosis_reuse import BAD
from test_diagnosis_screen import ask  # noqa: F401

from services.diagnosis.spans import Spans


def lookup(cap, t, name, ip, client=C, sp=40000, took=.004):
    cap.udp(t, client, sp, D, 53, dns(sp & 0xFFFF, name)); cap.udp(t + took, D, 53, client, sp, dns(sp & 0xFFFF, name, 0, ip))


def tls(cap, t, sp, **k):
    c = Conn(cap, t, sp, 443, **k); c.c(t + .02, client_hello()); c.s(t + .04, SERVER_HELLO + APP(900))
    c.c(t + .06, APP(53) + APP(200)); c.s(t + .09, APP(400)); c.close(t + .1)


def stages(x):
    return {s["name"]: (s["result"], s["ms"], s["unused"]) for s in x["stages"]}


class TestNormal:
    def test_groups_and_times(self, run):  # noqa: F811
        cap = Cap()
        for i in range(6):
            client = f"192.0.2.{10 + i % 3}"
            lookup(cap, i, "www.example.com", S, client, 40000 + i); web(cap, i + .1, 50000 + i, client=client)
        tls(cap, 8, 51000, server="203.0.113.9")
        out = run(cap); n = out["traffic"]["normal"]
        assert (out["status"], n["kinds"], n["clients_total"], n["servers_total"], n["groups_total"]) == ("no_problem_found", {"dns": 6, "tcp": 7}, 3, 3, 3)
        a, b, c = n["groups"]                       # 많은 것부터. DNS 는 뒤에
        assert (a["server"], a["port"], a["connections"], a["clients_total"], a["client"], a["name"], a["name_source"]) == (S, 80, 6, 3, "", "www.example.com", "dns")
        assert stages(a) == {"dns": ("ok", 4.0, False), "tcp": ("ok", 10.0, False), "tls": ("not_seen", None, True), "response": ("ok", 30.0, False), "teardown": ("ok", None, False)}
        assert (b["server"], b["client"]) == ("203.0.113.9", C) and stages(b)["tls"] == ("ok", None, False) and stages(b)["dns"][0] == "not_seen"
        assert (c["kind"], c["connections"]) == ("dns", 6) and stages(c)["dns"] == ("ok", 4.0, False) and stages(c)["tcp"] == ("not_seen", None, True)
        assert [g["app"] for g in n["groups"]] == ["http", "tls", "dns"] and a["packets"] is None
        assert out["traffic"]["pcs"] == ["192.0.2.10", "192.0.2.11", "192.0.2.12"] and out["traffic"]["unjudged"]["connections"] == 0
        assert len(n["spans"]) == 13 and n["spans"][0][0] == out["capture"]["start"]

    @pytest.mark.parametrize("kind", BAD)
    def test_a_problem_is_never_normal(self, run, kind):  # noqa: F811
        """문제가 있는 세션은 정상 줄에도, 비교할 연결에도 나오지 않는다."""
        cap = Cap(); BAD[kind](cap, 0, (1000, 5000), 40000, 8080)
        for i in range(3):
            web(cap, 20 + i, 50000 + i, server="203.0.113.9")
        out = run(cap); f = [f for f in out["findings"] if f["category"] == "failure"][0]
        assert [(g["server"], g["connections"]) for g in out["traffic"]["normal"]["groups"]] == [("203.0.113.9", 3)]
        assert f["compare"] is None or (f["compare"]["relation"], f["compare"]["server"]) == ("same_client", "203.0.113.9")

    def test_ping_only(self, run):  # noqa: F811
        import struct
        cap = Cap()
        for i in range(5):
            cap.raw(i, C, S, 1, struct.pack(">BBHHH", 8, 0, 0, 1, i) + b"x" * 8); cap.raw(i + .01, S, C, 1, struct.pack(">BBHHH", 0, 0, 0, 1, i) + b"x" * 8)
        g, = run(cap)["traffic"]["normal"]["groups"]
        assert (g["kind"], g["port"]) == ("ping", 0) and stages(g)["response"] == ("ok", 10.0, False)

    def test_not_judged(self, run):  # noqa: F811
        """한쪽 방향만 잡힌 통신은 정상이 아니라 판단하지 못한 쪽에 센다."""
        cap = Cap()
        for i in range(12):
            for k in range(8):
                cap.tcp(i * .5 + k * .05, f"192.0.2.{40 + i % 4}", 50000 + i, S, 443, PSH | ACK, 1000 + k * 300, 1, b"\x17\x03\x03" + b"z" * 297)
        out = run(cap); u = out["traffic"]["unjudged"]
        assert (out["status"], u["connections"], u["clients_total"], out["traffic"]["normal"]["groups"]) == ("inconclusive", 12, 4, [])
        assert (u["groups"][0]["packets"], u["groups"][0]["app"]) == ({"out": 96, "in": 0}, None)
        assert u["groups"][0]["server"] == S and stages(u["groups"][0])["tcp"][0] == "not_seen"
        assert stages(u["groups"][0])["tls"] == ("not_seen", None, False)


class TestPort53:
    """53번 포트를 쓰지만 DNS 가 아닌 통신은 DNS 서버라고도, 문제없다고도 하지 않는다."""

    @pytest.mark.parametrize("fixed", [True, False])
    @pytest.mark.parametrize("n,others", [(4, 30), (30, 4), (230, 9)])
    def test_not_judged(self, run, n, others, fixed):  # noqa: F811
        cap = Cap()
        for i in range(n):
            sp = 45000 if fixed else 45000 + i
            cap.udp(i, C, sp, D, 53, vpn(i)); cap.udp(i + .02, D, 53, C, sp, vpn(i + 9))
        for i in range(others):
            lookup(cap, 300 + i, f"h{i}.example.com", S, sp=30000 + i); web(cap, 340 + i, 50000 + i)
        out = run(cap); normal, unjudged = out["traffic"]["normal"], out["traffic"]["unjudged"]
        limit, = [x for x in out["limits"] if x["key"] == "limit.not_dns"]
        g, = unjudged["groups"]
        assert (g["kind"], g["server"], g["port"], g["app"], g["connections"]) == ("udp", D, 53, None, limit["params"]["n"])
        assert normal["kinds"] == {"dns": others, "tcp": others} and stages(g)["dns"][0] == "not_seen"

    def test_dns_stays(self, run):  # noqa: F811
        cap = Cap()
        for i in range(5):
            lookup(cap, i, f"h{i}.example.com", S, sp=30000 + i)
        out = run(cap); assert out["traffic"]["normal"]["kinds"] == {"dns": 5} and not out["traffic"]["unjudged"]["groups"]


def test_connected_after_sending_again(run):  # noqa: F811
    """SYN 을 다시 보내고서야 연결된 것은 늦은 시간과 함께 다시 보냈다는 것도 준다."""
    cap = Cap()
    for i in range(30):
        web(cap, i, 50000 + i)
    cap.tcp(40, C, 51000, "203.0.113.9", 80, SYN, 1000); c = Conn(cap, 41, 51000, 80, server="203.0.113.9"); c.c(41.02, b"GET / HTTP/1.1\r\n\r\n"); c.s(41.05, b"HTTP/1.1 200 OK\r\n\r\n"); c.close(41.1)
    out = run(cap); a, b = out["traffic"]["normal"]["groups"]
    assert out["status"] == "no_problem_found"
    assert [(g["server"], g["resent"], g["stages"][1]["resent"]) for g in (a, b)] == [(S, 0, 0), ("203.0.113.9", 1, 1)] and b["stages"][1]["ms"] == pytest.approx(1010, abs=1)


class TestFinding:
    def test_times_of_the_shown_connection(self, run):  # noqa: F811
        cap = Cap(); lookup(cap, 0, "app.example.com", S)
        c = Conn(cap, 1, 50000, 80, rtt=.012); c.c(1.02, b"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n"); c.s(4.52, b"HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n" + b"y" * 1000)
        c.close(5); web(cap, 9, 50009, server="203.0.113.9")
        s = stages(only(run(cap)))
        assert s["dns"] == ("ok", 4.0, False) and s["tcp"] == ("ok", 12.0, False) and s["tls"] == ("not_seen", None, True)
        assert s["response"][0] == "failed" and s["response"][1] == pytest.approx(3490, abs=20)

    def test_nearest_of_the_same_server_first(self, run):  # noqa: F811
        cap = Cap()
        for i in range(8):
            web(cap, i * 10, 50000 + i, client="192.0.2.77"); web(cap, i * 10 + 1, 51000 + i, server="203.0.113.9")
        for a in (0, 1, 3):
            cap.tcp(42 + a, C, 45000, S, 80, SYN, 1000)
        x = only(run(cap))["compare"]
        assert (x["relation"], x["client"], x["server"], x["port"]) == ("same_server", "192.0.2.77", S, 80)

    def test_when_it_happened(self, run):  # noqa: F811
        cap = Cap()
        for t in (0, 100, 200):
            for a in (0, 1, 3):
                cap.tcp(t + a, C, 45000 + t, S, 80, SYN, 1000 + t)
        web(cap, 300, server="203.0.113.9"); out = run(cap); start = out["capture"]["start"]
        assert [[round(a - start), round(b - start)] for a, b in only(out)["spans"]] == [[0, 3], [100, 103], [200, 203]]

    @pytest.mark.parametrize("n", [40, 400])
    def test_many_are_joined(self, run, n):  # noqa: F811
        """남겨 두지 않고 센 것도 시간 띠에는 나온다."""
        cap = Cap()
        for i in range(n):
            BAD["refused"](cap, i * 10 + (1000 if i >= n // 2 else 0), (1000, 5000), 20000 + i, 80)
        out = run(cap); f = only(out); spans = f["spans"]
        assert spans[0][0] == f["first_seen"] and spans[-1][1] == f["last_seen"] and len(spans) == min(n, 50)
        assert max(b[0] - a[1] for a, b in zip(spans, spans[1:])) > 1000


def test_limits_of_size(run):  # noqa: F811
    cap = Cap()
    for i in range(900):
        web(cap, i, 20000 + i, server=f"198.51.{100}.{1 + i % 240}", client=f"192.0.2.{1 + i % 250}")
        BAD["refused"](cap, i + .5, (1000, 5000), 30000 + i, 1 + i % 60) if i % 3 == 0 else None
    out = run(cap); n = out["traffic"]["normal"]
    assert (len(n["groups"]), n["groups_total"], len(n["spans"]), len(out["traffic"]["pcs"]), out["traffic"]["pcs_total"]) == (20, 240, 200, 200, 250)
    assert len(json.dumps(out["traffic"])) < 40_000


def test_only_the_reported_traffic(ask):  # noqa: F811
    """찾으면 그 통신의 묶음만 준다. 못 찾으면 전체를 준다."""
    cap = Cap()
    for i in range(4):
        web(cap, i, 50000 + i); web(cap, i + .5, 51000 + i, server="203.0.113.9")
    a, b, c = (x["traffic"]["normal"] for x in ask(cap, "203.0.113.9", "192.0.2.250", "x;reboot"))
    assert [g["server"] for g in a["groups"]] == ["203.0.113.9"] and b["connections"] == c["connections"] == 8


def test_har(run):  # noqa: F811
    har = {"log": {"version": "1.2", "entries": [
        {"startedDateTime": f"2026-01-01T00:00:0{i}.000Z", "time": 40, "request": {"method": "GET", "url": f"https://{h}.example.com/{i}", "headers": [], "httpVersion": "h2"},
         "response": {"status": 200, "headers": [], "content": {"size": 10, "mimeType": "text/html"}, "bodySize": 10},
         "timings": {"dns": 3, "connect": 10, "ssl": 6, "wait": 25, "send": 0, "receive": 1}} for i, h in enumerate(["www", "www", "api"])]}}
    har["log"]["entries"].append({**har["log"]["entries"][0], "response": {**har["log"]["entries"][0]["response"], "status": 503}})
    out = run(json.dumps(har).encode(), "a.har"); n = out["traffic"]["normal"]
    assert [(g["name"], g["connections"]) for g in n["groups"]] == [("www.example.com", 2), ("api.example.com", 1)]
    assert not any(s["unused"] for f in out["findings"] for s in f["stages"])
    assert stages(n["groups"][0])["response"] == ("ok", 25.0, False) and n["spans"] == [] and out["traffic"]["pcs"] == []


def test_spans_keep_the_widest_gaps():
    x = Spans(3)
    for i in range(100):
        x.add(i + (500 if i > 30 else 0) + (900 if i > 80 else 0), i + .5 + (500 if i > 30 else 0) + (900 if i > 80 else 0))
    assert x.pairs() == [[0, 30.5], [531, 580.5], [1481, 1499.5]]
    y = Spans(3); y.add(5, 1); y.add(2, 9)
    assert y.pairs() == [[2, 9]]
