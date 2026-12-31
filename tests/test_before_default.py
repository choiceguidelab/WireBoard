# -*- coding: utf-8 -*-
"""기본 화면으로 켜기 전에 고친 것: 판단하지 못한 통신 찾기, HAR 입력 처리, IOC 의 출처, 겪은 PC 의 수."""
import json
import random
import socket
import struct

import pytest
from test_diagnosis import ACK, C, D, S, SYN, Cap, Conn, dns, only, run, web  # noqa: F401
from test_diagnosis_final import grows
from test_diagnosis_ready import vpn
from test_diagnosis_screen import ask  # noqa: F401
from test_diagnosis_traffic import lookup
from test_har_requests import entry, har, load  # noqa: F401
from test_pdf_diagnosis import drawn, flat

from utils.urls import public_url, url_path

PCS = [f"192.0.2.{10 + k}" for k in range(5)]


class TestSearchUnjudged:
    def cap(self, vpns, lookups):
        cap = Cap()
        for i in range(vpns):
            cap.udp(i, C, 45000 + i, D, 53, vpn(i)); cap.udp(i + .02, D, 53, C, 45000 + i, vpn(i + 9))
        for i in range(lookups):
            lookup(cap, 40 + i, f"h{i}.example.com", S, sp=30000 + i)
        for i in range(30):
            web(cap, 80 + i, 50000 + i, server="203.0.113.9")
        return cap

    @pytest.mark.parametrize("vpns,lookups,want", [(1, 0, "inconclusive"), (4, 0, "inconclusive"), (6, 3, "inconclusive"), (1, 9, "inconclusive"), (0, 9, "no_problem")])
    def test_result(self, ask, vpns, lookups, want):  # noqa: F811
        d, = ask(self.cap(vpns, lookups), D)
        assert d["status"] == "no_problem_found" and (d["search"]["result"], d["search"]["judged"]) == (want, lookups)
        assert d["traffic"]["unjudged"]["connections"] == d["search"]["unjudged"] == vpns and d["search"]["findings"] == []
        if want == "inconclusive":
            assert d["search"]["title_msg"]["key"] == ("search.some_unjudged" if lookups else "search.unjudged")


class TestSearchPing:
    def ping(self, cap, t, n, client=C, server="203.0.113.7", answered=True):
        for i in range(n):
            for a, b, kind in ((client, server, 8), (server, client, 0))[:1 + answered]:
                cap.raw(t + i + (kind == 0) * .01, a, b, 1, struct.pack(">BBHHH", kind, 0, 0, 7, i) + b"x" * 20)

    @pytest.mark.parametrize("asked", ["203.0.113.7", C])
    def test_answered(self, ask, asked):  # noqa: F811
        cap = Cap(); self.ping(cap, 0, 4)
        d, = ask(cap, asked)
        assert (d["search"]["result"], d["search"]["judged"], d["traffic"]["normal"]["kinds"]) == ("no_problem", 1, {"ping": 1})

    def test_not_answered(self, ask):  # noqa: F811
        cap = Cap(); self.ping(cap, 0, 4, answered=False); web(cap, 9)
        d, = ask(cap, "203.0.113.7")
        assert d["search"]["result"] == "inconclusive"

    def test_ping_does_not_speak_for_other_traffic(self, ask):  # noqa: F811
        """핑은 답했지만 TCP 는 판단하지 못했다."""
        cap = Cap(); self.ping(cap, 0, 4); web(cap, 90)
        for i in range(6):
            cap.tcp(20 + i, C, 45000, "203.0.113.7", 443, ACK, 1000 + i * 9, 1, b"x" * 9)
        d, = ask(cap, "203.0.113.7")
        assert d["search"]["result"] == "inconclusive"


class TestHowManyPcs:
    @pytest.mark.parametrize("quiet", [0, 40])
    def test_every_pc_that_sent_again(self, run, quiet):  # noqa: F811
        """두 대는 자주, 세 대는 한 번 겪었다."""
        cap = Cap()
        for i in range(quiet):
            web(cap, i, 40000 + i, client=PCS[i % 5])
        for k, pc in enumerate(PCS):
            for r in range(3 if k < 2 else 1):
                t = 100 + k * 10 + r * 70
                cap.tcp(t, pc, 52000 + r, S, 80, SYN, 1000); web(cap, t + 1, 52000 + r, client=pc)
        f = only(run(cap))
        assert (f["kind"], f["clients"], f["affected_sessions"], f["ok_count"]) == ("slow_connect", PCS, 9, quiet)
        assert f["why_msg"][0]["params"] == {"n": 9, "connections": 9, "seconds": pytest.approx(1.01, abs=.01)}

    @pytest.mark.parametrize("seed", range(40))
    def test_same_as_counted_from_the_packets(self, run, seed):  # noqa: F811
        """패킷에서 따로 센 것과 같다. 다시 보내지 않은 PC 는 하나도 세지 않는다."""
        r, cap, sp = random.Random(seed), Cap(), 20000
        for k in range(8):
            habit = r.choice(("fine", "fine", "twice", "once", "often", "long"))        # twice: 같은 SYN 이 두 번 잡힘
            for i in range(r.randrange(2, 6)):
                t, sp = r.random() * 600, sp + 1
                pc, back = f"192.0.2.{10 + k}", (3 if habit == "long" else 1) if habit in ("often", "long") or habit == "once" and i == 0 else 0
                if back or habit == "twice":
                    for x in ((0, 1) if back == 3 else (0,)):
                        cap.tcp(t + x, pc, sp, S, 80, SYN, 1000)
                web(cap, t + (back or .00005 * (habit == "twice")), sp, client=pc)
        asked, late = {}, {}
        for ts, p in sorted(cap.pkts, key=lambda x: x[0]):
            src, dst, sport, dport = socket.inet_ntoa(p[26:30]), socket.inet_ntoa(p[30:34]), *struct.unpack(">HH", p[34:38])
            if p[47] == SYN:
                asked.setdefault((src, sport), []).append(ts)
            elif p[47] == SYN | ACK and (syns := asked[(dst, dport)])[-1] - syns[0] > .5:
                late[(dst, dport)] = ts - syns[0]
        out = run(cap); found = [f for f in out["findings"] if f["kind"] == "slow_connect"]
        assert [f["kind"] for f in out["findings"] if f["category"] == "failure"] == ["slow_connect"] * len(found)
        for f in found:
            assert f["clients"] == sorted({pc for pc, _ in late}) and f["affected_sessions"] == len(late) and f["ok_count"] == len(asked) - len(late)
            assert min(late.values()) > .9
        # 말하지 않은 것도 묶음의 수에는 나온다
        assert sum(g["resent"] for g in out["traffic"]["normal"]["groups"]) == (0 if found else len(late))

    def test_rare_ones_alone_are_not_a_problem(self, run):  # noqa: F811
        cap = Cap()
        for i in range(40):
            web(cap, i, 40000 + i, client=PCS[i % 5])
        for k, pc in enumerate(PCS):
            cap.tcp(100 + k * 10, pc, 52000, S, 80, SYN, 1000); web(cap, 101 + k * 10, 52000, client=pc)
        assert run(cap)["status"] == "no_problem_found"

    def test_other_servers_are_not_counted(self, run):  # noqa: F811
        cap = Cap()
        for r in range(4):
            cap.tcp(r * 20, C, 52000 + r, S, 80, SYN, 1000); web(cap, r * 20 + 1, 52000 + r)
        cap.tcp(100, PCS[3], 52000, "203.0.113.9", 80, SYN, 1000); web(cap, 101, 52000, client=PCS[3], server="203.0.113.9")
        assert only(run(cap))["clients"] == [C]

    @pytest.mark.parametrize("rcode,kind", [(None, "dns_no_response"), (2, "dns_servfail"), (3, "dns_nxdomain"), (5, "dns_refused")])
    @pytest.mark.parametrize("pcs", [1, 5])
    def test_dns_title(self, run, rcode, kind, pcs):  # noqa: F811
        from services.diagnosis.messages import render
        cap = Cap()
        for i in range(30):
            lookup(cap, 60 + i, f"h{i}.example.com", S, client=PCS[i % pcs], sp=30000 + i)
        for k in range(pcs):
            for x in (0, 1, 3):
                cap.udp(k * 10 + x, PCS[k], 41000, D, 53, dns(9, "bad.example.com"))
                if rcode:
                    cap.udp(k * 10 + x + .01, D, 53, PCS[k], 41000, dns(9, "bad.example.com", rcode))
        f = only(run(cap)); m = f["title_msg"]
        assert (f["kind"], len(f["clients"])) == (kind, pcs)
        assert ("192.0.2.10 외 4대" in f["title"], "192.0.2.10 and 4 other clients" in render("en", m["key"], m["params"])) == (pcs == 5, pcs == 5)


MARKS = ("USERX", "PWX", "SIDX", "TOKX", "FRAGX")
URLS = {
    "https://USERX:PWX@www.example.com/a/b;id=SIDX/c?t=TOKX#FRAGX": "https://www.example.com/a/b/c",
    "https://www.example.com:8443/a?t=TOKX": "https://www.example.com:8443/a", "https://www.example.com?t=TOKX": "https://www.example.com",
    "https://www.example.com;id=SIDX": "https://www.example.com", "HTTPS://USERX:PWX@www.example.com/A": "https://www.example.com/A",
    "view-source:https://USERX:PWX@www.example.com/v?TOKX": "view-source:https://www.example.com/v",
    "view-source:view-source:https://USERX:PWX@www.example.com/v": "view-source:https://www.example.com/v",
    "blob:https://USERX:PWX@www.example.com/1-2": "blob:https://www.example.com/1-2",
    "chrome-extension://abc/p.html?t=TOKX#FRAGX": "chrome-extension://abc/p.html", "moz-extension://1-2/p.html#FRAGX": "moz-extension://1-2/p.html",
    "https:\\\\USERX:PWX@www.example.com\\b\\s?t=TOKX": "https://www.example.com/b/s", "https:/USERX:PWX@www.example.com/1": "https://www.example.com/1",
    "https:USERX:PWX@www.example.com/0": "https://www.example.com/0", "//USERX:PWX@www.example.com/n": "//www.example.com/n",
    "USERX:PWX@www.example.com/n": "www.example.com/n", "ht\ntps://USERX:P\tWX@www.example.com/n": "https://www.example.com/n",
    "\x01 https://USERX:PWX@www.example.com/n": "https://www.example.com/n", "https://USERX:a@PWX@www.example.com/2": "https://www.example.com/2",
    "https://USERX%3APWX%40www.example.com/e": "https://…/e", "https://www.example.com/p%3Ft=TOKX": "https://www.example.com/p",
    "https://www.example.com/p%3bid=SIDX/q%23FRAGX": "https://www.example.com/p/q",
    "https://www.example.com/r/https://USERX:PWX@in.example/z": "https://www.example.com/r/https://in.example/z",
    "https://www.example.com/r/https%3A%2F%2FUSERX%3APWX%40in.example": "https://www.example.com/r/in.example",
    "https://www.example.com/r/https://PWX@in.example/z": "https://www.example.com/r/https://in.example/z",
    "data:text/plain,TOKX": "data:…", "data:text/a@b/TOKX": "data:…", "javascript:TOKX//a@b/": "javascript:…", "mailto:USERX@example.com": "mailto:…",
    "about:blank": "about:blank", "/a/b?t=TOKX": "/a/b", "localhost:8080/a": "localhost:8080/a", "https://[2001:db8::1]:443/a": "https://[2001:db8::1]:443/a",
    "https://www.example.com/@scope/pkg@1.2/x": "https://www.example.com/@scope/pkg@1.2/x", "https://한국.example/가": "https://한국.example/가", "": "",
}


URLS |= {f"https://www.example.com/p{x}TOKX": "https://www.example.com/p" for x in ("%253Ft=", "%25253ft=", "%2523", "%253Bid=")}
URLS |= {"https://www.example.com/r/https%253A%252F%252FUSERX%253APWX%2540in.example": "https://www.example.com/r/in.example", "https://www.example.com/100%25": "https://www.example.com/100%25"}


@pytest.mark.parametrize("url", URLS)
def test_public_url(url):
    got = public_url(url)[0]
    assert got == URLS[url] and public_url(got)[0] == got
    assert not any(x in got for x in MARKS)


@pytest.mark.parametrize("url,path", [("https://www.example.com/a/b", "/a/b"), ("https://www.example.com", "/"), ("view-source:https://www.example.com/v", "/v"),
                                      ("//www.example.com/n", "/n"), ("/a", "/a"), ("data:…", "data:…"), ("chrome-extension://abc/p.html", "/p.html"), ("", "")])
def test_url_path(url, path):
    assert url_path(url) == path


SHAPES = [(100, lambda n: ":" * n), (500, lambda n: "a" * n), (500, lambda n: ":" + "a" * n), (100, lambda n: "@" + "a:" * n), (100, lambda n: "%3a" * n),
          (500, lambda n: "%25" * n), (500, lambda n: "%" + "25" * n), (500, lambda n: "/" * n), (500, lambda n: ";a" * n), (500, lambda n: "a:@" * n)]


@pytest.mark.parametrize("shape", range(len(SHAPES)))
@pytest.mark.parametrize("front", ["https://www.example.com/", "https://", ""])
def test_work_grows_with_the_length(shape, front):
    small, make = SHAPES[shape]
    assert grows(lambda n: lambda u=front + make(n): [url_path(public_url(u)[0]) for _ in range(3)], small) < 9


def test_wrapped_work_grows_with_the_length():
    assert grows(lambda n: lambda u="blob:" * n: public_url(u), 8000) < 9


def test_same_address_everywhere(api_client):
    data = har([entry(i, 503 if i % 2 else 200) | {"request": {"method": "GET", "url": u, "headers": [], "httpVersion": "h2"}} for i, u in enumerate([*URLS, "https://USERX:PWX@[bad]/x", "https://USERX:P\u2100WX@www.example.com/"])])
    up = api_client.post("/api/upload", files={"file": ("a.har", data)}); j = up.json(); u, h = j["upload_id"], {"X-Upload-Token": j["capture_token"]}
    seen = {"upload": up.text, "analyze": api_client.post("/api/analyze", json={"upload_id": u}, headers=h).text}
    for path in ("har", "diagnosis", "packets", "panels", "summary", "export"):
        r = api_client.get(f"/api/{path}/{u}", headers=h); assert r.status_code == 200; seen[path] = r.text
    seen["ioc"] = api_client.get(f"/api/export/{u}/ioc", headers=h).text
    seen["pdf"] = flat(drawn(api_client.post(f"/api/export/{u}/pdf", headers=h).content))
    for f in ("csv", "json"):
        seen[f] = api_client.post("/api/export", json={"upload_id": u, "format": f}, headers=h).text
    assert not {k: x for k, text in seen.items() for x in MARKS if x in text}


def test_waiting_time_in_the_address_is_still_used(load):  # noqa: F811
    """주소에서 뺀 값도 기다리는 통신인지 보는 데는 쓴다."""
    def one(i, url, wait):
        return {**entry(i), "time": wait, "request": {"method": "GET", "url": url, "headers": [], "httpVersion": "h2"}, "timings": {"wait": wait, "connect": 3, "send": 0, "receive": 1},
                "response": {"status": 200, "headers": [], "content": {"size": 10, "mimeType": "application/json"}, "bodySize": 10}}
    for query, conf in (("?timeout=30", "inconclusive"), ("", "likely")):
        _, d = load(har([one(0, "https://www.example.com/x", 20), one(10, f"https://www.example.com/api{query}", 30200)]))
        assert [f["confidence"] for f in d["findings"]] == [conf]


def test_search_by_request_address(ask):  # noqa: F811
    data = har([entry(0), entry(1, 503)])
    ok, bad = ask(data, "https://www.example.com/0?t=1", "https://u:p@www.example.com/1;a=b?t=1", name="a.har")
    assert (ok["search"]["result"], bad["search"]["result"]) == ("no_problem", "finding")


@pytest.mark.parametrize("bad", ["null", "5", "Infinity", "-Infinity", "NaN", "true", "[1]", "{}", '"\\ud800x"', '"x\\udfff"', '""'])
@pytest.mark.parametrize("where", ["method", "url", "mimeType"])
def test_only_text_is_taken(api_client, where, bad):
    e = entry(1); (e["request"] if where != "mimeType" else e["response"]["content"])[where] = "@"
    data = har([entry(0), e, entry(2, 503)]).replace(b'"@"', bad.encode())
    j = api_client.post("/api/upload", files={"file": ("a.har", data)}).json(); u, h = j["upload_id"], {"X-Upload-Token": j["capture_token"]}
    got = [api_client.post("/api/analyze", json={"upload_id": u}, headers=h)] + [api_client.get(f"/api/{p}/{u}", headers=h) for p in ("har", "diagnosis", "packets", "panels", "summary", "export")]
    got += [api_client.post(f"/api/export/{u}/pdf", headers=h), api_client.get(f"/api/export/{u}/ioc", headers=h)]
    assert [r.status_code for r in got] == [200] * 9
    rows = got[1].json()["entries"]
    assert len(rows) == (3 if where != "url" or "x" in bad else 2)
    assert all(type(r[k]) is str for r in rows for k in ("method", "url", "path", "mime", "host"))
    json.dumps(rows, allow_nan=False)


class TestIoc:
    def rows(self, api_client, attacks, metas):
        cap = Cap()
        for i in range(max(len(metas), 1)):
            web(cap, i, 50000 + i)
        j = api_client.post("/api/upload", files={"file": ("a.pcap", cap.bytes())}).json(); capture = api_client.app.state.session_store.get(j["upload_id"])
        capture.attacks[:] = attacks
        for s, m in zip(capture.sessions, metas):
            s.meta = m
        text = api_client.get(f"/api/export/{j['upload_id']}/ioc", headers={"X-Upload-Token": j["capture_token"]}).text
        return [x.split(",") for x in text.split()[1:]]

    def test_where_the_name_was_seen(self, api_client):
        assert self.rows(api_client, [], [{"sni": "a.example.com"}, {"dns_query": "b.example.com"}, {"host": "c.example.com"}, {"sni": "a.example.com"}]) == \
            [["domain", "a.example.com", "TLS"], ["SNI"], ["domain", "b.example.com", "DNS"], ["query"], ["domain", "c.example.com", "HTTP"], ["Host"]]

    def test_failed_connections_are_not_attacks(self, api_client):
        a = {"severity": "high", "mitre_id": ""}
        assert self.rows(api_client, [{**a, "attack_type": "CommFailure", "src_ip": "192.0.2.10"}, {**a, "attack_type": "PortScan", "src_ip": "192.0.2.10"}, {**a, "attack_type": "CommFailure", "src_ip": "192.0.2.11"}], []) == \
            [["ip", "192.0.2.10", "PortScan"]]
