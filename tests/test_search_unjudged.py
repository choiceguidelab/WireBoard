# -*- coding: utf-8 -*-
"""찾은 통신에 판단하지 못한 것이 있으면 종류와 상관없이 제목과 줄이 같은 말을 한다. 진단 결론은 바뀌지 않는다."""
import struct

import pytest
from test_diagnosis import ACK, C, S, SYN, Cap, dns, run, web  # noqa: F401
from test_diagnosis_ready import vpn
from test_diagnosis_screen import ask  # noqa: F401
from test_diagnosis_traffic import lookup
from test_har_requests import entry, har

V, NAME = "203.0.113.7", "vpn.example.com"


def pings(cap, n=40, lost=1, t=300):
    for i in range(n):
        for a, b, kind in ((C, V, 8), (V, C, 0))[:1 if i < lost else 2]:
            cap.raw(t + i + (kind == 0) * .01, a, b, 1, struct.pack(">BBHHH", kind, 0, 0, 9, i) + b"x" * 20)


def midway(cap, first=C):
    for i in range(6):
        cap.tcp(20 + i, *((C, 45000, V, 443) if first == C else (V, 443, C, 45000)), ACK, 1000 + i * 9, 1, b"x" * 9)


def tunnel(cap):
    cap.udp(5, C, 45000, V, 53, vpn(1)); cap.udp(5.02, V, 53, C, 45000, vpn(9))


def unread(cap):
    cap.udp(5, C, 47000, V, 53, dns(1, "zz.example.com")[:20])


UNJUDGED = {"dns": (unread, "dns"), "port53": (tunnel, "udp"), "tcp": (midway, "tcp"), "tcp_server_first": (lambda c: midway(c, V), "tcp"),
            "udp": (lambda c: [c.udp(5 + i, C, 46000, V, 5000, b"x") for i in range(3)], "udp"), "ping": (pings, "ping")}


def capture(*parts, extra=0, named=True):
    cap = Cap()
    if named:
        lookup(cap, 1, NAME, V)
    for part in parts:
        part(cap)
    for i in range(extra):
        web(cap, 100 + i, 51000 + i, server=V)
    web(cap, 200, 59999); web(cap, 210, 59998)
    return cap


@pytest.mark.parametrize("extra", [0, 1, 30])
@pytest.mark.parametrize("by", ["address", "name"])
@pytest.mark.parametrize("what", UNJUDGED)
def test_title_and_rows_agree(ask, what, by, extra):  # noqa: F811
    make, kind = UNJUDGED[what]
    whole, d = ask(capture(make, extra=extra), None, V if by == "address" else NAME)
    s, rows = d["search"], d["traffic"]
    assert (s["result"], s["unjudged"], rows["unjudged"]["kinds"]) == ("inconclusive", 1, {kind: 1})
    assert [x["command"] for x in s["next_steps"]] == [f"diagnose sniffer packet any 'host {V}' 6 1000 a"]
    # 이름으로 찾으면 이름 풀이가, 다른 이름이 보인 접속은 빼고 함께 나온다
    others = {"dns": 1} if by == "name" else {"tcp": extra} if extra else {}
    assert rows["normal"]["kinds"] == others
    assert s["title_msg"] == ({"key": "search.some_unjudged", "params": {"n": 1}} if others else
                              {"key": "search.pings", "params": {"sent": 40, "answered": 39}} if kind == "ping" else {"key": "search.unjudged", "params": {"text": {"text": V}}})
    # 찾기는 진단을 바꾸지 않는다
    assert all(whole[k] == d[k] for k in ("status", "partial", "findings", "limits", "coverage"))


@pytest.mark.parametrize("q", [V, NAME])
def test_nothing_unjudged(ask, q):  # noqa: F811
    d, = ask(capture(lambda c: pings(c, 4, 0), extra=3), q)
    assert (d["search"]["result"], d["search"]["unjudged"], d["traffic"]["unjudged"]["groups"]) == ("no_problem", 0, [])


@pytest.mark.parametrize("n,lost", [(40, 1), (40, 2), (1, 1), (2, 1)])
def test_some_pings_without_a_reply(ask, n, lost):  # noqa: F811
    whole, d = ask(capture(lambda c: pings(c, n, lost), named=False), None, V)
    assert whole["status"] == "no_problem_found" and not whole["findings"]
    g, = d["traffic"]["unjudged"]["groups"]
    assert [x["ms"] for x in g["stages"]] == [None] * 5
    assert g["pings"] == {"sent": n, "answered": n - lost} == d["search"]["title_msg"]["params"] and d["search"]["result"] == "inconclusive"


def test_more_pings_than_are_kept(ask):  # noqa: F811
    """다 저장하지 않은 핑은 수를 말하지 않는다."""
    d, = ask(capture(lambda c: pings(c, 150, 0), named=False), V)
    g, = d["traffic"]["unjudged"]["groups"]
    assert g["pings"] is None and g["packets"] is None and d["search"]["title_msg"]["key"] == "search.unjudged"


def test_messages_to_everyone_are_told_only_when_alone(ask):  # noqa: F811
    cap = capture(named=False)
    cap.udp(3, C, 5353, "224.0.0.251", 5353, b"x")
    pc, group = ask(cap, C, "224.0.0.251")
    assert (pc["search"]["result"], pc["search"]["unjudged"]) == ("no_problem", 0)
    assert (group["search"]["result"], group["search"]["unjudged"]) == ("inconclusive", 1)


def test_requests_without_a_status(ask):  # noqa: F811
    d, = ask(har([entry(i, 0 if i == 3 else 200) for i in range(9)]), "www.example.com", name="a.har")
    assert d["search"]["result"] == "inconclusive" and len(d["search"]["findings"]) == 1


def test_cut_off_at_the_end(ask):  # noqa: F811
    """캡처가 끝나는 순간의 접속은 결론이 아니므로 찾은 통신의 줄에서 말한다."""
    cap = capture(extra=3, named=False)
    cap.tcp(210.3, C, 52000, V, 80, SYN, 1)
    whole, d = ask(cap, None, V)
    assert whole["status"] == "no_problem_found" and not whole["findings"]
    assert (d["search"]["title_msg"], d["traffic"]["unjudged"]["kinds"]) == ({"key": "search.some_unjudged", "params": {"n": 1}}, {"tcp": 1})


def test_a_problem_comes_first(ask):  # noqa: F811
    from test_diagnosis_reuse import no_answer
    cap = capture(midway, named=False)
    no_answer(cap, 50, (1000, 5000), 52000, 443)
    d, = ask(cap, C)
    assert d["search"]["result"] == "finding" and d["search"]["unjudged"] == 1
