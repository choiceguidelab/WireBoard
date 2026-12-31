# -*- coding: utf-8 -*-
"""판정은 캡처마다 한 번만 하고, 찾을 때는 끝난 판정을 다시 쓴다."""
import asyncio
import gc
import weakref
from types import SimpleNamespace

import pytest
from test_diagnosis import C, D, S, Cap, dns, web
from test_diagnosis_reuse import BAD

from services.diagnosis import cache
from services.diagnosis.engine import answer, diagnose, judge
from services.parser.pcap_parser import PcapParser


def go_on(coroutine):
    """다른 시험이 쓰는 이벤트 루프를 건드리지 않게 따로 만든 루프에서 돌린다."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coroutine)
    finally:
        loop.run_until_complete(loop.shutdown_default_executor())
        loop.close()


class Capture(SimpleNamespace):
    pass


def capture():
    cap = Cap()
    for i, bad in enumerate(BAD.values()):
        bad(cap, i * 40, (1000, 5000), 20000 + i, 8000 + i)
    for i in range(70):
        cap.udp(700 + i, C, 30000 + i, D, 53, dns(i, f"x{i}.example.com")); cap.udp(700.02 + i, D, 53, C, 30000 + i, dns(i, f"x{i}.example.com", 2))
    web(cap, 800); p = PcapParser(); sessions, packets = p.parse(cap.bytes())
    return Capture(sessions=sessions, packet_map=packets, source_type="pcap", capture_stats=p.capture_stats)


async def stay():
    return False


def test_same_answer_every_time():
    """앞서 찾은 것이 다음 답을 바꾸지 않는다."""
    cap = capture(); queries = [None, S, "x5.example.com", "192.0.2.250", D, "x;reboot", "198.51.100.0/24", None]
    fresh, kept = [diagnose(cap, q) for q in queries], judge(cap)
    assert [answer(cap, kept, q) for q in queries + queries] == fresh + fresh


@pytest.fixture
def judged(monkeypatch):
    seen = []
    monkeypatch.setattr(cache, "judge", lambda c: (seen.append(c), judge(c))[1])
    return seen


def test_judged_once_for_many_requests(judged):
    cap = capture()

    async def go():
        return await asyncio.gather(*(cache.diagnose_once(cap, q, stay) for q in [None, S, D, None, S] * 4))
    out = go_on(go())
    assert len(judged) == 1 and out[0] == out[3] and out[1]["search"]["result"] == "finding"


def test_cancelled_requests_cost_nothing(judged, monkeypatch):
    answered = []
    monkeypatch.setattr(cache, "answer", lambda *a: answered.append(a) or {})
    cap = capture()

    async def left():
        return True

    async def go():
        return await asyncio.gather(*(cache.diagnose_once(cap, S, left) for _ in range(9)), cache.diagnose_once(cap, D, stay))
    assert go_on(go()) == [None] * 9 + [{}] and len(judged) == len(answered) == 1


def test_kept_for_a_few_captures_only(judged):
    caps = [capture() for _ in range(cache.KEEP + 2)]
    for cap in caps:
        go_on(cache.diagnose_once(cap, None, stay))
    assert [c._diagnosis is not None for c in caps] == [False, False] + [True] * cache.KEEP
    go_on(cache.diagnose_once(caps[0], S, stay))
    assert len(judged) == len(caps) + 1


def test_gone_with_the_capture():
    """캡처가 지워지면 판정도 메모리에 남지 않는다."""
    cap = capture(); go_on(cache.diagnose_once(cap, None, stay))
    left = weakref.ref(cap), weakref.ref(cap._diagnosis.judged)
    del cap; gc.collect()
    assert [x() for x in left] == [None, None]


def test_failure_is_not_kept(monkeypatch):
    cap = capture()
    monkeypatch.setattr(cache, "judge", lambda c: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        go_on(cache.diagnose_once(cap, None, stay))
    monkeypatch.undo()
    assert go_on(cache.diagnose_once(cap, None, stay))["status"] == "problem"
