# -*- coding: utf-8 -*-
"""HAR 의 요청은 하나도 합쳐지거나 빠지지 않고, 같은 파일은 늘 같은 결과가 나온다. 이상한 값이 있어도 읽는다."""
import json

import pytest

from services.normalizer import SessionNormalizer
from services.parser import har_parser
from services.parser.har_parser import HarParser


def entry(i, status=200, **k):
    return {"startedDateTime": f"2026-01-01T00:{i // 60 % 60:02d}:{i % 60:02d}.000Z", "time": 20,
            "request": {"method": "GET", "url": f"https://www.example.com/{i}", "headers": [], "httpVersion": "h2"},
            "response": {"status": status, "headers": [], "content": {"size": 10, "mimeType": "text/html"}, "bodySize": 10},
            "timings": {"wait": 15, "connect": 3, "send": 0, "receive": 1}, **k}


def har(entries):
    return json.dumps({"log": {"version": "1.2", "entries": entries}}).encode()


@pytest.fixture
def load(api_client):
    def _load(data):
        up = api_client.post("/api/upload", files={"file": ("a.har", data)}); assert up.status_code == 200, up.text
        j = up.json(); h = {"X-Upload-Token": j["capture_token"]}
        rows, found = api_client.get(f"/api/har/{j['upload_id']}", headers=h), api_client.get(f"/api/diagnosis/{j['upload_id']}", headers=h)
        assert (rows.status_code, found.status_code) == (200, 200), (rows.text[:200], found.text[:200])
        return rows.json(), found.json()
    return _load


def test_server_address(load):
    """주소는 파일에 적힌 것만 준다. 없거나 주소가 아니면 비운다."""
    given = ["203.0.113.80", "[2001:db8::1]", "", "<b>", None]
    rows, _ = load(har([entry(i, serverIPAddress=a) for i, a in enumerate(given)]))
    assert [e["server_ip"] for e in rows["entries"]] == ["203.0.113.80", "2001:db8::1", "", "", ""]


def plain(value, ids):
    """올릴 때마다 새로 붙는 번호를 순번으로 바꾼다."""
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    for n, i in enumerate(ids):
        text = text.replace(i, f"#{n}")
    return text


def test_no_request_is_lost(load):
    entries = [entry(i, 503 if i % 100 == 7 else 200) for i in range(1500)]
    for _ in range(2):
        rows, found = load(har(entries))
        assert sorted(int(e["url"].rsplit("/", 1)[1]) for e in rows["entries"]) == list(range(1500))
        f, = [f for f in found["findings"] if f["kind"] == "http_error"]
        assert (f["affected_sessions"], found["coverage"]["sessions"]) == (15, 1500)


@pytest.mark.parametrize("dated", [True, False])
def test_same_file_same_answer(load, dated):
    data = har([entry(i, [200, 503, 404][i % 3], **({} if dated or i % 5 else {"startedDateTime": ""})) for i in range(300)])
    a, b = (plain(x, [e["session_id"] for e in x[0]["entries"]]) for x in (load(data), load(data)))
    assert a == b


def test_more_requests_than_ports(monkeypatch):
    monkeypatch.setattr(har_parser, "_PORTS", 40, raising=False)
    p = HarParser(); sessions = p.parse(har([entry(i) for i in range(130)]))
    out, packets = SessionNormalizer().normalize(sessions, p.packet_map)
    assert len(out) == len(packets) == 130 and all(len(x) == 2 for x in packets.values()) and all(1024 <= s.src_port <= 65535 for s in out)


@pytest.mark.parametrize("value,want", [(200, 200), (503.0, 503), ("404", 404), (0, 0), (999, 999), (1000, 0), (-1, 0), (float("inf"), 0), (float("nan"), 0), (None, 0), ("abc", 0),
                                        ("", 0), (True, 0), ([200], 0), ({}, 0), ("²", 0), (10 ** 400, 0)])
def test_status(value, want):
    assert har_parser.status_code(value) == want


@pytest.mark.parametrize("bad", ["Infinity", "-Infinity", "NaN", "1e999", '"x"', "[1]", "{}", "null", "true", "1e308"])
@pytest.mark.parametrize("where", ["status", "time", "wait", "bodySize"])
def test_odd_values(load, where, bad):
    e = entry(1)
    if where == "time":
        e["time"] = "@"
    else:
        (e["response"] if where != "wait" else e["timings"])[where] = "@"
    rows, found = load(har([entry(0), e, entry(2)]).replace(b'"@"', bad.encode()))
    assert rows["count"] == found["coverage"]["sessions"] == 3
    json.dumps([rows, found], allow_nan=False)
