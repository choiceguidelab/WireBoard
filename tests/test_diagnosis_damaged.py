# -*- coding: utf-8 -*-
"""깨졌거나 잘린 파일: 다 읽지 못했으면 '문제없음'이나 '없음'이라고 하지 않고, 읽은 데까지 찾은 문제는 보여 준다."""
import json
import struct

import pytest
from test_diagnosis import (  # noqa: F401
    ALERT, C, D, S, SYN, T0, Cap, Conn, GET, OK200, client_hello, dns, only, run, web,
)
from test_diagnosis_lost import lookup
from test_diagnosis_screen import ask, no_answer, pcapng, text_log  # noqa: F401


def healthy(n=6):
    cap = Cap()
    for i in range(n):
        web(cap, i, 50000 + i)
    return cap


def with_problem(late=False):
    cap = healthy(3) if late else Cap()
    no_answer(cap, 5 if late else 0, client="192.0.2.77")
    for i in range(3):
        web(cap, 20 + i, 50100 + i)
    return cap


def pcap(cap, order="<", nano=False, link=1):
    out = struct.pack(order + "IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for ts, p in sorted(cap.pkts, key=lambda x: x[0]):
        us = round(ts * 1e6)
        out += struct.pack(order + "IIII", us // 10 ** 6, us % 10 ** 6 * (1000 if nano else 1), len(p), len(p)) + p
    return out


FORMATS = {"pcap": (pcap, "t.pcap"), "big_endian": (lambda c: pcap(c, ">"), "t.pcap"), "nano": (lambda c: pcap(c, nano=True), "t.pcap"),
           "pcapng": (pcapng, "t.pcapng")}


def starts(data, ng):
    """기록마다 시작하는 자리."""
    at, out = (0 if ng else 24), []
    order = "<" if data[:4] in (b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    while at < len(data):
        out.append(at)
        at += struct.unpack_from(order + "I", data, at + (4 if ng else 8))[0] + (0 if ng else 16)
    return out


def unread(out, status="inconclusive"):
    assert out["partial"] and out["status"] == status, out["limits"]
    assert any(x["partial"] for x in out["limits"])


@pytest.mark.parametrize("fmt", list(FORMATS))
class TestDamagedCapture:
    def test_whole_file(self, run, fmt):  # noqa: F811
        make, name = FORMATS[fmt]
        out = run(make(healthy()), name)
        assert (out["status"], out["partial"]) == ("no_problem_found", False) and out["capture"]["start"] == T0

    @pytest.mark.parametrize("record", [9, 20, -1])
    @pytest.mark.parametrize("inside", [1, 7, 8, 15, 16, 17, 40, 60])
    def test_cut_anywhere(self, api_client, run, fmt, record, inside):  # noqa: F811
        make, name = FORMATS[fmt]
        data = make(healthy())
        data = data[:starts(data, fmt == "pcapng")[record] + inside]
        unread(run(data, name))
        up = api_client.post("/api/upload", files={"file": (name, data)}).json()
        assert any("cut off" in w for w in up["parse_warnings"])

    @pytest.mark.parametrize("value", [0xFFFFFFFF, 0x7FFFFFFF, 0x00FFFFFF, 0x4000, 3])
    def test_broken_length(self, run, fmt, value):  # noqa: F811
        make, name = FORMATS[fmt]
        data = bytearray(make(healthy()))
        ng = fmt == "pcapng"
        struct.pack_into(">I" if fmt == "big_endian" else "<I", data, starts(data, ng)[20] + (4 if ng else 8), value)
        unread(run(bytes(data), name))

    def test_garbage_after_some_records(self, run, fmt):  # noqa: F811
        make, name = FORMATS[fmt]
        data = make(healthy())
        for junk in (b"\xff" * 500, b"\0" * 7, bytes(range(256)) * 4):
            unread(run(data[:starts(data, fmt == "pcapng")[30]] + junk, name))

    def test_problem_before_the_damage_stays(self, run, fmt):  # noqa: F811
        make, name = FORMATS[fmt]
        out = run(make(with_problem())[:-30], name)
        unread(out, "problem")
        assert only(out)["kind"] == "tcp_no_response"

    @pytest.mark.parametrize("field,value", [(14, 0x00), (14, 0x4F), (14 + 20 + 12, 0x00)])
    def test_broken_packet_headers(self, run, fmt, field, value):  # noqa: F811
        """기록은 멀쩡한데 안의 IP 나 TCP 머리가 깨진 경우. 전에는 말없이 건너뛰었다."""
        make, name = FORMATS[fmt]
        cap = healthy()
        ts, p = cap.pkts[12]
        cap.pkts[12] = (ts, p[:field] + bytes([value]) + p[field + 1:])
        unread(run(make(cap), name))

    def test_what_was_never_ip_is_not_missing(self, run, fmt):  # noqa: F811
        make, name = FORMATS[fmt]
        cap = healthy()
        for kind in (0x0806, 0x88CC, 0x0026, 0x8809):
            cap.pkts.append((T0 + 1, b"\xff" * 12 + struct.pack(">H", kind) + bytes(46)))
        first = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 60, 7, 0x0010, 64, 17, 0, bytes([192, 0, 2, 10]), bytes([198, 51, 100, 20])) + bytes(40)
        cap.pkts.append((T0 + 1, b"\x02" * 12 + b"\x08\x00" + first))      # 나뉜 패킷의 뒷조각
        out = run(make(cap), name)
        assert (out["status"], out["partial"]) == ("no_problem_found", False), out["limits"]

    def test_unsupported_wrapping_is_missing(self, run, fmt):  # noqa: F811
        make, name = FORMATS[fmt]
        cap = healthy(); cap.pkts.append((T0 + 1, b"\x02" * 12 + b"\x88\x64\x11\x00\x00\x01\x00\x30\x00\x21" + bytes(48)))
        unread(run(make(cap), name))


class TestPcapng:
    def test_packets_without_time(self, run):  # noqa: F811
        """시각이 없는 기록(Simple Packet Block)은 순서를 알 수 없어 읽지 못한 것으로 센다."""
        spb = struct.pack("<III", 3, 76, 60) + bytes(60) + struct.pack("<I", 76)
        unread(run(pcapng(healthy()) + spb, "t.pcapng"))

    def test_second_section_with_other_byte_order(self, run):  # noqa: F811
        cap = with_problem()
        order = ">"

        def block(kind, body):
            body += bytes(-len(body) % 4)
            return struct.pack(order + "II", kind, len(body) + 12) + body + struct.pack(order + "I", len(body) + 12)
        out = block(0x0A0D0D0A, struct.pack(">IHHq", 0x1A2B3C4D, 1, 0, -1))
        # 시각 눈금이 다른 인터페이스 둘: 마이크로초, 나노초
        out += block(1, struct.pack(">HHI", 1, 0, 0)) + block(1, struct.pack(">HHI", 1, 0, 0) + struct.pack(">HHB3x", 9, 1, 9) + bytes(4))
        for i, (ts, p) in enumerate(sorted(cap.pkts, key=lambda x: x[0])):
            v = round(ts * 1e6) * (1000 if i % 2 else 1)
            out += block(6, struct.pack(">IIIII", i % 2, v >> 32, v & 0xFFFFFFFF, len(p), len(p)) + p)
        got = run(pcapng(healthy()) + out, "t.pcapng")
        assert not got["partial"] and only(got)["first_seen"] == pytest.approx(T0, abs=.001)

    def test_other_blocks_are_fine(self, run):  # noqa: F811
        stats = struct.pack("<IIIII", 5, 24, 0, 0, 0) + struct.pack("<I", 24)
        assert run(pcapng(healthy()) + stats, "t.pcapng")["status"] == "no_problem_found"


@pytest.mark.parametrize("broken", [1, 2])
def test_fallback_parsers_are_never_sure(run, monkeypatch, broken):  # noqa: F811
    """다른 파서로 넘어갔으면 빠진 것이 있는지 확인할 수 없다."""
    from services.parser.pcap_parser import PcapParser

    def fail(*a, **k):
        raise ValueError("x")
    for name in ("_parse_dpkt", "_parse_scapy")[:broken]:
        monkeypatch.setattr(PcapParser, name, fail)
    unread(run(healthy()))
    unread(run(with_problem()), "problem")


class TestTextLog:
    def test_whole_log(self, run):  # noqa: F811
        assert run(text_log(healthy()), "t.txt")["partial"] is False

    @pytest.mark.parametrize("line", ["0x0010", "0x0000"])
    def test_a_missing_line(self, run, line):  # noqa: F811
        rows = text_log(healthy()).decode().split("\n")
        n = [i for i, x in enumerate(rows) if x.startswith(line)][8]
        unread(run("\n".join(rows[:n] + rows[n + 1:]).encode(), "t.txt"))

    def test_missing_header_and_missing_hex(self, run):  # noqa: F811
        rows = text_log(healthy()).decode().split("\n\n")
        head, body = rows[7].split("\n", 1)
        for bad in (head, body):
            unread(run("\n\n".join(rows[:7] + [bad] + rows[8:]).encode(), "t.txt"))

    def test_starts_or_ends_inside_a_packet(self, run):  # noqa: F811
        text = text_log(healthy()).decode()
        unread(run(text[text.index("0x0010"):].encode(), "t.txt"))
        unread(run(text[:text.rindex("0x0020")].encode(), "t.txt"))

    def test_problem_stays(self, run):  # noqa: F811
        out = run(text_log(with_problem()).decode()[:-150].encode(), "t.txt")
        unread(out, "problem")


class TestHar:
    def har(self, *extra, status=200):
        ok = {"startedDateTime": "2026-01-01T00:00:00Z", "time": 50, "timings": {"wait": 50}, "serverIPAddress": S,
              "request": {"method": "GET", "url": "https://a.example.com/", "headers": []}, "response": {"status": status, "headers": []}}
        return json.dumps({"log": {"entries": [ok, *extra]}}).encode()

    def test_whole_record(self, run):  # noqa: F811
        out = run(self.har(), "t.har")
        assert (out["status"], out["partial"]) == ("no_problem_found", False)

    @pytest.mark.parametrize("bad", [None, "x", {}, {"request": {}}, {"request": {"url": "https://[x]/"}}, {"request": {"url": "https://a:99999/"}}])
    def test_skipped_entries(self, run, bad):  # noqa: F811
        unread(run(self.har(bad), "t.har"))
        out = run(self.har(bad, status=503), "t.har")
        unread(out, "problem")
        assert out["limits"][0] == {"key": "limit.skipped_entries", "params": {"n": 1}, "partial": True}

    def test_one_file_does_not_affect_the_next(self, run):  # noqa: F811
        unread(run(self.har(None), "t.har"))
        assert not run(self.har(), "t.har")["partial"]


def test_long_dns_flow_over_tcp_is_partly_read(run):  # noqa: F811
    """TCP 로 오래 물은 DNS 의 뒷부분 질의는 보지 못한다."""
    cap = healthy(); c = Conn(cap, dp=53, server=D); t = .1
    for i in range(130):
        q, a = dns(i, f"h{i}.example.com"), dns(i, f"h{i}.example.com", 0, S)
        c.c(t, struct.pack(">H", len(q)) + q); c.s(t + .02, struct.pack(">H", len(a)) + a); t += .5
    c.close(t)
    unread(run(cap))


class TestSearchInDamagedCapture:
    def test_nothing_is_ruled_out(self, ask):  # noqa: F811
        """못 읽은 부분이 누구의 통신인지 모르므로, 있는 주소도 없는 주소도 단정하지 않는다."""
        data = pcap(with_problem(late=True))[:-30]
        good, bad, gone, name = ask(data, C, "192.0.2.77", "192.0.2.200", "nothing.example.net")
        assert [x["search"]["result"] for x in (good, bad, gone, name)] == ["inconclusive", "finding", "inconclusive", "inconclusive"]

    def test_summary_only_traffic(self, api_client):
        """내용 없이 요약만 있는 주소."""
        rows = text_log(healthy()).decode() + "\n99.0 port1 in 192.0.2.44.40000 -> 198.51.100.44.443: syn 5\n"
        j = api_client.post("/api/upload", files={"file": ("t.txt", rows.encode())}).json()
        for q in ("192.0.2.44", C):
            r = api_client.get(f"/api/diagnosis/{j['upload_id']}", params={"q": q}, headers={"X-Upload-Token": j["capture_token"]}).json()
            assert r["search"]["result"] == "inconclusive"


class TestSearchAnswers:
    def test_undecided_findings_are_not_a_problem(self, ask):  # noqa: F811
        """판단 불가 결론만 있으면 '문제를 찾았습니다'라고 하지 않는다. 그 결론은 가리켜 준다."""
        cap = healthy()
        c = Conn(cap, 10, 50050, 80, .02, server="203.0.113.9"); c.c(10.1, GET.replace(b"/", b"/long-poll", 1)); c.s(16, OK200); c.close(17)
        out = ask(cap, "203.0.113.9")[0]
        s = out["search"]
        assert s["result"] == "inconclusive" and "찾았습니다" not in s["title"]
        assert [out["findings"][i]["kind"] for i in s["findings"]] == ["slow_response"]

    def test_ranges(self, ask):  # noqa: F811
        cap = healthy(); no_answer(cap, 20, client="192.0.2.77", server="203.0.113.7")
        want = {"203.0.113.0/24": "finding", "203.0.113.7/32": "finding", "203.0.113.9/24": "finding", "192.0.2.64/26": "finding",
                "198.51.100.0/24": "no_problem", "192.0.2.0/27": "no_problem", "198.51.100.0/28": "not_in_capture", "10.0.0.0/8": "not_in_capture",
                "0.0.0.0/0": "finding", "2001:db8::/32": "not_in_capture"}
        for (q, result), out in zip(want.items(), ask(cap, *want)):
            s = out["search"]
            assert s["result"] == result, q
            assert all(x["command_status"] == "none" for x in s["next_steps"]) and bool(s["next_steps"]) == (result == "not_in_capture")

    @pytest.mark.parametrize("q", ["198.51.100.0/33", "198.51.100.0/-1", "198.51.100.0/255.255.255.0", "198.51.100.1-20", "198.51.100.*", "198.51.100",
                                   "192.0.2.10\n192.0.2.11", "192.0.2.10, 192.0.2.11", "192.0.2.10 192.0.2.11", "198.51.100.0/2 4", "2001:db8::/129", "198.51.100.0/٢٤"])
    def test_other_shapes_are_refused_clearly(self, ask, q):  # noqa: F811
        """모르는 모양을 '없음'이라고 하지 않는다."""
        s = ask(healthy(), q)[0]["search"]
        assert s["result"] == "unsupported" and "대역" in s["title"] and not any(x["command"] for x in s["next_steps"])

    def test_url_with_an_address(self, ask):  # noqa: F811
        cap = Cap(); no_answer(cap)
        assert [o["search"]["result"] for o in ask(cap, f"{S}/login", f"{S}/", f"http://{S}/24")] == ["finding"] * 3

    def test_range_in_har(self, ask):  # noqa: F811
        data = TestHar().har(status=503)
        got = [o["search"]["result"] for o in ask(data, "198.51.100.0/24", "127.0.0.0/8", "198.18.0.0/15", name="t.har")]
        assert got == ["finding", "not_in_capture", "not_in_capture"]


def test_placeholder_is_the_same_and_explained(run):  # noqa: F811
    """명령의 빈칸은 두 언어에서 같고, 영어 설명에는 한글이 없다."""
    from services.diagnosis.messages import EN
    cap = Cap(); lookup(cap, [0, 1, 3], 5.5); web(cap, 20)
    step = next(s for s in only(run(cap))["next_steps"] if s["command"].startswith("nslookup"))
    assert step["command"] == f"nslookup '<도메인>' {D}" and "between the quotation marks" in EN[step["text_msg"]["key"]]
