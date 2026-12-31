# -*- coding: utf-8 -*-
"""PDF 보고서: 맨 앞의 진단이 진단 API 와 같고, 어긋나는 옛 판정이 없으며, 글자가 조용히 사라지지 않는다."""
import re

import pytest
from test_diagnosis import ACK, C, D, S, SYN, Cap, dns, web
from test_diagnosis_reuse import BAD, no_answer
from test_har_requests import entry, har

from services.diagnosis.commands import in_language
from services.diagnosis.messages import render
from services.report.lines import Code, Head, fold, shown, width
from services.report.pdf_exporter import _ROOM, PdfExporter, _build_pdf

OLD = ("Risk Grade", "score", "NETWORK", "APPLICATION/SERVER", "CLEAN", "Verdict", "look healthy", "health score", "CommFailure", "Recommended actions")


def drawn(pdf: bytes) -> list[str]:
    """그려진 줄들."""
    return [re.sub(r"\\([()\\])", r"\1", x) for x in re.findall(r"Td \((.*)\) Tj ET", pdf.decode("cp1252", "replace"))]


def flat(lines) -> str:
    return re.sub(r"\s+", " ", " ".join(lines))


@pytest.fixture
def report(api_client):
    def _report(cap, name="t.pcap", analyze=True, notes=()):
        up = api_client.post("/api/upload", files={"file": (name, cap.bytes() if isinstance(cap, Cap) else cap)}); assert up.status_code == 200, up.text
        j = up.json(); uid, h = j["upload_id"], {"X-Upload-Token": j["capture_token"]}
        if analyze:
            assert api_client.post("/api/analyze", json={"upload_id": uid}, headers=h).status_code == 200
        if notes:
            api_client.app.state.annotations_store[uid] = [{"start_ts": 1.0, "end_ts": 2.0, "comment": x} for x in notes]
        pdf = api_client.post(f"/api/export/{uid}/pdf", headers=h); assert pdf.status_code == 200, pdf.text
        d = api_client.get(f"/api/diagnosis/{uid}", headers=h).json()
        return drawn(pdf.content), d
    return _report


def en(m) -> str:
    return shown(render("en", m["key"], m["params"]))[0]


def silent():
    cap = Cap()
    for a in range(2):
        for t in (0, 1, 3, 7, 15):
            cap.tcp(a * .25 + t, C, 50000 + a, S, 443, SYN, 1000)
    return cap


def everything():
    cap = Cap()
    for i, bad in enumerate(BAD.values()):
        bad(cap, i * 40, (1000, 5000), 20000 + i, 8000 + i)
    web(cap, 900)
    return cap


def one_way():
    cap = Cap()
    for i in range(12):
        for k in range(4):
            cap.tcp(i + k * .1, C, 50000 + i, S, 443, ACK, 1000 + k * 100, 1, b"x" * 100)
    return cap


def busy():
    cap = Cap()
    for i in range(20):
        web(cap, i, 50000 + i)
    return cap


CASES = {
    "silent": (silent, "problem", False), "everything": (everything, "problem", False), "cut": (lambda: silent().bytes()[:-20], "problem", True),
    "nothing": (busy, "no_problem_found", False), "one_way": (one_way, "inconclusive", False), "cut_clean": (lambda: busy().bytes()[:-20], "inconclusive", True),
    "har": (lambda: har([entry(i, 503 if i == 3 else 200) for i in range(9)]), "problem", False),
}


@pytest.mark.parametrize("case", CASES)
def test_same_as_the_api(report, case):
    make, status, partial = CASES[case]
    lines, d = report(make(), "a.har" if case == "har" else "t.pcap"); text = flat(lines)
    assert (d["status"], d["partial"]) == (status, partial)
    top = lines.index("=== DIAGNOSIS ===")
    assert top < 6 and lines[top + 1] == f"Status: {status}{' (partly read)' if partial else ''}"
    failures = [f for f in d["findings"] if f["category"] == "failure"]
    # 결론마다 제목이 API 의 순서대로, 자세한 것은 10개까지 나온다
    at = 0
    for i, f in enumerate(failures):
        here = text.find(flat([en(f["title_msg"])]), at)
        assert here >= 0, f["title_msg"]
        at = here
        if i < 10:
            for m in [*f["why_msg"], *f["cannot_tell_msg"], *(s["text_msg"] for s in f["next_steps"])]:
                assert flat([en(m)]) in text, m
            for s in f["next_steps"]:
                assert flat([in_language(s["command"], "en")]) in text and flat([s["stop_command"]]) in text
    for m in d["limits"]:
        assert flat([en(m)]) in text
    assert text.count("Which side: ") == text.count("Confidence: ") == text.count("Scope: ") == text.count(" Time: ") == min(len(failures), 10) + min(sum(f["category"] == "info" for f in d["findings"]), 10)
    assert not any(x in text for x in OLD), [x for x in OLD if x in text]
    if case == "har":           # 파서가 자리를 채운 주소는 실제 주소가 아니다
        assert "127.0.0.1" not in text and "198.18." not in text and "Browser -> www.example.com" in text and "not checked" in text
    if status != "problem":
        assert "This does not mean" in text or "This capture is not enough to tell" in text
    if status == "inconclusive":
        assert "No failed or slow traffic" not in text


def test_without_analyze(report):
    """새 화면은 /api/analyze 가 끝나기 전에도 PDF 를 받을 수 있다."""
    lines, _ = report(silent(), analyze=False)
    assert "Result: 1 problem found" in lines and "Risk" not in flat(lines)


def test_diagnosis_failure_is_told(report, monkeypatch):
    import routers.export as export

    async def broken(*_):
        raise RuntimeError
    monkeypatch.setattr(export, "diagnose_once", broken)
    text = flat(report(silent())[0])
    assert "The diagnosis could not be created. This does not mean there is no problem." in text and "No failed" not in text


def test_judged_once(report, monkeypatch):
    """화면이 이미 받은 판정을 다시 계산하지 않는다."""
    import services.diagnosis.cache as cache
    real, calls = cache.judge, []
    monkeypatch.setattr(cache, "judge", lambda c: calls.append(1) or real(c))
    report(silent())
    assert calls == [1]


def test_security_comes_after_and_says_so(report):
    cap = silent()
    for p in range(60):
        cap.tcp(20 + p * .01, "192.0.2.66", 40000 + p, S, 1000 + p, SYN, 1)
    lines, _ = report(cap); text = flat(lines)
    assert text.index("=== DIAGNOSIS ===") < text.index("=== SECURITY DETECTION ===") < text.index("PortScan")
    assert "separate from the diagnosis above" in text


def test_letters_do_not_vanish(report):
    lines, _ = report(silent(), notes=["방화벽 확인 café", "a\nb\u202ec", "ａ"]); text = flat(lines)
    assert "\\uBC29\\uD654\\uBCBD \\uD655\\uC778 café" in text and "a\\nb\\u202Ec" in text and "\\uFF41" in text
    assert "written as codes" in text
    assert "written as codes" not in flat(report(silent())[0])


def test_names_are_shown_as_the_screen_shows_them(report):
    cap = Cap()
    for i in range(3):
        cap.udp(i, C, 30000 + i, D, 53, dns(i, "a)b(c.example.com")); cap.udp(i + .01, D, 53, C, 30000 + i, dns(i, "a)b(c.example.com", 2))
    lines, d = report(cap)
    assert flat([en(d["findings"][0]["title_msg"])]) in flat(lines) and "a)b(c.example.com" in flat(lines)


@pytest.mark.parametrize("text", ["word " * 80, "x" * 400, "  - " + "W" * 200 + " end", "    1. " + "ab " * 90, "é" * 300, "a" + " " * 300 + "b", ""])
@pytest.mark.parametrize("kind", [str, Head, Code])
def test_long_lines_are_continued(text, kind):
    parts = fold(kind(text), _ROOM)
    assert "".join("".join(parts).split()) == "".join(text.split())
    assert all(type(p) is kind and width(p, kind is Code, kind is Head) <= _ROOM for p in parts)


def test_cut_report_says_so():
    pdf, cut = _build_pdf([f"line {i}" for i in range(1200)])
    lines = drawn(pdf)
    assert cut and len(lines) == 1000 and lines[-1] == "The report was cut at 20 pages. 201 more lines are not shown."
    pdf, cut = _build_pdf([f"line {i}" for i in range(1000)])
    assert not cut and drawn(pdf)[-1] == "line 999"


def test_objects_are_where_the_table_says():
    pdf, _ = _build_pdf(["(a\\b) café →", Head("b"), Code("c")] * 60)
    start = int(re.search(rb"startxref\n(\d+)", pdf)[1]); assert pdf[start:start + 4] == b"xref"
    for n, off in enumerate(re.findall(rb"(\d{10}) 00000 n", pdf), 1):
        assert pdf[int(off):].startswith(b"%d 0 obj" % n)


@pytest.mark.parametrize("ids,shown_", [(["F1"], True), (["F1", "H1"], False)])
def test_draft_does_not_judge_connections(tmp_path, ids, shown_):
    out = tmp_path / "a.pdf"
    draft = {"paragraphs": [{"slot": "executive_summary", "source": "llm", "text": "draft text", "finding_ids": ids}]}
    for attacks, want in (([{"attack_type": "PortScan", "severity": "high"}], shown_), ([], False)):
        PdfExporter().generate({"sessions": [], "attacks": attacks, "ai_draft": draft}, out)
        assert ("draft text" in flat(drawn(out.read_bytes()))) is want


def test_counts_do_not_disagree(report):
    """앞 200패킷 뒤의 일을 세지 못한 수가 진단 옆에 나오지 않는다."""
    cap = Cap()
    for i in range(230):
        cap.udp(i * .1, C, 40000, D, 53, dns(i, f"h{i}.example.com")); cap.udp(i * .1 + .01, D, 53, C, 40000, dns(i, f"h{i}.example.com", 0 if i < 150 else 2, S if i < 150 else None))
    text = flat(report(cap)[0])
    assert "80 lookups failed" in text and "no-response" not in text and " errors" not in text and "TCP Expert" not in text and "capture quality" not in text


def test_har_has_no_measurements(report):
    text = flat(report(har([entry(i) for i in range(5)]), "a.har")[0])
    assert "MEASUREMENTS" not in text and "zero-window" not in text and "TCP sessions" not in text


def test_blanks_in_commands_are_in_english(report):
    cap = Cap()
    for i in range(3):
        cap.udp(i, C, 30000 + i, D, 53, dns(i, "a.example.com")); cap.udp(i + .01, D, 53, C, 30000 + i, dns(i, "a.example.com", 2))
    text = flat(report(cap)[0])
    assert f"nslookup '<domain>' {D}" in text and "\\u" not in text


@pytest.mark.parametrize("ts", [1e18, 1e300, float("inf"), float("nan"), -1e18, None, "x"])
def test_notes_with_a_time_that_is_no_date(api_client, ts):
    j = api_client.post("/api/upload", files={"file": ("a.pcap", silent().bytes())}).json(); u, h = j["upload_id"], {"X-Upload-Token": j["capture_token"]}
    api_client.app.state.annotations_store[u] = [{"start_ts": ts, "end_ts": ts, "comment": "kept"}]
    pdf = api_client.post(f"/api/export/{u}/pdf", headers=h)
    assert pdf.status_code == 200 and "[Time not recorded - Time not recorded] kept" in flat(drawn(pdf.content))


def test_made_off_the_main_thread(report, monkeypatch):
    """보고서를 만드는 동안 다른 요청을 받을 수 있다."""
    import threading

    import routers.export as export
    seen, check, make = {}, export._validate_upload_id, export._pdf_exporter.generate
    monkeypatch.setattr(export, "_validate_upload_id", lambda u: seen.update(loop=threading.get_ident()) or check(u))
    monkeypatch.setattr(export._pdf_exporter, "generate", lambda x: seen.update(make=threading.get_ident()) or make(x))
    report(silent())
    assert seen["loop"] != seen["make"]


def test_command_line_report(tmp_path):
    from cli import run_cli
    src, out = tmp_path / "a.pcap", tmp_path / "a.pdf"
    src.write_bytes(silent().bytes()[:-20])
    assert run_cli(["analyze", str(src), "--pdf", str(out)]) == 0
    text = flat(drawn(out.read_bytes()))
    assert "Status: problem (partly read)" in text and not any(x in text for x in OLD)
