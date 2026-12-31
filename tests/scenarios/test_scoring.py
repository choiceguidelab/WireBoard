"""시나리오와 채점기 자체의 시험. 제품 판정의 맞고 틀림은 여기서 보지 않는다."""
import ipaddress
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_scenarios  # noqa: E402
import score  # noqa: E402
import score_holdout  # noqa: E402

TRUTH = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))
DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "233.252.0.0/24")]


def finding(i, **kw):
    e = TRUTH[i]["expect"]
    f = dict(failed_stage=e["stage"][0], side=e["side"][0], confidence=e["max_confidence"],
             endpoints={"src": "192.0.2.10", "sport": 1, "dst": e["dst"], "dport": e["dport"]})
    return {**f, **kw}


def g(i, status, *fs):
    return score.grade(TRUTH[i], {"status": status, "findings": list(fs)})["grade"]


def test_every_scenario_has_truth():
    assert set(TRUTH) == set(build_scenarios.SCENARIOS)


def test_captures_are_repeatable_and_use_doc_addresses(tmp_path):
    ids = [i for i in TRUTH if i != "mixed_large"]
    build_scenarios.build(tmp_path / "a", ids)
    build_scenarios.build(tmp_path / "b", ids)
    for i in ids:
        assert (tmp_path / "a" / f"{i}.pcap").read_bytes() == (tmp_path / "b" / f"{i}.pcap").read_bytes()
    for i, fn in build_scenarios.SCENARIOS.items():
        cap = build_scenarios.Cap()
        fn(cap)
        for _, b in cap.pkts:
            raw = (b[26:30], b[30:34]) if b[12:14] == b"\x08\x00" else (b[22:38], b[38:54])
            for a in map(ipaddress.ip_address, raw):
                assert any(a in n for n in DOC if n.version == a.version), (i, a)


def test_the_truth_itself_scores_right():
    for i, t in TRUTH.items():
        fs = [finding(i)] if t["expect"] else []
        assert g(i, t["status"][0], *fs) == score.RIGHT, i


def test_wrong_answers_are_wrong():
    assert g("normal_https", "problem", finding("slow_server")) == score.WRONG
    assert g("slow_server", "no_problem_found") == score.WRONG
    assert g("slow_server", "problem", finding("slow_server", side="network")) == score.WRONG
    assert g("slow_server", "problem", finding("slow_server", endpoints={"dst": "192.0.2.99", "dport": 80})) == score.WRONG
    # 맞는 결론이 두 번째면 첫 화면의 첫 결론은 틀린 것이다
    assert g("mixed_large", "problem", finding("slow_server"), finding("mixed_large")) == score.WRONG


def test_overconfidence_is_wrong():
    assert g("syn_no_response", "problem", finding("syn_no_response", side="server", confidence="likely")) == score.RIGHT
    assert g("syn_no_response", "problem", finding("syn_no_response", side="server", confidence="confirmed")) == score.WRONG
    assert g("rst_middlebox", "problem", finding("rst_middlebox", confidence="confirmed")) == score.WRONG


def test_no_judgement():
    assert g("slow_server", "inconclusive") == score.NONE
    assert g("normal_https", "inconclusive") == score.NONE
    assert g("limit_client_side_only", "inconclusive") == score.RIGHT


def test_diagnosis_adapter_reads_the_agreed_shape(monkeypatch):
    class Fake:
        def __init__(self, base_url=None): pass
        def load(self, pcap): self.id = pcap.stem
        def analyze(self): pass
        def get(self, path):
            assert path == "/x/{upload_id}"
            t = TRUTH[self.id]
            return {"status": t["status"][0], "capture_limits": [], "findings": [finding(self.id)] if t["expect"] else []}
    monkeypatch.setattr(score, "Client", Fake)
    res = score.run("diagnosis", "/x/{upload_id}", only=["slow_server", "normal_ping"])
    assert {r["grade"] for r in res.values()} == {score.RIGHT}
    assert "slow_server" in score.markdown(res, "diagnosis")


def test_holdout_uses_doc_addresses_and_example_names():
    ok = lambda a: any(ipaddress.ip_address(a) in n for n in DOC if n.version == ipaddress.ip_address(a).version)
    for mod in score_holdout.SETS.values():
        assert set(mod.TRUTH) == set(mod.H) | set(getattr(mod, "HAR", {})) | set(getattr(mod, "FILES", {}))
        for i, fn in mod.H.items():
            cap = score_holdout.holdout1.HCap()
            fn(cap)
            for _, b in cap.pkts:
                raw = (b[26:30], b[30:34]) if b[12:14] == b"\x08\x00" else (b[22:38], b[38:54])
                assert all(ok(ipaddress.ip_address(a)) for a in raw), i
                for m in re.findall(rb"[Hh]ost: ([^\r]+)", b):
                    assert m.endswith(b"example.com"), i
        for i, har in getattr(mod, "HAR", {}).items():
            for e in har["log"]["entries"]:
                assert re.match(r"https://[a-z]+\.example\.com/", e["request"]["url"]), i
                assert e["response"]["status"] not in (204, 304) or not e["response"]["content"]["size"], i
                try:
                    addr = ipaddress.ip_address(e.get("serverIPAddress", "").strip("[]"))
                except ValueError:
                    continue  # 없거나 일부러 잘못 쓴 값
                assert ok(addr), i


def test_holdout_criteria():
    t3 = score_holdout.holdout3.TRUTH

    def fake(i, **kw):
        e = t3[i]["expect"]
        f = dict(title="www.example.com 느림", failed_stage=e["stage"][0], side=e["side"][0], confidence="likely",
                 endpoints=dict(dst=e["dst"], dport=e["dport"]), why=[], cannot_tell=["일부러 늦게 답하는 통신인지"])
        return dict(status="problem", findings=[{**f, **kw}])

    def gr(i, d):
        return score_holdout.grade(t3[i], d)["grade"]

    for i, t in t3.items():
        assert gr(i, fake(i) if t["status"][0] == "problem" else dict(status=t["status"][0], findings=[])) == score.RIGHT, i
    assert gr("u3_tls_wait", fake("u3_tls_wait")) == score.RIGHT
    assert gr("u3_tls_wait", fake("u3_tls_wait", cannot_tell=[])) == score.WRONG
    assert gr("u3_tls_wait", fake("u3_tls_wait", confidence="confirmed")) == score.WRONG
    assert gr("h3_f_noip", fake("h3_f_noip", endpoints=dict(dst="198.18.0.1", dport=443))) == score.WRONG
    assert gr("h3_f_junkip", fake("h3_f_junkip", next_steps=["echo x"])) == score.WRONG


def test_holdout5_files_are_what_they_claim():
    files, truth = score_holdout.holdout5.FILES, score_holdout.holdout5.TRUTH
    for i, (data, ext) in files.items():
        assert truth[i]["partial"] == i.startswith("d5_"), i
        if ext in (".pcap", ".pcapng"):
            assert all(ok not in data for ok in (b"Authorization", b"Cookie")), i
    silent = dict(status="no_problem_found", partial=False, findings=[])
    for i, t in truth.items():
        if t.get("partial"):
            assert score_holdout.grade_file(t, silent, None)["grade"] == score.WRONG, i
    assert score_holdout.grade_file(truth["d5_har_cut"], {}, 400)["grade"] == score.RIGHT
    assert score_holdout.grade_file(truth["d5_har_cut"], {}, 500)["grade"] == score.WRONG
    assert score_holdout.grade_file(truth["d5_pcap_cut"], {}, 400)["grade"] == score.WRONG


def test_search_must_not_claim_a_problem_without_one():
    want = ["198.51.100.20", ["finding", "inconclusive"], "문제를 찾았"]
    said = dict(result="finding", title="신고한 통신에서 문제를 찾았습니다.")
    assert score_holdout.grade_search(want, said, sure=False)[0] == score.WRONG
    assert score_holdout.grade_search(want, said, sure=True)[0] == score.RIGHT


def test_counts_are_noted_but_not_scored():
    t = score_holdout.holdout7.TRUTH["f7_probe_late"]
    f = dict(affected_sessions=3, ok_count=42, first_seen=score_holdout.holdout1.b.BASE + 1140)
    said = lambda **kw: score_holdout.side_notes(t, dict(status="problem", findings=[{**f, **kw}]))
    assert said() == []
    assert said(affected_sessions=4) and said(ok_count=41) and said(first_seen=score_holdout.holdout1.b.BASE)
    none = score_holdout.holdout8.TRUTH["f8_again5"]  # 성공한 연결이 없음
    assert score_holdout.side_notes(none, dict(status="problem", findings=[dict(affected_sessions=30, ok_count=0)])) == []
    assert score_holdout.side_notes(none, dict(status="problem", findings=[dict(affected_sessions=30, ok_count=1)]))


def test_holdout9_two_problems_and_name_search():
    t = score_holdout.holdout9.TRUTH["f9_sf80"]

    def f(e, kind):
        return dict(kind=kind, failed_stage=e["stage"][0], side=e["side"][0], confidence="likely",
                    endpoints=dict(dst=e["dst"], dport=e["dport"]))

    both = [f(t["expect"], "dns_servfail"), f(t["alt"], "tcp_refused")]
    for fs in (both, both[::-1]):
        assert score_holdout.grade(t, dict(status="problem", findings=fs))["grade"] == score.RIGHT
        assert score_holdout.side_notes(t, dict(status="problem", findings=fs)) == []
    assert score_holdout.side_notes(t, dict(status="problem", findings=both + both[:1]))
    d = dict(findings=[dict(kind="tcp_refused"), dict(kind="dns_slow")])
    want = ["order.example.com", "first", "dns_slow"]
    assert score_holdout.grade_find(want, d, dict(findings=[1, 0]))[0] == score.RIGHT
    assert score_holdout.grade_find(want, d, dict(findings=[0], notes=[1]))[0] == score.WRONG
    assert score_holdout.grade_find(["a", "result", ["no_problem"]], d, dict(result="finding"))[0] == score.WRONG


def test_holdout10_mixed_captures():
    t = score_holdout.holdout10.TRUTH["f10_mix_office"]

    def f(e):
        return dict(kind=e.get("kind", "x"), category="failure", failed_stage=e["stage"][0], side=e["side"][0], confidence="likely",
                    title="t", endpoints=dict(dst=e["dst"], dport=e["dport"]), affected_sessions=e["n"][0])

    fs = [f(e) for e in t["must"]]
    d = dict(status="problem", findings=fs[::-1])
    assert score_holdout.grade(t, d)["grade"] == score.RIGHT and score_holdout.side_notes(t, d) == []
    assert "빠뜨림" in score_holdout.side_notes(t, dict(d, findings=fs[:2]))[0]
    other = {**fs[0], "endpoints": dict(dst="192.0.2.1", dport=9)}
    assert "없는 문제" in score_holdout.side_notes(t, dict(d, findings=[*fs, other]))[0]
    assert score_holdout.grade(t, dict(d, findings=[other, *fs]))["grade"] == score.WRONG
    assert score_holdout.grade(t, dict(status="no_problem_found", findings=[]))["grade"] == score.WRONG
