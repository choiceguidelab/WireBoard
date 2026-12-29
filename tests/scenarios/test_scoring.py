"""시나리오와 채점기 자체의 시험. 제품 판정의 맞고 틀림은 여기서 보지 않는다."""
import ipaddress
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_scenarios  # noqa: E402
import score  # noqa: E402

TRUTH = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))
DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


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
