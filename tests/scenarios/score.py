"""제품의 판정을 truth.json 과 비교해 채점한다.

    # v7.13.5 판정 (요약 + 연결 상태)
    python tests/scenarios/score.py --adapter v7
    # 이슈 #4 의 새 진단 API ('진단 결과 약속' 형태로 답하는 주소)
    python tests/scenarios/score.py --adapter diagnosis --path /api/diagnosis/{upload_id}
    # 시나리오 하나만, 받은 답까지 보기
    python tests/scenarios/score.py --adapter v7 --only slow_server --show

서버를 따로 켤 필요 없다. 켜 둔 서버를 재려면 --base-url http://127.0.0.1:8764 를 준다.
옵션: --json 파일, --md 파일, --strict(하나라도 맞음이 아니면 종료 코드 1).

채점 규칙은 docs/qa/README.md 에 있다. 이 파일은 제품 코드를 import 해 켜기만 하고 고치지 않는다.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_scenarios  # noqa: E402

RIGHT, WRONG, NONE = "맞음", "틀림", "판단 없음"
CONF = {"inconclusive": 0, "likely": 1, "confirmed": 2}
SEPARATE = ("extra", "blind")  # 전체 합계에 넣지 않는 묶음
STATUSES = ("problem", "no_problem_found", "inconclusive")


# ── 채점 (제품과 무관) ────────────────────────────────────────────────

def mismatches(f: dict, exp: dict) -> list[str]:
    """결론 하나가 정답 하나와 어디서 다른가. 빈 목록이면 맞다."""
    out = []
    if f.get("failed_stage") not in exp["stage"]:
        out.append(f"단계 {f.get('failed_stage')} (정답 {'/'.join(map(str, exp['stage']))})")
    conf, side = f.get("confidence", "confirmed"), f.get("side")
    if side not in exp["side"]:
        if side not in exp["side_if_not_confirmed"]:
            out.append(f"쪽 {side} (정답 {'/'.join(exp['side'])})")
        elif conf == "confirmed":
            out.append(f"쪽 {side} 을 확인됨으로 단정")
    if CONF.get(conf, 2) > CONF[exp["max_confidence"]]:
        out.append(f"확실한 정도 {conf} (최대 {exp['max_confidence']})")
    e = f.get("endpoints") or {}
    if (exp["dst"], exp["dport"]) not in ((e.get("dst"), e.get("dport") or 0), (e.get("src"), e.get("sport") or 0)):
        out.append(f"대상 {e.get('dst')}:{e.get('dport')} (정답 {exp['dst']}:{exp['dport']})")
    return out


def grade(truth: dict, d: dict) -> dict:
    """진단 결과 d('진단 결과 약속' 형태)를 채점한다. 첫 결론만 본다."""
    status, fs = d.get("status"), d.get("findings") or []
    exp = truth["expect"]
    rank = None
    if exp:
        rank = next((i + 1 for i, f in enumerate(fs) if not mismatches(f, exp)), None)
    also = sum(any(not mismatches(f, a) for f in fs) for a in truth["also"])
    r = {"rank": rank, "also_found": also, "also_total": len(truth["also"])}
    if status not in STATUSES:
        return {**r, "grade": NONE, "reason": f"status 없음({status})"}
    if status == "problem" and not fs:
        return {**r, "grade": NONE, "reason": "문제라고 했으나 결론이 없음"}
    if status in truth["status"] and status != "problem":
        return {**r, "grade": RIGHT, "reason": ""}
    if exp is None:
        if status == "problem":
            return {**r, "grade": WRONG, "reason": "거짓 경보"}
        return {**r, "grade": NONE, "reason": "정상인데 판단 불가라고 함"}
    if status == "inconclusive":
        return {**r, "grade": NONE, "reason": "판단 불가라고 함"}
    if status == "no_problem_found":
        return {**r, "grade": WRONG, "reason": "놓침(문제가 없다고 함)"}
    bad = mismatches(fs[0], exp)
    if not bad:
        return {**r, "grade": RIGHT, "reason": ""}
    if rank:
        bad.append(f"맞는 결론은 {rank}번째에 있음")
    return {**r, "grade": WRONG, "reason": "; ".join(bad)}


# ── 제품에서 답을 받는 부분 ───────────────────────────────────────────

class Client:
    def __init__(self, base_url=None):
        if base_url:
            import httpx
            self.http = httpx.Client(base_url=base_url, timeout=300)
        else:
            sys.path.insert(0, str(HERE.parents[1] / "backend"))
            import main
            from fastapi.testclient import TestClient
            for n in list(logging.root.manager.loggerDict) + [None]:
                logging.getLogger(n).setLevel(logging.CRITICAL)
            self._cm = TestClient(main.app)
            self.http = self._cm.__enter__()

    def load(self, pcap: Path) -> None:
        with open(pcap, "rb") as f:
            r = self.http.post("/api/upload", files={"file": (pcap.name, f)})
        r.raise_for_status()
        self.up = r.json()
        self.head = {"X-Upload-Token": self.up["capture_token"]}

    def get(self, path: str) -> dict:
        r = self.http.get(path.format(upload_id=self.up["upload_id"]), headers=self.head)
        if r.status_code == 404 or "json" not in r.headers.get("content-type", ""):
            raise SystemExit(f"{path} 가 진단 결과를 주지 않습니다(HTTP {r.status_code}). --path 를 확인하세요.")
        r.raise_for_status()
        return r.json()

    def analyze(self):  # 화면이 업로드 뒤 항상 하는 호출
        r = self.http.post("/api/analyze", json={"upload_id": self.up["upload_id"]}, headers=self.head)
        r.raise_for_status()
        return r.json()


def adapt_diagnosis(c: Client, path: str) -> tuple[dict, dict]:
    c.analyze()
    return c.get(path), {}


def adapt_v7(c: Client, _path) -> tuple[dict, dict]:
    """v7.13.5 의 여러 판정을 약속 형태로 옮긴다. 옮긴 규칙은 docs/qa/README.md 참고."""
    c.analyze()
    summ = c.get("/api/summary/{upload_id}")
    health = c.get("/api/health/{upload_id}")
    panels = c.get("/api/panels/{upload_id}")
    fs = []
    for a in panels["panel10_attacks"]:  # 요약 제목이 공격을 가장 앞에 둔다
        fs.append(dict(title=f"{a['attack_type']}: {a['description']}", failed_stage="attack", side="attacker",
                       confidence="confirmed" if a["severity"] == "high" else "likely", endpoints={}, affected_sessions=0))
    v = health["verdict"]
    # 전체 판정(network/application/server)마다 가장 많이 걸린 대상 하나씩, 판정이 고른 쪽부터
    for side in sorted(v["counts"], key=lambda s: (s != v["side"], -v["counts"][s])):
        ss = [s for s in health["sessions"] if s["bottleneck"] == side]
        groups = Counter((s["dst_ip"], s["dst_port"], s["failure_type"], s["protocol"]) for s in ss)
        for (dst, dport, ft, proto), n in groups.most_common(3):
            stage = {"connection_refused": "tcp", "no_response": "tcp", "path_issue": "tcp"}.get(ft)
            if side == "application":
                stage = "response"
            one = next(s for s in ss if (s["dst_ip"], s["dst_port"], s["failure_type"]) == (dst, dport, ft))
            fs.append(dict(title=f"[{side}] {one['root_cause']}", failed_stage=stage,
                           side="server" if side in ("application", "server") else side, confidence="likely",
                           endpoints=dict(src=one["src_ip"], sport=one["src_port"], dst=dst, dport=dport, proto=proto),
                           affected_sessions=n))
    problem = bool(fs) or summ["risk_level"] != "CLEAN" or summ["headline"].startswith("Connectivity issues")
    if problem and not fs:  # 등급만 올라가고 쪽 판정은 없는 경우
        fs.append(dict(title=summ["headline"], failed_stage=None, side="unknown", confidence="likely", endpoints={}))

    # 판정이 아니라 화면 곳곳의 숫자로만 있는 단서
    sig = {}
    t, x = panels["dns_timing"], panels["expert_info"]
    for k, n in (("DNS 무응답", t["unanswered"]), *[(f"DNS {r}", n) for r, n in t["rcode_dist"].items() if r != "NOERROR"],
                 ("TLS 실패", panels["panel7_tls"]["handshake_fail"]), ("재전송", x["retransmission"]),
                 ("빈 구간", x["lost_segment"]), ("zero window", x["zero_window"]), ("중복 ACK", x["duplicate_ack"]),
                 ("RST", panels["panel5_anomalies"]["rst_count"]),
                 ("HTTP 오류", sum(e.get("count", 1) for e in panels["panel4_http"]["top_errors"]))):
        if n:
            sig[k] = n
    issues = Counter(i for s in health["sessions"] if s["status"] != "Healthy" for i in s["issues"][:1])
    says_ok = summ["headline"].startswith("Normal traffic")
    raw = dict(summary=summ["headline"], summary_status="no_problem_found" if says_ok else "problem", risk=summ["risk_level"], verdict=v["headline"], signals=sig,
               first_screen=dict(issues.most_common(3)), quality=health["capture_quality"]["warnings"])
    return dict(status="problem" if problem else "no_problem_found", findings=fs), raw


ADAPTERS = {"v7": adapt_v7, "diagnosis": adapt_diagnosis}


def run(adapter: str, path: str, base_url=None, only=()) -> dict:
    truth = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))
    unknown = set(only) - set(truth)
    if unknown:
        raise SystemExit(f"없는 시나리오: {', '.join(sorted(unknown))}")
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        ids = [i for i in truth if not only or i in only]
        build_scenarios.build(Path(tmp), ids)
        client = Client(base_url)
        for i in ids:
            client.load(Path(tmp) / f"{i}.pcap")
            d, raw = ADAPTERS[adapter](client, path)
            out[i] = {"group": truth[i]["group"], "title": truth[i]["title"], **grade(truth[i], d),
                      "status": d.get("status"), "findings": d.get("findings") or [], "raw": raw}
    return out


def totals(res: dict) -> dict:
    t = {g: Counter(r["grade"] for r in res.values() if r["group"] == g) for g in ("fault", "mixed", "limit", "normal")}
    t["전체"] = sum(t.values(), Counter())
    for g in SEPARATE:
        t[g] = Counter(r["grade"] for r in res.values() if r["group"] == g)
    return t


def headline_check(res: dict) -> str:
    """v7 전용: /api/summary 제목만 믿었을 때 문제 유무를 몇 번 틀리나 (SEPARATE 제외)."""
    truth = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))
    rs = {i: r for i, r in res.items() if r["group"] not in SEPARATE and "summary_status" in r["raw"]}
    if not rs:
        return ""
    sick = [i for i in rs if truth[i]["expect"]]
    miss = [i for i in sick if rs[i]["raw"]["summary_status"] == "no_problem_found"]
    quiet = [i for i in rs if i not in sick]
    false = [i for i in quiet if rs[i]["raw"]["summary_status"] == "problem"]
    return (f"요약 제목만 보면: 문제 캡처 {len(sick)}개 중 {len(miss)}개를 \"Normal traffic\" 이라고 함, "
            f"문제없는 캡처 {len(quiet)}개 중 {len(false)}개를 문제라고 함")


def markdown(res: dict, adapter: str) -> str:
    truth = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))
    names = {"fault": "장애", "mixed": "섞인 큰 캡처", "limit": "캡처의 한계", "normal": "정상", "전체": "전체", "extra": "나중에 추가(합계 제외)", "blind": "확인용(합계 제외)"}
    ls = [f"| 묶음 | {RIGHT} | {WRONG} | {NONE} |", "| --- | --- | --- | --- |"]
    for g, c in totals(res).items():
        ls.append(f"| {names[g]} | {c[RIGHT]} | {c[WRONG]} | {c[NONE]} |")
    esc = lambda s: str(s).replace("|", "/").replace("\n", " ")
    ls += ["", headline_check(res), "", "| 시나리오 | 정답 | 실제 첫 결론 | 채점 | 이유 | 요약 제목 | 화면 어딘가의 숫자 |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for i, r in res.items():
        t, e = truth[i], truth[i]["expect"]
        want = (f"{e['stage'][0] or '단계 실패 아님'} / {e['side'][0]} / {e['dst']}:{e['dport']}" if e else " 또는 ".join(t["status"]))
        f = r["findings"][0] if r["findings"] else None
        got = f"{f.get('failed_stage')} / {f.get('side')} / {f.get('confidence')}: {f.get('title')}" if f else r["status"]
        sig = ", ".join(f"{k} {v}" for k, v in (r["raw"].get("signals") or {}).items())
        ls.append(f"| `{i}` {esc(t['title'])} | {esc(want)} | {esc(got)} | {r['grade']} | {esc(r['reason'])} | {esc(r['raw'].get('summary', ''))} | {esc(sig)} |")
    return "\n".join(ls) + f"\n\n재현: `python tests/scenarios/score.py --adapter {adapter} --only <시나리오> --show`\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--adapter", choices=ADAPTERS, required=True)
    ap.add_argument("--path", default="/api/diagnosis/{upload_id}")
    ap.add_argument("--base-url")
    ap.add_argument("--only", nargs="+", default=())
    ap.add_argument("--json", type=Path)
    ap.add_argument("--md", type=Path)
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    res = run(a.adapter, a.path, a.base_url, a.only)
    for i, r in res.items():
        print(f"{r['grade']:6} {i:28} {r['reason']}")
        if a.show:
            print(json.dumps({k: r[k] for k in ("status", "findings", "raw")}, ensure_ascii=False, indent=2))
    for g, c in totals(res).items():
        print(f"{g}: {RIGHT} {c[RIGHT]}, {WRONG} {c[WRONG]}, {NONE} {c[NONE]}")
    print(headline_check(res))
    if a.json:
        a.json.write_text(json.dumps(res, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    if a.md:
        a.md.write_text(markdown(res, a.adapter), encoding="utf-8")
    return int(a.strict and any(r["grade"] != RIGHT for r in res.values()))


if __name__ == "__main__":
    raise SystemExit(main())
