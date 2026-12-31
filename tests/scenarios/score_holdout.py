"""확인용 1~13차를 진단 API 로 채점한다. 이제 모두 공개된 회귀 시험이다. 기준은 docs/qa/holdout.md 에 있다.

    python tests/scenarios/score_holdout.py [--base-url http://127.0.0.1:8765] [--only 이름 ...] [--show]
    python tests/scenarios/score_holdout.py --write OUT_DIR     # 캡처 파일만 만든다
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import re
import struct
import sys
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import holdout1  # noqa: E402
import holdout10  # noqa: E402
import holdout11  # noqa: E402
import holdout12  # noqa: E402
import holdout13  # noqa: E402
import holdout2  # noqa: E402
import holdout3  # noqa: E402
import holdout4  # noqa: E402
import holdout5  # noqa: E402
import holdout6  # noqa: E402
import holdout7  # noqa: E402
import holdout8  # noqa: E402
import holdout9  # noqa: E402
import score  # noqa: E402

SETS = {"1차": holdout1, "2차": holdout2, "3차": holdout3, "4차": holdout4, "5차": holdout5, "6차": holdout6,
        "7차": holdout7, "8차": holdout8, "9차": holdout9, "10차": holdout10, "11차": holdout11, "12차": holdout12, "13차": holdout13}
WAIT = re.compile("일부러|의도|롱 ?폴링|알림 대기|기다리기로")


def write_cap(cap, path: Path, snap: int) -> None:
    """snap: 패킷마다 저장할 바이트 수. 0 이면 모두 저장한다."""
    cap.write(path)
    if not snap:
        return
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snap, 1))
        for t, b in cap.pkts:
            us = round((holdout1.b.BASE + t) * 1_000_000)
            f.write(struct.pack("<IIII", us // 1_000_000, us % 1_000_000, len(b[:snap]), len(b)) + b[:snap])


def write(mod, out: Path, only=()) -> dict[str, Path]:
    out.mkdir(parents=True, exist_ok=True)
    files = {}
    for i in mod.TRUTH:
        if only and i not in only:
            continue
        if i in mod.H:
            cap = holdout1.HCap()
            mod.H[i](cap)
            files[i] = out / f"{i}.pcap"
            write_cap(cap, files[i], getattr(mod, "SNAP", {}).get(i, 0))
        elif i in getattr(mod, "FILES", {}):
            data, ext = mod.FILES[i]
            files[i] = out / (i + ext)
            files[i].write_bytes(data)
        else:
            files[i] = out / f"{i}.har"
            files[i].write_text(json.dumps(mod.HAR[i]))
    return files


def matches(f: dict, e: dict) -> bool:
    return not score.mismatches(f, e) and e.get("kind", f.get("kind")) == f.get("kind")


def mixed_notes(t: dict, d: dict) -> list[str]:
    """여러 문제가 섞인 캡처에서 빠뜨린 것, 없는데 말한 것, 횟수."""
    sure = [f for f in d["findings"] if f.get("category", "failure") == "failure" and f.get("confidence") != "inconclusive"]
    out = []
    for e in t["must"]:
        got = [f for f in sure if matches(f, e)]
        name = f"{e['dst']}:{e['dport']} {e.get('kind', '')}".strip()
        if not got:
            out.append(f"빠뜨림: {name}")
        elif "n" in e and got[0].get("affected_sessions") not in e["n"]:
            out.append(f"횟수 {name}: {got[0].get('affected_sessions')} (정답 {e['n']})")
    known = t["must"] + t["extra_ok"]
    return out + [f"없는 문제: {f.get('title')}" for f in sure if not any(matches(f, e) for e in known)]


def grade(t: dict, d: dict) -> dict:
    """score.grade 에 HAR 서버 IP 와 '기다린 통신일 수 있음' 기준을 더한다."""
    d, t = copy.deepcopy(d), copy.deepcopy(t)
    f = (d.get("findings") or [{}])[0]
    ep = f.get("endpoints") or {}
    if isinstance(ep.get("dst"), str):
        ep["dst"] = ep["dst"].strip("[]")
        try:
            ep["dst"] = str(ipaddress.ip_address(ep["dst"]))  # 표기만 다른 같은 주소
        except ValueError:
            pass
    if "dst_any" in t and d["status"] == "problem":
        if ep.get("dst") not in t["dst_any"]:
            return dict(grade=score.WRONG, reason=f"IP 를 모르는데 대상이 {ep.get('dst')}")
        if t["must_name"] not in f.get("title", ""):
            return dict(grade=score.WRONG, reason="제목에 서버 이름이 없음")
        t["expect"]["dst"] = ep.get("dst")
    if t.get("must_not") and t["must_not"] in json.dumps(d, ensure_ascii=False):
        return dict(grade=score.WRONG, reason="잘못된 IP 값이 응답에 그대로 나옴")
    g = score.grade(t, d)
    for e in t.get("must", []):   # 여러 문제가 섞인 캡처: 첫 결론이 그중 하나면 된다
        one = score.grade({**t, "expect": e}, d)
        if one["grade"] == score.RIGHT and (d["status"] != "problem" or matches(f, e)):
            g = one
            break
    if "alt" in t and g["grade"] == score.WRONG:   # 문제가 둘이고 어느 것이 먼저여도 되는 캡처
        other = score.grade({**t, "expect": t["alt"]}, d)
        g = other if other["grade"] == score.RIGHT else g
    said = json.dumps([f.get("why"), f.get("cannot_tell")], ensure_ascii=False)
    if t.get("must_say_wait") and g["grade"] == score.RIGHT and d["status"] == "problem" and not WAIT.search(said):
        return dict(grade=score.WRONG, reason="일부러 기다린 통신일 수 있다고 적지 않음")
    return g


def grade_file(t: dict, d: dict, code: int | None) -> dict:
    """깨지거나 잘린 파일과 멀쩡한 파일. code 는 업로드를 거절한 HTTP 코드."""
    if code:
        ok = t.get("reject_ok") and 400 <= code < 500
        return dict(grade=score.RIGHT if ok else score.WRONG, reason=f"업로드 HTTP {code}")
    if d.get("partial") is not t["partial"]:
        return dict(grade=score.WRONG, reason=f"partial {d.get('partial')} (정답 {t['partial']}), 상태 {d['status']}")
    return grade(t, d)


def grade_search(want: list, s: dict, sure: bool) -> tuple[str, str]:
    """want: [찾는 글자, 받는 result 목록, (확실한 결론이 없을 때 제목에 나오면 안 되는 말)]"""
    r = s.get("result")
    if len(want) > 2 and not sure and re.search(want[2], s.get("title", "")):
        return score.WRONG, f"{r}: {s['title']}"
    return (score.RIGHT if r in want[1] else score.WRONG), f"{r} (정답 {'/'.join(want[1])})"


def grade_find(want: list, d: dict, s: dict) -> tuple[str, str]:
    """want: [찾는 이름, first(먼저 보일 결론의 종류) 또는 result, 정답]"""
    _, how, ok = want
    if how == "result":
        got = s.get("result")
        return (score.RIGHT if got in ok else score.WRONG), f"{got} (정답 {'/'.join(ok)})"
    got = next((d["findings"][k]["kind"] for k in s.get("findings") or s.get("notes") or []), None)
    return (score.RIGHT if got == ok else score.WRONG), f"먼저 보인 것 {got} (정답 {ok})"


def side_notes(t: dict, d: dict) -> list[str]:
    """점수에 넣지 않는 것: 문장, 시각, 횟수."""
    f = (d.get("findings") or [{}])[0]
    if d["status"] != "problem" or not f:
        return []
    out, said = [], f.get("title", "") + " " + " ".join(f.get("why", []))
    if "say" in t and not re.search(t["say"], said):
        out.append("문장: 꼭 할 말이 없음")
    if "seen_after" in t and (f.get("first_seen") or 0) < holdout1.b.BASE + t["seen_after"] - 0.01:
        out.append(f"시각: {f.get('first_seen')} (정답 시작 {t['seen_after']}초 이후)")
    want = t.get("affected", t.get("count"))
    if want is not None and f.get("affected_sessions") not in (want if isinstance(want, list) else [want]):
        out.append(f"횟수: {f.get('affected_sessions')} (정답 {want})")
    if "good" in t and f.get("ok_count") is not None \
            and f["ok_count"] not in ((t["good"] or [0]) if isinstance(t["good"], list) else [t["good"]]):
        out.append(f"성공 횟수: {f.get('ok_count')} (정답 {t['good']})")
    for e in t.get("must", [{**t, **(t["expect"] or {})}]):     # 겪은 PC 의 수
        for g in [x for x in d["findings"] if "pcs" in e and x.get("category") == "failure" and matches(x, e)][:1]:
            if len(g.get("clients", [])) != e["pcs"]:
                out.append(f"PC 수 {e['dst']}: {len(g.get('clients', []))} (정답 {e['pcs']})")
    if "must" in t:
        out += mixed_notes(t, d)
    if "kinds" in t:
        n = Counter(x.get("kind") for x in d["findings"])
        got = {k: n[k] for k in t["kinds"]}
        if got != t["kinds"]:
            out.append(f"묶기: {got} (정답 {t['kinds']})")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url")
    ap.add_argument("--path", default="/api/diagnosis/{upload_id}")
    ap.add_argument("--only", nargs="+", default=())
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--write", type=Path)
    a = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    if a.write:
        print(sum(len(write(m, a.write, a.only)) for m in SETS.values()), "개를 만들었습니다:", a.write)
        return 0
    client = score.Client(a.base_url)
    for name, mod in SETS.items():
        total, found = Counter(), Counter()
        with tempfile.TemporaryDirectory() as tmp:
            for i, f in write(mod, Path(tmp), a.only).items():
                t, d, code = mod.TRUTH[i], {"status": "거절", "findings": []}, None
                with open(f, "rb") as fh:
                    r = client.http.post("/api/upload", files={"file": (f.name, fh)})
                if r.status_code >= 400:
                    code = r.status_code
                else:
                    client.up = r.json()
                    client.head = {"X-Upload-Token": client.up["capture_token"]}
                    client.analyze()
                    d = client.get(a.path)
                if "partial" in t:
                    g = grade_file(t, d, code)
                else:
                    g = dict(grade=score.WRONG, reason=f"업로드 HTTP {code}") if code else grade(t, d)
                if t["scored"]:
                    total[g["grade"]] += 1
                notes = [g["reason"], *side_notes(t, d)]
                for w in t.get("search", []) if not code else []:
                    s = client.get(a.path + "?q=" + quote(w[0], safe="")).get("search") or {}
                    sure = any(d["findings"][k]["confidence"] != "inconclusive" for k in s.get("findings", []))
                    ok, why = grade_search(w, s, sure)
                    found[ok] += 1
                    if ok != score.RIGHT:
                        notes.append(f"찾기 {w[0]!r}: {why}")
                for w in t.get("find", []) if not code else []:
                    s = client.get(a.path + "?q=" + quote(w[0], safe="")).get("search") or {}
                    ok, why = grade_find(w, d, s)
                    found[ok] += 1
                    if ok != score.RIGHT:
                        notes.append(f"찾기 {w[0]!r}: {why}")
                print(f"{'(제외) ' if not t['scored'] else ''}{g['grade']:6} {i:24} {d['status']:17} "
                      + "; ".join(n for n in notes if n))
                if a.show:
                    print(json.dumps(d, ensure_ascii=False, indent=2))
        kinds = (score.RIGHT, score.WRONG, score.NONE)
        print(f"{name}: " + ", ".join(f"{k} {total[k]}" for k in kinds)
              + (f" | 찾기 맞음 {found[score.RIGHT]}, 틀림 {found[score.WRONG]}" if found else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
