"""확인용 1~3차를 진단 API 로 채점한다. 기준은 docs/qa/holdout.md 에 있다.

    python tests/scenarios/score_holdout.py [--base-url http://127.0.0.1:8765] [--only 이름 ...] [--show]
    python tests/scenarios/score_holdout.py --write OUT_DIR     # 캡처 파일만 만든다
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import holdout1  # noqa: E402
import holdout2  # noqa: E402
import holdout3  # noqa: E402
import score  # noqa: E402

SETS = {"1차": holdout1, "2차": holdout2, "3차": holdout3}
WAIT = re.compile("일부러|의도|롱 ?폴링|알림 대기|기다리기로")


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
            cap.write(files[i])
        else:
            files[i] = out / f"{i}.har"
            files[i].write_text(json.dumps(mod.HAR[i]))
    return files


def grade(t: dict, d: dict) -> dict:
    """score.grade 에 HAR 서버 IP 와 '기다린 통신일 수 있음' 기준을 더한다."""
    d, t = copy.deepcopy(d), copy.deepcopy(t)
    f = (d.get("findings") or [{}])[0]
    ep = f.get("endpoints") or {}
    if isinstance(ep.get("dst"), str):
        ep["dst"] = ep["dst"].strip("[]")
    if "dst_any" in t and d["status"] == "problem":
        if ep.get("dst") not in t["dst_any"]:
            return dict(grade=score.WRONG, reason=f"IP 를 모르는데 대상이 {ep.get('dst')}")
        if t["must_name"] not in f.get("title", ""):
            return dict(grade=score.WRONG, reason="제목에 서버 이름이 없음")
        t["expect"]["dst"] = ep.get("dst")
    if t.get("must_not") and t["must_not"] in json.dumps(d, ensure_ascii=False):
        return dict(grade=score.WRONG, reason="잘못된 IP 값이 응답에 그대로 나옴")
    g = score.grade(t, d)
    said = json.dumps([f.get("why"), f.get("cannot_tell")], ensure_ascii=False)
    if t.get("must_say_wait") and g["grade"] == score.RIGHT and d["status"] == "problem" and not WAIT.search(said):
        return dict(grade=score.WRONG, reason="일부러 기다린 통신일 수 있다고 적지 않음")
    return g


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
        total = Counter()
        with tempfile.TemporaryDirectory() as tmp:
            for i, f in write(mod, Path(tmp), a.only).items():
                t = mod.TRUTH[i]
                client.load(f)
                client.analyze()
                d = client.get(a.path)
                g = grade(t, d)
                if t["scored"]:
                    total[g["grade"]] += 1
                print(f"{'(제외) ' if not t['scored'] else ''}{g['grade']:6} {i:24} {d['status']:17} {g['reason']}")
                if a.show:
                    print(json.dumps(d, ensure_ascii=False, indent=2))
        print(f"{name}: " + ", ".join(f"{k} {total[k]}" for k in (score.RIGHT, score.WRONG, score.NONE)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
