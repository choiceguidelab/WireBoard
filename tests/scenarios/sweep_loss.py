"""손실률과 전송 길이를 바꿔 가며 판정이 어디서 뒤집히는지 본다. 맞고 틀림을 정하지 않는다.

    python tests/scenarios/sweep_loss.py http://127.0.0.1:8765 [--rtt 0.030]
"""
import argparse
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_scenarios as b  # noqa: E402
import score  # noqa: E402

RATES = (0.5, 1, 1.5, 2, 2.5, 3, 4, 5, 8)
SIZES = (100, 300, 1000, 3000)
MARK = {"problem": "문제", "no_problem_found": "없음", "inconclusive": "불가"}


def capture(up: bool, n: int, rate: float, rtt: float) -> tuple[b.Cap, int]:
    cap = b.Cap()
    step = max(20, round(100 / rate))  # 한 묶음(20조각)에 하나까지
    lose = set(range(step // 2, n, step))
    if rate > 5:  # 묶음을 줄여 더 자주 잃게 한다
        lose = set(range(5, n, round(100 / rate)))
    burst = 20 if rate <= 5 else 10
    k, t = b._put(cap, rtt) if up else b._get(cap, n * b.MSS, rtt)
    if up:
        b._put_done(k, k.up(t, n, burst=burst, lose=lose))
    else:
        k.close(k.down(t, n, burst=burst, lose=lose) + 0.05)
    return cap, len(lose)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("--path", default="/api/diagnosis/{upload_id}")
    ap.add_argument("--rtt", type=float, default=0.030, help="왕복 시간(초)")
    a = ap.parse_args()
    client = score.Client(a.base_url)
    with tempfile.TemporaryDirectory() as tmp:
        for up in (True, False):
            print(f"\n| {'업로드' if up else '다운로드'} 조각 수 | " + " | ".join(f"{r}%" for r in RATES) + " |")
            print("| --- |" + " --- |" * len(RATES))
            for n in SIZES:
                cells = []
                for r in RATES:
                    cap, lost = capture(up, n, r, a.rtt)
                    f = Path(tmp) / "x.pcap"
                    cap.write(f)
                    client.load(f)
                    cells.append(f"{MARK[client.get(a.path)['status']]} ({lost})")
                print(f"| {n} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
