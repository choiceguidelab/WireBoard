# -*- coding: utf-8 -*-
"""첫 화면의 문구와 규칙. 화면 함수는 node 로 돌린다. node 가 없으면 그 시험만 건너뛴다."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import test_diagnosis_release as made
from test_diagnosis import C, D, S, Cap, dns, web
from test_diagnosis_reuse import BAD
from test_diagnosis_screen import ask  # noqa: F401

from services.diagnosis.wording import clean
from services.report import diagnosis_text as pdf

# 화면과 서버가 같은 규칙으로 거르는지 볼 글자들
ODD = ["보통 이름 #1.pcap", "a\nb\r\tc", "x\u202egnp.exe", "\u200b\u2066\ufeff", "\u3164\ufe0f\u2800", "\x00\x1b[31m\x7f\x85", "\u2028\u2029\u00a0\u3000", "\U000e0101\U0001d159",
       "가" * 119, "가" * 120, "가" * 121, "\n" * 90, "😀" * 130, "e\u0301\ue000"]
ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "frontend" / "tests" / "check.ts"


def _node() -> str | None:
    """타입을 지우고 바로 돌릴 수 있는 node (22.18 이상)."""
    path = shutil.which("node")
    if not path:
        return None
    major, minor, *_ = (int(x) for x in subprocess.run([path, "--version"], capture_output=True, text=True).stdout.strip().lstrip("v").split("."))
    return path if (major, minor) >= (22, 18) else None


def test_screen_reads_the_same_sentences():
    """문구를 고쳤으면 python frontend/scripts/export_messages.py 를 다시 돌린다."""
    sys.path.insert(0, str(ROOT / "frontend" / "scripts"))
    try:
        import export_messages
    finally:
        sys.path.pop(0)
    assert export_messages.TARGET.read_text(encoding="utf-8") == export_messages.catalog()


def test_captured_text_is_never_html():
    """캡처에서 온 글자를 HTML 로 넣는 길이 없다."""
    for path in (ROOT / "frontend" / "src" / "diagnosis").glob("*.ts*"):
        text = path.read_text(encoding="utf-8")
        assert not any(x in text for x in ("dangerouslySetInnerHTML", "innerHTML", "insertAdjacentHTML", "document.write", "eval(")), path.name


@pytest.mark.skipif(_node() is None, reason="node 22.18 이상이 필요하다")
def test_rules_on_real_answers(ask):  # noqa: F811
    """모든 종류의 결론에서 두 언어의 글자가 빠짐없이 만들어지고, 서버의 문장과 같다."""
    everything = Cap()
    for i, bad in enumerate(BAD.values()):
        bad(everything, i * 40, (1000, 5000), 20000 + i, 8000 + i)
    web(everything, 600)
    names = made.TestNames()
    html = Cap()
    html.udp(0, C, 30000, D, 53, dns(1, "<img src=x onerror=alert(1)>.example.com")); html.udp(.02, D, 53, C, 30000, dns(1, "<img src=x onerror=alert(1)>.example.com", 2))
    normal = Cap(); web(normal)
    caps = {
        "everything": everything, "servfail": names.cap([(2, 60), (3, 3), (None, 2)], True), "nxdomain": names.cap([(3, 30)], False),
        "udp": made.TestUdpNowAndThen().cap([i % 40 != 3 for i in range(80)], True), "waiting": made.TestStillWaiting().cap(b"/api?wait=25", 8),
        "unread": made.TestUnreadNames().cap(20), "unread_errors": made.TestUnreadNames().cap(20, 2), "html": html, "normal": normal,
        "short": made.TestShortCapture().cap(), "unread_alone": made.TestUnreadNames().cap(3, 2),
        "cut": names.cap([(2, 5)], True).bytes()[:-20], "nothing": everything.bytes()[:900],
    }
    answers = []
    for name, cap in caps.items():
        queries = [None, S, D, "x2-3.example.com", "nowhere.example.com", "192.0.2.99", "x;reboot", "198.51.100.0/24"]
        for q, d in zip(queries, ask(cap, *queries)):
            answers.append({"name": f"{name}?{q}", "har": False, "d": d})
    har = {"log": {"version": "1.2", "entries": [
        {"startedDateTime": f"2026-01-01T00:00:0{i}.000Z", "time": w, "request": {"method": "GET", "url": f"https://www.example.com/{i}", "headers": [], "httpVersion": "h2"},
         "response": {"status": st, "headers": [], "content": {"size": 10, "mimeType": "text/html"}, "bodySize": 10},
         "timings": {"wait": w, "connect": 10, "send": 0, "receive": 1}} for i, (st, w) in enumerate([(200, 20), (503, 30), (200, 5000), (0, 5)])]}}
    answers += [{"name": "har", "har": True, "d": d} for d in ask(json.dumps(har).encode(), None, name="a.har")]
    for a in answers:           # PDF 의 횟수와 어느 쪽도 화면과 같은 말이어야 한다
        a["pdf"] = [[pdf.scope(f, a["har"]), pdf.side(f)] for f in a["d"]["findings"]]
    kinds = {f["kind"] for a in answers for f in a["d"]["findings"]}
    assert len(kinds) >= 16 and {a["d"]["status"] for a in answers} == {"problem", "no_problem_found", "inconclusive"}, kinds
    got = subprocess.run([_node(), "--experimental-strip-types", "--no-warnings", str(CHECK), json.dumps([{"raw": x, "out": clean(x)} for x in ODD]), json.dumps(pdf.UI)], input=json.dumps(answers), capture_output=True, text=True, encoding="utf-8")
    assert got.returncode == 0, got.stderr
    assert json.loads(got.stdout) == []
