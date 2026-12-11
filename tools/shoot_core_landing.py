# -*- coding: utf-8 -*-
"""랜딩 '핵심 기능' 클릭 흐름 캡처 (2026-12-12).

입력: tools/wireboard_landing.pcap (build_landing_pcap.py), tools/wireboard_demo.har (build_demo_har.py)
      — 전부 합성 데이터(RFC 5737 IP, RFC 2606 도메인).
대상: 수정된 소스로 빌드한 화면을 띄운 서버 (기본 http://127.0.0.1:8775/).
산출: OUT 폴더에 wb_k01..k06 PNG(1600x1000 @2x) + wb_k_clicks.json.

장면 순서(클릭 하나로 다음 장면이 열리도록 기본안에서 재배치):
  k01 개요 → (문제 세션 행) → k02 세션 상세(Connection Analysis) → (Follow Stream 탭)
  → k03 Follow Stream → (Investigate 탭) → k04 탐지(YARA, MITRE) → (New File) → k05 HAR 느린 요청 상세
  k06 PDF 리포트 1쪽은 클릭 흐름 밖 부록(k01~k04 헤더의 ↓ PDF 버튼으로 받는 파일).

사용: python tools/shoot_core_landing.py [BASE_URL]
"""
import json
import sys
import time
from pathlib import Path

import fitz  # PyMuPDF
from playwright.sync_api import sync_playwright

TOOLS = Path(__file__).resolve().parent
OUT = Path(r"C:\AI_WORKPLACE\shared\handoff\tool_posts\WireBoard\landing_20261212_core")
PCAP = TOOLS / "wireboard_landing.pcap"
HAR = TOOLS / "wireboard_demo.har"
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8775/"
SESSION = "192.0.2.15:51544"


def center(loc):
    b = loc.bounding_box()
    return {"x": round(b["x"] + b["width"] / 2), "y": round(b["y"] + b["height"] / 2)}


def shot(pg, name):
    pg.mouse.move(0, 999)  # 호버 효과가 캡처에 남지 않게
    time.sleep(0.6)
    pg.screenshot(path=str(OUT / name))
    print("shot", name)


def render_report(pdf: Path, png: Path):
    """PDF 1쪽을 1600x1000(@2x) 다크 캔버스 가운데에 놓는다."""
    doc = fitz.open(pdf)
    page = doc[0]
    W, H = 3200, 2000
    margin = 80
    zoom = (H - 2 * margin) / page.rect.height
    pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom))
    canvas = fitz.Pixmap(fitz.csRGB, fitz.IRect(0, 0, W, H), False)
    canvas.set_rect(canvas.irect, (11, 17, 32))  # 앱 배경색(#0b1120)과 맞춤
    x0 = (W - pix.width) // 2
    pix.set_origin(x0, margin)
    canvas.copy(pix, pix.irect)
    canvas.save(str(png))
    print("shot", png.name, f"(pdf pages={doc.page_count})")


def run():
    OUT.mkdir(parents=True, exist_ok=True)
    scenes = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": 1600, "height": 1000}, device_scale_factor=2,
                            accept_downloads=True)
        pg = ctx.new_page()
        pg.goto(BASE, wait_until="networkidle", timeout=30000)
        pg.set_input_files("input[type=file]", str(PCAP))
        pg.wait_for_selector("text=TOP PROBLEM SESSIONS", timeout=90000)
        time.sleep(2)

        # Investigate 의 하위 탭은 앱이 기억한다 → 미리 YARA 를 한 번 열어 둔 상태에서 개요로 돌아온다
        pg.locator("button", has_text="Investigate").first.click(); time.sleep(1)
        pg.locator("button", has_text="YARA").first.click()
        pg.wait_for_selector("text=YARA SIGNATURE DETECTION", timeout=30000); time.sleep(1.5)
        pg.locator("button", has_text="Overview").first.click()
        pg.wait_for_selector("text=TOP PROBLEM SESSIONS", timeout=30000); time.sleep(2)

        # PDF 리포트(부록) — 같은 pcap 기준
        with pg.expect_download(timeout=90000) as d:
            pdf_btn = pg.locator("button", has_text="PDF").first
            pdf_xy = center(pdf_btn)
            pdf_btn.click()
        pdf_path = TOOLS / "_k_explore" / "core_report.pdf"
        d.value.save_as(str(pdf_path))
        time.sleep(1)

        # k01 개요
        shot(pg, "wb_k01_overview.png")
        row = pg.locator("text=" + SESSION).first
        scenes.append({"file": "wb_k01_overview.png", "click": {
            **center(row), "target": f"Top Problem Sessions row {SESSION} → 203.0.113.80:80"}})
        row.click()
        pg.wait_for_selector(".flow-panel", timeout=20000); time.sleep(1)

        # k02 세션 상세 — Connection Analysis 탭
        pg.locator(".flow-tab", has_text="Connection Analysis").first.click(); time.sleep(2)
        shot(pg, "wb_k02_session.png")
        fs = pg.locator(".flow-tab", has_text="Follow Stream").first
        scenes.append({"file": "wb_k02_session.png", "click": {**center(fs), "target": "Follow Stream tab"}})
        fs.click()
        pg.wait_for_selector(".follow-segment", timeout=15000); time.sleep(1.5)

        # k03 Follow Stream (ASCII 기본)
        shot(pg, "wb_k03_follow_stream.png")
        inv = pg.locator("button", has_text="Investigate").first
        inv_xy = center(inv)
        scenes.append({"file": "wb_k03_follow_stream.png", "click": {
            **inv_xy, "target": "Investigate tab (dimmed, behind the panel)",
            "note": "In the live app the first click on the dimmed area closes the panel; a second click on the same spot opens Investigate, which reopens the last sub-tab (YARA)."}})
        pg.locator(".flow-close-btn").first.click(); time.sleep(1)
        inv.click()
        pg.wait_for_selector("text=YARA SIGNATURE DETECTION", timeout=30000); time.sleep(2)

        # k04 탐지 (YARA, MITRE ATT&CK)
        shot(pg, "wb_k04_detection.png")
        nf = pg.locator("button", has_text="New File").first
        scenes.append({"file": "wb_k04_detection.png", "click": {
            **center(nf), "target": "New File button",
            "note": "Then the demo HAR file is chosen and the slow request row (POST api.example.com/v1/search) is clicked."}})
        nf.click(); time.sleep(2)
        pg.set_input_files("input[type=file]", str(HAR))
        pg.wait_for_selector(".har-row", timeout=60000); time.sleep(2.5)
        slow = pg.locator(".har-row", has_text="/v1/search").first
        slow_xy = center(slow)
        slow.click()
        pg.wait_for_selector(".flow-panel", timeout=15000); time.sleep(2)

        # k05 HAR 느린 요청 상세
        shot(pg, "wb_k05_har.png")
        scenes.append({"file": "wb_k05_har.png", "click": None,
                       "note": f"Reached from the HAR Waterfall by clicking the slow request row at ({slow_xy['x']}, {slow_xy['y']})."})
        ctx.close(); b.close()

    render_report(pdf_path, OUT / "wb_k06_report.png")
    scenes.append({"file": "wb_k06_report.png", "click": None, "appendix": True,
                   "note": f"Outside the click chain: page 1 of the PDF exported with the '↓ PDF' header button at ({pdf_xy['x']}, {pdf_xy['y']}) on k01–k04."})
    out = {"viewport": {"width": 1600, "height": 1000}, "deviceScaleFactor": 2,
           "note": "CSS px in the 1600x1000 viewport (PNG is 3200x2000). click = where to click on this scene to open the next one; null = end.",
           "scenes": scenes}
    (OUT / "wb_k_clicks.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    run()
    print("done")
