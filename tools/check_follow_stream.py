"""Follow Stream 화면 회귀 검사 (세션 상세 패널 / FlowViewer.tsx).

배경: v5.5.3 에서 Follow Stream 탭 마크업(follow-*)만 들어가고 CSS 가 빠져,
v7.13.4 까지 Follow Stream 이 스타일 없이(보낸/받은 색 구분·버튼 모양 없음) 렌더링됐다.
프런트엔드에는 JS 테스트 러너가 없어 두 단계로 다시 잡는다.

  1) 정적 검사(서버 불필요): FlowViewer.tsx 의 정적 className 이 모두 CSS 에 정의됐는지,
     Follow Stream 핵심 규칙(방향 색·활성 버튼·HEX 줄바꿈 금지·스크롤)이 있는지.
  2) --url 을 주면 라이브 화면 검사(Playwright): 데모 캡처 업로드 → 세션 열기 →
     Follow Stream 탭의 계산된 스타일(방향별 테두리 색, 모노 글꼴, ASCII/HEX 전환)을 확인.

사용:
  python tools/check_follow_stream.py
  python tools/build_landing_pcap.py
  python tools/check_follow_stream.py --url http://127.0.0.1:8775/
종료 코드 0 = 통과, 1 = 실패.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "frontend" / "src"

# 스타일 없이 의미 표시(hook)로만 쓰는 클래스. 늘릴 때는 이유를 적는다.
ALLOW_UNSTYLED = {
    "pkt-dir",  # 셀 안의 dir-fwd/dir-rev span 이 색을 담당
}
_TOKEN = re.compile(r"[A-Za-z][\w-]*")


def static_classes(tsx: str) -> set[str]:
    """className 의 정적 토큰만 추출. `${...}` 보간과 그 앞 접두사(`exp-${x}`)는 제외."""
    out: set[str] = set()
    for m in re.finditer(r'className="([^"]*)"', tsx):
        out.update(t for t in m.group(1).split() if _TOKEN.fullmatch(t))
    for m in re.finditer(r"className=\{`([^`]*)`", tsx):
        body = re.sub(r"[\w-]*\$\{[^}]*\}", " ", m.group(1))
        out.update(t for t in body.split() if _TOKEN.fullmatch(t))
    # className={cond ? 'a b' : 'c'} 처럼 식의 결과 분기 문자열 리터럴만 (비교값 `=== 'x'` 은 제외).
    # 중첩 중괄호 없는 한 줄 식만 다룬다.
    for m in re.finditer(r"className=\{([^`{}\n]*)\}", tsx):
        for lit in re.findall(r"(?:^|\?|:|&&|\|\|)\s*(?:'([^']*)'|\"([^\"]*)\")", m.group(1)):
            out.update(t for t in "".join(lit).split() if _TOKEN.fullmatch(t))
    return out


def css_text() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(SRC.rglob("*.css")))


def defined(cls: str, css: str) -> bool:
    return re.search(r"\." + re.escape(cls) + r"(?![\w-])", css) is not None


def check_static() -> list[str]:
    errs: list[str] = []
    tsx = (SRC / "panels" / "FlowViewer.tsx").read_text(encoding="utf-8")
    css = css_text()
    missing = sorted(c for c in static_classes(tsx) - ALLOW_UNSTYLED if not defined(c, css))
    if missing:
        errs.append(f"FlowViewer.tsx: CSS 정의 없는 클래스 {missing}")
    for sel in (".follow-segment.follow-fwd", ".follow-segment.follow-rev",
                ".follow-enc-btn.active", ".follow-seg-text.hex-mode", ".follow-stream-body"):
        if sel not in css:
            errs.append(f"규칙 없음: {sel}")
    rule = re.search(r"\.follow-seg-text\.hex-mode\s*\{([^}]*)\}", css)
    if not rule or "white-space: pre;" not in rule.group(1):
        errs.append("HEX 모드가 줄바꿈 금지(white-space: pre)가 아님 — 덤프 열이 깨진다")
    rule = re.search(r"\.follow-stream-body\s*\{([^}]*)\}", css)
    if not rule or "overflow-y: auto" not in rule.group(1):
        errs.append("follow-stream-body 에 세로 스크롤 없음 — 긴 스트림이 패널 밖으로 넘친다")
    rule = re.search(r"\.follow-segment\s*\{([^}]*)\}", css)
    if not rule or "flex-shrink: 0" not in rule.group(1):
        errs.append("follow-segment 에 flex-shrink: 0 없음 — 스크롤 컨테이너 안에서 높이 0 으로 접힌다")
    if "follow-${seg.direction}" not in tsx:
        errs.append("마크업의 방향 클래스(follow-${seg.direction})가 바뀜 — CSS 셀렉터 재확인 필요")
    return errs


def check_live(url: str, pcap: Path, session: str, shot: Path | None) -> list[str]:
    from playwright.sync_api import sync_playwright

    errs: list[str] = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page(viewport={"width": 1600, "height": 1000})
        pg.goto(url)
        pg.set_input_files("input[type=file]", str(pcap))
        # 세션 목록에서 데이터가 있는 첫 세션을 연다 (Sessions 탭 → 행 클릭)
        # Overview 의 Top Problem Sessions 첫 행 → 세션 상세 패널
        pg.wait_for_selector("text=TOP PROBLEM SESSIONS", timeout=60_000)
        pg.locator("text=" + session).first.click(timeout=30_000)
        pg.locator(".flow-tab", has_text="Follow Stream").click()
        pg.wait_for_selector(".follow-segment, .flow-no-packets", timeout=15_000)
        if pg.locator(".follow-segment").count() == 0:
            errs.append("첫 세션에 페이로드가 없어 Follow Stream 화면을 검사하지 못함")
        else:
            st = pg.evaluate("""() => {
              const cs = el => el ? getComputedStyle(el) : null;
              const f = document.querySelector('.follow-segment.follow-fwd');
              const r = document.querySelector('.follow-segment.follow-rev');
              const t = document.querySelector('.follow-seg-text');
              const a = document.querySelector('.follow-enc-btn.active');
              return {
                fwd: f && cs(f).borderLeftColor, rev: r && cs(r).borderLeftColor,
                font: t && cs(t).fontFamily, ws: t && cs(t).whiteSpace,
                btnBg: a && cs(a).backgroundColor,
                minH: Math.min(...[...document.querySelectorAll('.follow-segment')].map(e => e.getBoundingClientRect().height)),
              };
            }""")
            # 데모 세션은 양방향 페이로드가 있다 — 한쪽이 없으면 방향 클래스/데이터가 깨진 것
            if not st["fwd"] or not st["rev"]:
                errs.append(f"보낸(fwd)/받은(rev) 세그먼트 중 하나가 없음: fwd={st['fwd']} rev={st['rev']}")
            elif st["fwd"] == st["rev"]:
                errs.append(f"보낸/받은 색 구분 없음: {st}")
            elif st["fwd"] in ("rgba(0, 0, 0, 0)", "transparent") or st["rev"] in ("rgba(0, 0, 0, 0)", "transparent"):
                errs.append(f"방향 테두리 색이 투명함: {st}")
            if not st["font"] or "mono" not in st["font"].lower() and "consolas" not in st["font"].lower():
                errs.append(f"본문이 고정폭 글꼴이 아님: {st['font']}")
            if st["ws"] not in ("pre-wrap", "pre"):
                errs.append(f"줄바꿈 보존 안 됨: white-space={st['ws']}")
            if st["minH"] < 20:
                errs.append(f"세그먼트가 접혀 보이지 않음: 최소 높이 {st['minH']}px")
            if st["btnBg"] in (None, "rgba(0, 0, 0, 0)", "transparent"):
                errs.append("활성 인코딩 버튼이 구분되지 않음")
            pg.locator(".follow-enc-btn", has_text="HEX").click()
            pg.wait_for_selector(".follow-seg-text.hex-mode", timeout=10_000)
            ws = pg.evaluate("getComputedStyle(document.querySelector('.follow-seg-text.hex-mode')).whiteSpace")
            if ws != "pre":
                errs.append(f"HEX 모드 white-space={ws} (pre 여야 함)")
            # 빠른 전환 경쟁: HEX→ASCII→HEX 연타 후 화면 모드와 활성 버튼이 일치해야 한다
            for enc in ("ASCII", "HEX", "ASCII"):
                pg.locator(".follow-enc-btn", has_text=enc).click()
            pg.wait_for_selector(".follow-seg-text", timeout=10_000)
            pg.wait_for_timeout(1500)
            if pg.locator(".follow-seg-text.hex-mode").count() > 0:
                errs.append("ASCII 를 마지막으로 눌렀는데 HEX 화면이 남음(늦은 응답 경쟁)")
            if shot:
                pg.screenshot(path=str(shot))
            # 라이트 테마: 방향 색이 다크용 밝은 색(#60a5fa/#c084fc)이 아니라 진한 전용 색이어야 한다
            pg.evaluate("document.documentElement.setAttribute('data-theme','light')")
            pg.wait_for_timeout(300)
            lt = pg.evaluate("""() => {
              const f = document.querySelector('.follow-segment.follow-fwd');
              const r = document.querySelector('.follow-segment.follow-rev');
              return {fwd: f && getComputedStyle(f).borderLeftColor, rev: r && getComputedStyle(r).borderLeftColor,
                      leg: getComputedStyle(document.querySelector('.follow-fwd-legend')).color};
            }""")
            dark = {"rgb(96, 165, 250)", "rgb(192, 132, 252)"}
            if lt["fwd"] in dark or lt["rev"] in dark or lt["leg"] in dark:
                errs.append(f"라이트 테마에서 다크용 밝은 방향 색이 그대로 쓰임: {lt}")
        b.close()
    return errs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", help="WireBoard 화면 주소(주면 라이브 검사도 수행)")
    ap.add_argument("--pcap", type=Path, default=ROOT / "tools" / "wireboard_landing.pcap")
    ap.add_argument("--session", default="192.0.2.15:51544", help="열 세션의 출발지 ip:port (Overview 표 기준)")
    ap.add_argument("--shot", type=Path, help="라이브 검사 화면 저장 경로(선택)")
    a = ap.parse_args()
    errs = check_static()
    print("static:", "OK" if not errs else "FAIL")
    if a.url and not errs:
        live = check_live(a.url, a.pcap, a.session, a.shot)
        print("live:", "OK" if not live else "FAIL")
        errs += live
    for e in errs:
        print(" -", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
