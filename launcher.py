"""WireBoard v7.13.5 — PyInstaller entry point."""
import asyncio
import logging
import os
import socket
import sys
import threading
import time
import traceback
import webbrowser
from pathlib import Path

_VERSION = "7.13.5"
_DEFAULT_PORT = 8764

_BANNER = """
╔══════════════════════════════════════════════════════╗
║     WireBoard v{ver} — PCAP Analysis Tool            ║
╠══════════════════════════════════════════════════════╣
║  로컬 전용 서버 (외부 네트워크 미노출)                        ║
║  종료: Ctrl+C                                        ║
╚══════════════════════════════════════════════════════╝
""".format(ver=_VERSION)


def _force_utf8_stdio() -> None:
    # cp949 등 비 UTF-8 콘솔에서 배너·한글 출력 시 UnicodeEncodeError 방지
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _pause(msg: str = "\n[Enter] 키를 눌러 창을 닫으세요..."):
    try:
        input(msg)
    except Exception:
        pass


def find_free_port(start: int = _DEFAULT_PORT) -> int:
    port = start
    while port < 65535:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
        port += 1
    raise RuntimeError("사용 가능한 포트를 찾을 수 없습니다")


def _wait_and_open_browser(port: int, timeout: float = 30.0) -> None:
    """서버가 실제로 응답할 때까지 폴링 후 브라우저 오픈."""
    url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.2)
    else:
        # 타임아웃 — 그냥 열어보기
        pass
    webbrowser.open(url)
    print(f"  >> 브라우저 오픈: {url}")


def main():
    _force_utf8_stdio()
    # PyInstaller onefile: 임시 디렉토리에 압축 해제된 파일들
    if getattr(sys, "frozen", False):
        base = Path(sys._MEIPASS)  # type: ignore[attr-defined]
    else:
        base = Path(__file__).parent

    backend_path = str(base / "backend")
    sys.path.insert(0, backend_path)

    # ── 헤드리스 CLI 모드 (서버/브라우저 없이 분석) ──
    # WireBoard.exe analyze <capture> [--json ...] [--pdf ...] [--target IP]
    argv = sys.argv[1:]
    if argv and argv[0] in ("analyze", "--version", "-V", "--help", "-h", "help"):
        try:
            from cli import run_cli
        except Exception as e:
            print(f"[오류] CLI 모듈 로드 실패: {e}")
            sys.exit(1)
        sys.exit(run_cli(argv))

    # uvicorn 임포트 실패 시 원인 표시
    try:
        import uvicorn
    except ImportError as e:
        print(f"\n[오류] uvicorn 임포트 실패: {e}")
        print(f"  backend 경로: {backend_path}")
        print(f"  경로 존재 여부: {os.path.isdir(backend_path)}")
        _pause()
        sys.exit(1)

    # 포트 확보
    try:
        port = find_free_port(_DEFAULT_PORT)
    except RuntimeError as e:
        print(f"\n[오류] 포트 할당 실패: {e}")
        _pause()
        sys.exit(1)

    # 브라우저 HTTP/2 preconnect 프로브 경고 억제 (기능 영향 없는 노이즈)
    class _SuppressInvalidHTTP(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            return "Invalid HTTP request received" not in record.getMessage()

    logging.getLogger("uvicorn.error").addFilter(_SuppressInvalidHTTP())

    # Windows 기본 ProactorEventLoop는 브라우저/프로브가 연결을 RST로 끊을 때
    # accept 루프가 WinError 64로 죽어 리스너가 사라지는 버그가 있다.
    # SelectorEventLoop로 전환해 회피 (단일 사용자 로컬 서버라 제약 없음).
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    print(_BANNER)
    print(f"  >> 접속 주소 : http://127.0.0.1:{port}")
    print(f"  >> 서버 시작 중... (Ctrl+C 로 종료)\n")

    # 서버 준비 완료 후 브라우저 자동 실행 (백그라운드 스레드)
    t = threading.Thread(
        target=_wait_and_open_browser,
        args=(port,),
        daemon=True,
    )
    t.start()

    try:
        uvicorn.run("main:app", host="127.0.0.1", port=port, reload=False,
                    access_log=False)      # 주소 줄의 ? 뒤까지 남기지 않는다. 앱의 자체 기록은 그대로다
    except KeyboardInterrupt:
        print("\nWireBoard 정상 종료.")
    except Exception:
        print(f"\n[서버 오류]\n{traceback.format_exc()}")
        _pause()
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print(f"\n[치명적 오류]\n{traceback.format_exc()}")
        _pause()
        sys.exit(1)
