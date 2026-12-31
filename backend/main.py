"""PacketLens v5.0 — FastAPI 진입점."""
import json
import logging
import os
import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger(__name__)
_access_logger = logging.getLogger("packetlens.access")

from utils.log_filter import SensitiveDataFilter
_sensitive_filter = SensitiveDataFilter()
_access_logger.addFilter(_sensitive_filter)
logging.getLogger("routers.upload").addFilter(_sensitive_filter)
logging.getLogger("routers.analyze").addFilter(_sensitive_filter)
logging.getLogger("routers.filter").addFilter(_sensitive_filter)
logging.getLogger("services.narrative.llm_draft").addFilter(_sensitive_filter)

from routers.upload import router as upload_router
from routers.analyze import router as analyze_router
from routers.panels import router as panels_router
from routers.annotations import router as annotations_router
from routers.export import router as export_router
from routers.filter import router as filter_router
from routers.compare import router as compare_router
from routers.drilldown import router as drilldown_router
from routers.summary import router as summary_router
from routers.diagnosis import router as diagnosis_router
from routers.flow import router as flow_router
from routers.packets import router as packets_router
from routers.geoip import router as geoip_router
from routers.yara_scan import router as yara_router
from routers.network_health import router as health_router
from routers.stream import router as stream_router
from routers.har import router as har_router
from routers.capture import router as capture_router
from routers.license import router as license_router
from store.session_store import SessionStore
from services.analytics.geoip_analyzer import GeoIpAnalyzer
from services.attack_detector.yara_detector import YaraDetector


_SENSITIVE_PREFIXES = (
    "/api/stream/", "/api/export/", "/api/packets/", "/api/analyze/",
    "/api/annotations/", "/api/flow/", "/api/drilldown/", "/api/summary/",
    "/api/panels/", "/api/diagnosis/",
)

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": "default-src 'none'",
}

_SPA_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:;"
)


# DNS 리바인딩 방어용 Host 허용목록.
# 127.0.0.1 바인드는 네트워크 도달성만 제한할 뿐, 공격자가 자신의 도메인을
# 127.0.0.1로 재해석시키는 DNS 리바인딩은 막지 못한다. 리바인딩된 요청에는
# 공격자 도메인이 Host 헤더로 남으므로, 루프백 이름이 아닌 Host를 거부한다.
# "testserver"는 Starlette TestClient의 기본 Host이며 등록 가능한 공개 도메인이
# 아니어서 리바인딩 대상이 될 수 없으므로 함께 허용한다.
_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]", "testserver"})


def _host_name(value: str) -> str:
    """Host/Origin 값에서 포트를 떼고 호스트명만 돌려준다 (IPv6 대괄호는 유지)."""
    value = value.strip().lower()
    if value.startswith("["):            # [::1]:8764
        end = value.find("]")
        return value[: end + 1] if end != -1 else value
    return value.rsplit(":", 1)[0] if ":" in value else value


class HostValidationMiddleware(BaseHTTPMiddleware):
    """Host/Origin 검증 — DNS 리바인딩과 교차 출처 호출을 차단한다.

    Host 검사는 리바인딩(공격자 도메인이 127.0.0.1로 해석된 상태)을 막고,
    Origin 검사는 리바인딩 이전의 평범한 교차 출처 요청을 막는다. Origin이
    없는 요청(동일 출처 GET, 로컬 CLI)은 Host 검사만 거친다. Origin: null
    (샌드박스 iframe)은 "://"가 없어 거부된다.
    """

    async def dispatch(self, request: Request, call_next):
        host = request.headers.get("host", "")
        if host and _host_name(host) not in _ALLOWED_HOSTS:
            return JSONResponse(
                status_code=400,
                content={"detail": {"code": "invalid_host", "msg": "Host header not allowed"}},
            )

        origin = request.headers.get("origin", "")
        if origin:
            _, sep, rest = origin.partition("://")
            if not sep or _host_name(rest) not in _ALLOWED_HOSTS:
                return JSONResponse(
                    status_code=403,
                    content={"detail": {"code": "cross_origin_denied", "msg": "Cross-origin request denied"}},
                )

        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """모든 응답에 보안 헤더 추가; 민감 API는 no-store Cache-Control 적용.

    API 경로: default-src 'none' (strict)
    SPA/정적 경로: self-only CSP (스크립트·스타일 로딩 허용)
    """

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for key, val in _SECURITY_HEADERS.items():
            response.headers.setdefault(key, val)
        path = request.url.path
        if any(path.startswith(p) for p in _SENSITIVE_PREFIXES):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        # SPA 정적 응답은 self 리소스 로딩이 가능한 완화된 CSP 적용
        if not path.startswith("/api/"):
            response.headers["Content-Security-Policy"] = _SPA_CSP
        return response


class StructuredLoggingMiddleware(BaseHTTPMiddleware):
    """Per-request structured JSON logs: request / response / error events.

    각 이벤트를 print()로 stdout에 출력합니다. 이를 통해 테스트에서
    contextlib.redirect_stdout 으로 캡처할 수 있습니다.
    """

    async def dispatch(self, request: Request, call_next):
        request_id = str(uuid.uuid4())
        started_at = datetime.now(timezone.utc).isoformat()
        t0 = time.monotonic()

        req_event = json.dumps({
            "event": "request",
            "requestId": request_id,
            "ts": started_at,
            "method": request.method,
            "path": request.url.path,
        })
        print(req_event, flush=True)
        _access_logger.info(req_event)

        try:
            response = await call_next(request)
            duration_ms = round((time.monotonic() - t0) * 1000, 2)
            resp_event = json.dumps({
                "event": "response",
                "requestId": request_id,
                "ts": datetime.now(timezone.utc).isoformat(),
                "status": response.status_code,
                "durationMs": duration_ms,
            })
            print(resp_event, flush=True)
            _access_logger.info(resp_event)
            return response
        except Exception as exc:
            duration_ms = round((time.monotonic() - t0) * 1000, 2)
            err_event = json.dumps({
                "event": "error",
                "requestId": request_id,
                "ts": datetime.now(timezone.utc).isoformat(),
                "error": str(exc),
                "durationMs": duration_ms,
            })
            print(err_event, flush=True)
            _access_logger.error(err_event)
            raise


from utils.constants import APP_VERSION

app = FastAPI(title="WireBoard", version=APP_VERSION)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(HostValidationMiddleware)
app.add_middleware(StructuredLoggingMiddleware)

_annotations_lock = threading.Lock()
_annotations_store: defaultdict = defaultdict(list)


def _on_evict(key: str) -> None:
    with _annotations_lock:
        _annotations_store.pop(key, None)


app.state.annotations_store = _annotations_store
app.state.annotations_lock = _annotations_lock
app.state.session_store = SessionStore(
    ttl_seconds=900.0,  # 15분 — integration.md §4 TTL_SECONDS=900
    on_evict=_on_evict,
)
app.state.geoip_analyzer = GeoIpAnalyzer()
app.state.yara_detector = YaraDetector()
logger.info("WireBoard 서버 초기화 완료 (session TTL=900s)")

app.include_router(upload_router)
app.include_router(analyze_router)
app.include_router(panels_router)
app.include_router(annotations_router)
app.include_router(export_router)
app.include_router(filter_router)
app.include_router(compare_router)
app.include_router(drilldown_router)
app.include_router(summary_router)
app.include_router(diagnosis_router)
app.include_router(flow_router)
app.include_router(packets_router)
app.include_router(geoip_router)
app.include_router(yara_router)
app.include_router(health_router)
app.include_router(stream_router)
app.include_router(har_router)
app.include_router(capture_router)
app.include_router(license_router)


# ── Stateless liveness probe (2026-07-11) ──
# 외부 워치독이 캡처 업로드 없이 서버 생존을 확인할 수 있는 무상태 엔드포인트.
# 기존 /api/health/{upload_id}는 세션별 진단이라 liveness 용도로 부적합.
_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
# 기동 시 화면(index.html)이 있었는지 — 있었는데 사라졌으면 고장이다.
# (2026-10-30 실제 사고: PyInstaller 단일 EXE 의 %TEMP%\_MEI* 추출 폴더가 16일 뒤 정리돼
#  화면이 500 이었는데 /health 는 200 이라 워치독이 '정상'으로 판정했다)
_STATIC_INDEX = os.path.join(_STATIC_DIR, "index.html")
_STATIC_EXPECTED = os.path.isfile(_STATIC_INDEX)


@app.get("/health", include_in_schema=False)
async def _liveness(request: Request):
    # launcher 는 8764 가 차 있으면 다음 빈 포트를 쓴다 — 실제로 바인딩된 포트를 보고한다
    server = request.scope.get("server") or (None, 8764)
    if _STATIC_EXPECTED and not os.path.isfile(_STATIC_INDEX):
        # 503 + degraded → 워치독(200·"healthy" 요구)이 재시작한다
        return JSONResponse(status_code=503, content={
            "status": "degraded", "version": APP_VERSION, "port": server[1],
            "detail": "UI files missing (temporary extraction folder was cleaned) - restart required",
        })
    return {"status": "healthy", "version": APP_VERSION, "port": server[1]}
if os.path.isdir(_STATIC_DIR):
    _assets_dir = os.path.join(_STATIC_DIR, "assets")
    if os.path.isdir(_assets_dir):
        app.mount("/assets", StaticFiles(directory=_assets_dir), name="assets")

    @app.get("/favicon.svg", include_in_schema=False)
    async def _favicon():
        return FileResponse(os.path.join(_STATIC_DIR, "favicon.svg"))

    @app.get("/icons.svg", include_in_schema=False)
    async def _icons():
        return FileResponse(os.path.join(_STATIC_DIR, "icons.svg"))

    @app.get("/demo.pcap", include_in_schema=False)
    async def _demo_pcap():
        # 온보딩용 데모 캡처 (번들). SPA fallback보다 먼저 매칭되도록 명시 라우트.
        path = os.path.join(_STATIC_DIR, "demo.pcap")
        if not os.path.isfile(path):
            raise HTTPException(status_code=404, detail="demo not available")
        return FileResponse(path, media_type="application/vnd.tcpdump.pcap")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def _spa_fallback(full_path: str):
        # ADR-EXE-002: React Router SPA fallback — 알 수 없는 경로는 index.html 반환
        # 단, /api/* 미등록 경로는 HTML 대신 404 JSON 반환
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail={"code": "not_found", "msg": f"/{full_path}"})
        index_path = os.path.join(_STATIC_DIR, "index.html")
        return FileResponse(index_path)

    logger.info("정적 파일 서빙 (SPA fallback): %s", _STATIC_DIR)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8764, reload=False, access_log=False)
