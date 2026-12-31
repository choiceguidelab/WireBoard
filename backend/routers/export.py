"""GET /api/export/{upload_id} + POST /api/export/{upload_id}/pdf + GET /api/export/{upload_id}/ioc — 데이터 내보내기."""
import asyncio
import csv
import io
import ipaddress
import logging
import re
from typing import List, Optional

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

logger = logging.getLogger(__name__)

from services.diagnosis.cache import diagnose_once
from services.export.state_exporter import StateExporter
from services.export_service import ExportService, ExportDependencyMissing
from services.report.pdf_exporter import PdfExporter
from services.narrative.capture_summary import summarize_capture
from services.narrative.llm_draft import LlmConfig, draft_for_capture


def report_measurements(capture):
    """연결 상태와 프로토콜의 집계. 실패하면 None. 순수 CPU, executor에서 실행."""
    try:
        from services.analytics import network_health, tcp_expert, dns_matcher
        pm = getattr(capture, "packet_map", {}) or {}
        health = network_health.analyze(capture.sessions, pm,
                                        getattr(capture, "icmp_events", []) or [])
        apps: dict[str, int] = {}
        for s in capture.sessions:
            ap = (s.meta or {}).get("app_proto")
            if ap:
                apps[ap] = apps.get(ap, 0) + 1
        return {
            "verdict": health.get("verdict"),
            "capture_quality": health.get("capture_quality"),
            "health_overall": health.get("overall_score"),
            "critical": health.get("critical"), "warning": health.get("warning"),
            "expert": tcp_expert.aggregate(pm),
            "dns": dns_matcher.match(capture.sessions, pm),
            "app_protocols": apps,
        }
    except Exception:
        return None


from models.attack import AttackDetectionResult
from models.session import SessionModel
from utils.constants import UUID_RE
from utils.capture_auth import check_capture_token

router = APIRouter()

_exporter = StateExporter()
_pdf_exporter = PdfExporter()
_export_svc = ExportService()

_FORMAT_CONTENT_TYPE = {
    "csv": "text/csv; charset=utf-8",
    "json": "application/json",
    "suricata": "text/plain; charset=utf-8",
    "snort": "text/plain; charset=utf-8",
    "excel": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pdf": "application/pdf",
}


_ALLOWED_FORMATS = set(_FORMAT_CONTENT_TYPE.keys())


class ExportRequest(BaseModel):
    upload_id: str
    target_ip: Optional[str] = None
    format: str  # required — 기본값 없음


@router.post("/api/export")
async def export_flexible(
    body: ExportRequest,
    request: Request,
    x_upload_token: str | None = Header(None, alias="X-Upload-Token"),
):
    if not UUID_RE.match(body.upload_id):
        raise HTTPException(status_code=400, detail={"code": "invalid_uuid", "msg": "upload_id must be a valid UUID"})

    # format 검증을 store 조회 전에 수행 (422 우선)
    fmt = body.format.lower()
    if fmt not in _ALLOWED_FORMATS:
        raise HTTPException(status_code=422, detail={"code": "invalid_format", "msg": f"Unsupported format: {body.format!r}"})

    # target_ip 검증
    if body.target_ip:
        try:
            ipaddress.ip_address(body.target_ip)
        except ValueError:
            raise HTTPException(status_code=400, detail={"code": "invalid_ip", "msg": f"Invalid target_ip: {body.target_ip!r}"})

    store = request.app.state.session_store
    try:
        capture = store.get(body.upload_id)
    except KeyError:
        raise HTTPException(status_code=404, detail={"code": "upload_not_found", "message": "Upload not found"})

    check_capture_token(capture, x_upload_token)

    sessions: List[SessionModel] = capture.sessions
    if body.target_ip:
        sessions = [s for s in sessions if s.src_ip == body.target_ip or s.dst_ip == body.target_ip]

    attacks: List[AttackDetectionResult] = []
    for a in capture.attacks:
        if isinstance(a, dict):
            try:
                attacks.append(AttackDetectionResult(**a))
            except Exception as exc:
                logger.warning("공격 결과 변환 실패 (silent drop): data=%r error=%s", a, exc)
        elif isinstance(a, AttackDetectionResult):
            attacks.append(a)

    try:
        data = _export_svc.export(sessions, attacks, fmt)
    except ExportDependencyMissing as exc:
        # 이 빌드에 없는 선택적 의존성 — 원인을 밝혀서 501 로 닫는다 (기존엔 500)
        raise HTTPException(status_code=501, detail={
            "code": "export_format_unavailable",
            "msg": str(exc),
        })
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    content_type = _FORMAT_CONTENT_TYPE.get(fmt, "application/octet-stream")
    safe_id = re.sub(r"[^a-f0-9]", "", body.upload_id.lower())[:8]
    ext = fmt if fmt not in ("suricata", "snort") else "rules"
    headers = {"Content-Disposition": f'attachment; filename="export_{safe_id}.{ext}"'}
    return Response(content=data, media_type=content_type, headers=headers)


def _validate_upload_id(upload_id: str) -> None:
    if not UUID_RE.match(upload_id):
        raise HTTPException(status_code=400, detail={"code": "invalid_uuid", "msg": "upload_id must be a valid UUID"})


@router.get("/api/export/{upload_id}")
async def export_json(
    upload_id: str,
    request: Request,
    x_upload_token: str | None = Header(None, alias="X-Upload-Token"),
):
    _validate_upload_id(upload_id)
    logger.info("JSON 내보내기 요청: upload_id=%s", upload_id)
    store = request.app.state.session_store
    try:
        capture = store.get(upload_id)
    except KeyError:
        logger.warning("upload_id 없음: %s", upload_id)
        raise HTTPException(status_code=404, detail={"code": "upload_not_found", "message": "Upload not found"})

    check_capture_token(capture, x_upload_token)
    annotations = list(request.app.state.annotations_store.get(upload_id, []))
    data = _exporter.export(capture.sessions, annotations=annotations)
    return JSONResponse(data)


def _pdf_file(analysis_result: dict) -> tuple[bytes, bool]:
    path, truncated = _pdf_exporter.generate(analysis_result)
    try:
        return path.read_bytes(), truncated
    finally:
        path.unlink(missing_ok=True)


@router.post("/api/export/{upload_id}/pdf")
async def export_pdf(
    upload_id: str,
    request: Request,
    x_upload_token: str | None = Header(None, alias="X-Upload-Token"),
):
    _validate_upload_id(upload_id)
    logger.info("PDF 내보내기 요청: upload_id=%s", upload_id)
    store = request.app.state.session_store
    try:
        capture = store.get(upload_id)
    except KeyError:
        logger.warning("upload_id 없음: %s", upload_id)
        raise HTTPException(status_code=404, detail={"code": "upload_not_found", "message": "Upload not found"})

    check_capture_token(capture, x_upload_token)

    annotations = list(request.app.state.annotations_store.get(upload_id, []))

    # 화면이 쓰는 것과 같은, 캡처에 보관된 판정을 쓴다. 실패하면 보고서에 진단하지 못했다고 적는다
    diagnosis = None
    await request.body()
    try:
        diagnosis = await diagnose_once(capture, None, request.is_disconnected)
        if diagnosis is None:               # 기다리는 사이 요청한 쪽이 떠났다
            return Response(status_code=499)
    except Exception:
        logger.exception("PDF 의 진단 실패 (리포트는 계속): upload_id=%s", upload_id)
    diagnostics = await asyncio.get_running_loop().run_in_executor(None, report_measurements, capture)

    # 로컬 LLM 문단 초안 (선택 기능). 꺼져 있거나 모델이 없으면 None → PDF 는 기존과 동일.
    ai_draft = None
    llm_cfg = LlmConfig.from_env()
    if llm_cfg.enabled:
        try:
            ai_draft = await asyncio.get_running_loop().run_in_executor(
                None, lambda: draft_for_capture(capture, summarize_capture(capture), llm_cfg))
        except Exception as exc:  # 초안은 best-effort — 리포트 자체를 깨지 않는다
            logger.warning("AI 초안 생성 실패 (리포트는 계속): %s", exc)

    analysis_result = {
        "target_ip": capture.target_ip or "unknown",
        "sessions": capture.sessions,
        "attacks": list(capture.attacks),
        "annotations": annotations,
        "source_type": capture.source_type,
        "diagnosis": diagnosis,
        "diagnostics": diagnostics,
        "ai_draft": ai_draft,
        "summary": {
            "total_sessions": len(capture.sessions),
            "total_bytes": sum(s.bytes_sent + s.bytes_recv for s in capture.sessions),
        },
    }

    try:                        # 큰 보고서를 만드는 동안 다른 요청이 멈추지 않게 한다
        pdf_bytes, pdf_truncated = await asyncio.get_running_loop().run_in_executor(None, _pdf_file, analysis_result)
    except OSError as exc:
        logger.error("PDF 읽기 실패: %s", exc)
        raise HTTPException(status_code=500, detail="Failed to read PDF file")

    safe_suffix = re.sub(r"[^a-f0-9]", "", upload_id.lower())[:8]
    headers = {"Content-Disposition": f'attachment; filename="report_{safe_suffix}.pdf"'}
    if pdf_truncated:
        headers["X-Truncated"] = "true"
    return Response(content=pdf_bytes, media_type="application/pdf", headers=headers)


_DOMAIN_SOURCES = (("sni", "TLS SNI"), ("dns_query", "DNS query"), ("host", "HTTP Host"))


def _sanitize_csv_cell(value: str) -> str:
    """스프레드시트 수식 인젝션 방지: 수식 시작 문자로 시작하는 값 앞에 탭 접두사 추가."""
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r", "|", "%"):
        return "\t" + value
    return value


@router.get("/api/export/{upload_id}/ioc")
async def export_ioc(
    upload_id: str,
    request: Request,
    x_upload_token: str | None = Header(None, alias="X-Upload-Token"),
):
    _validate_upload_id(upload_id)
    logger.info("IOC 내보내기 요청: upload_id=%s", upload_id)
    store = request.app.state.session_store
    try:
        capture = store.get(upload_id)
    except KeyError:
        logger.warning("upload_id 없음: %s", upload_id)
        raise HTTPException(status_code=404, detail={"code": "upload_not_found", "message": "Upload not found"})

    check_capture_token(capture, x_upload_token)

    # attacker_ips 수집: 각 attack dict/AttackDetectionResult의 src_ip 필드
    seen_ips: dict[str, str] = {}  # ip -> attack_type
    for attack in capture.attacks:
        if isinstance(attack, dict):
            src_ip = attack.get("src_ip", "") or ""
            attack_type = attack.get("attack_type", "Unknown")
        else:
            src_ip = getattr(attack, "src_ip", "") or ""
            attack_type = getattr(attack, "attack_type", "Unknown")
        if attack_type == "CommFailure":        # 접속 실패다. 공격한 쪽이 아니다
            continue
        if src_ip and src_ip not in seen_ips:
            seen_ips[src_ip] = attack_type

    # 도메인 수집: session.meta 의 필드. 출처에는 그 이름을 본 곳을 적는다
    seen_domains: dict[str, str] = {}  # domain -> 출처
    for session in capture.sessions:
        meta = session.meta or {}
        for key, source in _DOMAIN_SOURCES:
            if meta.get(key):
                seen_domains.setdefault(str(meta[key]), source)
                break

    # CSV 생성
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["type", "value", "source"])
    for ip, attack_type in seen_ips.items():
        writer.writerow(["ip", _sanitize_csv_cell(ip), _sanitize_csv_cell(attack_type)])
    for domain, source in seen_domains.items():
        writer.writerow(["domain", _sanitize_csv_cell(domain), _sanitize_csv_cell(source)])

    csv_bytes = buf.getvalue().encode("utf-8")
    safe_suffix = re.sub(r"[^a-f0-9]", "", upload_id.lower())[:8]
    headers = {
        "Content-Disposition": f'attachment; filename="ioc_{safe_suffix}.csv"',
    }
    return Response(content=csv_bytes, media_type="text/csv", headers=headers)
