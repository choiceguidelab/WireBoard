"""GET /api/diagnosis/{upload_id} — 캡처 전체의 결론 목록 (형태: docs/diagnosis-api.md)."""
import logging

from fastapi import APIRouter, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response

from services.diagnosis.cache import diagnose_once
from utils.capture_auth import check_capture_token
from utils.constants import UUID_V4_RE

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/api/diagnosis/{upload_id}")
async def get_diagnosis(
    upload_id: str,
    request: Request,
    q: str | None = Query(None, max_length=2000),
    x_upload_token: str | None = Header(None, alias="X-Upload-Token"),
):
    """/api/analyze 를 먼저 부르지 않아도 된다. 대상 IP 와 무관하게 모든 세션을 본다. q: 신고받은 주소나 이름."""
    if not UUID_V4_RE.match(upload_id):
        raise HTTPException(status_code=400, detail={"code": "invalid_uuid", "msg": "upload_id must be UUID v4"})
    try:
        capture = request.app.state.session_store.get(upload_id)
    except KeyError:
        raise HTTPException(status_code=404, detail={"code": "upload_not_found", "message": "Upload not found"})
    check_capture_token(capture, x_upload_token)

    await request.body()                    # 본문을 다 받아야 is_disconnected 가 연결이 끊긴 것을 본다
    result = await diagnose_once(capture, q if q and q.strip() else None, request.is_disconnected)
    if result is None:                      # 기다리는 사이 화면이 찾기를 취소했다
        return Response(status_code=499)
    logger.info("진단: upload_id=%s status=%s findings=%d", upload_id, result["status"], len(result["findings"]))
    return JSONResponse(result)
