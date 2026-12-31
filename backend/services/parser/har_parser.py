"""HarParser — HAR (HTTP Archive) 형식 파서."""
import ipaddress
import json
import logging
import math
import re
import uuid
from datetime import datetime

from models.packet import PacketRecord
from models.session import SessionModel
from utils.urls import HIDDEN, plain_text, public_url, split_url

logger = logging.getLogger(__name__)

# 도메인 호스트명을 매핑할 placeholder IP 베이스 (RFC2544 벤치마킹용 198.18.0.0/15,
# 라우팅되지 않는 예약 대역 → 실제 트래픽과 혼동되지 않으면서 호스트마다 고유 IP 부여 가능)
_PLACEHOLDER_BASE = int(ipaddress.ip_address("198.18.0.1"))
_PLACEHOLDER_MAX = 131070  # /15 대역 크기 한도
_PAYLOAD_CAP = 1024        # 합성 패킷 페이로드 ASCII 최대 바이트
# HAR timings 단계 (워터폴 표시용). -1 은 HAR 표준상 '해당 없음'
_TIMING_PHASES = ("blocked", "dns", "ssl", "connect", "send", "wait", "receive")


_MAX_MS = 30 * 86_400_000.0         # 이보다 긴 시간은 잘못 적힌 것으로 본다
_FIRST_PORT, _PORTS = 1024, 64_512
_WRAPPERS = ("view-source:", "blob:", "filesystem:")


def status_code(value) -> int:
    """응답 상태. 0~999 의 정수로 바꾸고, 읽을 수 없으면 0(기록 없음)."""
    if isinstance(value, str) and value.strip().isascii() and value.strip().isdigit() and len(value.strip()) <= 3:
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 999:
        return 0
    return int(value)


def _millis(value, default: float) -> float:
    """걸린 시간. 숫자가 아니거나 끝이 없는 값이면 default."""
    try:
        n = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return n if math.isfinite(n) and abs(n) <= _MAX_MS else default


def _bytes(value) -> int:
    """크기. 모르면(-1 이나 숫자가 아닌 값) 0."""
    return int(value) if type(value) in (int, float) and 0 < value < 2 ** 53 else 0


def _started(value) -> float | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError, OverflowError):
        return None


_PLAIN_IP_RE = re.compile(r"[0-9A-Fa-f.:]{2,45}")


def plain_ip(value) -> str:
    """파일에 적힌 주소. 순수한 IPv4/IPv6 만 표준 표기로 돌려주고, 영역 표시(%) 등 다른 글자가 있으면 빈 값.

    Chrome 은 IPv6 를 [2001:db8::1] 처럼 적는다. 바깥 대괄호 한 쌍만 벗기고 똑같이 검사한다.
    """
    if not isinstance(value, str):
        return ""
    bracketed = value.startswith("[") and value.endswith("]")
    if bracketed:
        value = value[1:-1]
    if not _PLAIN_IP_RE.fullmatch(value) or bracketed and ":" not in value:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


class HarParser:
    def __init__(self) -> None:
        self.packet_map: dict[str, list[PacketRecord]] = {}
        self.capture_stats: dict[str, int] = {}

    @staticmethod
    def _decode(data: bytes) -> str:
        """UTF-8(BOM 포함) 디코딩. 일부 도구가 붙이는 BOM을 utf-8-sig로 제거한다."""
        return data.decode("utf-8-sig", errors="replace")

    def detect(self, data: bytes) -> bool:
        try:
            text = self._decode(data).lstrip("﻿ \t\r\n")
            if not text.startswith("{"):
                return False
            obj = json.loads(text)
            return isinstance(obj.get("log"), dict) and "entries" in obj["log"]
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return False

    def parse(self, data: bytes, parse_warnings: list[str] | None = None) -> list[SessionModel]:
        text = self._decode(data)
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"HAR JSON 파싱 실패: {exc}") from exc

        log = obj.get("log") or {}
        entries = log.get("entries")
        if entries is None:
            raise KeyError("HAR log에 'entries' 키가 없습니다")
        if not isinstance(entries, list):
            raise ValueError("HAR 'entries'가 리스트가 아닙니다")

        self.packet_map = {}
        host_ip: dict[str, str] = {}  # hostname -> placeholder IP (호스트별 고유 배정)
        sessions: list[SessionModel] = []
        skipped = 0
        # 시각이 없는 요청은 기록의 처음에 둔다. 지금 시각을 쓰면 같은 파일이 올릴 때마다 달라진다
        known = [t for e in entries if isinstance(e, dict) and (t := _started(e.get("startedDateTime"))) is not None]
        first = min(known, default=0.0)
        for i, entry in enumerate(entries):
            # 엔트리 하나가 비표준/손상돼도 전체 파일을 실패시키지 않는다.
            # (브라우저 HAR엔 중단 요청·WebSocket 등 request/url 없는 엔트리가 섞임)
            try:
                if not isinstance(entry, dict):
                    skipped += 1
                    continue
                req = entry.get("request") or {}
                raw = plain_text(req.get("url"))
                if not raw:
                    skipped += 1
                    continue
                method = plain_text(req.get("method", "GET"))
                _ = split_url(raw).port                 # 형식이 깨진 주소는 여기서 ValueError 로 건너뛴다
                url, query = public_url(raw)            # 로그인 값과 ? 뒤의 값은 남기지 않는다
                parsed = split_url(url.partition(":")[2] if url.startswith(_WRAPPERS) else url)

                host = (parsed.hostname or "").replace(HIDDEN, "")
                scheme = parsed.scheme or "http"
                port = parsed.port or (443 if scheme == "https" else 80)

                # hostname이 IP면 dst_ip로 직접 사용, 아니면 호스트별 고유 placeholder 배정.
                try:
                    ipaddress.ip_address(host)
                    dst_ip = host
                    unresolved = False
                except ValueError:
                    dst_ip = self._placeholder_ip(host or url, host_ip)
                    unresolved = True

                server_ip = plain_ip(entry.get("serverIPAddress"))
                time_ms = _millis(entry.get("time") or 0, 0.0)
                start_ts = _started(entry.get("startedDateTime"))
                time_unknown = start_ts is None         # 기록에 시각이 없음
                if start_ts is None:
                    start_ts = first + i * 0.001
                end_ts = start_ts + max(0.0, time_ms) / 1000.0

                resp = entry.get("response") or {}
                req_body, resp_body = _bytes(req.get("bodySize")), _bytes(resp.get("bodySize"))
                status = status_code(resp.get("status"))
                session_id = str(uuid.uuid4())

                packets = self._build_packets(req, resp, method, (parsed.path or "/") + (f"?{query}" if query else ""), host, start_ts, end_ts, status)
                if packets:
                    self.packet_map[session_id] = packets

                timings_raw = entry.get("timings") or {}
                if not isinstance(timings_raw, dict):
                    timings_raw = {}
                timings = {p: _millis(timings_raw.get(p, -1), -1) for p in _TIMING_PHASES}
                mime = plain_text((resp.get("content") or {}).get("mimeType"))
                size = (resp.get("content") or {}).get("size")      # 압축을 푼 크기. bodySize 는 모르면 -1 이다
                size = size if type(size) is int and size > 0 else 0

                # dst_port는 0~65535로 클램프 (비정상 URL 포트 방어)
                if not (0 <= port <= 65535):
                    port = 443 if scheme == "https" else 80

                sessions.append(SessionModel(
                    session_id=session_id,
                    src_ip="127.0.0.1",
                    dst_ip=dst_ip,
                    src_port=_FIRST_PORT + i % _PORTS,
                    dst_port=port,
                    protocol="TCP",
                    start_ts=start_ts,
                    end_ts=end_ts,
                    bytes_sent=req_body,
                    bytes_recv=resp_body,
                    packet_count=max(1, len(packets)),
                    payload_length=resp_body,
                    confidence="low" if unresolved else "normal",
                    meta={
                        "entry": i,             # 몇 번째 요청인가. 요청끼리 합치지 않게 한다 (SessionNormalizer)
                        "method": method,
                        "url": url,
                        "status_code": status,
                        "hostname": host,
                        "time_ms": round(time_ms, 1),
                        "resp_size": resp_body,
                        "mime": mime,
                        "timings": timings,
                        **({"server_ip": server_ip} if server_ip else {}),
                        **({"content_size": size} if size else {}),
                        **({"time_unknown": True} if time_unknown else {}),
                    },
                ))
            except Exception as exc:  # 개별 엔트리 실패는 건너뛰고 계속
                skipped += 1
                if parse_warnings is not None and len(parse_warnings) < 500:
                    parse_warnings.append(f"HAR entry {i} skipped: {type(exc).__name__}")

        if skipped and parse_warnings is not None:
            parse_warnings.append(f"HAR: {skipped}/{len(entries)} entries skipped (non-standard/incomplete)")

        self.capture_stats = {"skipped_entries": skipped} if skipped else {}
        return sessions

    @staticmethod
    def _placeholder_ip(host: str, cache: dict[str, str]) -> str:
        if host in cache:
            return cache[host]
        idx = len(cache)
        if idx > _PLACEHOLDER_MAX:
            idx = idx % _PLACEHOLDER_MAX  # 극단적으로 호스트가 많으면 wrap (충돌 허용)
        ip = str(ipaddress.ip_address(_PLACEHOLDER_BASE + idx))
        cache[host] = ip
        return ip

    @staticmethod
    def _build_packets(req: dict, resp: dict, method: str, path: str, host: str, start_ts: float, end_ts: float, status: int) -> list[PacketRecord]:
        """HAR 엔트리를 요청/응답 2개의 합성 패킷으로 변환 → Flow 뷰어에서 표시 가능."""
        packets: list[PacketRecord] = []

        # ── 요청 패킷 (fwd) ──
        http_ver = req.get("httpVersion") or "HTTP/1.1"
        lines = [f"{method} {path} {http_ver}"]
        if host:
            lines.append(f"Host: {host}")
        for h in req.get("headers") or []:
            name = h.get("name", "")
            if name and name.lower() != "host":
                lines.append(f"{name}: {h.get('value', '')}")
        req_text = ("\r\n".join(lines) + "\r\n\r\n")
        req_bytes = req_text.encode("utf-8", errors="replace")[:_PAYLOAD_CAP]
        packets.append(PacketRecord(
            ts=start_ts, direction="fwd", proto="TCP", seq=0, ack=0,
            flags="PSH+ACK", length=len(req_bytes), payload_len=len(req_bytes),
            payload_hex=req_bytes.hex(),
        ))

        # ── 응답 패킷 (rev) ──
        status_text = resp.get("statusText") or ""
        resp_ver = resp.get("httpVersion") or "HTTP/1.1"
        rlines = [f"{resp_ver} {status} {status_text}".rstrip()]
        for h in resp.get("headers") or []:
            name = h.get("name", "")
            if name:
                rlines.append(f"{name}: {h.get('value', '')}")
        resp_text = "\r\n".join(rlines) + "\r\n\r\n"
        content = resp.get("content") or {}
        body = content.get("text")
        # base64 인코딩 본문은 바이너리일 수 있어 텍스트로 붙이지 않음
        if isinstance(body, str) and content.get("encoding") != "base64":
            resp_text += body
        resp_bytes = resp_text.encode("utf-8", errors="replace")[:_PAYLOAD_CAP]
        if status or resp.get("headers"):
            packets.append(PacketRecord(
                ts=end_ts, direction="rev", proto="TCP", seq=0, ack=0,
                flags="PSH+ACK", length=len(resp_bytes), payload_len=len(resp_bytes),
                payload_hex=resp_bytes.hex(),
            ))

        return packets
