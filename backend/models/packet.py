"""PacketRecord — 패킷 단위 저장 모델."""
from dataclasses import dataclass


@dataclass
class PacketRecord:
    ts: float          # unix timestamp (절대)
    direction: str     # "fwd" | "rev"
    proto: str         # TCP | UDP
    seq: int           # TCP seq (UDP=0)
    ack: int           # TCP ack (UDP=0)
    flags: str         # "SYN", "SYN+ACK", "ACK+PSH", "FIN+ACK", "RST" 등
    length: int        # wire 상 전체 패킷 바이트
    payload_len: int   # transport 헤더 이후 페이로드 바이트 수
    payload_hex: str   # 페이로드 앞 128 바이트 hex 문자열
    # ── L3/L4 헤더 필드 (Wireshark식 레이어 분석·Expert Info용) ──────────
    # 기본값 존재: scapy/struct 폴백 및 레거시 파서는 미설정 시 0/False.
    window: int = 0    # TCP window size (raw, scale 미적용)
    ttl: int = 0       # IP TTL
    ip_id: int = 0     # IP identification
    df: bool = False   # IP Don't-Fragment 플래그
    # 헤더에 적힌 실제 페이로드 길이. snaplen 으로 잘린 패킷은 payload_len 보다 크다. -1 = 모름
    wire_payload_len: int = -1
    # 저장 상한에 걸린 TCP·DNS 세션의 마지막 저장 패킷에만: 그 뒤의 연결과 질의 (services.parser.long_flow)
    flow_tail: object = None
