"""진단 규칙이 주고받는 관찰 결과와 공용 기준값."""
from __future__ import annotations

from dataclasses import dataclass, field

# 답을 받지 못한 접속의 종류: 보통, 순번만 바꿔 곧바로 또 보낸 것(중간 장비의 앞뒤일 수 있다), 캡처의 끝에 걸린 것
SILENT, TWICE, AT_END = 0, 1, 2

STAGES = ("dns", "tcp", "tls", "response", "teardown")

# 이만큼 기다렸는데 답이 없어야 "응답 없음"으로 본다. SYN 첫 재전송(약 1초)과 두 번째(약 3초)를 넘는 값.
WAIT_S = 3.0
# 같은 패킷이 이 안에 또 보이면 재전송이 아니라 중복 캡처(미러링, FortiGate any 의 in/out)로 본다.
DUP_WINDOW_S = 0.010
SLOW_RESPONSE_S = 1.0
HIGH_RTT_S = 0.5
SLOW_CONNECT_S = 3.0        # SYN 을 두 번 다시 보내야 이만큼 걸린다
ABORT_S = 1.0               # 데이터를 보내고 이 안에 온 서버의 RST 는 유휴 정리가 아니라 급히 끊은 것
IDLE_S = 30.0               # 이만큼 쉰 뒤의 요청이 끊기면 세션이 정리됐을 가능성을 함께 말한다
HALT_S = 10.0               # 전송 중간 모양으로 이만큼 조용하면 끝난 것인지 알 수 없다고 한다
BIG_SEGMENT = 1000  # MTU 문제를 의심할 만한 페이로드 크기
MAX_EVIDENCE = 6


# (다시 보낸 수, 비율) 둘 중 하나를 넘으면 손실로 본다. 짧은 통신은 한두 개로도 비율이 뛰므로 높게,
# 여러 번 쌓인 긴 통신은 2% 만 되어도 TCP 속도가 크게 떨어지므로 낮게 잡는다.
_LOSS_RULES = ((3, 0.05), (10, 0.02))


def is_lossy(lost: int, total: int) -> bool:
    return any(lost >= n and lost / total > rate for n, rate in _LOSS_RULES)


@dataclass
class Target:
    """접속 하나의 양 끝. client 가 먼저 말을 건 쪽이다."""
    client: str
    sport: int
    server: str
    dport: int
    proto: str


@dataclass
class Obs:
    """세션 하나에서 관찰한 문제. engine 이 같은 원인끼리 묶어 결론으로 만든다."""
    kind: str
    target: Target
    session_id: str
    confidence: str                 # confirmed | likely | inconclusive
    side: str = "unknown"           # client | server | network | unknown
    stage: str | None = None
    why: list[str] = field(default_factory=list)
    evidence: list[tuple[int, str]] = field(default_factory=list)  # (packet_index, note)
    stages: dict[str, str] = field(default_factory=dict)
    info: dict = field(default_factory=dict)
    ts: float = 0.0


@dataclass
class FlowResult:
    """세션 하나의 판정. judged=False 면 근거가 모자라 좋다/나쁘다를 말할 수 없는 세션이다."""
    judged: bool = False
    connected: bool = False
    one_way: bool = False           # 연결은 살아 있는데 한쪽 방향만 캡처됨
    mid_capture: bool = False       # 연결 시작이 캡처에 없음
    truncated: bool = False         # 저장 상한 때문에 뒷부분을 못 봄
    capture_loss: bool = False      # 상대가 확인한 데이터가 캡처에는 없음
    error: bool = False
    unclear: bool = False           # 못 본 부분이 결론을 바꿀 수 있음
    unseen: bool = False            # 메모리 한도에 걸려 뒷부분을 보지 못함
    duplicates: int = 0
    target: Target | None = None
    observations: list[Obs] = field(default_factory=list)
    flawed: bool = False            # 관찰이 있었다. 관찰은 Gather 로 옮긴 뒤 지운다
    data_packets: int = 0
    retransmits: list[int] = field(default_factory=list)
    syn_lost: list[int] = field(default_factory=list)       # retransmits 중 답을 받지 못해 다시 보낸 SYN
    connect_delay: float = 0.0      # 첫 SYN 부터 수락까지. SYN 을 다시 보낸 연결만
    last_index: int = 0             # 저장된 마지막 패킷의 순번
    tail_resent: int = 0            # 저장되지 않은 뒷부분에서 센 재전송

    # 같은 주소와 포트를 다시 쓴 세션에서 센 연결의 수
    connections: int = 0
    judged_n: int = 0
    connected_n: int = 0
    fine_n: int = 0                 # 판단했고 아무 문제도 찾지 못한 연결
    syn_n: int = 0                  # 답을 받지 못해 다시 보낸 SYN
    late_n: int = 0                 # 그 때문에 늦게 맺어진 연결
    late_fine: int = 0              # 그중 따로 문제로 적지 않은 것
    resent_n: int = 0               # 다시 보낸 패킷이 있던 연결
    resent_fine: int = 0
    late_reply_n: int = 0           # 클라이언트가 새로 접속한 뒤에야 온 수락
    starts: list = field(default_factory=list)      # 연결된 접속의 시작 시각
    silent: list = field(default_factory=list)      # 답을 받지 못한 접속마다 (첫 요청, 마지막 요청, 종류, 접속 수). 종류는 아래의 값

    def count(self) -> "FlowResult":
        """연결 하나의 결과를 수로도 적는다."""
        self.connections, self.judged_n, self.connected_n = 1, int(self.judged), int(self.connected)
        self.fine_n = fine = int(self.judged and not self.observations)
        self.syn_n, self.late_n = len(self.syn_lost), int(bool(self.syn_lost))
        self.resent_n = int(bool(self.retransmits or self.tail_resent))
        self.late_fine, self.resent_fine = self.late_n * fine, self.resent_n * fine
        return self

    def add_counts(self, one: "FlowResult") -> None:
        for name in _COUNTS:
            setattr(self, name, getattr(self, name) + getattr(one, name))
        self.connect_delay = max(self.connect_delay, one.connect_delay)

    def absorb(self, one: "FlowResult") -> None:
        """같은 주소와 포트를 다시 쓴 연결의 판정을 더한다. 판단하지 못한 연결이 더 많으면 판단한 세션이 아니다."""
        self.add_counts(one)
        self.starts += one.starts
        self.silent += one.silent
        self.judged = self.judged_n * 2 >= self.connections and self.judged_n > 0
        for name in ("connected", "one_way", "mid_capture", "capture_loss", "unclear", "truncated", "unseen"):
            setattr(self, name, getattr(self, name) or getattr(one, name))
        self.target = one.target
        self.observations += one.observations
        self.retransmits += one.retransmits
        self.syn_lost += one.syn_lost


_COUNTS = ("connections", "judged_n", "connected_n", "fine_n", "syn_n", "late_n", "late_fine", "resent_n", "resent_fine",
           "late_reply_n", "duplicates", "data_packets", "tail_resent")


def payload_len(p) -> int:
    """실제 페이로드 길이. snaplen 으로 잘렸으면 헤더에 적힌 값을 쓴다."""
    return max(p.payload_len, getattr(p, "wire_payload_len", -1))


def payload(p) -> bytes:
    try:
        return bytes.fromhex(p.payload_hex) if p.payload_hex else b""
    except ValueError:
        return b""


def has(p, flag: str) -> bool:
    return flag in (p.flags or "")


def drop_duplicates(pkts: list) -> tuple[list[tuple[int, object]], int]:
    """중복 캡처를 뺀 (원래 순번, 패킷) 목록과 뺀 개수. 순번은 /api/flow 의 packets 순서와 같다."""
    last: dict[tuple, tuple[float, int]] = {}
    acks: dict[str, int] = {}                       # 방향별 마지막 ACK 번호
    repeats = {"fwd": 0, "rev": 0}                  # 방향별 되풀이한 ACK 수
    out, dropped = [], 0
    for i, p in enumerate(pkts):
        key = (p.direction, p.seq, p.ack, p.flags, p.payload_len, p.ip_id, p.window, p.payload_hex[:64])
        prev, seen = last.get(key, (None, 0))
        other = repeats["rev" if p.direction == "fwd" else "fwd"]
        last[key] = (p.ts, other)
        # 그사이 상대가 같은 ACK 를 3번 이상 되풀이했으면 빠른 재전송이다 (RFC 5681 3.2)
        resent = p.payload_len > 0 and other - seen >= 3
        if p.payload_len == 0 and acks.get(p.direction) == p.ack:
            repeats[p.direction] += 1
        acks[p.direction] = p.ack
        if prev is not None and 0 <= p.ts - prev < DUP_WINDOW_S and not resent:
            dropped += 1
            continue
        out.append((i, p))
    return out, dropped
