"""서버가 답하는 데 쓴 시간과, 일부러 늦춘 답(롱 폴링)의 흔적.

연결 하나가 쓰는 메모리는 고정이다. 늦은 답의 개수, 가장 긴 것 하나씩, 마지막 요청 주소만 기억한다.
"""
from __future__ import annotations

import re

SLOW_S = 1.0            # 서버가 이보다 오래 쓴 답만 센다
_DELAYED_ACK_S = 0.5    # 요청을 받고도 확인을 미룰 수 있는 가장 긴 시간 (RFC 1122 4.2.3.2)
_AGAIN_S = 0.25         # 답을 받고 이 안에 다시 물으면 '바로 이어서'
_SMALL_REPLY = 1200     # 기다리게 한 답은 대개 한 패킷에 들어간다
LONG_S = 20.0           # 내용이 안 보이는 통신에서, 사람이 기다리는 요청이라고 보기 어려운 길이
_TIMERS = (20, 25, 30, 40, 45, 50, 55, 60, 90, 100, 110, 120, 180, 240, 300)

METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ")
# 이름이나 형식이 기다리는 통신이라고 말해 주는 것. 흔한 낱말은 10초 넘게 기다렸을 때만 친다
_SAYS_WAIT = re.compile(rb"long-?poll|[/?&_=-]poll|comet|[?&](wait|timeout|block|hang|watch)=|text/event-stream", re.I)
_MAYBE_WAIT = re.compile(rb"^\S+ \S*/(events?|updates?|subscribe|subscriptions?|notifications?|listen|watch|stream|changes)\b", re.I)


def server_time(delay: float, acked: float | None, rtt: float | None) -> float | None:
    """요청부터 첫 답까지(delay) 중 서버가 쓴 시간. 모르면 None.

    acked: 요청부터 '받았다'는 확인이 따로 온 때까지. 왕복에 확인을 미루는 시간을 더한 것보다 늦게 왔으면
    길이 밀린 것이므로 확인이 온 뒤부터 센다. 확인이 답에 실려 왔으면 잰 왕복을 뺀다.
    """
    if acked is not None and (rtt is None or acked > rtt + _DELAYED_ACK_S):
        return delay - acked
    return None if rtt is None else max(0.0, delay - rtt)


def http_path(request: bytes) -> bytes:
    """요청 주소에서 ? 뒤를 뺀 것. HTTP 요청이 아니면 빈 값."""
    if not request.startswith(METHODS):
        return b""
    return request.split(b" ", 2)[1].split(b"?", 1)[0][:64]


def says_wait(request: bytes, reply: bytes, served: float) -> bool:
    """요청이나 답의 내용이 '기다리는 통신'이라고 말하는가. 암호화된 것은 알 수 없다."""
    if _SAYS_WAIT.search(request) or b"text/event-stream" in reply.lower():
        return True
    if reply.startswith(b"HTTP/1.") and reply[9:12] in (b"204", b"304", b"408"):
        return True         # 기다린 끝에 줄 것이 없었다
    return served >= 10 and bool(_MAYBE_WAIT.search(request))


class Waits:
    """한 연결(또는 HAR 의 한 주소)에서 서버가 오래 쓴 답들."""

    __slots__ = ("n", "again", "low", "high", "worst", "held", "small", "path", "same_path", "opaque", "last_reply")

    def __init__(self):
        self.n = self.again = 0         # 늦은 답의 수 / 그중 앞의 늦은 답을 받자마자 다시 물은 수
        self.low = self.high = 0.0
        self.worst = None               # 가장 늦은 답 (서버 시간, 전체 시간, 요청 시각, 왕복, 요청 순번, 답 순번)
        self.held = None                # 내용이 '기다리는 통신'이라고 말한 것 중 가장 늦은 답
        self.small = self.same_path = True
        self.opaque = False
        self.path = None
        self.last_reply = None

    def add(self, served: float, delay: float, asked: float, rtt: float | None, request: bytes, reply: bytes, size: int,
            at: tuple[int, int] = (0, 0)) -> None:
        if served < SLOW_S:
            return
        item = (served, delay, asked, rtt, *at)
        if says_wait(request, reply, served):
            if self.held is None or served > self.held[0]:
                self.held = item
            return
        path = http_path(request)
        if self.n:
            # 음수면 답을 기다리지 않고 나란히 물은 것이다
            self.again += -0.01 <= asked - self.last_reply <= _AGAIN_S + (rtt or 0.0)
            self.same_path &= path == self.path
        self.n += 1
        self.path, self.last_reply = path, asked + delay
        self.opaque |= not path
        self.small &= size < _SMALL_REPLY
        self.low = served if self.n == 1 else min(self.low, served)
        self.high = max(self.high, served)
        if self.worst is None or served > self.worst[0]:
            self.worst = item

    def judge(self) -> tuple[tuple | None, str]:
        """(말할 답, 일부러 늦춘 것일 수 있는 이유). 이유가 비면 느린 서버로 볼 만하다."""
        if self.worst is None:
            return self.held, "요청이나 답의 내용이 새 소식을 기다리는 통신(롱 폴링, 이벤트 스트림)의 모양입니다."
        if self.n >= 3 and self.again >= self.n - 1 and self.small and self.same_path:
            return self.worst, f"늦은 답을 받자마자 같은 모양으로 다시 묻기를 {self.n}번 되풀이했습니다."
        if any(abs(self.worst[0] - x) <= 0.1 for x in _TIMERS):
            return self.worst, f"기다린 시간이 {self.worst[0]:.0f}초로 딱 떨어져 정해 둔 시간까지 기다렸다 답한 모양입니다."
        if self.n >= 3 and self.high >= 10 and self.high - self.low <= self.high * 0.02:
            return self.worst, f"{self.n}번 모두 {self.high:.0f}초쯤으로 같아 정해 둔 시간까지 기다렸다 답한 모양입니다."
        if self.opaque and self.high >= LONG_S:
            return self.worst, "내용이 보이지 않는 통신에서 이만큼 긴 대기는 새 소식을 기다리는 통신에서도 흔합니다."
        return self.worst, ""

    def is_holding(self) -> bool:
        """이 통신이 답을 일부러 늦추는 것으로 보인 적이 있는가."""
        return self.held is not None or (self.worst is not None and bool(self.judge()[1]))
