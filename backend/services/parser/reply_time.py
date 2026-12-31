"""서버가 답하는 데 쓴 시간과, 일부러 늦춘 답(롱 폴링)의 흔적.

연결 하나가 쓰는 메모리는 고정이다. 늦은 답의 개수, 가장 긴 것 하나씩, 마지막 요청 주소만 기억한다.
"""
from __future__ import annotations

import re

SLOW_S = 1.0            # 서버가 이보다 오래 쓴 답만 센다
_DELAYED_ACK_S = 0.5    # 요청을 받고도 확인을 미룰 수 있는 가장 긴 시간 (RFC 1122 4.2.3.2)
_AGAIN_S = 0.25         # 답을 받고 이 안에 다시 물으면 '바로 이어서'
_SOON_S = 1.0           # 기다릴 시간을 적은 요청은 이 안에 다시 물으면 되풀이로 본다
_SMALL_REPLY = 2048     # 기다리게 한 답은 새 소식 한두 개라 작다. 화면이나 보고서는 이보다 크다
_MAX_PATHS = 8          # 한 연결에서 근거를 모을 주소의 수
_NAMED_S = 10.0         # 이름만 기다리는 통신 같은 요청은 이만큼 기다렸거나 되풀이해야 친다
LONG_S = 20.0           # 내용이 안 보이는 통신에서, 사람이 기다리는 요청이라고 보기 어려운 길이
_TIMERS = (20, 25, 30, 40, 45, 50, 55, 60, 90, 100, 110, 120, 180, 240, 300)

# SQL Server, Oracle, MySQL, PostgreSQL, DB2, Firebird, Redis, Cassandra, MongoDB
DB_PORTS = {1433, 1521, 3306, 5432, 5433, 6432, 50000, 3050, 6379, 9042, 27017, 27018, 27019}

HELD_SHAPE = ("held.shape", {})

METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ")
_SAYS_LONG_POLL = re.compile(rb"long-?poll|comet", re.I)
_NAMED = re.compile(rb"[/?&_=.-]poll(ing)?(?=[/?&=\s])|[?&]watch=(1|true)\b"
                    rb"|/(events?|updates?|subscribe|subscriptions?|notifications?|listen|watch|stream|changes)(?=[/?\s])", re.I)
# 단위는 이름 뒤(timeoutMs, wait_seconds)나 값 뒤(30s)에 적는다
_LIMIT = re.compile(rb"[?&](?:(?:max[_-]?)?(?:timeout|wait)(?:[_-]?time)?|block|hang)"
                    rb"(?:[_-]?(ms|msecs?|millis|milliseconds?|secs?|seconds?|mins?|minutes?)|[_-](s))?=(\d{1,7})(ms|s|m)?(?=[&\s])", re.I)
# RFC 7240 의 Prefer: wait=60 (초)
_PREFER = re.compile(rb"\r\nprefer:[^\r\n]*?\bwait\s*=\s*\"?(\d{1,7})\b[^\r\n]*", re.I)
# 새 소식을 기다리게 하는 DB 명령. PostgreSQL 의 LISTEN 은 바로 답이 오고 알림은 요청 없이 오므로 늦은 답이 되지 않는다
_DB_WAIT = re.compile(rb"\b(B[LR]POP|BRPOPLPUSH|BLMOVE|BLMPOP|BZPOP(MIN|MAX)|BZMPOP|P?SUBSCRIBE|WAITFOR|DBMS_AQ|DBMS_ALERT)\b"
                      rb"|\bXREAD(GROUP)?\b.*\bBLOCK\b|topologyVersion|awaitData|maxAwaitTimeMS", re.I | re.S)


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


def asks_to_wait(request: bytes) -> bool:
    """요청만 보고도 새 소식을 기다리겠다는 뜻이 분명한가. 주소의 poll 이나 timeout= 만으로는 아니다."""
    if request.startswith(METHODS):
        return bool(_SAYS_LONG_POLL.search(request.split(b"\r\n", 1)[0])) or b"text/event-stream" in request.lower()
    # MySQL 복제가 다음 변경을 기다리는 명령 (COM_BINLOG_DUMP, COM_BINLOG_DUMP_GTID)
    if len(request) > 5 and request[3] == 0 and request[4] in (0x12, 0x1E) and int.from_bytes(request[:3], "little") == len(request) - 4:
        return True
    return bool(_DB_WAIT.search(request.replace(b"\0", b"")))       # SQL Server 는 글자마다 0 이 끼어 있다


def prefer_end(request: bytes) -> int:
    """요청 머리에서 기다릴 시간을 적은 Prefer 줄이 끝나는 자리. 없으면 0."""
    m = _PREFER.search(request)
    return m.end() if m else 0


def _limit(request: bytes) -> tuple[int, float] | None:
    """요청에 적힌 기다릴 시간과 그 단위(초). 주소를 먼저 보고, 없으면 Prefer 머리글을 본다. 단위를 적지 않았으면 0, 시간을 적지 않았으면 None."""
    m = _LIMIT.search(request.split(b"\r\n", 1)[0])
    if not m:
        m = _PREFER.search(request)
        return (int(m[1]), 1) if m else None
    unit = (m[4] or m[1] or m[2] or b"").lower()
    return int(m[3]), 0.001 if unit.startswith((b"ms", b"milli")) else 60 if unit.startswith(b"m") else 1 if unit else 0


def _limit_reached(limit: tuple[int, float], served: float) -> bool:
    """요청에 적힌 기다릴 시간만큼 기다렸다 답했는가. 단위가 없으면 초와 밀리초를 모두 본다."""
    n, unit = limit
    limits = [n * unit] if unit else [n, n / 1000]
    return any(x >= SLOW_S and x - 0.5 <= served <= x * 1.1 + 1 for x in limits)


def within_limit(request: bytes, waited: float) -> bool:
    """답을 기다리는 요청에 적힌 기다릴 시간(wait=25 등)이 아직 남았는가. 단위가 없는 큰 수는 밀리초로 본다."""
    n, unit = request.startswith(METHODS) and _limit(request) or (0, 1)
    limit = n * (unit or (0.001 if n >= 1000 else 1))
    return limit >= SLOW_S and waited <= limit * 1.1 + 1


def _is_error(reply: bytes) -> bool:
    return reply.startswith(b"HTTP/1.") and reply[9:10] == b"5"


def _is_html(reply: bytes) -> bool:
    return b"text/html" in reply.lower()


class Asked:
    """기다리는 통신일 수 있는 주소 하나. 늦은 답 하나만으로는 느린 보고서와 구분되지 않아 근거를 모은다."""

    __slots__ = ("worst", "small", "end", "repeated", "reached")

    def __init__(self):
        self.worst = None               # 가장 늦은 답
        self.small = True               # 그 답이 작은가
        self.end = None                 # 마지막 답의 시각
        self.repeated = False           # 이런 요청을 되풀이했다
        self.reached = False            # 정한 시간을 다 채운 작은 답이 온 적이 있다

    def add(self, kind: str, item: tuple) -> None:
        if kind == "reached":
            self.reached = True
        elif kind != "big" and self.end is not None:
            # timeout= 이 붙은 보고서를 사람이 다시 여는 일은 흔하다. 바로 다시 물었을 때만 되풀이로 친다
            self.repeated |= kind == "named" or -0.01 <= item[2] - self.end <= _SOON_S + (item[3] or 0.0)
        if kind != "big":
            self.end = item[2] + item[1]
        if self.worst is None or item[0] > self.worst[0]:
            self.worst, self.small = item, kind != "big"

    @property
    def proven(self) -> bool:
        return self.repeated or self.reached


class Waits:
    """한 연결(또는 HAR 의 한 주소)에서 서버가 오래 쓴 답들.

    답의 크기는 다음 요청이 와야 알 수 있어, 마지막 답은 _cur 에 두었다가 _settle() 에서 센다.
    """

    __slots__ = ("n", "again", "low", "high", "worst", "held", "asked", "small", "path", "same_path", "last_reply", "_cur")

    def __init__(self):
        self.n = self.again = 0         # 늦은 답의 수 / 그중 앞의 늦은 답을 받자마자 다시 물은 수
        self.low = self.high = 0.0
        # 가장 늦은 답: ((서버 시간, 전체 시간, 요청 시각, 왕복, 요청 순번, 답 순번), 답이 작은가, 내용이 안 보이는가, 이름이 비슷한가)
        self.worst = None
        self.held = None                # 내용이 '기다리는 통신'이라고 말한 것 중 가장 늦은 답
        self.asked: dict[bytes, Asked] = {}     # 주소별로 모으는 근거
        self.small = self.same_path = True
        self.path = None
        self.last_reply = None
        self._cur = None

    def add(self, served: float, delay: float, asked: float, rtt: float | None, request: bytes, reply: bytes, size: int,
            at: tuple[int, int] = (0, 0)) -> None:
        self._settle()
        if served >= SLOW_S:
            self._cur = [(served, delay, asked, rtt, *at), request, reply, size]

    def more(self, size: int) -> None:
        """마지막 답에 이어서 온 데이터."""
        if self._cur:
            self._cur[3] += size

    def next_request(self) -> None:
        self._settle()

    @staticmethod
    def kind(served: float, request: bytes, reply: bytes, size: int) -> str:
        """늦은 답 하나의 모양.

        held: 그것만으로 기다리는 통신이라고 볼 근거가 있음. plain: 흔적 없음.
        reached: 요청에 적힌 시간을 다 채운 작은 답. named: 이름만 비슷함. limited: 기다릴 시간만 적혀 있음.
        big: 이름이나 시간이 있지만 답이 큼. hinted: 이름은 비슷하나 답이 화면이거나 오류임.
        """
        head = reply.lower()
        http = request.startswith(METHODS)
        if b"text/event-stream" in head or b"text/event-stream" in request.lower():
            return "held"
        if asks_to_wait(request) and not (http and (size >= _SMALL_REPLY or _is_html(reply))):
            return "held"
        if not http:
            return "plain"
        line = request.split(b"\r\n", 1)[0]
        named, limit = _NAMED.search(line), _limit(request)
        if not named and limit is None:
            empty = request.startswith(b"GET ") and reply.startswith(b"HTTP/1.") and reply[9:12] == b"204"
            return "held" if empty else "plain"         # 기다린 끝에 줄 것이 없었다
        if _is_html(reply) or _is_error(reply):
            return "hinted"
        if size >= _SMALL_REPLY:
            return "big"
        if limit is not None and (_limit_reached(limit, served) or any(abs(served - x) <= 0.1 for x in _TIMERS)):
            return "reached"
        if named:
            return "held" if served >= _NAMED_S or reply[9:12] == b"204" else "named"
        return "limited"

    def _settle(self) -> None:
        if self._cur is None:
            return
        item, request, reply, size = self._cur
        self._cur = None
        kind, served = self.kind(item[0], request, reply, size), item[0]
        if kind == "held":
            if self.held is None or served > self.held[0]:
                self.held = item
            return
        path = http_path(request)
        if kind in ("reached", "named", "limited", "big"):
            if path not in self.asked and len(self.asked) >= _MAX_PATHS:
                self._forget()
            self.asked.setdefault(path, Asked()).add(kind, item)
            return
        asked, delay, rtt = item[2], item[1], item[3]
        if self.n:
            # 음수면 답을 기다리지 않고 나란히 물은 것이다
            self.again += -0.01 <= asked - self.last_reply <= _AGAIN_S + (rtt or 0.0)
            self.same_path &= path == self.path
        self.n += 1
        self.path, self.last_reply = path, asked + delay
        small = size < _SMALL_REPLY and not _is_html(reply) and not _is_error(reply)
        self.small &= small
        self.low = served if self.n == 1 else min(self.low, served)
        self.high = max(self.high, served)
        self._worst(item, small, not path, kind == "hinted")

    def _worst(self, item: tuple, small: bool, opaque: bool, hint: bool) -> None:
        if self.worst is None or item[0] > self.worst[0][0]:
            self.worst = (item, small, opaque, hint)

    def _forget(self) -> None:
        """주소가 너무 많으면 가장 오래된 것부터 결론만 남긴다."""
        a = self.asked.pop(next(iter(self.asked)))
        if not a.proven:
            self._worst(a.worst, a.small, False, True)
        elif self.held is None or a.worst[0] > self.held[0]:
            self.held = a.worst

    def judge(self, db: bool = False) -> tuple[tuple | None, tuple[str, dict] | None, bool]:
        """(말할 답, 일부러 늦춘 것일 수 있는 이유, 이름만 비슷했는가). 이유는 (문구 키, 값)이고, None 이면 느린 서버로 볼 만하다.

        db: 알려진 DB 포트. 늦은 답이 들쭉날쭉하면 느린 질의일 가능성이 크므로 규칙적인 되풀이만 기다림으로 본다.
        """
        self._settle()
        worst = self.worst
        for a in self.asked.values():
            if not a.proven and (worst is None or a.worst[0] > worst[0][0]):
                worst = (a.worst, a.small, False, True)
        if worst is None:
            waited = [a.worst for a in self.asked.values()] + ([self.held] if self.held else [])
            return max(waited, key=lambda x: x[0], default=None), HELD_SHAPE, False
        item, small, opaque, hint = worst
        if self.n >= 3 and self.small and self.high >= 10 and self.high - self.low <= self.high * 0.02:
            return item, ("held.equal", {"n": self.n, "seconds": self.high}), hint
        if not db and small:
            if self.n >= 3 and self.again >= self.n - 1 and self.small and self.same_path:
                return item, ("held.loop", {"n": self.n}), hint
            if any(abs(item[0] - x) <= 0.1 for x in _TIMERS):
                return item, ("held.timer", {"seconds": item[0]}), hint
            if opaque and item[0] >= LONG_S:
                return item, ("held.opaque", {}), hint
        return item, None, hint

    def is_holding(self, db: bool = False) -> bool:
        """이 통신이 답을 일부러 늦추는 것으로 보인 적이 있는가."""
        item, held, _ = self.judge(db)
        return self.held is not None or any(a.proven for a in self.asked.values()) or item is not None and bool(held)


class Paths:
    """연결을 새로 맺어 가며 기다리는 통신도 있어, 여러 연결에서 모은 근거를 합친다.

    정한 시간을 채운 답은 누가 받았든 그 주소의 성질이고, 되풀이는 같은 쪽의 것만 친다.
    """

    def __init__(self):
        self.seen: dict[tuple, list | None] = {}        # (어디로, 주소) -> 늦은 답들. None 이면 기다리는 주소다

    def add(self, who: str, where: tuple, waits: Waits) -> None:
        for path, a in waits.asked.items():
            key = where, path
            if a.proven:
                self.seen[key] = None
            elif self.seen.setdefault(key, []) is not None:
                self.seen[key].append((a.worst[2], a.worst[1], a.worst[3] or 0.0, a.small, who))

    def proven(self) -> set[tuple]:
        out = set()
        for key, items in self.seen.items():
            ends: dict = {}
            for asked, delay, rtt, small, who in sorted(items or (), key=lambda x: x[0]):
                if small and who in ends and -0.01 <= asked - ends[who] <= _SOON_S + 2 * rtt:
                    out.add(key)
                    break
                ends[who] = asked + delay
            if items is None:
                out.add(key)
        return out
