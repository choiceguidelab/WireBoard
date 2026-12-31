"""같은 서버·포트·종류의 관찰을 모은다. 증거로 쓸 몇 개만 남기고 나머지는 센다.

결론에 쓰는 값(횟수, 처음과 마지막 시각, PC, 이름, 세션)은 세는 것에서도 빠지지 않는다.
"""
from __future__ import annotations

from services.diagnosis.model import MAX_EVIDENCE, Obs
from services.diagnosis.spans import Spans

CONF_RANK = {"confirmed": 0, "likely": 1, "inconclusive": 2}
MAX_GROUPS = 2_000          # 결론이 될 묶음의 수. 넘으면 세기만 하고 다 말하지 못했다고 알린다
MANY_CODES = 5              # 한 서버와 포트의 오류 번호가 이보다 많으면 하나로 묶는다
MANY_PATHS = 100
ATTEMPTS = ("tcp_no_response", "tcp_refused")


def order(o: Obs) -> tuple:
    """앞에 올수록 결론을 대표한다."""
    return CONF_RANK[o.confidence], -o.info.get("seconds", 0), o.ts


class Rest:
    """남기지 않고 센 관찰들."""

    __slots__ = ("n", "obs", "first", "last", "sessions", "clients", "sports", "names", "codes", "spans")

    def __init__(self):
        self.n = self.obs = 0                   # 연결(DNS 는 조회) 수, 관찰 수
        self.first = self.last = None
        self.spans = Spans()
        self.sessions, self.clients, self.sports, self.names, self.codes = set(), set(), set(), set(), set()

    def add(self, o: Obs, span: tuple | None, again: bool) -> None:
        """again: 앞서 센 것과 같은 연결에서 또 본 것."""
        self.count(o.session_id, o.target, o.info.get("more", 0) + (not again), span, o.info.get("spans"))
        if code := o.info.get("alert") or o.info.get("code"):
            self.codes.add(code)
        if o.info.get("name"):
            self.names.add(o.info["name"])

    def count(self, sid: str, target, n: int, span: tuple | None, spans=None) -> None:
        self.n += n
        self.obs += 1
        self.sessions.add(sid)
        self.clients.add(target.client)
        if len(self.sports) < 2:
            self.sports.add(target.sport)
        if span:
            for a, b in spans or (span,):
                self.spans.add(a, b)
            self.first = span[0] if self.first is None else min(self.first, span[0])
            self.last = span[1] if self.last is None else max(self.last, span[1])


class _Bucket:
    __slots__ = ("kept", "rest", "last")

    def __init__(self):
        self.kept: list[Obs] = []
        self.rest: Rest | None = None
        self.last = None                        # 바로 앞에 넣은 (세션, 연결)


class Gather:
    """관찰을 하나씩 받는다. key 가 같은 것끼리는 뒤의 처리도 모두 같아야 한다. group: 어느 결론이 될지."""

    def __init__(self, key, span, group=None):
        self.key, self.span, self.group = key, span, group or key
        self.dropped = Rest()                           # 묶음이 너무 많아 넣지 못한 것
        self.groups: dict = {True: set(), False: set(), "note": set()}       # 확실하지 않은가, 또는 참고 -> 묶음들. 참고가 장애의 자리를 쓰지 않게 따로 센다
        self.buckets: dict[tuple, _Bucket] = {}
        self.sessions: dict[str, set[str]] = {}         # 종류 -> 그 관찰이 있는 세션

    def add(self, o: Obs) -> None:
        self.sessions.setdefault(o.kind, set()).add(o.session_id)
        key = self.key(o)
        b = self.buckets.get(key)
        if b is None and not self.room(self.group(o), "note" if o.info.get("note") else o.confidence == "inconclusive"):
            self.dropped.add(o, None, False)
            return
        if b is None:
            b = self.buckets[key] = _Bucket()
        me = (o.session_id, o.info.get("conn"))
        again, b.last = b.last == me, me
        # 증거는 세션마다 하나씩이므로 같은 세션의 것은 가장 앞의 하나만 있으면 된다
        k = next((n for n, x in enumerate(b.kept) if x.session_id == o.session_id), None)
        if k is None and len(b.kept) < MAX_EVIDENCE:
            b.kept.append(o)
            return
        if k is None:
            k = max(range(len(b.kept)), key=lambda n: order(b.kept[n]))
        if order(o) < order(b.kept[k]):
            b.kept[k], o = o, b.kept[k]
        if b.rest is None:
            b.rest = Rest()
        b.rest.add(o, self.span(o), again)

    def room(self, group: tuple, lane: bool | str) -> bool:
        groups = self.groups[lane]
        if group not in groups and len(groups) >= MAX_GROUPS:
            return False
        groups.add(group)
        return True

    def count(self, key: tuple, n: int, until: float, names: set) -> None:
        """관찰로 만들지 않고 센 수를 묶음에 더한다."""
        b = self.buckets.get(key)
        if b is None:
            self.dropped.n += n
            return
        b.rest = b.rest or Rest()
        b.rest.n += n
        b.rest.names |= names
        b.rest.last = until if b.rest.last is None else max(b.rest.last, until)

    def take(self) -> list[Obs]:
        """남긴 관찰들. 센 것은 묶음마다 하나의 info["rest"] 에 붙인다."""
        out = []
        for b in self.buckets.values():
            if b.rest is not None:
                b.kept[0].info["rest"] = b.rest
            out += b.kept
        self.buckets = {}
        return out
