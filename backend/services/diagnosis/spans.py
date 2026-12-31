"""시간 띠에 그릴 구간들. 수가 한도를 넘으면 가까운 것끼리 합쳐, 큰 캡처에서도 메모리와 응답 크기가 늘지 않는다."""
from __future__ import annotations

from array import array
from heapq import nlargest


class Spans:
    __slots__ = ("at", "limit")

    def __init__(self, limit: int = 50):
        self.at, self.limit = array("d"), limit         # 시작과 끝을 이어서

    def add(self, first: float, last: float) -> None:
        at = self.at
        if at and at[-2] <= first <= at[-1]:            # 바로 앞의 것과 겹친다
            at[-1] = max(at[-1], last)
            return
        at.extend((first, max(first, last)))
        if len(at) >= 4 * self.limit:
            self._join()

    def _join(self) -> None:
        pairs: list[list[float]] = []
        for a, b in sorted(zip(self.at[::2], self.at[1::2])):
            if pairs and a <= pairs[-1][1]:
                pairs[-1][1] = max(b, pairs[-1][1])
            else:
                pairs.append([a, b])
        # 가장 넓은 빈틈만 남기고 나머지는 잇는다
        cuts = set(nlargest(self.limit - 1, range(1, len(pairs)), key=lambda i: pairs[i][0] - pairs[i - 1][1]))
        out: list[list[float]] = []
        for i, (a, b) in enumerate(pairs):
            if out and i not in cuts:
                out[-1][1] = b
            else:
                out.append([a, b])
        self.at = array("d", [x for pair in out for x in pair])

    def pairs(self) -> list[list[float]]:
        self._join()
        return [[round(a, 3), round(b, 3)] for a, b in zip(self.at[::2], self.at[1::2])]
