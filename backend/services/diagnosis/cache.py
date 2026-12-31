"""캡처마다 끝난 판정을 보관한다. 찾을 때마다 캡처 전체를 다시 계산하지 않게 한다.

보관한 것은 캡처에 붙여 두어, 캡처가 지워지거나 만료되면 함께 사라진다. 붙여 두는 캡처의 수에도 상한이 있다.
"""
from __future__ import annotations

import asyncio
import threading
import weakref

from services.diagnosis.engine import answer, judge

KEEP = 3                    # 판정을 붙여 두는 캡처의 수. 넘으면 오래 쓰지 않은 것부터 뗀다
_recent: list[weakref.ref] = []
_guard = threading.Lock()


class _Slot:
    """캡처 하나의 판정과, 한 번에 하나만 계산하게 하는 줄."""

    __slots__ = ("lock", "judged", "loop", "waiting")

    def __init__(self):
        self.lock, self.judged, self.loop, self.waiting = None, None, None, 0


def _slot(capture) -> _Slot:
    with _guard:
        slot = getattr(capture, "_diagnosis", None)
        if slot is None:
            slot = capture._diagnosis = _Slot()
        _recent[:] = [r for r in _recent if r() is not None and r() is not capture] + [weakref.ref(capture)]
        for old in _recent[:-KEEP]:
            if (x := old()) is not None and not x._diagnosis.waiting:
                x._diagnosis = None
        _recent[:] = [r for r in _recent if (x := r()) is not None and x._diagnosis is not None]
        return slot


async def diagnose_once(capture, query: str | None, gone) -> dict | None:
    """판정은 캡처마다 한 번만 한다. gone(): 기다리는 사이 요청한 쪽이 떠났는가. 떠났으면 계산하지 않고 None."""
    slot, loop = _slot(capture), asyncio.get_running_loop()
    if slot.lock is None or slot.loop is not loop:
        slot.lock, slot.loop = asyncio.Lock(), loop
    slot.waiting += 1
    try:
        async with slot.lock:
            if await gone():
                return None
            if slot.judged is None:
                slot.judged = await loop.run_in_executor(None, judge, capture)
            return await loop.run_in_executor(None, answer, capture, slot.judged, query)
    finally:
        slot.waiting -= 1
