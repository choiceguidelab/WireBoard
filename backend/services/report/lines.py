"""PDF 의 줄: 글꼴 표시, 넣을 수 없는 글자의 표기, 폭에 맞춘 줄 바꿈.

PDF 에 기본으로 들어 있는 글꼴만 쓰므로 서유럽 글자(cp1252)까지만 그릴 수 있다. 나머지는 지우지 않고 \\uD55C 처럼 적는다.
"""
from __future__ import annotations


class Head(str):
    """굵은 제목."""


class Code(str):
    """명령. 고정 폭 글꼴로 쓴다."""


# 뜻이 같은 글자로 바꾼다
_SAME = {"→": "->", "←": "<-", "↑": "^", "↓": "v", "⇒": "=>", "⇐": "<="}
_SHORT = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
CODE_SIZE = 0.8         # 명령의 글자 크기. 보통 명령이 한 줄에 들어가게 본문보다 작게 쓴다
FOLDED = "A long command may run over two or more lines. Join the lines with a space before running it."
UNSHOWN = "Some characters cannot be shown with the fonts of this PDF. They are written as codes, for example \\uD55C."


def _fits(ch: str) -> bool:
    if not ch.isprintable():
        return False
    try:
        ch.encode("cp1252")
    except UnicodeEncodeError:
        return False
    return True


def shown(text: str) -> tuple[str, bool]:
    """그릴 수 있는 글자로만 된 줄과, 코드로 적은 글자가 있었는지."""
    out, coded = [], False
    for ch in text:
        if ch in _SAME:
            out.append(_SAME[ch])
        elif _fits(ch):
            out.append(ch)
        else:
            coded = True
            out.append(_SHORT.get(ch) or (f"\\u{ord(ch):04X}" if ord(ch) < 0x10000 else f"\\U{ord(ch):08X}"))
    return "".join(out), coded


# Helvetica 의 글자 폭(1/1000). 32(빈칸)부터 126(~)까지
_WIDTHS = (278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
           1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
           333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584)


def width(text: str, code: bool, bold: bool) -> float:
    if code:
        return len(text) * 600 * CODE_SIZE
    # 굵은 글자는 조금 더 넓다. 나머지 글자는 가장 넓은 것으로 잡는다
    return sum(_WIDTHS[ord(c) - 32] if 32 <= ord(c) <= 126 else 1000 for c in text) * (1.1 if bold else 1)


def fold(line: str, limit: float) -> list[str]:
    """limit(1/1000 글자 크기)보다 긴 줄을 나눈다. 낱말 사이에서 나누고, 한 낱말이 더 길면 그 안에서 나눈다. 글자는 빠지지 않는다."""
    code, bold = isinstance(line, Code), isinstance(line, Head)
    text = str(line)
    pad = " " * min(len(text) - len(text.lstrip(" ")) + 4, 16)
    out = []
    while True:
        used, cut = 0.0, None
        for i, ch in enumerate(text):
            used += width(ch, code, bold)
            if used > limit:
                cut = i
                break
        if cut is None:
            return out + [type(line)(text)]
        start = len(pad) if out else len(text) - len(text.lstrip(" "))
        space = text.rfind(" ", start + 1, cut + 1)
        at = space if space > start else max(cut, start + 1)
        out.append(type(line)(text[:at]))
        text = pad + (text[at + 1:] if at == space else text[at:])
