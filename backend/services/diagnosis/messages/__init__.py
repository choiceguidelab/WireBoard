"""문구 키와 값. 문장은 ko.py, en.py 에만 있고 코드는 say("키", 값=...) 만 쓴다.

틀의 문법 (화면도 같은 규칙으로 문장을 만든다. docs/diagnosis-api.md '두 언어 문구'):
  {n}        값 그대로. 값이 다른 문구면 그 문구를 만들어 넣는다
  {n:.1}     소수 첫째 자리까지 (.0 은 정수)
  {n:,}      천 단위 쉼표
  {n:%}      비율을 소수 첫째 자리 퍼센트로 (0.036 → 3.6%)
  {n|a|b}    n 이 1 이면 a, 아니면 b (영어의 단수·복수)
"""
from __future__ import annotations

import re

from services.diagnosis.messages.en import EN
from services.diagnosis.messages.ko import KO

CATALOG = {"ko": KO, "en": EN}
_SLOT = re.compile(r"\{(\w+)(?::([^{}|]+)|\|([^{}|]*)\|([^{}|]*))?\}")


class Captured(str):
    """캡처에서 온 자유로운 글자(도메인 등). 화면과 전달문이 구분해 쓰도록 {"text": ...} 로 내보낸다."""


class Msg(str):
    """한국어 문장이면서 문구 키와 값을 함께 가진 글자."""
    key: str
    params: dict

    def as_json(self) -> dict:
        return {"key": self.key, "params": {k: _plain(v) for k, v in self.params.items()}}


def say(key: str, **params) -> Msg:
    params = {k: round(v, 3) if isinstance(v, float) else v for k, v in params.items()}
    msg = Msg(render("ko", key, params))
    msg.key, msg.params = key, params
    return msg


def _plain(v):
    if isinstance(v, Msg):
        return v.as_json()
    return {"text": str(v)} if isinstance(v, Captured) else v


def render(lang: str, key: str, params: dict) -> str:
    def slot(m) -> str:
        v, spec = params[m[1]], m[2]
        if m[3] is not None:
            return m[3] if v == 1 else m[4]
        if isinstance(v, Msg):
            return render(lang, v.key, v.params)
        if isinstance(v, dict):         # as_json() 을 거친 값
            return render(lang, v["key"], v["params"]) if "key" in v else v["text"]
        if spec is None:
            return str(v)
        return f"{v:,}" if spec == "," else f"{v * 100:.1f}%" if spec == "%" else f"{v:{spec}f}"
    return _SLOT.sub(slot, CATALOG[lang][key])
