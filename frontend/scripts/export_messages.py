"""진단 API 의 두 언어 문구를 화면이 읽는 catalog.json 으로 옮긴다. 문구의 원본은 backend/services/diagnosis/messages 다.

문구를 고친 뒤: python frontend/scripts/export_messages.py
둘이 다르면 tests/test_first_screen.py 가 실패한다.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / "frontend" / "src" / "diagnosis" / "catalog.json"


def catalog() -> str:
    sys.path.insert(0, str(ROOT / "backend"))
    from services.diagnosis.messages import CATALOG
    return json.dumps({lang: dict(CATALOG[lang]) for lang in ("ko", "en")}, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


if __name__ == "__main__":
    TARGET.write_text(catalog(), encoding="utf-8", newline="\n")
