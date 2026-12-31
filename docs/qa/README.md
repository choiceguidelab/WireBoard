# 진단 채점

제품의 첫 결론이 맞는지를 정답을 아는 합성 캡처로 잰다. 결과: [v7.13.5 기준선](baseline-v7.13.5.md), [새 진단 API](diagnosis-api.md), [확인용 1~3차](holdout.md), [회귀 시험 4~12차](regression.md)(가장 최근). 새 첫 화면은 [화면 시험 계획](screen-test-plan.md)을 따른다.

| 파일 (`tests/scenarios/`) | 하는 일 |
| --- | --- |
| `truth.json` | 시나리오별 정답, 근거, 단정하면 안 되는 것 |
| `build_scenarios.py` | 캡처 생성. 표준 라이브러리만 쓴다 |
| `score.py` | 제품의 답을 받아 채점 |
| `measure_clicks.cjs` | 답이 보일 때까지 누른 횟수를 실제 브라우저로 측정 |
| `sweep_loss.py` | 손실률·길이·왕복 시간을 바꿔 가며 기준이 뒤집히는 곳을 본다 |
| `holdout1.py` ~ `holdout12.py` | 확인용이었던 캡처 1~12차와 정답. 이제 회귀 시험 |
| `score_holdout.py` | 위 1~12차 채점(진단, 파일 읽기, 신고 주소 찾기) |
| `test_scoring.py` | 위 도구 자체의 시험 |

## 실행

```
python tests/scenarios/score.py --adapter v7                       # 지금 판정
python tests/scenarios/score.py --adapter diagnosis --path /api/diagnosis/{upload_id}   # 새 진단 API
python tests/scenarios/score.py --adapter v7 --only slow_server --show                  # 하나만 자세히
```

`--strict` 를 주면 하나라도 맞음이 아닐 때 종료 코드가 1 이다.
클릭 측정 방법은 `measure_clicks.cjs` 맨 위에 있다(Node 와 Playwright 필요).

## 채점 규칙

첫 결론 하나만 본다. 화면에서 가장 먼저 읽는 것이기 때문이다.

- **맞음**: 상태가 맞고, 문제라면 단계·쪽·대상 주소와 포트까지 정답 범위 안이다.
- **틀림**: 다른 결론, 정상인데 문제라고 함(거짓 경보), 문제인데 없다고 함(놓침), 정답보다 강한 단정.
- **판단 없음**: 문제 캡처에서 판단 불가라고 함, 또는 정상 캡처에서 판단 불가라고 함.

캡처의 한계(`limit_*`)는 "문제를 찾지 못함"과 "판단 불가" 둘 다 맞음으로 본다.
`extra_*` 와 `blind_*` 는 전체 합계에 넣지 않고 따로 센다. `blind_*` 는 개발 담당이 보기 전에 정답을 정한 확인용이다. 한 번 공개하면 더는 확인용이 아니므로, 다음에 기준을 바꾸면 새로 만든다.
정답 범위는 넉넉하다. 원인 이름과 설명이 맞는지는 보지 않으므로 결과표의 문장을 같이 읽는다. `truth.json` 의 `do_not_claim` 은 사람이 읽고 확인한다.

## v7.13.5 를 옮긴 방법

v7.13.5 에는 결론 하나가 없어서 `score.py` 의 `adapt_v7` 이 아래 순서로 옮긴다.

1. 공격 판정이 있으면 맨 앞. 요약 제목이 그렇게 쓴다.
2. `/api/health` 의 `verdict` 와, 그 판정에 가장 많이 걸린 대상.
3. 둘 다 없는데 요약 제목이 문제라고 하면 그 제목.

확실한 정도는 "likely" 로 옮겼다(공격 high 만 "confirmed"). DNS·TLS 표의 숫자는 판정으로 치지 않고 따로 적는다.
