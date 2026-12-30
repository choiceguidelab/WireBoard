# 기능 개발 보고

마지막 보고: 2026-12-30
상태: 대기 (PR 검토)

한 일:
- #4 진단 API `GET /api/diagnosis/{upload_id}`: PR #21. 단위 시험 71개 추가
- #5 README 정정과 `docs/HOW_IT_WORKS.md`: PR #22
- 전체 시험: 새로 실패한 것 없음. 시작 전부터 실패하던 3개(`test_reputation_edge.py`)는 PC 를 켠 지 1시간 안에만 실패하는 시험 코드 문제
- 공격 탐지는 대상 IP 하나의 세션만 본다는 감사 내용을 확인함. 합성 캡처 320개 세션 중 200개만 보고 포트 스캔을 놓침. 진단 API 는 모든 세션을 봄
- 버그 이슈 #23 등록: `tcpdump -i any` 와 raw IP pcap 이 열리지 않음. 아직 고치지 않음

확인하지 못한 것:
- 실제 장비 캡처. 합성 데이터와 한 컴퓨터 안의 실제 TCP·TLS 통신으로만 확인함
- Windows EXE 빌드. `WireBoard.spec` 이 저장소에 없음
- 기준값(대기 3초, 느린 응답 1초, 손실 5%)이 현장에 맞는지

승인 필요: 없음

다른 담당에 넘길 것:
- 팀장 / `docs/README.md` 목록에 `diagnosis-api.md`, `HOW_IT_WORKS.md` 추가 / 목록에 두 문서가 있음
- 팀장 / 진단 결과 약속에 더한 필드(`kind`, `category`, `coverage`) 확인 / 제품 정의 문서에 반영하거나 다른 의견
- 팀장 / EXE 에 `services.diagnosis` 가 들어가는지 확인 / EXE 에서 `/api/diagnosis` 가 200
- 품질 검증 / #3 시나리오를 진단 API 로 돌리기 / 정답과 비교한 표
- 디자인 / `docs/diagnosis-api.md` 의 값 뜻을 보고 시안에 반영 / 판단 불가와 보안 신호 표시 방식
