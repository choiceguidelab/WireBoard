# 보안 보고

마지막 보고: 2026-12-30
상태: 대기 (검토 요청)

한 일:
- 이슈 #6: [위협 모델](../../security/THREAT_MODEL.md)과 [보안 요구 사항](../../security/SECURITY_REQUIREMENTS.md) (PR #11 병합).
- 이슈 #28: fastapi, starlette, python-multipart 를 지원되는 버전으로 맞추고 고정했다. 업데이트 전후 전체 테스트 결과가 같다.
- 점검 결과는 내용과 상관없이 항상 팀장에게 세션에서만 보고한다.

확인하지 못한 것:
- Windows 에서 EXE 빌드와 실행 (업로드 포함)
- FortiGate debug flow 묶음의 실제 장비 동작 (요구 사항 M1~M8, 배포 전 확인)

승인 필요:
- 취약점을 비공개로 받을 창구 (저장소 설정이 바뀔 수 있음)

다른 담당에 넘길 것:
- 팀장 / Windows EXE 빌드 확인 / 빌드한 EXE 에서 캡처 업로드와 PDF 내보내기 성공
- 팀장 / `licenses.txt` 에 starlette 와 annotated-doc(fastapi 가 요구) 추가 / 배포 구성과 목록이 일치
- 기능 개발 / README 의존성 표의 버전 / `requirements.txt` 와 일치 (README 를 고치는 다른 PR 과 겹쳐 여기서는 고치지 않음)
- 디자인 / 명령을 만들 수 없는 경우와 일부만 분석한 경우의 문구 / 요구 사항 C3, C6, M5~M7, H6, S5 가 화면 명세에 있음
- 기능 개발 / 명령·전달문 공용 함수 / 요구 사항 C, M, H 와 단위 테스트 통과
- 품질 검증 / 악의적인 글자 시험 파일 / 요구 사항의 확인 표가 모두 자동 시험으로 있음
