# WireBoard 제품 정의

상태: 초안 (2026-12-30). 화면 방향은 제품 소유자 승인 전이다.
표기: [확인] 코드에서 확인 / [조사] 공개 자료 / [가설] 아직 검증 안 됨

## 한 문장

캡처 파일을 넣으면 **어느 단계에서, 어느 쪽이 실패했는지**를 증거 패킷, 다음에 할 일과 함께 **첫 화면 하나**에 보여 주는 장애 분석 도구.

판단 기준: 사용자가 답을 찾으러 탭을 돌아다녀야 하면 실패다.

## 누가, 언제 쓰나

방화벽·네트워크 운영자가 장애 신고를 받고 캡처를 뜬 직후. 시간이 없고, 결과를 다른 팀(서버, 통신사, 제조사)에 넘겨야 할 때가 많다. [가설: 실제 운영자 관찰로 확인 필요]

| 사용자의 질문 | 캡처에서 답이 되는 증거 | 한 지점 캡처로 알 수 없는 것 |
| --- | --- | --- |
| 왜 접속이 안 되나 | SYN 무응답, RST, ICMP 오류 | 응답이 없을 때 어디서 버려졌는지 |
| 느린데 네트워크인가 서버인가 | 왕복 시간과 서버 응답 시간 비교, 재전송, zero window | 서버가 느린 이유, 손실이 난 구간 |
| 왜 가끔 끊기나 | 끊긴 시각, 끊은 쪽, 정상 연결과의 차이 | 캡처 시간 밖의 일 |
| 방화벽 정책·NAT·경로 문제인가 | 들어온 쪽과 나간 쪽 비교, 한쪽 방향만 보이는 통신 | 차단 이유 (debug flow 에 있다) |
| 연결은 되는데 큰 데이터에서 멈추나 (MTU) | 연결 성공 뒤 큰 패킷만 재전송 | 어느 구간인지 |
| TLS·DNS 가 문제인가 | 멈춘 단계, alert, 무응답·NXDOMAIN·SERVFAIL 구분 | TLS 1.3 의 암호화된 오류, SERVFAIL 원인 |

질문 순서는 추정이다. 빈도를 직접 잰 공개 자료는 찾지 못했다. [조사]

## 지금 무엇이 문제인가 [확인, v7.13.5]

1. **답을 계산해 놓고 보여 주지 않는다.** `/api/summary` 는 위험 등급, 근거, 원인 설명, 권장 조치를 만든다. 이를 그리는 `NarrativeSummary.tsx` 는 어디서도 불러오지 않는다. `App.tsx` 는 `risk_level` 한 단어만 최근 목록에 쓴다. 전체 내용은 PDF 에만 있다.
2. **"네트워크인가 서버인가" 판정이 숨어 있다.** Investigate > Health Diagnostics 까지 들어가야 나온다.
3. **화면이 질문이 아니라 데이터 종류로 나뉜다.** Traffic, Protocol, GeoIP, YARA 등. 사용자가 어디를 볼지 알아야 한다.
4. **첫 화면이 숫자 세기다.** 무응답, 재전송, RST 개수가 무슨 뜻인지는 사용자가 합쳐서 판단한다.

그래서 새 기능보다 **이미 있는 답을 맞는지 검증하고, 앞으로 꺼내는 일**이 먼저다.

## 첫 화면이 담을 것

위에서 아래로 읽으면 끝나야 한다.

1. **결론 한 문장.** 예: "192.0.2.10 → 198.51.100.20:443 접속 실패. 서버 쪽에서 응답이 없습니다."
2. **실패한 단계.** `DNS → TCP 연결 → TLS → 서버 응답 → 종료` 중 어디까지 됐고 어디서 멈췄나.
3. **확실한 정도와 이유.** 확인됨 / 가능성 높음 / 판단 불가.
4. **증거 패킷 3~6개.** 누르면 그 패킷으로 바로 간다.
5. **이 캡처로 알 수 없는 것.**
6. **다음에 할 일.** 해당 주소가 채워진 복사용 명령.
7. **넘겨줄 내용 복사.** 결론, 주소·포트, 시각과 시간대, 증거, 요청 사항.

영향이 큰 순서로 다른 문제는 그 아래 한 줄씩. 기존 패널은 증거를 볼 때 여는 곳으로 남긴다.

## 지킬 원칙

- **모르면 모른다고 한다.** "문제를 찾지 못함"과 "판단 불가"도 정상 결과다. 틀린 단정은 답이 없는 것보다 나쁘다.
- **캡처의 한계를 먼저 본다.** 중간부터 시작한 캡처, 오프로딩으로 빠진 패킷, 미러링 중복은 가짜 재전송·무응답을 만든다. [조사]
- **판정은 규칙으로 한다.** LLM 은 판정에 쓰지 않는다. 기존 로컬 LLM 초안은 기본 꺼짐을 유지한다.
- **보안 탐지보다 장애 분석이 먼저다.** GeoIP, YARA, 공격 탐지는 지우지 않되 첫 화면을 차지하지 않는다.
- **캡처는 PC 밖으로 나가지 않는다.** 외부 글꼴·CDN 도 쓰지 않는다.

## 단계

| 버전 | 목표 | 끝났다고 보는 기준 |
| --- | --- | --- |
| v7.14.0 | 첫 화면에서 답이 보인다 | 아래 정답 시나리오 통과, 화면 방향 승인 |
| v7.15.0 | 바로 조치하고 넘길 수 있다 (다음 명령, 전달문) | 전달문만 읽고 다른 사람이 상황을 이해 |
| v8.0.0 | 한 지점의 한계를 넘는다 (FortiGate debug flow 읽기, 두 지점 비교) | 차단 이유와 버려진 구간을 짚음. 착수 여부는 v7.15.0 뒤 결정 |

## 성공을 재는 법

- 정답을 아는 합성 캡처로 시험한다: 장애별 시나리오와 **정상 캡처**.
- 첫 화면의 첫 결론이 정답과 맞는 비율. 정상 캡처에서 문제라고 한 횟수(목표 0).
- 답을 보기까지 누른 횟수(목표 0)와 걸린 시간. 현재 값부터 잰다.
- 실제 운영자가 쓰는 모습을 관찰한다. 합성 시험만으로는 쓸모를 증명할 수 없다.

## 진단 결과 약속 (디자인과 개발이 같이 쓰는 형태)

```json
{
  "status": "problem | no_problem_found | inconclusive",
  "capture_limits": ["..."],
  "findings": [{
    "title": "결론 한 문장",
    "failed_stage": "dns | tcp | tls | response | teardown | null",
    "side": "client | server | network | unknown",
    "confidence": "confirmed | likely | inconclusive",
    "why": ["근거 문장"],
    "endpoints": {"src": "", "sport": 0, "dst": "", "dport": 0, "proto": ""},
    "stages": [{"name": "tcp", "result": "ok | failed | not_seen | unknown"}],
    "evidence": [{"session_id": "", "packet_index": 0, "note": ""}],
    "cannot_tell": ["..."],
    "next_steps": [{"text": "", "command": ""}],
    "affected_sessions": 0
  }]
}
```

바꿔야 하면 이슈에서 합의하고 이 문서를 같은 PR 에서 고친다.

## 참고 자료

- Fortinet, 차단된 트래픽 초기 점검: https://community.fortinet.com/fortigate-3/troubleshooting-tip-initial-troubleshooting-steps-for-traffic-blocked-by-fortigate-93109
- Fortinet, debug flow 차단 사유: https://community.fortinet.com/fortigate-3/troubleshooting-tip-common-drop-reasons-when-using-diagnose-debug-flow-commands-for-troubleshooting-and-possible-solutions-92826
- Wireshark Expert Info 의 한계: https://www.wireshark.org/docs/wsug_html_chunked/ChAdvExpert.html
- 느린 응답 분석: https://qacafe.com/resources/slow-application-troubleshooting-with-packet-captures
- 캡처가 사실과 다를 수 있는 이유: https://learn.microsoft.com/en-us/archive/blogs/nettracer/is-it-real-or-matrix-some-facts-about-network-traces
