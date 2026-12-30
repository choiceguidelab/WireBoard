# 진단 API

`GET /api/diagnosis/{upload_id}` (헤더 `X-Upload-Token`)

캡처 전체를 읽어 "어느 단계에서, 어느 쪽이 실패했는지"를 결론 목록으로 돌려준다. `/api/analyze` 를 먼저 부르지 않아도 된다.

`/api/analyze` 의 공격 탐지는 대상 IP 하나(지정하지 않으면 가장 자주 나온 IP)의 세션만 본다. 이 API 는 **모든 세션**을 본다.

## 응답

```json
{
  "status": "problem",
  "capture_limits": ["TCP 연결 3개는 캡처 전에 시작돼 연결 과정과 왕복 시간을 볼 수 없습니다."],
  "coverage": {"sessions": 120, "judged": 118, "not_judged": 2},
  "findings": [{
    "kind": "tcp_no_response",
    "category": "failure",
    "title": "192.0.2.10 → 198.51.100.20:443 접속 실패. 연결 요청에 응답이 없습니다.",
    "failed_stage": "tcp",
    "side": "unknown",
    "confidence": "confirmed",
    "why": ["연결 요청(SYN)을 4번 보냈지만 수락도 거부도 없습니다."],
    "endpoints": {"src": "192.0.2.10", "sport": 50000, "dst": "198.51.100.20", "dport": 443, "proto": "TCP"},
    "stages": [{"name": "dns", "result": "not_seen"}, {"name": "tcp", "result": "failed"}, {"name": "tls", "result": "not_seen"}, {"name": "response", "result": "not_seen"}, {"name": "teardown", "result": "not_seen"}],
    "evidence": [{"session_id": "…", "packet_index": 0, "note": "연결 요청"}],
    "cannot_tell": ["어디서 버려졌는지(방화벽, 경로, 서버). …"],
    "next_steps": [{"text": "클라이언트(Windows)에서 같은 접속을 다시 확인", "command": "Test-NetConnection -ComputerName 198.51.100.20 -Port 443"}],
    "affected_sessions": 1
  }]
}
```

## 값의 뜻

| 필드 | 뜻 |
| --- | --- |
| `status` | `problem`: 확인됨 또는 가능성 높음인 장애가 있다. `no_problem_found`: 판단할 수 있는 통신을 봤고 장애가 없다. `inconclusive`: 근거가 모자란다. 이유는 `capture_limits` 나 판단 불가 결론에 있다. |
| `confidence` | 제목 문장이 맞을 확실함. `confirmed` 는 패킷에 직접 증거가 있을 때만 쓴다. |
| `side` | 패킷으로 가리킬 수 있는 쪽. 증거가 없으면 `unknown`. 무응답은 어디서 버려졌는지 한 지점 캡처로 알 수 없어 `unknown` 이다. TLS 거절에서는 **거절을 보낸 쪽**이며 고칠 쪽이라는 뜻이 아니다. 알림의 TTL 이 그쪽의 앞선 패킷과 같을 때만 적는다. |
| `stages` | 항상 다섯 단계. `not_seen` = 그 단계의 패킷이 캡처에 없음, `unknown` = 있지만 판단할 수 없음 |
| `packet_index` | 그 세션 안의 순번(0부터). `/api/flow/{upload_id}?session_id=` 의 `packets` 순서와 같다. |
| `endpoints` | `src` 가 접속을 시작한 쪽. 여러 연결을 묶어 포트가 하나가 아니면 `sport` 나 `dport` 가 0 |
| `kind` | 바뀌지 않는 원인 코드. 화면과 시험은 제목 문장 대신 이 값을 쓴다. |
| `category` | `failure` = 장애. `security` = 공격 탐지기의 신호. 정상 업무와 구분할 근거가 없어 항상 `inconclusive` 이고 **`status` 를 바꾸지 않는다.** 그래서 `no_problem_found` 여도 들어 있을 수 있다. |
| `coverage` | 판단한 세션과 근거가 모자란 세션 수. ICMP 와 원래 답이 없을 수 있는 UDP 는 둘 다에서 빠진다. |

`kind`, `category`, `coverage` 는 제품 정의의 '진단 결과 약속'에 더한 것이다.

순서: 장애(확인됨·가능성 높음) → 판단 불가 → 보안 신호. 장애 안에서는 아예 못 쓰는 문제, 쓰다가 실패한 문제, 느린 문제 순이고 같으면 영향받은 세션이 많은 순이다.

## 단정하지 않기 위한 규칙

| 겉모양 | 처리 |
| --- | --- |
| 같은 패킷이 10ms 안에 또 보임 | 재전송이 아니라 중복 캡처(미러링, `any` 인터페이스)로 보고 뺀다 |
| SYN-ACK 가 안 보이는데 클라이언트가 계속 진행 | 접속 실패가 아니라 한쪽 방향 캡처 |
| 상대가 받았다고 한 데이터가 캡처에 없음 | 캡처가 놓친 것. 서버 무응답이라고 하지 않는다 |
| 서버 주소에서 온 RST | TTL 을 서버의 다른 패킷과 비교한다. 다르면 중간 장비, 비교할 것이 없으면 `likely` 까지만 |
| 서버의 RST 뒤에 서버 패킷이 또 옴 | 끊은 쪽은 더 보내지 않는다. 서버가 끊었다고 하지 않고, TTL 도 다르면 중간 장비로 본다. 어느 장비인지는 확정하지 않는다 |
| 요청 직후 캡처가 끝남 | 3초를 기다리지 못했으면 무응답이라고 하지 않는다 |
| 캡처 전에 시작된 연결의 느린 답 | 네트워크 시간과 비교할 수 없어 `inconclusive` |
| 재전송 | 3번 이상이고 5%를 넘거나, 10번 이상이고 2%를 넘을 때만 결론으로 낸다. 긴 통신은 낮은 비율도 속도를 크게 떨어뜨린다 |
| 핑만 있음 | 답이 모두 오면 문제없음. 단, 서비스 접속은 확인하지 못했다고 적는다. 답이 빠졌으면 판단 불가 |
| 답이 없는 프로토콜(syslog 등)만 있음 | 판단 불가. 중간에서 막혀도 똑같이 보인다 |
| 배경 NXDOMAIN (wpad, 역방향, 검색 접미사) | 결론에서 뺀다 |

기준값은 `backend/services/diagnosis/model.py` 와 `engine.py` 위쪽에 있다. 실제 장비 캡처로 맞춘 값이 아니므로 검증 결과에 따라 바뀔 수 있다.

## 알려진 한계

- 긴 연결은 파서가 앞 200개 패킷만 저장한다. 그 뒤는 데이터 패킷 수와 재전송 수만 센다(연결당 고정된 메모리). 멈춤, 느린 응답, 강제 종료는 못 보고 `capture_limits` 에 적는다.
- NAT 앞뒤가 함께 잡힌 캡처에서는 같은 실패가 주소가 다른 결론 두 개로 나온다.
- 암호화된 뒤의 내용(HTTP 오류 코드, TLS 1.3 오류 이유)은 볼 수 없다.
- 도메인 이름은 캡처에서 온 값이다. 명령에는 안전한 글자로만 된 이름을 넣고, 아니면 뺀다.
