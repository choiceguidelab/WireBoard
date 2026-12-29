# 올릴 이슈 (v7.13.5 오판)

GitHub 쓰기 권한이 없어(HTTP 403) 올리지 못했다. 제목마다 이슈 하나이고 라벨은 모두 `type:bug`, `agent:dev` 다. 올린 뒤 이 파일은 지운다.

---

# 1. 요약 제목이 장애 캡처를 "Normal traffic" 이라고 함

이슈 #3 의 정답 시나리오로 v7.13.5 를 채점하다 찾았다. 합성 자료와 문서용 주소만 썼다.

## 버전
v7.13.5 (`acde80b`)

## 다시 만드는 법 (합성 자료)
`mixed_large`: 정상 1500연결 사이에서 PC 60대가 198.51.100.50:1433 에 접속하지 못한다(SYN 무응답).
`slow_server`, `slow_network`, `mtu_blackhole`, `idle_drop` 도 같다.

채점 도구와 시나리오는 #3 의 PR 에 들어간다. 실행: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

## 기대한 결과 / 실제 결과
- 기대: 요약 제목이 60대의 접속 실패를 말한다.
- 실제: `/api/summary` 제목이 "Normal traffic — no anomalous events", 등급 CLEAN. 같은 캡처의 `/api/health` 판정은 "NETWORK problem — 60 session(s)" 로 맞다. 두 답이 서로 반대다. 문제 캡처 19개 중 15개에서 제목이 정상이라고 했다.

## 원인으로 보이는 곳
- `backend/services/narrative/summary_builder.py:197-203` 실패 비율이 10% 아래면 CLEAN. 60/3066 은 2% 다.
- `summary_builder.py:109, 178` 세션이 8개보다 적으면 무조건 CLEAN.
- `summary_builder.py:456-457` CLEAN 이면 `health.verdict` 를 보지 않고 "Normal traffic" 이라고 쓴다.

## 완료 기준
- [ ] `verdict.side` 가 none 이 아니면 제목이 정상이라고 하지 않는다
- [ ] 비율이 아니라 영향 받은 대상과 수로 말한다
- [ ] #4 의 첫 결론은 이 제목을 그대로 쓰지 않는다

---

# 2. 정상 통신과 서버 장애를 공격으로 판정하고 피해 PC 를 공격자로 적음

이슈 #3 의 정답 시나리오로 v7.13.5 를 채점하다 찾았다. 합성 자료와 문서용 주소만 썼다.

## 버전
v7.13.5 (`acde80b`)

## 다시 만드는 법 (합성 자료)
- `normal_client_rst_close`: 200 OK 를 다 받고 RST 로 닫는 연결 12개
- `normal_busy_web`: 클라이언트 200대, 불규칙한 1000연결, 모두 200 OK
- `extra_periodic_poll`: 60초마다 상태 확인 10번, 모두 200 OK
- `extra_parallel_upload`: 연결 8개로 2.3MB 업로드
- `extra_service_down`: 꺼진 서비스가 PC 12대를 RST 로 거절

채점 도구와 시나리오는 #3 의 PR 에 들어간다. 실행: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

## 기대한 결과 / 실제 결과
- 기대: 앞의 넷은 문제없음, 마지막은 서버가 접속을 거절함.
- 실제: 차례대로 Brute force + Communication failure(MEDIUM), C2 beacon(LOW), C2 beacon(HIGH, confidence 90%), Data exfiltration(MEDIUM), Communication failure(HIGH). 앞의 넷은 정상 PC 를 `attacker_ips` 에 넣고, 계정 잠금·PC 격리를 권한다. 서비스 장애에는 "Block the detected attacker IPs at the firewall" 을 권한다.

`normal_busy_web` 과 같은 조건으로 도착 시각만 300번 바꿔 보니 233번 비콘으로 판정했다(low 184, medium 44, high 5).

## 원인으로 보이는 곳
- `attack_detector/bruteforce_detector.py:21` 응답을 다 받은 연결도 RST 가 있으면 로그인 실패로 센다.
- `attack_detector/comm_failure_detector.py:35-37` 정상 종료 RST 와 접속 거절을 구분하지 않는다.
- `attack_detector/beacon_detector.py:8, 11` 표본 5개, CV 20% 까지 허용. 여러 쌍을 검사하면 우연히 걸린다.
- `attack_detector/exfiltration_detector.py:12, 49` 연결 6개와 1MB 면 유출로 본다.

## 완료 기준
- [ ] 위 정상 시나리오에서 공격 판정 0
- [ ] `extra_service_down` 의 첫 결론이 서버의 접속 거절
- [ ] 공격 추정은 장애 결론보다 앞에 오지 않는다

---

# 3. 패킷 손실과 zero window 를 놓치고 "이상 없음" 이라고 함

이슈 #3 의 정답 시나리오로 v7.13.5 를 채점하다 찾았다. 합성 자료와 문서용 주소만 썼다.

## 버전
v7.13.5 (`acde80b`)

## 다시 만드는 법 (합성 자료)
- `loss_upload`: 1000조각 중 50조각 손실, 중복 ACK 뒤 재전송
- `loss_download`: 1000조각 중 40조각이 비고 늦게 도착
- `zero_window_client`: 받는 PC 가 window 0 으로 5초씩 세 번 멈춤

채점 도구와 시나리오는 #3 의 PR 에 들어간다. 실행: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

## 기대한 결과 / 실제 결과
- 기대: 앞의 둘은 네트워크 손실, 마지막은 받는 쪽이 못 읽음.
- 실제: 세 경우 모두 판정이 "sessions look healthy", 점수 100, 첫 화면은 "✓ No sessions with connection delays or anomalies detected."

## 원인으로 보이는 곳
- `services/parser/pcap_parser.py:33` 연결마다 앞의 200패킷만 저장한다. 뒤의 손실은 볼 수 없다.
- `services/analytics/network_health.py:176-183` 재전송 5% 이하는 무시한다. 5% 가까운 손실도 처리량을 크게 떨어뜨린다.
- `network_health.py:109-121` 같은 seq 가 두 번 보일 때만 재전송으로 센다. 캡처 지점 앞에서 사라진 조각은 빈 구간과 중복 ACK 로만 보인다.
- zero window 는 `tcp_expert.py` 가 세지만 판정에 쓰지 않는다.

## 완료 기준
- [ ] 세 시나리오 통과
- [ ] `limit_capture_drops`, `limit_mirror_duplicates` 를 손실이라고 하지 않는다
- [ ] 200패킷에서 잘린 연결은 못 본 구간이 있다고 알린다

---

# 4. TLS 실패와 DNS 오류가 판정에 들어가지 않아 첫 화면이 "이상 없음" 이라고 함

이슈 #3 의 정답 시나리오로 v7.13.5 를 채점하다 찾았다. 합성 자료와 문서용 주소만 썼다.

## 버전
v7.13.5 (`acde80b`)

## 다시 만드는 법 (합성 자료)
`tls_alert_server`, `tls_client_rejects_cert`, `tls_no_server_hello`, `dns_servfail`, `dns_nxdomain`, `dns_no_response`

채점 도구와 시나리오는 #3 의 PR 에 들어간다. 실행: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

## 기대한 결과 / 실제 결과
- 기대: 실패 단계가 TLS 또는 DNS 라고 말한다.
- 실제: 앞의 다섯은 판정이 healthy 이고 첫 화면이 "이상 없음". `dns_no_response` 는 "Connectivity issues observed" 라고만 하고 DNS 라는 말이 없다. 정확한 답(`alert: handshake_failure`, `SERVFAIL`)은 이미 Investigate > Protocol 에 있다(2번 클릭).

## 원인으로 보이는 곳
- `services/analytics/network_health.py:283-319` UDP 는 응답이 있기만 하면 정상으로 본다. DNS 응답 코드를 보지 않는다.
- `tls_enricher.py` 의 `tls_handshake=failed` 와 `dns_matcher.py` 결과를 `network_health.analyze` 가 쓰지 않는다.

## 완료 기준
- [ ] 여섯 시나리오 통과
- [ ] 무응답, NXDOMAIN, SERVFAIL 을 구분한다
- [ ] `normal_dns_suffix_aaaa`, `normal_tls12_close_notify` 는 문제없음

---

# 5. 한쪽 방향 캡처는 접속 실패로, 미러링 중복은 손실로 단정함

이슈 #3 의 정답 시나리오로 v7.13.5 를 채점하다 찾았다. 합성 자료와 문서용 주소만 썼다.

## 버전
v7.13.5 (`acde80b`)

## 다시 만드는 법 (합성 자료)
- `limit_client_side_only`: 정상 연결에서 나가는 패킷만 캡처
- `limit_mirror_duplicates`: 정상 연결의 모든 패킷이 4마이크로초 간격으로 두 번 잡힘

채점 도구와 시나리오는 #3 의 PR 에 들어간다. 실행: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

## 기대한 결과 / 실제 결과
- 기대: 캡처의 한계로 판단 불가, 또는 문제를 찾지 못함.
- 실제: "No connection response (SYN timeout)" 과 "Very high retransmit rate (50%) — suspected packet loss". 둘 다 NETWORK problem 판정.

## 원인으로 보이는 곳
- `services/analytics/network_health.py:104-105` 반대 방향 패킷이 없으면 TIMEOUT. 클라이언트의 ACK 번호가 커지는 것(응답을 받았다는 증거)을 보지 않는다.
- `network_health.py:109-121` IP ID 와 간격을 보지 않아 복제된 패킷을 재전송으로 센다.
- `network_health.py:471-498` 캡처 품질 경고에 두 경우가 없다.

## 완료 기준
- [ ] 두 시나리오에서 문제라고 하지 않는다
- [ ] `capture_limits` 에 이유를 적는다
- [ ] `syn_no_response` 는 계속 맞는다

---

# 6. 정상 PMTUD 를 경로 장애로 판정함

이슈 #3 의 정답 시나리오로 v7.13.5 를 채점하다 찾았다. 합성 자료와 문서용 주소만 썼다.

## 버전
v7.13.5 (`acde80b`)

## 다시 만드는 법 (합성 자료)
`normal_pmtud`: ICMP type 3 code 4 를 받고 조각을 1360 으로 줄여 바로 200 OK 를 받는다.

채점 도구와 시나리오는 #3 의 PR 에 들어간다. 실행: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

## 기대한 결과 / 실제 결과
- 기대: 문제없음. RFC 1191 의 정상 동작이다.
- 실제: "Path issue — Unreachable from 203.0.113.1", NETWORK problem 판정. ICMP 자체도 "No UDP response" 문제 세션으로 나온다.

## 원인으로 보이는 곳
- `services/parser/pcap_parser.py:49-65` code 4(fragmentation needed)에 이름이 없어 `unreachable` 이 된다.
- `services/analytics/network_health.py:403-417` 연결이 성공했어도 ICMP 가 있으면 path_issue 로 바꾼다.
- `network_health.py:390-391` ICMP 를 UDP 로 분석해 답이 없다고 감점한다.

## 완료 기준
- [ ] `normal_pmtud` 통과
- [ ] ICMP 오류 메시지는 무응답 세션으로 세지 않는다
- [ ] `syn_icmp_prohibited` 는 계속 맞는다

---

# 7. 첫 화면의 Retransmits 숫자가 TCP 재전송이 아님

이슈 #3 의 정답 시나리오로 v7.13.5 를 채점하다 찾았다. 합성 자료와 문서용 주소만 썼다.

## 버전
v7.13.5 (`acde80b`)

## 다시 만드는 법 (합성 자료)
| 시나리오 | 화면 | tshark |
| --- | --- | --- |
| `normal_busy_web` | 801 | 0 |
| `normal_browsing` | 166 | 0 |
| `loss_upload` | 0 | 50 |
| `loss_download` | 0 | 40 |

채점 도구와 시나리오는 #3 의 PR 에 들어간다. 실행: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

## 기대한 결과 / 실제 결과
- 기대: 재전송된 TCP 조각의 수.
- 실제: 정상일 때 크고 손실일 때 0 이다.

## 원인으로 보이는 곳
`services/analytics/rst_analyzer.py:39-42` 출발지·목적지·포트가 같은 세션이 30초 안에 또 나오면 재전송으로 센다. 새 연결이나 DNS 질의일 뿐이다.

## 완료 기준
- [ ] 정상 시나리오에서 0
- [ ] 손실 시나리오에서 tshark 와 비슷한 값, 또는 숫자를 숨긴다

---

# 8. 캡처 파일의 HTTP 상태 코드를 세지 않아 503 장애를 놓침

이슈 #3 의 정답 시나리오로 v7.13.5 를 채점하다 찾았다. 합성 자료와 문서용 주소만 썼다.

## 버전
v7.13.5 (`acde80b`)

## 다시 만드는 법 (합성 자료)
`http_503`: 요청 네 번이 모두 503.

채점 도구와 시나리오는 #3 의 PR 에 들어간다. 실행: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

## 기대한 결과 / 실제 결과
- 기대: 서버가 503 으로 답한다고 말한다.
- 실제: HTTP Status 그래프가 전부 0, 판정은 healthy, 첫 화면은 "이상 없음". 200 OK 만 있는 캡처도 그래프가 0 이다.

## 원인으로 보이는 곳
`services/analytics/http_status_analyzer.py:35` 는 `meta.status_code` 를 읽는데 이 값은 HAR 파서만 넣는다. 캡처 파일 파서는 넣지 않는다.

## 완료 기준
- [ ] 평문 HTTP 캡처에서 상태 코드가 세어진다
- [ ] `http_503` 통과

---

# 9. 데이터 전송 중 RST 로 끊긴 연결을 정상으로 봄

이슈 #3 의 정답 시나리오로 v7.13.5 를 채점하다 찾았다. 합성 자료와 문서용 주소만 썼다.

## 버전
v7.13.5 (`acde80b`)

## 다시 만드는 법 (합성 자료)
`rst_middlebox`: 서버까지 40ms 인데 ClientHello 4ms 뒤 TTL 과 IP ID 가 다른 RST 가 오고, 그 뒤 진짜 서버의 응답이 도착한다. 세 번 모두 같다.

채점 도구와 시나리오는 #3 의 PR 에 들어간다. 실행: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

## 기대한 결과 / 실제 결과
- 기대: TLS 단계에서 끊김. 중간 장비가 보냈을 가능성 높음(단정하지 않음).
- 실제: 판정은 healthy, 요약은 "Normal traffic", 첫 화면은 "이상 없음".

## 원인으로 보이는 곳
- `services/analytics/network_health.py:185-188, 200` RST 로 끊기면 20점을 빼는데 80점부터 Healthy 라서 문제 목록에 나오지 않는다.
- `network_health.py:215-227` 이런 연결은 `indeterminate` 가 되고 전체 판정에서 빠진다(`446`).
- RST 의 TTL 과 IP ID 를 비교하지 않는다.

## 완료 기준
- [ ] `rst_middlebox` 에서 문제라고 하고, 서버가 끊었다고 단정하지 않는다
- [ ] `normal_client_rst_close` 는 문제없음
