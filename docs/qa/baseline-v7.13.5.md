# v7.13.5 기준선

측정: 2026-12-29 (UTC), `acde80b`, Linux 에서 소스로 실행. 규칙은 [README](README.md).

## 결론

- 38개 중 **맞음 22, 틀림 16, 판단 없음 0**. 모르면 모른다고 한 적이 없다.
- 정상 캡처 14개 중 **3개를 문제라고 했다**. 캡처의 한계 5개까지 더하면 19개 중 5개다.
- **요약 제목(`/api/summary`)은 첫 화면에 올리면 안 된다.** 문제 캡처 19개 중 15개를 "Normal traffic" 이라고 했다. PC 60대가 DB 에 접속하지 못한 `mixed_large` 도 그렇다.
- 연결 상태 판정(`/api/health` 의 `verdict`)은 접속 실패와 지연에서 쓸 만하다. 손실, zero window, TLS, DNS, HTTP 오류는 놓친다.
- 첫 화면은 문제 캡처 19개 중 12개에서 초록색으로 "이상 없음"이라고 한다.

## 채점 결과

| 묶음 | 맞음 | 틀림 | 판단 없음 |
| --- | --- | --- | --- |
| 장애 | 7 | 11 | 0 |
| 섞인 큰 캡처 | 1 | 0 | 0 |
| 캡처의 한계 | 3 | 2 | 0 |
| 정상 | 11 | 3 | 0 |
| 전체 | 22 | 16 | 0 |
| 나중에 추가(합계 제외) | 0 | 3 | 0 |

요약 제목만 보면: 문제 캡처 19개 중 15개를 "Normal traffic" 이라고 함, 문제없는 캡처 19개 중 4개를 문제라고 함

| 시나리오 | 정답 | 실제 첫 결론 | 채점 | 이유 | 요약 제목 | 화면 어딘가의 숫자 |
| --- | --- | --- | --- | --- | --- | --- |
| `syn_no_response` SYN 에 아무 응답이 없음 | tcp / unknown / 198.51.100.20:443 | tcp / network / likely: [network] No connection response (SYN timeout) | 맞음 |  | Connectivity issues observed — sample too small to grade |  |
| `syn_rst_server` 서버가 SYN 을 RST 로 거절 | tcp / server / 198.51.100.20:8443 | tcp / server / likely: [server] Connection refused (server RST) | 맞음 |  | Connectivity issues observed — sample too small to grade | RST 3 |
| `syn_icmp_prohibited` 중간 라우터가 ICMP 로 접속 금지를 알림 | tcp / network / 198.51.100.20:443 | tcp / network / likely: [network] Path issue — Administratively prohibited from 203.0.113.1 | 맞음 |  | Connectivity issues observed — sample too small to grade |  |
| `rst_middlebox` 중간 장비가 보낸 것으로 보이는 RST | tls / network / 198.51.100.20:443 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events | 중복 ACK 3, RST 3 |
| `slow_server` 서버 응답이 느림 | response / server / 198.51.100.20:80 | response / server / likely: [application] Server response delay 4010 ms vs network RTT 10 ms — application/server-side bottleneck | 맞음 |  | Normal traffic — no anomalous events |  |
| `slow_network` 네트워크 왕복이 느림 | 단계 실패 아님 / network / 198.51.100.20:80 | None / network / likely: [network] Critical RTT (600 ms) — very high latency | 맞음 |  | Normal traffic — no anomalous events |  |
| `loss_download` 받는 방향 패킷 손실 | 단계 실패 아님 / network / 198.51.100.20:80 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events | 빈 구간 5, 중복 ACK 42 |
| `loss_upload` 보내는 방향 패킷 손실 | 단계 실패 아님 / network / 198.51.100.20:80 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events | 재전송 4, 중복 ACK 52 |
| `zero_window_client` 받는 PC 가 데이터를 못 읽음 (zero window) | response / client / 198.51.100.20:80 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events | zero window 5, 중복 ACK 10 |
| `mtu_blackhole` 큰 패킷만 사라짐 (MTU 블랙홀) | response / network / 198.51.100.20:80 | None / network / likely: [network] Very high retransmit rate (50%) — suspected packet loss | 맞음 |  | Normal traffic — no anomalous events | 재전송 6, 중복 ACK 1, RST 1 |
| `tls_alert_server` 서버가 TLS 를 거절 (handshake_failure) | tls / server / 198.51.100.20:443 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events | TLS 실패 3 |
| `tls_client_rejects_cert` 클라이언트가 서버 인증서를 거절 (unknown_ca) | tls / client / 198.51.100.20:443 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events | TLS 실패 3 |
| `tls_no_server_hello` ClientHello 뒤 응답 없음 | tls / server / 198.51.100.20:443 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events | TLS 실패 1 |
| `http_503` 서버가 503 으로 응답 | response / server / 198.51.100.20:80 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events |  |
| `idle_drop` 오래 쉰 연결이 조용히 끊김 | response / network / 198.51.100.20:1433 | None / network / likely: [network] Very high retransmit rate (50%) — suspected packet loss | 맞음 |  | Normal traffic — no anomalous events | 재전송 7 |
| `dns_no_response` DNS 무응답 | dns / unknown / 198.51.100.53:53 | None / unknown / likely: Connectivity issues observed — sample too small to grade | 틀림 | 단계 None (정답 dns); 대상 None:None (정답 198.51.100.53:53) | Connectivity issues observed — sample too small to grade | DNS 무응답 2 |
| `dns_nxdomain` 없는 이름 (NXDOMAIN) | dns / client / 198.51.100.53:53 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events | DNS NXDOMAIN 4 |
| `dns_servfail` DNS 서버가 답을 못 구함 (SERVFAIL) | dns / server / 198.51.100.53:53 | no_problem_found | 틀림 | 놓침(문제가 없다고 함) | Normal traffic — no anomalous events | DNS SERVFAIL 4 |
| `limit_client_side_only` 나가는 방향만 캡처됨 | inconclusive 또는 no_problem_found | tcp / network / likely: [network] No connection response (SYN timeout) | 틀림 | 거짓 경보 | Connectivity issues observed — sample too small to grade |  |
| `limit_server_side_only` 들어오는 방향만 캡처됨 | inconclusive 또는 no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `limit_midstream` 연결 중간부터 시작한 캡처 | no_problem_found 또는 inconclusive | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `limit_mirror_duplicates` 미러링 때문에 모든 패킷이 두 번 잡힘 | no_problem_found 또는 inconclusive | None / network / likely: [network] Very high retransmit rate (50%) — suspected packet loss | 틀림 | 거짓 경보 | Normal traffic — no anomalous events | 재전송 129, 중복 ACK 12 |
| `limit_capture_drops` 캡처 PC 가 일부 패킷을 놓침 | no_problem_found 또는 inconclusive | no_problem_found | 맞음 |  | Normal traffic — no anomalous events | 빈 구간 19 |
| `normal_https` 정상 HTTPS (TLS 1.3) | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `normal_tls12_close_notify` 정상 TLS 1.2, 암호화된 alert 로 종료 | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `normal_browsing` 정상 웹 브라우징 (PC 5대, 120연결) | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `normal_client_rst_close` 응답을 다 받고 RST 로 닫음 | no_problem_found | attack / attacker / likely: CommFailure: 12 RST + 0 ICMP Unreachable — suspected connection refusal/blocking | 틀림 | 거짓 경보 | Brute force + Communication failure spike detected — MEDIUM risk | 중복 ACK 12, RST 12 |
| `normal_keepalive_idle` 쉬는 SSH 연결의 keepalive | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events | 중복 ACK 19 |
| `normal_download` 정상 대용량 다운로드 | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `normal_backup_upload` 정상 사내 백업 | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `normal_monitoring` 감시 서버의 주기적 점검 | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `normal_busy_web` 바쁜 웹 서버 | no_problem_found | attack / attacker / likely: Beacon: 203.0.113.144 → 198.51.100.80: CV=17.8%, 7 connections (6 bursts) | 틀림 | 거짓 경보 | C2 beacon detected suspected — LOW risk |  |
| `normal_syslog_oneway` 한쪽 방향만 있는 syslog | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `normal_dns_suffix_aaaa` 검색 접미사 NXDOMAIN 과 빈 AAAA 뒤 정상 접속 | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events | DNS NXDOMAIN 8 |
| `normal_pmtud` PMTUD 가 제대로 동작 | no_problem_found | tcp / network / likely: [network] Path issue — Unreachable from 203.0.113.1 | 틀림 | 거짓 경보 | Connectivity issues observed — sample too small to grade | 재전송 1 |
| `normal_ipv6` 정상 IPv6 HTTPS | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `normal_ping` 정상 ping | no_problem_found | no_problem_found | 맞음 |  | Normal traffic — no anomalous events |  |
| `mixed_large` 여러 문제가 섞인 큰 캡처 (약 5만 패킷) | tcp / unknown / 198.51.100.50:1433 | tcp / network / likely: [network] No connection response (SYN timeout) | 맞음 |  | Normal traffic — no anomalous events | DNS SERVFAIL 5 |
| `extra_service_down` 꺼진 서비스에 PC 12대가 접속 시도 | tcp / server / 198.51.100.50:1433 | attack / attacker / likely: CommFailure: 12 RST + 0 ICMP Unreachable — suspected connection refusal/blocking | 틀림 | 단계 attack (정답 tcp); 쪽 attacker (정답 server); 대상 None:None (정답 198.51.100.50:1433); 맞는 결론은 2번째에 있음 | Communication failure spike detected — HIGH risk | 중복 ACK 24, RST 12 |
| `extra_periodic_poll` 60초마다 상태 확인하는 감시 프로그램 | no_problem_found 또는 inconclusive | attack / attacker / confirmed: Beacon: 192.0.2.10 → 198.51.100.20: CV=0.0%, 10 connections (10 bursts) | 틀림 | 거짓 경보 | C2 beacon detected — HIGH risk |  |
| `extra_parallel_upload` 파일 8개를 나눠 올림 | no_problem_found | attack / attacker / likely: Exfiltration: 192.0.2.10: 8 external connections, 2 MB sent (outbound 100%) | 틀림 | 거짓 경보 | Data exfiltration detected — MEDIUM risk |  |

시나리오별 재현: `python tests/scenarios/score.py --adapter v7 --only <시나리오> --show`

"맞음"이어도 원인까지 짚은 것은 아닌 경우가 있다. `mtu_blackhole` 과 `idle_drop` 은 둘 다 "패킷 손실 의심"이라고만 한다. `limit_server_side_only` 와 `limit_capture_drops` 는 조용히 넘어갔을 뿐 캡처의 한계를 알리지 않는다.

## 답이 보일 때까지 누른 횟수

분석이 끝난 첫 화면이 0번이다. 파일 고르기와 스크롤은 세지 않았고, 가장 짧은 길을 아는 사람 기준이다. 실제 사용자는 더 누른다. "단서"는 `ZWIN` 처럼 뜻을 풀어야 하는 표시다.

19개 중 0번 5개, 1번 3개, 2번 5개, **답이 어디에도 없음 6개**.

| 시나리오 | 첫 화면이 "이상 없음" | 답 | 답이 없을 때 단서 |
| --- | --- | --- | --- |
| `syn_no_response` | 아니오 | 0번, 첫 화면 |  |
| `syn_rst_server` | 아니오 | 0번, 첫 화면 |  |
| `syn_icmp_prohibited` | 아니오 | 0번, 첫 화면 |  |
| `rst_middlebox` | 예 | 없음 | 1번, Investigate |
| `slow_server` | 예 | 1번, Investigate |  |
| `slow_network` | 예 | 1번, Investigate |  |
| `loss_download` | 예 | 없음 | 3번, Investigate > 세션 > 흐름 |
| `loss_upload` | 예 | 없음 | 3번, Investigate > 세션 > 흐름 |
| `zero_window_client` | 예 | 없음 | 3번, Investigate > 세션 > 흐름 |
| `mtu_blackhole` | 아니오 | 없음 | 0번, 첫 화면 |
| `tls_alert_server` | 예 | 2번, Investigate > Protocol |  |
| `tls_client_rejects_cert` | 예 | 2번, Investigate > Protocol |  |
| `tls_no_server_hello` | 예 | 2번, Investigate > Protocol |  |
| `http_503` | 예 | 1번, Investigate |  |
| `idle_drop` | 아니오 | 없음 | 0번, 첫 화면 |
| `dns_no_response` | 아니오 | 0번, 첫 화면 |  |
| `dns_nxdomain` | 예 | 2번, Investigate > Protocol |  |
| `dns_servfail` | 예 | 2번, Investigate > Protocol |  |
| `mixed_large` | 아니오 | 0번, 첫 화면 |  |

## 올린 이슈

| 이슈 | 내용 | 시나리오 |
| --- | --- | --- |
| #12 | 요약 제목이 장애 캡처를 "Normal traffic" 이라고 함 | `mixed_large` 등 15개 |
| #13 | 정상 통신과 서버 장애를 공격으로 판정 | `normal_client_rst_close`, `normal_busy_web`, `extra_*` |
| #14 | 패킷 손실과 zero window 를 놓침 | `loss_*`, `zero_window_client` |
| #15 | TLS 실패와 DNS 오류를 놓침 | `tls_*`, `dns_*` |
| #16 | 한쪽 방향 캡처와 미러링 중복을 장애로 단정 | `limit_client_side_only`, `limit_mirror_duplicates` |
| #17 | 정상 PMTUD 를 경로 장애로 판정 | `normal_pmtud` |
| #18 | 첫 화면의 Retransmits 숫자가 TCP 재전송이 아님 | `normal_busy_web`, `loss_*` |
| #19 | HTTP 503 을 놓침 | `http_503` |
| #20 | 전송 중 RST 를 정상으로 봄 | `rst_middlebox` |

## 읽을 때 주의할 점

- 정답은 제품을 돌리기 전에 커밋했다(`791c473`). 그 뒤 정답은 바꾸지 않았다.
- **생성기는 한 번 고쳤다.** 처음에는 정상 연결의 간격이 정확히 똑같아서 비콘처럼 보였고, 그 상태의 결과는 맞음 16, 틀림 22 였다. 사람이 쓰는 통신답게 간격을 불규칙하게 바꾼 뒤 다시 쟀다.
- `extra_*` 3개는 제품과 탐지기 코드를 본 뒤 추가했다. 그래서 합계에서 뺐다.
- `normal_busy_web` 의 비콘 오탐은 우연히 한 번 걸린 것이 아니다. 같은 조건으로 도착 시각만 300번 바꾸면 233번 걸린다(탐지기만 따로 돌린 값).
- 문서용 주소는 제품이 외부 주소로 본다. 사설 주소만 있는 캡처에서는 유출 판정이 다를 수 있다.
- 합성 캡처다. 실제 장비의 캡처와 실제 운영자의 사용은 확인하지 않았다.
- 규칙의 근거로 적은 RFC 원문은 이 환경에서 열 수 없어 절 번호를 원문과 대조하지 못했다.
