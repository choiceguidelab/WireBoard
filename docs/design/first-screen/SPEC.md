# 시안 C 구현 명세

상태: **확정** (2026-12-30). 겉모습은 [`mockups.html`](mockups.html)의 `#C/...`를 따른다. 자료는 `docs/diagnosis-api.md`(PR #21, `ef5dc55`에서 확인)의 응답을 쓴다.

| 결정 | 내용 | 결정한 사람 |
| --- | --- | --- |
| 화면 방향 | 시안 C, 신고 대조표 | 제품 소유자 |
| 언어 | 한국어와 영어 둘 다 | 제품 소유자 |
| 배치 | 공백을 줄인 새 배치 (`b89602f`) | 제품 소유자 (팀장이 전달) |
| 다음에 할 일 | FortiGate 명령을 먼저, 서버의 tcpdump를 그다음 | 제품 소유자 (팀장이 전달) |

문서와 시안이 다르면 이 문서를 따른다.

## 화면 구조

```
머리글   파일 이름 · 연결 수 · 캡처 시각(시간대)      [전체 패킷] [통계와 도구] [내보내기] [새 파일] [English/한국어]
한계 띠  캡처 전체에 걸린 한계가 있을 때만
신고 칸  신고받은 주소나 이름 [        ]  문제 n건
왼쪽     통신 표: 누가 → 어디로 | DNS | TCP 연결 | TLS | 서버 응답 | 종료
         언제 일어났나 (시간 띠)
         어디서 멈췄나 (패킷 그림) | 정상 연결과 비교
오른쪽   결론 → 어느 쪽·확실한 정도·범위·시각 → 알 수 없는 것 → 다음 할 일 → 넘겨줄 내용(미리보기, 복사)
```

- 파일을 올리면 첫 줄을 자동으로 고른다. 아무것도 누르지 않아도 답이 보여야 한다.

### 작은 화면에서 먼저 보일 순서

1280×720에서 스크롤하지 않고 아래 1~7이 보여야 한다. 두 언어 모두 시안에서 확인했다.

1. 결론 (일부만 분석했으면 그 표시까지)
2. 어느 쪽, 확실한 정도, 범위, 시각
3. 이 캡처로 알 수 없는 것
4. 표에서 고른 줄과 다른 문제 줄
5. 첫 번째 다음 할 일의 명령 전체, 안내 문구, 끄는 명령
6. 넘겨줄 내용의 복사 단추
7. 신고 칸

그다음은 스크롤해서 본다: 전달문 전체, 시간 띠, 두 번째 명령, 패킷 그림과 비교.

| 창 크기 | 바뀌는 것 |
| --- | --- |
| 높이 800px 이하 | 전달문을 첫 명령 바로 아래로 올리고 미리보기는 세 줄 높이(안에서 스크롤). 두 번째 명령은 그 아래 |
| 너비 1101~1340px | 왼쪽과 오른쪽을 같은 너비로. debug flow 묶음이 두 칸으로 유지되게 한다 |
| 너비 1100px 이하 | 한 줄로 쌓는다. 표 → 답 → 시간 띠 → 패킷 그림 |

### 공백을 남기지 않는 규칙

- 왼쪽과 오른쪽은 창 높이를 끝까지 쓴다. 표와 시간 띠는 내용만큼, 패킷 그림과 전달문이 남는 높이를 가져간다.
- 표가 창 높이의 절반을 넘으면 표 안에서 스크롤한다. 아래 두 칸이 밀려나지 않게 한다.
- 패킷 그림은 칸의 실제 크기로 다시 그린다. 확대해서 글자를 키우지 않는다. 한 줄 높이는 25~96px.
- 내용이 짧다고 빈 상자를 늘리지 않는다. 채울 정보가 없으면 그 칸을 없앤다.

### 언제 일어났나

- 문제마다 한 줄, 정상 통신 한 줄. 막대는 시작과 끝이다. SYN 무응답은 첫 요청부터 마지막 재시도까지다.
- 가로축은 캡처 전체 시간이다. 고른 문제의 줄을 강조한다.
- 겹치는 막대는 세 겹까지 나눠 그린다. 정확한 건수는 표에 있다.
- HAR에서는 그리지 않는다. 요청 시간 그래프가 같은 일을 한다.

### 어디서 멈췄나와 비교

- 증거 패킷만 그린다(3~7개). 줄을 누르면 세션 화면이 그 패킷 위치에서 열린다. 키보드로도 된다.
- 화살표가 도착했는지 모르면 중간에서 끊고 `?`를 붙인다. 서버에 닿은 것처럼 그리지 않는다.
- 비교 대상은 같은 목적지의 성공한 연결, 같은 PC의 성공한 연결, 가까운 시각의 성공한 연결 순으로 고른다. 어느 주소의 연결인지 그림 위에 적는다.
- 비교할 연결이 없으면 "제대로 됐다면 (예시)" 그림을 보여 준다. 패킷 번호와 시간을 넣지 않아 실제 증거와 구분한다.

## 왼쪽 표

- **묶기:** 결론(`findings[]`) 하나가 한 줄이다. 묶기는 서버가 끝냈으므로 화면에서 다시 묶지 않는다. 포트가 0이면 포트를 쓰지 않는다.
- **순서:** `findings` 순서를 그대로 쓰고 화면에서 다시 정렬하지 않는다. 그 아래에 정상 줄, 맨 아래에 보안 신호.
- **범위:** "6건 중 6건 실패"처럼 같은 목적지 전체와 함께 적는다. 항상 실패인지 가끔 실패인지가 원인을 가르기 때문이다.
- **정상 줄:** 목적지가 4곳 이하면 각각, 많으면 "목적지 40곳"처럼 한 줄로 묶는다.
- **문제 줄:** 20줄까지 보이고 나머지는 "더 보기 (n건)".
- **판단 불가 결론:** 장애 줄 아래에 회색 `?`로 둔다. 문제 건수에 넣지 않는다.
- **보안 신호 (`category: security`):** 표 맨 아래에 접힌 한 줄 "보안 신호 n건 · 장애 판정에는 넣지 않음"으로 둔다. 펼치면 제목이 보인다. 빨간색을 쓰지 않고, 단계 칸은 비우고, 자동으로 고르지 않는다. `status`가 `no_problem_found`여도 나올 수 있다.
- **HAR과 빈 주소:** [주소가 비었을 때](#주소가-비었을-때)를 따른다.

### 주소가 비었을 때

API는 모르는 주소를 빈 글자로 준다. 빈칸, `:443`, `undefined`, 자리만 채운 주소를 보이지 않는다.

| 경우 | 누가 | 어디로 |
| --- | --- | --- |
| HAR, `dst` 없음 | 브라우저 / Browser | `evidence`의 `session_id`로 `/api/har`의 `host`를 찾아 쓴다. 못 찾으면 "주소 기록 없음" / "Address not recorded" |
| HAR, `dst` 있음 | 브라우저 / Browser | 주소와 포트 |
| 보안 신호, `dst` 없음 | 주소 | 여러 곳 / Multiple destinations |
| 보안 신호, `src` 없음 | 여러 주소 / Multiple addresses | 주소 |
| 그 밖에 비어 있음 | 알 수 없음 / Unknown | 알 수 없음 / Unknown |

- `dst`가 비면 `dport`도 쓰지 않는다. 이름이 있을 때만 `이름:포트`로 쓰고 443과 80은 뺀다.
- HAR에는 명령이 없다. 다음 할 일은 글자만 보이고, "명령을 만들 수 없음" 문구를 쓰지 않는다. 확인에 실패한 것이 아니라 원래 없는 것이다.
- 신고 칸은 HAR에서 이름과 URL만 찾는다. 이름표는 "신고받은 이름이나 주소(URL)" / "Reported name or URL".
- 전달문의 `[대상]`은 "브라우저 → 서버 (HAR에 적힌 주소)"로 쓰고, 이름은 `[캡처에 적힌 이름]` 줄에만 넣는다.

### 단계 칸 채우는 법

위에서부터 먼저 맞는 규칙을 쓴다.

| 조건 | 칸 |
| --- | --- |
| `failed_stage`와 같은 단계이고 `kind`가 느린 종류 | `!` + 아래 표의 글자 |
| `failed_stage`와 같은 단계 | `✕` + 아래 표의 글자. `confidence`가 `inconclusive`면 `?` + 같은 글자 |
| `ok` | `✓` + 걸린 시간, 없으면 "됨" |
| `not_seen`이고 `failed_stage`보다 뒤 | `–` (시작 안 함) |
| `not_seen`, `unknown` | `?` 안 보임 |

느린 종류: `slow_response`, `slow_connect`, `dns_slow`, `high_latency`, `packet_loss`, `loss_stall`, `zero_window`. API는 느림도 `failed`로 주므로 화면이 `kind`로 나눈다. `failed_stage`가 비어 있는 종류(`packet_loss` 등)는 단계 칸을 `failed`로 칠하지 않고 이름 아래 작은 글씨에 표시한다.

### 종류별 짧은 글자

단계 칸, 시간 띠, 보기 줄에 같은 글자를 쓴다. 표에 없는 `kind`가 오면 화면이 멈추지 않고 "문제"/"Problem"과 `title`을 보여 준다.

| kind | 한국어 | English |
| --- | --- | --- |
| `tcp_no_response` | 무응답 | No reply |
| `tcp_refused` | 거부됨 | Refused |
| `icmp_blocked` | 전달 불가 | Undeliverable |
| `synack_not_acked` | 연결 미완료 | Not completed |
| `client_wide` | 모든 서버 무응답 | No reply anywhere |
| `dns_no_response` | DNS 무응답 | No DNS reply |
| `dns_servfail` | DNS 서버 오류 | DNS SERVFAIL |
| `dns_refused` | DNS 거절 | DNS refused |
| `dns_nxdomain` | 없는 이름 | Name not found |
| `dns_slow` | DNS 느림 | Slow DNS |
| `udp_icmp` | 전달 불가 | Undeliverable |
| `udp_no_response` | UDP 무응답 | No UDP reply |
| `tls_alert` | TLS 거절 | TLS rejected |
| `tls_wrong_protocol` | TLS 아님 | Not TLS |
| `tls_reset` | TLS 중 끊김 | Reset in TLS |
| `tls_closed` | TLS 중 닫힘 | Closed in TLS |
| `tls_no_reply` | TLS 무응답 | No TLS reply |
| `tls_unfinished` | TLS 미완료 | TLS unfinished |
| `large_packet_stall` | 큰 패킷 막힘 | Large packets lost |
| `data_not_acked` | 전송 멈춤 | Transfer stalled |
| `missing_data` | 데이터 빠짐 | Data missing |
| `no_reply` | 답 없음 | No response |
| `reset_on_request` | 요청 뒤 끊김 | Reset on request |
| `closed_without_reply` | 답 없이 닫힘 | Closed, no reply |
| `http_error` | 서버 오류 | Server error |
| `reset_mid_transfer` | 전송 중 끊김 | Reset mid-transfer |
| `zero_window` | 받기 멈춤 | Receiver paused |
| `slow_response` | 응답 느림 | Slow response |
| `packet_loss` | 패킷 손실 | Packet loss |
| `high_latency` | 왕복 느림 | High latency |
| `slow_connect` | 연결 느림 | Slow connect |
| `loss_stall` | 손실로 멈춤 | Stalled by loss |
| `peer_silent` | 답이 끊김 | Peer went silent |
| `transfer_halted` | 전송이 조용해짐 | Transfer went quiet |
| `many_ports` | 여러 포트 실패 | Many ports failed |
| `many_hosts` | 여러 서버 무응답 | Many hosts silent |
| `one_way` | 한쪽만 보임 | One direction only |
| `ping_no_reply` | 핑 무응답 | No ping reply |
| `har_no_status` | 상태 기록 없음 | No status |
| `security_*` | 보안 신호 | Security signal |

칸의 표시는 색, 기호, 글자를 함께 쓴다. 해당 없음만 예외다. 영어로 바꾸면 이 글자들 때문에 왼쪽 칸이 접혔다.

| 상태 | 기호 | 글자 예 |
| --- | --- | --- |
| 됨 | ✓ | 12 ms |
| 실패 | ✕ | 무응답, 거절, 서버가 거절 |
| 느림 | ! | 3.2초 |
| 안 보임 (판단 못 함) | ? | 안 보임 |
| 해당 없음 | – | 글자 없이 기호만. 뜻(시작 안 함, 안 씀)은 도움말과 화면 낭독기 이름으로 준다 |

**"안 보임"을 "됨"이나 "실패"로 바꾸지 않는다.**

## 신고 칸

- 주소, 이름, `주소:포트`로 찾는다. 이름 찾기가 서버에 없으면 이름표를 "신고받은 주소"로 줄이고 예시도 주소만 쓴다. 묶인 줄 안의 모든 출발지와 목적지도 대상이다.
- 완전한 IP를 넣으면 정확히 같은 주소만 찾는다. `192.0.2.1`이 `192.0.2.10`과 맞으면 안 된다.
- 결과는 셋 중 하나다.
  1. 문제가 있음: 그 줄을 고르고 답을 보여 준다.
  2. 통신은 있으나 문제 없음: "이 통신에서는 문제를 찾지 못했습니다"와 캡처 시각을 보여 준다.
  3. 없음: "이 캡처에 없습니다. 다른 결과를 이 신고의 원인으로 보지 마세요"와 다시 캡처할 명령을 보여 준다. 표는 전체를 그대로 두고, 이 캡처에 있는 PC 주소를 눌러 찾을 수 있게 한다.

## 오른쪽 답의 문구

- 결론은 "누가 어디에 무엇을 못 했다" 한 문장.
- "확실한 정도"는 **관찰한 사실**에만 붙인다. 원인이나 책임은 "어느 쪽"에 따로 쓴다. SYN 무응답은 "확인됨"이면서 "어느 쪽: 알 수 없음"이다.
- "정상입니다"라고 쓰지 않는다. "이 캡처에서는 찾지 못했습니다"라고 쓰고, 확인한 항목과 개수를 보여 준다.
- 약어는 처음에 풀이를 붙인다: 접속 요청(SYN).
- 일부만 분석했을 때의 문구와 처리는 [상태별 문구](#상태별-문구)를 따른다.

## 다음에 할 일의 명령

보안 요구 사항(`docs/security/SECURITY_REQUIREMENTS.md`)의 C와 M을 따른다. 명령은 서버의 한 함수가 만들고 화면은 그대로 보여 준다.

- **순서:** FortiGate 명령, 서버의 tcpdump, 그 밖의 확인 순. FortiGate 명령이 뜻이 없는 문제(HTTP 오류, 서버 응답 느림 등)는 있는 것부터 보여 준다.
- **명령이 없는 할 일**(예: "서버 로그 확인")은 글자만 보여 준다. 빈 명령 상자나 오류 문구를 보이지 않는다.
- **명령마다 실행할 곳을 적는다:** FortiGate CLI, Linux 서버, Linux, Windows PowerShell. OpenSSL 같은 프로그램 이름은 실행할 곳이 아니다. Windows 명령은 모두 **PowerShell** 기준이고 명령 프롬프트(cmd)용은 만들지 않는다.
- **넣을 수 있는 값은 확인된 IP와 포트뿐이다.** PC 주소, 서버 주소, 포트를 알면 셋 다 필터에 넣는다. 도메인은 빈칸으로 두고 옆의 글에 무엇을 채우는지 쓴다.
- **빈칸**은 작은따옴표로 감싼다: `nslookup '<도메인>' 198.51.100.53`. PowerShell과 Linux에서는 채우지 않고 붙여 넣어도 글자로만 읽힌다. **명령 프롬프트에서는 작은따옴표가 보호해 주지 않으므로** 실행할 곳에 PowerShell이라고 적는다.
- **확인에 실패하면** 명령 자리에 "주소를 확인할 수 없어 명령을 만들지 않음"을 쓰고 복사 단추를 없앤다. 나쁜 글자만 지워서 만들지 않는다. 신고 칸에 넣은 글자도 같다.
- **개수를 제한한다:** tcpdump는 100개, 다시 캡처하는 sniffer는 1000개. 보안 담당이 확인한 값이며 더 늘리지 않는다.
- **캡처 명령 옆의 안내** (sniffer와 tcpdump 모두, 명령 바로 위): "멈추려면 Ctrl+C. 통신이 적을 때 실행하세요. 출력에 통신 내용이 들어갑니다." / "Ctrl+C to stop. Run when traffic is low. Output includes traffic content."
- **서버에서 하는 tcpdump**에는 한 문장을 더한다: "NAT를 지나면 PC 주소가 달라 안 보일 수 있습니다." / "With NAT the PC address differs." 필터에 PC 주소가 들어가므로, 아무것도 안 보인다고 요청이 도착하지 않았다고 결론 내리면 안 된다.
- **sniffer의 시각은 `a`(UTC)로 뜬다:** `diagnose sniffer packet any 'host 192.0.2.40 and host 203.0.113.120 and port 443' 6 1000 a`. WireBoard는 로그의 시각을 기본으로 UTC로 읽는다. `l`(장비 시각)로 뜨면 시간대만큼 어긋난다.
- 화면에 보이는 글자와 복사되는 글자는 같고 끝에 줄바꿈이 없다.

### FortiGate debug flow 묶음

| 자리 | 내용 |
| --- | --- |
| 왼쪽 | 시작 명령 6줄. 접지 않는다 |
| 오른쪽 위 | "시작 명령 복사" 단추와 그 바로 아래 안내 |
| 오른쪽 아래 | "끄는 명령" 2줄과 따로 쓰는 "복사" 단추 |

- 시작: `debug disable` → `flow filter clear` → `flow filter addr` → `flow filter port` → `flow trace start 100` → `debug enable` (맨 마지막)
- 끄기: `flow trace stop` → `debug disable`
- 안내 문구: "붙여 넣으면 마지막 줄 전까지 바로 실행됩니다. 필터 줄에 오류가 나오면 Enter를 누르지 마세요. 진행 중인 디버그 설정이 바뀔 수 있습니다."
- 영어: "Pasting runs every line except the last. If a filter line shows an error, do not press Enter. Debug settings already in use may change."
- 주소나 포트 하나라도 확인에 실패하거나 IPv6이면 묶음 전체를 만들지 않는다.
- 칸이 좁으면 오른쪽이 아래로 내려간다. 글자를 줄이거나 숨기지 않는다.
- 권장: 줄마다 따로 복사하기. 시안에는 넣지 않았다.

## 넘겨줄 내용

- 서식 없는 글자다. 복사하기 전에 전체를 볼 수 있다(긴 것은 상자 안에서 스크롤).
- 결론, 근거, 증거 설명에는 주소와 숫자만 쓴다. **캡처에서 온 이름과 요청은 `[캡처에 적힌 이름] "erp[.]example[.]com"`처럼 따로 한 줄에 쓴다.** 화면의 결론에는 이름을 보여도 된다.
- URL의 `?`와 `#` 뒤, 사용자와 비밀번호는 뺀다. 제어 문자와 보이지 않는 문자는 `\u202e`처럼 보이게 바꾸고 120자에서 자른다.
- 한계가 있는 캡처는 `[한계]` 줄을 넣는다. 시각에는 시간대를 쓴다.

## 한국어와 영어

- **처음 언어:** 브라우저 언어가 한국어면 한국어, 아니면 영어. 머리글 단추로 바꾸고 고른 값을 PC에 저장한다.
- **바꿀 때:** 다시 분석하지 않는다. 고른 줄, 신고 칸에 넣은 글자, 스크롤 위치를 유지한다.
- **서버는 문장을 만들지 않는다.** 진단 결과에는 문구 키와 값만 담고 화면이 문장을 만든다. 예: `{"key": "tcp.no_reply", "params": {"clients": 3, "dst": "198.51.100.20", "port": 443}}`. 문장을 받으면 언어를 바꿀 수 없고, 두 언어의 뜻이 달라져도 알기 어렵다.
- 문구는 `ko`, `en` 두 파일에 같은 키로 둔다. 한쪽에 키가 없으면 테스트가 실패해야 한다.
- 문장을 조각으로 이어 붙이지 않는다. 어순과 단수·복수(1 PC, 3 PCs)가 다르다. 시안의 문장 치환 방식은 보기용이니 가져다 쓰지 않는다.
- **번역하지 않는 것:** 주소, 이름, 명령, 패킷 번호, SYN·ACK·RST·TLS·DNS 같은 용어.
- **전달문:** 화면 언어를 따른다. 증거 번호는 두 언어에서 같다. **명령은 서버가 만든 글자를 그대로 보여 준다.** 빈칸 이름도 화면에서 바꾸지 않고, 옆의 글에서 설명한다 (예: "Replace <도메인> with the domain name").
- **범위:** 새 첫 화면부터 두 언어로 만든다. "통계와 도구"로 옮긴 기존 패널은 영어로 두고 나중에 번역한다. PDF 보고서도 이번 범위가 아니다.
- **확실한 정도의 영어:** 확인됨 Confirmed, 가능성 높음 Likely, 판단 불가 Inconclusive.

## 상태별 문구

상태는 위에서부터 먼저 맞는 것을 쓴다. `{ }`는 값이 들어갈 자리다.

| 상태 | 조건 | 결론 | 아래 설명 |
| --- | --- | --- | --- |
| 분석 실패 | API 오류 | 분석하지 못했습니다 | 이유 코드와 "다시 시도" |
| 문제 있음 | `problem` | 첫 결론의 `title` | `why`의 첫 두 문장 |
| 판단 불가 | `inconclusive` | 이 캡처로는 판단할 수 없습니다 | `capture_limits`. 비었으면 첫 판단 불가 결론의 `title` |
| 판단 불가 (한도) | `no_problem_found`이지만 한도에 걸려 일부만 분석함 | 이 캡처로는 판단할 수 없습니다 | 일부만 분석함 표시와 이유 |
| 문제를 찾지 못함 | `no_problem_found` | 이 캡처에서는 실패하거나 느린 통신을 찾지 못했습니다 | 네트워크가 정상이라는 뜻은 아닙니다. … |

| 쓰는 곳 | 한국어 | English |
| --- | --- | --- |
| 문제를 찾지 못함, 결론 | 이 캡처에서는 실패하거나 느린 통신을 찾지 못했습니다 | No failed or slow traffic was found in this capture |
| 설명 | 네트워크가 정상이라는 뜻은 아닙니다. {시작}부터 {길이} 동안 이 지점을 지난 통신 {n}개를 봤습니다. | This does not mean the network is healthy. {n} sessions passing this point for {length} from {start} were checked. |
| 설명 (시각을 모를 때) | 네트워크가 정상이라는 뜻은 아닙니다. 이 지점을 지난 통신 {n}개를 봤습니다. | This does not mean the network is healthy. {n} sessions passing this point were checked. |
| 다음 할 일 | 신고받은 시각과 PC가 이 캡처에 들어 있는지 먼저 봅니다. 없다면 증상이 있을 때 다시 캡처합니다 | First check that the reported time and PC are in this capture. If not, capture again while the symptom is happening |
| 판단 불가, 결론 | 이 캡처로는 판단할 수 없습니다 | This capture is not enough to tell |
| 설명 | 부족한 점: {한계} | What is missing: {limits} |
| 다음 할 일 | 양쪽 방향을 모두 잡고, 캡처를 먼저 켠 뒤 증상을 다시 만듭니다 | Capture both directions: start the capture first, then reproduce the symptom |
| 일부만 분석, 표시 (모든 상태) | 일부만 분석함: 통신 {전체}개 중 {판단}개를 판단했습니다. | Partly analyzed: {judged} of {total} sessions could be judged. |
| 일부만 분석, 이유 | 보지 못한 부분에 문제가 있을 수 있습니다. {한계} | There may be problems in the part that was not checked. {limits} |
| 명령을 만들 수 없음 | 주소를 확인할 수 없어 명령을 만들지 않음 | Command not created: the address could not be verified |
| 신고 주소 없음 | “{글자}” 는 이 캡처에 없습니다 | “{text}” is not in this capture |
| 신고한 통신은 문제 없음 | 이 통신에서는 문제를 찾지 못했습니다 | No problem was found in this traffic |
| 보안 신호 | 보안 신호 {n}건 · 장애 판정에는 넣지 않음 | {n} security signals · not counted as failures |
| 분석 중 | 분석하고 있습니다 | Analyzing |
| 분석 실패 | 분석하지 못했습니다. 문제가 없다는 뜻이 아닙니다. | Analysis failed. This does not mean there is no problem. |

- "일부만 분석함" 표시는 결론 바로 아래에 노란 바탕으로 둔다. 문제가 있어도 붙인다.
- **S5:** 한도에 걸려 일부만 분석했으면 "문제를 찾지 못함"을 쓰지 않고 "판단 불가"를 쓴다. 초록색도 쓰지 않는다. **이미 찾은 문제는 그대로 보인다.** `problem`이면 결론을 바꾸지 않고 "일부만 분석함" 표시만 붙인다.
- "한도"는 WireBoard가 다 읽지 못한 것이다: 세션 수 상한, 저장하지 않은 뒷부분을 판단하지 못함, 분석 중 오류. API가 이 경우 이미 `inconclusive`를 준다.
- 캡처 자체의 사정(캡처 전에 시작된 연결, 중복 제거, 원래 답이 없는 UDP)은 한도가 아니다. `status`를 그대로 쓰고 `capture_limits`를 결론 아래에 보여 준다.
- 문제가 있을 때 전달문에는 한계를 `[한계]` 줄로 모두 넣는다.

## API에 있는 것과 없는 것

PR #21(`ef5dc55`)의 코드에 이 폴더의 합성 캡처를 넣어 응답을 직접 확인했다. 필수 항목은 PR #21이 병합된 뒤 후속 PR에서 더한다. **"필수"가 채워지지 않으면 v7.14.0의 첫 화면을 내보내지 않는다.** "권장"은 없을 때의 화면으로 먼저 낼 수 있다.

### 그대로 쓸 수 있는 것

`status`, `coverage`, `findings`의 순서, `kind`, `category`, `side`, `confidence`, `failed_stage`, `stages`, `endpoints`, `affected_sessions`. 패킷 그림의 시각과 방향은 `evidence`의 `session_id`로 `/api/flow`를 불러 `packets[packet_index]`의 `ts`, `direction`, `flags`, `payload_len`에서 얻는다. 결론 하나에 세션이 6개까지이므로 고른 줄만 부른다.

### 필수

| # | 화면에 필요한 것 | 지금 API | 제안하는 형태 | 없을 때 |
| --- | --- | --- | --- | --- |
| 1 | 두 언어 문장 | `title`, `why`, `cannot_tell`, `next_steps[].text`, `evidence[].note`, `capture_limits`가 한국어 문장 | 각각에 `{key, params}`를 더한다. 지금 문장은 남겨도 된다 | 영어 단추를 숨긴다. 영어 화면에 한국어를 섞지 않는다 |
| 2 | FortiGate 먼저, 6줄 묶음 | 접속 실패에서 `Test-NetConnection`이 먼저. debug flow 없음 | 순서를 서버가 정하고, 묶음은 `command`(시작), `stop_command`, `notice_key`로 준다 | 화면에서 명령을 조립하지 않는다 (C10). sniffer 한 줄만 보인다 |
| 3 | 실행할 곳 | `text`에 "(Windows)"처럼 섞여 있음 | `next_steps[].where`: `fortigate`, `linux`, `windows`, `openssl` | 이 값 없이 명령을 내보내지 않는다 (C6) |
| 4 | 명령을 만들지 못한 이유 | `command: ""` 하나로 "원래 없음"과 "확인 실패"가 같음 | `command_status`: `ok`, `none`, `blocked` | 글자만 보인다. 확인 실패 문구를 쓸 수 없다 |
| 5 | 명령에 캡처의 이름을 넣지 않기 | **끝남** (`ef5dc55`). 빈칸에 따옴표가 없고 sniffer 시각이 `l`인 것이 남음 | `nslookup '<도메인>' …`, `4 100 a`, 실행할 곳은 Windows PowerShell | 서버가 준 그대로 보인다 |
| 6 | 신고 주소 찾기 | 결론에 대표 출발지 하나만. 나머지는 "외 2곳" 문장 | `findings[].clients[]`(전부)와 `GET /api/diagnosis/{id}?q=` → `finding`, `no_problem`, `not_in_capture` | 신고 칸을 숨긴다. 일부만 뒤져 "없음"이라고 하면 틀린 답이 된다 |
| 7 | 시각 | 없음 | `capture: {start, end}`, `findings[].first_seen`, `last_seen` (UTC 초) | 고른 줄은 `/api/flow`의 `ts`로 "증거 시각"을 적는다. 캡처 전체 시각은 비운다 |
| 8 | 일부만 분석했는지 | `capture_limits` 문장뿐. 중복 제거 같은 안내와 섞여 있음 | `capture_limits[]`에 `key`와 `partial: true/false` | `status`를 그대로 믿고 `capture_limits`를 모두 보여 준다. `not_judged`가 0보다 크면 "일부만 분석함" 표시를 붙인다 |

### 권장

| # | 화면에 필요한 것 | 지금 API | 제안하는 형태 | 없을 때 |
| --- | --- | --- | --- | --- |
| 9 | 단계별 수치 | 결과만 있음 | `stages[].ms` | "됨"이라고만 쓴다 |
| 10 | 느림과 해당 없음 | 느림도 `failed`, 안 쓴 단계도 `not_seen` | `stages[].result`에 `slow`, `not_used` | 화면이 `kind`와 순서로 계산한다 (위 규칙). TLS를 안 쓴 연결은 `?`로 보인다 |
| 11 | "6건 중 6건 실패, PC 3대" | `affected_sessions`만 있음 | `total_sessions`, `client_count` | "연결 6건"만 쓴다 |
| 12 | 목적지 이름 | DNS와 HTTP 결론의 제목 안에만 있음 | `endpoints.name`, `name_source` | 주소만 쓴다 |
| 13 | 정상 통신 묶음 | 없음 | `normal_groups[]`: 출발지 수, 목적지, 포트, 세션 수, 단계 | 정상 줄 대신 "나머지 통신 {n}개에서는 문제를 찾지 못했습니다" 한 줄. n은 `judged`에서 결론들의 `affected_sessions` 합을 뺀 값이며 0보다 작으면 줄을 없앤다 |
| 14 | 시간 띠 | 없음 | `findings[].spans[]`, `normal_spans[]` (시작, 끝. 200개가 넘으면 묶음) | 칸을 없앤다. 패킷 그림이 그 높이를 쓴다 |
| 15 | 정상 연결 비교 | 없음 | `findings[].compare`: `session_id`와 패킷 순번들 | "제대로 됐다면 (예시)" 그림 |
| 16 | 확인한 항목 | `coverage` 개수만 | `checked[]`: `{key, params}` | "통신 {n}개를 판단했습니다" 한 줄 |
| 17 | Wireshark와 같은 패킷 번호 | 세션 안 순번만 있음 | `evidence[].frame_number` | "이 연결의 {n}번째 패킷"(순번+1)과 시각. `#`를 붙여 전체 번호처럼 보이게 하지 않는다 |
| 18 | HAR 증거 | 요청 하나에 `packet_index` 0과 1 | `evidence[].kind`: `packet`, `request` | HAR이면 순번을 숨기고 `session_id`로 요청 시간 그래프의 줄을 연다 |
| 19 | 전달문의 요청 한 줄 | 없음 | 필요 없음. 화면이 고른다 | 아래 표 |

전달문의 `[요청]` 문장은 `side`로 고른다.

| side | 한국어 | English |
| --- | --- | --- |
| `server` | 위 시각 이 통신의 서버 로그와 상태를 확인해 주세요. | Please check the server logs and status for this traffic at the time above. |
| `client` | 위 시각 이 PC의 프로그램과 설정을 확인해 주세요. | Please check the program and settings on this PC at the time above. |
| `network`, `unknown` | 위 시각에 이 통신이 장비를 지났는지, 막혔다면 어떤 정책인지 확인해 주세요. | Please check whether this traffic passed the device at the time above and, if blocked, by which policy. |

"어느 쪽"의 글자: `server` 서버 쪽 / Server side, `client` 클라이언트 쪽 / Client side, `network` 중간 구간 / Network path, `unknown` 이 캡처로는 알 수 없음 / Cannot tell from this capture. TLS 거절(`tls_alert`)의 `side`는 거절을 보낸 쪽이므로 "서버 쪽이 거절" / "Rejected by server side"처럼 쓴다.

### 합성 캡처로 확인한 결과

`ef5dc55`에서 장애 캡처 7개가 모두 `problem`, `normal`은 `no_problem_found`, `partial`은 `inconclusive`로 나온다. `slow.har`는 503과 4.2초 지연을 둘 다 찾는다. 앞서 빠졌던 `q3_drop`(쉰 뒤의 RST)도 나온다.

## 접근성과 글자

- 보통 글자는 14px, 보조 글자는 12.5px 이상. 명암비 4.5:1 이상. 색 값은 시안의 CSS 변수를 쓴다.
- 표의 줄은 키보드로 고를 수 있어야 하고 고른 줄을 화면 낭독기에 알린다.
- 글꼴은 PC에 있는 것만 쓴다 (Segoe UI, 맑은 고딕).

## 다 됐다고 보는 기준

- `tools/make_captures.py`의 장애 캡처 7개에서 첫 화면이 "문제를 찾지 못함"이라고 하지 않는다.
- 1280×720에서 "작은 화면에서 먼저 보일 순서"의 1~7이 스크롤 없이 보인다.
- `src`와 `dst`가 빈 HAR 결론에서 빈칸, `:443`, `undefined`가 보이지 않는다.
- 화면의 명령, 복사한 글자, API의 `command`가 두 언어 모두에서 같다.
- 표에 없는 `kind`, 빈 `findings`, 50개의 `findings`에서 화면이 멈추지 않는다.
- `normal`에서 문제 0건, 재전송 0건. `partial`은 "판단 불가".
- 1440×900에서 모든 칸이 스크롤 없이 보인다 (`multi` 기준. 전달문 상자 안쪽 스크롤은 괜찮다).
- 가장 큰 빈 사각형이 1440×900에서 화면의 10%, 1920×1080에서 15%를 넘지 않는다 (`tools/blank.py`).
- 이상한 글자(`x;reboot`, `999.1.1.1`, IPv6)를 신고 칸에 넣으면 명령이 만들어지지 않는다.
- 영어 화면에서도 위 기준을 통과하고, 한국어 문구가 남지 않는다.
- 증거를 누르면 그 패킷이 강조된 세션 화면이 열린다.
- 캡처에 없는 주소를 넣으면 "없음", 묶인 줄 안의 주소를 넣으면 그 줄이 나온다.

## 다시 만들기

```
python tools/make_captures.py <출력 폴더>   # scapy 필요
python tools/blank.py <PNG...>               # pillow 필요. 가장 큰 빈칸의 비율
node tools/shoot.js                         # playwright 필요. 캡처 저장과 화면 밖 항목 측정
```
