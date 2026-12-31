# 시안 C 구현 명세

상태: **확정** (2026-12-30). 겉모습은 [`mockups.html`](mockups.html)의 `#C/...`를 따른다. 자료와 필드 이름은 `docs/diagnosis-api.md`(PR #50, `7d4853e`에서 확인)를 따른다. PR #50은 검토 중이라 이름이 바뀌면 그 문서가 맞다. **만들기 시작할 때는 맨 끝의 [개발 순서와 완료 기준](#개발-순서와-완료-기준)부터 본다.**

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
한계 띠  HAR일 때만 (그 밖의 한계는 '한계 보이는 법')
신고 칸  신고받은 주소나 이름 [        ]  문제 n건
왼쪽     통신 표: 누가 → 어디로 | DNS | TCP 연결 | TLS | 서버 응답 | 종료
         언제 일어났나 (시간 띠)
         어디서 멈췄나 (패킷 그림) | 정상 연결과 비교
오른쪽   결론 → 어느 쪽·확실한 정도·범위·시각 → 알 수 없는 것 → 다음 할 일 → 넘겨줄 내용(미리보기, 복사)
```

- 파일을 올리면 첫 줄을 자동으로 고른다. 아무것도 누르지 않아도 답이 보여야 한다.

### 작은 화면에서 먼저 보일 순서

1280×720에서 스크롤하지 않고 아래 1~7이 보여야 한다. 두 언어 모두 시안에서 확인했다.

1. 결론 (일부만 읽었으면 그 표시까지)
2. 어느 쪽, 확실한 정도, 범위, 시각
3. 이 캡처로 알 수 없는 것
4. 표에서 고른 줄과 다른 문제 줄
5. 첫 번째 다음 할 일의 명령 전체, 안내 문구, 끄는 명령 (나머지 할 일은 한 줄씩)
6. 넘겨줄 내용의 복사 단추
7. 신고 칸

그다음은 스크롤해서 본다: 전달문 전체, 시간 띠, 두 번째 명령, 패킷 그림과 비교.

| 창 크기 | 바뀌는 것 |
| --- | --- |
| 높이 800px 이하 | 전달문을 첫 명령 바로 아래로 올리고 미리보기는 세 줄 높이(안에서 스크롤). 나머지 할 일은 그 아래 |
| 너비 1101~1340px | 왼쪽과 오른쪽을 같은 너비로. debug flow 묶음이 두 칸으로 유지되게 한다 |
| 너비 1100px 이하 | 한 줄로 쌓는다. 표 → 답 → 시간 띠 → 패킷 그림 |

### 공백을 남기지 않는 규칙

- 왼쪽과 오른쪽은 창 높이를 끝까지 쓴다. 표와 시간 띠는 내용만큼, 패킷 그림과 전달문이 남는 높이를 가져간다.
- 표가 창 높이의 절반을 넘으면 표 안에서 스크롤한다. 아래 두 칸이 밀려나지 않게 한다.
- 패킷 그림은 칸의 실제 크기로 다시 그린다. 확대해서 글자를 키우지 않는다. 한 줄 높이는 25~96px.
- 내용이 짧다고 빈 상자를 늘리지 않는다. 채울 정보가 없으면 그 칸을 없앤다.

### 문제가 없거나 판단할 수 없을 때의 왼쪽

칸의 자리는 그대로다: 통신 표 → 시간 띠 → 그림. **고를 문제가 없어도 비우지 않는다.** 이때 운영자가 확인할 것은 "신고받은 PC와 시각이 이 캡처에 들어 있나"이므로 그 답을 채운다. 시안은 `#C/none`, `#C/inconclusive`다.

| 자리 | 문제를 찾지 못함 | 판단 불가 | 답하는 질문 |
| --- | --- | --- | --- |
| 통신 표 | 본 통신을 서버마다 한 줄. 단계별 시간 | 같음. 판단하지 못한 줄은 회색 `?`와 "나간 패킷 {a}개, 돌아온 패킷 {b}개" / "{a} packets out, {b} back" | 무엇을 봤나. 무엇이 빠졌나 |
| 시간 띠 | 정상 통신이 있던 시각 | 판단하지 못한 통신이 있던 시각, 회색 | 신고받은 시각이 들어 있나 |
| 그림, 왼쪽 | 고른 줄의 연결 하나의 흐름 | 고른 줄의 "잡힌 패킷" | 어디까지 보였나 |
| 그림, 오른쪽 | **이 캡처에 나온 PC와 서버** | 같음 | 신고받은 PC가 들어 있나 |

- 표의 첫 줄을 자동으로 고른다. 순서는 API의 `traffic` 그대로다. 줄을 골라도 결론은 바뀌지 않고 그림만 바뀐다.
- "이 캡처에 나온 PC와 서버" / "PCs and servers in this capture". 작은 글씨는 "누르면 그 통신만 찾습니다" / "Click to find only that traffic". 주소를 누르면 신고 칸에 넣고 찾는다.
- PC는 연결 수가 많은 순으로 20줄, 서버는 10줄. 더 있으면 끝에 "외 {n}대" / "+{n} more", "외 {n}곳" / "+{n} more"를 쓴다. 칸이 낮으면 칸 안에서 스크롤한다.
- HAR에서는 이 칸 대신 지금처럼 요청 시간 그래프를 쓴다.
- 판단 불가인데 고를 결론이 있으면(짧게 끊긴 캡처 등) 그림의 오른쪽은 "제대로 됐다면 (예시)"다. 그 통신이 어디까지 갔는지가 먼저다.
- 문제가 있는 캡처의 왼쪽은 바뀌지 않는다.

#### API에 더할 필드

| 필드 | 모양 | 뜻 |
| --- | --- | --- |
| `traffic` | 배열, 최대 20 | 결론에 들어가지 않은 통신을 서버 주소와 포트로 묶은 것. 판단하지 못한 묶음 먼저, 그다음 연결이 많은 순 |
| `traffic_total` | 수 | 묶음 전체 수 |
| `traffic[].server`, `port`, `proto` | 글자, 수, 글자 | 해석한 주소만. `proto`는 `TCP`, `UDP`, `ICMP` |
| `traffic[].state` | `ok`, `unjudged` | `ok`는 판단했고 문제를 찾지 못한 것. 일부만 읽은 캡처에서도 같은 값을 주고, 회색으로 바꾸는 것은 화면이 `partial`로 한다 |
| `traffic[].clients`, `clients_total` | 주소 최대 20, 수 | 이 묶음의 PC |
| `traffic[].connections` | 수 | `affected_sessions`와 같은 방법으로 센 연결 수 |
| `traffic[].packets` | `{out, in}` | PC가 보낸 수와 받은 수. 한쪽 방향만 잡힌 것을 보여 준다 |
| `traffic[].names` | `{text}` 최대 3 | SNI, Host, DNS로 본 이름 |
| `traffic[].app` | `dns`, `tls`, `http`, `null` | **내용에서 확인한** 것만. 포트로 짐작하지 않는다 |
| `traffic[].stages` | `[{name, result, ms}]` | `findings[].stages`와 같은 다섯 단계. `ms`는 그 묶음의 중간값, 모르면 `null` |
| `traffic[].sample` | `session_id` | 그림에 쓸 연결 하나. `/api/flow`로 연다. 없으면 `null` |
| `hosts.clients` | `[{ip, connections, first_seen, last_seen}]` 최대 20 | 모든 통신의 PC. 결론에 든 것도 넣는다 |
| `hosts.servers` | `[{ip, ports, names, connections}]` 최대 10 | `ports`는 `[{port, app}]` 최대 5 |
| `hosts.clients_total`, `hosts.servers_total` | 수 | 전체 수 |
| `timeline` | `{start, step, rows}` | 캡처를 같은 길이로 최대 120칸으로 나눈 것. `step`은 한 칸의 초 |
| `timeline.rows[]` | `{finding, state, counts}` | `finding`은 결론의 순번이나 `null`. `state`는 `ok`, `unjudged`, `problem`, `info`. `counts`는 칸마다의 연결 수 |

- 세 필드(`traffic`, `hosts`, `timeline`)는 서로 따로 더할 수 있다. 없는 필드의 칸은 없애고, 남은 칸이 높이를 나눠 쓴다. 급한 순서는 `hosts`, `traffic`, `timeline`이다. `hosts`만 있어도 빈 왼쪽이 채워지고 신고받은 PC가 있는지 알 수 있다.
- 이 필드들은 권장 표의 13(정상 통신 묶음)과 14(시간 띠)를 대신한다.
- 이름은 캡처에서 온 값이므로 다른 이름과 같은 방법으로 정리해서 준다.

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
- **순서:** `findings` 순서를 그대로 쓰고 화면에서 다시 정렬하지 않는다. 그 아래에 정상 줄, 참고, 맨 아래에 보안 신호. `category`가 `info`와 `security`인 것은 문제 줄에서 뺀다.
- **범위:** 실패한 수와 문제없는 수를 나란히 쓴다: `접속 6건 실패 · 문제없음 0건`. 항상 실패인지 가끔 실패인지가 원인을 가르기 때문이다. 자세한 규칙은 [횟수 쓰는 법](#횟수-쓰는-법).
- **정상 줄:** 목적지가 4곳 이하면 각각, 많으면 "목적지 40곳"처럼 한 줄로 묶는다.
- **문제 줄:** 20줄까지 보이고 나머지는 "더 보기 (n건)".
- **판단 불가 결론:** 장애 줄 아래에 회색 `?`로 둔다. 문제 건수에 넣지 않는다.
- **주소가 나뉘지 않게:** `출발지 →`와 `목적지:포트`를 각각 한 덩어리로 두고 그 사이에서만 줄을 바꾼다(`white-space: nowrap`인 두 조각). `198.51.100.20:8`과 `0`처럼 숫자 가운데에서 나뉘면 다른 포트로 읽힌다. IPv6이 칸보다 길면 `:` 뒤에서만 나눈다. 1280×720 영어에서 자리가 모자라면 단계 칸의 좌우 여백을 4px, 표시 안쪽 여백을 6px로 줄인다.
- **PC를 세는 말은 "대"다:** "192.0.2.10 외 2대", "PC 3대". 서버와 목적지는 "곳"을 쓴다.
- **보안 신호 (`category: security`):** 표 맨 아래에 접힌 한 줄 "보안 신호 n건 · 장애 판정에는 넣지 않음"으로 둔다. 펼치면 제목이 보인다. 빨간색을 쓰지 않고, 단계 칸은 비우고, 자동으로 고르지 않는다. `status`가 `no_problem_found`여도 나올 수 있다.
- **참고 (`category: info`):** 보안 신호 바로 위에 접힌 한 줄로 둔다. [참고 항목](#참고-항목)을 따른다.
- **HAR과 빈 주소:** [주소가 비었을 때](#주소가-비었을-때)를 따른다.

### 횟수 쓰는 법

`M`은 `affected_sessions`, `K`는 `ok_count`다. 단위는 `kind`로 정한다.

| 단위 | English (1 / 여럿) | `kind` |
| --- | --- | --- |
| 접속 | attempt / attempts | `tcp_no_response`, `tcp_refused`, `icmp_blocked`, `synack_not_acked`, `slow_connect`, `client_wide`, `many_ports`, `many_hosts` |
| 조회 | lookup / lookups | `dns_`로 시작하는 것 모두 |
| 요청 | request / requests | `udp_no_response`, HAR의 모든 종류 |
| 통신 | flow / flows | `udp_icmp`, `ping_no_reply`, 표에 없는 `kind` |
| 연결 | connection / connections | 나머지 모두 (TLS, 응답, 끊김, 손실, 느림) |

HAR인지 먼저 보고, 그다음 `kind`를 본다. 이 표는 코드 한 곳에만 둔다.

| 경우 | 한국어 | English |
| --- | --- | --- |
| 실패 | {단위} {M}건 실패 · 문제없음 {K}건 | {M} {unit} failed · {K} OK |
| 느린 종류 | {단위} {M}건 느림 · 문제없음 {K}건 | {M} {unit} slow · {K} OK |
| `packet_loss`, `loss_stall` | 연결 {M}건 손실 · 문제없음 {K}건 | {M} connections with loss · {K} OK |
| `dns_no_response` | 조회 {M}건 실패 · 답을 받은 조회 {K}건 | {M} lookups failed · {K} answered |
| `dns_slow` | 조회 {M}건 늦음 · 답을 받은 조회 {K}건 | {M} lookups delayed · {K} answered |
| `udp_no_response` | 요청 {M}건 실패 · 답을 받은 요청 {K}건 | {M} requests failed · {K} answered |
| `category`가 `info`인 `udp_no_response` | 요청 {M}건 답 없음 · 답을 받은 요청 {K}건 | {M} requests unanswered · {K} answered |
| `category`가 `info`인 `tcp_no_response` | 접속 {M}건 다시 시도 · 문제없음 {K}건 | {M} attempts retried · {K} OK |
| `confidence`가 `inconclusive` | {단위} {M}건 | {M} {unit} |
| `K`를 쓰지 않을 때 | {단위} {M}건 실패 | {M} {unit} failed |

- **`K`를 쓰지 않을 때:** `null`이거나 없음, `servers`가 여럿, `one_way`, 답을 받았지만 오류인 DNS(`dns_servfail`, `dns_refused`, `dns_nxdomain`). 오류 답도 "답을 받은 조회"에 들어가서, SERVFAIL 60건뿐인 서버가 `ok_count` 60으로 온다.
- `K`가 0이면 숨기지 않고 "문제없음 0건"이라고 쓴다. "모두 실패"라고는 쓰지 않는다. 판단하지 못한 것이 더 있을 수 있다.
- 오른쪽 답과 전달문에는 뒤에 `clients`의 수를 붙인다: "PC 3대" / "3 PCs". HAR처럼 비었으면 뺀다.
- **왼쪽 표의 작은 글씨**에는 PC 수를 뺀다. 왼쪽의 "외 2대"와 겹친다. 영어는 단위도 뺀다(`6 failed · 0 OK`). 넣으면 줄이 접혀 1440×900을 넘는다.
- 머리글의 "연결 {n}건"은 `coverage.connections`를 쓴다.

**두 값을 더해 "N건 중 M건"을 만들지 않는다.** 겹치거나 빠지는 것이 있다. `slow.har`은 1 + 22 = 23이지만 요청은 24건이고(같은 서버의 느린 요청 1건이 빠짐), `dns_retry`는 1 + 31 = 32지만 조회는 31건이다(다시 물어 답을 받은 조회가 양쪽에 있음). 비율(%)도 만들지 않는다. `coverage.judged`는 **세션** 수라 단위가 달라서 빼거나 나누지 않는다.

### 이름이 여럿인 DNS 결론

같은 서버의 SERVFAIL과 REFUSED는 결론 하나로 묶여 오고, 없는 이름(NXDOMAIN)은 20개를 넘을 때만 묶여 온다. 시안은 `#C/dnserr`이다.

| 자리 | 보이는 이름 |
| --- | --- |
| 제목과 표의 작은 글씨 | 첫 이름과 개수: "app01.example.net 외 59개". API의 `names` 문구 그대로 |
| 오른쪽 답, 사실 칸 아래 | "이름 60개:" 뒤에 **처음 5개**. 그 뒤의 이름은 "15개 더 보기" / "Show 15 more"로 접고, 펼치면 상자 안에서 스크롤 |
| 전달문 | `[결론]`에는 이름 없이 개수만. `[캡처에 적힌 이름]` 한 줄에 처음 5개를 쉼표로 이어 쓰고, 그 뒤에 `[이름] 처음 5개만 적음. 모두 60개` / `[Names] First 5 only. 60 in total` |

- 목록은 `names`, 전체 수는 `names_total`이다. "이름 {n}개"의 n은 `names_total`, "더 보기"의 수는 `names`의 길이에서 5를 뺀 값이다.
- **API는 20개까지만 준다.** `names_total`이 `names`의 길이보다 크면 펼친 목록의 끝에 "모두 60개 가운데 처음 20개입니다. 나머지는 신고 칸에서 찾으세요." / "First 20 of 60 names. Use the search box to find the others."를 쓴다. 접힌 상태에서는 쓰지 않는다.
- `names_total`이 0이나 1이면 이 줄을 없앤다. DNS 결론인데 0이면 이름을 읽지 못한 것이고, 제목에 "(읽지 못한 이름)"이 온다.
- **묶음에 든 이름으로 찾았을 때:** 제목의 첫 이름이 찾은 이름과 다르면 제목 위에 "“app07.example.net” 도 이 묶음에 들어 있습니다" / "“app07.example.net” is also in this group"를 둔다. 없으면 엉뚱한 결과처럼 보인다. `dns_` 결론이 `search.findings`에 있고 `search.by_address`에 없으면 들어 있는 것이다.
- **전달문의 `[결론]`:** `title`의 이름 자리에 개수를 끼워 넣으면 "이름 60개 이름 해석 실패"처럼 말이 겹친다. DNS 결론은 아래 문장을 따로 쓴다. 이름이 하나여도 같은 문장이다. 조사가 주소의 끝소리에 따라 바뀌지 않게 "의"만 쓴다.

| `kind` | 한국어 | English (1개면 name, it does) |
| --- | --- | --- |
| `dns_servfail` | 이름 {n}개 조회 실패. DNS 서버 {서버}의 답은 SERVFAIL입니다 | Lookup failed for {n} names. DNS server {server} answered SERVFAIL |
| `dns_refused` | 이름 {n}개 조회 실패. DNS 서버 {서버}의 답은 거절(REFUSED)입니다 | Lookup failed for {n} names. DNS server {server} answered REFUSED |
| `dns_nxdomain` | 이름 {n}개 조회 실패. DNS 서버 {서버}의 답은 없는 이름(NXDOMAIN)입니다 | Lookup failed for {n} names. DNS server {server} answered that they do not exist (NXDOMAIN) |
| `dns_no_response` | 이름 {n}개 조회 실패. DNS 서버 {서버}의 답이 없습니다 | Lookup failed for {n} names. No answer from DNS server {server} |
| `dns_slow` | 이름 {n}개 조회가 늦어졌습니다. DNS 서버 {서버} | Lookup was delayed for {n} names. DNS server {server} |
| `names_total`이 0 | "이름 {n}개" 대신 "읽지 못한 이름" | "{n} names" 대신 "unreadable names" |

- 없는 이름 결론은 이름마다 한 줄이다. 시간 띠에서는 "없는 이름" 한 줄로 합쳐 그린다.

### 잘 알려진 포트의 이름

포트 번호만으로는 무엇인지 모르는 운영자를 위해 이름을 붙인다. **포트로 짐작한 것과 내용에서 확인한 것을 다르게 쓴다.**

| 근거 | 한국어 | English |
| --- | --- | --- |
| 포트만 보고 | 1812 (보통 RADIUS) | 1812 (usually RADIUS) |
| 내용에서 확인 (`app`) | 443 TLS | 443 TLS |

- 붙이는 자리는 오른쪽 답의 "범위" 앞에 두는 "포트" 칸, 전달문의 `[대상]` 줄 끝, "이 캡처에 나온 PC와 서버"다. 큰 제목, 표의 주소, 명령에는 붙이지 않는다.
- 80, 443, 53에는 "보통"을 붙인 이름을 쓰지 않는다. 단계 표가 이미 말한다.
- 이름은 뜻만 돕는다. 할 일이나 결론을 이 이름으로 바꾸지 않는다. 아래 표에 없으면 번호만 쓴다. 표는 코드 한 곳에 둔다.

| TCP | UDP |
| --- | --- |
| 22 SSH, 25 SMTP, 88 Kerberos, 110 POP3, 143 IMAP, 389 LDAP, 445 SMB, 465와 587 SMTP, 636 LDAPS, 993 IMAPS, 1433 SQL Server, 1521 Oracle, 3306 MySQL, 3389 RDP, 5432 PostgreSQL, 6379 Redis | 67과 68 DHCP, 69 TFTP, 88 Kerberos, 123 NTP, 161과 162 SNMP, 500 IKE, 514 syslog, 1812 RADIUS, 1813 RADIUS 과금(accounting), 4500 IPsec |

### 참고 항목

`category`가 `info`인 결론이다. 지금은 세 가지다: 드물게 사라졌지만 다시 물어 답을 받은 DNS 질의(`dns_slow`), 어쩌다 답을 받지 못했지만 곧 다시 접속해 연결된 접속(`tcp_no_response`), 어쩌다 답을 받지 못한 UDP 요청(`udp_no_response`). **문제처럼 보이면 안 되고, 찾으면 나와야 한다.** 시안은 `#C/info`다.

| 자리 | 규칙 |
| --- | --- |
| 결론과 신고 칸 옆 | 바꾸지 않는다. `status`를 그대로 쓰고 문제 건수에 넣지 않는다 |
| 왼쪽 표 | 정상 줄 아래에 접힌 한 줄. 자동으로 펼치거나 고르지 않는다 |
| 펼친 줄 | 다른 줄과 같은 모양. 단계 칸은 `failed_stage`만 회색 `i`와 글자(`dns_slow`는 늦어진 시간, `tcp_no_response`는 "다시 접속" / "Retried", `udp_no_response`는 "드물게 무응답" / "Rare no reply"), 나머지는 `–`. API가 `failed`로 줘도 `✕`, `!`, 빨강, 노랑을 쓰지 않는다 |
| 시간 띠 | 보통은 그리지 않는다. 그 줄을 골랐을 때만 회색 한 줄 |
| 고른 답 | 제목 위에 "참고 · 문제로 세지 않음". 할 일의 제목은 "자주 되풀이될 때 할 일"이고 모두 접는다 |
| 신고 주소 찾기 | `search.notes`의 순번이 있으면 접힌 줄을 펼치고, 오른쪽 결론 아래에 "참고"와 제목, "자세히" 단추를 보인다. 결론은 `no_problem` 그대로다. `search.findings`에도 있는 참고는 접지 않고 [이름으로 찾았을 때](#이름으로-찾았을-때)처럼 줄로 보인다 |
| 전달문 | 고르지 않으면 넣지 않는다. 고르면 `[결론]` 대신 `[참고] 문제로 세지 않음.`으로 시작한다 |
| 문제가 있는 캡처 | 같은 접힌 줄. 문제보다 위에 두지 않는다 |

| 쓰는 곳 | 한국어 | English |
| --- | --- | --- |
| 접힌 줄 | 참고 {n}건 · 드문 일이라 문제로 세지 않음 | {n} notes · rare, not counted as problems (1건: 1 note · rare, not counted as a problem) |
| 고른 답의 표시 | 참고 · 문제로 세지 않음 | Note · Not counted as a problem |
| 할 일의 제목 | 자주 되풀이될 때 할 일 | If this keeps happening |
| 단추 | 자세히 | Details |
| 전달문 | [참고] 문제로 세지 않음. | [Note] Not counted as a problem. |

UDP 요청은 끝내 답을 못 받은 것이라 "이미 해결됐다"고 쓰지 않는다. `udp_no_response`의 `[참고]` 전달문에는 "다른 요청은 답을 받았습니다"가 제목에 들어 있어야 한다(API의 `udp_no_response.title.once`).

`kind`만 보고 색을 정하면 안 된다. 같은 `dns_slow`, `tcp_no_response`, `udp_no_response`가 `failure`로도 온다. **`category`를 먼저 본다.**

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

위에서부터 먼저 맞는 규칙을 쓴다. `category`가 `info`면 이 표 대신 [참고 항목](#참고-항목)을 따른다.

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

- 주소, 이름, `주소:포트`로 찾는다. 묶인 줄 안의 모든 출발지와 목적지도 대상이다.
- 완전한 IP를 넣으면 정확히 같은 주소만 찾는다. `192.0.2.1`이 `192.0.2.10`과 맞으면 안 된다.
- `GET /api/diagnosis/{upload_id}?q=`의 `search`를 쓴다. 화면에서 따로 찾지 않는다. 제목은 `search.title_msg`, 다음 할 일은 `search.next_steps`다.

| `search.result` | 화면 |
| --- | --- |
| `finding` | `search.findings`에서 **`category`가 `failure`인 첫 줄**을 고르고 그 답을 보여 준다. 참고는 맨 앞에 와도 자동으로 고르지 않는다. 표에는 찾은 줄만 남긴다 |
| `no_problem` | "이 통신에서는 문제를 찾지 못했습니다"와 캡처 시각. `search.notes`가 있으면 그 아래에 참고를 보인다. **전체 `partial`이 `true`면** `no_problem`이 와도 `inconclusive`로 보이고 문구는 `search.partly_read`를 쓴다 |
| `inconclusive` | 회색 `?`. `search.title_msg`를 결론 자리에 쓴다. "없음"이나 "문제 없음"으로 보이면 안 된다 |
| `not_in_capture` | "이 캡처에 없습니다. 다른 결과를 이 신고의 원인으로 보지 마세요" |
| `unsupported` | `search.title_msg`만. "없음"이라고 하지 않고, 명령을 만들지 않고, 전달문을 비운다 |

- `inconclusive`와 `not_in_capture`에서는 표를 전체 그대로 두고 어느 줄도 고르지 않는다. 이 캡처에 있는 PC 주소를 눌러 찾을 수 있게 한다.
- `inconclusive`의 이유는 `search.title_msg`에 있다: 의심스럽지만 근거가 모자람(`search.undecided`), 읽은 부분에서는 못 찾음(`search.partly_read`), 근거가 모자람(`search.unjudged`), 캡처를 다 읽지 못함(`search.incomplete`), 이름이 안 보이는 통신이 있음(`search.unnamed`). `search.findings`가 비어 있지 않으면 그 줄을 고른다.
- 신고 칸을 쓰지 않고 일부만 읽은 캡처의 정상 줄을 누르면 "이 통신은 읽은 부분만으로 판단할 수 없습니다" / "The part that was read is not enough to judge this traffic"를 보인다.
- `198.51.100.0/24` 같은 대역도 찾는다. 대역에는 명령이 없고 주소 하나로 다시 찾으라는 할 일이 온다.

### 이름으로 찾았을 때

이름으로 찾으면 그 이름에 직접 일어난 일과, 주소만 같은 다른 통신의 문제가 함께 온다. 섞으면 남의 문제를 신고의 원인으로 읽는다. 시안은 `#C/name`이다.

`search.by_address`가 비어 있지 않으면 표를 두 묶음으로 나누고 작은 제목을 붙인다. 비어 있으면 제목 없이 지금처럼 보인다.

| 순서 | 묶음 | 들어가는 것 | 한국어 제목 | English |
| --- | --- | --- | --- | --- |
| 1 | 그 이름 | `search.findings`에서 `by_address`를 뺀 것. **장애 → 판단 불가 → 참고** | “{글자}” 에 직접 일어난 일 | Seen under “{text}” |
| 2 | 같은 주소 | `search.by_address` | 같은 주소의 다른 문제 · 이 이름은 보이지 않음 | Other problems at the same address · this name was not seen |
| 3 | 나머지 | 찾은 정상 줄, `findings`에 없는 `notes`의 접힌 줄 | 제목 없음 | |

- API가 준 순서가 이미 이 순서다. 화면은 나누기만 하고 다시 정렬하지 않는다.
- **참고와 장애가 함께 있으면** 참고는 그 이름의 장애 바로 아래, 같은 주소의 문제 위에 둔다. 접지 않되 회색이고 문제 건수에 넣지 않는다.
- **1번 묶음에 참고만 있거나 비었으면** 2번의 첫 장애를 고른다. 1번이 비었으면 제목 아래에 "없음" / "None"을 쓴다.
- 2번의 줄을 고르면 제목 위에 "같은 주소의 다른 문제 · “{글자}” 이름은 보이지 않음" / "Another problem at the same address · “{text}” was not seen"을 두고, 전달문의 `[대상]` 아래에 `[찾은 방법] 이름이 아니라 같은 주소로 찾음` / `[Matched by] Same address, not the name`을 넣는다.
- `by_address`에 `dns_` 결론이 있으면 주소가 같다는 뜻이 아니라 이름을 다 적지 못한 묶음이다. 이때 그 줄의 표시는 "이 이름이 들어 있는지 확인하지 못함" / "Could not confirm whether this name is included"이다.
- 신고 칸 옆의 글자: "이 이름의 문제 {a}건 · 같은 주소의 다른 문제 {b}건" / "{a} problems under this name · {b} more at the same address".

## 오른쪽 답의 문구

- 결론은 "누가 어디에 무엇을 못 했다" 한 문장.
- **TLS 거절(`tls_alert`)의 뜻과 맡길 곳:** 제목 아래 설명의 둘째 줄을 아래 문장으로 바꾼다. `why`의 둘째 문장(TTL 비교)은 전달문의 `[근거]`에만 둔다. 줄 수는 늘지 않는다. 알림의 종류는 `title_msg.params.alert`다.

| 알림 | 뜻 | 맡길 곳 |
| --- | --- | --- |
| `handshake_failure`, `protocol_version`, `insufficient_security` | TLS 버전이나 암호 방식이 서로 맞지 않을 때 자주 나옵니다. / Common when TLS versions or ciphers do not match. | 서버가 거절: 서버나 그 앞 장비의 TLS 설정을 맡은 담당에게 넘기세요. / Hand this to whoever manages TLS on the server or the device in front of it. PC가 거절: PC의 프로그램이나 보안 설정을 맡은 담당에게 넘기세요. / Hand this to whoever manages the application or security settings on the PC. |
| `bad_certificate`, `unsupported_certificate`, `certificate_revoked`, `certificate_expired`, `certificate_unknown`, `unknown_ca` | 거절한 쪽이 상대의 인증서를 받아들이지 않을 때 나옵니다. / Sent when the rejecting side does not accept the other side's certificate. | PC가 거절: 서버 인증서를 맡은 담당에게 넘기세요. 한 PC에서만 나오면 그 PC부터 봅니다. / Hand this to whoever manages the server certificate. If only one PC is affected, check that PC first. 서버가 거절: 클라이언트 인증서를 맡은 담당에게 넘기세요. / Hand this to whoever manages client certificates. |
| `unrecognized_name` | 서버가 접속한 이름을 모를 때 나옵니다. / Sent when the server does not know the requested name. | 서버나 그 앞 장비의 TLS 설정을 맡은 담당 (위와 같은 문장) |
| 그 밖, 여러 종류 | TLS 연결을 맺는 도중에 한쪽이 오류를 알렸습니다. / One side reported an error while setting up TLS. | 거절한 쪽에 따라 첫 줄과 같은 문장. 모르면 쓰지 않는다 |

  "자주 나옵니다"보다 세게 쓰지 않는다. 알림만으로 원인을 확정할 수 없다.
- "확실한 정도"는 **관찰한 사실**에만 붙인다. 원인이나 책임은 "어느 쪽"에 따로 쓴다. SYN 무응답은 "확인됨"이면서 "어느 쪽: 알 수 없음"이다.
- "정상입니다"라고 쓰지 않는다. "이 캡처에서는 찾지 못했습니다"라고 쓰고, 확인한 항목과 개수를 보여 준다.
- 약어는 처음에 풀이를 붙인다: 접속 요청(SYN).
- 일부만 읽었을 때의 문구와 처리는 [상태별 문구](#상태별-문구)를 따른다.

## 다음에 할 일의 명령

보안 요구 사항(`docs/security/SECURITY_REQUIREMENTS.md`)의 C와 M을 따른다. 명령은 서버의 한 함수가 만들고 화면은 그대로 보여 준다.

- **순서:** FortiGate 명령, 서버의 tcpdump, 그 밖의 확인 순. FortiGate 명령이 뜻이 없는 문제(HTTP 오류, 서버 응답 느림 등)는 있는 것부터 보여 준다.
- **명령이 없는 할 일**(예: "서버 로그 확인")은 글자만 보여 준다. 빈 명령 상자나 오류 문구를 보이지 않는다.
- **여러 개일 때:** API는 접속 실패에 할 일을 4개까지 준다. 첫 번째는 다 펼치고, 나머지는 할 일과 실행할 곳만 한 줄씩 보인다. 누르면 안내와 명령이 펼쳐진다. 순서는 API가 준 그대로 쓴다. 몇 개를 펼칠지는 [펼치는 개수](#펼치는-개수)를 따른다.
- **명령마다 실행할 곳을 적는다.** `where` 값에 따라 문구 `where.*`를 쓴다. OpenSSL 같은 프로그램 이름은 실행할 곳이 아니다.

| `where` | 한국어 | English |
| --- | --- | --- |
| `fortigate` | FortiGate CLI | FortiGate CLI |
| `linux_server` (문제가 난 서버) | Linux 서버 | Linux server |
| `linux` | Linux | Linux |
| `windows` | Windows PowerShell | Windows PowerShell |
| 빈 값 | 표시하지 않음 | 표시하지 않음 |

- Windows 명령은 모두 **PowerShell** 기준이고 명령 프롬프트(cmd)용은 만들지 않는다.
- **`command_status`:** `ok`는 명령과 복사 단추, `none`은 글자만, `blocked`는 명령 자리에 안내만 보이고 복사 단추를 없앤다.
- **안내는 목록(`notices`, 두 언어는 `notices_msg`)이다.** 하나만 있다고 가정하지 않는다. 받은 순서대로 모두, 명령 바로 위에 한 문단으로 이어 보인다. debug flow 묶음에서는 시작 명령의 복사 단추 옆에 둔다. 접거나 도움말에 숨기지 않는다.
- **넣을 수 있는 값은 확인된 IP와 포트뿐이다.** PC 주소, 서버 주소, 포트를 알면 셋 다 필터에 넣는다. 도메인은 빈칸으로 두고 옆의 글에 무엇을 채우는지 쓴다.
- **빈칸**은 작은따옴표로 감싼다: `nslookup '<도메인>' 198.51.100.53`. PowerShell과 Linux에서는 채우지 않고 붙여 넣어도 글자로만 읽힌다. **명령 프롬프트에서는 작은따옴표가 보호해 주지 않으므로** 실행할 곳에 PowerShell이라고 적는다.
- **확인에 실패하면** 명령 자리에 "주소를 확인할 수 없어 명령을 만들지 않음"을 쓰고 복사 단추를 없앤다. 나쁜 글자만 지워서 만들지 않는다. 신고 칸에 넣은 글자도 같다.
- **개수를 제한한다:** tcpdump는 100개, 다시 캡처하는 sniffer는 1000개. 보안 담당이 확인한 값이며 더 늘리지 않는다.
- **캡처 명령의 안내.** tcpdump와 FortiGate sniffer **둘 다**에 두 가지를 모두 붙인다.

| 문구 | 한국어 | English |
| --- | --- | --- |
| `notice.capture` | 멈추려면 Ctrl+C. 통신이 적을 때 실행하세요. 출력에 통신 내용이 들어갑니다. | Ctrl+C to stop. Run when traffic is low. Output includes traffic content. |
| `notice.nat` | NAT를 지나면 PC나 서버 주소가 바뀌어 안 보일 수 있습니다. 안 보인다고 막힌 것은 아닙니다. | With NAT, the PC or server address may change and packets may not appear. That does not mean they were blocked. |

- **sniffer의 시각은 `a`(UTC)로 뜬다:** `diagnose sniffer packet any 'host 192.0.2.40 and host 203.0.113.120 and port 443' 6 1000 a`. WireBoard는 로그의 시각을 기본으로 UTC로 읽는다. `l`(장비 시각)로 뜨면 시간대만큼 어긋난다.
- 화면에 보이는 글자와 복사되는 글자는 같고 끝에 줄바꿈이 없다.

### 펼치는 개수

**첫 번째만 펼친다.** 팀장이 정한 것이고 소유자가 화면을 보고 바꿀 수 있으므로 쉽게 바꿀 수 있게 만든다.

- 화면 코드의 상수 하나(`OPEN_STEPS = 1`)로만 정한다. 모두 펼치려면 `Infinity`로 바꾼다. 다른 곳에 "첫 번째"를 가정한 코드를 두지 않는다.
- **세는 것은 명령이 있는 할 일이다.** 명령이 없는 할 일(`command_status`가 `none`)은 늘 글자로 보이고 이 수에 넣지 않는다. 그래서 첫 할 일이 글자뿐이면 그 글자와 다음의 첫 명령이 함께 보인다. 넣어서 세면 짧게 끊긴 캡처에서 다시 캡처하는 명령이 접힌다.
- 접힌 것과 펼친 것은 **같은 조각**으로 그린다(안내, 명령, 복사 단추). 접는 껍데기만 다르다. 브라우저의 `<details>`를 쓰면 `open`만 다르다.
- 참고 항목의 할 일은 이 값과 상관없이 모두 접는다.
- 시험은 두 값 모두로 돌린다: 모든 명령과 안내가 화면에 있고 복사되는 글자가 같다.

시안에서는 주소에 `?steps=all`을 붙이면 모두 펼친 모양이 보인다. 할 일이 4개인 접속 실패로 잰 차이:

| 화면 | 첫 번째만 | 모두 펼침 (한국어 ~ 영어) |
| --- | --- | --- |
| 1440×900 | 스크롤 없음 | 페이지가 144~213px 길어짐. 전달문 복사 단추가 화면 밖(951~1020px) |
| 1920×1080 | 스크롤 없음 | 스크롤 없음 |
| 1280×720 | 복사 단추까지 보임 | 복사 단추가 화면 밖(944~1013px) |

모두 펼치는 쪽을 고르면 "화면 시험"의 1440×900 스크롤 기준과 1280×720 순서 기준을 함께 바꿔야 한다.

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
- **명령 하나는 한 줄로 보인다.** 두 줄로 나뉘면 `198.51.100.20`이 따로 된 명령처럼 보인다.
  - 명령 글자는 `white-space: pre`이고 12px, 안쪽 여백 8px. 왼쪽 칸은 가장 긴 줄만큼 넓고 줄어들지 않는다(`flex: 1 0 auto`). 끄는 명령도 `pre`, 12px다.
  - 오른쪽 칸은 `flex: 1 1 212px`이고 안내 문구가 줄을 바꾼다. 둘이 나란히 들어가지 않으면 오른쪽 칸이 **아래로 내려간다.** 글자를 더 줄이거나 가로 스크롤을 만들지 않는다.
  - 가장 긴 줄은 `diagnose debug flow filter addr 255.255.255.255`의 47자다.
- 한 줄짜리 긴 명령(sniffer, tcpdump)은 빈칸에서만 줄을 바꾼다. 복사되는 글자는 한 줄이다.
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
| 문제 있음 | `problem` | 첫 결론의 `title` | `why`의 첫 두 문장. `partial`이면 "일부만 읽음" 표시를 함께 |
| 판단 불가 | `inconclusive` | 이 캡처로는 판단할 수 없습니다 | 고른 판단 불가 결론이 있으면 그 `title`과 `why`의 첫 문장, 없으면 `capture_limits` |
| 판단 불가 (일부만 읽음) | `partial`이 `true`이고 `problem`이 아님 | 이 캡처로는 판단할 수 없습니다 | "일부만 읽음" 표시와 이유 |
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
| 일부만 읽음, 표시 (모든 상태) | 일부만 읽음 | Partly read |
| 이유: 파일이 끊김 | 파일이 끊겨 {시각}까지만 읽었습니다. 뒷부분에 문제가 있을 수 있습니다. | The file is cut off after {time}. The unread part may have problems. |
| 이유: 그 밖 | `partial`이 `true`인 `limits`의 문구 | 같은 문구의 영어 |
| 일부만 읽음, 문제를 못 찾았을 때의 설명 | 읽은 부분에서는 문제가 보이지 않습니다. 그래도 문제가 없다고 할 수 없습니다. | No problem is visible in the part that was read. That does not mean there is no problem. |
| 일부만 읽음, 문제 건수 | 읽은 부분에서 문제 {n}건을 찾았습니다 | {n} problems found in the part that was read |
| 파일을 못 읽음, 결론 | 파일을 읽지 못했습니다 | The file could not be read |
| 설명 | 문제가 없다는 뜻이 아닙니다. 통신을 하나도 보지 못했습니다. | This does not mean there is no problem. No traffic was seen. |
| 명령을 만들 수 없음 | 주소를 확인할 수 없어 명령을 만들지 않음 | Command not created: the address could not be verified |
| 신고 주소 없음 | “{글자}” 는 이 캡처에 없습니다 | “{text}” is not in this capture |
| 신고한 통신은 문제 없음 | 이 통신에서는 문제를 찾지 못했습니다 | No problem was found in this traffic |
| 보안 신호 | 보안 신호 {n}건 · 장애 판정에는 넣지 않음 | {n} security signals · not counted as failures |
| 분석 중 | 분석하고 있습니다 | Analyzing |
| 분석 실패 | 분석하지 못했습니다. 문제가 없다는 뜻이 아닙니다. | Analysis failed. This does not mean there is no problem. |

- "일부만 읽음" 표시는 결론 바로 아래에 노란 바탕으로 둔다. 문제가 있어도 붙인다.
- **S5:** `partial`이 `true`면 "문제를 찾지 못함"을 쓰지 않고 "판단 불가"를 쓴다. 초록색도 쓰지 않는다. **이미 찾은 문제는 그대로 보인다.** `problem`이면 결론을 바꾸지 않고 "일부만 읽음" 표시만 붙인다.
- `partial`은 WireBoard가 다 읽거나 판단하지 못했다는 뜻이다: 세션 수 상한, 저장하지 않은 뒷부분, 분석 중 오류, 깨지거나 잘린 파일. `status`가 `no_problem_found`인데 `partial`이 `true`인 응답이 와도 판단 불가로 보여 준다.
- 문제가 있을 때 전달문에는 한계를 `[한계]` 줄로 모두 넣는다.

### 판단 불가의 제목

**큰 제목에는 판단할 수 없다는 말만 쓴다.** API의 `title`("연결 요청에 대한 답이 캡처가 끝날 때까지 보이지 않습니다")은 본 것을 말한 문장이라 큰 글씨로 쓰면 실패로 읽힌다. 제목 아래의 보통 글자로 내린다.

| 경우 | 큰 제목 | English |
| --- | --- | --- |
| `status`가 `inconclusive` | 이 캡처로는 판단할 수 없습니다 | This capture is not enough to tell |
| `status`가 `problem`인데 판단 불가 결론을 고름 | 이 통신은 판단할 수 없습니다 | This traffic cannot be judged |
| 찾기 결과가 `inconclusive` | `search.title_msg` 그대로 | |

전달문도 같다. `[결론]`에 큰 제목을, 다음 줄 `[본 것]` / `[Seen]`에 API의 `title`을 쓴다.

### 짧게 끊긴 캡처

접속을 시도하고 답을 기다리기 전에 멈춘 캡처는 판단 불가로 오고, 그 결론의 첫 할 일이 "다시 캡처할 때는 접속을 시도한 뒤 10초 이상 기다렸다가 멈춤"(`step.capture_longer`)이다. 시안은 `#C/short`다.

| 자리 | 보이는 것 |
| --- | --- |
| 큰 제목 | 이 캡처로는 판단할 수 없습니다 |
| 제목 아래 | API의 `title`과 `why`의 첫 문장: 몇 번 보냈고 몇 초 만에 끝났는지 |
| **다음에 할 일의 맨 위** | 10초 안내를 보통 글자로 늘 보인다. 바로 아래에 다시 캡처하는 명령을 **펼쳐서** 보인다 |
| 단계 칸, 그림 | 회색 `?`. 그림 끝의 "받은 패킷 0개"도 빨간색을 쓰지 않는다 |
| 전달문의 `[요청]` | 접속을 시도한 뒤 10초 이상 기다렸다가 멈춘 캡처를 다시 보내 주세요. / Please send a new capture that was kept running for at least 10 seconds after trying to connect. |

- 결론 아래의 경고 상자나 한계 자리에 따로 되풀이하지 않는다. 할 일 한 곳에만 둔다.
- 할 일은 맨 바깥 `next_steps`가 아니라 **고른 결론의 `next_steps`**를 쓴다. 맨 바깥 것은 고른 결론이 없을 때만 쓴다. 바깥 것에는 이 안내가 없다.

### 한계 보이는 법

한계의 크기는 **문구의 종류가 아니라 결론을 바꾸었는지**로 정한다. 위에서부터 먼저 맞는 것을 쓴다.

| 조건 | 보이는 법 |
| --- | --- |
| `limits[].partial`이 `true` | 결론 아래 노란 "일부만 읽음" 상자 |
| `status`가 `inconclusive` | 결론 바로 아래 보통 글자. 판단하지 못한 이유다 |
| `status`가 `no_problem_found` | "이 캡처로 알 수 없는 것" 바로 아래에 **접지 않고 보통 글자로**: "이 캡처의 한계:" / "Limits of this capture:" 뒤에 문장들. "찾지 못했다"는 말은 한계와 함께 읽어야 한다 |
| `limit.har` | 머리글 아래 한계 띠 |
| `limit.only_ping`, `limit.findings_cut` | 결론 바로 아래 보통 글자. 결론을 읽는 법이 달라진다 |
| 그 밖 (`problem`) | "이 캡처로 알 수 없는 것" 바로 아래 **접힌 작은 회색 한 줄**: "이 캡처의 한계 {n}가지" / "{n} limits of this capture". 펼치면 문장이 나온다 |

문제를 찾지 못했을 때의 시안은 `#C/limit`이다. 노란색, 느낌표, 건수 배지를 쓰지 않고, 결론과 신고 칸 옆의 글자를 바꾸지 않는다. 전달문에는 `[한계]` 줄로 넣는다.

| 새 한계 | `partial` | 더 할 일 |
| --- | --- | --- |
| `limit.not_dns` | **캡처마다 다르다** | 없음 |
| `limit.dns_unread` | **캡처마다 다르다** | 이름으로 찾으면 "없음" 대신 `inconclusive`(`search.unnamed`)가 온다. 그대로 보인다 |
| `limit.dns_addresses` | 늘 `false` | 고른 줄의 DNS 칸이 "안 보임"이면 이 문장을 "이 캡처로 알 수 없는 것"에도 넣는다. 이름을 못 얻은 것으로 읽히기 때문이다 |
| `limit.memory` | 늘 `true` | 없음 |
| `limit.groups` | 늘 `true` | 아래 참고 |

**자리는 `limits[].partial`의 값만 보고 정한다.** 같은 `key`도 캡처마다 값이 다르다. `key`의 이름이나 `n`의 크기로 짐작하지 않고, `key`별 색이나 자리를 코드에 적어 두지 않는다. 문장은 API의 문구를 쓴다. 모르는 `key`도 이 표로 자리가 정해진다.

**`limit.groups`:** 파일은 다 읽었지만 문제가 너무 많아 일부를 결론으로 만들지 못한 것이다.

- 노란 상자의 앞말을 "일부만 읽음" 대신 **"일부만 정리함" / "Partly listed"**로 쓴다. `partial`이 `true`인 한계가 이것뿐일 때만이다. 다른 것과 함께 오면 "일부만 읽음"을 쓰고 문장을 이어 쓴다.
- 신고 칸 옆은 "문제 {n}건 이상 · 영향이 큰 것부터 보여 줍니다" / "{n}+ problems, largest impact first".
- 이것뿐이면 머리글은 "연결 {n}건", 정상 표시는 초록색 그대로다. 읽지 못한 부분이 없기 때문이다. "읽지 못한 뒷부분"도 쓰지 않는다.
- `limit.findings_cut`이 함께 온다(2,100곳이 저마다 TLS를 거절한 캡처: 결론 50개, 정리하지 못한 문제 100건). 노란 상자 아래에 보통 글자로 둔다.

## 깨지거나 잘린 파일

캡처를 저장하다 끊기거나 파일을 덜 받으면 뒷부분을 읽지 못한다. **어떤 경우에도 "문제 없음"처럼 보이면 안 된다.** 시안의 `#C/cut`, `#C/cutnone`, `#C/broken`이 아래 세 가지다.

| 경우 | 결론 | 표시 | 다음 할 일 |
| --- | --- | --- | --- |
| 일부만 읽었고 문제를 찾음 | 찾은 문제 그대로 | 일부만 읽음 + 이유 | 찾은 문제의 할 일 |
| 일부만 읽었고 문제를 못 찾음 | 이 캡처로는 판단할 수 없습니다 | 일부만 읽음 + 이유 | 1. 캡처를 다시 저장하거나 원본 파일을 다시 받기 2. 다시 캡처하는 명령 |
| 하나도 못 읽음 (업로드 오류 400, 422) | 파일을 읽지 못했습니다 | 문제가 없다는 뜻이 아니라는 설명 | 다시 저장, Wireshark로 열어 보기, FortiGate 로그면 16진수가 나오게 다시 캡처 |

일부만 읽었을 때 나머지 칸은 이렇게 바꾼다.

| 칸 | 바꾸는 것 |
| --- | --- |
| 머리글 | "읽은 연결 {n}건". 시각은 `capture`의 끝까지. 원래 길이는 모르므로 쓰지 않는다 |
| 신고 칸 옆 | "읽은 부분에서 문제 {n}건을 찾았습니다" 또는 "일부만 읽어 판단할 수 없습니다" |
| 표의 정상 줄 | "정상" 대신 "읽은 {n}건". `✓`는 두되 **초록색 대신 회색** |
| 시간 띠 | 읽은 곳에서 노란 선으로 끊고 그 뒤에 빗금과 "읽지 못함". 정상 줄의 이름은 "읽은 통신", 회색 |
| 패킷 그림 | 문제 줄은 그대로. 문제가 없는 줄은 제목을 "읽은 연결 하나의 흐름"으로 하고 회색 |
| 알 수 없는 것 | 맨 앞에 "읽지 못한 뒷부분" |
| 신고 주소 찾기 | 못 찾으면 "없음"이 아니라 `inconclusive` |
| 전달문 | `[한계] 일부만 읽음. …` 줄을 반드시 넣는다 |
| "확인한 것" 목록 | 보이지 않는다. 모두 확인한 것으로 읽힌다 |

업로드 오류에서는 결과 화면으로 넘어가지 않는다. 직전에 본 다른 파일의 결과도 지운다. 400의 이유는 "파일이 깨졌거나 지원하지 않는 형식입니다", 422는 "읽을 수 있는 통신이 없습니다" / "No readable traffic was found"로 쓴다. 서버의 오류 글자를 그대로 보여 주지 않는다.

**API 확인** (`7d4853e`에 `cut_problem`, `cut_clean`을 넣음):

| 캡처 | 응답 |
| --- | --- |
| `cut_clean` | `inconclusive`, `partial: true`, `limit.cut`과 `limit.damaged` |
| `cut_problem` | `problem`, `partial: true`, `limit.cut` |
| 두 파일에서 없는 주소 찾기 | `inconclusive` |

- `limits`에 `limit.cut`이 있으면 "파일이 끊겨 {시각}까지만 읽었습니다"를 쓴다. 시각은 `capture.end`, `null`이면 그 `limits`의 문구를 그대로 쓴다.
- `partial`이 `true`인 한계가 여럿이면 `limit.cut`을 먼저, 나머지는 받은 순서로 같은 상자에 이어 쓴다.

## API에 있는 것과 없는 것

PR #50(`7d4853e`)의 코드에 이 폴더의 합성 캡처를 넣어 응답을 직접 확인했다. **"필수"가 채워지지 않으면 v7.14.0의 첫 화면을 내보내지 않는다.** "권장"은 없을 때의 화면으로 먼저 낼 수 있다.

### 그대로 쓸 수 있는 것

`status`, `coverage`, `findings`의 순서, `kind`, `category`, `side`, `confidence`, `failed_stage`, `stages`, `endpoints`, `affected_sessions`, `ok_count`. 패킷 그림의 시각과 방향은 `evidence`의 `session_id`로 `/api/flow`를 불러 `packets[packet_index]`의 `ts`, `direction`, `flags`, `payload_len`에서 얻는다. 결론 하나에 세션이 6개까지이므로 고른 줄만 부른다.

### 필수

여덟 개 모두 있다. 화면은 이렇게 쓴다.

| # | 화면에 필요한 것 | 필드 | 쓰는 법 |
| --- | --- | --- | --- |
| 1 | 두 언어 문장 | `title_msg`, `why_msg[]`, `cannot_tell_msg[]`, `evidence[].note_msg`, `next_steps[].text_msg`, `notices_msg[]`, `limits[]` | `{key, params}`로 화면이 문장을 만든다. 모르는 `key`면 옆의 한국어 문장을 보이고 오류를 남긴다. 값이 `{"text": …}`면 캡처에서 온 이름이다 |
| 2 | FortiGate 먼저, 6줄 묶음 | `next_steps`의 순서, `command`, `stop_command` | 순서를 바꾸지 않는다. `stop_command`가 있으면 debug flow 묶음 모양으로 그린다 |
| 3 | 실행할 곳 | `where` | 위 표 |
| 4 | 명령이 없는 이유 | `command_status` | `ok`, `none`, `blocked` |
| 5 | 명령에 캡처의 이름을 넣지 않기 | 빈칸 `'<도메인>'` | 그대로 보인다 |
| 6 | 신고 주소 찾기 | `?q=`의 `search`, `clients`, `servers` | 위 "신고 칸" |
| 7 | 시각 | `capture`, `first_seen`, `last_seen` | UTC 초를 PC의 시간대로 바꿔 시간대와 함께 쓴다. `null`이면 "시각 기록 없음" / "Time not recorded" |
| 8 | 일부만 읽었는지 | `partial`, `limits[].partial` | 위 "깨지거나 잘린 파일". |

맨 바깥 `next_steps`는 `status`가 `problem`이 아닐 때의 할 일이다.

### 권장

| # | 화면에 필요한 것 | 지금 API | 제안하는 형태 | 없을 때 |
| --- | --- | --- | --- | --- |
| 9 | 단계별 수치 | 결과만 있음 | `stages[].ms` | "됨"이라고만 쓴다 |
| 10 | 느림과 해당 없음 | 느림도 `failed`, 안 쓴 단계도 `not_seen` | `stages[].result`에 `slow`, `not_used` | 화면이 `kind`와 순서로 계산한다 (위 규칙). TLS를 안 쓴 연결은 `?`로 보인다 |
| 11 | "6건 중 6건 실패"의 전체 수 | `affected_sessions`, `ok_count`가 있지만 더할 수 없음 | `target_total`: 같은 서버와 포트의 모든 연결 수(겹치지 않게) | "접속 6건 실패 · 문제없음 0건" ([횟수 쓰는 법](#횟수-쓰는-법)) |
| 12 | 목적지 이름 | DNS와 HTTP 결론의 제목 안에만 있음 | `endpoints.name`, `name_source` | 주소만 쓴다 |
| 13 | 정상 통신 묶음 | 없음 | `traffic` ([API에 더할 필드](#api에-더할-필드)) | 정상 줄 대신 "세션 {judged}개를 판단했고, 위 결론 말고는 문제를 찾지 못했습니다" / "{judged} sessions were judged. No problems other than the findings above" 한 줄. **빼기로 정상 수를 만들지 않는다.** 결론이 없으면 이 줄을 없앤다. `partial`이 `true`면 앞에 "읽은 부분에서"를 붙인다 |
| 14 | 시간 띠 | 없음 | `timeline` ([API에 더할 필드](#api에-더할-필드)) | 칸을 없앤다. 패킷 그림이 그 높이를 쓴다 |
| 14-1 | 이 캡처에 나온 PC와 서버 | 없음 | `hosts` ([API에 더할 필드](#api에-더할-필드)) | 칸을 없앤다 |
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

"어느 쪽"의 글자: `server` 서버 쪽 / Server side, `client` 클라이언트 쪽 / Client side, `network` 중간 구간 / Network path, `unknown` 이 캡처로는 알 수 없음 / Cannot tell. TLS 거절(`tls_alert`)의 `side`는 거절을 보낸 쪽이므로 "서버 쪽이 거절" / "Rejected by server side"처럼 쓴다.

### 합성 캡처로 확인한 결과

`7d4853e`를 담은 앱(PR #54, `ebcc126`)에 캡처 21개와 HAR 1개를 넣었다.

| 캡처 | `status` | 볼 것 |
| --- | --- | --- |
| 장애 7개, `multi`, `big`, `slow.har` | `problem` | |
| `name_search` | `problem` | `erp.example.com`으로 찾으면 `findings: [1, 2, 0]`, `notes: [2]`, `by_address: [0]` |
| `dns_errors` | `problem` | SERVFAIL 60개가 결론 1개, 없는 이름 3개는 결론 3개 |
| `udp_stop` | `problem` | 요청 11건 실패, 답을 받은 요청 5건 |
| `cut_problem` | `problem`, `partial` | |
| `normal`, `dns_retry`, `syn_once`, `udp_rare`, `limit_only` | `no_problem_found` | `dns_retry`, `syn_once`, `udp_rare`는 참고 1건, `limit_only`는 `limit.not_dns` |
| `partial`, `cut_clean`, `short_capture` | `inconclusive` | `cut_clean`은 `partial`. `short_capture`의 첫 할 일은 `step.capture_longer` |

앞서 적었던 API의 문제 셋(`packet_loss`의 `ok_count`, 읽지 못한 주소 찾기, 참고의 시간)은 모두 고쳐졌다.

## 접근성과 글자

- 보통 글자는 14px, 보조 글자는 12.5px 이상. 명암비 4.5:1 이상. 색 값은 시안의 CSS 변수를 쓴다.
- 표의 줄은 키보드로 고를 수 있어야 하고 고른 줄을 화면 낭독기에 알린다.
- 글꼴은 PC에 있는 것만 쓴다 (Segoe UI, 맑은 고딕).

## 다시 만들기

```
python tools/make_captures.py <출력 폴더>   # scapy 필요
python tools/blank.py <PNG...>               # pillow 필요. 가장 큰 빈칸의 비율
node tools/shoot.js                         # playwright 필요. 캡처 저장과 화면 밖 항목 측정
```

## 개발 순서와 완료 기준

"권장" 표의 필드가 없어도 1~6을 끝낼 수 있다. 없을 때의 화면은 그 표의 마지막 칸을 따른다. 각 단계는 따로 병합할 수 있게 나누고, **6까지 끝나기 전에는 새 화면을 기본으로 켜지 않는다.** 캡처는 `tools/make_captures.py`로 만든다.

| 순서 | 만들 것 | 끝났다고 보는 기준 |
| --- | --- | --- |
| 1 | **문구와 규칙 함수.** `ko`, `en` 문구, `_msg`로 문장 만들기, 횟수와 단위, 단계 칸, 한계의 자리 | 두 언어의 키가 같고, 캡처 22개의 모든 결론에서 빈칸, `undefined`, 모르는 키가 없다. 모르는 `kind`와 `key`가 와도 멈추지 않는다 |
| 2 | **결론과 상태.** 머리글, 오른쪽 답, 상태별 문구, 일부만 읽음, 업로드 오류 | 위 표의 `status`와 화면의 결론이 같다. `partial`이거나 파일을 못 읽으면 "문제를 찾지 못했습니다"와 초록색이 없다 |
| 3 | **왼쪽 표.** 문제, 정상, 참고, 보안 신호. 키보드로 고르기 | `findings` 50개에서도 멈추지 않는다. 참고와 보안 신호는 문제 건수에 없고 자동으로 골라지지 않는다. `src`, `dst`가 비어도 `:443`만 남지 않는다 |
| 4 | **다음에 할 일과 전달문.** 명령, 안내, 복사 | 화면의 명령, 복사한 글자, API의 `command`가 두 언어에서 같다. 안내가 0, 1, 3개여도 모두 보인다. 전달문의 결론에 캡처의 이름이 없다. `OPEN_STEPS`를 1과 전부로 바꿔도 통과한다 |
| 5 | **신고 칸.** `?q=`, 이름의 두 묶음, 못 찾음, 판단 불가 | 아래 "찾기 시험"이 모두 맞다. `x;reboot`과 `999.1.1.1`에서 명령이 만들어지지 않는다 |
| 6 | **그림과 배치.** 패킷 그림, 좁은 창, 언어 바꾸기 | 아래 "화면 시험"이 모두 맞다. 증거를 누르면 그 패킷이 강조된 세션 화면이 열린다 |
| 7 | **빈 왼쪽 채우기.** `hosts`, `traffic`, `timeline`이 오면 차례로. 그다음 정상 연결과 비교 | `normal`과 `partial`에서 가장 큰 빈 사각형이 1440×900에서 10%를 넘지 않는다. 주소를 누르면 그 통신을 찾는다 |

**찾기 시험**

| 캡처 | 넣는 글자 | 보여야 하는 것 |
| --- | --- | --- |
| `name_search` | `erp.example.com` | 묶음 1에 TLS 거절과 참고, 묶음 2에 8443 접속 실패. 고른 줄은 TLS 거절 |
| `name_search` | `198.51.100.44` | 묶음 제목 없이 문제 2줄 |
| `dns_errors` | `app07.example.net` | SERVFAIL 결론과 "이 묶음에 들어 있습니다" |
| `dns_retry` | `192.0.2.34` | "이 통신에서는 문제를 찾지 못했습니다"와 참고 1건 |
| `multi` | `192.0.2.11` / `192.0.2.99` | 묶인 줄 / "이 캡처에 없습니다" |
| `short_capture` | `198.51.100.20` | 판단 불가. 10초 안내와 다시 캡처하는 명령이 펼쳐져 있다 |
| `cut_clean` | `192.0.2.99` | 판단 불가. "없음"이라고 하지 않는다 |

**화면 시험** (두 언어, 위 캡처 모두)

- 1440×900에서 페이지가 스크롤되지 않는다. 전달문 상자 안의 스크롤은 괜찮다.
- 1280×720에서 ["작은 화면에서 먼저 보일 순서"](#작은-화면에서-먼저-보일-순서)의 1~7이 스크롤 없이 보인다.
- 결과 화면의 가장 큰 빈 사각형이 1440×900에서 10%, 1920×1080에서 15%를 넘지 않는다 (`tools/blank.py`).
- `normal`, `dns_retry`, `syn_once`, `udp_rare`, `limit_only`의 첫 화면에 빨강, 노랑, `✕`, `!`가 없다.
- 판단 불가인 화면의 큰 제목이 "판단할 수 없습니다"이고 빨강이 없다.
- 주소와 포트, FortiGate 명령 한 개가 줄 가운데에서 나뉘지 않는다.
- 영어 화면에 한국어가 남지 않는다. 명령의 빈칸 `<도메인>`과 그것을 가리키는 글은 예외다.
- 화면 어디에도 `affected_sessions`와 `ok_count`를 더하거나 `coverage`에서 뺀 수가 없다.
