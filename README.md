# WireBoard v7.13.5

네트워크 캡처 파일을 PC 안에서 분석하는 장애 분석 도구. Windows에서 EXE 하나로 실행하고 브라우저로 본다.

동작 순서와 설계 이유는 [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) 에 있다.

## 특징

- **캡처는 PC 밖으로 나가지 않음**: 캡처 파일은 어떤 경우에도 외부로 보내지 않는다. 외부 접속은 기본으로 없고, 직접 켰을 때만 생긴다([외부 접속](#외부-접속)).
- **단일 EXE**: Python 설치가 필요 없다.
- **통신 상태 진단**: 연결 실패, 왕복 시간, 재전송, 네트워크·서버 구분.
- **공격 탐지 7종**과 YARA 서명 룰 10개. MITRE ATT&CK 번호를 붙인다.
- **명령줄 분석**: 화면 없이 JSON·PDF 로 뽑는다.

## 지원 포맷

| 포맷 | 설명 |
|------|------|
| `.pcap` / `.pcapng` | Wireshark / tcpdump 캡처 (dpkt → scapy → struct 3단계 폴백) |
| `.har` | 브라우저 HTTP Archive |
| `.log` / `.txt` / `.tcpdump` | FortiGate `diagnose sniffer packet` 출력(verbose 1~6) 또는 tcpdump 텍스트 출력 |

위 확장자만 받고, 실제 형식은 내용을 보고 정한다. 텍스트 로그에 16진수 덤프가 있으면(FortiGate verbose 3·6 등) pcap 으로 바꿔 분석하고, 바꾼 pcap 을 내려받을 수 있다. 16진수가 없으면 주소와 포트 정도만 보이고 재전송·왕복 시간은 볼 수 없다.

브라우저에서 바꾸기만 하는 별도 도구는 [web/sniffer2pcap](web/sniffer2pcap/README.md) 에 있다.

## 주요 기능

### 화면

| 위치 | 내용 |
|------|------|
| Overview | 트래픽 요약, 상위 IP, 프로토콜 비율, HTTP 상태 코드 |
| Investigate › Sessions/Packets | 전체 패킷 목록(최대 50,000개)과 세션 검색. 세션을 누르면 패킷별 흐름과 주고받은 내용 |
| Investigate › Traffic | 시간대별 트래픽과 메모, IP 순위, 상위 대화 |
| Investigate › Protocol | 프로토콜 구조, HTTP, DNS(응답 시간·무응답), TLS(접속 도메인·협상 성공 여부) |
| Investigate › Health Diagnostics | 연결 상태 점수, 네트워크·서버 구분 판정, 캡처 품질 경고 |
| Investigate › GeoIP / YARA | 국가별 분포 지도 / 서명 룰 결과 |
| Investigate › HAR Waterfall | HAR 파일일 때만. 요청별 시간 |
| Output | 두 캡처 비교 |

내보내기는 PDF 리포트, JSON, IOC CSV. 위험 등급의 근거와 원인 설명은 아직 화면에 없고 PDF 와 `/api/summary` 에만 있다. 탐지된 공격의 전체 목록도 PDF 와 API 에서 본다.

### 공격 탐지

| 탐지기 | MITRE ATT&CK | 기준 |
|--------|-------------|------|
| PortScan | T1046 | 한 주소가 한 서버의 서로 다른 포트 20개 이상에 접속 (100개 이상이면 high) |
| Beacon | T1071 | 같은 두 주소 사이 접속 5번 이상, 간격 편차(CV) 20% 이하 |
| BruteForce | T1110 | 같은 서비스에 10번 이상 접속하고 90% 이상 실패, 또는 1초에 RST 10번 이상 |
| DoS | T1499 | 한 세션에서 평균 200바이트 이하 패킷이 2,000개 이상 또는 초당 500개 이상 |
| DDoS | T1498 | 한 서버에 주소 6개 이상에서 초당 2,000개 이상 |
| Exfiltration | T1041 | 외부로 1MB 이상 보내면서 연결이 5개를 넘거나 보낸 양이 100MB 를 넘음 |
| CommFailure | T1595 | TCP 세션 중 RST 가 10건 이상이고 비율이 40% 이상 |
| YARA | 룰마다 다름 | 내장 룰 10개 (ShellShock, Log4Shell, SQLi, XSS, C2, Mirai 등) |

- 탐지기는 **대상 IP 하나의 세션만** 본다. 지정하지 않으면 가장 자주 나온 IP 를 고른다. 다른 IP 사이의 공격은 대상 IP 를 바꿔 다시 분석해야 보인다.
- 탐지기마다 가장 심한 결과 하나만 낸다.
- 정상 업무도 같은 모양을 만들 수 있다. 결과는 확인할 단서이지 공격의 증거가 아니다.

## 실행 방법

### EXE (Python 불필요)

```
WireBoard.exe
```

더블클릭하거나 터미널에서 실행하면 브라우저가 `http://127.0.0.1:8764` 를 연다. 8764 가 쓰이고 있으면 다음 빈 포트를 쓰고, 실제 주소는 실행 창에 나온다.

### 소스에서 실행

```bash
pip install -r requirements.txt
python launcher.py
```

### 명령줄에서 분석만

```bash
WireBoard.exe analyze capture.pcap --json out.json --pdf out.pdf --target 192.0.2.10
```

소스에서는 `python launcher.py analyze ...`. `--json` 을 빼면 요약을 화면에 찍는다.

### 라이브 캡처 (선택)

Npcap 또는 libpcap 과 관리자 권한이 있으면 PC 의 인터페이스에서 바로 캡처한다. 한 번에 최대 100,000개 패킷, 300초까지.

### 환경변수

| 이름 | 기본값 | 용도 |
|------|--------|------|
| `WIREBOARD_MAX_PCAP_MB` | 2048 | pcap·pcapng 업로드 한도 |
| `WIREBOARD_MAX_TEXT_MB` | 300 | HAR·텍스트 로그 업로드 한도 |
| `WIREBOARD_LOG_TZ_OFFSET` | 0 | FortiGate 텍스트 로그의 시간대 (예: 한국 9) |
| `ENABLE_EXTERNAL_REPUTATION` | 꺼짐 | 외부 평판 조회 ([외부 접속](#외부-접속)) |
| `ABUSEIPDB_API_KEY` | 없음 | AbuseIPDB 키. 위 스위치가 켜져 있을 때만 쓴다 |
| `WIREBOARD_LLM_*` | 꺼짐 | 로컬 LLM 초안 ([설명](docs/local-llm-draft.md)) |
| `WIREBOARD_LICENSE`, `WIREBOARD_LICENSE_ENFORCE` | 없음, 0 | 라이선스 ([설명](docs/LICENSING_AND_LEGAL.md)) |

`.env.example` 은 이름을 적어 둔 견본이다. 프로그램이 `.env` 파일을 직접 읽지는 않으므로 환경변수로 설정한다.

### GeoLite2 mmdb 배치 (선택, 정확도 향상)

MaxMind에서 `GeoLite2-Country.mmdb`를 무료 계정으로 다운로드해 `WireBoard.exe`와 같은 폴더(소스 실행이면 `backend/`)에 두면 자동으로 읽는다. 없으면 내장 CIDR 표를 쓴다.

### 고급: 로컬 LLM 보고서 초안 (실험적, 기본 꺼짐)

이미 로컬 LLM 런타임(Ollama 등)을 쓰는 사용자를 위한 선택 기능입니다. 꺼져 있으면 아무 영향이 없습니다. 설정과 한계는 [docs/local-llm-draft.md](docs/local-llm-draft.md) 참고.

## API 엔드포인트

### 핵심 흐름

```
POST /api/upload  →  POST /api/analyze  →  GET /api/panels/{id}, GET /api/summary/{id}
```

업로드 응답의 `capture_token` 을 이후 요청의 `X-Upload-Token` 헤더에 넣는다. 없거나 다르면 403 이다.

### 전체 엔드포인트

| Method | Path | 설명 |
|--------|------|------|
| `POST` | `/api/upload` | 캡처 파일 업로드 (pcap 2 GB, 텍스트·HAR 300 MB) |
| `GET` | `/api/upload/{upload_id}/pcap` | 텍스트 로그에서 바꾼 pcap 내려받기 |
| `POST` | `/api/analyze` | 공격 탐지 + 분석 실행 (`upload_id`, `target_ip?`) |
| `GET` | `/api/panels/{upload_id}` | 10개 분석 패널 데이터 통합 반환 |
| `GET` | `/api/health/{upload_id}` | 통신 상태 진단: 연결 실패, 왕복 시간, 재전송, 네트워크·서버 판정 |
| `GET` | `/api/har/{upload_id}` | HAR 요청별 시간 (HAR 파일만) |
| `GET` | `/api/drilldown/{upload_id}?ip=` | IP별 세션 드릴다운 |
| `GET` | `/api/flow/{upload_id}?session_id=` | 세션 packet-by-packet (seq/ack/flags) |
| `GET` | `/api/stream/{upload_id}?session_id=` | 세션에서 주고받은 내용 (저장된 앞부분만) |
| `GET` | `/api/packets/{upload_id}` | 전역 패킷 목록 (최대 50,000개, 필터·페이지네이션) |
| `POST` | `/api/filter` | 자연어 쿼리를 Wireshark 표현식으로 바꾸고 맞는 세션 반환 (최대 200개) |
| `POST` | `/api/filter/translate` | `/api/filter` 와 같은 동작 (변환식과 세션을 함께 반환) |
| `POST` | `/api/compare` | 두 캡처 비교 (`base_upload_id`, `current_upload_id`) |
| `GET` | `/api/annotations/{upload_id}` | 어노테이션 목록 조회 |
| `POST` | `/api/annotations` | 어노테이션 저장 |
| `GET` | `/api/summary/{upload_id}` | 자연어 요약 + 위험 등급 + 방어 권고 |
| `GET` | `/api/geoip/{upload_id}` | 공격자/외부 IP GeoIP 조회 결과 |
| `GET` | `/api/yara/{upload_id}` | YARA 서명 매칭 결과 |
| `GET` | `/api/export/{upload_id}` | JSON 내보내기 |
| `POST` | `/api/export/{upload_id}/pdf` | PDF 리포트 생성 |
| `GET` | `/api/export/{upload_id}/ioc` | IOC CSV (공격자 IP + 도메인) |
| `POST` | `/api/export` | 형식 지정 내보내기: csv, json, suricata, snort (excel, pdf 는 선택 패키지 필요) |
| `GET` | `/api/summary/{upload_id}/ai-draft` | 로컬 LLM 초안 (기본 꺼짐) |
| `GET` | `/api/capture/capability`, `/api/capture/interfaces` | 라이브 캡처 가능 여부, 인터페이스 목록 |
| `POST` | `/api/capture/start`, `/api/capture/{capture_id}/stop` | 라이브 캡처 시작, 종료 후 분석 |
| `GET` | `/api/capture/{capture_id}/status` | 라이브 캡처 상태 |
| `GET` | `/api/license/status` | 라이선스 상태 |
| `POST` | `/api/license/activate` | 라이선스 등록 |
| `GET` | `/health` | 서버 생존 확인. 화면 파일이 없어지면 503 `degraded` |

### 업로드 응답 예시

```json
{
  "upload_id": "550e8400-e29b-41d4-a716-446655440000",
  "capture_token": "…",
  "source_type": "pcap",
  "session_count": 1247,
  "parse_warnings": [],
  "pcap_available": false
}
```

### 분석 응답 스키마

```json
{
  "flows": [...],
  "sessions": [...],
  "attacks": [{"attack_type": "PortScan", "severity": "high", "mitre_id": "T1046", "src_ip": "..."}],
  "plotly_xs": [...],
  "plotly_ys": [...],
  "analysis_duration_ms": 342.1,
  "target_ip": "192.0.2.10",
  "partial_failure": false,
  "reputation": {...}
}
```

## 아키텍처

```
launcher.py          ← uvicorn 데몬 + 포트 탐색 + 브라우저 자동 실행
backend/
  main.py            ← FastAPI 앱 + 미들웨어 + 라우터 등록
  routers/           ← 엔드포인트 (upload, analyze, panels, flow, ...)
  services/
    parser/          ← pcap / har / fortigate / tcpdump 파서
    analytics/       ← 통신 상태, TCP, DNS, TLS, GeoIP, 비교 등 분석
    attack_detector/ ← 탐지기 7종 + YARA
    narrative/       ← 요약 문장, 로컬 LLM 초안(선택)
    report/, export/ ← PDF, JSON
  cli.py             ← 명령줄 분석
  store/             ← SessionStore (LRU 10건, TTL 900초)
  models/            ← SessionModel (Pydantic v2 strict)
frontend/            ← React 18 + TypeScript + Vite (SPA)
```

## 빌드

```batch
build.bat
```

출력: `dist\WireBoard.exe` (v7.13.5 기준 약 56 MB, PyInstaller onefile). 빌드 설정 `WireBoard.spec` 은 저장소에 없어 빌드 PC 에 있어야 한다.

## 테스트

```bash
# 전체 테스트 (v7.13.5 기준 1,091개)
pip install pytest
python -m pytest tests/ -q -m "not performance"

# 특정 카테고리
pytest tests/test_analyze.py -v
pytest tests/test_yara_scan.py -v
pytest tests/test_geoip.py -v
```

## 의존성

| 패키지 | 버전 | 용도 |
|--------|------|------|
| fastapi | 0.115.0 | REST API 프레임워크 |
| uvicorn | 0.30.6 | ASGI 서버 |
| python-multipart | 0.0.9 | 파일 업로드 |
| httpx | 0.28.1 | 테스트, 외부 평판 조회·온라인 라이선스 확인(켰을 때만) |
| dpkt | ≥1.9.8 | PCAP 파싱 (primary) |
| scapy | ≥2.5.0 | PCAP 파싱 (fallback) |
| geoip2 | ≥4.8.0 | GeoIP mmdb 조회 (선택) |
| yara-python | ≥4.5.0 | YARA 룰 매칭 (선택) |

화면의 PDF 리포트는 외부 패키지 없이 만든다. `openpyxl` 과 `reportlab` 은 `POST /api/export` 의 excel·pdf 형식에만 필요하고 EXE 에는 들어 있지 않다. 없으면 501 을 돌려준다.

## 보안

- **바인딩**: `127.0.0.1` 만 연다(기본 포트 8764). 다른 PC 에서 접속할 수 없다.
- **브라우저를 통한 접근 차단**: Host 가 루프백이 아니면 400, 다른 출처의 요청은 403
- **업로드별 토큰**: 캡처마다 `capture_token` 이 있어야 읽는다
- **파일 크기**: pcap 2 GB, 텍스트·HAR 300 MB 상한 (Content-Length 사전 검사 + 읽으면서 검사)
- **UUID 검증**: 전 엔드포인트 (400 반환, 422 아님)
- **TTL**: 세션 900초 / LRU 10건 자동 삭제

### 외부 접속

기본 상태의 분석은 외부 접속을 하지 않는다. 아래 경우에만 생기고, 어느 경우에도 캡처 파일은 보내지 않는다.

| 언제 | 어디로 | 무엇이 나가나 |
|------|--------|---------------|
| `ENABLE_EXTERNAL_REPUTATION=1` | ip-api, URLhaus, AbuseIPDB(키가 있을 때) | 조회할 대상 IP 하나 |
| 위와 같음 | Feodo Tracker | 없음 (목록만 내려받음) |
| `WB1.` 로 시작하지 않는 온라인 라이선스 키를 등록하거나 상태를 확인할 때 | Lemon Squeezy | 라이선스 키 |

## 데이터 재수집 안내

WireBoard는 **오프라인 분석 툴**이라 운영 DB·사용자 계정·쿠키·테넌트 설정이 없다. 업로드 파일은 세션 메모리에만 머물다 TTL/LRU로 삭제된다(`backend/routers/capture.py`는 임시파일만 사용).
기본 동작(PCAP 분석·내장 GeoIP 폴백·OUI·YARA·데모 pcap·사전 빌드 UI)은 **레포만으로 완결**된다. 레포에 없는 것은 아래가 전부이며, 모두 **선택** 항목이다.

| # | 무엇이 (이름·형식·위치) | 왜 없나 | 어떻게 다시 확보하나 / 어디서 얻나 |
|---|---|---|---|
| 1 | **`GeoLite2-Country.mmdb`** (MaxMind 바이너리 DB) — `WireBoard.exe` 옆, 소스 실행이면 `backend/` (`backend/services/analytics/geoip_analyzer.py`의 검색 경로) | MaxMind EULA상 재배포 불가 + 대용량 | **원천 재수집**: maxmind.com 무료 GeoLite2 계정 가입 → Download Files → *GeoLite2 Country* (`.mmdb`) 받아 위 경로에 배치. 없으면 레포의 `geoip_fallback.json`(CIDR 폴백)으로 자동 동작. |
| 2 | **라이선스 서명 개인키** `wireboard_license_ed25519.key` (Ed25519 개인키 hex 1줄) — 저장소 밖에 보관하고 `tools/sign_license.py --key` 로 경로를 준다 | 비밀(배포 시 누구나 라이선스 위조 가능) | **백업 복원**: 제품 소유자 보관본. **분실 시 재생성**: 새 Ed25519 키쌍 생성 → 개인키 hex를 파일로 저장 → 공개키 hex로 `backend/services/licensing.py`의 `_LICENSE_PUBKEY_HEX` 교체 후 재빌드(기존 발급 라이선스는 무효화됨). 앱 실행에는 불필요(기본 비게이팅). |
| 3 | **사용자 라이선스 토큰** `WB1.<payload>.<sig>` — `license.dat`(EXE 옆 또는 작업 디렉터리) 또는 env `WIREBOARD_LICENSE` | 구매자 개인 데이터(이메일 포함, PII) | **재생성**: 소유자가 `python tools/sign_license.py --email <구매자> [--expires YYYY-MM-DD] [--seats N]` 실행 → 토큰 전달. 구매자는 `POST /api/license/activate` 또는 `license.dat`에 붙여넣기. 상세: `docs/LICENSING_AND_LEGAL.md`. 기본(`WIREBOARD_LICENSE_ENFORCE=0`)에선 없어도 모든 기능 동작. |
| 4 | **Lemon Squeezy 라이선스 키** (온라인 검증, `licensing.verify_online()`) | 구매자별 비밀 | **원천 재수집**: Lemon Squeezy 스토어 대시보드(구매 시 발급). 스토어/제품 설정값은 레포 코드에 없음 — 실제 운영 여부·스토어 ID **미확인**. 선택 기능. |
| 5 | **`ABUSEIPDB_API_KEY`** (env 문자열) + `ENABLE_EXTERNAL_REPUTATION=1` | 비밀(API 키) | **원천 재수집**: abuseipdb.com 계정 → API 키 발급 → 환경변수로 설정(레포의 `.env.example`를 템플릿으로 사용 가능). ip-api·URLhaus·Feodo는 키 불필요, 옵트인 스위치만 켜면 됨. 기본 꺼짐(외부 호출 0건). |
| 6 | **로컬 LLM 모델 가중치** (예: `llama3.2:3b`) — Ollama 또는 OpenAI 호환 서버, loopback 주소만 허용 | 대용량(GB 단위) + 제3자 라이선스 | **원천 재수집**: [Ollama](https://ollama.com/download) 설치 → `ollama pull llama3.2:3b` → `WIREBOARD_LLM_ENABLED=1` (선택: `WIREBOARD_LLM_API/URL/MODEL/TIMEOUT`). 상세: `docs/local-llm-draft.md`. 평가 재실행: `python eval/llm_draft/run_eval.py --model llama3.2:3b`. 숨은 실험 기능, 기본 꺼짐. |
| 7 | **`WireBoard.exe`** (PyInstaller onefile, 약 56 MB) | 빌드 생성물(대용량) | **재생성**: `pip install -r requirements.txt` → `build.bat` → `dist\WireBoard.exe`. 배포본은 [GitHub Releases](https://github.com/choiceguidelab/WireBoard/releases)에서 `SHA256SUMS.txt` 와 함께 받는다. |
| 8 | **프론트엔드 빌드** `backend/static/` (레포에 포함) / `frontend/node_modules/` (미포함) | node_modules는 생성물 | UI를 수정할 때만: `cd frontend && npm ci && npm run build` → `vite.config.ts`의 `outDir`로 `backend/static/` 재생성. |
| 9 | **테스트 외부 도구**: Node.js(sniffer2pcap 웹 테스트), Wireshark `tshark`(`C:\Program Files\Wireshark\tshark.exe` 또는 PATH) | 시스템 설치 프로그램 | **원천 재수집**: nodejs.org, wireshark.org 설치. 없으면 해당 테스트만 skip. 테스트 픽스처(`tests/fixtures/`)와 데모 pcap(`backend/static/demo.pcap`)은 레포에 포함. |
| 10 | **실제 분석 대상 PCAP/로그** (pcap/pcapng/FortiGate 로그/HAR) | 고객 네트워크 트래픽(PII·기밀) | **원천 재수집**: 분석할 현장 장비에서 직접 캡처(Wireshark/tcpdump/FortiGate `diagnose sniffer` → 웹도구 `web/sniffer2pcap`로 pcap 변환). 레포에 넣지 말 것. 데모는 `backend/static/demo.pcap`. |
| 11 | **운영 상태 파일** `wireboard_status.json`, `logs/` | 실행 생성물(gitignore) | **재생성**: `watchdog.ps1`(5분 주기)이 상태 파일을, `launcher.py`가 `logs/`(`WIREBOARD_LOG_DIR`로 변경 가능)를 자동 생성. 복원 불필요. |

## 라이선스

의존성 라이선스 상세: `licenses.txt`
