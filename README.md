# WireBoard v5.4.0

오프라인 PCAP 네트워크 공격/방어 분석 도구. 외부 API 호출 없이 Windows에서 단독 실행.

## 특징

- **완전 오프라인 (기본값)**: 인터넷 연결 없이 동작. 캡처 파일은 어떤 경우에도 외부로 전송하지 않음.
  외부 위협 인텔·지오로케이션 조회는 기본 비활성이며, `ENABLE_EXTERNAL_REPUTATION=1`로
  명시적으로 켠 경우에만 조회 대상 IP 한 개가 외부로 나감.
- **단일 EXE**: PyInstaller 패키징, Python 설치 불필요.
- **6종 공격 자동 탐지** + YARA 서명 기반 페이로드 탐지 (10개 내장 룰)
- **GeoIP 시각화**: 공격자 IP → 국가 코로플레스 지도 (오프라인 CIDR 폴백 내장)

## 지원 포맷

| 포맷 | 설명 |
|------|------|
| `.pcap` / `.pcapng` | Wireshark / tcpdump 캡처 (dpkt → scapy → struct 3단계 폴백) |
| `.har` | 브라우저 HTTP Archive |
| `.log` | FortiGate sniffer verbose 3 / verbose 6 출력 |
| `.txt` / `.tcpdump` | 사람이 읽을 수 있는 tcpdump 텍스트 출력 |

## 주요 기능

### 공격 탐지

| 탐지기 | MITRE ATT&CK | 기준 |
|--------|-------------|------|
| PortScan | T1046 | 1분 내 단일 src → 다수 dst_port |
| Beacon | T1071 | CV 기반 주기적 통신 패턴 |
| BruteForce | T1110 | RST 기반 로그인 실패 집계 |
| DDoS | T1498 | PPS + 다수 src 패턴 |
| Exfiltration | T1041 | outbound 바이트 비율 |
| CommFailure | T1499 | 연결 실패 패턴 |
| YARA | 복수 | 10개 내장 룰 (ShellShock, Log4Shell, SQLi, XSS, C2, Mirai, ...) |

### 분석 패널 (10개)

1. **IP 순위** — Top src/dst IP 집계
2. **프로토콜 분포** — TCP/UDP/ICMP/애플리케이션 계층 비율
3. **타임라인** — 시간대별 트래픽 버킷 + 어노테이션
4. **HTTP 상태** — 상태코드 분포 (2xx/3xx/4xx/5xx)
5. **이상 징후** — RST/Malformed/Retransmit 집계
6. **IP 드릴다운** — 선택 IP의 세션 목록
7. **TLS/SNI** — JA4 핑거프린트 + TLS 버전
8. **DNS** — NXDOMAIN + 쿼리 Top 20
9. **대화 분석** — Top 20 IP 쌍 바이트 교환
10. **공격 목록** — 탐지된 공격 + MITRE ID + 설명

### 기타 기능

- **진단 화면 (미리 보기)**: 캡처 전체에서 실패하거나 느린 통신, 이 캡처의 한계, 다음에 할 일을 한 화면에 표시. 한국어·영어. 파일을 연 뒤 `Diagnosis beta` 를 누르거나 주소 뒤에 `?screen=diagnosis` 를 붙여 연다.
- **GeoIP 지도**: 공격자 IP → 국가 코로플레스 (Plotly choropleth). GeoLite2-Country.mmdb 배치 시 정확도 향상, 없으면 내장 CIDR 폴백 사용.
- **YARA 탐지**: yara-python 설치 시 패킷 페이로드 스캔. 미설치 시 graceful degrade.
- **FlowViewer**: 세션별 packet-by-packet (seq/ack/flags/hex) + HTTP 세션 재생 탭
- **PacketList**: Wireshark 스타일 전역 패킷 뷰어 (최대 50,000개, 필터 + 페이지네이션)
- **자연어 필터**: `ip 192.168.1.1`, `port 443`, `tcp syn` 등 → Wireshark 표현식 변환
- **비교 분석**: 두 캡처 파일 IP/포트/프로토콜/바이트 비교 (신규 IP/포트 감지)
- **내보내기**: JSON / PDF 리포트 / IOC CSV (공격자 IP·도메인)
- **어노테이션**: 타임라인 마커 + 코멘트 저장
- **테마**: 다크 / 라이트 모드 (localStorage 저장)

## 실행 방법

### EXE (Python 불필요)

```
WireBoard.exe
```

자동으로 `http://127.0.0.1:8765` 열림. 더블클릭 또는 터미널에서 실행.

### 소스에서 실행

```bash
pip install -r requirements.txt
python launcher.py
```

### GeoLite2 mmdb 배치 (선택, 정확도 향상)

MaxMind에서 `GeoLite2-Country.mmdb`를 무료 계정으로 다운로드 후 `WireBoard.exe`와 같은 디렉터리에 배치하면 자동 로드.

### 고급: 로컬 LLM 보고서 초안 (실험적, 기본 꺼짐)

이미 로컬 LLM 런타임(Ollama 등)을 쓰는 사용자를 위한 선택 기능입니다. 꺼져 있으면 아무 영향이 없습니다. 설정과 한계는 [docs/local-llm-draft.md](docs/local-llm-draft.md) 참고.

## API 엔드포인트

### 핵심 흐름

```
POST /api/upload  →  POST /api/analyze  →  GET /api/panels/{id}
```

### 전체 엔드포인트

| Method | Path | 설명 |
|--------|------|------|
| `POST` | `/api/upload` | 캡처 파일 업로드 (최대 50 MB) |
| `POST` | `/api/analyze` | 공격 탐지 + 분석 실행 (`upload_id`, `target_ip?`) |
| `GET` | `/api/panels/{upload_id}` | 10개 분석 패널 데이터 통합 반환 |
| `GET` | `/api/drilldown/{upload_id}?ip=` | IP별 세션 드릴다운 |
| `GET` | `/api/flow/{upload_id}?session_id=` | 세션 packet-by-packet (seq/ack/flags) |
| `GET` | `/api/packets/{upload_id}` | 전역 패킷 목록 (최대 50,000개, 필터·페이지네이션) |
| `POST` | `/api/filter` | 자연어 쿼리 세션 필터링 |
| `POST` | `/api/filter/translate` | 쿼리 → Wireshark 표현식 변환만 (세션 반환 없음) |
| `POST` | `/api/compare` | 두 캡처 비교 (`base_upload_id`, `current_upload_id`) |
| `GET` | `/api/annotations/{upload_id}` | 어노테이션 목록 조회 |
| `POST` | `/api/annotations` | 어노테이션 저장 |
| `GET` | `/api/summary/{upload_id}` | 자연어 요약 + 위험 등급 + 방어 권고 |
| `GET` | `/api/diagnosis/{upload_id}` | 실패한 단계·쪽·증거를 담은 결론 목록 ([설명](docs/diagnosis-api.md)) |
| `GET` | `/api/geoip/{upload_id}` | 공격자/외부 IP GeoIP 조회 결과 |
| `GET` | `/api/yara/{upload_id}` | YARA 서명 매칭 결과 |
| `GET` | `/api/export/{upload_id}` | JSON 내보내기 |
| `POST` | `/api/export/{upload_id}/pdf` | PDF 리포트 생성 |
| `GET` | `/api/export/{upload_id}/ioc` | IOC CSV (공격자 IP + 도메인) |

### 업로드 응답 예시

```json
{
  "upload_id": "550e8400-e29b-41d4-a716-446655440000",
  "source_type": "pcap",
  "session_count": 1247,
  "parse_warnings": []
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
  "target_ip": "192.168.1.100",
  "partial_failure": false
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
    analytics/       ← 10개 분석 서비스 (IP, TLS, DNS, GeoIP, ...)
    attack_detector/ ← 6종 탐지기 + YARA
    narrative/       ← 자연어 요약 빌더
  store/             ← SessionStore (LRU 10건, TTL 900초)
  models/            ← SessionModel (Pydantic v2 strict)
frontend/            ← React 18 + TypeScript + Vite (SPA)
```

## 빌드

```batch
build.bat
```

출력: `dist\WireBoard.exe` (약 38 MB, PyInstaller onefile)

## 테스트

```bash
# 전체 테스트 (499개)
pytest tests/ -q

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
| httpx | 0.28.1 | 테스트 HTTP 클라이언트 |
| dpkt | ≥1.9.8 | PCAP 파싱 (primary) |
| scapy | ≥2.5.0 | PCAP 파싱 (fallback) |
| geoip2 | ≥4.8.0 | GeoIP mmdb 조회 (선택) |
| yara-python | ≥4.5.0 | YARA 룰 매칭 (선택) |
| reportlab | (내장) | PDF 리포트 생성 |

## 보안

- **바인딩**: `127.0.0.1:8765` — 로컬 전용, 외부 노출 없음
- **외부 API**: 기본 0건 — 외부 조회는 `ENABLE_EXTERNAL_REPUTATION=1` 옵트인 시에만 동작하며,
  이때 ip-api·URLhaus·AbuseIPDB로 조회 대상 IP가, Feodo 블록리스트 다운로드가 발생함
- **파일 크기**: 50 MB 상한 (Content-Length 사전 검사 + 스트리밍 청크)
- **UUID 검증**: 전 엔드포인트 (400 반환, 422 아님)
- **TTL**: 세션 900초 / LRU 10건 자동 삭제
- **EDR**: Windows Defender PASS

## 데이터 재수집 안내

WireBoard는 **오프라인 분석 툴**이라 운영 DB·사용자 계정·쿠키·테넌트 설정이 없다. 업로드 파일은 세션 메모리에만 머물다 TTL/LRU로 삭제된다(`backend/routers/capture.py`는 임시파일만 사용).
기본 동작(PCAP 분석·내장 GeoIP 폴백·OUI·YARA·데모 pcap·사전 빌드 UI)은 **레포만으로 완결**된다. 레포에 없는 것은 아래가 전부이며, 모두 **선택** 항목이다.

| # | 무엇이 (이름·형식·위치) | 왜 없나 | 어떻게 다시 확보하나 / 어디서 얻나 |
|---|---|---|---|
| 1 | **`GeoLite2-Country.mmdb`** (MaxMind 바이너리 DB) — `WireBoard.exe` 옆, 또는 레포 루트/`backend/` (`backend/services/analytics/geoip_analyzer.py`의 검색 경로) | MaxMind EULA상 재배포 불가 + 대용량 | **원천 재수집**: maxmind.com 무료 GeoLite2 계정 가입 → Download Files → *GeoLite2 Country* (`.mmdb`) 받아 위 경로에 배치. 없으면 레포의 `geoip_fallback.json`(CIDR 폴백)으로 자동 동작. |
| 2 | **라이선스 서명 개인키** `wireboard_license_ed25519.key` (Ed25519 개인키 hex 1줄) — 기본 `C:\AI_WORKPLACE\secrets\` (`tools/sign_license.py --key`) | 비밀(배포 시 누구나 라이선스 위조 가능) | **백업 복원**: 제품 소유자(Jayden) 보관본 / `C:\AI_WORKPLACE\secrets\`(gitignore, `ai-workplace-system-backup` 대상 여부 **미확인**). **분실 시 재생성**: 새 Ed25519 키쌍 생성 → 개인키 hex를 위 파일에 저장 → 공개키 hex로 `backend/services/licensing.py`의 `_LICENSE_PUBKEY_HEX` 교체 후 재빌드(기존 발급 라이선스는 무효화됨). 앱 실행에는 불필요(기본 비게이팅). |
| 3 | **사용자 라이선스 토큰** `WB1.<payload>.<sig>` — `license.dat`(EXE 옆 또는 작업 디렉터리) 또는 env `WIREBOARD_LICENSE` | 구매자 개인 데이터(이메일 포함, PII) | **재생성**: 소유자가 `python tools/sign_license.py --email <구매자> [--expires YYYY-MM-DD] [--seats N]` 실행 → 토큰 전달. 구매자는 `POST /api/license/activate` 또는 `license.dat`에 붙여넣기. 상세: `docs/LICENSING_AND_LEGAL.md`. 기본(`WIREBOARD_LICENSE_ENFORCE=0`)에선 없어도 모든 기능 동작. |
| 4 | **Lemon Squeezy 라이선스 키** (온라인 검증, `licensing.verify_online()`) | 구매자별 비밀 | **원천 재수집**: Lemon Squeezy 스토어 대시보드(구매 시 발급). 스토어/제품 설정값은 레포 코드에 없음 — 실제 운영 여부·스토어 ID **미확인**. 선택 기능. |
| 5 | **`ABUSEIPDB_API_KEY`** (env 문자열) + `ENABLE_EXTERNAL_REPUTATION=1` | 비밀(API 키) | **원천 재수집**: abuseipdb.com 계정 → API 키 발급 → 환경변수로 설정(레포의 `.env.example`를 템플릿으로 사용 가능). ip-api·URLhaus·Feodo는 키 불필요, 옵트인 스위치만 켜면 됨. 기본 꺼짐(외부 호출 0건). |
| 6 | **로컬 LLM 모델 가중치** (예: `llama3.2:3b`) — Ollama 또는 OpenAI 호환 서버, loopback 주소만 허용 | 대용량(GB 단위) + 제3자 라이선스 | **원천 재수집**: [Ollama](https://ollama.com/download) 설치 → `ollama pull llama3.2:3b` → `WIREBOARD_LLM_ENABLED=1` (선택: `WIREBOARD_LLM_API/URL/MODEL/TIMEOUT`). 상세: `docs/local-llm-draft.md`. 평가 재실행: `python eval/llm_draft/run_eval.py --model llama3.2:3b`. 숨은 실험 기능, 기본 꺼짐. |
| 7 | **`WireBoard.exe`** (PyInstaller onefile, ~38 MB) | 빌드 생성물(대용량) | **재생성**: `pip install -r requirements.txt` → `build.bat` → `dist\WireBoard.exe`. 배포본은 choiceguidelab 다운로드 페이지(`wp-content` 정적 파일 + SHA-256)에서도 받을 수 있음. |
| 8 | **프론트엔드 빌드** `backend/static/` (레포에 포함) / `frontend/node_modules/` (미포함) | node_modules는 생성물 | UI를 수정할 때만: `cd frontend && npm ci && npm run build` → `vite.config.ts`의 `outDir`로 `backend/static/` 재생성. |
| 9 | **테스트 외부 도구**: Node.js(sniffer2pcap 웹 테스트), Wireshark `tshark`(`C:\Program Files\Wireshark\tshark.exe` 또는 PATH) | 시스템 설치 프로그램 | **원천 재수집**: nodejs.org, wireshark.org 설치. 없으면 해당 테스트만 skip. 테스트 픽스처(`tests/fixtures/`)와 데모 pcap(`backend/static/demo.pcap`)은 레포에 포함. |
| 10 | **실제 분석 대상 PCAP/로그** (pcap/pcapng/FortiGate 로그/HAR) | 고객 네트워크 트래픽(PII·기밀) | **원천 재수집**: 분석할 현장 장비에서 직접 캡처(Wireshark/tcpdump/FortiGate `diagnose sniffer` → 웹도구 `web/sniffer2pcap`로 pcap 변환). 레포에 넣지 말 것. 데모는 `backend/static/demo.pcap`. |
| 11 | **운영 상태 파일** `wireboard_status.json`, `logs/` | 실행 생성물(gitignore) | **재생성**: `watchdog.ps1`(5분 주기)이 상태 파일을, `launcher.py`가 `logs/`(`WIREBOARD_LOG_DIR`로 변경 가능)를 자동 생성. 복원 불필요. |

## 라이선스

의존성 라이선스 상세: `licenses.txt`
