# 변경 기록

v7.13.5 까지의 내용은 [GitHub Releases](https://github.com/choiceguidelab/WireBoard/releases), `RELEASE_NOTES.md`, `release_notes_v*.md` 에 있다. 다음 버전부터 여기에 적는다.

## 아직 안 나온 것

### 추가

- 진단 API `GET /api/diagnosis/{upload_id}`: 캡처 전체에서 실패한 단계와 쪽, 증거 패킷, 알 수 없는 것, 다음에 할 일을 결론 목록으로 돌려준다. `?q=` 로 신고받은 주소나 이름을 찾고, 문장마다 한국어와 영어 문구 키를 함께 준다. (#4)
- 진단 화면(미리 보기): 결론, 이 캡처의 한계, 다음에 할 일, 증거 패킷 그림과 정상 연결 비교, 언제 일어났는지, 주소·이름 찾기를 한 화면에서 한국어나 영어로 보여 준다. 파일을 연 뒤 위쪽의 `Diagnosis beta` 를 누르거나, 주소 뒤에 `?screen=diagnosis` 를 붙여 연다. 기본 화면은 그대로다. (#2)

### 바뀜

### 고침

### 보안
