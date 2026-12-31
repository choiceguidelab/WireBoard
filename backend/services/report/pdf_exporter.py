"""PdfExporter — 분석 결과 PDF 리포트 생성 (외부 라이브러리 없음)."""
import tempfile
import time
from pathlib import Path

from services.diagnosis.wording import clean
from services.report.diagnosis_text import diagnosis_lines, security_lines
from services.report.lines import CODE_SIZE, FOLDED, UNSHOWN, Code, Head, fold, shown
from utils.constants import APP_VERSION


def _pdf_escape(text: str) -> str:
    return shown(text)[0].replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


_MARGIN, _PAGE_WIDTH, _SIZE = 50, 612, 10
_ROOM = (_PAGE_WIDTH - 2 * _MARGIN) * 1000 / _SIZE     # 한 줄의 폭 (글자 크기의 1/1000)
_FONTS = (("F1", "Helvetica"), ("F2", "Helvetica-Bold"), ("F3", "Courier"))
_LINES_PER_PAGE = 50  # y: 750 → 50, 14pt 간격
_MAX_PAGES = 20       # 안전 상한 (세션 수천 개 덤프 방지)


def _build_pdf(lines: list[str]) -> tuple[bytes, bool]:
    """최소한의 유효한 PDF (PDF 1.4, 기본 글꼴 세 가지) — 멀티페이지 지원. 긴 줄은 다음 줄로 넘긴다.

    Returns (pdf_bytes, truncated) — truncated=True 이면 _MAX_PAGES 초과로 잘렸음. 잘렸다는 말을 마지막 줄에 적는다.
    """
    shown_lines = [(type(line) if isinstance(line, (Head, Code)) else str)(shown(line)[0]) for line in lines]
    lines = [part for line in shown_lines for part in fold(line, _ROOM)]
    if len(lines) > _LINES_PER_PAGE * _MAX_PAGES:
        rest = len(lines) - _LINES_PER_PAGE * _MAX_PAGES + 1
        lines = lines[:_LINES_PER_PAGE * _MAX_PAGES - 1] + [Head(f"The report was cut at {_MAX_PAGES} pages. {rest:,} more lines are not shown.")]
        truncated = True
    else:
        truncated = False
    # 줄들을 페이지 단위로 분할
    pages_lines = [lines[i:i + _LINES_PER_PAGE]
                   for i in range(0, max(len(lines), 1), _LINES_PER_PAGE)]

    # 오브젝트 번호: 1=Catalog, 2=Pages, 3~5=Font, 이후 페이지당 (Page, Contents) 쌍
    n_pages = len(pages_lines)
    page_ids = [3 + len(_FONTS) + 2 * i for i in range(n_pages)]

    objects: list[bytes] = []
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(
        f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>\nendobj\n".encode()
    )
    for n, (_, base) in enumerate(_FONTS, 3):
        objects.append(f"{n} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>\nendobj\n".encode())
    fonts = " ".join(f"/{name} {n} 0 R" for n, (name, _) in enumerate(_FONTS, 3))

    for i, page in enumerate(pages_lines):
        pid = page_ids[i]
        cid = pid + 1
        text_ops = []
        y = 750
        for line in page:
            font = "F2" if isinstance(line, Head) else "F3" if isinstance(line, Code) else "F1"
            size = f"{_SIZE * CODE_SIZE:g}" if font == "F3" else _SIZE
            text_ops.append(f"BT /{font} {size} Tf {_MARGIN} {y} Td ({_pdf_escape(line)}) Tj ET")
            y -= 14
        stream_bytes = "\n".join(text_ops).encode("cp1252")
        objects.append(
            (f"{pid} 0 obj\n"
             f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]\n"
             f"   /Contents {cid} 0 R /Resources << /Font << {fonts} >> >> >>\n"
             f"endobj\n").encode()
        )
        objects.append(
            f"{cid} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode()
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    header = b"%PDF-1.4\n"
    body = b""
    offsets: list[int] = []
    pos = len(header)
    for obj in objects:
        offsets.append(pos)
        body += obj
        pos += len(obj)

    xref_pos = len(header) + len(body)
    xref = b"xref\n"
    xref += f"0 {len(objects) + 1}\n".encode()
    xref += b"0000000000 65535 f \n"
    for off in offsets:
        xref += f"{off:010d} 00000 n \n".encode()

    trailer = (
        b"trailer\n"
        b"<< /Size "
        + str(len(objects) + 1).encode()
        + b" /Root 1 0 R >>\n"
        b"startxref\n"
        + str(xref_pos).encode()
        + b"\n%%EOF\n"
    )

    return header + body + xref + trailer, truncated


def _get(s, name, default=0):
    return s.get(name, default) if isinstance(s, dict) else getattr(s, name, default)


def _ends(s, har: bool) -> tuple[str, str]:
    """HAR 의 주소는 파서가 자리를 채운 것이므로 이름을 쓴다."""
    return ("Browser", clean((_get(s, "meta", None) or {}).get("hostname") or "?")) if har else (_get(s, "src_ip", "?"), _get(s, "dst_ip", "?"))


def _build_narrative(target_ip: str, sessions: list, annotations: list, har: bool) -> list[str]:
    """캡처의 기간과 크기, 사용자가 남긴 메모."""
    lines = [Head("=== CAPTURE ===")]

    # 분석 기간
    start_ts_list = [s.get("start_ts", 0) if isinstance(s, dict) else getattr(s, "start_ts", 0) for s in sessions]
    end_ts_list = [s.get("end_ts", 0) if isinstance(s, dict) else getattr(s, "end_ts", 0) for s in sessions]
    if start_ts_list:
        t_start = min(start_ts_list)
        t_end = max(end_ts_list)
        duration_s = max(int(t_end - t_start), 1)
        start_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t_start))
        lines += [
            f"Analysis Period: {start_str}  (duration: {duration_s}s)",
            *([] if har else [f"Target IP: {target_ip}"]),
            f"Total Sessions: {len(sessions)}",
        ]
    else:
        lines += [*([] if har else [f"Target IP: {target_ip}"]), f"Total Sessions: {len(sessions)}"]

    # 트래픽 요약 — 상위 통신 쌍
    pair_bytes: dict[tuple, int] = {}
    for s in sessions:
        src, dst = _ends(s, har)
        byt = _get(s, "bytes_sent") + _get(s, "bytes_recv")
        pair_bytes[(src, dst)] = pair_bytes.get((src, dst), 0) + byt
    if pair_bytes:
        top_pair = max(pair_bytes, key=lambda k: pair_bytes[k])
        top_bytes = pair_bytes[top_pair]
        lines.append(f"Top Flow: {top_pair[0]} -> {top_pair[1]}  ({top_bytes:,} bytes)")

    # 마커/코멘트 (있으면)
    if annotations:
        lines += ["", Head("=== TIMELINE EVENTS ===")]
        for ann in annotations:
            t0 = ann.get("start_ts", 0)
            t1 = ann.get("end_ts", 0)
            comment = ann.get("comment", "")
            t0_str = time.strftime("%H:%M:%S", time.gmtime(t0))
            t1_str = time.strftime("%H:%M:%S", time.gmtime(t1))
            lines.append(f"  [{t0_str} - {t1_str}] {comment}")

    return lines


def _ai_block(title: str, para: dict) -> list[str]:
    """AI 초안 문단 → PDF 줄 (라벨 + 근거 ID)."""
    ids = ", ".join(para.get("finding_ids") or [])
    return [f"{title} (AI-generated draft - review required; based on {ids}):", "  " + para.get("text", "")]


_AI_TITLES = {"executive_summary": "Summary", "incident_narrative": "Incident narrative"}


class PdfExporter:
    def generate(self, analysis_result: dict, output_path: Path | None = None) -> tuple[Path, bool]:
        target_ip = analysis_result.get("target_ip", "unknown")
        sessions = analysis_result.get("sessions", [])
        attacks = analysis_result.get("attacks", [])
        annotations = analysis_result.get("annotations", [])

        diagnosis = analysis_result.get("diagnosis")
        har = analysis_result.get("source_type") == "har"

        lines = [
            Head(f"WireBoard {APP_VERSION} - Analysis Report"),
            f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
            "=" * 60,
            "",
        ]
        # 맨 앞은 화면과 같은 진단이다. 위험 등급, 연결 점수, NETWORK 판정은 다른 규칙으로 낸 옛 결론이라 싣지 않는다
        lines += diagnosis_lines(diagnosis, har)

        lines += [""] + security_lines(diagnosis, attacks, target_ip, har)
        # 로컬 LLM 초안 (선택 기능) — 검사 통과한 문단만, 라벨과 근거 ID 를 붙여 보안 탐지 안에 넣는다.
        # 초안은 옛 요약에서 나오므로, 탐지가 없거나 연결 상태(H)를 근거로 쓴 문단은 진단과 어긋날 수 있어 뺀다.
        for p in ((analysis_result.get("ai_draft") or {}).get("paragraphs") or []) if attacks and not har else []:
            if p.get("source") == "llm" and p.get("slot") in _AI_TITLES and not any(str(i).startswith("H") for i in p.get("finding_ids") or []):
                lines += [""] + _ai_block(_AI_TITLES[p["slot"]], p)

        lines += [""] + _build_narrative(target_ip, sessions, annotations, har)

        diag = analysis_result.get("diagnostics") or {}
        if diag:
            lines += ["", Head("=== MEASUREMENTS ==="), "Raw counts for reference. They are not a verdict."]
            ex = diag.get("expert") or {}
            if ex.get("totals"):
                lines.append(
                    f"TCP Expert: retransmit {ex.get('retransmission', 0)}, "
                    f"dup-ack {ex.get('duplicate_ack', 0)}, zero-window {ex.get('zero_window', 0)}, "
                    f"out-of-order {ex.get('out_of_order', 0)}, lost {ex.get('lost_segment', 0)}"
                )
            dns = diag.get("dns") or {}
            if dns.get("total"):
                lines.append(
                    f"DNS: {dns['total']} queries, {dns.get('unanswered', 0)} no-response, "
                    f"{dns.get('errors', 0)} errors; response p50 {dns.get('p50_ms', 0)} ms / "
                    f"p95 {dns.get('p95_ms', 0)} ms"
                )
            apps = diag.get("app_protocols") or {}
            if apps:
                app_str = ", ".join(f"{k} ({n})" for k, n in
                                    sorted(apps.items(), key=lambda x: -x[1])[:8])
                lines.append(f"Application protocols: {app_str}")
            for w in (diag.get("capture_quality") or {}).get("warnings", [])[:4]:
                lines.append(f"  ! capture quality: {w}")

        # 기술 상세 — 세션 TOP 10
        lines += ["", Head("=== TOP 10 SESSIONS (by bytes) ===")]
        sorted_sessions = sorted(
            sessions,
            key=lambda s: (s.get("bytes_sent", 0) + s.get("bytes_recv", 0)) if isinstance(s, dict)
                          else (getattr(s, "bytes_sent", 0) + getattr(s, "bytes_recv", 0)),
            reverse=True,
        )[:10]
        for s in sorted_sessions:
            (src, dst), byt = _ends(s, har), _get(s, "bytes_sent") + _get(s, "bytes_recv")
            port = "" if har else f":{_get(s, 'dst_port')} [{_get(s, 'protocol', '?')}]"
            lines.append(f"  {src} -> {dst}{port}  {byt:,} bytes")

        if any(shown(line)[1] for line in lines):
            lines.insert(2, UNSHOWN)
        if any(isinstance(line, Code) and len(fold(line, _ROOM)) > 1 for line in lines):
            lines.insert(2, FOLDED)
        pdf_bytes, truncated = _build_pdf(lines)

        if output_path is None:
            tmp = tempfile.NamedTemporaryFile(suffix=".pdf", delete=False)
            tmp_path = Path(tmp.name)
            tmp.close()
            try:
                tmp_path.write_bytes(pdf_bytes)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
            return tmp_path, truncated

        output_path = Path(output_path)
        output_path.write_bytes(pdf_bytes)
        return output_path, truncated
