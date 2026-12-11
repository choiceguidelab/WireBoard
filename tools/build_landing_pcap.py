# -*- coding: utf-8 -*-
"""랜딩 '핵심 기능' 클릭 흐름용 합성 캡처 (2026-12-12).

모든 값은 합성:
  - IP: RFC 5737 문서화 대역만 (192.0.2.0/24 사내 측, 198.51.100.0/24·203.0.113.0/24 외부)
  - 도메인: RFC 2606 예약 도메인만 (example.com / example.net / example.org)
  - 사람 이름·토큰·쿠키 없음

장면 구성:
  A. 정상 배경 트래픽 — DNS 질의/응답, TLS(SNI) 세션, 정상 HTTP 200
  B. 문제 세션(주인공) — 192.0.2.15 → api.example.com(203.0.113.80):80
     POST /v1/orders 요청이 두 번 재전송되고, 서버가 3초 뒤 504 를 돌려준 뒤 RST.
     평문 HTTP 라서 Follow Stream 에서 요청/응답 내용이 읽힌다.
  C. 외부 스캐너 198.51.100.23 → 192.0.2.10 — SYN 포트스캔(T1046) 후 HTTP 탐색
     (경로 탐색 → YARA HTTPScan T1595.002 / SQLi → SQLInjection T1190 / XSS → T1059.007)
  D. 주기 접속 — 192.0.2.44 → 203.0.113.66:443 60초 간격(비콘 패턴)

사용: python tools/build_landing_pcap.py  → tools/wireboard_landing.pcap
"""
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw, wrpcap

OUT = Path(__file__).with_name("wireboard_landing.pcap")
MAC_C = "02:00:00:00:00:01"  # 사내 쪽
MAC_S = "02:00:00:00:00:02"  # 게이트웨이 쪽
pkts = []
T0 = 1796115600.0  # 2026-12-01 09:00 UTC 고정(재현성)


def push(p, t):
    p.time = T0 + t
    pkts.append(p)


def out(src, dst):
    return Ether(src=MAC_C, dst=MAC_S) / IP(src=src, dst=dst)


def back(src, dst):
    return Ether(src=MAC_S, dst=MAC_C) / IP(src=src, dst=dst)


# ── TLS ClientHello(SNI) 최소 바이트 (build_showcase_pcap.py 와 같은 방식) ──
def client_hello(sni: str) -> bytes:
    import struct
    s = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(s) + 5, len(s) + 3, 0, len(s)) + s
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", 4) + b"\x13\x01\xc0\x2f"
            + b"\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def server_hello() -> bytes:
    import struct
    body = b"\x03\x03" + b"\x22" * 32 + b"\x00" + b"\xc0\x2f" + b"\x00" + b"\x00\x00"
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def tcp_exchange(cli, cport, srv, sport, t, req: bytes, resp: bytes, rtt=0.03, srv_delay=0.05):
    """정상 TCP 세션: 3-way → 요청 → 응답 → FIN."""
    cs, ss = 1000, 5000
    push(out(cli, srv) / TCP(sport=cport, dport=sport, flags="S", seq=cs), t)
    push(back(srv, cli) / TCP(sport=sport, dport=cport, flags="SA", seq=ss, ack=cs + 1), t + rtt)
    push(out(cli, srv) / TCP(sport=cport, dport=sport, flags="A", seq=cs + 1, ack=ss + 1), t + rtt + 0.001)
    t1 = t + rtt + 0.002
    push(out(cli, srv) / TCP(sport=cport, dport=sport, flags="PA", seq=cs + 1, ack=ss + 1) / Raw(req), t1)
    t2 = t1 + rtt + srv_delay
    push(back(srv, cli) / TCP(sport=sport, dport=cport, flags="PA", seq=ss + 1, ack=cs + 1 + len(req)) / Raw(resp), t2)
    push(out(cli, srv) / TCP(sport=cport, dport=sport, flags="A", seq=cs + 1 + len(req), ack=ss + 1 + len(resp)), t2 + 0.001)
    push(out(cli, srv) / TCP(sport=cport, dport=sport, flags="FA", seq=cs + 1 + len(req), ack=ss + 1 + len(resp)), t2 + 0.01)
    push(back(srv, cli) / TCP(sport=sport, dport=cport, flags="FA", seq=ss + 1 + len(resp), ack=cs + 2 + len(req)), t2 + 0.01 + rtt)
    push(out(cli, srv) / TCP(sport=cport, dport=sport, flags="A", seq=cs + 2 + len(req), ack=ss + 2 + len(resp)), t2 + 0.012 + rtt)


def http_req(method, host, path, body=b"", extra=b""):
    h = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: inventory-sync/2.4\r\n"
         f"Accept: application/json\r\n").encode() + extra
    if body:
        h += f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n".encode()
    return h + b"\r\n" + body


def http_resp(code, reason, body=b"", ctype=b"application/json"):
    return (f"HTTP/1.1 {code} {reason}\r\nServer: nginx\r\nContent-Type: ".encode() + ctype
            + f"\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)


DNS_SRV = "192.0.2.53"
NAMES = {"api.example.com": "203.0.113.80", "cdn.example.net": "198.51.100.40",
         "www.example.com": "203.0.113.10", "updates.example.org": "203.0.113.66"}

# ── A. 정상 배경 트래픽 ─────────────────────────────────────────────────────
t = 0.0
for i, (name, ip) in enumerate(NAMES.items()):
    q = out("192.0.2.15", DNS_SRV) / UDP(sport=53000 + i, dport=53) / DNS(id=100 + i, rd=1, qd=DNSQR(qname=name))
    r = back(DNS_SRV, "192.0.2.15") / UDP(sport=53, dport=53000 + i) / DNS(
        id=100 + i, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, ttl=300, rdata=ip))
    push(q, t + i * 0.2)
    push(r, t + i * 0.2 + 0.012)

for i, (cli, sni, ip) in enumerate([("192.0.2.15", "cdn.example.net", "198.51.100.40"),
                                     ("192.0.2.21", "www.example.com", "203.0.113.10"),
                                     ("192.0.2.22", "cdn.example.net", "198.51.100.40")]):
    tcp_exchange(cli, 50100 + i, ip, 443, 1.0 + i * 0.7, client_hello(sni), server_hello())

for i in range(6):
    tcp_exchange("192.0.2.21", 50200 + i, "203.0.113.10", 80, 3.0 + i * 0.9,
                 http_req("GET", "www.example.com", f"/static/app.{i}.js"),
                 http_resp(200, "OK", b"/* bundle */" * 20, b"application/javascript"))

# ── B. 문제 세션: 재전송 2회 + 3초 지연 + 504 + RST ───────────────────────────
CLI, CP, SRV, SP = "192.0.2.15", 51544, "203.0.113.80", 80
# 백엔드가 패킷당 페이로드 앞 128 B 만 보관하므로(Follow Stream 표시 한도) 핵심이 그 안에 들어가게 짧게 쓴다
order = b'{"sku":"WB-100","qty":3}'
req = (b"POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n"
       b"Content-Length: %d\r\n\r\n" % len(order)) + order
err = b'{"error":"upstream timeout"}'
resp = (b"HTTP/1.1 504 Gateway Timeout\r\nContent-Type: application/json\r\n"
        b"Content-Length: %d\r\n\r\n" % len(err)) + err
assert len(req) <= 128 and len(resp) <= 128, (len(req), len(resp))
t = 10.0
cs, ss = 70000, 900000
push(out(CLI, SRV) / TCP(sport=CP, dport=SP, flags="S", seq=cs), t)
push(back(SRV, CLI) / TCP(sport=SP, dport=CP, flags="SA", seq=ss, ack=cs + 1), t + 0.045)
push(out(CLI, SRV) / TCP(sport=CP, dport=SP, flags="A", seq=cs + 1, ack=ss + 1), t + 0.046)
data = out(CLI, SRV) / TCP(sport=CP, dport=SP, flags="PA", seq=cs + 1, ack=ss + 1) / Raw(req)
push(data, t + 0.050)
push(data.copy(), t + 0.450)   # 재전송 1 (RTO 400ms)
push(data.copy(), t + 1.250)   # 재전송 2 (RTO 800ms)
push(back(SRV, CLI) / TCP(sport=SP, dport=CP, flags="A", seq=ss + 1, ack=cs + 1 + len(req)), t + 1.296)
push(back(SRV, CLI) / TCP(sport=SP, dport=CP, flags="PA", seq=ss + 1, ack=cs + 1 + len(req)) / Raw(resp), t + 4.30)
push(out(CLI, SRV) / TCP(sport=CP, dport=SP, flags="A", seq=cs + 1 + len(req), ack=ss + 1 + len(resp)), t + 4.301)
push(back(SRV, CLI) / TCP(sport=SP, dport=CP, flags="R", seq=ss + 1 + len(resp)), t + 4.32)

# 같은 API 로의 정상 요청 1건(대조군)
tcp_exchange("192.0.2.15", 51540, SRV, 80, 8.0,
             http_req("GET", "api.example.com", "/v1/orders?limit=5"),
             http_resp(200, "OK", b'{"orders":[],"count":0}'), rtt=0.045)

# ── C. 스캐너: SYN 포트스캔 → HTTP 탐색 ─────────────────────────────────────
SCAN, VIC = "198.51.100.23", "192.0.2.10"
ports = [21, 22, 23, 25, 53, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049, 3306, 3389,
         5432, 5900, 6379, 8000, 8080, 8443, 8888, 9000, 9200, 11211, 27017] + list(range(1000, 1030))
t = 20.0
for i, dp in enumerate(ports):
    push(out(SCAN, VIC) / TCP(sport=41000 + i, dport=dp, flags="S", seq=1), t + i * 0.01)
    # 방화벽이 조용히 버리는 환경 — 응답 없음(SYN timeout)
probes = [
    ("GET", "/.env", 404), ("GET", "/.git/config", 404), ("GET", "/wp-admin/", 404),
    ("GET", "/search?q=1' OR '1'='1", 200),
    # YARA 규칙은 세션 단위 — HTTPScan/XSS 는 '2 of them' 이라 한 요청에 두 패턴이 있어야 걸린다
    ("GET", "/cgi-bin/../../../etc/passwd", 404),
    ("GET", "/search?q=<script>document.cookie</script>", 200),
]
for i, (m, path, code) in enumerate(probes):
    tcp_exchange(SCAN, 42000 + i, VIC, 80, 22.0 + i * 0.4,
                 (f"{m} {path} HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: scanner-demo/1.0\r\n\r\n").encode(),
                 http_resp(code, "Not Found" if code == 404 else "OK", b"{}"))

# ── D. 60초 간격 주기 접속 ────────────────────────────────────────────────────
for i in range(8):
    tcp_exchange("192.0.2.44", 52000 + i, "203.0.113.66", 443, 30.0 + i * 60.0,
                 client_hello("updates.example.org"), server_hello())

pkts.sort(key=lambda p: p.time)
wrpcap(str(OUT), pkts)
print(f"wrote {OUT}: {len(pkts)} packets")
