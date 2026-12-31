# -*- coding: utf-8 -*-
"""첫 화면 점검용 합성 캡처 생성기 (이슈 #2).

모든 값은 합성이다. 주소는 RFC 5737 문서용 대역, 도메인은 RFC 2606 예약 도메인만 쓴다.
사용: python make_captures.py <출력 폴더>     (scapy 필요)

q1 접속 안 됨(SYN 무응답)      q2 느림(서버 응답 지연)       q3 가끔 끊김(유휴 뒤 RST)
q4 정책 차단(ICMP admin)       q5 큰 데이터에서 멈춤(MTU)    q6a DNS 무응답  q6b TLS alert
normal 정상   partial 중간부터·한쪽 방향만   multi 여러 문제   big 대용량   slow.har HAR
dns_retry 정상인데 DNS 질의 하나만 다시 물음(참고 항목)
name_search 이름으로 찾기   dns_errors DNS 오류 묶기   udp_stop SNMP 끊김
limit_only 한계만 있음   syn_once 드문 접속 재시도(참고 항목)
short_capture 짧게 끊긴 캡처   udp_rare 드문 UDP 무응답(참고 항목)
cut_problem, cut_clean 저장하다 끊겨 뒷부분이 잘린 파일
"""
import json
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

T0 = 1796115600.0  # 2026-12-01 09:00:00 UTC
C, S = "02:00:00:00:00:01", "02:00:00:00:00:02"
RESOLVER = "192.0.2.53"


class Cap:
    def __init__(self):
        self.p = []

    def put(self, t, fwd, pkt):
        f = Ether(src=C, dst=S) if fwd else Ether(src=S, dst=C)
        q = f / pkt
        q.time = T0 + t
        self.p.append(q)

    def tcp(self, t, c, cp, s, sp, fwd, flags, seq, ack=0, data=b""):
        ip = IP(src=c, dst=s) if fwd else IP(src=s, dst=c, ttl=57)
        l4 = TCP(sport=cp, dport=sp) if fwd else TCP(sport=sp, dport=cp)
        l4.flags, l4.seq, l4.ack = flags, seq, ack
        self.put(t, fwd, ip / l4 / Raw(data) if data else ip / l4)

    def dns(self, t, c, cp, name, ip=None, rcode=0, answer=True, srv=RESOLVER):
        q = DNS(id=cp, rd=1, qd=DNSQR(qname=name))
        self.put(t, True, IP(src=c, dst=srv) / UDP(sport=cp, dport=53) / q)
        if answer:
            r = DNS(id=cp, qr=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=name),
                    an=DNSRR(rrname=name, rdata=ip, ttl=60) if ip else None)
            self.put(t + .004, False, IP(src=srv, dst=c) / UDP(sport=53, dport=cp) / r)

    def shake(self, t, c, cp, s, sp, rtt=.012):
        self.tcp(t, c, cp, s, sp, True, "S", 1000)
        self.tcp(t + rtt, c, cp, s, sp, False, "SA", 5000, 1001)
        self.tcp(t + rtt + .0005, c, cp, s, sp, True, "A", 1001, 5001)
        return t + rtt + .001

    def ok(self, t, c, cp, s, sp, req, resp, rtt=.012, wait=.03):
        t = self.shake(t, c, cp, s, sp, rtt)
        a, b = 1001 + len(req), 5001 + len(resp)
        self.tcp(t, c, cp, s, sp, True, "PA", 1001, 5001, req)
        self.tcp(t + rtt, c, cp, s, sp, False, "A", 5001, a)
        t += rtt + wait
        self.tcp(t, c, cp, s, sp, False, "PA", 5001, a, resp)
        # TLS 는 클라이언트가 협상을 마무리해야 정상이다. 확인(ACK)에 실어 보내 패킷 수는 같다
        fin = TLS_FIN if req[:1] == b"\x16" else b""
        self.tcp(t + .001, c, cp, s, sp, True, "PA" if fin else "A", a, b, fin)
        a += len(fin)
        self.tcp(t + .01, c, cp, s, sp, True, "FA", a, b)
        self.tcp(t + .01 + rtt, c, cp, s, sp, False, "FA", b, a + 1)
        self.tcp(t + .011 + rtt, c, cp, s, sp, True, "A", a + 1, b + 1)

    def noise(self, n=14, start=0.0, step=.7):
        """정상 배경 통신."""
        for i in range(n):
            c, cp = f"192.0.2.{30 + i % 9}", 40000 + i
            t = start + i * step
            self.dns(t, c, 30000 + i, "www.example.com", "203.0.113.80")
            if i % 2:
                self.ok(t + .01, c, cp, "203.0.113.80", 80, GET, OK200)
            else:
                self.ok(t + .01, c, cp, "203.0.113.80", 443, hello("www.example.com"), SHELLO)

    def save(self, path):
        self.p.sort(key=lambda x: x.time)
        wrpcap(str(path), self.p)


def hello(sni):
    s = sni.encode()
    ext = struct.pack("!HHHBH", 0, len(s) + 5, len(s) + 3, 0, len(s)) + s
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", 4) + b"\x13\x01\xc0\x2f"
            + b"\x01\x00" + struct.pack("!H", len(ext)) + ext)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


_b = b"\x03\x03" + b"\x22" * 32 + b"\x00\xc0\x2f\x00\x00\x00"
SHELLO = b"\x16\x03\x03" + struct.pack("!H", len(_b) + 4) + b"\x02" + struct.pack("!I", len(_b))[1:] + _b
TLS_FIN = b"\x14\x03\x03\x00\x01\x01" + b"\x17\x03\x03\x00\x45" + b"f" * 69  # 암호 전환 + 암호화된 마무리
ALERT = b"\x15\x03\x03\x00\x02\x02\x28"  # fatal, handshake_failure(40)
GET = b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"
OK200 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def syn_timeout(k, t, c="192.0.2.10", cp=51544, s="198.51.100.20", sp=443):
    for d in (0, 1, 3, 7, 15):
        k.tcp(t + d, c, cp, s, sp, True, "S", 1000)


def slow_server(k, t, c="192.0.2.15", cp=52100, s="203.0.113.90", wait=3.2):
    k.ok(t, c, cp, s, 80, b"POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\n\r\n", OK200, wait=wait)


def tls_alert(k, t, c="192.0.2.18", cp=53100, s="198.51.100.44", sni="pay.example.net"):
    t = k.shake(t, c, cp, s, 443)
    h = hello(sni)
    k.tcp(t, c, cp, s, 443, True, "PA", 1001, 5001, h)
    k.tcp(t + .013, c, cp, s, 443, False, "PA", 5001, 1001 + len(h), ALERT)
    k.tcp(t + .014, c, cp, s, 443, False, "FA", 5001 + len(ALERT), 1001 + len(h))
    k.tcp(t + .015, c, cp, s, 443, True, "FA", 1001 + len(h), 5002 + len(ALERT))


def build(out):
    k = Cap(); k.noise()
    k.dns(3, "192.0.2.10", 31000, "erp.example.com", "198.51.100.20"); syn_timeout(k, 3.01)
    k.save(out / "q1_connect.pcap")

    k = Cap(); k.noise()
    for i in range(4):
        slow_server(k, 2 + i * 4, cp=52100 + i, wait=3.2 + i * .1)
    k.save(out / "q2_slow.pcap")

    k = Cap(); k.noise(n=20, step=18)
    for i in range(3):  # 300초 쉰 뒤 보낸 요청에 RST
        cp, t = 52200 + i, 1 + i * 20
        t = k.shake(t, "192.0.2.16", cp, "203.0.113.33", 1433)
        k.tcp(t, "192.0.2.16", cp, "203.0.113.33", 1433, True, "PA", 1001, 5001, b"Q" * 60)
        k.tcp(t + .02, "192.0.2.16", cp, "203.0.113.33", 1433, False, "PA", 5001, 1061, b"R" * 200)
        k.tcp(t + .021, "192.0.2.16", cp, "203.0.113.33", 1433, True, "A", 1061, 5201)
        k.tcp(t + 300, "192.0.2.16", cp, "203.0.113.33", 1433, True, "PA", 1061, 5201, b"Q" * 60)
        k.tcp(t + 300.012, "192.0.2.16", cp, "203.0.113.33", 1433, False, "R", 5201)
    k.save(out / "q3_drop.pcap")

    k = Cap(); k.noise()
    for d in (0, 1, 3):
        syn = IP(src="192.0.2.17", dst="198.51.100.60") / TCP(sport=52300, dport=8443, flags="S", seq=1000)
        k.put(4 + d, True, syn)
        k.put(4 + d + .001, False, IP(src="192.0.2.1", dst="192.0.2.17") / ICMP(type=3, code=13)
              / Raw(bytes(syn)[:28]))
    k.save(out / "q4_policy.pcap")

    k = Cap(); k.noise()
    c, cp, s = "192.0.2.19", 52400, "198.51.100.70"
    t = k.shake(2, c, cp, s, 80)
    k.tcp(t, c, cp, s, 80, True, "PA", 1001, 5001, b"GET /file HTTP/1.1\r\n\r\n")
    k.tcp(t + .02, c, cp, s, 80, False, "PA", 5001, 1023, b"HTTP/1.1 200 OK\r\n\r\n")
    k.tcp(t + .021, c, cp, s, 80, True, "A", 1023, 5020)
    for d in (.03, .33, .93, 2.1, 4.5, 9.3):  # 1460 바이트 조각만 ACK 없이 반복
        k.tcp(t + d, c, cp, s, 80, False, "A", 5020, 1023, b"D" * 1460)
    k.save(out / "q5_mtu.pcap")

    k = Cap(); k.noise()
    for i, d in enumerate((0, 1, 3, 5)):
        k.dns(3 + d, "192.0.2.20", 31500, "mail.example.org", answer=False, srv="198.51.100.53")
    k.save(out / "q6a_dns.pcap")

    k = Cap(); k.noise()
    for i in range(3):
        tls_alert(k, 3 + i * 2, cp=53100 + i)
    k.save(out / "q6b_tls.pcap")

    k = Cap(); k.noise(n=30); k.save(out / "normal.pcap")

    k = Cap(); k.noise(n=30)  # 드문 DNS 재시도: 첫 질의가 사라지고 1초 뒤 다시 물어 답을 받음 (참고 항목)
    k.dns(6, "192.0.2.34", 31700, "www.example.com", answer=False)
    k.dns(7, "192.0.2.34", 31700, "www.example.com", "203.0.113.80")
    k.ok(7.01, "192.0.2.34", 41700, "203.0.113.80", 443, hello("www.example.com"), SHELLO)
    k.save(out / "dns_retry.pcap")

    # 이름으로 찾기: erp 에 직접 일어난 일(DNS 재시도, TLS 거절)과, 같은 주소의 다른 문제(8443 무응답)
    k = Cap(); k.noise(n=24)
    k.dns(2, "192.0.2.10", 31800, "erp.example.com", answer=False)
    k.dns(3, "192.0.2.10", 31800, "erp.example.com", "198.51.100.44")
    for i in range(2):
        tls_alert(k, 3.1 + i * 2, c="192.0.2.10", cp=53200 + i, sni="erp.example.com")
    for i in range(3):
        syn_timeout(k, 4 + i * .3, c="192.0.2.10", cp=53300 + i, s="198.51.100.44", sp=8443)
    k.save(out / "name_search.pcap")

    k = Cap(); k.noise(n=24)  # DNS 오류 묶기: SERVFAIL 60개, 없는 이름 3개
    for i in range(60):
        k.dns(1 + i * .2, f"192.0.2.{20 + i % 4}", 32000 + i, f"app{i + 1:02}.example.net", rcode=2, srv="198.51.100.53")
    for i in range(3):
        k.dns(2 + i, "192.0.2.25", 32100 + i, f"old{i + 1}.example.org", rcode=3)
    k.save(out / "dns_errors.pcap")

    k = Cap(); k.noise(n=24)  # 답이 오던 SNMP 가 6초부터 끊김
    for i in range(16):
        ask = b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x01" + bytes([i + 1]) + b"\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x03\x00\x05\x00"
        udp = lambda a, b, p, q, d: IP(src=a, dst=b) / UDP(sport=p, dport=q) / Raw(d)
        k.put(1 + i, True, udp("192.0.2.50", "198.51.100.90", 45000, 161, ask))
        if i < 5:
            k.put(1.01 + i, False, udp("198.51.100.90", "192.0.2.50", 161, 45000, ask.replace(b"\xa0", b"\xa2", 1)))
    k.save(out / "udp_stop.pcap")

    k = Cap(); k.noise(n=30)  # 문제는 없고 한계만 있음: 53번 포트의 DNS 아닌 통신 2개
    for i in range(2):
        for j in range(4):
            k.put(3 + i * 4 + j * .5, True, IP(src="192.0.2.35", dst="203.0.113.70") / UDP(sport=46000 + i, dport=53) / Raw(b"\xff\xfe" + bytes(range(60, 140))))
            k.put(3.02 + i * 4 + j * .5, False, IP(src="203.0.113.70", dst="192.0.2.35") / UDP(sport=53, dport=46000 + i) / Raw(b"\xff\xfd" + bytes(range(90, 170))))
    k.save(out / "limit_only.pcap")

    k = Cap(); k.noise(n=30)  # 드문 접속 재시도: 한 번 답이 없었지만 곧 새로 접속해 연결됨 (참고 항목)
    k.tcp(6, "192.0.2.34", 41800, "203.0.113.80", 80, True, "S", 1000)
    k.ok(7, "192.0.2.34", 41801, "203.0.113.80", 80, GET, OK200)
    k.save(out / "syn_once.pcap")

    k = Cap(); k.noise(n=3)  # 짧게 끊긴 재현 캡처: SYN 을 다시 보낸 직후 멈춤
    k.dns(1.4, "192.0.2.10", 31900, "erp.example.com", "198.51.100.20")
    for d in (0, 1):
        k.tcp(1.5 + d, "192.0.2.10", 51900, "198.51.100.20", 443, True, "S", 1000)
    k.save(out / "short_capture.pcap")

    k = Cap(); k.noise(n=24)  # SNMP 요청 60개 중 하나만 답이 없음 (참고 항목)
    for i in range(60):
        ask = b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x01" + bytes([i + 1]) + b"\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x03\x00\x05\x00"
        k.put(1 + i * .25, True, IP(src="192.0.2.50", dst="198.51.100.90") / UDP(sport=45000, dport=161) / Raw(ask))
        if i != 20:
            k.put(1.01 + i * .25, False, IP(src="198.51.100.90", dst="192.0.2.50") / UDP(sport=161, dport=45000) / Raw(ask.replace(b"\xa0", b"\xa2", 1)))
    k.save(out / "udp_rare.pcap")

    k = Cap()  # 연결 도중부터, 나가는 방향만 잡힌 캡처
    for i in range(12):
        c, cp, s = f"192.0.2.{40 + i % 4}", 54000 + i, "203.0.113.120"
        for j in range(8):
            k.tcp(i * .5 + j * .05, c, cp, s, 443, True, "PA", 90000 + j * 300, 70000 + j * 900,
                  b"\x17\x03\x03\x01\x27" + b"x" * 295)
    k.save(out / "partial.pcap")

    k = Cap(); k.noise(n=24)
    k.dns(2.99, "192.0.2.10", 31000, "erp.example.com", "198.51.100.20")
    for i in range(6):
        syn_timeout(k, 3 + i * .3, c=f"192.0.2.{10 + i % 3}", cp=51544 + i)
    for i in range(3):
        slow_server(k, 2 + i * 4, cp=52100 + i)
    tls_alert(k, 5)
    k.save(out / "multi.pcap")

    k = Cap()
    for i in range(12000):
        c = f"192.0.2.{20 + i % 200}"
        k.ok(i * .05, c, 10000 + i, f"203.0.113.{80 + i % 40}", 443, hello("www.example.com"), SHELLO)
    for i in range(40):
        syn_timeout(k, 100 + i * 6, c=f"192.0.2.{10 + i % 5}", cp=51544 + i)
    k.save(out / "big.pcap")

    # 저장하다 끊긴 파일: 패킷 중간에서 잘린다
    for src, dst, part in (("multi", "cut_problem", .6), ("normal", "cut_clean", .5)):
        raw = (out / f"{src}.pcap").read_bytes()
        (out / f"{dst}.pcap").write_bytes(raw[:int(len(raw) * part)])

    base, ent = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc), []
    for i in range(24):
        wait = 4200 if i == 6 else 55 + i * 3
        st = 503 if i == 11 else 200
        ent.append({"startedDateTime": (base + timedelta(milliseconds=i * 120)).isoformat(),
                    "time": wait + 30,
                    "request": {"method": "GET", "url": f"https://shop.example.com/api/item/{i}",
                                "httpVersion": "h2", "headers": [], "queryString": [], "cookies": [],
                                "headersSize": 200, "bodySize": 0},
                    "response": {"status": st, "statusText": "", "httpVersion": "h2", "headers": [], "cookies": [],
                                 "content": {"size": 900, "mimeType": "application/json"},
                                 "redirectURL": "", "headersSize": 200, "bodySize": 900},
                    "cache": {}, "serverIPAddress": "203.0.113.80",
                    "timings": {"blocked": 2, "dns": 5 if i == 0 else -1, "connect": 12 if i == 0 else -1,
                                "ssl": 8 if i == 0 else -1, "send": 1, "wait": wait, "receive": 10}})
    (out / "slow.har").write_text(json.dumps({"log": {"version": "1.2", "creator": {"name": "synthetic", "version": "1"},
                                                      "entries": ent}}), encoding="utf-8")


if __name__ == "__main__":
    d = Path(sys.argv[1]); d.mkdir(parents=True, exist_ok=True)
    build(d)
    print("\n".join(f"{p.name}\t{p.stat().st_size:,}" for p in sorted(d.iterdir())))
