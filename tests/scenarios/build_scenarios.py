"""정답을 아는 합성 캡처를 만든다. 표준 라이브러리만 쓴다.

    python tests/scenarios/build_scenarios.py OUT_DIR [id ...]

- 같은 코드는 항상 같은 파일을 만든다(난수는 고정 씨앗, 현재 시각은 쓰지 않는다).
- 주소는 문서용 대역만 쓴다. 정답은 truth.json 에 따로 적는다.
- 별도로 적지 않은 시나리오는 "클라이언트 PC 에서 뜬 캡처"다. 그래서 서버 패킷은
  왕복 시간(rtt)만큼 늦게 보이고, 서버가 보낸 뒤 사라진 패킷은 보이지 않는다.
"""
from __future__ import annotations

import base64
import ipaddress
import random
import struct
import sys
from pathlib import Path

BASE = 1_767_225_600.0  # 2026-01-01T00:00:00Z
C, S, DNS = "192.0.2.10", "198.51.100.20", "198.51.100.53"
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
MSS = 1460


def _sum16(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    n = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while n >> 16:
        n = (n & 0xFFFF) + (n >> 16)
    return ~n & 0xFFFF


def _mac(ip: str) -> bytes:
    return b"\x00\x00\x5e\x00\x53" + bytes([ipaddress.ip_address(ip).packed[-1]])


class Cap:
    """패킷 목록. 시각은 캡처 시작부터의 초."""

    def __init__(self) -> None:
        self.pkts: list[tuple[float, bytes]] = []
        self._ipid: dict[str, int] = {}

    def ip(self, t, src, dst, proto, l4: bytes, ttl=64, ipid=None, df=True):
        if ":" in src:
            s, d = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
            hdr = struct.pack("!IHBB", 6 << 28, len(l4), proto, ttl) + s + d
            eth = b"\x86\xdd"
        else:
            if ipid is None:
                ipid = self._ipid.get(src, 1000 + 7 * _mac(src)[-1])
                self._ipid[src] = (ipid + 1) & 0xFFFF
            s, d = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
            h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), ipid,
                            0x4000 if df else 0, ttl, proto, 0, s, d)
            hdr = h[:10] + struct.pack("!H", _sum16(h)) + h[12:]
            eth = b"\x08\x00"
        frame = _mac(dst) + _mac(src) + eth + hdr + l4
        self.pkts.append((t, frame.ljust(60, b"\0")))

    @staticmethod
    def _csum(src, dst, proto, seg, off):
        ph = (ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
              + struct.pack("!II", len(seg), proto))
        return seg[:off] + struct.pack("!H", _sum16(ph + seg) or 0xFFFF) + seg[off + 2:]

    def udp(self, t, src, sp, dst, dp, data: bytes, ttl=64):
        seg = struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data
        self.ip(t, src, dst, 17, self._csum(src, dst, 17, seg, 6), ttl)

    def tcp(self, t, src, sp, dst, dp, seq, ack, flags, win, data=b"", opts=b"", ttl=64, ipid=None):
        opts = opts.ljust((len(opts) + 3) // 4 * 4, b"\x01")
        seg = struct.pack("!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                          (5 + len(opts) // 4) << 4, flags, win, 0, 0) + opts + data
        self.ip(t, src, dst, 6, self._csum(src, dst, 6, seg, 16), ttl, ipid)

    def icmp(self, t, src, dst, typ, code, rest: bytes, ttl=64):
        m = struct.pack("!BBH", typ, code, 0) + rest
        self.ip(t, src, dst, 1, m[:2] + struct.pack("!H", _sum16(m)) + m[4:], ttl)

    def write(self, path: Path) -> int:
        self.pkts.sort(key=lambda p: p[0])  # 안정 정렬
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for t, b in self.pkts:
                us = round((BASE + t) * 1_000_000)
                f.write(struct.pack("<IIII", us // 1_000_000, us % 1_000_000, len(b), len(b)) + b)
        return len(self.pkts)


SYNOPT = b"\x02\x04\x05\xb4\x01\x03\x03\x07"  # MSS 1460, window scale 7


class Conn:
    """TCP 연결 하나. cs()=클라이언트가 보냄, sc()=서버가 보냄. 시각은 캡처 지점 기준."""

    def __init__(self, cap: Cap, c=C, cp=50000, s=S, sp=443, rtt=0.010, sttl=52, isn=None):
        self.cap, self.c, self.cp, self.s, self.sp = cap, c, cp, s, sp
        self.rtt, self.sttl = rtt, sttl
        self.cn = isn or 100_000 + cp * 31
        self.sn = (isn or 0) + 700_000 + cp * 57
        self.cwin = self.swin = 502  # window scale 7 → 64256

    def cs(self, t, data=b"", flags=ACK, seq=None, ack=None, win=None, move=True, opts=b"", **k):
        q = self.cn if seq is None else seq
        self.cap.tcp(t, self.c, self.cp, self.s, self.sp, q, self.sn if ack is None else ack,
                     flags | (PSH if data else 0), self.cwin if win is None else win, data, opts, **k)
        if seq is None and move:
            self.cn += len(data) + bool(flags & (SYN | FIN))
        return t

    def sc(self, t, data=b"", flags=ACK, seq=None, ack=None, win=None, move=True, opts=b"", ttl=None, **k):
        q = self.sn if seq is None else seq
        self.cap.tcp(t, self.s, self.sp, self.c, self.cp, q, self.cn if ack is None else ack,
                     flags | (PSH if data else 0), self.swin if win is None else win, data, opts,
                     ttl=self.sttl if ttl is None else ttl, **k)
        if seq is None and move:
            self.sn += len(data) + bool(flags & (SYN | FIN))
        return t

    def open(self, t):
        self.cs(t, flags=SYN, ack=0, win=64240, opts=SYNOPT)
        self.sc(t + self.rtt, flags=SYN | ACK, win=65160, opts=SYNOPT)
        return self.cs(t + self.rtt + 0.0001)

    def req(self, t, data, resp, think=0.005):
        """요청 → 서버의 즉시 ACK → think 뒤 응답 → ACK. 응답은 한 번에 보낸다."""
        self.cs(t, data)
        self.sc(t + self.rtt)
        t += self.rtt + think
        for i in range(0, len(resp), MSS):
            self.sc(t, resp[i:i + MSS])
            t += 0.0001
        return self.cs(t)

    def close(self, t):
        self.cs(t, flags=FIN | ACK)
        self.sc(t + self.rtt, flags=FIN | ACK)
        return self.cs(t + self.rtt + 0.0001)

    def down(self, t, n, burst=20, lose=()):
        """서버→클라이언트 n 조각. lose 번째 조각은 캡처 지점 전에 사라지고 나중에 다시 온다."""
        i = 0
        while i < n:
            hole = None
            for j in range(i, min(i + burst, n)):
                t += 0.0001
                if j in lose and hole is None:
                    hole = self.sn
                    self.sn += MSS
                    continue
                self.sc(t, b"d" * MSS)
                if hole is not None:
                    self.cs(t + 0.00002, ack=hole)  # 중복 ACK
                elif j % 2:
                    self.cs(t + 0.00002)
            i += burst
            t += self.rtt
            if hole is not None:
                self.sc(t, b"d" * MSS, seq=hole)
                self.cs(t + 0.00002)
                t += self.rtt
        return self.cs(t)


    def up(self, t, n, burst=20, lose=(), stall=()):
        """클라이언트→서버 n 조각. lose 는 중복 ACK 로 바로 복구, stall 은 묶음의 마지막 조각이
        사라져 재전송 타이머(1초, 다시 2초)를 기다린 뒤에야 복구된다."""
        for i in range(0, n, burst):
            base, js = self.cn, range(i, min(i + burst, n))
            for j in js:
                self.cs(t + (j - i) * 0.0001, b"u" * MSS)
            hole = next((j for j in js if j in lose), None)
            late = js[-1] in stall
            for j in js:
                if j == hole or (late and j == js[-1]):
                    continue
                got = j + 1 if hole is None or j < hole else hole
                self.sc(t + self.rtt + (j - i) * 0.0001, ack=base + MSS * (got - i))
            t += self.rtt + len(js) * 0.0001
            if hole is not None:
                self.cs(t, b"u" * MSS, seq=base + MSS * (hole - i))
                t += self.rtt
                self.sc(t)
            elif late:
                for wait in (1.0, 2.0):
                    t += wait
                    self.cs(t, b"u" * MSS, seq=self.cn - MSS)
                t += self.rtt
                self.sc(t)
        return t


# ── 응용 프로토콜 바이트 ──────────────────────────────────────────────

def http_req(path="/", host="www.example.com", method="GET", body=b""):
    h = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: synthetic\r\n"
    if body:
        h += f"Content-Length: {len(body)}\r\n"
    return h.encode() + b"\r\n" + body


def http_resp(n=800, status="200 OK"):
    return f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {n}\r\n\r\n".encode() + b"x" * n


def _v(n, b):
    return len(b).to_bytes(n, "big") + b


def rec(typ, b, ver=0x0303):
    return struct.pack("!BHH", typ, ver, len(b)) + b


def hs(typ, b):
    return bytes([typ]) + _v(3, b)


def client_hello(host="www.example.com", tls13=True):
    sni = _v(2, b"\0" + _v(2, host.encode()))
    ext = b"\0\0" + _v(2, sni)
    ext += b"\0\x0a" + _v(2, _v(2, b"\0\x1d\0\x17"))
    ext += b"\0\x0d" + _v(2, _v(2, b"\x04\x03\x08\x04\x04\x01"))
    if tls13:
        ext += b"\0\x2b" + _v(2, _v(1, b"\x03\x04\x03\x03"))
        ext += b"\0\x33" + _v(2, _v(2, b"\0\x1d" + _v(2, b"\x11" * 32)))
    body = b"\x03\x03" + b"\x22" * 32 + _v(1, b"\x33" * 32)
    body += _v(2, b"\x13\x01\x13\x02\xc0\x2b\xc0\x2f") + b"\x01\0" + _v(2, ext)
    return rec(22, hs(1, body), 0x0301)


def server_hello(tls13=True):
    ext = b"\0\x2b\0\x02\x03\x04" + b"\0\x33" + _v(2, b"\0\x1d" + _v(2, b"\x44" * 32)) if tls13 else b"\xff\x01\0\x01\0"
    return rec(22, hs(2, b"\x03\x03" + b"\x55" * 32 + _v(1, b"\x33" * 32)
                      + (b"\x13\x01" if tls13 else b"\xc0\x2b") + b"\0" + _v(2, ext)))


# openssl 로 한 번 만든 자체 서명 인증서(CN=www.example.com). 개인키는 버렸다.
CERT = base64.b64decode("""MIIBijCCATGgAwIBAgIUKFXCzC5Efs+3znf3/V//3lxkNecwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPd3d3LmV4YW1wbGUuY29t
MCAXDTI2MTIyOTIwNDc0OFoYDzIxMjYxMjA1MjA0NzQ4WjAaMRgwFgYDVQQDDA93d3cuZXhhbXBsZS5jb20wWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARa+8GuacTH1zrhLvuvKyfy4kEPOIu71dXBvLyiraE3SUMamzuZMofUPjo95GZjQsUywJwoADpQReeOmxuz
+sBZo1MwUTAdBgNVHQ4EFgQU3D65pRppBYCze9ljkUf2ib/SzhswHwYDVR0jBBgwFoAU3D65pRppBYCze9ljkUf2ib/SzhswDwYD
VR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBl8UH61yfDBZJjd6nJYeo9mWpZSoIpaH1odFBV944+IgIgOgKl0OMh77gO
NDMiVFkY/NgEDeIP459iSDFLTDR2fBI=""")


def alert(level, desc):
    return rec(21, bytes([level, desc]))


CCS = rec(20, b"\x01")


def tls13_open(k: Conn, t):
    k.cs(t, client_hello(host="www.example.com"))
    k.sc(t + k.rtt)
    t += k.rtt + 0.002
    k.sc(t, server_hello() + CCS + rec(23, b"\x66" * 1200))
    k.sc(t + 0.0001, rec(23, b"\x66" * 900))
    k.cs(t + 0.0002)
    return k.cs(t + 0.001, CCS + rec(23, b"\x77" * 53))


def tls12_cert_flight(k: Conn, t):
    k.cs(t, client_hello(tls13=False))
    k.sc(t + k.rtt)
    t += k.rtt + 0.002
    ske = hs(12, b"\x03\0\x1d" + _v(1, b"\x44" * 32) + b"\x04\x03" + _v(2, b"\x30\x44" + b"\x02\x20" + b"\x11" * 32 + b"\x02\x20" + b"\x12" * 32))
    k.sc(t, server_hello(False) + rec(22, hs(11, _v(3, _v(3, CERT)))) + rec(22, ske) + rec(22, hs(14, b"")))
    return k.cs(t + 0.0001)


def tls12_finish(k: Conn, t):
    k.cs(t, rec(22, hs(16, _v(1, b"\x44" * 32))) + CCS + rec(22, b"\x88" * 40))
    k.sc(t + k.rtt, CCS + rec(22, b"\x99" * 40))
    return k.cs(t + k.rtt + 0.0001)


def qname(n):
    return b"".join(_v(1, p.encode()) for p in n.split(".")) + b"\0"


def dns_q(i, name, typ=1):
    return struct.pack("!HHHHHH", i, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", typ, 1)


def dns_r(i, name, rcode=0, ip=None, typ=1):
    soa = rcode == 3 or (rcode == 0 and ip is None)
    m = struct.pack("!HHHHHH", i, 0x8180 | rcode, 1, int(ip is not None), int(soa), 0)
    m += qname(name) + struct.pack("!HH", typ, 1)
    if ip:
        m += b"\xc0\x0c" + struct.pack("!HHI", typ, 1, 300) + _v(2, ipaddress.ip_address(ip).packed)
    if soa:
        rd = qname("ns.example.com") + qname("admin.example.com") + struct.pack("!IIIII", 1, 7200, 900, 86400, 300)
        m += qname("example.com") + struct.pack("!HHI", 6, 1, 300) + _v(2, rd)
    return m


def lookup(cap, t, i, name, ip=S, c=C, rcode=0, typ=1, dt=0.008):
    cap.udp(t, c, 40000 + i, DNS, 53, dns_q(i, name, typ))
    cap.udp(t + dt, DNS, 53, c, 40000 + i, dns_r(i, name, rcode, ip, typ), ttl=60)
    return t + dt


# ── 시나리오 ─────────────────────────────────────────────────────────

SCENARIOS = {}


def arrivals(n, mean):
    """사람이 쓰는 통신의 시작 시각 n개. 간격은 지수분포라 일정하지 않다.

    간격을 똑같이 만들면 정상 통신이 비콘(기계적 반복)처럼 보인다.
    """
    rnd, t, out = random.Random(n), 0.0, []
    for _ in range(n):
        out.append(t)
        t += min(rnd.expovariate(1 / mean), mean * 5)
    return out


def scenario(f):
    SCENARIOS[f.__name__] = f
    return f


def web(cap, t, cp, c=C, s=S, sp=80, rtt=0.010, n=800, think=0.005):
    k = Conn(cap, c, cp, s, sp, rtt)
    t = k.open(t)
    t = k.req(t + 0.001, http_req(), http_resp(n), think)
    return k.close(t + 0.05)


def tls_web(cap, t, cp, c=C, s=S, n=8, rtt=0.010, **kw):
    k = Conn(cap, c, cp, s, 443, rtt, **kw)
    t = tls13_open(k, k.open(t) + 0.0005)
    t = k.req(t + 0.001, rec(23, b"\x77" * 300), rec(23, b"\x66" * 1200) * n)
    k.cs(t + 0.05, rec(23, b"\x77" * 19))  # TLS 1.3 close_notify 는 암호화돼 보인다
    return k.close(t + 0.0502)


@scenario
def syn_no_response(cap):
    for a in range(2):
        k = Conn(cap, cp=50000 + a)
        for dt in (0, 1, 3, 7, 15):
            k.cs(a * 0.25 + dt, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=k.cn)


@scenario
def syn_rst_server(cap):
    web(cap, 0, 50000)  # 같은 서버의 80 은 정상: TTL 비교 기준
    for a in range(3):
        k = Conn(cap, cp=50010 + a, sp=8443)
        t = 1 + a
        k.cs(t, flags=SYN, ack=0, win=64240, opts=SYNOPT)
        k.sc(t + 0.010, flags=RST | ACK, seq=0, win=0)


@scenario
def syn_icmp_prohibited(cap):
    k = Conn(cap)
    for dt in (0, 1, 3):
        k.cs(dt, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=k.cn)
        orig = cap.pkts[-1][1][14:14 + 28]
        cap.icmp(dt + 0.004, "203.0.113.1", C, 3, 13, b"\0\0\0\0" + orig, ttl=253)


@scenario
def rst_middlebox(cap):
    for a in range(3):
        k = Conn(cap, cp=50000 + a, rtt=0.040, sttl=52)
        t = k.open(a * 2.0) + 0.0005
        k.cs(t, client_hello("blocked.example.com"))
        # 서버까지 40ms 인데 4ms 만에, TTL 도 IP ID 도 다른 RST
        k.sc(t + 0.004, flags=RST | ACK, ttl=61, ipid=0, win=0)
        # 진짜 서버는 RST 를 모른 채 응답을 보낸다
        k.sc(t + 0.040)
        k.sc(t + 0.042, server_hello() + CCS + rec(23, b"\x66" * 1200))
        k.cs(t + 0.0421, flags=RST, ack=0, win=0, move=False)


@scenario
def slow_server(cap):
    k = Conn(cap, sp=80, rtt=0.010)
    t = k.open(0)
    for _ in range(3):
        t = k.req(t + 0.5, http_req("/report"), http_resp(1200), think=4.0)
    k.close(t + 0.05)


@scenario
def slow_network(cap):
    k = Conn(cap, sp=80, rtt=0.600)
    t = k.open(0)
    for _ in range(4):
        t = k.req(t + 0.5, http_req("/ping"), http_resp(300), think=0.002)
    k.close(t + 0.05)


@scenario
def loss_download(cap):
    k = Conn(cap, sp=80, rtt=0.030)
    t = k.open(0)
    k.cs(t + 0.001, http_req("/big.bin"))
    k.sc(t + 0.031)
    t = k.down(t + 0.035, 1000, lose=set(range(7, 1000, 25)))
    k.close(t + 0.05)


@scenario
def loss_upload(cap):
    k = Conn(cap, sp=80, rtt=0.030)
    t = k.open(0)
    k.cs(t + 0.001, http_req("/up", method="POST") )
    k.sc(t + 0.031)
    t += 0.04
    for r in range(50):
        base = k.cn
        for j in range(20):
            k.cs(t + j * 0.0001, b"u" * MSS)
        t += k.rtt
        for j in range(20):  # 7번째가 망에서 사라짐: 서버는 같은 ACK 만 되풀이
            if j != 7:
                k.sc(t + j * 0.0001, ack=base + MSS * min(j + 1, 7))
        k.cs(t + 0.0025, b"u" * MSS, seq=base + 7 * MSS)
        t += 0.0025 + k.rtt
        k.sc(t)
    k.sc(t + 0.01, http_resp(20))
    k.close(t + 0.05)


@scenario
def zero_window_client(cap):
    k = Conn(cap, sp=80, rtt=0.010)
    t = k.open(0)
    k.cs(t + 0.001, http_req("/big.bin"))
    k.sc(t + 0.011)
    t = k.down(t + 0.015, 100)
    for _ in range(3):  # 받는 PC 의 프로그램이 데이터를 읽지 않는다
        for w in (250, 90, 0):
            k.sc(t + 0.001, b"d" * MSS)
            t = k.cs(t + 0.0011, win=w)
        for dt in (0.2, 0.6, 1.4, 3.0):  # zero-window probe
            k.sc(t + dt, seq=k.sn - 1)
            k.cs(t + dt + 0.0001, win=0)
        t = k.cs(t + 5.0, win=502)
        t = k.down(t + 0.010, 40)
    k.close(t + 0.05)


@scenario
def mtu_blackhole(cap):
    k = Conn(cap, sp=80, rtt=0.020)
    t = k.open(0)
    t = k.req(t + 0.001, http_req("/login"), http_resp(200))  # 작은 것은 된다
    base = k.cn
    for j in range(4):
        k.cs(t + 0.1 + j * 0.0001, b"u" * MSS)
    for dt in (0.3, 0.7, 1.5, 3.1, 6.3, 12.7):
        k.cs(t + 0.1 + dt, b"u" * MSS, seq=base)
    k.cs(t + 26, flags=RST | ACK, win=0)


@scenario
def tls_alert_server(cap):
    for a in range(3):
        k = Conn(cap, cp=50000 + a)
        t = k.open(a) + 0.0005
        k.cs(t, client_hello())
        k.sc(t + 0.010)
        k.sc(t + 0.011, alert(2, 40))
        k.sc(t + 0.0111, flags=FIN | ACK)
        k.cs(t + 0.0112)
        k.cs(t + 0.0115, flags=FIN | ACK)
        k.sc(t + 0.0215)


@scenario
def tls_client_rejects_cert(cap):
    for a in range(3):
        k = Conn(cap, cp=50000 + a)
        t = tls12_cert_flight(k, k.open(a) + 0.0005)
        k.cs(t + 0.002, alert(2, 48))
        k.close(t + 0.0021)


@scenario
def tls_no_server_hello(cap):
    k = Conn(cap)
    t = k.open(0) + 0.0005
    k.cs(t, client_hello())
    k.sc(t + 0.010)  # 받았다는 ACK 만 있고 ServerHello 는 끝까지 없다
    k.cs(t + 30, flags=FIN | ACK)
    k.sc(t + 30.010)


@scenario
def http_503(cap):
    for a in range(4):
        k = Conn(cap, cp=50000 + a, sp=80)
        t = k.open(a)
        t = k.req(t + 0.001, http_req("/api"), http_resp(60, "503 Service Unavailable"))
        k.close(t + 0.01)


@scenario
def idle_drop(cap):
    k = Conn(cap, sp=1433)
    t = k.open(0)
    for _ in range(3):
        t = k.req(t + 0.2, b"q" * 120, b"r" * 400)
    t += 3700  # 한 시간 넘게 쉰 뒤
    base = k.cn
    k.cs(t, b"q" * 120)
    for dt in (0.2, 0.6, 1.4, 3.0, 6.2, 12.6, 25.4):
        k.cs(t + dt, b"q" * 120, seq=base)
    n = Conn(cap, cp=50001, sp=1433)  # 새 연결은 바로 된다
    t = n.open(t + 40)
    n.close(n.req(t + 0.01, b"q" * 120, b"r" * 400) + 0.1)


@scenario
def dns_no_response(cap):
    for a, name in enumerate(("www.example.com", "api.example.com")):
        for r in range(3):
            cap.udp(a * 16 + r * 5, C, 40000 + a, DNS, 53, dns_q(500 + a, name))


@scenario
def dns_nxdomain(cap):
    for a in range(4):
        lookup(cap, a, 600 + a, "wwww.example.com", None, rcode=3)


@scenario
def dns_servfail(cap):
    for a in range(4):
        lookup(cap, a * 3, 700 + a, "www.example.com", None, rcode=2, dt=1.8)


# ── 캡처의 한계 ──

@scenario
def limit_client_side_only(cap):
    for a in range(3):
        web(cap, a, 50000 + a, n=20000)
    cap.pkts = [p for p in cap.pkts if p[1][26:30] == ipaddress.ip_address(C).packed]


@scenario
def limit_server_side_only(cap):
    for a in range(3):
        web(cap, a, 50000 + a, n=20000)
    cap.pkts = [p for p in cap.pkts if p[1][26:30] != ipaddress.ip_address(C).packed]


@scenario
def limit_midstream(cap):
    k = Conn(cap, sp=80)
    t = k.down(0, 200)
    for _ in range(5):
        t = k.req(t + 0.3, http_req("/next"), http_resp(900))
    k.close(t + 0.05)


@scenario
def limit_mirror_duplicates(cap):
    for a in range(3):
        web(cap, a, 50000 + a, n=60000)
    cap.pkts += [(t + 0.000004, b) for t, b in cap.pkts]


@scenario
def limit_capture_drops(cap):
    for a in range(3):
        web(cap, a, 50000 + a, n=60000)
    big, out = 0, []
    for p in sorted(cap.pkts, key=lambda p: p[0]):
        if len(p[1]) > 1400:
            big += 1
            if big % 6 == 0:
                continue  # 캡처 PC 가 놓침. 받는 쪽은 정상으로 ACK 했다
        out.append(p)
    cap.pkts = out


# ── 정상 ──

@scenario
def normal_https(cap):
    for a, at in enumerate(arrivals(8, 4)):
        t = lookup(cap, at, 100 + a, "www.example.com")
        tls_web(cap, t + 0.001, 50000 + a)


@scenario
def normal_tls12_close_notify(cap):
    for a, at in enumerate(arrivals(8, 4)):
        k = Conn(cap, cp=50000 + a)
        t = tls12_finish(k, tls12_cert_flight(k, k.open(at) + 0.0005) + 0.002)
        t = k.req(t + 0.001, rec(23, b"\x77" * 300), rec(23, b"\x66" * 1200))
        k.cs(t + 0.05, rec(21, b"\xaa" * 26))  # 암호화된 close_notify
        k.close(t + 0.0501)


@scenario
def normal_browsing(cap):
    """PC 5대가 사이트 여러 곳을 본다."""
    for a, at in enumerate(arrivals(120, 0.5)):
        c, s = f"192.0.2.{10 + a % 5}", f"203.0.113.{20 + a % 12}"
        t = lookup(cap, at, 100 + a, f"site{a % 12}.example.com", s, c=c)
        tls_web(cap, t + 0.001, 50000 + a, c, s, n=5 + a % 20, rtt=0.008 + 0.002 * (a % 9))


@scenario
def normal_client_rst_close(cap):
    """응답을 다 받은 뒤 클라이언트가 FIN 대신 RST 로 닫는다(흔한 동작)."""
    for a, at in enumerate(arrivals(12, 2)):
        k = Conn(cap, cp=50000 + a, sp=80)
        t = k.open(at)
        t = k.req(t + 0.001, http_req(), http_resp())
        k.cs(t + 0.5, flags=RST | ACK, win=0)


@scenario
def normal_keepalive_idle(cap):
    """SSH 로 접속해 두고 자리를 비움. keepalive 만 오간다."""
    k = Conn(cap, sp=22)
    t = k.open(0)
    k.sc(t + 0.02, b"SSH-2.0-OpenSSH_9.6\r\n")
    k.cs(t + 0.021, b"SSH-2.0-OpenSSH_9.6\r\n")
    k.sc(t + 0.031)
    t += 0.1
    for _ in range(20):
        k.cs(t, b"\x5a" * 36)
        k.sc(t + k.rtt, b"\x5b" * 36)
        t = k.cs(t + k.rtt + 0.0001) + 0.4
    for _ in range(10):
        t += 60
        k.cs(t, seq=k.cn - 1)
        k.sc(t + k.rtt)
    k.close(t + 5)


@scenario
def normal_download(cap):
    k = Conn(cap, sp=80, rtt=0.020)
    t = k.open(0)
    k.cs(t + 0.001, http_req("/iso"))
    k.sc(t + 0.021)
    k.close(k.down(t + 0.025, 4000, burst=40) + 0.05)


@scenario
def normal_backup_upload(cap):
    """사내 백업 서버로 큰 파일을 올린다. 손실 없음."""
    k = Conn(cap, sp=445, s="192.0.2.200", rtt=0.001, sttl=64)
    t = k.open(0) + 0.001
    for _ in range(200):
        for j in range(20):
            k.cs(t + j * 0.00001, b"u" * MSS)
        t += k.rtt
        k.sc(t)
        t += 0.0001
    k.close(t + 0.05)


@scenario
def normal_monitoring(cap):
    """감시 서버가 장비 40대의 22·80·443 이 열렸는지 1분마다 확인. 모두 정상 연결·종료."""
    p = 50000
    for m in range(3):
        for h in range(40):
            for sp in (22, 80, 443):
                k = Conn(cap, "192.0.2.5", p, f"192.0.2.{100 + h}", sp, 0.001, 64)
                p += 1
                k.close(k.open(m * 60 + h * 0.1 + sp * 0.0001) + 0.001)


@scenario
def normal_busy_web(cap):
    """접속이 많은 웹 서버. 클라이언트 200대가 모두 정상 응답을 받는다."""
    who = random.Random(1)
    for a, at in enumerate(arrivals(1000, 0.02)):
        web(cap, at, 50000 + a, c=f"203.0.113.{20 + who.randrange(200)}", s="198.51.100.80")


@scenario
def normal_syslog_oneway(cap):
    """syslog(UDP 514). 원래 응답이 없는 프로토콜이다."""
    for a in range(200):
        cap.udp(a * 0.3, C, 51514, "198.51.100.14", 514,
                f"<134>Jan  1 00:00:00 host1 app: event {a}".encode())


@scenario
def normal_dns_suffix_aaaa(cap):
    """검색 접미사를 붙인 첫 질의는 NXDOMAIN, AAAA 는 빈 답, 그다음 정상 접속."""
    for a, at in enumerate(arrivals(8, 4)):
        lookup(cap, at, 100 + a, "www.example.com.corp.example.com", None, rcode=3)
        lookup(cap, at + 0.01, 200 + a, "www.example.com", None, typ=28)
        t = lookup(cap, at + 0.02, 300 + a, "www.example.com")
        tls_web(cap, t + 0.001, 50000 + a)


@scenario
def normal_pmtud(cap):
    """큰 패킷이 ICMP 로 거절당하고, 바로 크기를 줄여 성공한다. PMTUD 의 정상 동작."""
    k = Conn(cap, sp=80, rtt=0.020)
    t = k.open(0)
    base = k.cn
    k.cs(t + 0.001, http_req("/up", method="POST", body=b"u" * 6000)[:MSS])
    orig = cap.pkts[-1][1][14:14 + 28]
    cap.icmp(t + 0.004, "203.0.113.1", C, 3, 4, struct.pack("!HH", 0, 1400) + orig, ttl=253)
    k.cn = base
    data = http_req("/up", method="POST", body=b"u" * 6000)
    for i in range(0, len(data), 1360):
        k.cs(t + 0.0041 + i * 1e-7, data[i:i + 1360])
    k.sc(t + 0.0245)
    k.sc(t + 0.030, http_resp(50))
    k.close(t + 0.05)


@scenario
def normal_ipv6(cap):
    for a, at in enumerate(arrivals(8, 4)):
        k = Conn(cap, "2001:db8:1::10", 50000 + a, "2001:db8:2::20", 443)
        t = tls13_open(k, k.open(at) + 0.0005)
        t = k.req(t + 0.001, rec(23, b"\x77" * 300), rec(23, b"\x66" * 1200) * 4)
        k.close(t + 0.05)


@scenario
def normal_ping(cap):
    for i in range(20):
        body = struct.pack("!HH", 77, i) + b"abcdefghijklmnopqrstuvwabcdefghi"
        cap.icmp(i, C, S, 8, 0, body)
        cap.icmp(i + 0.010, S, C, 0, 0, body, ttl=52)


# ── 섞인 큰 캡처 ──

@scenario
def mixed_large(cap):
    """정상 통신이 대부분. 가장 큰 문제는 DB(1433) 접속 무응답 60대, 작은 문제가 둘 더 있다."""
    who = random.Random(2)
    for a, at in enumerate(arrivals(1500, 0.1)):
        site = who.randrange(40)
        c, s = f"192.0.2.{10 + who.randrange(90)}", f"203.0.113.{20 + site}"
        t = lookup(cap, at, a, f"site{site}.example.com", s, c=c)
        tls_web(cap, t + 0.001, 20000 + a, c, s, n=20)
    for a in range(60):
        k = Conn(cap, f"192.0.2.{10 + a}", 45000 + a, "198.51.100.50", 1433)
        for dt in (0, 1, 3, 7, 15):
            k.cs(20 + a * 0.7 + dt, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=k.cn)
    for a in range(5):
        lookup(cap, 60 + a * 5, 9000 + a, "old.example.com", None, c="192.0.2.77", rcode=2, dt=1.5)
    k = Conn(cap, "192.0.2.33", 47000, "198.51.100.60", 80)
    t = k.open(70)
    for _ in range(3):
        t = k.req(t + 0.5, http_req("/report"), http_resp(1200), think=5.0)
    k.close(t + 0.1)


# ── 제품을 한 번 돌려 본 뒤 추가한 것 (채점 합계에 넣지 않고 따로 센다) ──

@scenario
def extra_service_down(cap):
    """꺼진 서비스에 PC 12대가 접속을 시도하고 모두 거절당함. SYN 은 0.5초 뒤 두 번 더 보낸다."""
    for a, at in enumerate(arrivals(12, 0.3)):
        k = Conn(cap, f"192.0.2.{20 + a}", 50000 + a, "198.51.100.50", 1433)
        for r in range(3):
            k.cs(at + r * 0.5, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=k.cn)
            k.sc(at + r * 0.5 + 0.010, flags=RST | ACK, seq=0, ack=k.cn + 1, win=0)


@scenario
def extra_periodic_poll(cap):
    """감시 프로그램이 60초마다 상태 주소를 확인. 기계라서 간격이 일정하다."""
    for a in range(10):
        web(cap, a * 60 + 0.013 * (a % 3), 50000 + a)


@scenario
def extra_parallel_upload(cap):
    """파일 8개(각 약 290KB)를 연결 8개로 나눠 올리고 200 OK 를 받음."""
    for a, at in enumerate(arrivals(8, 1)):
        k = Conn(cap, cp=50000 + a, sp=80)
        t = k.open(at) + 0.001
        for _ in range(10):
            for j in range(20):
                k.cs(t + j * 0.00001, b"u" * MSS)
            t += k.rtt
            k.sc(t)
            t += 0.0001
        k.sc(t + 0.005, http_resp(20))
        k.close(t + 0.05)


# ── 확인용: 개발 담당이 보지 못한 상태에서 정답을 먼저 정한 것 (따로 센다) ──

def _put(cap, rtt=0.030):
    """업로드 시작 직전까지. (연결, 시각)"""
    k = Conn(cap, sp=80, rtt=rtt)
    t = k.open(0)
    k.cs(t + 0.001, http_req("/up", method="PUT")[:-2] + b"Content-Length: 99999999\r\n\r\n")
    k.sc(t + 0.001 + rtt)
    return k, t + 0.005 + rtt


def _get(cap, size, rtt=0.030):
    """다운로드 시작 직전까지. 응답 머리말에 전체 크기를 적는다."""
    k = Conn(cap, sp=80, rtt=rtt)
    t = k.open(0)
    k.cs(t + 0.001, http_req("/big.bin"))
    k.sc(t + 0.001 + rtt)
    k.sc(t + 0.003 + rtt, f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode())
    k.cs(t + 0.0031 + rtt)
    return k, t + 0.004 + rtt


def _put_done(k, t):
    k.sc(t + 0.005, http_resp(20))
    k.close(t + 0.05)


@scenario
def blind_loss_half_percent(cap):
    k, t = _get(cap, 4000 * MSS)
    k.close(k.down(t, 4000, lose=set(range(47, 4000, 200))) + 0.05)


@scenario
def blind_loss_one_percent(cap):
    k, t = _put(cap)
    _put_done(k, k.up(t, 3000, lose=set(range(49, 3000, 100))))


@scenario
def blind_loss_two_half_percent(cap):
    k, t = _put(cap)
    _put_done(k, k.up(t, 3000, lose=set(range(25, 3000, 40))))


@scenario
def blind_loss_low_rate_stalls(cap):
    """재전송은 0.25% 뿐이지만 다섯 번, 3초씩 완전히 멈춘다."""
    k, t = _put(cap)
    _put_done(k, k.up(t, 4000, stall={799, 1599, 2399, 3199, 3799}))


@scenario
def blind_loss_after_200(cap):
    """앞 400조각은 깨끗하고 뒤 600조각에서 열에 하나를 잃는다."""
    k, t = _put(cap)
    t = k.up(t, 400)
    _put_done(k, k.up(t, 600, burst=10, lose=set(range(4, 600, 10))))


@scenario
def blind_reorder_only(cap):
    """이웃한 두 조각의 순서만 바뀜. 같은 조각이 두 번 오는 일은 없다."""
    k, t = _get(cap, 2000 * MSS)
    for i in range(0, 2000, 20):
        base = k.sn
        order = list(range(20))
        for a in (5, 13):
            order[a], order[a + 1] = order[a + 1], order[a]
        have = set()
        for n, j in enumerate(order):
            k.sc(t + n * 0.0001, b"d" * MSS, seq=base + j * MSS)
            have.add(j)
            edge = next(x for x in range(21) if x not in have)
            k.cs(t + n * 0.0001 + 0.00002, ack=base + edge * MSS)
        k.sn = base + 20 * MSS
        t += k.rtt + 0.002
    k.close(t + 0.05)


@scenario
def blind_rst_after_200(cap):
    """크기를 알려 준 다운로드가 3분의 1쯤에서 RST 로 끊긴다. TTL 과 IP ID 는 서버의 것과 이어진다."""
    k, t = _get(cap, 3000 * MSS)
    t = k.down(t, 1000)
    k.sc(t + 0.02, flags=RST | ACK, win=0)


@scenario
def blind_stall_upload_after_200(cap):
    """잘 올라가다가 갑자기 어떤 ACK 도 오지 않는다."""
    k, t = _put(cap)
    t = k.up(t, 1000)
    base = k.cn
    for j in range(10):
        k.cs(t + j * 0.0001, b"u" * MSS)
    for dt in (0.3, 0.9, 2.1, 4.5, 9.3, 18.9, 38.1):
        k.cs(t + dt, b"u" * MSS, seq=base)
    k.cs(t + 60, flags=RST | ACK, win=0)


@scenario
def blind_stall_download_after_200(cap):
    """크기를 알려 준 다운로드가 3분의 1쯤에서 멎는다. 클라이언트의 keepalive 에도 답이 없다."""
    k, t = _get(cap, 3000 * MSS)
    t = k.down(t, 1000)
    for n in range(6):
        k.cs(t + 15 + n * 10, seq=k.cn - 1)
    k.cs(t + 75, flags=RST | ACK, win=0)


@scenario
def blind_rst_same_ttl_injected(cap):
    """TTL 은 서버와 같지만 왕복 40ms 인 서버보다 먼저(4ms) 오고, 그 뒤 진짜 서버가 답한다."""
    for a in range(3):
        k = Conn(cap, cp=50000 + a, rtt=0.040, sttl=52)
        t = k.open(a * 2.0) + 0.0005
        k.cs(t, client_hello("blocked.example.com"))
        k.sc(t + 0.004, flags=RST | ACK, win=0, ipid=0)
        k.sc(t + 0.040)
        k.sc(t + 0.042, server_hello() + CCS + rec(23, b"\x66" * 1200))
        k.cs(t + 0.0421, flags=RST, ack=0, win=0, move=False)


@scenario
def blind_rst_same_ttl_unclear(cap):
    """TTL, IP ID, 도착 시각이 모두 서버와 어울린다. 서버인지 중간 장비인지 이 캡처로는 모른다."""
    for a in range(3):
        k = Conn(cap, cp=50000 + a, rtt=0.040, sttl=52)
        t = k.open(a * 2.0) + 0.0005
        k.cs(t, client_hello("www.example.com"))
        k.sc(t + 0.041, flags=RST | ACK, win=0)


def _ping(cap, n, lost):
    for i in range(n):
        body = struct.pack("!HH", 77, i) + b"abcdefghijklmnopqrstuvwabcdefghi"
        cap.icmp(i, C, S, 8, 0, body)
        if i not in lost:
            cap.icmp(i + 0.010, S, C, 0, 0, body, ttl=52)


@scenario
def blind_ping_partial(cap):
    _ping(cap, 20, {3, 4, 9, 12, 13, 17})


@scenario
def blind_ping_one_lost(cap):
    _ping(cap, 100, {0})  # 첫 ping 은 주소를 알아내는 동안 잃기 쉽다


def build(out: Path, only=()):
    out.mkdir(parents=True, exist_ok=True)
    counts = {}
    for name, fn in SCENARIOS.items():
        if only and name not in only:
            continue
        cap = Cap()
        fn(cap)
        counts[name] = cap.write(out / f"{name}.pcap")
    return counts


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for n, c in build(Path(sys.argv[1]), sys.argv[2:]).items():
        print(f"{c:7d}  {n}")
