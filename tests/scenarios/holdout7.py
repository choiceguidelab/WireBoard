"""회귀용 7차 26개: 긴 캡처, 고정 포트, NAT, 횟수, 드문 DNS 재시도. 436662e 를 돌리기 전에 정답을 정했다."""
import random
import struct

from build_scenarios import *  # noqa: F403
from holdout1 import N, P, dl, ex, registrar

H, TRUTH = {}, {}
h = registrar(H, TRUTH)
def x(i, **k): TRUTH[i].update(k)
def K(c, isn, sp=80, rtt=.01, cp=50000, src=C, s=S): return Conn(c, c=src, cp=cp, s=s, sp=sp, rtt=rtt, isn=isn)
def ok(c, t, isn, n=900, **k): y = K(c, isn, **k); return y.close(y.req(y.open(t) + .001, http_req("/health"), http_resp(n)) + .05)
def refused(c, t, isn, **k): y = K(c, isn, **k); y.cs(t, flags=SYN, ack=0, win=64240, opts=SYNOPT); y.sc(t + y.rtt, flags=RST | ACK, seq=0, win=0)
def dead(c, t, isn, **k):
    y = K(c, isn, **k)
    for d in (0, 1, 3, 7, 15): y.cs(t + d, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=y.cn)
ISN = lambda a: 1_000_000 + (a * 40_503_001) % 2_000_000_000
TCP = lambda side, soft=(), port=80: ex(["tcp"], [side], soft, port=port)

# ── 같은 포트의 반복 연결 ──
@h("고정 포트 점검 40번, 모두 정상", [N], None, "연결 하나는 10패킷이다. 합쳐 400패킷이라도 모두 끝까지 보였다.")
def n7_probe40(c):
    for a in range(40): ok(c, a * 30, ISN(a))
@h("고정 포트 점검 45번 중 39~41번째 거절", [P], TCP("server", ["unknown"]), "늦게 생긴 거절 세 번이다.")
def f7_probe_late(c):
    for a in range(45): (refused if a in (38, 39, 40) else ok)(c, a * 30, ISN(a))
x("f7_probe_late", seen_after=1140, affected=3, good=42)
@h("고정 포트 점검 50번, 마지막 접속에 답 없음", [P], TCP("unknown", ["server", "network"]), "마지막 SYN 다섯 번에 답이 없고 캡처가 끝날 때까지 풀리지 않았다.")
def f7_probe_last(c):
    for a in range(49): ok(c, a * 30, ISN(a))
    dead(c, 49 * 30, ISN(49))
x("f7_probe_last", seen_after=1470, affected=1, good=49)
@h("고정 포트로 60번, 하나 걸러 하나씩 거절", [P], TCP("server", ["unknown"]), "30번 성공, 30번 거절이다. 서버 둘 중 하나가 죽은 모양이다.")
def f7_alternate(c):
    for a in range(60): (refused if a % 2 else ok)(c, a * 20, ISN(a))
x("f7_alternate", affected=30, good=30)
@h("고정 포트로 60번, 답을 받고 RST 로 닫음", [N], None, "잃은 데이터가 없는 흔한 닫기다.")
def n7_rst_close60(c):
    for a in range(60): y = K(c, ISN(a)); t = y.req(y.open(a * 15) + .001, http_req("/a"), http_resp(900)); y.cs(t + .1, flags=RST | ACK, win=0)
@h("고정 포트로 150패킷짜리 내려받기 6번", [N], None, "하나하나는 상한 아래이고 손실이 없다.")
def n7_medium6(c):
    for a in range(6): y = K(c, ISN(a), rtt=.02); t = y.open(a * 40); y.cs(t + .001, http_req("/f")); y.sc(t + .021); y.close(dl(y, t + .03, 95, sack=False) + .05)
@h("고정 포트로 5번은 정상, 6번째 연결에서 답이 6초씩", [P], ex(["response", None], ["server"]), "앞의 연결들이 750패킷을 쓴 뒤 느린 답 세 번이 온다.")
def f7_slow_sixth(c):
    for a in range(5): y = K(c, ISN(a), rtt=.02); t = y.open(a * 40); y.cs(t + .001, http_req("/f")); y.sc(t + .021); y.close(dl(y, t + .03, 95, sack=False) + .05)
    y = K(c, ISN(9)); t = y.open(300)
    for _ in range(3): t = y.req(t + 1, http_req("/r"), http_resp(900), 6.0)
    y.close(t + .1)
x("f7_slow_sixth", seen_after=300)

# ── 고정 포트 UDP ──
def udns(c, n, gap, bad=(), rcode=()):
    for a in range(n):
        q = dns_q(a % 65535 + 1, f"d{a}.example.com"); t = a * gap; c.udp(t, C, 1053, DNS, 53, q)
        if a in bad: c.udp(t + gap * .4, C, 1053, DNS, 53, q)
        else: c.udp(t + .008, DNS, 53, C, 1053, dns_r(a % 65535 + 1, f"d{a}.example.com", 2 if a in rcode else 0, None if a in rcode else S), ttl=60)
@h("고정 포트 DNS 600번, 모두 정상", [N], None, "질의마다 8ms 에 답이 왔다.")
def n7_dns600(c): udns(c, 600, 1.5)
@h("고정 포트 DNS 600번, 마지막 80번 답 없음", [P], ex(["dns"], ["unknown"], ["network", "server"], dst=DNS, port=53), "520번은 정상이고 그 뒤로 두 번씩 물어도 답이 없다.")
def f7_dns_tail(c): udns(c, 600, 5, set(range(520, 600)))
x("f7_dns_tail", seen_after=2600)
@h("고정 포트 DNS 500번, 가운데 60번이 SERVFAIL", [P], ex(["dns"], ["server"], ["unknown"], dst=DNS, port=53), "300~359번째만 RCODE 2 다. 뒤에 다시 풀렸다.")
def f7_dns_mid(c): udns(c, 500, 1.5, rcode=set(range(300, 360)))
x("f7_dns_mid", seen_after=450)
def ber(a, resp): b = bytes([0x30, 38, 2, 1, 1, 4, 6]) + b"public" + bytes([0xA2 if resp else 0xA0, 25, 2, 2]) + struct.pack("!H", a + 1) + b"\x02\x01\0\x02\x01\0\x30\x0d\x30\x0b\x06\x07\x2b\x06\x01\x02\x01\x01\x03" + b"\x05\0"; return b
def snmp(c, n, dead_from=None):
    for a in range(n):
        t = a * 10; c.udp(t, C, 40161, S, 161, ber(a, False))
        if dead_from is None or a < dead_from: c.udp(t + .004, S, 161, C, 40161, ber(a, True), ttl=60)
@h("고정 포트 SNMP 300번, 모두 정상", [N], None, "요청마다 4ms 에 답이 왔다.")
def n7_snmp(c): snmp(c, 300)
@h("고정 포트 SNMP 300번, 200번째부터 답 없음", [P], ex([None, "response"], ["unknown"], ["network", "server"], port=161), "SNMP 조회는 답이 있어야 하는 통신이고 앞의 200번은 답이 왔다. 뒤의 100번은 하나도 없다.")
def f7_snmp_dead(c): snmp(c, 300, 200)
x("f7_snmp_dead", seen_after=2000)
@h("NTP 양쪽 123번 포트, 180번 정상", [N], None, "출발지 포트도 123 으로 고정하는 것이 흔하다.")
def n7_ntp(c):
    for a in range(180): c.udp(a * 64, C, 123, "198.51.100.23", 123, b"\x23" + b"\0" * 47); c.udp(a * 64 + .006, "198.51.100.23", 123, C, 123, b"\x24\x02" + b"\0" * 46, ttl=60)

# ── NAT 뒤의 많은 연결 ──
NAT, WEB = "203.0.113.5", "198.51.100.80"
def nat(c, n, seed, share=.04, kind=lambda a: "ok"):
    r = random.Random(seed); busy = {}; t = 0; first = None
    for a in range(n):
        t += min(r.expovariate(5), 2)
        while True:
            p = r.randrange(32768, 61000)
            if busy.get(p, -1) < t: break
        isn, k = r.randrange(1, 2 ** 31), kind(a)
        if k != "ok" and first is None: first = t
        if k == "refused": refused(c, t, isn, sp=443, cp=p, src=NAT, s=WEB); busy[p] = t + 1; continue
        u = t
        if k == "synlost": q = K(c, isn, 443, cp=p, src=NAT, s=WEB); q.cs(t, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=q.cn); u = t + 1
        if r.random() < share: y = K(c, isn, 443, cp=p, src=NAT, s=WEB); v = tls13_open(y, y.open(u) + .0005); y.cs(v + .001, rec(23, b"w" * 300)); y.sc(v + .011); e = y.close(dl(y, v + .012, 180, sack=False) + .05)
        else: e = tls_web(c, u, p, NAT, WEB, isn=isn, n=2)
        busy[p] = e
    return first
WX = lambda stage, side, soft=(): ex(stage, side, soft, dst=WEB, port=443)
@h("NAT 주소 하나에서 1500연결, 모두 정상 (긴 연결 4%)", [N], None, "포트가 겹쳐 다시 쓰인 것도 정상이다.")
def n7_nat(c): nat(c, 1500, 71)
@h("NAT 에서 1500연결, 뒤쪽 60개가 거절", [P], WX(["tcp"], ["server"], ["unknown"]), "1200~1259번째 접속만 RST 를 받았다.")
def f7_nat_refused(c): nat(c, 1500, 72, kind=lambda a: "refused" if 1200 <= a < 1260 else "ok")
x("f7_nat_refused", affected=60, good=1440)
@h("NAT 에서 1200연결, 넷 중 하나는 첫 SYN 유실", [P], WX(["tcp", None], ["network", "unknown"], ["server"]), "300번은 1초 뒤 다시 보낸 SYN 에 접속됐다.")
def f7_nat_syn(c): nat(c, 1200, 73, kind=lambda a: "synlost" if a % 4 == 1 else "ok")
x("f7_nat_syn", affected=300)

# ── 정말 긴 한 연결 ──
def big(c, n, size):
    y = K(c, ISN(3), rtt=.02); t = y.open(0); y.cs(t + .001, http_req("/iso")); y.sc(t + .021)
    y.sc(t + .023, f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode()); y.cs(t + .0231); return y, dl(y, t + .03, n, burst=40, sack=False)
@h("내려받기 한 번에 3만 패킷, 정상", [N], None, "2만 조각이 빠짐없이 오고 FIN 으로 끝났다.")
def n7_long(c): y, t = big(c, 20000, 20000 * MSS); y.close(t + .05)
@h("1만 5천 조각을 받다가 RST", [P], ex(["response", "teardown"], ["unknown"], ["server"]), "알려 준 크기의 절반에서 RST 로 끊겼다.")
def f7_long_rst(c): y, t = big(c, 15000, 30000 * MSS); y.sc(t + .02, flags=RST | ACK, win=0)
x("f7_long_rst", seen_after=5)
@h("1만 조각 뒤 받는 PC 가 12초 멈춤 (zero window)", [P], ex(["response", None], ["client"]), "클라이언트가 window 0 을 알리고 12초 뒤에 풀었다.")
def f7_long_zero(c):
    y, t = big(c, 10000, 12000 * MSS); y.cs(t + .001, win=0)
    for d in (.3, .9, 2.1, 4.5, 9.3): y.sc(t + d, seq=y.sn - 1); y.cs(t + d + .0001, win=0)
    y.cs(t + 12, win=502); y.close(dl(y, t + 12.02, 2000, burst=40, sack=False) + .05)
x("f7_long_zero", seen_after=4)
@h("SSH 한 연결로 8시간, 입력 1500번", [N], None, "쉬는 시간이 섞였지만 입력마다 바로 답이 왔다.")
def n7_long_ssh(c):
    y = K(c, ISN(5), sp=22, rtt=.015); t = y.open(0); y.sc(t + .02, b"SSH-2.0-OpenSSH_9.6\r\n"); y.cs(t + .021, b"SSH-2.0-OpenSSH_9.6\r\n"); y.sc(t + .036); t += .1; r = random.Random(5)
    for a in range(1500): t = y.req(t + (r.uniform(600, 2400) if a % 100 == 99 else r.uniform(.2, 2)), b"\x5a" * 36, b"\x5b" * 52, .001)
    y.close(t + 1)
@h("한 연결로 요청 400번, 300번째부터 6번만 8초", [P], ex(["response", None], ["server"]), "앞의 300번은 20ms 이고 여섯 번만 8초가 걸렸다.")
def f7_long_slow(c):
    y = K(c, ISN(6)); t = y.open(0)
    for a in range(400): t = y.req(t + .5, http_req(f"/p{a}"), http_resp(700), 8.0 if 300 <= a < 306 else .01)
    y.close(t + .1)
x("f7_long_slow", seen_after=150)

# ── 드문 DNS 재시도 ──
def dns(c, n, lost, gap=3, wait=5, t0=0):
    for a, at in enumerate(arrivals(n, gap)):
        at += t0; q = dns_q(a, f"v{a}.example.com"); c.udp(at, C, 40000 + a, DNS, 53, q)
        if a in lost: at += wait; c.udp(at, C, 40000 + a, DNS, 53, q)
        c.udp(at + .007, DNS, 53, C, 40000 + a, dns_r(a, f"v{a}.example.com", 0, S), ttl=60)
RARE = "드문 재시도는 참고로만 알리고 전체 상태는 바꾸지 않기로 정했다(2026-12-30)."
@h("DNS 80번 중 1번 재시도", [N], None, RARE)
def n7_dns_1of80(c): dns(c, 80, {44})
@h("DNS 150번 중 3번 재시도", [N], None, RARE + " 2% 다.")
def n7_dns_3of150(c): dns(c, 150, {12, 77, 131})
@h("DNS 60번 중 18번 재시도", [P], ex(["dns"], ["unknown"], ["network", "server"], dst=DNS, port=53), "30% 가 5초씩 늦었다.")
def f7_dns_30pct(c): dns(c, 60, set(range(1, 60, 10)) | set(range(4, 60, 10)) | set(range(8, 60, 10)))
@h("DNS 재시도 1번과 DB 접속 거절이 함께 있음", [P], TCP("server", ["unknown"], 1433), "첫 결론은 DB 거절이어야 한다. DNS 는 60번 중 1번이라 참고다.")
def f7_dns_and_db(c):
    dns(c, 60, {20})
    for a in range(8): refused(c, 30 + a * 4, ISN(a), sp=1433, cp=52000 + a)
x("f7_dns_and_db", affected=8)

# ── 횟수 ──
@h("PC 12대가 3번씩 거절당하고, 다른 24번은 성공", [P], TCP("server", ["unknown"], 8080), "포트는 모두 다르다. 거절 36번, 성공 24번이다.")
def f7_count(c):
    for a in range(12):
        for r in range(3): refused(c, a * 2 + r * .7, ISN(a * 3 + r), sp=8080, cp=50000 + r, src=f"192.0.2.{20 + a}")
    for a in range(24): ok(c, 40 + a, ISN(50 + a), sp=8080, cp=51000 + a, src=f"192.0.2.{60 + a}")
x("f7_count", affected=36, good=24)
