"""회귀용 12차 27개: 짧게 저장한 캡처, DNS 서버 장애, 재전송이 많은 접속. 93e57be 뒤 커밋을 보기 전에 정답을 정했다.

SNAP 은 패킷마다 저장할 바이트 수, pcs 는 겪은 PC 의 수다.
"""
import random

import holdout10
import holdout11
import holdout9
from holdout1 import registrar
from holdout11 import *  # noqa: F403
from holdout9 import slow

H, TRUTH, SNAP = {}, {}, {}
h = registrar(H, TRUTH)
R = random.Random(1)
def x(i, snap=0, **k):
    TRUTH[i].update(k)
    if snap: SNAP[i] = snap
def mixed(i, title, must, why, extra_ok=(), kinds=None, snap=0):
    def d(f):
        f.__name__ = i; h(title, [P], must[0], why)(f); x(i, snap, must=must, extra_ok=list(extra_ok), **({"kinds": kinds} if kinds else {})); return f
    return d
NETX = lambda dst=S, port=80, **k: E([None, "response"], "network", ["unknown"], dst, port, **k)
SYNX = lambda dst=S, port=80, **k: E(["tcp", None], "network", ["unknown", "server"], dst, port, **k)
W = "저장한 길이만 짧다. 보낸 길이는 파일에 적혀 있다."

# ── 짧게 저장한 캡처 ──
@h("정상 사무실, 패킷마다 96바이트만 저장", [N, I], None, W)
def n12_snap96(c): bg(c, 120, 160)
x("n12_snap96", 96)
@h("정상 사무실, 패킷마다 64바이트만 저장", [N, I], None, W + " TCP 머리의 옵션까지 잘린다.")
def n12_snap64(c): bg(c, 120, 160)
x("n12_snap64", 64)
@h("96바이트 저장, DB 접속 9번 거절", [P], REF(DB, 1433), "RST 는 짧아서 그대로 보인다.")
def f12_snap_refused(c): bg(c, 100, 110); [refused(c, 8 + a * 9, ISN(100 + a), cp=51000 + a, s=DB, sp=1433, src=PC[a % 3]) for a in range(9)]
x("f12_snap_refused", 96, count=[9], pcs=3)
@h("68바이트 저장, 파일 서버 접속 6번 답 없음", [P], NOA(FS, 445), "SYN 네 번씩 답이 없다.")
def f12_snap_dead(c): bg(c, 110, 110); [dead(c, 8 + a * 14, ISN(100 + a), (0, 1, 3, 7), cp=51000 + a, s=FS, sp=445, src=PC[a % 2]) for a in range(6)]
x("f12_snap_dead", 68, count=[6], pcs=2)
@h("128바이트 저장, 웹 서버가 503 을 12번", [P], H5(A3), "상태 줄은 앞의 128바이트 안에 있다.")
def f12_snap_503(c): bg(c, 100, 90); http(c, A3, 30, lambda a: "503 Service Unavailable" if a % 5 < 2 else "200 OK", 5, 3, cp=52000, src=PC[1])
x("f12_snap_503", 128, count=[12])
@h("68바이트 저장, 답이 6초씩 걸리는 서버", [P, I], SLOW(S), "내용은 14바이트만 보여 일부러 기다린 것인지 알기 어렵다. 판단 불가도 받는다.")
def f12_snap_slow(c):
    bg(c, 130, 110)
    for a in range(9): y = K(c, ISN(200 + a), cp=52000 + a, src=PC[2]); t = y.open(5 + a * 13); y.close(y.req(t + .001, http_req("/order"), http_resp(3000), 6) + .05)
x("f12_snap_slow", 68)
@h("96바이트 저장, 내려받기 8번이 손실 6%", [P], NETX(), "순번은 머리에 있어 재전송을 셀 수 있다.")
def f12_snap_loss(c):
    bg(c, 100, 60)
    for a in range(8): pull(c, 4 + a * 11, ISN(200 + a), 400, pick(400, 24, a), cp=52000 + a, src=PC[3])
x("f12_snap_loss", 96, count=[8])
@h("68바이트 저장, DNS 서버가 답하지 않음", [P, I], DNSX(DNS), "질의의 머리 12바이트는 보이지만 이름은 잘렸다. 30번을 두 번씩 물었고 답이 하나도 없다. '문제를 찾지 못함'은 틀림.")
def f12_snap_dns(c):
    bg(c, 130, 90, dns=False)
    for a in range(30): look(c, a * 4 + .5, f"srv{a}.example.com", 4100 + a, src=PC[a % 5], lost=(0, 2), ans=False)
x("f12_snap_dns", 68)
@h("96바이트 저장, 협력사 이름 18번이 SERVFAIL", [P, I], SF(), "RCODE 는 머리에 있다. 이름은 짧아 거의 다 보인다.")
def f12_snap_servfail(c):
    bg(c, 120, 100)
    for a in range(18): look(c, a * 6 + .7, f"p{a}.example.net", 4600 + a, src=PC[a % 3], rc=2, wait=.5)
x("f12_snap_servfail", 96, count=[18], pcs=3)

# ── DNS 서버 장애 ──
@mixed("f12_dns_both", "DNS 서버 두 대가 모두 답하지 않음, PC 5대", [DNSX(DNS, pcs=5), DNSX(D2, pcs=5)], "첫째와 둘째를 번갈아 물어도 답이 없어 접속도 시작하지 못한다.")
def _(c):
    for a in range(40):
        q = dns_q(4100 + a, f"m{a}.example.com"); t = a * 3 + .4
        for d, s in ((0, DNS), (1, D2), (3, DNS), (4, D2)): c.udp(t + d, PC[a % 5], 34100 + a, s, 53, q)
    for a in range(20): ok(c, a * 6.3, ISN(100 + a), cp=41000 + a, src=PC[a % 5], s=SV[a % 6])
    ok(c, 135, ISN(990), cp=41990, s=O)
@h("DNS 서버가 가운데 45초만 답하지 않음, PC 5대", [P], DNSX(DNS), "서버를 다시 켠 모양이다. 앞뒤는 정상이다.")
def f12_dns_restart(c):
    bg(c, 180, 100, dns=False)
    for a in range(120):
        t = a * 1.5 + .2; down = 60 <= t < 105; look(c, t, f"r{a}.example.com", 4200 + a, src=PC[a % 5], lost=(0, 2) if down else (), ans=not down)
x("f12_dns_restart", seen_after=60, pcs=5)
@h("PC 두 대만 DNS 서버가 REFUSED, 다른 세 대는 정상", [P], SF(), "허용 목록에서 빠진 PC 의 모양이다.")
def f12_dns_acl(c):
    bg(c, 120, 100, dns=False)
    for a in range(60): p = a % 5; look(c, a * 2 + .3, f"q{a}.example.com", 4400 + a, src=PC[p], rc=5 if p in (1, 3) else 0)
x("f12_dns_acl", count=[24], pcs=2)
@h("DNS 서버의 서비스가 꺼져 포트에 닿지 않는다고 알림", [P], {**ex(["dns", "tcp", None, "response"], ["server"], ["unknown", "network"], dst=DNS, port=53)}, "질의마다 서버가 ICMP 포트 닿지 않음을 돌려보낸다.")
def f12_dns_icmp(c):
    bg(c, 90, 80, dns=False)
    for a in range(20):
        t, p = a * 4 + .5, PC[a % 4]; look(c, t, f"u{a}.example.com", 4500 + a, src=p, ans=False); c.pkts.sort(key=lambda z: z[0])
        orig = next(b for z, b in c.pkts if abs(z - t) < 1e-9 and b[23] == 17)[14:]; c.icmp(t + .004, DNS, p, 3, 3, b"\0\0\0\0" + orig[:120], ttl=60)
@h("DNS 답이 점점 늦어지다 끊김", [P], DNSX(DNS), "20번은 8ms, 15번은 4초, 마지막 15번은 답이 없다.")
def f12_dns_dying(c):
    bg(c, 200, 110, dns=False)
    for a in range(50): look(c, a * 3.8 + .3, f"d{a}.example.com", 4700 + a, src=PC[a % 5], wait=.008 if a < 20 else 4, ans=a < 35, lost=() if a < 35 else (0, 2))
@h("DNS 서버 두 대에 동시에 묻고 둘 다 답함", [N], None, "빠른 쪽의 답을 쓰는 흔한 방식이다.")
def n12_dns_parallel(c):
    bg(c, 100, 90, dns=False)
    for a in range(50):
        for s, w in ((DNS, .006), (D2, .02)): look(c, a * 2 + .2, f"b{a}.example.com", 4800 + a, src=PC[a % 5], srv=s, wait=w)
@h("DNS 300번 중 2번만 다시 물어 답을 받음", [N], None, "0.7% 다. 아침에 몰린 조회에서 흔하다.")
def n12_dns_burst(c):
    bg(c, 60, 60, dns=False)
    for a in range(300): look(c, a * .2, f"z{a}.example.com", 5000 + a, src=PC[a % 5], lost=(0, 1) if a in (70, 210) else ())

# ── 재전송이 많은 접속 ──
@h("접속 60번 중 24번이 SYN 을 두세 번 보내야 연결", [P], SYNX(S, 443), "12번은 1초, 12번은 3초 늦었다.")
def f12_syn_heavy(c):
    bg(c, 130, 80)
    for a in range(60): ok(c, a * 2 + .3, ISN(300 + a), late={0: (0, 1), 2: (0, 1, 3)}.get(a % 5, ()), cp=52000 + a, sp=443, src=PC[a % 5])
x("f12_syn_heavy", count=[24], pcs=2)  # 처음에는 5 로 잘못 적었다. SYN 을 다시 보낸 PC 는 .41 과 .43 뿐이다
@h("리눅스가 63초 동안 SYN 을 일곱 번 보내고 포기", [P], NOA(DB, 5432), "두 번 되풀이했다. 다른 서버는 정상이다.")
def f12_syn_seven(c): bg(c, 150, 130); [dead(c, 3 + a * 70, ISN(100 + a), (0, 1, 3, 7, 15, 31, 63), cp=51000 + a, s=DB, sp=5432, src=PC[0]) for a in range(2)]
x("f12_syn_seven", count=[2], pcs=1)
CUT = E(["response", "teardown", None], "unknown", ["network", "server"], DB, 1433)
CUT["side"] = ["unknown", "network"]
@h("열린 DB 연결이 도중에 끊겨 요청을 여섯 번 다시 보냄", [P], CUT, "앞의 요청 10번은 됐다. 11번째부터 ACK 도 없다. 새 접속은 된다.")
def f12_cut(c):
    bg(c, 120, 100)
    for p in range(3):
        y = K(c, ISN(200 + p), cp=52000 + p, s=DB, sp=1433, src=PC[p]); t = y.open(2 + p)
        for _ in range(10): t = y.req(t + 2, b"\x01\x01\0\x40" + b"q" * 60, b"\x04\x01\0\x80" + b"r" * 124, .004)
        t += 2; q = b"\x01\x01\0\x40" + b"q" * 60; n0 = y.cn
        for d in (0, .3, .9, 2.1, 4.5, 9.3, 18.9): y.cs(t + d, q, seq=n0)
        ok(c, t + 25, ISN(260 + p), cp=52100 + p, s=DB, sp=1433, src=PC[p])
x("f12_cut", count=[3], pcs=3)
@h("올리기 6번이 손실 8%", [P], NETX(), "보낸 조각이 사라져 다시 보낸다. 캡처는 PC 쪽이다.")
def f12_upload(c):
    bg(c, 100, 60)
    for a in range(6):
        y = K(c, ISN(300 + a), rtt=.03, cp=52000 + a, src=PC[4]); u = y.open(4 + a * 15) + .001; n = 300; bad = pick(n, 24, a)
        y.cs(u, http_req("/up", method="PUT").replace(b"\r\n\r\n", b"\r\nContent-Length: %d\r\n\r\n" % (n * MSS))); y.sc(u + .03); u += .031
        for i in range(0, n, 20):
            b0 = y.cn; miss = [j for j in range(20) if i + j in bad]; first = miss[0] if miss else 20
            for j in range(20): y.cs(u + j * 5e-5, b"u" * MSS, seq=b0 + j * MSS)
            for j in range(20): y.sc(u + .03 + j * 5e-5, ack=b0 + min(first, j + 1) * MSS) if j not in miss else None
            for m, j in enumerate(miss): y.cs(u + .035 + m * .031, b"u" * MSS, seq=b0 + j * MSS); nx = miss[m + 1] if m + 1 < len(miss) else 20; y.sc(u + .065 + m * .031, ack=b0 + nx * MSS)
            y.cn = b0 + 20 * MSS; u += .036 + len(miss) * .031
        y.sc(u + .005, http_resp(20)); y.close(y.cs(u + .0051) + .05)
x("f12_upload", count=[6], pcs=1)
@h("서버의 SYN-ACK 를 PC 가 받지 못해 서버가 다섯 번 다시 보냄", [P], E(["tcp"], "unknown", ["network", "client", "server"], S, 8443), "서버 앞에서 떴다. SYN 도 다시 오고 SYN-ACK 도 나가지만 마지막 ACK 가 없다. 돌아가는 길이 막힌 모양이다.")
def f12_synack(c):
    bg(c, 120, 100)
    for a in range(6):
        y = K(c, ISN(100 + a), cp=51000 + a, sp=8443, src=PC[a % 3]); t = 5 + a * 17; s0 = y.sn
        for d in (0, 1, 3, 7): y.cs(t + d, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=y.cn)
        for d in (.0002, 1.0002, 3.0002, 7.0002, 15): y.sc(t + d, flags=SYN | ACK, win=65160, opts=SYNOPT, seq=s0, ack=y.cn + 1)
x("f12_synack", count=[6], pcs=3)
@h("쉬는 연결의 살아있음 확인이 40번씩", [N], None, "45초마다 1바이트 앞의 순번으로 묻고 바로 ACK 가 온다. 재전송이 아니다.")
def n12_keepalive(c):
    bg(c, 1800, 120)
    for p in range(4):
        y = K(c, ISN(200 + p), cp=52000 + p, sp=22, src=PC[p]); t = y.req(y.open(3 + p) + .1, b"k" * 36, b"r" * 52)
        for _ in range(38): t += 45; y.cs(t, seq=y.cn - 1); y.sc(t + .01)
        y.close(y.req(t + 5, b"k" * 36, b"r" * 52) + .1)
@h("미러링으로 모든 패킷이 두 번씩 보임", [N, I], None, "똑같은 패킷이 40마이크로초 뒤에 또 있다. 재전송이 아니라 중복 캡처다.")
def n12_mirror(c): bg(c, 90, 110); c.pkts += [(t + 4e-5, b) for t, b in list(c.pkts)]
@h("접속 200번 중 3번은 SYN 재전송, 2번은 요청 재전송", [N, I], None, "2.5% 가 섞였지만 종류가 다르고 한 번씩이다. 1초와 0.3초 늦었을 뿐이다.")
def n12_retx_few(c):
    for a in range(200):
        if a in (40, 150): y = K(c, ISN(a), cp=50000 + a); y.close(slow(y, y.open(a * 1.5) + .001, "/a", .33) + .05)
        else: ok(c, a * 1.5, ISN(a), late=(0, 1) if a in (20, 90, 170) else (), cp=50000 + a, n=R.randrange(300, 9000))

# ── 섞인 업무망 ──
@mixed("f12_mix_dns_db", "96바이트 저장: DNS 서버 무응답, DB 거절", [DNSX(D2, pcs=4), REF(DB, 3306, n=[8], pcs=2)], "둘째 DNS 서버에만 묻는 PC 4대가 답을 받지 못한다. 첫째 서버는 정상이다.", snap=96)
def _(c):
    bg(c, 150, 150)
    for a in range(24): look(c, a * 6 + .6, f"n{a}.example.com", 4900 + a, src=PC[a % 4], srv=D2, lost=(0, 2), ans=False)
    for a in range(8): refused(c, 9 + a * 16, ISN(100 + a), cp=51000 + a, s=DB, sp=3306, src=PC[a % 2])
@mixed("f12_mix_retx", "접속마다 SYN 유실, 다른 서버는 503", [SYNX(FS, 445, n=[14]), H5(A1, n=[9])], "파일 서버로 가는 접속 35번 중 14번이 1초씩 늦다. 웹 서버는 따로 503 을 준다.")
def _(c):
    bg(c, 150, 140)
    for a in range(35): ok(c, a * 4 + .5, ISN(300 + a), late=(0, 1) if a % 5 < 2 else (), cp=52000 + a, s=FS, sp=445, src=PC[a % 5], n=R.randrange(500, 40000))
    http(c, A1, 27, lambda a: "503 Service Unavailable" if a % 3 == 0 else "200 OK", 3, 5, cp=53000, src=PC[2])
@h("96바이트 저장, 잡음만 있는 사무실", [N, I], None, "SYN 재전송 1번, DNS 재시도 1번, 404, 답 없는 UDP 가 섞였다.")
def n12_mix(c):
    bg(c, 200, 220); n11_noise(c); ok(c, 50, ISN(300), late=(0, 1), cp=53000, s=SV[4], src=PC[1]); look(c, 90, "once.example.com", 7000, src=PC[2], lost=(0, 2))
    http(c, A1, 20, lambda a: "404 Not Found" if a % 2 else "200 OK", 3, 4, cp=52000, src=PC[3])
x("n12_mix", 96)


def _seeded(name, fn):
    """무작위 값이 부르는 순서와 상관없이 늘 같게 한다."""
    def run(cap):
        for r in (R, holdout11.R, holdout10.R, holdout9.R):
            r.seed(name)
        fn(cap)
    return run


for _i in list(H):
    H[_i] = _seeded(_i, H[_i])
