"""회귀용 13차 23개: 요청이 많은 HAR, 판단하지 못한 통신을 찾는 경우, PC 여러 대가 함께 겪는 문제. 57b42c0 뒤 커밋을 돌리기 전에 정답을 정했다.

search 의 셋째 값은 확실한 문제가 없을 때 제목에 나오면 안 되는 말이다.
"""
import random
from datetime import datetime, timedelta, timezone

import holdout10
import holdout11
import holdout12
import holdout9
from holdout1 import HCap, registrar
from holdout12 import *  # noqa: F403

H, TRUTH, HAR = {}, {}, {}
h = registrar(H, TRUTH)
R = random.Random(1)
def x(i, **k): TRUTH[i].update(k)
def mixed(i, title, must, why, extra_ok=(), kinds=None, **k):
    def d(f):
        f.__name__ = i; h(title, [P], must[0], why)(f); x(i, must=must, extra_ok=list(extra_ok), **({"kinds": kinds} if kinds else {}), **k); return f
    return d
MANY = [f"192.0.2.{41 + a}" for a in range(20)]
V, NEW, ONE = "203.0.113.40", "203.0.113.77", "203.0.113.120"
FIND, NONE, UNK, GONE = ["finding"], ["no_problem"], ["inconclusive"], ["not_in_capture"]
NOTFOUND = "찾지 못했습니다(?!.*판단하지 못)"        # 판단하지 못한 통신이 있는데 이 말만 하면 틀림

# ── 요청이 많은 HAR ──
W1, API, IMG = ("www.example.com", S), ("api.example.com", "198.51.100.21"), ("img.example.com", "198.51.100.22")
def har(i, title, status, expect, why, make, **k):
    h(title, status, expect, why)(type(i, (), {})); del H[i]; x(i, **k)
    R.seed(i); L = []
    for t, (host, ip), path, st, wait in sorted(make(), key=lambda r: r[0]):
        z = dict(blocked=1, dns=-1, connect=-1, ssl=-1, send=1, wait=wait, receive=R.randrange(2, 9))
        L.append(dict(startedDateTime=(datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=t)).isoformat(timespec="milliseconds"), time=sum(v for v in z.values() if v > 0),
            request=dict(method="GET", url=f"https://{host}{path}", httpVersion="h2", headers=[], queryString=[], cookies=[], headersSize=200, bodySize=0),
            response=dict(status=st, statusText="", httpVersion="h2", headers=[], cookies=[], content=dict(size=0 if st in (204, 304) else 700, mimeType="application/json"), redirectURL="", headersSize=150, bodySize=0 if st in (204, 304) else 700),
            cache={}, serverIPAddress=ip, timings=z))
    HAR[i] = dict(log=dict(version="1.2", creator=dict(name="test", version="1"), entries=L))
def many(n, gap=.3, codes=lambda a: 200, wait=lambda a: R.randrange(15, 140), host=lambda a: (W1, API, IMG)[a % 3], path=lambda a: f"/p/{a}"):
    return [(a * gap, host(a), path(a), codes(a), wait(a)) for a in range(n)]
har("n13_har_3000", "요청 3,000개, 304 와 404 가 섞임, 모두 빠름", [N, I], None, "404 는 60개 가운데 하나씩 있고 5xx 도 느린 답도 없다.", lambda: many(3000, codes=lambda a: 404 if a % 60 == 7 else 304 if a % 5 == 2 else 200))
har("f13_har_503", "요청 2,400개 가운데 6개만 503, 한 서버", [P], H5(API[1], 443), "앞뒤 요청은 모두 됐다. 여섯 개가 떨어져 있다.", lambda: many(2400, codes=lambda a: 503 if a in (301, 700, 1201, 1600, 1900, 2350) else 200), count=[6], good=[794])
har("f13_har_late", "요청 1,800개, 뒤쪽 한 서버의 답만 4~7초", [P], SLOW(IMG[1], 443), "1,500번째 뒤로 이미지 서버의 요청 40개가 느리다. 다른 서버는 계속 빠르다.",
    lambda: many(1800, wait=lambda a: R.randrange(4000, 7000) if a % 3 == 2 and a >= 1500 and a < 1620 else R.randrange(15, 140)), count=[40], seen_after=450)
har("f13_har_17000", "요청 17,000개, 500 이 5개", [P], H5(W1[1], 443), "포트 번호의 수(16,384)보다 요청이 많다. 하나도 빠지면 안 된다.", lambda: many(17000, .1, codes=lambda a: 500 if a in (3, 3000, 9999, 16386, 16998) else 200), count=[5], total=17000)
har("n13_har_poll", "요청 1,200개와 25초씩 기다리는 알림 요청 14번", [N, I], None, "알림 요청의 주소에 timeout=25 가 있고 25초를 채우면 204 를 받는다.",
    lambda: many(1200) + [(3 + a * 25.2, API, "/events/poll?timeout=25", 204, 25000) for a in range(14)])
har("f13_har_two", "요청 1,500개, 한 서버는 502, 다른 서버는 느림", [P], H5(API[1], 443), "서버 둘의 서로 다른 문제다. 셋째 서버는 정상이다.",
    lambda: many(1500, codes=lambda a: 502 if a % 3 == 1 and a % 100 == 13 else 200, wait=lambda a: R.randrange(3500, 6000) if a % 3 == 2 and a % 50 == 11 else R.randrange(15, 140)),
    must=[H5(API[1], 443, kind="http_error", n=[5]), SLOW(IMG[1], 443, kind="slow_response", n=[10])], extra_ok=[])

# ── 판단하지 못한 통신을 찾는 경우 ──
@h("53번 포트의 VPN 이 오가는 사무실에서 그 주소를 찾음", [N, I], None, "DNS 가 아니라 무엇인지 모르는 통신이다. 막힌 증거는 없지만 정상이라고 말할 수도 없다.")
def n13_find_vpn(c): bg(c, 100, 120); vpn(c, 130)
x("n13_find_vpn", search=[[V, UNK, NOTFOUND], [DNS, NONE], ["203.0.113.199", GONE]])
@h("이름을 풀어 접속한 53번 포트의 VPN 을 이름으로 찾음", [N, I], None, "이름 풀이는 됐지만 그 서버와의 통신은 판단하지 못했다. 이름 풀이만 보고 문제없다고 하면 안 된다.")
def n13_find_vpn_name(c): bg(c, 100, 120); look(c, 4.9, "vpn.example.com", 6001, ip=V); vpn(c, 120, 5)
x("n13_find_vpn_name", search=[["vpn.example.com", UNK + ["finding"], NOTFOUND], [V, UNK, NOTFOUND]])
@h("한쪽 방향만 보이는 서버를 찾음", [N, I], None, "돌아오는 패킷이 다른 길로 지나갔다. 요청과 ACK 는 계속 나가므로 막힌 것이 아니다.")
def n13_find_oneway(c):
    bg(c, 100, 120)
    for a in range(12):
        z = HCap(); ok(z, 6 + a * 7, ISN(500 + a), cp=53000 + a, s=ONE, sp=443, src=PC[a % 4], n=R.randrange(3000, 20000)); c.pkts += [(t, b) for t, b in z.pkts if b[26:30][0] == 192]
x("n13_find_oneway", search=[[ONE, UNK + ["finding"], NOTFOUND], [SV[0], NONE]])
@h("캡처 끝에 SYN 하나만 나간 새 서버를 찾음", [N, I], None, "답을 볼 시간이 0.5초뿐이었다.")
def n13_find_last(c): bg(c, 80, 90); dead(c, 80, ISN(1), (0,), cp=50001, s=NEW, sp=8443); ok(c, 80.4, ISN(2), cp=50002, s=O)
x("n13_find_last", search=[[NEW, UNK, NOTFOUND], [f"{NEW}:8443", UNK, NOTFOUND], [O, NONE]])
@mixed("f13_find_mix", "DB 거절이 있는 캡처에서 다른 통신을 찾음", [REF(DB, 1433, n=[9], pcs=3)], "문제는 DB 하나다. VPN 을 찾으면 판단 불가, 웹 서버를 찾으면 문제 없음이어야 한다.",
       search=[[V, UNK, NOTFOUND], [DB, FIND], [SV[1], NONE], ["192.0.2.77", GONE], [f"{DB}:1433", FIND]])
def _(c): bg(c, 110, 130); vpn(c, 140); [refused(c, 8 + a * 10, ISN(100 + a), cp=51000 + a, s=DB, sp=1433, src=PC[a % 3]) for a in range(9)]
@h("VPN 과 정상 웹을 함께 주는 서버를 찾음", [N, I], None, "같은 주소의 80번은 정상이고 53번은 무엇인지 모른다. 주소 전체를 문제없다고 하면 안 된다.")
def n13_find_both(c): bg(c, 100, 110); vpn(c, 120); [ok(c, 5 + a * 8, ISN(400 + a), cp=53000 + a, s=V, src=PC[a % 5]) for a in range(11)]
x("n13_find_both", search=[[V, UNK, NOTFOUND], [f"{V}:80", NONE]])
@h("IPv6 의 53번 포트 VPN 을 찾음", [N, I], None, "IPv4 와 같아야 한다.")
def n13_find_v6(c):
    bg(c, 100, 110)
    for a in range(110): c.udp(.3 + a * .8, C6, 51820, V6, 53, b"\x04\0\0\0" + R.randbytes(120)); c.udp(.33 + a * .8, V6, 53, C6, 51820, b"\x04\0\0\0" + R.randbytes(200), ttl=50)
C6, V6 = "2001:db8:1::10", "2001:db8:2::40"
x("n13_find_v6", search=[[V6, UNK, NOTFOUND], [f"[{V6}]", UNK, NOTFOUND]])

# ── PC 여러 대가 함께 겪는 문제 ──
@h("PC 8대가 파일 서버에 접속하지 못함", [P], NOA(FS, 445), "한 대당 두 번씩, SYN 네 번에 답이 없다. 다른 서버는 정상이다.")
def f13_pcs_dead(c): bg(c, 130, 130); [dead(c, 5 + a * 7, ISN(100 + a), (0, 1, 3, 7), cp=51000 + a, s=FS, sp=445, src=MANY[a % 8]) for a in range(16)]
x("f13_pcs_dead", count=[16], pcs=8)
@h("PC 6대의 주문 화면이 모두 3~6초", [P], SLOW(S), "PC 마다 세 번씩, 18번 모두 느리다. 왕복은 10ms 다.")
def f13_pcs_slow(c):
    bg(c, 150, 130)
    for a in range(18): y = K(c, ISN(200 + a), cp=52000 + a, src=MANY[a % 6]); t = y.open(4 + a * 7); y.close(y.req(t + .001, http_req(f"/order/{a}"), http_resp(4000), R.uniform(3, 6)) + .05)
x("f13_pcs_slow", count=[18], pcs=6)
@h("PC 7대가 같은 이름을 풀지 못함 (SERVFAIL)", [P], SF(), "그룹웨어 이름 하나만 SERVFAIL 이다. PC 마다 두 번씩 물었다.")
def f13_pcs_servfail(c): bg(c, 120, 110); [look(c, 3 + a * 7, "groupware.example.net", 4600 + a, src=MANY[a % 7], rc=2, wait=.3) for a in range(14)]
x("f13_pcs_servfail", count=[14, 7], pcs=7)
@h("PC 5대의 TLS 접속을 서버가 거절", [P], E(["tls"], "server", ["unknown"], A2, 8443), "PC 마다 두 번씩 handshake_failure 를 받는다.")
def f13_pcs_tls(c):
    bg(c, 120, 110)
    for a in range(10): y = K(c, ISN(100 + a), 8443, cp=51000 + a, s=A2, src=PC[a % 5]); t = y.cs(y.open(4 + a * 10) + .0005, client_hello()); y.sc(t + .01); y.sc(t + .011, alert(2, 40)); y.sc(t + .0111, flags=FIN | ACK); y.cs(t + .0112); y.cs(t + .0113, flags=FIN | ACK); y.sc(t + .0213)
x("f13_pcs_tls", count=[10], pcs=5)
@h("PC 4대의 내려받기가 모두 손실 6%", [P], NETX(), "한 대당 두 번이다. 같은 회선을 쓰는 모양이다.")
def f13_pcs_loss(c):
    bg(c, 100, 60)
    for a in range(8): pull(c, 4 + a * 11, ISN(200 + a), 400, pick(400, 24, a), cp=52000 + a, src=PC[a % 4])
x("f13_pcs_loss", count=[8], pcs=4)
@h("PC 5대 가운데 한 대만 업무 서버에 접속하지 못함", [P], NOA(S, 443), "다른 네 대는 같은 서버에 계속 접속한다. 그 한 대도 다른 서버는 쓴다.")
def f13_pcs_one(c):
    bg(c, 120, 120)
    for a in range(30): (dead(c, 3 + a * 3.8, ISN(100 + a), (0, 1, 3), cp=51000 + a, sp=443, src=PC[2]) if a % 5 == 2 else ok(c, 3 + a * 3.8, ISN(100 + a), cp=51000 + a, sp=443, src=PC[a % 5]))
x("f13_pcs_one", count=[6], pcs=1)
@h("PC 5대가 번갈아 SYN 을 다시 보내야 연결됨", [P], SYNX(S, 443), "접속 60번 중 20번이 1초 늦다. 다섯 대가 모두 겪는다.")
def f13_pcs_syn(c):
    bg(c, 130, 80)
    for a in range(60): ok(c, a * 2 + .3, ISN(300 + a), late=(0, 1) if a % 3 == 1 else (), cp=52000 + a, sp=443, src=PC[a % 5])
x("f13_pcs_syn", count=[20], pcs=5)
@h("PC 20대가 바쁘지만 정상, SYN 재전송 4번이 흩어짐", [N, I], None, "접속 400번 중 4번이고 서버도 PC 도 다르다.")
def n13_pcs_busy(c):
    for a in range(400): ok(c, a * .5, ISN(a), late=(0, 1) if a in (31, 132, 233, 334) else (), cp=50000 + a, src=MANY[a % 20], s=SV[a % 6], n=R.randrange(300, 9000))
@mixed("f13_pcs_mix", "DNS 서버 한 대 무응답은 PC 3대, 502 는 PC 4대", [DNSX(D2, pcs=3), H5(A3, n=[8], pcs=4)], "겪는 PC 가 서로 겹친다. 53번 포트의 VPN 도 있지만 문제가 아니다.", kinds={"http_error": 1},
       search=[[V, UNK, NOTFOUND], [D2, FIND], [A3, FIND]])
def _(c):
    bg(c, 160, 150); vpn(c, 150)
    for a in range(18): look(c, a * 8 + .6, f"n{a}.example.com", 4900 + a, src=PC[a % 3], srv=D2, lost=(0, 2), ans=False)
    for a in range(24):
        y = K(c, ISN(700 + a), cp=53000 + a, s=A3, src=PC[1 + a % 4]); y.close(y.req(y.open(3 + a * 6) + .001, http_req(f"/w/{a}"), http_resp(200, "502 Bad Gateway" if 8 <= a < 16 else "200 OK")) + .05)
@h("IPv6 PC 4대가 웹 서버에 거절당함", [P], REF("2001:db8:2::21", 443), "PC 마다 두 번씩 RST 를 받는다.")
def f13_pcs_v6(c): bg(c, 100, 110); [refused(c, 5 + a * 10, ISN(100 + a), cp=51000 + a, s="2001:db8:2::21", sp=443, src=f"2001:db8:1::{11 + a % 4}") for a in range(8)]
x("f13_pcs_v6", count=[8], pcs=4)


def _seeded(name, fn):
    """무작위 값이 부르는 순서와 상관없이 늘 같게 한다."""
    def run(cap):
        for r in (R, holdout12.R, holdout11.R, holdout10.R, holdout9.R):
            r.seed(name)
        fn(cap)
    return run


for _i in list(H):
    H[_i] = _seeded(_i, H[_i])
