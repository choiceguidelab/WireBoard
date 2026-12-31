"""회귀용 11차 28개(점수 27개): 업무망에서 흔한 DNS, UDP, 요청에 적힌 대기 시간. 15dbcbc 뒤 커밋을 보기 전에 정답을 정했다.

a11_wait_body 는 점수에 넣지 않는다. 요청 본문에만 적힌 대기 시간은 읽지 않기로 했다.
SSDP 의 주소는 문서용 멀티캐스트 대역(233.252.0.0/24, RFC 6676)으로 바꿨다.
"""
import random
import struct

import holdout10
import holdout9
from holdout1 import registrar
from holdout10 import *  # noqa: F403

H, TRUTH = {}, {}
h = registrar(H, TRUTH)
R = random.Random(1)


def U16(*a): return struct.pack(f"!{len(a)}H", *a)


D2, D3 = "198.51.100.54", "198.51.100.55"
SW = ["198.51.100.131", "198.51.100.132", "198.51.100.133"]
NTP, RAD, GW = "198.51.100.23", "198.51.100.140", "203.0.113.200"
def x(i, **k): TRUTH[i].update(k)
def DNSX(dst, side="unknown", soft=("server", "network"), **k): return E(["dns"], side, soft, dst, 53, **k)
def mixed(i, title, must, why, extra_ok=(), kinds=None):
    def d(f):
        f.__name__ = i; h(title, [P], must[0], why)(f); x(i, must=must, extra_ok=list(extra_ok), **({"kinds": kinds} if kinds else {})); return f
    return d
def look(c, t, name, i, src=C, cp=None, srv=DNS, wait=.008, rc=0, ip=S, typ=1, lost=(), ans=True):
    """질의 하나. lost: 답 없이 지나간 앞의 질의 시각. 마지막 질의에 wait 뒤 답."""
    cp = cp or 30000 + i; q = dns_q(i & 65535, name, typ)
    for z in lost or (0,): c.udp(t + z, src, cp, srv, 53, q)
    last = max(lost) if lost else 0
    if ans: c.udp(t + last + wait, srv, 53, src, cp, dns_r(i & 65535, name, rc, None if rc else ip, typ), ttl=60)

# ── DNS ──
@h("리눅스 PC: A 와 AAAA 를 한 포트로 동시에 물음, IPv6 주소는 없음", [N], None, "AAAA 의 빈 답은 IPv6 주소가 없다는 정상 답이다.")
def n11_dns_dual(c):
    bg(c, 90, 60, dns=False)
    for a in range(45):
        t, nm, cp = a * 2 + .3, f"app{a}.example.com", 31000 + a
        c.udp(t, PC[a % 5], cp, DNS, 53, dns_q(2 * a + 1, nm)); c.udp(t + .0001, PC[a % 5], cp, DNS, 53, dns_q(2 * a + 2, nm, 28))
        c.udp(t + .006, DNS, 53, PC[a % 5], cp, dns_r(2 * a + 1, nm, 0, S), ttl=60); c.udp(t + .007, DNS, 53, PC[a % 5], cp, dns_r(2 * a + 2, nm, 0, None, 28), ttl=60)
@h("사설 주소의 역방향 조회가 계속 NXDOMAIN", [N, I], None, "로그 서버가 주소를 이름으로 바꾸려는 것이다. PTR 을 만들지 않은 망에서 흔하다.")
def n11_dns_ptr(c):
    bg(c, 90, 80)
    for a in range(40): look(c, a * 2 + .4, f"{a + 1}.2.0.192.in-addr.arpa", 4000 + a, src=PC[0], rc=3, typ=12)
@h("DNS 60번 중 1번만 첫째 서버가 놓치고 둘째 서버가 1초 뒤 답함", [N, I], None, "한 번 1초 늦었고 이름은 풀렸다.")
def n11_dns_other(c):
    bg(c, 120, 90)
    for a in range(60):
        if a != 31: look(c, a * 2 + .2, f"m{a}.example.com", 4000 + a, src=PC[1]); continue
        q = dns_q(4031, "m31.example.com"); c.udp(62.2, PC[1], 34031, DNS, 53, q); look(c, 63.2, "m31.example.com", 4031, src=PC[1], srv=D2)
@h("첫째 DNS 서버가 죽어 모든 조회가 둘째 서버로 넘어감", [P], DNSX(DNS), "30번 모두 첫째 서버(.53)는 답이 없고 2초 뒤 둘째(.54)가 바로 답한다. 접속마다 2초씩 늦다.")
def f11_dns_primary(c):
    bg(c, 150, 90, dns=False)
    for a in range(30):
        t, nm, src = a * 5 + .5, f"g{a}.example.com", PC[a % 5]; q = dns_q(4100 + a, nm)
        c.udp(t, src, 34100 + a, DNS, 53, q); look(c, t + 2, nm, 4100 + a, src=src, srv=D2)
        ok(c, t + 2.02, ISN(700 + a), cp=35100 + a, src=src, s=SV[a % 6])
@h("큰 답을 TCP 로 다시 물으면 거절당함", [P], E(["tcp", "dns"], "server", ["unknown"], DNS, 53), "UDP 답에 TC 비트가 있어 TCP 53 으로 다시 묻지만 RST 를 받는다. 방화벽이나 서버에서 TCP 53 을 막은 흔한 설정 실수다.")
def f11_dns_tcp(c):
    bg(c, 80, 60)
    for a in range(9):
        t, q = a * 8 + .6, dns_q(4200 + a, f"big{a}.example.com", 16); c.udp(t, C, 34200 + a, DNS, 53, q)
        c.udp(t + .008, DNS, 53, C, 34200 + a, U16(4200 + a, 0x8380, 1, 0, 0, 0) + q[12:], ttl=60); refused(c, t + .01, ISN(800 + a), sp=53, cp=35200 + a, s=DNS)
x("f11_dns_tcp", count=[9])
@h("DNS 질의 120번 중 18번이 사라져 5초 뒤 다시 물음", [P], DNSX(DNS), "15% 다. PC 여러 대가 가끔 5초씩 기다린다.")
def f11_dns_loss(c):
    bg(c, 240, 100, dns=False); bad = set(range(3, 120, 7)) | {60}
    for a in range(120): look(c, a * 2 + .1, f"h{a}.example.com", 4300 + a, src=PC[a % 5], lost=(0, 5) if a in bad else ())
@h("사내 이름은 빠른데 바깥 이름만 3.5~6초", [P], DNSX(DNS), "상위 DNS 로 넘기는 조회 16번이 늦다. 다시 물은 적은 없다.")
def f11_dns_forward(c):
    bg(c, 160, 100)
    for a in range(48): look(c, a * 3.2 + .2, f"in{a}.example.com" if a % 3 else f"w{a}.example.net", 4500 + a, src=PC[a % 5], wait=.005 if a % 3 else R.uniform(3.5, 6))
@h("한 영역의 이름만 SERVFAIL, 다른 이름은 정상", [P], SF(), "DNSSEC 나 위임이 깨졌을 때의 모양이다. 7개 이름을 두 번씩 물었다.")
def f11_dns_zone(c):
    bg(c, 100, 90)
    for a in range(14): look(c, a * 6 + .7, f"p{a % 7}.partner.example.net", 4600 + a, src=PC[a % 3], rc=2, wait=.9)

# ── UDP ──
def ntp(c, t, src, cp, k, srv=NTP, ans=True):
    c.udp(t, src, cp, srv, 123, b"\x23" + b"\0" * 39 + struct.pack("!II", k, cp))
    if ans: c.udp(t + .007, srv, 123, src, cp, b"\x24\x02" + b"\0" * 22 + struct.pack("!II", k, cp) + b"\0" * 14, ttl=60)
def ike():
    """IKE_SA_INIT 요청: SA, KE, Nonce"""
    tr = [(1, 12, b"\x80\x0e\x01\x00"), (2, 5, b""), (3, 12, b""), (4, 14, b"")]
    ts = b"".join(struct.pack("!BBHBBH", 0 if a == 3 else 3, 0, 8 + len(z), ty, 0, n) + z for a, (ty, n, z) in enumerate(tr))
    pr = struct.pack("!BBHBBBB", 0, 0, 8 + len(ts), 1, 1, 0, 4) + ts
    body = struct.pack("!BBH", 34, 0, 4 + len(pr)) + pr + struct.pack("!BBHHH", 40, 0, 264, 14, 0) + R.randbytes(256) + struct.pack("!BBH", 0, 0, 36) + R.randbytes(32)
    return R.randbytes(8) + b"\0" * 8 + b"\x21\x20\x22\x08" + b"\0" * 4 + struct.pack("!I", 28 + len(body)) + body
def radius(c, t, a, tries=1, ans=True, cp=36000):
    q = bytes([1, a % 256]) + U16(60) + bytes((a * 7 + k) % 256 for k in range(16)) + b"\x01\x06user" + b"\x20\x22" + b"wifi-controller-a".ljust(32, b"-")
    for r in range(tries): c.udp(t + r * 3, SW[0], cp, RAD, 1812, q)
    if ans: c.udp(t + .02, RAD, 1812, SW[0], cp, bytes([2, a % 256]) + U16(20) + bytes((a * 5 + k) % 256 for k in range(16)), ttl=60)
@h("PC 3대가 시각 서버에 계속 묻지만 답이 한 번도 없음", [P], UDPX(123, NTP), "64초마다 8번씩, 모두 24번이다.")
def f11_ntp_dead(c):
    bg(c, 520, 120)
    for p in range(3):
        for a in range(8): ntp(c, a * 64 + p * 5 + 1, PC[p], 123, a + 1, ans=False)
@h("지점 VPN 장비가 IKE 협상을 시작하지만 답 없음", [P], UDPX(500, GW), "같은 첫 메시지를 여섯 번 보내고, 30초 쉰 뒤 새로 시작해 또 여섯 번 보낸다.")
def f11_ike(c):
    bg(c, 180, 100)
    for r in range(3):
        m = ike()
        for d in (0, 1, 3, 7, 15, 27): c.udp(r * 58 + d + 2, "192.0.2.1", 500, GW, 500, m)
@h("RADIUS 100번 중 12번이 세 번씩 보내도 답 없음", [P], UDPX(1812, RAD), "12% 다. 흩어져 있어 어떤 직원은 무선 로그인이 안 된다.")
def f11_radius(c):
    for a in range(100): radius(c, a * 10 + 1, a, 3 if a % 8 == 5 else 1, a % 8 != 5)
    bg(c, 1000, 60)
x("f11_radius", count=[12, 13, 36, 39])
@h("RADIUS 120번 중 1번만 답 없음", [N], None, "0.8% 다. 바로 다음 요청은 됐다.")
def n11_radius(c):
    for a in range(120): radius(c, a * 8 + 1, a, 2 if a == 50 else 1, a != 50)
    bg(c, 960, 60)
@h("스위치 3대를 감시, 두 대에서 한 번씩만 답 없음", [N], None, "각각 80번 중 1번이다. 서버마다 따로 봐야 한다.")
def n11_snmp3(c):
    bg(c, 480, 90)
    for i, s in enumerate(SW): snmp(c, 80, [{25}, {60}, set()][i], True, k=2, s=s, src=PC[i])
@h("스위치 3대를 감시, 가운데 한 대만 도중부터 답 없음", [P], UDPX(161, SW[1]), "두 대는 끝까지 정상이다. 한 대가 45번째 조회부터 답하지 않는다.")
def f11_snmp3(c):
    bg(c, 480, 90)
    for i, s in enumerate(SW): snmp(c, 80, set(range(45, 80)) if i == 1 else set(), True, k=2, s=s, src=PC[i])
x("f11_snmp3", count=[35, 70], seen_after=270)
@h("원래 답이 없는 UDP 가 많은 사무실", [N, I], None, "syslog, SNMP 트랩, SSDP, DHCP, 이름 방송이다. 답이 없는 것이 정상이다.")
def n11_udp_noise(c):
    bg(c, 120, 120)
    for a in range(60): c.udp(a * 2 + .3, SW[a % 3], 40514, "198.51.100.150", 514, b"<134>Jan  1 00:00:00 sw link up")
    for a in range(6): c.udp(a * 18 + 1, SW[0], 40162, "198.51.100.150", 162, ber(a, False))
    for a in range(20): c.udp(a * 5 + .7, PC[a % 5], 50100 + a, "233.252.0.250", 1900, b'M-SEARCH * HTTP/1.1\r\nHOST: 233.252.0.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n', ttl=2)
    for a in range(5): c.udp(a * 20 + 2, PC[a], 137, "192.0.2.255", 137, U16(a + 1, 0x0110, 1, 0, 0, 0) + b"\x20" + b"FHFAEBEECACACACACACACACACACACAAA" + b"\0" + U16(32, 1))
    for a in range(4): c.udp(a * 25 + 3, PC[a], 68, "192.0.2.1", 67, b"\x01\x01\x06\0" + struct.pack("!I", a + 9) + b"\0" * 228 + b"\x63\x82\x53\x63\x35\x01\x03\xff"); c.udp(a * 25 + 3.01, "192.0.2.1", 67, PC[a], 68, b"\x02\x01\x06\0" + struct.pack("!I", a + 9) + b"\0" * 228 + b"\x63\x82\x53\x63\x35\x01\x05\xff")

# ── 요청에 적힌 대기 시간 ──
def pend(c, t, req, secs, cp=54000, s=S, src=C):
    """요청 하나를 보내고 secs 초 뒤 캡처가 끝난다. 그동안 다른 통신은 이어진다."""
    y = K(c, ISN(cp), cp=cp, s=s, src=src); u = y.open(t); y.cs(u + .01, req); y.sc(u + .02)
    for z in range(2, secs, 3): ok(c, t + z, ISN(5000 + cp + z), cp=56000 + z, s=O)
    ok(c, t + secs - .1, ISN(4999), cp=56900, s=O)
W8 = "적힌 시간이 아직 되지 않았다."
@h("timeoutMs=25000 요청을 15초 기다리는 중에 끝남", [N, I], None, W8)
def n11_wait_ms(c): bg(c, 40, 50); pend(c, 26, http_req("/api/notifications?user=7&timeoutMs=25000"), 15)
@h("timeout_ms=60000 요청을 22초 기다리는 중에 끝남", [N, I], None, W8)
def n11_wait_ms2(c): bg(c, 40, 50); pend(c, 19, http_req("/rooms/12/messages?since=88&timeout_ms=60000"), 22)
@h("timeoutSeconds=300 감시 요청을 30초 기다리는 중에 끝남", [N, I], None, W8 + " 관리 도구가 변경을 기다리는 방식이다.")
def n11_wait_watch(c): bg(c, 50, 60); pend(c, 21, http_req("/api/v1/pods?watch=true&timeoutSeconds=300"), 30)
@h("maxWait=30, 앞에서 두 번 끝나고 세 번째를 20초 기다리는 중", [N, I], None, "앞의 두 번은 30초를 채우고 204 를 받았다.")
def n11_wait_third(c):
    bg(c, 90, 90); y = K(c, ISN(1), cp=54001); t = y.open(9)
    for _ in range(2): t = y.req(t + .1, http_req("/inbox/changes?maxWait=30"), b"HTTP/1.1 204 No Content\r\n\r\n", 30)
    y.cs(t + .1, http_req("/inbox/changes?maxWait=30")); y.sc(t + .11); ok(c, t + 20, ISN(2), cp=56001, s=O)
@h("머리글 Prefer: wait=60 요청을 20초 기다리는 중에 끝남", [N, I], None, "기다릴 시간을 주소가 아니라 머리글에 적는 표준 방법이다(RFC 7240).")
def n11_wait_header(c): bg(c, 40, 50); pend(c, 21, http_req("/feed/updates").replace(b"\r\n\r\n", b"\r\nPrefer: wait=60\r\n\r\n"), 20)
@h("본문에 timeout 50 을 적은 POST 를 20초 기다리는 중에 끝남", [N, I], None, "본문까지 읽어야 하는지는 정한 적이 없어 점수에 넣지 않는다.", scored=False)
def a11_wait_body(c): bg(c, 40, 50); pend(c, 21, http_req("/bot/updates", method="POST", body=b'{"offset":7,"timeout":50}'), 20)
NOREP = E(["response", None], "server", ["unknown"])
@h("timeoutMs=5000 요청에 40초 동안 답 없음", [P, I], NOREP, "적힌 5초의 여덟 배가 지났다.")
def f11_wait_over(c): bg(c, 60, 70); pend(c, 21, http_req("/api/notifications?timeoutMs=5000"), 40)
@h("waitlist=300 주문 목록 요청에 25초 동안 답 없음", [P], NOREP, "waitlist 는 대기자 번호다. 기다릴 시간이 아니다.")
def f11_wait_word(c): bg(c, 45, 60); pend(c, 21, http_req("/orders?waitlist=300&page=2"), 25)
@h("보고서 화면이 6~9초, 주소에 timeoutMs 가 있음", [P, I], SLOW(S), "8번 모두 200KB 보고서를 준다. timeoutMs=120000 은 한도이지 기다리기로 한 시간이 아닐 수 있다.")
def f11_wait_report(c):
    bg(c, 130, 120)
    for a in range(8): y = K(c, ISN(300 + a), cp=54100 + a, src=PC[2]); t = y.open(5 + a * 14); y.close(y.req(t + .001, http_req(f"/report/sales?m={a}&timeoutMs=120000"), http_resp(200000), R.uniform(6, 9)) + .05)
x("f11_wait_report", count=[8])

# ── 섞인 업무망 ──
@mixed("f11_mix_branch", "지점: 첫째 DNS 서버 무응답, 스위치 SNMP 중단, 기다리는 요청", [DNSX(DNS), UDPX(161, SW[2])], "알림 요청은 timeoutMs=60000 이고 25초만 지났다. 문제가 아니다.")
def _(c):
    bg(c, 200, 160, dns=False); snmp(c, 40, set(range(22, 40)), True, k=2, step=5, s=SW[2], src=PC[0])
    for a in range(20):
        t, nm = a * 9 + .5, f"b{a}.example.com"; c.udp(t, PC[a % 5], 34700 + a, DNS, 53, dns_q(4700 + a, nm)); look(c, t + 2, nm, 4700 + a, src=PC[a % 5], srv=D2)
    pend(c, 180, http_req("/api/notifications?timeoutMs=60000"), 25)
@mixed("f11_mix_morning", "출근 시간: IKE 무응답, 협력사 이름 SERVFAIL, 결재 화면 504", [UDPX(500, GW), SF(kind="dns_servfail", n=[5, 10]), H5(SV[3], n=[8])], "서로 다른 장비의 세 문제다.", kinds={"dns_servfail": 1, "http_error": 1})
def _(c):
    bg(c, 180, 200); m = ike()
    for r in range(3):
        for d in (0, 1, 3, 7, 15): c.udp(r * 55 + d + 4, "192.0.2.1", 500, GW, 500, m)
    for a in range(10): look(c, a * 11 + 6, f"k{a % 5}.partner.example.net", 4800 + a, src=PC[a % 4], rc=2, wait=.4)
    http(c, SV[3], 26, lambda a: "504 Gateway Timeout" if a % 3 == 1 and a < 24 else "200 OK", 5, 6, cp=52000, src=PC[1])
@mixed("f11_mix_wifi", "무선: RADIUS 중단, 느린 DNS, 가끔의 SYN 재전송", [UDPX(1812, RAD), DNSX(D3)], "RADIUS 는 30번째부터 답이 없다. 셋째 DNS 서버는 4~5초 걸린다. SYN 재전송 두 번은 문제가 아니다.")
def _(c):
    bg(c, 300, 200)
    for a in range(50): radius(c, a * 6 + 1, a, 1, a < 30)
    for a in range(12): look(c, a * 22 + 3, f"n{a}.example.net", 4900 + a, src=PC[a % 5], srv=D3, wait=R.uniform(4, 5))
    for a in range(2): ok(c, 60 + a * 90, ISN(600 + a), late=(0, 1), cp=53500 + a, s=SV[2], src=PC[3])
@h("정상인 하루: 잡음은 많지만 장애는 없음", [N, I], None, "DNS 재시도 2번, SNMP 유실 1번, 역방향 NXDOMAIN, 답 없는 UDP, 기다리는 요청(timeoutMs)이 섞였다.")
def n11_mix_day(c):
    bg(c, 300, 320); n11_noise(c)
    snmp(c, 55, {20}, True, k=2, step=5, s=SW[0], src=PC[0]); [look(c, 40 + a * 120, f"r{a}.example.com", 5000 + a, src=PC[a], lost=(0, 1)) for a in range(2)]
    for a in range(12): look(c, a * 20 + .4, f"{a + 1}.2.0.192.in-addr.arpa", 5100 + a, src=PC[0], rc=3, typ=12)
    pend(c, 285, http_req("/api/notifications?timeoutMs=45000"), 17)
def n11_noise(c):
    for a in range(60): c.udp(a * 4 + .3, SW[a % 3], 40514, "198.51.100.150", 514, b"<134>Jan  1 00:00:00 sw link up")
    for a in range(20): c.udp(a * 12 + .7, PC[a % 5], 50100 + a, "233.252.0.250", 1900, b"M-SEARCH * HTTP/1.1\r\n\r\n", ttl=2)


def _seeded(name, fn):
    """무작위 값이 부르는 순서와 상관없이 늘 같게 한다."""
    def run(cap):
        for r in (R, holdout10.R, holdout9.R):
            r.seed(name)
        fn(cap)
    return run


for _i in list(H):
    H[_i] = _seeded(_i, H[_i])
