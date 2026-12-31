"""회귀용 8차 29개: 되풀이되는 무응답, SYN 유실, 손실이 섞인 횟수, 정상. 90428ef 를 돌리기 전에 정답을 정했다."""
import random

from build_scenarios import *  # noqa: F403
from holdout1 import I, N, P, dl, ex, registrar

H, TRUTH = {}, {}
h = registrar(H, TRUTH)
def x(i, **k): TRUTH[i].update(k)
ISN = lambda a: 1_000_000 + (a * 40_503_001) % 2_000_000_000
def K(c, isn, sp=80, rtt=.01, cp=50000, src=C, s=S): return Conn(c, c=src, cp=cp, s=s, sp=sp, rtt=rtt, isn=isn)
def syn(y, t): y.cs(t, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=y.cn)
def ok(c, t, isn, n=900, late=(), up=0, **k):
    """late: 답 없는 SYN 의 시각(접속 시작 기준). 그 뒤 마지막 SYN 에 접속된다. n=응답, up=보내는 바이트."""
    y = K(c, isn, **k)
    for d in late[:-1]: syn(y, t + d)
    u = y.open(t + (late[-1] if late else 0)) + .001
    if up:
        y.cs(u, http_req("/up", method="PUT").replace(b"\r\n\r\n", b"\r\nContent-Length: %d\r\n\r\n" % up)); y.sc(u + y.rtt)
        u += y.rtt + .001
        for i in range(0, up, MSS):
            y.cs(u, b"u" * min(MSS, up - i)); u += .0002
            if (i // MSS) % 20 == 19: y.sc(u + y.rtt); u += y.rtt + .0002
        y.sc(u + y.rtt); u += y.rtt; y.sc(u + .004, http_resp(20)); u = y.cs(u + .0041)
    else: u = y.req(u, http_req("/health"), http_resp(n))
    return y.close(u + .05)
def dead(c, t, isn, tries=(0, 1), **k):
    y = K(c, isn, **k)
    for d in tries: syn(y, t + d)
def refused(c, t, isn, tries=(0,), **k):
    y = K(c, isn, **k)
    for d in tries: syn(y, t + d)
    y.cn += 1; y.sc(t + tries[-1] + y.rtt, flags=RST | ACK, seq=0, win=0)
def tail(c, t):  # 다른 서버와의 정상 통신. 마지막 무응답이 캡처 끝에 걸리지 않게 한다.
    for a in range(3): ok(c, t + a * 5, ISN(900 + a), cp=61000 + a, s="198.51.100.90")
TCP = lambda side, soft=(), port=80, stage=("tcp",): ex(list(stage), [side], soft, port=port)
NOANS = lambda port=80: TCP("unknown", ["server", "network"], port)

# ── 짧은 간격으로 되풀이되는 무응답 접속 ──
@h("5초마다 접속 30번, 모두 답 없음 (3초에 포기)", [P], NOANS(), "접속마다 SYN 두 번에 답이 없고 새 포트로 다시 시도한다.")
def f8_again5(c):
    for a in range(30): dead(c, a * 5, ISN(a), cp=50000 + a)
    tail(c, 160)
x("f8_again5", affected=30, good=[])
@h("5초마다 점검 60번, 앞 40번 정상 뒤 20번 답 없음", [P], NOANS(), "200초부터 서버가 답하지 않는다. 앞이 정상이라도 지금은 장애다.")
def f8_late5(c):
    for a in range(60): (ok if a < 40 else dead)(c, a * 5, ISN(a), cp=50000 + a)
    tail(c, 310)
x("f8_late5", affected=20, good=[40], seen_after=200)
@h("고정 포트로 2초마다 점검 45번, 뒤 25번 답 없음 (SYN 한 번씩)", [P], NOANS(), "1초에 포기해 SYN 이 한 번씩만 나간다. 순번이 매번 다르므로 재전송이 아니라 새 접속 25번이다.")
def f8_fixed2(c):
    for a in range(45): ok(c, a * 2, ISN(a)) if a < 20 else dead(c, a * 2, ISN(a), (0,))
    tail(c, 100)
x("f8_fixed2", affected=25, good=[20], seen_after=40)
@h("1초마다 접속 40번, SYN 한 번씩, 모두 답 없음", [P], NOANS(8080), "재전송은 없지만 같은 서버에 보낸 접속 40번에 답이 하나도 없다.")
def f8_single1(c):
    for a in range(40): dead(c, a, ISN(a), (0,), cp=50000 + a, sp=8080)
    tail(c, 55)
x("f8_single1", affected=40, good=[])
@h("4초마다 점검 52번, 가운데 12번만 답 없음", [P], NOANS(), "80초부터 48초 동안 열두 번 연속 실패하고 다시 살아났다.")
def f8_hole(c):
    for a in range(52): (dead if 20 <= a < 32 else ok)(c, a * 4, ISN(a), cp=50000 + a)
x("f8_hole", affected=12, good=[40], seen_after=80)
@h("PC 6대가 DB 에 10초마다 접속, 도중부터 답 없음", [P], NOANS(5432), "각 PC 의 앞 다섯 번은 되고 뒤 일곱 번은 답이 없다.")
def f8_six(c):
    for p in range(6):
        for a in range(12): (ok if a < 5 else dead)(c, a * 10 + p * 1.3, ISN(p * 12 + a), cp=50000 + a, sp=5432, src=f"192.0.2.{30 + p}")
    tail(c, 130)
x("f8_six", affected=42, good=[30], seen_after=50)

# ── SYN 유실: 연결 수와 응답 크기 ──
def LX(port=80): return ex(["tcp", None], ["network", "unknown"], ["server"], port=port)
def many(c, n, lost, size, late=(0, 1), gap=.5, up=False, seed=1, t0=0):
    r = random.Random(seed); t = t0; first = None
    for a in range(n):
        k = size(r) if callable(size) else size; bad = a in lost
        if bad and first is None: first = t
        ok(c, t, ISN(a), late=late if bad else (), cp=33000 + a, rtt=.012, **({"up": k} if up else {"n": k})); t += r.expovariate(1 / gap)
    return first
def pick(n, k, seed): return set(random.Random(seed).sample(range(n), k))
def lossy(i, title, n, k, size, why, **kw):
    bad = pick(n, k, n + k)
    def f(c): many(c, n, bad, size, seed=n, **kw)
    f.__name__ = i; h(title, [P], LX(), why)(f); x(i, affected=k, good=[n - k, n])
W = "늦어진 접속은 모두 1초 뒤 다시 보낸 SYN 에 됐다. 나머지는 12ms 에 됐다."
lossy("f8_syn40", "접속 40번 중 10번 첫 SYN 유실, 응답 60KB", 40, 10, 60000, W)
lossy("f8_syn300", "접속 300번 중 75번 첫 SYN 유실, 응답 20KB", 300, 75, 20000, W)
lossy("f8_syn600", "접속 600번 중 120번 첫 SYN 유실, 응답 300바이트~150KB", 600, 120, lambda r: int(300 * 500 ** r.random()), W)
lossy("f8_syn100", "접속 100번 중 30번 첫 SYN 유실, 응답 300바이트", 100, 30, 300, W)
lossy("f8_syn_up", "올리기 200번 중 50번 첫 SYN 유실, 한 번에 40KB", 200, 50, 40000, W, up=True)
lossy("f8_syn3s", "접속 80번 중 20번 SYN 두 번 유실, 응답 30KB", 80, 20, 30000, "늦어진 접속은 세 번째 SYN(3초)에 됐다.", late=(0, 1, 3))
B15 = pick(60, 15, 7)
@h("접속 60번 중 15번 첫 SYN 유실, 같은 서버의 큰 내려받기 하나", [P], LX(), "내려받기 5천 조각은 손실이 없다. 접속이 늦은 것은 그대로 문제다.")
def f8_syn_big(c):
    y = K(c, ISN(700), rtt=.012, cp=32000); t = y.open(0); y.cs(t + .001, http_req("/iso")); y.sc(t + .013)
    y.close(dl(y, t + .015, 5000, burst=40, sack=False) + .05); many(c, 60, B15, 8000, t0=1, seed=60)
x("f8_syn_big", affected=15, good=[45, 46, 60, 61])

# ── 손실이 섞인 연결의 횟수 ──
def pull(c, t, isn, n, lost=(), **k):
    y = K(c, isn, rtt=.025, **k); u = y.open(t); y.cs(u + .001, http_req("/f")); y.sc(u + .026)
    y.sc(u + .028, f"HTTP/1.1 200 OK\r\nContent-Length: {n * MSS}\r\n\r\n".encode()); y.cs(u + .0281)
    return y.close(dl(y, u + .03, n, lost=lost) + .05)
NET = ex([None, "response"], ["network"])
@h("내려받기 20번 중 12번만 손실 6%", [P], NET, "12번은 400조각 중 24조각이 왕복 뒤에 다시 왔다. 8번은 깨끗하다. 전체로는 3.6% 다.")
def f8_loss12(c):
    for a in range(20): pull(c, a * 3, ISN(a), 400, pick(400, 24, a) if a % 5 < 3 else (), cp=50000 + a)
x("f8_loss12", affected=12, good=[8, 20])
@h("고정 포트로 내려받기 9번, 모두 손실 5%", [P], NET, "아홉 연결이 모두 같은 포트다. 연결마다 300조각 중 15조각이 다시 왔다.")
def f8_loss_fixed(c):
    for a in range(9): pull(c, a * 20, ISN(a), 300, pick(300, 15, 90 + a))
x("f8_loss_fixed", affected=9, good=[0, 9])
@h("거절 12번, 그중 5번은 첫 SYN 이 사라져 두 번째에 거절", [P], TCP("server", ["unknown"], 8443), "거절된 접속은 12번이다. SYN 재전송을 따로 세면 안 된다. 다른 10번은 됐다.")
def f8_ref_retx(c):
    for a in range(22):
        if a % 11 < 6: refused(c, a * 4, ISN(a), (0, 1) if a in (1, 3, 5, 12, 14) else (0,), cp=50000 + a, sp=8443)
        else: ok(c, a * 4, ISN(a), cp=50000 + a, sp=8443)
x("f8_ref_retx", affected=12, good=[10])
@h("답 없는 접속 10번과 성공 30번, 성공 중 1번은 첫 SYN 유실", [P], NOANS(), "실패한 것은 10번이다. 한 번 다시 보내 된 접속은 실패가 아니다.")
def f8_dead_mix(c):
    for a in range(40):
        if a % 4 == 2: dead(c, a * 6, ISN(a), (0, 1, 3), cp=50000 + a)
        else: ok(c, a * 6, ISN(a), late=(0, 1) if a == 13 else (), cp=50000 + a)
    tail(c, 250)
x("f8_dead_mix", affected=10, good=[29, 30])
@h("연결 20번 중 6번은 답이 5초, 요청도 한 번씩 다시 보냄", [P], ex(["response", None], ["server"]), "요청의 ACK 가 한 번 늦어 0.3초 뒤 다시 보냈고, 서버는 받은 지 5초 뒤에 답했다. 느린 것은 서버다.")
def f8_slow_retx(c):
    for a in range(20):
        if a % 10 < 7: ok(c, a * 7, ISN(a), cp=50000 + a); continue
        y = K(c, ISN(a), cp=50000 + a); t = y.open(a * 7) + .001; q = http_req("/order")
        y.cs(t, q); y.cs(t + .3, q, seq=y.cn - len(q)); y.sc(t + .31); y.sc(t + 5.01, http_resp(900)); y.close(y.cs(t + 5.0101) + .05)
x("f8_slow_retx", affected=6, good=[14, 20], seen_after=49)

# ── 정상 ──
@h("접속 120번 중 2번만 SYN 재전송, 응답 20KB", [N, I], None, "1.7% 다. 한 번씩 1초 늦었을 뿐이다.")
def n8_syn2(c): many(c, 120, {37, 90}, 20000)
@h("NAT 주소 하나에서 800번, 8번만 SYN 재전송, 응답 5~100KB", [N, I], None, "1% 다. 무선이나 인터넷에서 흔하다.")
def n8_syn800(c): many(c, 800, pick(800, 8, 3), lambda r: r.randrange(5000, 100000), gap=.3)
@h("접속 10번 중 1번만 SYN 재전송", [N, I], None, "수가 적어 10% 로 보이지만 한 번뿐이다.")
def n8_syn1of10(c): many(c, 10, {4}, 3000, gap=6)
@h("정상 접속 40번, 마지막 SYN 직후 캡처가 끝남", [N, I], None, "마지막 SYN 이 캡처의 마지막 패킷이다. 답을 볼 시간이 없었다.")
def n8_end1(c):
    for a in range(40): ok(c, a * 3, ISN(a), cp=50000 + a)
    dead(c, 120, ISN(40), (0,), cp=50040)
@h("브라우저가 연결 6개를 막 연 순간 캡처가 끝남", [N, I], None, "SYN 여섯 개가 마지막 4ms 안에 나갔다. 왕복은 10ms 다.")
def n8_end6(c):
    for a in range(15): ok(c, a * 4, ISN(a), cp=50000 + a)
    for a in range(6): dead(c, 60 + a * .0007, ISN(20 + a), (0,), cp=50100 + a)
@h("5초마다 점검, 마지막 접속만 재전송 직후 캡처가 끝남", [N, I], None, "50번은 바로 됐고, 마지막은 SYN 을 두 번 보낸 1초 만에 캡처가 끝났다. 정상 재전송인지 장애의 시작인지 알 수 없다.")
def n8_end_retx(c):
    for a in range(50): ok(c, a * 5, ISN(a), cp=50000 + a)
    dead(c, 250, ISN(50), (0, 1), cp=50050)
@h("2초마다 새 포트로 점검 200번, 모두 정상", [N], None, "자주 도는 점검일 뿐이다.")
def n8_probe2(c):
    for a in range(200): ok(c, a * 2, ISN(a), cp=50000 + a)
@h("고정 포트로 1초마다 점검 300번, RST 로 닫음", [N], None, "답을 다 받은 뒤 RST 로 닫는다. 포트를 바로 다시 쓴다.")
def n8_fixed1(c):
    for a in range(300): y = K(c, ISN(a)); t = y.req(y.open(a) + .001, http_req("/health"), http_resp(200)); y.cs(t + .001, flags=RST | ACK, win=0)
@h("부하 분산기의 반열림 점검 150번 (SYN, SYN-ACK, RST)", [N], None, "서버가 SYN-ACK 로 답하면 바로 RST 를 보내는 흔한 점검이다.")
def n8_halfopen(c):
    for a in range(150): y = K(c, ISN(a), cp=40000 + a); y.cs(a * 2, flags=SYN, ack=0, win=64240, opts=SYNOPT); y.sc(a * 2 + .01, flags=SYN | ACK, win=65160, opts=SYNOPT); y.cs(a * 2 + .0101, flags=RST, ack=0, win=0)
@h("접속만 하고 바로 닫는 점검 120번", [N], None, "데이터 없이 연결하고 FIN 으로 닫는다. TCP 포트 점검이다.")
def n8_connect(c):
    for a in range(120): y = K(c, ISN(a), cp=40000 + a, sp=5432); y.close(y.open(a * 2) + .0002)
@h("내려받기 15번, 조각 1000개에 하나꼴로 재전송", [N, I], None, "0.1% 다. 멈춤이 없다.")
def n8_loss01(c):
    for a in range(15): pull(c, a * 4, ISN(a), 1000, {137 + a * 50}, cp=50000 + a)
