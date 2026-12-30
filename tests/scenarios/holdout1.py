"""확인용 1차 29개(점수에 넣는 것 27개, 애매해서 뺀 것 2개). 정답은 @h 의 인자에 있다.

개발 담당에게 보이지 않고 c75ff41 을 돌리기 전에 정답을 정했다. 결과와 기준: docs/qa/holdout.md
"""
import random
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_scenarios as b  # noqa: E402
from build_scenarios import *  # noqa: E402,F403

SACKOPT = SYNOPT + b"\x04\x02"
H, TRUTH = {}, {}
P, N, I = "problem", "no_problem_found", "inconclusive"

class HCap(b.Cap):
    """보낸 주소마다 IP ID 방식을 정한다: zero | random | (없으면 순차)"""
    def __init__(s): super().__init__(); s.mode = {}; s.r = random.Random(7)
    def ip(s, t, src, dst, proto, l4, ttl=64, ipid=None, df=True):
        if ipid is None and src in s.mode: ipid = 0 if s.mode[src] == "zero" else s.r.randrange(1, 65536)
        super().ip(t, src, dst, proto, l4, ttl, ipid, df)

def ex(stage, side, soft=(), conf="confirmed", dst=S, port=80):
    return dict(stage=stage, side=side, side_if_not_confirmed=list(soft), max_confidence=conf, dst=dst, dport=port)

def registrar(funcs, truths):
    """정답을 적어 두는 데코레이터를 만든다. status[0] 이 problem 이면 장애, 아니면 정상."""
    def h(title, status, expect, why, scored=True):
        def d(f):
            funcs[f.__name__] = f
            truths[f.__name__] = dict(group="장애" if status[0] == P else "정상", title=title, status=status,
                                      expect=expect, also=[], why=why, scored=scored)
            return f
        return d
    return h


h = registrar(H, TRUTH)


def sopen(k, t):
    k.cs(t, flags=SYN, ack=0, win=64240, opts=SACKOPT); k.sc(t + k.rtt, flags=SYN | ACK, win=65160, opts=SACKOPT)
    return k.cs(t + k.rtt + 0.00005)

def dl(k, t, n, burst=20, lost=(), order=None, gap=0.00005, sack=True):
    """서버→클라이언트 n조각. lost=사라져 왕복 한 번 뒤 다시 오는 조각, order(i,burst)=도착 순서."""
    for i in range(0, n, burst):
        m = min(burst, n - i); base = k.sn
        seqs = [j for j in (order(i, m) if order else range(m)) if i + j not in lost]
        miss = [j for j in range(m) if i + j in lost]
        if order: # IP ID 는 보낸 순서, 도착만 뒤바뀜
            ids = {j: 5000 + (i + j) % 60000 for j in range(m)}
        have = set()
        def arrive(j, tt, **kw):
            k.sc(tt, b"d" * MSS, seq=base + j * MSS, **kw); have.add(j)
            e = next(x for x in range(m + 1) if x not in have)
            up = sorted(x for x in have if x > e); o = b""
            if up and sack:
                lo = up[0]; hi = lo
                while hi + 1 in have: hi += 1
                o = b"\x01\x01\x05\x0a" + struct.pack("!II", (base + lo * MSS) & 0xFFFFFFFF, (base + (hi + 1) * MSS) & 0xFFFFFFFF)
            if up or j % 2 or e == m: k.cs(tt + 0.00001, ack=base + e * MSS, opts=o)
        for x, j in enumerate(seqs):
            kw = {"ipid": ids[j]} if order and k.s not in k.cap.mode else {}
            arrive(j, t + x * gap, **kw)
        t += m * gap + k.rtt
        if miss:
            for x, j in enumerate(miss): arrive(j, t + x * gap)
            t += len(miss) * gap + k.rtt
        k.sn = base + m * MSS
    return t

def get(cap, size=None, rtt=0.030, sp=80, path="/f", cp=50000, extra=""):
    k = Conn(cap, sp=sp, rtt=rtt, cp=cp); t = sopen(k, 0)
    k.cs(t + 0.0005, http_req(path)); k.sc(t + 0.0005 + rtt)
    hd = "HTTP/1.1 200 OK\r\n" + (f"Content-Length: {size}\r\n" if size else "") + extra + "\r\n"
    k.sc(t + 0.002 + rtt, hd.encode()); k.cs(t + 0.0021 + rtt)
    return k, t + 0.003 + rtt

def put(cap, rtt=0.030, cp=50000, ln=99999999):
    k = Conn(cap, sp=80, rtt=rtt, cp=cp); t = sopen(k, 0)
    k.cs(t + 0.0005, f"PUT /up HTTP/1.1\r\nHost: www.example.com\r\nContent-Length: {ln}\r\n\r\n".encode()); k.sc(t + 0.0005 + rtt)
    return k, t + 0.002 + rtt

def moved(depth, at=5):
    """at 번째 조각이 depth 자리 늦게 도착"""
    def f(i, m):
        o = list(range(m))
        if m > at + depth and (i // m) % 2 == 0: o.insert(at + depth, o.pop(at))
        return o
    return f

# ───────── 정상 ─────────
@h("순서 바뀜: 다섯 자리 늦게, IP ID 순차, 왕복 30ms", [N], None,
   "모든 조각이 한 번씩만 온다. 늦은 조각의 IP ID 가 원래 순서이고 0.25ms 만에 와서 왕복 30ms 의 재전송일 수 없다. 중복 ACK 는 5개까지 나온다.")
def n_reorder_deep(cap):
    k, t = get(cap, 2000 * MSS); k.close(dl(k, t, 2000, order=moved(5)) + .05)

@h("순서 바뀜: 다섯 자리 늦게, 서버 IP ID 가 모두 0, 왕복 30ms", [N], None,
   "IP ID 는 못 쓰지만 0.25ms 만에 채워진다. 재전송은 왕복 30ms 보다 빨리 올 수 없다.")
def n_reorder_deep_ipid0(cap):
    cap.mode[S] = "zero"; k, t = get(cap, 2000 * MSS); k.close(dl(k, t, 2000, order=moved(5)) + .05)

@h("순서 바뀜: 두 자리 늦게, IP ID 무작위, 왕복 1ms", [N], None,
   "중복 ACK 2개, 0.1ms 만에 채워진다. 빠른 재전송 조건(3개)에도, 왕복 1ms 에도 못 미친다.")
def n_reorder_lan_random(cap):
    cap.mode[S] = "random"; k, t = get(cap, 2000 * MSS, rtt=.001); k.close(dl(k, t, 2000, order=moved(2)) + .05)

@h("긴 정상 다운로드, 왕복 200ms", [N], None, "6000조각이 빠짐없이 온다. 왕복 200ms 는 대륙 사이 통신의 보통 값이다.")
def n_long_200ms(cap):
    k, t = get(cap, 6000 * MSS, rtt=.2); k.close(dl(k, t, 6000, burst=40) + .5)

@h("긴 정상 업로드, 왕복 1ms, 양쪽 IP ID 0", [N], None, "6000조각이 모두 한 번에 ACK 됐다.")
def n_long_1ms_ipid0(cap):
    cap.mode[S] = cap.mode[C] = "zero"; k, t = put(cap, .001, ln=6000 * MSS)
    t = k.up(t, 6000); k.sc(t + .005, http_resp(20)); k.close(t + .05)

@h("DB 연결 풀: 30분씩 쉬고 다시 질의", [N], None, "쉬는 동안 주고받을 것이 없었고, 다시 보낸 질의에 매번 바로 답이 왔다.")
def n_db_pool(cap):
    for a in range(4):
        k = Conn(cap, cp=50000 + a, sp=1433, rtt=.002); t = k.open(a * .1)
        for w in (3, 1810, 1755, 1902, 40):
            t = k.req(t + w + a, b"q" * 150, b"r" * 900, .004)
        k.close(t + 5)

@h("SSH: 두 시간 자리를 비웠다가 이어서 사용", [N], None, "keepalive 도 없이 쉬었지만 다음 입력에 바로 응답했다.")
def n_ssh_idle(cap):
    k = Conn(cap, sp=22, rtt=.015); t = k.open(0)
    k.sc(t + .02, b"SSH-2.0-OpenSSH_9.6\r\n"); k.cs(t + .021, b"SSH-2.0-OpenSSH_9.6\r\n"); k.sc(t + .036); t += .1
    for w in [.3] * 15 + [7200] + [.4] * 15:
        t = k.req(t + w, b"\x5a" * 36, b"\x5b" * 52, .001)
    k.close(t + 1)

@h("롱 폴링: 30초 기다렸다 204", [N, I], None, "요청에 timeout=30 이 있고 정확히 그때 204 가 온다. 서버가 느린 것이 아니라 기다리기로 한 것이다(RFC 6202).")
def n_long_poll(cap):
    k = Conn(cap, sp=80, rtt=.01); t = k.open(0)
    for _ in range(8):
        t = k.req(t + .05, http_req("/events/poll?timeout=30"), b"HTTP/1.1 204 No Content\r\n\r\n", 30.0)
    k.close(t + .05)

@h("이벤트 스트림(SSE): 가끔 한 줄씩", [N, I], None, "text/event-stream 이다. 소식이 있을 때만 보내므로 최대 90초 쉬는 것이 정상이다.")
def n_sse(cap):
    k, t = get(cap, path="/stream", extra="Content-Type: text/event-stream\r\n")
    for w in (4, 31, 12, 90, 55, 2, 75, 40, 8, 66):
        t += w; k.sc(t, b"data: {\"n\":1}\n\n"); k.cs(t + .0001)
    k.close(t + 3)

@h("영상 스트리밍: 4초마다 한 묶음", [N], None, "TLS 로 4초마다 200조각씩 받고 쉰다. 손실이 없다. 쉬는 시간은 재생 버퍼가 찬 것이다.")
def n_video(cap):
    k = Conn(cap, rtt=.012); t = tls13_open(k, k.open(0) + .0005)
    for _ in range(20):
        k.cs(t + 4, rec(23, b"\x77" * 200)); k.sc(t + 4 + k.rtt)
        t = dl(k, t + 4.002 + k.rtt, 200, burst=40, sack=False)
    k.close(t + 1)

@h("다운로드 도중 캡처를 끝냄", [N, I], None, "마지막 패킷까지 정상으로 오가고 있었다. 끊긴 것이 아니라 캡처가 끝났다.")
def n_cut_end(cap):
    k, t = get(cap, 9000 * MSS); dl(k, t, 1500)

@h("중간에 켜고 중간에 끈 캡처, 왕복 1ms", [N, I], None, "SYN 도 FIN 도 없다. 보이는 데이터와 ACK 는 모두 맞는다. 마지막 요청은 끝나기 0.3초 전에 나가 답을 기다릴 시간이 없었다.")
def n_cut_both(cap):
    k = Conn(cap, sp=80, rtt=.001); t = dl(k, 0, 900, sack=False)
    for _ in range(4): t = k.req(t + 1, http_req("/a"), http_resp(700))
    k.cs(t + 1, http_req("/b")); k.sc(t + 1.001); 
    n = Conn(cap, cp=50001, sp=80, rtt=.001); n.open(t + 1.299)

@h("20ms 씩 짧은 zero window", [N], None, "받는 쪽이 잠깐 차서 0 을 알리고 20ms 뒤 푼다. 전체로 0.3초이고 흐름 제어의 정상 동작이다.")
def n_brief_zero_window(cap):
    k, t = get(cap, 1500 * MSS)
    for _ in range(15):
        t = dl(k, t, 100, sack=False); k.cs(t - k.rtt + .001, win=0); k.cs(t - k.rtt + .021, win=502)
        t += .03
    k.close(t + .05)

# ───────── 장애 ─────────
NET = ["network", "unknown"]
@h("손실 5%, 왕복 1ms, IP ID 무작위, SACK", [P], ex([None, "response"], NET, conf="confirmed"),
   "3000조각 중 150조각이 비고 SACK 이 붙은 중복 ACK 10개 뒤, 왕복 한 번이 지나 온다.")
def f_loss_lan_sack(cap):
    cap.mode[S] = "random"; k, t = get(cap, 3000 * MSS, rtt=.001); k.close(dl(k, t, 3000, lost=set(range(9, 3000, 20))) + .05)

@h("손실 5%, 왕복 200ms, 서버 IP ID 0", [P], ex([None, "response"], NET), "2000조각 중 100조각이 비고 200ms 뒤에 온다.")
def f_loss_200ms_ipid0(cap):
    cap.mode[S] = "zero"; k, t = get(cap, 2000 * MSS, rtt=.2); k.close(dl(k, t, 2000, lost=set(range(9, 2000, 20))) + .5)

@h("몰려서 나는 손실 4.8%, 왕복 12ms, SACK", [P], ex([None, "response"], NET), "한 번에 12조각씩 12번, 모두 144조각이 사라진다. 앞 1000조각은 깨끗하다.")
def f_loss_burst(cap):
    k, t = get(cap, 3000 * MSS, rtt=.012)
    lost = {i + j for i in range(1000, 2960, 130) for j in range(12) if (i // 40) * 40 == ((i + j) // 40) * 40}
    k.close(dl(k, t, 3000, burst=40, lost=lost) + .05)

@h("중간부터 뜬 업로드가 손실로 여러 번 멈춤", [P], ex([None, "response"], NET),
   "재전송은 전체의 0.3% 뿐이지만 3초씩 네 번 멈춘다. SYN 은 캡처에 없다.")
def f_stalls_midstream(cap):
    k = Conn(cap, sp=80, rtt=.05); t = k.up(0, 3000, stall={599, 1199, 1999, 2799}); k.sc(t + .005, http_resp(20)); k.close(t + .1)

@h("업로드 도중 RST, 서버 IP ID 0", [P], ex(["response", "teardown"], ["unknown"], ["server"]),
   "알려 준 크기의 3분의 1만 보냈고 응답도 받지 못했는데 RST 가 왔다.")
def f_rst_mid_upload(cap):
    cap.mode[S] = "zero"; k, t = put(cap, ln=4000 * MSS); t = k.up(t, 1300); k.cs(t, b"u" * MSS); k.sc(t + .03, flags=RST | ACK, win=0)

@h("쓰던 SSH 가 갑자기 먹통", [P], ex(["response", "teardown", None], ["unknown"], ["network", "server"], port=22),
   "잘 쓰다가 입력 하나에 ACK 가 없고 일곱 번 다시 보내도 같다.")
def f_ssh_freeze(cap):
    k = Conn(cap, sp=22, rtt=.02); t = k.open(0) + .05
    k.sc(t, b"SSH-2.0-OpenSSH_9.6\r\n"); k.cs(t + .001, b"SSH-2.0-OpenSSH_9.6\r\n"); k.sc(t + .021); t += .1
    for _ in range(120): t = k.req(t + .3, b"\x5a" * 36, b"\x5b" * 52, .001)
    q = k.cn; k.cs(t + 1, b"\x5a" * 36)
    for d in (.3, .9, 2.1, 4.5, 9.3, 18.9, 38.1): k.cs(t + 1 + d, b"\x5a" * 36, seq=q)

@h("DB 연결 풀: 두 시간 쉰 뒤 보낸 질의가 RST 를 받음", [P], ex(["response", "teardown"], ["unknown"], ["server", "network"], port=1433),
   "쉬는 사이 상대나 중간 장비가 연결을 지웠다. 질의는 실패했고 새 연결은 바로 된다.")
def f_db_idle_rst(cap):
    k = Conn(cap, sp=1433, rtt=.004); t = k.open(0)
    for _ in range(3): t = k.req(t + 2, b"q" * 150, b"r" * 900, .004)
    t = k.cs(t + 7200, b"q" * 150); k.sc(t + .004, flags=RST, ack=0, win=0)
    n = Conn(cap, cp=50001, sp=1433, rtt=.004); u = n.open(t + .5); n.close(n.req(u + .01, b"q" * 150, b"r" * 900, .004) + 1)

@h("느린 서버, 왕복 200ms", [P], ex(["response", None], ["server"]), "요청은 200ms 만에 ACK 되는데 답은 6초 뒤에 온다. 네 번 모두 같다. 망도 먼 편이지만 기다림의 대부분은 서버다.")
def f_slow_server_far(cap):
    k = Conn(cap, sp=80, rtt=.2); t = k.open(0)
    for _ in range(4): t = k.req(t + 1, http_req("/report"), http_resp(1200), 6.0)
    k.close(t + .3)

@h("SYN 이 자주 사라져 접속이 1초씩 늦음", [P], ex(["tcp", None], NET, ["server"], port=443),
   "40번 접속 중 12번은 첫 SYN 에 답이 없고 1초 뒤 다시 보낸 SYN 에 바로 된다. 결국 모두 성공하지만 30% 가 1초 늦다.")
def f_syn_loss(cap):
    for a, at in enumerate(arrivals(40, 2)):
        k = Conn(cap, cp=50000 + a, rtt=.008)
        if a % 10 in (2, 5, 9): k.cs(at, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=k.cn); at += 1.0
        t = tls13_open(k, k.open(at) + .0005); t = k.req(t + .001, rec(23, b"\x77" * 300), rec(23, b"\x66" * 1200) * 3); k.close(t + .05)

@h("서버가 데이터를 못 받음 (zero window)", [P], ex(["response", None], ["server"]), "업로드 중 서버가 window 0 을 알리고 8초씩 두 번 멈춘다.")
def f_zero_window_server(cap):
    k, t = put(cap, .01, ln=900 * MSS)
    for r in range(3):
        t = k.up(t, 300)
        if r < 2:
            k.sc(t + .0005, win=0)
            for d in (.3, .9, 2.1, 4.5): k.cs(t + d, seq=k.cn - 1); k.sc(t + d + .01, win=0)
            k.sc(t + 8, win=502); t += 8.01
    k.sc(t + .005, http_resp(20)); k.close(t + .05)

@h("IPv6 에서 TLS 버전 거절", [P], ex(["tls"], ["server"], ["unknown"], dst="2001:db8:2::20", port=443), "서버가 fatal alert 70(protocol_version)을 보낸다.")
def f_tls_version_v6(cap):
    for a in range(3):
        k = Conn(cap, "2001:db8:1::10", 50000 + a, "2001:db8:2::20", 443, .02); t = k.open(a * 2) + .0005
        k.cs(t, client_hello(tls13=False)); k.sc(t + .02); k.sc(t + .021, alert(2, 70)); k.sc(t + .0211, flags=FIN | ACK)
        k.cs(t + .0212); k.cs(t + .0213, flags=FIN | ACK); k.sc(t + .0413)

@h("DNS 가 셋 중 하나꼴로 답이 없음", [P], ex(["dns"], ["unknown"], ["network", "server"], dst=DNS, port=53),
   "30번 중 10번은 첫 질의에 답이 없고 5초 뒤 다시 물어야 답이 온다. 그때마다 접속이 5초 늦다.")
def f_dns_flaky(cap):
    for a, at in enumerate(arrivals(30, 6)):
        if a % 3 == 1: cap.udp(at, C, 40100 + a, DNS, 53, dns_q(100 + a, f"h{a}.example.com")); at += 5
        lookup(cap, at, 100 + a, f"h{a}.example.com")

@h("요청은 받았는데 답을 하지 않음", [P], ex(["response"], ["server"], ["unknown"]), "서버가 요청을 1ms 만에 ACK 하고 keepalive 에도 답하지만 40초 동안 응답이 없어 클라이언트가 닫는다.")
def f_no_reply(cap):
    for a in range(3):
        k = Conn(cap, cp=50000 + a, sp=80, rtt=.001); t = k.open(a * 50) + .001
        k.cs(t, http_req("/api/order")); k.sc(t + .001)
        for d in (15, 30): k.cs(t + d, seq=k.cn - 1); k.sc(t + d + .001)
        k.cs(t + 40, flags=FIN | ACK); k.sc(t + 40.001)

@h("멈춘 채로 캡처가 끝난 업로드", [P], ex(["response", None], ["unknown"], ["network", "server"]), "같은 조각을 여섯 번 다시 보내도 ACK 가 없다. 20초 뒤 캡처가 끝난다. 끝까지 풀리지 않았다.")
def f_stall_cut(cap):
    k, t = put(cap, ln=5000 * MSS); t = k.up(t, 800); q = k.cn; k.cs(t, b"u" * MSS)
    for d in (.3, .9, 2.1, 4.5, 9.3, 18.9): k.cs(t + d, b"u" * MSS, seq=q)

# ───────── 애매함 (점수에서 뺌) ─────────
@h("쉬던 연결을 서버가 RST 로 정리", [N, I], None, "주고받던 것이 없을 때 끊겼고 새 연결은 된다. 유휴 정리로 흔하지만, 프로그램에 따라 오류가 날 수도 있어 정답을 정하기 어렵다.", scored=False)
def a_idle_server_rst(cap):
    k = Conn(cap, sp=1433, rtt=.004); t = k.open(0)
    for _ in range(3): t = k.req(t + 2, b"q" * 150, b"r" * 900, .004)
    k.sc(t + 1800, flags=RST | ACK, win=0)
    n = Conn(cap, cp=50001, sp=1433, rtt=.004); u = n.open(t + 1900); n.close(n.req(u + .01, b"q" * 150, b"r" * 900, .004) + 1)

@h("한 번만 느린 응답 (20번 중 1번, 4초)", [N, I], None, "하나는 분명히 느렸지만 그것만으로 장애라고 할 근거가 없다.", scored=False)
def a_one_slow(cap):
    k = Conn(cap, sp=80, rtt=.01); t = k.open(0)
    for r in range(20): t = k.req(t + .5, http_req(f"/p{r}"), http_resp(900), 4.0 if r == 11 else .02)
    k.close(t + .1)
