"""회귀용 6차 19개: 같은 주소와 포트를 다시 쓴 연결. 8d786d8 을 돌리기 전에 정답을 정했다."""
from build_scenarios import *  # noqa: F403
from holdout1 import I, N, P, dl, ex, registrar

H, TRUTH = {}, {}
h = registrar(H, TRUTH)
CP = 50000
def K(c, isn, sp=80, rtt=.01, cp=CP): return Conn(c, cp=cp, sp=sp, rtt=rtt, isn=isn)
def ok(c, t, isn, sp=80, n=900, **k):
    x = K(c, isn, sp, **k); u = x.open(t); return x.close(x.req(u + .001, http_req("/a"), http_resp(n)) + .05)
def dead(c, t, isn, sp=80):
    x = K(c, isn, sp)
    for d in (0, 1, 3, 7, 15): x.cs(t + d, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=x.cn)
def refused(c, t, isn, sp=80):
    x = K(c, isn, sp); x.cs(t, flags=SYN, ack=0, win=64240, opts=SYNOPT); x.sc(t + .01, flags=RST | ACK, seq=0, win=0)
def after(i, t): TRUTH[i]["seen_after"] = t      # 결론의 first_seen 이 이 시각(초) 이후여야 함
TCPX = lambda side, soft=(), port=80: ex(["tcp"], [side], soft, port=port)
A1, A2 = 1_000_000, 90_000_000

@h("첫 연결 성공, 70초 뒤 같은 포트의 둘째 접속에 답 없음", [P], TCPX("unknown", ["server", "network"]), "둘째 SYN 다섯 번에 아무 답이 없다. 첫 연결의 성공과 섞으면 안 된다.")
def f6_dead(c): ok(c, 0, A1); dead(c, 70, A2)
after("f6_dead", 70)
@h("첫 연결 성공, 둘째는 거절", [P], TCPX("server", ["unknown"]), "둘째 SYN 에 RST 가 온다.")
def f6_refused(c): ok(c, 0, A1); refused(c, 65, A2)
after("f6_refused", 65)
@h("첫 연결 성공, 둘째는 요청에 답이 없음", [P], ex(["response"], ["server"], ["unknown"]), "둘째는 접속되고 요청도 ACK 됐지만 40초 동안 답이 없어 클라이언트가 닫는다.")
def f6_noreply(c):
    ok(c, 0, A1); x = K(c, A2); t = x.cs(x.open(80) + .001, http_req("/b")); x.sc(t + .01); x.cs(t + 40, flags=FIN | ACK); x.sc(t + 40.01)
after("f6_noreply", 80)
@h("첫 TLS 성공, 둘째 TLS 는 서버가 거절", [P], ex(["tls"], ["server"], ["unknown"], port=443), "둘째 ClientHello 에 fatal alert 40 이 온다.")
def f6_tls(c):
    tls_web(c, 0, CP, isn=A1); x = K(c, A2, 443); t = x.cs(x.open(75) + .0005, client_hello()); x.sc(t + .01); x.sc(t + .011, alert(2, 40)); x.sc(t + .0111, flags=FIN | ACK); x.cs(t + .0112); x.cs(t + .0113, flags=FIN | ACK); x.sc(t + .0213)
after("f6_tls", 75)
@h("첫 접속은 답 없음, 40초 뒤 같은 포트로 성공", [P, I], TCPX("unknown", ["server", "network"]), "나중에 됐더라도 첫 접속은 15초 동안 실패했다. 한 번뿐이라 판단 불가도 받는다. '문제를 찾지 못함'은 틀림.")
def f6_dead_then_ok(c): dead(c, 0, A1); ok(c, 40, A2)
@h("고정 포트로 60초마다 점검 10번, 6·7번째만 거절", [P], TCPX("server", ["unknown"]), "여덟 번은 성공하고 두 번은 RST 다. 서비스가 잠시 내려갔다.")
def f6_probe(c):
    for a in range(10): (refused if a in (5, 6) else ok)(c, a * 60, A1 + a * 7_000_000)
after("f6_probe", 300)
@h("첫 연결이 길고(700패킷) 둘째 접속은 답 없음", [P], TCPX("unknown", ["server", "network"]), "앞 연결이 저장 상한을 넘어도 뒤의 실패를 알려야 한다.")
def f6_long_dead(c):
    x = K(c, A1); t = x.open(0); x.cs(t + .001, http_req("/big")); x.sc(t + .011); x.close(dl(x, t + .015, 460, sack=False) + .05); dead(c, 90, A2)
after("f6_long_dead", 90)
@h("첫 연결은 RST 로 닫고, 둘째에서 답이 5초씩", [P], ex(["response", None], ["server"]), "둘째 연결의 요청 세 번이 모두 5초 걸린다.")
def f6_slow(c):
    x = K(c, A1); t = x.req(x.open(0) + .001, http_req("/a"), http_resp(900)); x.cs(t + .3, flags=RST | ACK, win=0)
    x = K(c, A2); t = x.open(62)
    for _ in range(3): t = x.req(t + 1, http_req("/r"), http_resp(900), 5.0)
    x.close(t + .1)
after("f6_slow", 62)
@h("중간부터 잡힌 첫 연결이 끝나고, 둘째 접속은 답 없음", [P], TCPX("unknown", ["server", "network"]), "첫 연결은 SYN 이 없지만 정상 종료했다. 둘째는 SYN 부터 보이고 실패했다.")
def f6_mid_dead(c):
    x = K(c, A1); t = 0
    for _ in range(3): t = x.req(t + .5, http_req("/m"), http_resp(700))
    x.close(t + .1); dead(c, 60, A2)
after("f6_mid_dead", 60)
def dns_fixed(c, bad):
    for a in range(24):
        c.udp(a * 6, C, 1053, DNS, 53, dns_q(a + 1, f"d{a}.example.com"))
        if a in bad: c.udp(a * 6 + 2, C, 1053, DNS, 53, dns_q(a + 1, f"d{a}.example.com"))
        else: c.udp(a * 6 + .008, DNS, 53, C, 1053, dns_r(a + 1, f"d{a}.example.com", 0, S), ttl=60)
@h("고정 UDP 포트의 DNS, 뒤쪽 절반이 답 없음", [P], ex(["dns"], ["unknown"], ["network", "server"], dst=DNS, port=53), "앞 12번은 바로 답이 왔고 뒤 12번은 두 번씩 물어도 답이 없다.")
def f6_dns(c): dns_fixed(c, set(range(12, 24)))
after("f6_dns", 72)

@h("같은 포트로 65초마다 다섯 번, 모두 성공", [N], None, "점검 프로그램에서 흔한 정상 재사용이다.")
def n6_five(c):
    for a in range(5): ok(c, a * 65, A1 + a * 5_000_000)
@h("닫고 1초 뒤 같은 포트로 다시 연결, 성공", [N], None, "새 ISN 이 앞 연결보다 크면 바로 다시 써도 된다(RFC 9293 3.6.1).")
def n6_quick(c): ok(c, 0, A1); ok(c, 1.2, A2); ok(c, 2.4, A2 + 50_000_000)
@h("둘째 연결의 순번이 첫 연결보다 작음", [N], None, "ISN 은 연결마다 새로 정한다. 작아졌다고 재전송이나 순서 바뀜이 아니다.")
def n6_lower_seq(c):
    for a, isn in enumerate((900_000_000, 40_000_000)):
        x = K(c, isn); t = x.open(a * 130); x.cs(t + .001, http_req("/d")); x.sc(t + .011); x.close(dl(x, t + .015, 60, sack=False) + .05)
@h("두 연결의 순번 범위가 똑같음, 각각 긴 다운로드", [N], None, "ISN 이 우연히 같아 같은 순번이 두 번 보인다. 사이에 FIN 과 새 SYN 이 있으니 재전송이 아니다.")
def n6_same_seq(c):
    for a in range(2):
        x = K(c, A1, rtt=.03); t = x.open(a * 150); x.cs(t + .001, http_req("/d")); x.sc(t + .031); x.close(dl(x, t + .04, 400, sack=False) + .05)
@h("RST 로 닫고 같은 포트로 다시, 여덟 번", [N], None, "매번 답을 다 받은 뒤 클라이언트가 RST 로 닫는다.")
def n6_rst_reuse(c):
    for a in range(8):
        x = K(c, A1 + a * 6_000_000); t = x.req(x.open(a * 21) + .001, http_req("/a"), http_resp(900)); x.cs(t + .2, flags=RST | ACK, win=0)
@h("고정 UDP 포트의 DNS, 모두 정상", [N], None, "포트가 같아도 질의마다 답이 왔다.")
def n6_dns(c): dns_fixed(c, set())
@h("SYN 재전송 한 번은 포트 재사용이 아님", [N, I], None, "순번이 같은 SYN 이 1초 뒤 다시 갔고 바로 연결됐다. 같은 접속이다.")
def n6_syn_retx(c):
    x = K(c, A1); x.cs(0, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=x.cn); x.close(x.req(x.open(1.0) + .001, http_req("/a"), http_resp(900)) + .05)
    for a in range(9): ok(c, 5 + a * 3, A2 + a * 100, cp=CP + 1 + a)
@h("서버가 옛 연결을 기억해 ACK 로 답하고, 다시 접속해 성공", [N, I], None, "TIME-WAIT 의 정상 절차다(RFC 9293 3.10.7.4, RFC 5961). 클라이언트가 RST 를 보내고 1초 뒤 SYN 을 다시 보내 접속됐다.")
def n6_challenge(c):
    o = K(c, A1); u = o.close(o.req(o.open(0) + .001, http_req("/a"), http_resp(900)) + .05); x = K(c, A2); t = 2
    x.cs(t, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=x.cn)
    x.sc(t + .01, seq=o.sn, ack=o.cn, move=False); x.cs(t + .0101, seq=o.cn, ack=0, flags=RST, win=0, move=False)
    x.close(x.req(x.open(t + 1) + .001, http_req("/a"), http_resp(900)) + .05)
    for a in range(9): ok(c, 8 + a * 3, A2 + a * 100, cp=CP + 1 + a)
@h("중간부터 잡힌 첫 연결이 끝나고, 둘째는 성공", [N, I], None, "둘 다 정상이다.")
def n6_mid_ok(c):
    x = K(c, A1); t = 0
    for _ in range(3): t = x.req(t + .5, http_req("/m"), http_resp(700))
    x.close(t + .1); ok(c, 60, A2)
