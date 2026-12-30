"""확인용 3차 27개: 먼 서버, 기다리기로 한 답과 느린 답, HAR 의 서버 IP. 8bf43d4 를 돌리기 전에 정답을 정했다."""
from holdout2 import *  # noqa: F403
from holdout2 import B2, I, N, P, ex, har_registrar, registrar

H, TRUTH, HAR = {}, {}, {}
h, har = registrar(H, TRUTH), har_registrar(HAR, TRUTH)
SLOW = lambda dst=S, port=80, soft=(): ex(["response", None], ["server"], soft, dst=dst, port=port)

def req(path, *hd): return ("GET %s HTTP/1.1\r\nHost: www.example.com\r\n" % path + "".join(x + "\r\n" for x in hd) + "\r\n").encode()
def serve(c, rtt, rows, sp=80, cp=50000, sttl=52):
    """rows: (쉼, 요청, 응답, 서버 처리 시간)"""
    k = Conn(c, cp=cp, sp=sp, rtt=rtt, sttl=sttl); t = k.open(0)
    for w, q, r, th in rows: t = k.req(t + w, q, r, th)
    k.close(t + .1)

# ── 먼 서버 ──
@h("왕복 150ms, 모든 답이 1.35초", [P], SLOW(), "ACK 는 150ms 에 오고 답은 그 1.2초 뒤에 온다. 여덟 번 모두 같다.")
def f3_far150(c): serve(c, .15, [(1, req(f"/p{i}"), http_resp(900), 1.2 + .02 * (i % 3)) for i in range(8)])
@h("왕복 300ms, 답이 2.3초", [P], SLOW(), "ACK 는 300ms 에 오고 답은 그 2초 뒤에 온다.")
def f3_far300(c): serve(c, .3, [(1, req(f"/p{i}"), http_resp(900), 2.0) for i in range(6)])
@h("중간부터 뜬 캡처, 왕복 200ms, 답이 2.2초", [P, I], SLOW(), "SYN 이 없어도 요청의 ACK 가 200ms 에 와서 왕복을 알 수 있다. 그래도 연결 과정이 없으니 판단 불가도 받는다.")
def f3_far_mid(c):
    k = Conn(c, sp=80, rtt=.2); t = 0
    for i in range(6): t = k.req(t + 1, req(f"/p{i}"), http_resp(900), 2.0)
    k.close(t + .3)
@h("왕복 700ms, 답은 왕복만큼만", [P], ex([None, "response", "tcp"], ["network"]), "느린 것은 왕복이다. 서버는 5ms 안에 답한다.")
def f3_net700(c): serve(c, .7, [(1, req(f"/p{i}"), http_resp(400), .005) for i in range(6)])
@h("왕복 300ms, 서버 처리 0.1초", [N], None, "답이 0.4초 걸리지만 대부분 거리다.")
def n3_far_ok(c): serve(c, .3, [(1, req(f"/p{i}"), http_resp(900), .1) for i in range(10)])
@h("왕복 300ms, 큰 요청을 네 번에 나눠 보냄", [N], None, "요청의 첫 조각부터 답까지 1.2초지만 마지막 조각부터는 왕복 한 번뿐이다. 나머지는 요청을 보내는 데 쓴 시간이다.")
def n3_far_upload(c):
    k = Conn(c, sp=80, rtt=.3); t = k.open(0) + 1
    for _ in range(3):
        body = b"POST /up HTTP/1.1\r\nHost: www.example.com\r\nContent-Length: 145900\r\n\r\n"; body += b"u" * (100 * MSS - len(body)); i = 0
        for w in (10, 20, 40, 30):
            for j in range(w): k.cs(t + j * .00005, body[i * MSS:(i + 1) * MSS]); i += 1
            t += .3; k.sc(t)
        k.sc(t + .005, http_resp(100)); t = k.cs(t + .0051) + 2
    k.close(t)
@h("왕복 250ms 의 정상 HTTPS", [N], None, "TLS 협상에 왕복이 여러 번 들지만 모두 거리로 설명된다.")
def n3_far_tls(c):
    for a, at in enumerate(arrivals(8, 4)): tls_web(c, at, 50000 + a, rtt=.25)

@h("왕복 250ms, 큰 답을 여러 번에 나눠 받음", [N], None, "첫 답은 왕복만큼 걸려 온다. 300조각을 다 받는 데 1초 넘게 걸리는 것은 거리 때문이다. 손실이 없다.")
def n3_far_big_reply(c):
    k, t = get(c, 1200 * MSS, rtt=.25)
    for w in (10, 20, 40, 80, 150, 300, 600): t = dl(k, t, w, burst=w)
    k.close(t + .3)
# ── 기다리기로 한 답과 느린 답 ──
@h("롱 폴링: timeout=30, 소식이 오면 일찍 답함", [N, I], None, "3초에서 30초까지 들쭉날쭉하지만 모두 약속한 30초 안이다. 소식이 온 때 답한 것이다.")
def n3_lp_early(c): serve(c, .01, [(.05, req("/updates?timeout=30"), http_resp(120) if w < 30 else b"HTTP/1.1 204 No Content\r\n\r\n", w) for w in (12.4, 30, 3.1, 30, 22.7, 7.9, 30, 16.2)])
@h("롱 폴링: Prefer: wait=20", [N, I], None, "요청 머리말이 20초까지 기다려 달라고 한다(RFC 7240 4.3). 20초에 304 가 온다.")
def n3_lp_prefer(c): serve(c, .01, [(.1, req("/v1/changes", "Prefer: wait=20"), b"HTTP/1.1 304 Not Modified\r\n\r\n", 20.0) for _ in range(6)])
@h("HTTPS: 매번 정확히 25초 뒤 짧은 답", [I, P], ex(["response", None], ["server", "unknown"], conf="likely", port=443),
   "내용이 암호화돼 롱 폴링인지 느린 서버인지 이 캡처로는 모른다. 기준 나.")
def u3_tls_wait(c):
    k = Conn(c); t = tls13_open(k, k.open(0) + .0005)
    for _ in range(8): t = k.req(t + .1, rec(23, b"\x77" * 300), rec(23, b"\x66" * 60), 25.0)
    k.close(t + .1)
@h("정확히 30초 뒤 504", [P], ex(["response"], ["server"]), "간격은 일정하지만 504 다. 기다리기로 한 것이 아니라 뒤쪽 서버의 답을 못 받은 것이다.")
def f3_504(c): serve(c, .01, [(2, req("/api/report"), http_resp(60, "504 Gateway Timeout"), 30.0) for _ in range(4)])
@h("설문 페이지 /polls 가 6~11초", [P], SLOW(), "주소에 poll 이 있지만 설문 화면이다. 큰 HTML 을 들쭉날쭉 늦게 준다. 기다려 달라는 표시도 없다.")
def f3_polls_page(c): serve(c, .01, [(2, req("/polls/2026/results"), http_resp(9000), w) for w in (6.2, 10.8, 7.5, 9.1, 11.0)])
@h("timeout=5 인데 20초 넘게 걸림", [P, I], SLOW(), "5초까지만 기다려 달라고 했는데 매번 20~26초가 걸린다. 약속보다 훨씬 늦다. timeout 의 뜻이 서버마다 다를 수 있어 판단 불가도 받는다.")
def f3_lp_overdue(c): serve(c, .01, [(.5, req("/updates?timeout=5"), http_resp(120), w) for w in (21, 24.5, 20.3, 26, 22.8)])

# ── HAR ──
def rows(path, wait, ip=S, n=6, con=30, st=200, at0=0.0, gap=8, cid=1): return [(at0 + i * gap, path if isinstance(path, str) else path(i), st, con if i == 0 else -1, wait, 4, ip, cid) for i in range(n)]
fast = lambda ip=S, at0=0.0, cid=1: rows(lambda i: f"/a{i}", 30, ip, 10, at0=at0, gap=.4, cid=cid)
def setip(name, ip):
    for e in HAR[name]["log"]["entries"]:
        if ip is None: e.pop("serverIPAddress")
        else: e["serverIPAddress"] = ip
WHYH = "빠른 요청 10개는 30ms, /report 여섯 번은 기다림만 5초다."
def slowhar(name, title, ip, dst, why, **more):
    har(name, title, [P], SLOW(dst=dst, port=443, soft=["unknown"]), WHYH + why, fast() + rows("/report", 5000, at0=10)); setip(name, ip); TRUTH[name].update(more)
V6 = "2001:db8:2::20"
slowhar("h3_f_v6", "HAR 느린 서버, IPv6 주소", V6, V6, " IP 는 IPv6 다.")
slowhar("h3_f_v6_bracket", "HAR 느린 서버, [IPv6] 표기", f"[{V6}]", V6, " 브라우저에 따라 대괄호를 붙인다. 유효한 주소다.")
slowhar("h3_f_noip", "HAR 느린 서버, IP 칸이 없음", None, None, " IP 를 모르니 비워 두고 이름으로 말해야 한다.", dst_any=["", None, "www.example.com"], must_name="www.example.com")
slowhar("h3_f_badip", "HAR 느린 서버, IP 칸이 999.1.1.1", "999.1.1.1", None, " 주소가 아니니 비워 두어야 한다.", dst_any=["", None, "www.example.com"], must_name="www.example.com", must_not="999.1.1.1")
slowhar("h3_f_junkip", "HAR 느린 서버, IP 칸에 명령 같은 글자", "198.51.100.20; echo x", None, " 주소가 아니다. 비워 두고, 이 글자가 복사용 명령에 들어가지 않아야 한다.", dst_any=["", None, "www.example.com"], must_name="www.example.com", must_not="echo x")
har("h3_f_two_ips", "HAR 같은 이름, 서버 둘 중 하나만 느림", [P], SLOW(dst="198.51.100.21", port=443, soft=["unknown"]), "www 의 요청이 .20 에서는 30ms, .21 에서는 모두 5초다. 느린 쪽은 .21 이다.",
    fast() + [(r[0], r[1], r[2], r[3], r[4], r[5], "198.51.100.21", 2) for r in rows(lambda i: f"/b{i}", 5000, at0=10)])
for e in HAR["h3_f_two_ips"]["log"]["entries"]:
    e["request"]["url"] = e["request"]["url"].replace("api.", "www."); e["request"]["headers"][0]["value"] = "www.example.com"
har("h3_f_far_slow", "HAR 왕복 300ms, 답이 모두 2.2초", [P], SLOW(port=443, soft=["unknown"]), "접속에 600ms(TCP 300 + TLS 300)이고 답은 모두 2.2초다. 왕복을 빼도 1.9초가 남는다.", rows(lambda i: f"/a{i}", 2200, con=600, n=10, gap=3))
har("h3_n_badip_fast", "HAR 빠른 요청, IP 칸이 잘못됨", [N], None, "모두 30ms 다. IP 가 잘못됐어도 문제가 아니고 분석이 멈추면 안 된다.", fast()); setip("h3_n_badip_fast", "unknown")
har("h3_n_noip_fast", "HAR 빠른 요청, IP 칸이 없음", [N], None, "모두 30ms 다.", fast()); setip("h3_n_noip_fast", None)
har("h3_n_v6_fast", "HAR 빠른 요청, IPv6", [N], None, "모두 30ms 다.", fast()); setip("h3_n_v6_fast", f"[{V6}]")
har("h3_n_far_near", "HAR 가까운 서버와 먼 서버, 둘 다 정상", [N], None, "www 는 30ms, api 는 접속 400ms 에 답이 모두 220ms 다. api 가 느려 보이는 것은 왕복 200ms 때문이다.", fast() + rows(lambda i: f"/v{i}", 220, ip=B2, con=400, n=10, at0=5, gap=.6, cid=2))
har("h3_n_sse", "HAR 이벤트 스트림을 50초 받음", [N, I], None, "첫 답은 40ms 다. text/event-stream 이라 오래 열려 있는 것이 정상이다.", fast() + [(5, "/stream", 200, -1, 40, 50000, S, 1)])
HAR["h3_n_sse"]["log"]["entries"][-1]["response"]["content"]["mimeType"] = "text/event-stream"; HAR["h3_n_sse"]["log"]["entries"][-1]["response"]["headers"][0]["value"] = "text/event-stream"
har("h3_n_lp", "HAR 롱 폴링 timeout=25", [N, I], None, "요청이 25초를 기다려 달라고 했고 25초에 204 가 온다.", fast() + rows("/poll?timeout=25", 25000, st=204, at0=5, gap=26))
for e in HAR["h3_n_lp"]["log"]["entries"]:
    if "timeout=" in e["request"]["url"]:
        e["request"]["queryString"] = [dict(name="timeout", value="25")]
        # 204 에는 본문이 없다(RFC 9110 15.3.5). 처음에는 4KB HTML 로 잘못 적었다. 경위: docs/qa/holdout.md
        e["response"].update(headers=[], bodySize=0, content=dict(size=0, mimeType=""))
TRUTH["u3_tls_wait"]["group"] = "구분 불가"; TRUTH["u3_tls_wait"]["must_say_wait"] = True
