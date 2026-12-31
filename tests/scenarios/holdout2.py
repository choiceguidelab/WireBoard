"""확인용 2차 18개: 쉰 뒤의 RST, 짧은 요청, HAR 의 연결 재사용, 먼 서버. ef5dc55 를 돌리기 전에 정답을 정했다."""
from holdout1 import *  # noqa: F403
from holdout1 import I, N, P, ex, registrar

H, TRUTH, HAR = {}, {}, {}
h = registrar(H, TRUTH)

def talk(k, t, n, q=150, r=900, sp=2):
    for _ in range(n): t = k.req(t + sp, b"q" * q, b"r" * r, .004)
    return t
def again(cap, t, sp, cp=50001, q=150):
    n = Conn(cap, cp=cp, sp=sp, rtt=.004); u = n.open(t); n.close(n.req(u + .01, b"q" * q, b"r" * 900, .004) + 1)

def idle_rst(cap, idle, q, sp=1433):
    k = Conn(cap, sp=sp, rtt=.004); t = talk(k, k.open(0), 3, q); t = k.cs(t + idle, b"q" * q)
    k.sc(t + .004, flags=RST, ack=0, win=0); again(cap, t + .5, sp, q=q)
RSTX = lambda p: ex(["response", "teardown"], ["unknown"], ["server", "network"], port=p)
WHY = "답을 다 받고 쉬다가 보낸 요청이 RST 를 받았다. 그 요청은 실패했다. 새 연결은 바로 된다."

@h("25초 쉰 뒤 질의에 RST", [P], RSTX(1433), WHY)
def f2_idle25_rst(c): idle_rst(c, 25, 150)
@h("35초 쉰 뒤 질의에 RST", [P], RSTX(1433), WHY)
def f2_idle35_rst(c): idle_rst(c, 35, 150)
@h("31초 쉰 뒤 20바이트 요청에 RST", [P], RSTX(6379), WHY)
def f2_idle31_short_rst(c): idle_rst(c, 31, 20, 6379)
@h("20바이트 요청마다 RST (쉬지 않음)", [P], RSTX(6379), "접속은 되지만 첫 요청을 보낼 때마다 RST 가 온다. 다섯 번 모두 같다.")
def f2_short_rst(c):
    for a in range(5):
        k = Conn(c, cp=50000 + a, sp=6379, rtt=.004); t = k.cs(k.open(a * 2) + .001, b"q" * 20); k.sc(t + .004, flags=RST | ACK, win=0)
@h("20바이트 요청에 답이 5초 걸림", [P], ex(["response", None], ["server"], port=6379), "왕복 4ms, 요청은 바로 ACK 되는데 답은 매번 5초 뒤에 온다.")
def f2_short_slow(c):
    k = Conn(c, sp=6379, rtt=.004); t = k.open(0)
    for _ in range(5): t = k.req(t + 1, b"q" * 22, b"r" * 60, 5.0)
    k.close(t + .1)
@h("20바이트 요청에 답이 없음", [P], ex(["response"], ["server"], ["unknown"], port=6379), "요청은 ACK 됐지만 30초 동안 답이 없어 클라이언트가 닫는다.")
def f2_short_noreply(c):
    for a in range(3):
        k = Conn(c, cp=50000 + a, sp=6379, rtt=.004); t = k.cs(k.open(a * 40) + .001, b"q" * 20); k.sc(t + .004)
        k.cs(t + 30, flags=FIN | ACK); k.sc(t + 30.004)
@h("왕복 200ms 서버의 모든 답이 1.7초", [P], ex(["response", None], ["server"]), "요청의 ACK 는 200ms 에 오고 답은 모두 그 1.5초 뒤에 온다. 열 번이 고르게 느리다. 거리로는 설명되지 않는다.")
def f2_far_all_slow(c):
    k = Conn(c, sp=80, rtt=.2); t = k.open(0)
    for r in range(10): t = k.req(t + .5, http_req(f"/p{r}"), http_resp(900), 1.5 + .01 * (r % 4))
    k.close(t + .3)

@h("쉬던 HTTP 연결을 서버가 30초 뒤 FIN 으로 정리", [N], None, "답을 다 보낸 뒤 쉬는 연결을 닫는 것은 정상이다(RFC 9112 9.5).")
def n2_idle_fin(c):
    for a in range(3):
        k = Conn(c, cp=50000 + a, sp=80); t = k.req(k.open(a) + .001, http_req(), http_resp())
        k.sc(t + 30, flags=FIN | ACK); k.cs(t + 30.0001); k.cs(t + 30.0002, flags=FIN | ACK); k.sc(t + 30.0102)
@h("쉬던 HTTP 연결을 서버가 30초 뒤 RST 로 정리", [N, I], None, "답을 다 받은 뒤이고 보내던 요청이 없다. 잃은 데이터가 없다.")
def n2_idle_rst(c):
    for a in range(3):
        k = Conn(c, cp=50000 + a, sp=80); t = k.req(k.open(a) + .001, http_req(), http_resp()); k.sc(t + 30, flags=RST | ACK, win=0)
@h("쉬다가 TLS 종료 알림(24바이트)과 FIN 을 보내고 RST 를 받음", [N], None, "24바이트는 요청이 아니라 종료 알림이고 FIN 이 함께 간다. 답을 다 받은 뒤라 잃은 것이 없다. 서버가 먼저 정리한 연결에서 흔하다.")
def n2_close_notify_rst(c):
    for a in range(6):
        k = Conn(c, cp=50000 + a); t = tls13_open(k, k.open(a * 1.3) + .0005); t = k.req(t + .001, rec(23, b"\x77" * 300), rec(23, b"\x66" * 1200) * 3)
        k.cs(t + 32, rec(23, b"\x77" * 19)); k.cs(t + 32.0001, flags=FIN | ACK); k.sc(t + 32.01, flags=RST, ack=0, win=0)
@h("20바이트 요청을 가끔 보냄, 40초씩 쉼", [N], None, "쉬었다가 보낸 짧은 요청에도 매번 바로 답이 온다.")
def n2_short_idle_ok(c):
    k = Conn(c, sp=6379, rtt=.004); t = k.open(0)
    for w in (1, 40, 33, 28, 2, 61, 30, 1): t = k.req(t + w, b"q" * 20, b"r" * 12, .001)
    k.close(t + 1)
@h("왕복 250ms 인 먼 서버, 답은 왕복만큼만 걸림", [N], None, "모든 답이 고르게 0.25초쯤 걸리지만 전부 거리다. 서버는 5ms 안에 답한다.")
def n2_far_ok(c):
    k = Conn(c, sp=80, rtt=.25); t = k.open(0)
    for r in range(12): t = k.req(t + .5, http_req(f"/p{r}"), http_resp(900), .005)
    k.close(t + .3)

# ── HAR 1.2 ──
def har_registrar(hars, truths):
    def har(name, title, status, expect, why, rows, scored=True):
        """rows: (상대 시각, 경로, 상태, 새 연결의 connect ms 또는 -1, wait ms, receive ms, 서버 IP, 연결 번호)"""
        ents = []
        for at, path, st, con, wait, rcv, ip, cid in rows:
            host = "www.example.com" if ip == S else "api.example.com"
            ssl = con / 2 if con > 0 else -1
            tm = {"blocked": 1, "dns": -1, "connect": con, "ssl": ssl, "send": .2, "wait": wait, "receive": rcv}
            ms = round((at % 60) * 1000)
            ents.append(dict(startedDateTime=f"2026-01-01T00:{int(at // 60):02d}:{ms // 1000:02d}.{ms % 1000:03d}Z", time=1.2 + max(con, 0) + wait + rcv,
                request=dict(method="GET", url=f"https://{host}{path}", httpVersion="HTTP/1.1", headers=[dict(name="Host", value=host)], queryString=[], cookies=[], headersSize=200, bodySize=0),
                response=dict(status=st, statusText="", httpVersion="HTTP/1.1", headers=[dict(name="Content-Type", value="text/html")], cookies=[], content=dict(size=4000, mimeType="text/html"), redirectURL="", headersSize=200, bodySize=4000),
                cache={}, timings=tm, serverIPAddress=ip, connection=str(cid)))
        hars[name] = dict(log=dict(version="1.2", creator=dict(name="synthetic", version="1"), pages=[], entries=ents))
        truths[name] = dict(group="장애" if status[0] == P else "정상", title=title, status=status, expect=expect, also=[], why=why, scored=scored)
    return har


har = har_registrar(HAR, TRUTH)
B2 = "198.51.100.30"
har("h_n_reuse_fast", "HAR: 연결 하나를 다시 쓴 빠른 요청 30개", [N], None, "기다린 시간이 모두 15~50ms 이고 200 이다.",
    [(i * .4, f"/a{i}", 200, 30 if i == 0 else -1, 15 + i % 8 * 5, 3, S, 1) for i in range(30)])
har("h_n_big_download", "HAR: 큰 파일을 8초 동안 받음", [N], None, "첫 답은 40ms 만에 왔다. 오래 걸린 것은 내려받는 시간(receive)이다.",
    [(i * .3, f"/a{i}", 200, 30 if i == 0 else -1, 25, 4, S, 1) for i in range(9)] + [(4, "/file.iso", 200, -1, 40, 8000, S, 1)])
har("h_f_reuse_slow", "HAR: 다시 쓴 연결에서 몇 요청이 6초", [P], ex(["response", None], ["server"], ["unknown"], port=443), "같은 연결에서 다른 요청은 30ms 인데 /report 다섯 번은 기다림(wait)만 6초다. 망이 아니라 서버의 처리 시간이다.",
    [(i * 8, "/report" if i % 2 else f"/a{i}", 200, 30 if i == 0 else -1, 6000 + i * 10 if i % 2 else 30, 4, S, 1) for i in range(11)])
har("h_f_slow_other_host", "HAR: 빠른 서버 사이에 느린 API 서버 하나", [P], ex(["response", None], ["server"], ["unknown"], dst=B2, port=443), "www 는 모두 30ms 이고 api 여섯 번은 모두 4초다. 느린 것은 api 서버다.",
    [(i * .5, f"/a{i}", 200, 30 if i == 0 else -1, 30, 4, S, 1) for i in range(20)] + [(10 + i * 5, f"/v1/{i}", 200, 32 if i == 0 else -1, 4000 + i * 15, 4, B2, 2) for i in range(6)])
har("h_n_far", "HAR: 접속도 답도 고르게 0.3초인 먼 서버", [N, I, P], ex([None, "response", "tcp"], ["network", "unknown"], port=443), "접속에 560ms(TCP 280 + TLS 280), 답은 모두 290~320ms 다. 왕복 280ms 로 거의 설명된다. 문제라고 볼지는 애매하지만 서버 탓이라고 하면 틀리다.",
    [(i * .6, f"/a{i}", 200, 560 if i == 0 else -1, 290 + i % 4 * 10, 5, S, 1) for i in range(15)])
har("h_f_503", "HAR: 503 네 번", [P], ex(["response"], ["server"], port=443), "네 번 모두 503 이다.",
    [(i * 2, "/api", 503, 30 if i == 0 else -1, 20, 1, S, 1) for i in range(4)])
