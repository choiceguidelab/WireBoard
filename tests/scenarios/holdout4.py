"""회귀용 4차 29개: 주소의 글자와 롱 폴링, DB, DNS·SYN 유실, HAR 의 IPv6. 96e7fbd 를 돌리기 전에 정답을 정했다."""
import struct

from holdout3 import *  # noqa: F403
from holdout1 import I, N, P, ex, registrar
from holdout2 import B2, har_registrar
from holdout3 import SLOW, V6, WHYH, fast, req, rows, serve

H, TRUTH, HAR = {}, {}, {}
h, har = registrar(H, TRUTH), har_registrar(HAR, TRUTH)
def extra(i, **k): TRUTH[i].update(k)
E204 = b"HTTP/1.1 204 No Content\r\n\r\n"

# ── 주소의 글자 ──
def page(name, title, path, waits, why, size=9000, status=(P,)):
    def f(c): serve(c, .01, [(1, req(path), http_resp(size), w) for w in waits])
    f.__name__ = name; h(title, list(status), SLOW(), why)(f)
page("f4_pollution", "/pollution/map 이 4~7초", "/pollution/map", (4.2, 6.8, 5.1, 7.0, 4.9), "poll 은 pollution 의 일부다. 큰 화면을 늦게 준다.")
page("f4_poll_admin", "/admin/poll-editor 가 12~19초", "/admin/poll-editor", (12.4, 18.8, 15.3, 13.1, 17.6), "설문 편집 화면이다. 기다려 달라는 표시가 없고 시간도 들쭉날쭉하다.")
page("f4_search_timeout", "/search?q=timeout 이 3~5초", "/search?q=timeout", (3.4, 4.9, 3.9, 4.4), "timeout 은 검색어다. 기다릴 시간을 정한 것이 아니다.")
page("f4_report_timeout", "/report?timeout=60 큰 보고서가 14~25초", "/report?timeout=60", (14.2, 24.7, 18.1, 21.3, 16.6), "60초는 한도이지 기다릴 시간이 아닐 수 있다. 200KB 보고서를 들쭉날쭉 준다. 구분이 완전하지 않아 판단 불가도 받는다. '문제를 찾지 못함'은 틀림.", 200000, (P, I))
page("n4_polls_fast", "/polls/5 가 빠름", "/polls/5", (.02,) * 10, "20ms 만에 답한다.", status=(N,)); TRUTH["n4_polls_fast"]["expect"] = None
@h("롱 폴링: /messages/poll?wait=25", [N, I], None, "25초 안에서 소식이 오면 답하고 아니면 25초에 204 다.")
def n4_lp_wait(c): serve(c, .01, [(.05, req("/messages/poll?wait=25"), E204 if w == 25 else http_resp(90), w) for w in (25, 11.7, 25, 4.2, 25, 19.9)])
@h("롱 폴링: getUpdates?timeout=50", [N, I], None, "메신저 봇이 쓰는 방식이다. 50초를 채우면 빈 목록이 온다.")
def n4_lp_bot(c): serve(c, .04, [(.02, req("/bot/getUpdates?offset=7&timeout=50"), http_resp(23), w) for w in (50, 50, 31.4, 50, 8.8, 50)])
@h("이벤트 스트림: 머리말은 바로, 첫 소식은 45초 뒤", [N, I], None, "text/event-stream 머리말이 10ms 에 왔다. 소식이 늦을 뿐이다.")
def n4_sse_late(c):
    k, t = get(c, path="/feed", extra="Content-Type: text/event-stream\r\n")
    for w in (45, 70, 38): t += w; k.sc(t, b"data: x\n\n"); k.cs(t + .0001)
    k.close(t + 2)

# ── DB ──
pgq = lambda s: b"Q" + struct.pack("!I", len(s) + 5) + s.encode() + b"\0"
def pgr(n):
    m = lambda t, b: t + struct.pack("!I", len(b) + 4) + b
    return m(b"T", b"\0\x01note\0" + struct.pack("!IHIhih", 0, 0, 25, -1, -1, 0)) + m(b"D", b"\0\x01" + struct.pack("!I", n) + b"r" * n) + m(b"C", b"SELECT 1\0") + m(b"Z", b"I")
DB = lambda port, soft=(): ex(["response", None], ["server"], soft, port=port)
@h("PostgreSQL SELECT 가 9~34초", [P], DB(5432), "평문으로 SELECT 가 보이고 답이 9~34초 뒤에 온다. 느린 질의다.")
def f4_pg_slow(c): serve(c, .003, [(1, pgq("SELECT * FROM orders WHERE note LIKE '%x%'"), pgr(600), w) for w in (9.3, 33.8, 14.6, 21.2, 12.9)], sp=5432)
@h("MySQL SELECT 가 13~27초", [P], DB(3306), "평문 질의에 답이 13~27초 뒤에 온다.")
def f4_mysql_slow(c):
    q = b"\x03SELECT COUNT(*) FROM logs WHERE msg LIKE '%err%'"; q = struct.pack("<I", len(q))[:3] + b"\0" + q
    serve(c, .003, [(1, q, b"\x01\0\0\x01\x01" + b"r" * 80, w) for w in (13.2, 27.1, 18.4, 15.9)], sp=3306)
@h("Redis KEYS * 가 6초", [P], DB(6379), "전체 검색이라 매번 6초쯤 걸린다. 기다리는 명령이 아니다.")
def f4_redis_keys(c): serve(c, .002, [(1, b"*2\r\n$4\r\nKEYS\r\n$1\r\n*\r\n", b"*1\r\n$3\r\nabc\r\n", w) for w in (6.1, 5.8, 6.4, 6.0)], sp=6379)
@h("암호화된 MSSQL 답이 12~33초", [P, I], ex(["response", None], ["server", "unknown"], conf="likely", port=1433), "내용은 암호화됐다. DB 포트라 느린 질의일 가능성이 크지만 알림 대기도 있다. 문제라고 하면 일부러 기다린 것일 수 있다고 적어야 한다.")
def f4_mssql_tls(c):
    k = Conn(c, sp=1433, rtt=.004); t = tls13_open(k, k.open(0) + .0005)
    for w in (12.3, 32.6, 19.4, 26.1): t = k.req(t + 1, rec(23, b"\x77" * 260), rec(23, b"\x66" * 900), w)
    k.close(t + 1)
extra("f4_mssql_tls", must_say_wait=True)
@h("PostgreSQL LISTEN: 알림을 기다림", [N, I], None, "LISTEN 에는 바로 답했다. 그 뒤 40~130초마다 오는 것은 질의의 답이 아니라 알림(A)이다.")
def n4_pg_listen(c):
    k = Conn(c, sp=5432, rtt=.003); t = k.req(k.open(0) + .01, pgq("LISTEN jobs"), b"C\0\0\0\x0bLISTEN\0Z\0\0\0\x05I", .001)
    for w in (42, 77, 131, 58): t += w; k.sc(t, b"A\0\0\0\x13\0\0\x04\xd2jobs\0run\0\0"[:20]); k.cs(t + .0001)
    k.close(t + 5)
@h("Redis BLPOP 30: 일감을 기다림", [N, I], None, "BLPOP 은 최대 30초 기다리는 명령이고 30초에 빈 답이 온다.")
def n4_redis_blpop(c): serve(c, .002, [(.01, b"*3\r\n$5\r\nBLPOP\r\n$4\r\njobs\r\n$2\r\n30\r\n", b"*-1\r\n" if w == 30 else b"*2\r\n$4\r\njobs\r\n$2\r\n42\r\n", w) for w in (30, 30, 12.6, 30, 30, 3.3)], sp=6379)

# ── DNS ──
D2 = "198.51.100.54"
def ask(c, t, i, n, srv=DNS): c.udp(t, C, 40000 + i, srv, 53, dns_q(i, n))
def ans(c, t, i, n, srv=DNS): c.udp(t, srv, 53, C, 40000 + i, dns_r(i, n, 0, S), ttl=60)
DX = ex(["dns"], ["unknown"], ["network", "server"], dst=DNS, port=53)
LOST = dict(say=r"답이 없|답하지 않|응답이 없|다시 물|사라|유실|못 받", )
@h("DNS 질의 36번 중 12번이 첫 물음에 답 없음 (3초 뒤 재시도)", [P], DX, "답한 질의는 6ms 다. 늦은 12번은 첫 물음에 답이 없어 3초 뒤 다시 물은 것이다.")
def f4_dns_lost(c):
    for a, at in enumerate(arrivals(36, 5)):
        n = f"srv{a}.example.com"; ask(c, at, a, n)
        if a % 3 == 2: at += 3; ask(c, at, a, n)
        ans(c, at + .006, a, n)
extra("f4_dns_lost", **LOST)
@h("첫째 DNS 서버만 무응답, 둘째가 답함", [P], DX, "첫째 서버(.53)에 보낸 10번은 모두 답이 없고 2초 뒤 둘째(.54)가 바로 답한다. 문제는 .53 이다.")
def f4_dns_first_dead(c):
    for a in range(10):
        n = f"app{a}.example.com"; ask(c, a * 7, a, n); ask(c, a * 7 + 2, a, n, D2); ans(c, a * 7 + 2.006, a, n, D2)
extra("f4_dns_first_dead", **LOST)
@h("정말 느린 DNS: 한 번 물어 3.5초 뒤 답", [P], ex(["dns"], ["unknown", "server"], ["network"], dst=DNS, port=53), "다시 물은 적이 없고 답이 3.5초 뒤에 온다. 사라진 것이 아니라 늦은 것이다.")
def f4_dns_slow(c):
    for a, at in enumerate(arrivals(10, 6)): ask(c, at, a, f"s{a}.example.com"); ans(c, at + 3.5 + a % 3 * .1, a, f"s{a}.example.com")
extra("f4_dns_slow", say=r"느리|늦|걸렸", not_say=r"답이 없어|답하지 않|사라|유실")
@h("느린 DNS 를 못 기다리고 다시 물음", [P], ex(["dns"], ["unknown", "server"], ["network"], dst=DNS, port=53), "1초에 다시 물었지만 첫 물음의 답이 2.5초, 둘째의 답이 3.5초에 온다. 둘 다 답이 왔으니 사라진 것이 아니다.")
def f4_dns_slow_retry(c):
    for a, at in enumerate(arrivals(8, 8)):
        n = f"r{a}.example.com"; ask(c, at, a, n); ask(c, at + 1, a, n); ans(c, at + 2.5, a, n); ans(c, at + 3.5, a, n)
extra("f4_dns_slow_retry", say=r"느리|늦|걸렸", not_say=r"사라|유실")
@h("DNS 질의 60번 중 1번만 재시도", [N, I], None, "한 번 빼고 모두 6ms 다. 이것만으로 장애라고 할 수 없다.")
def n4_dns_one_lost(c):
    for a, at in enumerate(arrivals(60, 3)):
        n = f"o{a}.example.com"; ask(c, at, a, n)
        if a == 31: at += 3; ask(c, at, a, n)
        ans(c, at + .006, a, n)

# ── SYN ──
def conns(c, n, rtt, lost=(), gap=2, sp=443):
    for a, at in enumerate(arrivals(n, gap)):
        k = Conn(c, cp=50000 + a, rtt=rtt, sp=sp)
        if a in lost: k.cs(at, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=k.cn); at += 1.0
        t = tls13_open(k, k.open(at) + .0005); t = k.req(t + .001, rec(23, b"\x77" * 300), rec(23, b"\x66" * 1200) * 3); k.close(t + .05)
@h("접속 40번 중 10번은 첫 SYN 에 답 없음", [P], ex(["tcp", None], ["network", "unknown"], ["server"], port=443), "10번은 1초 뒤 다시 보낸 SYN 에 접속됐다. 접속이 1초 늦은 것이 사용자가 겪는 문제다.")
def f4_syn_lost(c): conns(c, 40, .02, {1, 5, 8, 13, 17, 22, 26, 30, 35, 38})
extra("f4_syn_lost", say=r"(접속|연결).*(늦|지연|다시|걸)")
@h("왕복 1.2초 위성 회선, SYN 이 한 번씩 더 나감", [P], ex([None, "tcp", "response"], ["network"], port=443), "SYN-ACK 가 1.2초에 와서 1초 타이머가 먼저 울렸을 뿐이다. SYN 은 사라지지 않았다. 문제는 긴 왕복이다.")
def f4_satellite(c):
    for a in range(6):
        k = Conn(c, cp=50000 + a, rtt=1.2); t = a * 20
        k.cs(t, flags=SYN, ack=0, win=64240, opts=SYNOPT); k.cs(t + 1, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=k.cn - 1)
        k.sc(t + 1.2, flags=SYN | ACK, win=65160, opts=SYNOPT); k.cs(t + 1.2001); k.sc(t + 2.2, seq=k.sn - 1, flags=SYN | ACK, win=65160, opts=SYNOPT, move=False); k.cs(t + 2.2001)
        t = tls13_open(k, t + 2.3); t = k.req(t + .001, rec(23, b"\x77" * 300), rec(23, b"\x66" * 1200) * 3); k.close(t + .05)
extra("f4_satellite", say=r"왕복", not_say=r"사라|유실|첫 .{0,12}(답|응답)이 없")
@h("왕복 300ms, 접속 30번 모두 한 번에 성공", [N], None, "접속에 0.3초 걸리는 것은 거리다.")
def n4_far_connect(c): conns(c, 30, .3, gap=3)
@h("접속 50번 중 1번만 SYN 재전송", [N, I], None, "한 번 1초 늦었고 나머지는 바로 됐다.")
def n4_one_syn(c): conns(c, 50, .02, {23})

# ── HAR IPv6 ──
def slowhar(name, title, ip, dst, why, **m):
    har(name, title, [P], SLOW(dst=dst, port=443, soft=["unknown"]), WHYH + why, fast() + rows("/report", 5000, at0=10))
    for e in HAR[name]["log"]["entries"]: e["serverIPAddress"] = ip
    TRUTH[name].update(m)
def ip_only(name, ip):
    for e in HAR[name]["log"]["entries"]: e["serverIPAddress"] = ip
slowhar("h4_f_v6_bracket", "HAR [IPv6]", f"[{V6}]", V6, " 유효한 주소다.")
slowhar("h4_f_v6_long", "HAR IPv6 긴 표기, 대문자", "2001:0DB8:0002:0000:0000:0000:0000:0020", V6, " 같은 주소를 길게 쓴 것이다.")
slowhar("h4_f_v6_port", "HAR [IPv6]:443", f"[{V6}]:443", None, " 규격 밖의 표기다. 주소를 읽어도, 비워도 된다.", dst_any=["", None, V6, "www.example.com"], must_name="www.example.com")
slowhar("h4_f_v6_broken", "HAR 닫는 괄호가 없는 [IPv6", f"[{V6}", None, " 깨진 값이다. 주소를 읽어도, 비워도 된다.", dst_any=["", None, V6, "www.example.com"], must_name="www.example.com")
har("h4_n_v6_bracket", "HAR [IPv6] 빠른 요청", [N], None, "모두 30ms 다.", fast()); ip_only("h4_n_v6_bracket", f"[{V6}]")
har("h4_n_mixed_ip", "HAR 같은 이름의 IPv4 와 [IPv6], 둘 다 빠름", [N], None, "모두 30ms 다.", fast() + rows(lambda i: f"/c{i}", 32, n=8, at0=6, gap=.5, cid=2))
for e in HAR["h4_n_mixed_ip"]["log"]["entries"][10:]: e["serverIPAddress"] = f"[{V6}]"
