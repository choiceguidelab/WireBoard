"""회귀용 5차 30개: 롱 폴링, DNS 재시도, 긴 왕복, 깨지거나 잘린 파일, 신고 주소 찾기. 10bff84 를 돌리기 전에 정답을 정했다."""
import datetime
import json
import struct

import build_scenarios as b
import holdout3 as p3
from holdout3 import *  # noqa: F403
from holdout1 import HCap, I, N, P, ex, registrar
from holdout2 import har_registrar
from holdout3 import SLOW, fast, req, rows, serve

H, TRUTH, HAR, FILES = {}, {}, {}, {}
h, har = registrar(H, TRUTH), har_registrar(HAR, TRUTH)
E204 = b"HTTP/1.1 204 No Content\r\n\r\n"
def js(n): return f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {n}\r\n\r\n".encode() + b"[" + b"1" * (n - 2) + b"]"
def html(n): return f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {n}\r\n\r\n".encode() + b"<html>" + b"x" * (n - 6)
def polls(path, waits, full, empty=E204): return [(.03, req(path), empty if w == full else js(60), w) for w in waits]

# ── 기다리는 통신과 느린 페이지 ──
@h("롱 폴링 timeout=20: 이른 답이 먼저, 섞임", [N, I], None, "모든 답이 20초 안이고, 다 채우면 204, 소식이 오면 작은 JSON 이다.")
def n5_lp_mix(c): serve(c, .02, polls("/inbox/updates?timeout=20", (6.3, 20, 2.8, 20, 20, 13.9, 1.7, 20), 20))
@h("롱 폴링 timeoutMs=45000: 섞임, 다 채우면 빈 목록", [N, I], None, "밀리초로 적었다. 다 채운 답은 45초의 빈 JSON 이다.")
def n5_lp_ms(c): serve(c, .02, polls("/hub/poll?timeoutMs=45000", (45, 9.4, 45, 27.6, 45, 3.3), 45, js(2)))
@h("PC 5대의 롱 폴링 wait=30s, 섞임", [N, I], None, "PC 마다 시간이 다르지만 모두 30초 안이다.")
def n5_lp_many(c):
    for a in range(5):
        k = Conn(c, f"192.0.2.{30 + a}", 50000 + a, S, 80, .02); t = k.open(a * 1.7)
        for w in ((30, 5.5, 30), (12.2, 30, 30), (30, 30, 21.1), (3.9, 17.4, 30), (30, 8.8, 26.3))[a]: t = k.req(t + .03, req("/v1/watch?wait=30s"), E204 if w == 30 else js(80), w)
        k.close(t + .1)
@h("롱 폴링과 진짜 느린 주문 화면이 함께 있음", [P], SLOW(), "watch 는 정상이다. 다른 연결의 /orders 가 40KB HTML 을 7~11초 만에 다섯 번 준다. 느린 것은 이쪽이다.")
def f5_lp_and_slow(c):
    serve(c, .02, polls("/v1/watch?timeout=30", (30, 4.4, 30, 15.2), 30))
    serve(c, .02, [(1, req("/orders"), html(40000), w) for w in (7.3, 10.9, 8.2, 9.6, 7.9)], cp=50001)
@h("/invoice/print?wait=1 이 6~9초", [P], SLOW(), "wait=1 을 초로 읽어도 1초인데 여섯 배 넘게 걸린다. 30KB HTML 화면이다.")
def f5_wait_param(c): serve(c, .02, [(1, req("/invoice/print?wait=1"), html(30000), w) for w in (6.4, 8.9, 7.1, 6.8)])
@h("작은 JSON 견적 API 가 4~8초", [P], SLOW(), "200바이트 답이지만 기다려 달라는 표시도, 바로 다시 묻는 모양도 없다. 사람이 누른 간격(5~20초)이다.")
def f5_small_json(c): serve(c, .02, [(g, req("/api/quote"), js(200), w) for g, w in ((5, 4.2), (17, 7.7), (9, 5.6), (20, 6.9), (12, 4.8))])
har("h5_n_lp_mix", "HAR 롱 폴링, 섞임", [N, I], None, "timeout=25. 다 채우면 204, 소식이 오면 60바이트 JSON 이다.",
    fast() + [(5 + sum(x + .1 for x in W[:i]), "/notify?timeout=25", 204 if W[i] == 25 else 200, -1, W[i] * 1000, 1, S, 1) for W in [(25, 7.7, 25, 14.2, 3.1, 25)] for i in range(6)])
for e in HAR["h5_n_lp_mix"]["log"]["entries"]:
    if "/notify" in e["request"]["url"]:
        e["request"]["queryString"] = [dict(name="timeout", value="25")]; full = e["response"]["status"] == 204
        e["response"].update(headers=[] if full else [dict(name="Content-Type", value="application/json")], bodySize=0 if full else 60, content=dict(size=0 if full else 60, mimeType="" if full else "application/json"))

# ── DNS 재시도의 수 ──
def dns(c, n, lost, gap=3):
    for a, at in enumerate(arrivals(n, gap)):
        q = dns_q(a, f"w{a}.example.com"); c.udp(at, C, 40000 + a, DNS, 53, q)
        if a in lost: at += 5; c.udp(at, C, 40000 + a, DNS, 53, q)
        c.udp(at + .007, DNS, 53, C, 40000 + a, dns_r(a, f"w{a}.example.com", 0, S), ttl=60)
DX = ex(["dns"], ["unknown"], ["network", "server"], dst=DNS, port=53)
@h("DNS 질의 100번 중 2번 재시도", [N, I], None, "2% 다. UDP 질의가 가끔 사라지는 것은 있을 수 있고 재시도로 풀렸다.")
def n5_dns_2pct(c): dns(c, 100, {17, 71})
@h("DNS 질의 40번 중 1번 재시도", [N, I], None, "한 번이다.")
def n5_dns_one(c): dns(c, 40, {22})
@h("DNS 질의 40번 중 10번 재시도", [P], DX, "25% 가 5초씩 늦었다.")
def f5_dns_25pct(c): dns(c, 40, set(range(2, 40, 4)))
@h("DNS 질의 5번 중 3번 재시도", [P], DX, "수는 적지만 반이 넘는다.")
def f5_dns_few(c): dns(c, 5, {0, 2, 3})

# ── 왕복 1초가 넘는 회선 ──
NET = lambda soft=(): ex([None, "tcp", "response"], ["network"], soft, port=443)
def sat(c, rtt, syns, n=6, cp=50000):
    for a in range(n):
        k = Conn(c, cp=cp + a, rtt=rtt); t = a * 25
        k.cs(t, flags=SYN, ack=0, win=64240, opts=SYNOPT)
        for s in syns: k.cs(t + s, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=k.cn - 1)
        k.sc(t + rtt, flags=SYN | ACK, win=65160, opts=SYNOPT); k.cs(t + rtt + .0001)
        for s in syns: k.sc(t + s + rtt, seq=k.sn - 1, flags=SYN | ACK, win=65160, opts=SYNOPT, move=False); k.cs(t + s + rtt + .0001)
        t = tls13_open(k, t + rtt + max([0, *syns]) + .2); t = k.req(t + .01, rec(23, b"\x77" * 300), rec(23, b"\x66" * 1200) * 2); k.close(t + .1)
@h("왕복 1.6초, SYN 이 한 번씩 더 나감", [P], NET(), "답은 1.6초에 왔고 다시 보낸 SYN 에도 답이 따로 왔다. 사라진 것이 없다.")
def f5_rtt16_resyn(c): sat(c, 1.6, (1.0,))
@h("왕복 1.1초, SYN 은 한 번씩", [P], NET(), "다시 보낸 것이 없다. 왕복이 길 뿐이다.")
def f5_rtt11(c): sat(c, 1.1, ())
for i in ("f5_rtt16_resyn", "f5_rtt11"): TRUTH[i].update(say="왕복", not_say=r"사라|유실|답을 받지 못|답이 없")

# ── 파일 ──
def scene(fault=True, first=False):
    """웹 8연결(0~10초) 뒤에 PC 15대가 DB 에 접속 실패(20초~). first 면 반대 순서. 값: 패킷 목록, 경계 번호"""
    c = HCap(); a0, b0 = (30, 0) if first else (0, 20)
    for a in range(8): web(c, a0 + a * 1.2, 50000 + a)
    if fault:
        for a in range(15):
            k = Conn(c, f"192.0.2.{40 + a}", 51000 + a, "198.51.100.70", 1433)
            for dt in (0, 1, 3, 7): k.cs(b0 + a * .1 + dt, flags=SYN, ack=0, win=64240, opts=SYNOPT, seq=k.cn)
    c.pkts.sort(key=lambda p: p[0]); return c.pkts, next((i for i, p in enumerate(c.pkts) if p[0] >= 20), len(c.pkts))
def pcap(pk, end="<", snap=None):
    o = struct.pack(end + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snap or 262144, 1); off = []
    for t, d in pk:
        off.append(len(o)); us = round((b.BASE + t) * 1e6); x = d[:snap] if snap else d
        o += struct.pack(end + "IIII", us // 10**6, us % 10**6, len(x), len(d)) + x
    return bytearray(o), off
def blk(t, body): body += b"\0" * (-len(body) % 4); n = len(body) + 12; return struct.pack("<II", t, n) + body + struct.pack("<I", n)
def opt(c, v): return struct.pack("<HH", c, len(v)) + v + b"\0" * (-len(v) % 4)
def pcapng(pk, rich=False):
    o = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + (opt(4, b"synthetic") + opt(0, b"") if rich else b"")); off = []
    for _ in range(2 if rich else 1): o += blk(1, struct.pack("<HHI", 1, 0, 262144))
    if rich: o += blk(4, struct.pack("<HH", 1, 20) + bytes([198, 51, 100, 20]) + b"www.example.com\0" + struct.pack("<HH", 0, 0))
    for n, (t, d) in enumerate(pk):
        off.append(len(o)); us = round((b.BASE + t) * 1e6)
        o += blk(6, struct.pack("<IIIII", n % 2 if rich else 0, us >> 32, us & 0xFFFFFFFF, len(d), len(d)) + d + b"\0" * (-len(d) % 4) + (opt(1, b"note") + opt(0, b"") if rich and n % 9 == 0 else b""))
    if rich: o += blk(5, struct.pack("<III", 0, us >> 32, us & 0xFFFFFFFF)) + blk(0x80000BAD, b"\0\0\0\x01data")
    return bytearray(o), off
def forti(pk):
    out = []
    for t, d in pk:
        ts = (datetime.datetime(2026, 1, 1) + datetime.timedelta(seconds=t)).strftime("%Y-%m-%d %H:%M:%S.%f")
        s, r = ".".join(map(str, d[26:30])), ".".join(map(str, d[30:34])); sp, dp = struct.unpack("!HH", d[34:38])
        o = [f"{ts} port1 in {s}.{sp} -> {r}.{dp}: {'syn' if d[47] & 2 else 'ack'} {struct.unpack('!I', d[38:42])[0]}"]
        for i in range(0, len(d), 16):
            x = d[i:i + 16]; hx = " ".join(x[j:j + 2].hex() for j in range(0, len(x), 2))
            o.append(f"0x{i:04x}\t {hx.ljust(39)}\t" + "".join(chr(v) if 32 < v < 127 else "." for v in x))
        out.append("\n".join(o) + "\n\n")
    return out
def F(name, title, data, ext, status, partial, why, expect=None, reject=False, search=()):
    FILES[name] = (bytes(data), ext); TRUTH[name] = dict(group="파일 정상" if partial is False else "파일 손상", title=title, status=status, expect=expect, also=[], why=why, scored=True, partial=partial, reject_ok=reject, search=[list(x) for x in search])
DB = ex(["tcp"], ["unknown"], ["network", "server"], dst="198.51.100.70", port=1433)
SX = (("198.51.100.70", [I]), ("203.0.113.9", [I]))      # 못 읽은 뒤에 있을 수 있음
HX = (("198.51.100.20", ["no_problem"]), ("203.0.113.9", ["not_in_capture"]))
pk, cut = scene(); ok, _ = scene(False); fi, fcut = scene(first=True)
x, off = pcap(pk); x[off[cut] + 8:off[cut] + 12] = struct.pack("<I", 0x7FFFFFFF)
F("d5_pcap_len", "pcap 기록 길이가 깨짐, 뒤에 장애", x, ".pcap", [I], True, "깨진 곳 뒤를 읽지 못했다.", search=SX)
x, off = pcap(pk); F("d5_pcap_cut", "pcap 이 패킷 가운데서 잘림, 뒤에 장애", x[:off[cut] + 40], ".pcap", [I], True, "마지막 기록이 끝까지 없다.", search=SX)
x, off = pcap(pk); F("d5_pcap_cut_header", "pcap 이 기록 머리말 가운데서 잘림", x[:off[cut] + 9], ".pcap", [I], True, "머리말 16바이트 중 9바이트만 있다.", search=SX)
x, off = pcapng(pk); F("d5_ng_cut", "pcapng 가 블록 가운데서 잘림, 뒤에 장애", x[:off[cut] + 37], ".pcapng", [I], True, "마지막 블록이 끝까지 없다.", search=SX)
x, off = pcapng(pk); x[off[cut] + 4:off[cut] + 8] = struct.pack("<I", 7); F("d5_ng_len", "pcapng 블록 길이가 깨짐, 뒤에 장애", x, ".pcapng", [I], True, "블록 길이는 12 이상이어야 한다.", search=SX)
x, off = pcap(fi); F("d5_pcap_fault_first", "장애가 앞에 있고 뒤가 잘린 pcap", x[:off[-20] + 30], ".pcap", [P], True, "읽은 부분에서 접속 실패가 확실하다. 다 읽지 못했다는 것도 알려야 한다.", DB, search=(("198.51.100.70", ["finding"]), ("203.0.113.9", [I])))
t = forti(pk); F("d5_txt_cut", "FortiGate 로그가 패킷 가운데서 끊김, 뒤에 장애", ("".join(t[:cut]) + t[cut][:len(t[cut]) // 2]).encode(), ".txt", [I], True, "마지막 패킷의 hex 가 반만 있다.", search=SX)
t = forti(ok); q = t[30].split("\n"); q[2] = "0x0010\t zz## 00?? 1e"; t[30] = "\n".join(q); F("d5_txt_hex", "FortiGate 로그 가운데 한 패킷의 hex 가 깨짐", "".join(t).encode(), ".txt", [I], True, "그 패킷은 읽을 수 없다. 나머지는 정상이다.")
base = json.dumps(har_ := json.loads(json.dumps(p3.HAR["h3_f_v6"]))); 
F("d5_har_cut", "HAR 가 가운데서 잘림", base[:len(base) * 6 // 10].encode(), ".har", [I], True, "JSON 이 끝나지 않는다. 열지 않고 거절해도 된다.", reject=True)
hh = json.loads(json.dumps(p3.HAR["h3_n_v6_fast"]))
for n in (3, 7): hh["log"]["entries"][n] = {"startedDateTime": "bad", "request": None}
F("d5_har_entry", "HAR 요청 10개 중 2개의 기록이 깨짐", json.dumps(hh).encode(), ".har", [I], True, "두 요청은 읽을 수 없다. 거절해도 된다.", reject=True)
# 멀쩡한 파일
x, off = pcap(pk); F("g5_pcap_boundary", "패킷 경계에서 끝난 pcap", x[:off[cut]], ".pcap", [N], False, "완전한 파일이다. 뒤에 더 있었는지 알 방법이 없으니 일부만 읽었다고 하면 틀리다.", search=HX)
x, _ = pcap(ok, snap=96); F("g5_pcap_snap", "패킷마다 앞 96바이트만 저장한 pcap", x, ".pcap", [N], False, "tcpdump -s 96 으로 뜬 온전한 파일이다. 머리말은 모두 있다.", search=HX)
x, _ = pcap(ok, end=">"); F("g5_pcap_be", "빅엔디언 pcap", x, ".pcap", [N], False, "바이트 순서만 다른 온전한 파일이다.", search=HX)
other = [(i * .7, b"\x01\x80\xc2\0\0\x0e\0\0^\0S\x09\x88\xcc" + b"\x02\x07" * 30) for i in range(12)] + [(i * .9, b"\xff" * 6 + b"\0\0^\0S\x0a\x08\x06" + b"\0\x01\x08\0\x06\x04\0\x01" + b"\0\0^\0S\x0a" + bytes([192, 0, 2, 10]) + b"\0" * 6 + bytes([192, 0, 2, 1]) + b"\0" * 18) for i in range(9)]
x, _ = pcap(sorted(ok + other, key=lambda p: p[0])); F("g5_pcap_l2", "LLDP 와 ARP 가 섞인 pcap", x, ".pcap", [N], False, "IP 가 아닌 패킷은 원래 진단 대상이 아니다.", search=HX)
x, _ = pcapng(ok, rich=True); F("g5_ng_rich", "인터페이스 둘, 설명, 이름표, 통계, 모르는 블록이 있는 pcapng", x, ".pcapng", [N], False, "규격에 맞는 온전한 파일이다. 모르는 블록은 건너뛰는 것이 규격이다.", search=HX)
F("g5_txt_noise", "앞뒤에 장비 프롬프트가 있는 FortiGate 로그", ("FGT-LAB # diagnose sniffer packet any 'host 198.51.100.20' 6 0 a\ninterfaces=[any]\nfilters=[host 198.51.100.20]\n" + "".join(forti(ok)) + "\n%d packets received by filter\n0 packets dropped by kernel\n\nFGT-LAB # \n" % len(ok)).encode(), ".txt", [N], False, "터미널에서 그대로 복사한 온전한 기록이다.", search=HX)
hh = json.loads(json.dumps(p3.HAR["h3_n_v6_fast"])); hh["log"]["pages"] = [dict(id="page_1", startedDateTime="2026-01-01T00:00:00.000Z", title="www.example.com", pageTimings=dict(onLoad=900))]
for e in hh["log"]["entries"]: e.update(pageref="page_1", _priority="High", _initiator=dict(type="other"), comment="")
F("g5_har_extra", "브라우저가 붙인 항목이 있는 HAR (BOM 포함)", b"\xef\xbb\xbf" + json.dumps(hh).encode(), ".har", [N], False, "_로 시작하는 항목은 규격이 허용한다.", search=(("www.example.com", ["no_problem"]), ("nohost.example.com", ["not_in_capture"])))

# ── 신고 주소 찾기 (다른 캡처에 붙임) ──
def sx(i, *q): TRUTH[i]["search"] = [list(x) for x in q]
NOCLAIM = "문제를 찾았"
sx("n5_lp_mix", ("198.51.100.20", ["finding", I, "no_problem"], NOCLAIM), ("198.51.100.21", ["not_in_capture"]), ("198.51.100.0/24", ["finding", I, "no_problem"], NOCLAIM))
sx("n5_lp_many", ("192.0.2.32", ["finding", I, "no_problem"], NOCLAIM), ("192.0.2.3", ["not_in_capture"]), ("WWW.EXAMPLE.COM.", ["finding", I, "no_problem"], NOCLAIM))
sx("f5_lp_and_slow", ("http://www.example.com/orders", ["finding"]), ("198.51.100.20:80", ["finding"]), ("198.51.100.20:443", ["not_in_capture"]))
sx("f5_dns_25pct", ("w2.example.com", ["finding"]), ("w3.example.com", ["no_problem"]), ("198.51.100.53", ["finding"]))
sx("n5_dns_2pct", ("198.51.100.53", ["no_problem", "finding", I], NOCLAIM), ("w17.example.com", ["no_problem", "finding", I], NOCLAIM))
sx("f5_rtt11", ("198.51.100.20", ["finding"]), ("www.example.com:443", ["finding"]), ("203.0.113.1", ["not_in_capture"]))
