"""회귀용 9차 31개: 이슈 #41 ~ #48 을 정상과 장애로 나눔. 25cce4d 를 돌리기 전에 정답을 정했다.

alt 는 첫 결론이어도 되는 다른 문제, kinds 는 종류별 결론 수, find 는 [찾는 이름, 볼 것, 정답] 이다.
"""
import functools
import random
import struct

from build_scenarios import *  # noqa: F403
from holdout1 import I, N, P, dl, ex, registrar  # noqa: F401
from holdout7 import ber
from holdout8 import ISN, K, dead, ok, pick, refused

H, TRUTH = {}, {}
h = registrar(H, TRUTH)
def x(i, **k): TRUTH[i].update(k)
def U16(*a): return struct.pack("!%dH" % len(a), *a)
def base(c,n=40,web_n=8):  # 바탕이 되는 정상 통신
    for a,t in enumerate(arrivals(n,2)):
        c.udp(t,C,42000+a,DNS,53,dns_q(a+1,f'w{a}.example.com'));c.udp(t+.006,DNS,53,C,42000+a,dns_r(a+1,f'w{a}.example.com',0,S),ttl=60)
    for a in range(web_n): ok(c,a*8,ISN(a),cp=51000+a)
def qr(c,t,cp,q,r,s=DNS): c.udp(t,C,cp,s,53,q);c.udp(t+.007,s,53,C,cp,r,ttl=60)
O="198.51.100.90";R=random.Random(99)
def oks(c,n,gap,t0=0,first=0,**k):
    for a in range(n): ok(c,t0+a*gap,ISN(first+a),cp=41000+first+a,n=R.randrange(300,9000),**k)
NO=lambda port=80,dst=S: ex(["tcp"],["unknown"],["server","network"],dst=dst,port=port)
# A 캡처 끝
@h("정상 30번, 마지막 접속은 SYN 재전송 0.2초 뒤 캡처가 끝남",[N,I],None,"1.2초만 보였다. 다른 서버와의 통신은 계속된다.")
def n9_end_one(c): oks(c,30,4,sp=443);dead(c,121,ISN(80),(0,1),cp=45000,sp=443);ok(c,122.12,ISN(81),cp=45001,s=O)
@h("정상 요청 30번, 마지막 요청은 한 번 다시 보낸 뒤 캡처가 끝남",[N,I],None,"요청을 보낸 지 0.35초 만에 끝났다. 답을 볼 시간이 없었다.")
def n9_end_req(c):
    oks(c,30,4);y=K(c,ISN(80),cp=45000);t=y.open(121)+.001;q=http_req("/last");y.cs(t,q);y.cs(t+.3,q,seq=y.cn-len(q));y.sc(t+.31)
@h("정상 30번, 마지막 접속은 9초 동안 답 없음",[P],NO(443),"SYN 네 번에 답이 없고 그동안 다른 서버와는 잘 된다.")
def f9_end_dead(c): oks(c,30,4,sp=443);dead(c,121,ISN(80),(0,1,3,7),cp=45000,sp=443);[ok(c,122+a*2,ISN(81+a),cp=45001+a,s=O) for a in range(5)]
x("f9_end_dead",affected=[1],good=[30],seen_after=121)
@h("정상 40번 뒤 12번 연속 답 없음, 그대로 캡처가 끝남",[P],NO(8080),"마지막 하나는 끝에 걸렸지만 앞의 11번은 확실하다.")
def f9_end_many(c): oks(c,40,3,sp=8080);[dead(c,120+a*3,ISN(80+a),(0,1),cp=45000+a,sp=8080) for a in range(12)]
x("f9_end_many",affected=[11,12],good=[40],seen_after=120)
# B 나눈 포트
def split(c,n,bad,gap=1,step=6,srcs=(C,),sp=80):
    for a in range(n):
        t=a*step;src=srcs[a%len(srcs)]
        if a in bad: dead(c,t,ISN(3000+a),(0,),cp=30001+a*2,src=src,sp=sp);t+=gap
        ok(c,t,ISN(a),cp=30000+a*2,src=src,sp=sp,n=R.randrange(300,20000))
@h("점검 300번 중 3번 무응답, 1초 뒤 새 포트로 성공",[N],None,"1% 다. 사용자는 1초 늦었을 뿐이다. 참고로만 알린다.")
def n9_split3(c): split(c,300,{40,133,260})
@h("PC 4대가 120번 접속, 2번 무응답, 2.5초 뒤 새 포트로 성공",[N],None,"1.7% 다. 같은 PC 가 3초 안에 다시 접속해 성공했다.")
def n9_split_pcs(c): split(c,120,{33,90},2.5,srcs=[f"192.0.2.{30+a}" for a in range(4)],sp=443)
@h("접속 100번 중 20번 무응답, 1초 뒤 새 포트로 성공",[P],ex(["tcp",None],["unknown","network"],["server"]),"첫 시도 120번 중 20번이 사라졌다. 드문 일이 아니다.")
def f9_split20(c): split(c,100,set(range(2,100,5)))
x("f9_split20",affected=[20],good=[80,100])
@h("접속 200번 중 1번만 31초 동안 실패, 다시 접속하지 않음",[P],NO(),"SYN 다섯 번에 답이 없다. 한 번이지만 사용자는 접속하지 못했다.")
def f9_split_gone(c): oks(c,200,5);dead(c,401.5,ISN(900),(0,1,3,7,15),cp=47000)
x("f9_split_gone",affected=[1],good=[200],seen_after=401.5)
@h("8443 접속 3번 답 없음, 곧바로 443 은 성공",[P],NO(8443),"같은 서버라도 다른 포트의 성공은 다시 연결된 것이 아니다.")
def f9_split_other(c):
    for a in range(3): dead(c,10+a*20,ISN(900+a),(0,1),cp=47000+a,sp=8443);ok(c,12+a*20,ISN(950+a),cp=47100+a,sp=443)
    oks(c,30,4,sp=443)
x("f9_split_other",affected=[3],good=[],seen_after=10)
# C 53번
V="203.0.113.40"
def vpn(c,n,t0=.2,step=.7,back=True):
    for a in range(n):
        c.udp(t0+a*step,C,51820,V,53,b"\x04\0\0\0"+R.randbytes(120))
        if back: c.udp(t0+a*step+.03,V,53,C,51820,b"\x04\0\0\0"+R.randbytes(200),ttl=50)
@h("53번 포트로 VPN 이 계속 오감, 웹과 DNS 는 정상",[N,I],None,"막힌 것이 없다.")
def n9_vpn(c): base(c,50,20);vpn(c,150)
@h("53번 포트로 VPN 접속 시도 3개, 웹과 DNS 200번은 정상",[N],None,"읽지 못한 것은 셋뿐이고 이름 풀이는 모두 됐다.")
def n9_vpn3(c): base(c,200,20);[c.udp(100+a*5,C,51820,V,53,b"\x01\0\0\0"+R.randbytes(144)) for a in range(3)]
@h("깨진 DNS 질의 2개, 정상 질의 300번",[N],None,"이름 길이가 틀린 질의 둘이다. 나머지는 모두 답이 왔다.")
def n9_badq(c): base(c,300,10);[c.udp(200+a*9,C,60001+a,DNS,53,U16(9+a,0x0100,1,0,0,0)+b"\x3fabcd") for a in range(2)]
@h("53번 VPN 이 오가는 중에 DNS 서버가 답하지 않음",[P],ex(["dns"],["unknown"],["network","server"],dst=DNS,port=53),"앞의 40번은 됐고 뒤 15번은 두 번씩 물어도 답이 없다.")
def f9_vpn_dns(c):
    base(c,40,10);vpn(c,150)
    for a in range(15): q=dns_q(3000+a,f"late{a}.example.com");[c.udp(120+a*5+r,C,53000+a,DNS,53,q) for r in(0,2)]
    oks(c,3,3,200)
x("f9_vpn_dns",seen_after=120)
# D 요청 재전송과 느린 답
def slow(y,t,path,think,retx=True,n=900,code="200 OK"):
    q=http_req(path);y.cs(t,q)
    if retx: y.cs(t+.3,q,seq=y.cn-len(q));y.sc(t+.31)
    else: y.sc(t+.01)
    y.sc(t+.01+think,http_resp(n,code));return y.cs(t+.0101+think)
@h("연결 100번 중 10번은 답이 6초, 요청도 다시 보냄",[P],ex(["response",None],["server"]),"서버가 요청을 받은 지 6초 뒤에 답했다.")
def f9_slow_many(c):
    for a in range(100):
        if a%10==7: y=K(c,ISN(a),cp=50000+a);y.close(slow(y,y.open(a*8)+.001,"/order",6)+.05)
        else: ok(c,a*8,ISN(a),cp=50000+a)
x("f9_slow_many",affected=[10],good=[90],seen_after=56)
@h("한 연결의 요청 80번 중 8번은 답이 7초, 요청도 다시 보냄",[P],ex(["response",None],["server"]),"나머지 72번은 20ms 다.")
def f9_slow_keep(c):
    y=K(c,ISN(1));t=y.open(0)
    for a in range(80): t=slow(y,t+1,"/r",7) if a%10==4 else y.req(t+1,http_req("/a"),http_resp(700),.01)
    y.close(t+.1)
x("f9_slow_keep",affected=[1])
@h("연결 100번 중 2번은 요청을 다시 보냈지만 답은 빠름",[N,I],None,"0.3초 늦었을 뿐이다.")
def n9_req_retx(c):
    for a in range(100):
        if a in(20,71): y=K(c,ISN(a),cp=50000+a);y.close(slow(y,y.open(a*5)+.001,"/a",.33)+.05)
        else: ok(c,a*5,ISN(a),cp=50000+a)
@h("롱 폴링 wait=25 에서 요청을 다시 보냄",[N,I],None,"25초를 채우면 204 다. 요청 재전송은 느린 답과 관계없다.")
def n9_lp_retx(c):
    y=K(c,ISN(1));t=y.open(0)
    for a in range(8):
        q=http_req("/messages/poll?wait=25");t+=.1;y.cs(t,q)
        if a%2: y.cs(t+.3,q,seq=y.cn-len(q))
        y.sc(t+.31);y.sc(t+25.01,b"HTTP/1.1 204 No Content\r\n\r\n");t=y.cs(t+25.0101)
    y.close(t+.1);oks(c,20,9,first=100)
# E slow_connect 의 숫자
def late(c,n,bad,fixed,step=4):
    for a in range(n): ok(c,a*step,ISN(a),late=(0,1) if a in bad else (),cp=50000 if fixed else 50000+a,n=R.randrange(300,30000))
SC=ex(["tcp",None],["network","unknown"],["server"])
@h("접속 80번 중 20번 첫 SYN 유실",[P],SC,"늦지 않은 접속은 60번이다.")
def f9_sc80(c): late(c,80,pick(80,20,5),False)
x("f9_sc80",affected=[20],good=[60])
@h("고정 포트 접속 60번 중 18번 첫 SYN 유실",[P],SC,"늦지 않은 접속은 42번이다.")
def f9_sc_fixed(c): late(c,60,pick(60,18,6),True)
x("f9_sc_fixed",affected=[18],good=[42])
# F 도중에 끊긴 UDP (#41)
def poll(c,n,bad,port,step=5,cp=None,q=None,r=None,s=S):
    for a in range(n):
        sp=cp or 43000+a;c.udp(a*step,C,sp,s,port,(q or (lambda a:ber(a,False)))(a))
        if a not in bad: c.udp(a*step+.006,s,port,C,sp,(r or (lambda a:ber(a,True)))(a),ttl=60)
UD=lambda port:ex([None,"response"],["unknown"],["network","server"],port=port)
@h("SNMP 120번, 포트가 매번 다름, 81번째부터 답 없음",[P],UD(161),"앞의 80번은 6ms 에 답했다. 뒤 40번은 하나도 없다.")
def f9_snmp_stop(c): poll(c,120,set(range(80,120)),161);oks(c,3,3,605)
x("f9_snmp_stop",seen_after=400)
rad=lambda code:lambda a:bytes([code,a%256])+U16(20)+bytes((a*7+k)%256 for k in range(16))
@h("RADIUS 100번, 고정 포트, 71번째부터 답 없음",[P],UD(1812),"인증 요청은 답이 있어야 한다. 앞의 70번은 답이 왔다.")
def f9_radius_stop(c): poll(c,100,set(range(70,100)),1812,cp=43000,q=rad(1),r=rad(2));oks(c,3,3,505)
x("f9_radius_stop",seen_after=350)
@h("SNMP 300번 중 가운데 60번만 답 없음",[P],UD(161),"5분 동안 끊겼다가 돌아왔다.")
def f9_snmp_hole(c): poll(c,300,set(range(100,160)),161,cp=43000)
x("f9_snmp_hole",seen_after=500)
@h("SNMP 200번 중 2번만 답 없음, 떨어져 있음",[N,I],None,"UDP 는 가끔 사라진다. 다음 조회는 됐다.")
def n9_snmp2(c): poll(c,200,{60,141},161,cp=43000)
@h("SNMP 100번, 마지막 요청 직후 캡처가 끝남",[N,I],None,"답을 볼 시간이 없었다.")
def n9_snmp_end(c): poll(c,100,{99},161,cp=43000)
@h("음성 통화가 끝나며 한쪽이 먼저 멈춤",[N,I],None,"20ms 마다 오가다 상대가 끊었고 이쪽은 0.3초 더 보냈다. 통화가 끝난 것이다.")
def n9_voip(c):
    p=lambda a,z:b"\x80\0"+U16(a)+struct.pack("!II",a*160,z)+b"\xd5"*160
    for a in range(1500):
        c.udp(a*.02,C,16384,"198.51.100.30",16390,p(a,1))
        if a<1485: c.udp(a*.02+.01,"198.51.100.30",16390,C,16384,p(a,2),ttl=60)
    oks(c,4,3,31)
# G SERVFAIL 묶기 (#42)
def sf(c,n,t0,srv=DNS,tag="sf",step=1.1):
    for a in range(n): q=dns_q(4000+a,f"{tag}{a}.example.com");qr(c,t0+a*step,54000+a,q,dns_r(4000+a,f"{tag}{a}.example.com",2),s=srv)
DN=lambda srv:ex(["dns"],["server"],["unknown"],dst=srv,port=53)
@h("이름 80개에 SERVFAIL, DB 접속 7번 거절",[P],DN(DNS),"문제가 둘이다. SERVFAIL 은 결론 하나로 묶이고 거절도 목록에 있어야 한다.")
def f9_sf80(c): base(c,40,10);sf(c,80,20);[refused(c,30+a*9,ISN(800+a),cp=52000+a,sp=1433) for a in range(7)]
x("f9_sf80",alt=ex(["tcp"],["server"],["unknown"],port=1433),kinds={"dns_servfail":1,"tcp_refused":1})
D2="198.51.100.54"
@h("DNS 서버 두 대가 각각 이름 15개에 SERVFAIL",[P],DN(DNS),"서버마다 결론 하나다.")
def f9_sf_two(c): base(c,30,10);sf(c,15,20,DNS,"a");sf(c,15,40,D2,"b")
x("f9_sf_two",alt=DN(D2),kinds={"dns_servfail":2})
@h("검색 접미사 때문에 없는 이름 30개, 곧 올바른 이름으로 성공",[N,I],None,"NXDOMAIN 뒤 바로 다음 이름이 풀린다. 흔한 동작이다.")
def n9_nx(c):
    base(c,30,10)
    for a in range(30): q=dns_q(5000+a,f"w{a}.corp.example.com");qr(c,a*2+.4,55000+a,q,dns_r(5000+a,f"w{a}.corp.example.com",3));q=dns_q(5100+a,f"w{a}.example.com");qr(c,a*2+.41,55100+a,q,dns_r(5100+a,f"w{a}.example.com",0,S))
# H 이름 찾기 (#43)
def names(c,slow=None):
    for a in range(60):
        nm="order.example.com" if a==33 else f"p{a}.example.com";q=dns_q(6000+a,nm);t=a*3;c.udp(t,C,56000+a,DNS,53,q)
        if nm==slow: t+=5;c.udp(t,C,56000+a,DNS,53,q)
        c.udp(t+.006,DNS,53,C,56000+a,dns_r(6000+a,nm,0,S if a%2 else O),ttl=60)
@h("order 이름만 5초 늦게 풀리고, 같은 IP 의 8443 은 거절",[P],ex(["tcp"],["server"],["unknown"],port=8443),"전체의 첫 결론은 거절이다. order 를 찾으면 이름 풀이 지연이 먼저다.")
def f9_name_slow(c): names(c,"order.example.com");[refused(c,20+a*8,ISN(700+a),cp=52000+a,sp=8443) for a in range(9)]
x("f9_name_slow",find=[["order.example.com","first","dns_slow"]],affected=[9])
@h("이름은 바로 풀렸고 그 서버의 443 이 거절",[P],ex(["tcp"],["server"],["unknown"],port=443),"order 를 찾으면 이어지는 접속 거절을 알려야 한다.")
def f9_name_refused(c): names(c);[refused(c,99.1+a*4,ISN(700+a),cp=52000+a,sp=443) for a in range(8)]
x("f9_name_refused",find=[["order.example.com","first","tcp_refused"],["p2.example.com","result",["no_problem"]]],affected=[8])
@h("모두 정상, 이름으로 찾기",[N],None,"찾아도 문제가 없다고 해야 한다.")
def n9_name_ok(c): names(c);oks(c,20,8)
x("n9_name_ok",find=[["order.example.com","result",["no_problem"]],["none.example.com","result",["not_in_capture"]]])


def _seeded(name, fn):
    """무작위 값이 부르는 순서와 상관없이 늘 같게 한다."""
    @functools.wraps(fn)
    def run(cap):
        R.seed(name)
        fn(cap)
    return run


for _i in list(H):
    H[_i] = _seeded(_i, H[_i])
