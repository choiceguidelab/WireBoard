"""회귀용 10차 30개: 짧은 재현, 롱 폴링, UDP 의 드문 무응답, 오류가 섞인 캡처. 15dbcbc 를 보기 전에 정답을 정했다.

must 는 모두 찾아야 하는 문제(어느 것이 먼저여도 됨), extra_ok 는 말해도 되는 것, count 와 n 은 받는 횟수다.
"""
import random
import struct

import holdout9
from build_scenarios import *  # noqa: F403
from holdout1 import I, N, P, ex, registrar
from holdout7 import ber
from holdout8 import ISN, K, dead, ok, pick, pull, refused
from holdout9 import O, oks, qr, vpn

H, TRUTH = {}, {}
h = registrar(H, TRUTH)
R = random.Random(1)
def x(i,**k): TRUTH[i].update(k)
SV=[f"198.51.100.{101+a}" for a in range(6)];PC=[f"192.0.2.{41+a}" for a in range(5)]
def bg(c,secs,n,t0=0,dns=True):
    """여러 PC 의 정상 웹·API 통신과 이름 풀이"""
    ts=sorted(R.uniform(0,secs*.96) for _ in range(n))
    for a,t in enumerate(ts):
        t+=t0;p,s=PC[a%5],SV[R.randrange(6)];cp=20000+a
        if dns and a%3==0: nm=f"svc{a}.example.com";c.udp(t,p,cp,DNS,53,dns_q(a+1,nm));c.udp(t+.009,DNS,53,p,cp,dns_r(a+1,nm,0,s),ttl=60);t+=.012
        if a%2: tls_web(c,t,cp,p,s,isn=ISN(20000+a),n=R.randrange(2,12))
        else: ok(c,t,ISN(20000+a),cp=cp,src=p,s=s,n=R.randrange(200,15000))
E=lambda stage,side,soft=(),dst=S,port=80,**k:{**ex(list(stage),[side],soft,dst=dst,port=port),**k}
NOA=lambda dst=S,port=443,**k:E(["tcp"],"unknown",["server","network"],dst,port,**k)
REF=lambda dst,port,**k:E(["tcp"],"server",["unknown"],dst,port,**k)
SLOW=lambda dst,port=80,**k:E(["response",None],"server",[],dst,port,**k)
SF=lambda dst=DNS,**k:E(["dns"],"server",["unknown"],dst,53,**k)
H5=lambda dst,port=80,**k:E(["response"],"server",[],dst,port,**k)
UDPX=lambda port,dst=S,**k:E([None,"response"],"unknown",["network","server"],dst,port,**k)
# ── 짧은 재현 ──
@h("다른 통신은 정상, 새 서버 접속만 SYN 두 번에 답 없음, 2.4초에 멈춤",[P,I],NOA(),"재현하고 바로 멈춘 캡처다. 이 서버로 성공한 적이 없다.")
def f10_repro(c): bg(c,42.4,60);dead(c,40,ISN(1),(0,1),cp=50001,sp=443);ok(c,42.3,ISN(2),cp=50002,s=O)
@h("브라우저가 연 6개가 모두 답 없음, 2초에 멈춤",[P,I],NOA(),"여섯 개 모두 SYN 을 두 번씩 보냈다.")
def f10_repro6(c): bg(c,32,45);[dead(c,30+a*.012,ISN(1+a),(0,1),cp=50001+a,sp=443) for a in range(6)];ok(c,31.9,ISN(9),cp=50012,s=O)
@h("이름은 풀렸는데 접속에 답 없음, 2.7초에 멈춤",[P,I],NOA(),"DNS 는 정상이고 접속만 안 된다.")
def f10_repro_dns(c): bg(c,22.7,30);qr(c,19.98,50001,dns_q(900,"erp.example.com"),dns_r(900,"erp.example.com",0,S));dead(c,20,ISN(1),(0,1),cp=50001,sp=443);ok(c,22.6,ISN(2),cp=50002,s=O)
@h("443 은 되는데 8443 은 SYN 두 번에 답 없음, 1.8초에 멈춤",[P,I],NOA(port=8443),"다른 포트의 성공은 이 접속의 성공이 아니다.")
def f10_repro_port(c): oks(c,12,2,sp=443);dead(c,25,ISN(900),(0,1),cp=50001,sp=8443);ok(c,26.7,ISN(901),cp=50002,sp=443)
@h("새 서버에 SYN 하나를 보낸 지 0.4초에 캡처가 끝남",[N,I],None,"다시 보내지도 않았다. 볼 시간이 없었다.")
def n10_one_syn(c): bg(c,30,45);dead(c,30,ISN(1),(0,),cp=50001,sp=443);ok(c,30.3,ISN(2),cp=50002,s=O)
@h("20번 되던 서버, 마지막 접속만 재전송 뒤 1.6초에 끝남",[N,I],None,"앞에서 계속 됐다. 정상 재전송일 수 있다.")
def n10_prior(c): oks(c,20,2,sp=443);dead(c,41,ISN(900),(0,1),cp=50001,sp=443);ok(c,42.5,ISN(901),cp=50002,s=O)
@h("처음 접속은 SYN 두 번째에 연결되고 곧 캡처가 끝남",[N,I],None,"1초 늦게 연결돼 답까지 받았다. 한 번뿐이다.")
def n10_late_ok(c): bg(c,20,30);ok(c,18.2,ISN(1),late=(0,1),cp=50001,sp=443);ok(c,19.8,ISN(2),cp=50002,s=O)
# ── 롱 폴링 ──
def hang(c,t,path,secs,cp=50001,first=0,s=S):
    y=K(c,ISN(cp),cp=cp,s=s);t=y.open(t)
    for a in range(first): t=y.req(t+.3,http_req("/api/me"),http_resp(300))
    y.cs(t+.01,http_req(path));y.sc(t+.02);[ok(c,t+z,ISN(5000+cp+z),cp=53000+z,s=O) for z in range(2,secs,3)];ok(c,t+secs-.1,ISN(4999),cp=53900,s=O)
@h("첫 롱 폴링(timeout=60)을 20초 기다리는 중에 캡처가 끝남",[N,I],None,"60초까지 기다리기로 한 요청이다.")
def n10_lp60(c): bg(c,25,30);hang(c,5,"/events/poll?timeout=60",20)
@h("첫 롱 폴링(timeoutMs=30000)을 12초 기다리는 중에 끝남",[N,I],None,"밀리초로 적었다. 아직 30초가 되지 않았다.")
def n10_lpms(c): bg(c,18,24);hang(c,5,"/notifications/poll?timeoutMs=30000",12)
@h("빠른 요청 5번 뒤 첫 롱 폴링(wait=45)을 18초 기다리는 중에 끝남",[N,I],None,"같은 연결의 앞 요청은 모두 바로 답을 받았다.")
def n10_lpkeep(c): bg(c,25,30);hang(c,4,"/chat/updates?wait=45",18,first=5)
@h("롱 폴링 wait=10 에 45초 동안 답이 없음",[P,I],E(["response",None],"server",["unknown"]),"적힌 시간의 네 배를 넘겼다.")
def f10_lp_dead(c): bg(c,52,60);hang(c,5,"/events/poll?wait=10",45)
@h("보고서 요청에 25초 동안 답이 없음",[P],E(["response",None],"server",["unknown"]),"기다려 달라는 표시가 없다. 서버는 요청을 받았다고 했다.")
def f10_hang(c): bg(c,32,40);hang(c,5,"/report/daily",25)
# ── UDP 드문 무응답 ──
def snmp(c,n,bad,split,k=3,port=161,step=6,s=S,src=C):
    for a in range(n):
        sp=43000+a if split else 43000;t=a*step
        for r in range(k if a in bad else 1): c.udp(t+r,src,sp,s,port,ber(a,False))
        if a not in bad: c.udp(t+.006,s,port,src,sp,ber(a,True),ttl=60)
@h("SNMP 150번, 포트가 매번 다름, 하나만 세 번 모두 답 없음",[N],None,"0.7% 다. 다음 조회는 됐다.")
def n10_snmp_split(c): snmp(c,150,{70},True)
@h("SNMP 200번, 고정 포트, 떨어진 2개만 답 없음",[N],None,"1% 다.")
def n10_snmp_fixed(c): snmp(c,200,{50,140},False)
@h("NTP 100번, 포트가 매번 다름, 하나만 두 번 답 없음",[N],None,"1% 다.")
def n10_ntp(c):
    for a in range(100):
        for r in range(2 if a==40 else 1): c.udp(a*64+r*2,C,44000+a,"198.51.100.23",123,b"\x23"+b"\0"*39+struct.pack("!II",a+1,r))
        if a!=40: c.udp(a*64+.007,"198.51.100.23",123,C,44000+a,b"\x24\x02"+b"\0"*22+struct.pack("!II",a+1,0)+b"\0"*14,ttl=60)
BAD14=set(range(7,200,14))
@h("SNMP 200번, 고정 포트, 흩어진 14개가 답 없음",[P],UDPX(161),"7% 다. 드문 일이 아니다.")
def f10_snmp_fixed(c): snmp(c,200,BAD14,False)
x("f10_snmp_fixed",count=[14,42])
@h("SNMP 200번, 포트가 매번 다름, 흩어진 14개가 답 없음",[P],UDPX(161),"7% 다. 포트만 다를 뿐 위와 같다.")
def f10_snmp_split(c): snmp(c,200,BAD14,True)
x("f10_snmp_split",count=[14,42])
# ── HTTP·DNS 오류 ──
def http(c,s,n,codes,t0=0,step=2,cp=47000,port=80,src=C):
    for a in range(n):
        y=K(c,ISN(cp+a),cp=cp+a,s=s,sp=port,src=src);t=y.req(y.open(t0+a*step)+.001,http_req(f"/api/{a}"),http_resp(120,codes(a)));y.close(t+.05)
def mixed(i,title,must,why,extra_ok=(),kinds=None):
    def d(f): f.__name__=i;h(title,[P],must[0],why)(f);x(i,must=must,extra_ok=list(extra_ok),**({"kinds":kinds} if kinds else {}));return f
    return d
A1,A2,A3=SV[0],SV[1],SV[2]
@mixed("f10_http_two","서버 두 대가 서로 다른 5xx",[H5(A1,n=[12]),H5(A2,n=[9])],"한 대는 30번 중 12번 503, 다른 한 대는 27번 중 9번 500 이다. 셋째 서버는 정상이다.",kinds={"http_error":2})
def _(c): http(c,A1,30,lambda a:"503 Service Unavailable" if a%5<2 else "200 OK");http(c,A2,27,lambda a:"500 Internal Server Error" if a%3==1 else "200 OK",.7,cp=48000);http(c,A3,20,lambda a:"200 OK",.3,cp=49000)
@mixed("f10_http_502","한 서버는 502, 다른 서버는 404 가 많음",[H5(A1,n=[10])],"404 는 없는 주소를 물은 것이라 장애가 아니다.",kinds={"http_error":1})
def _(c): http(c,A1,25,lambda a:"502 Bad Gateway" if a>=15 else "200 OK");http(c,A2,40,lambda a:"404 Not Found" if a%4 else "200 OK",.7,cp=48000)
@h("404, 401, 304 가 섞인 정상 웹",[N,I],None,"401 뒤에는 로그인해 200 을 받는다. 서버 장애가 아니다.")
def n10_http4xx(c): http(c,A1,40,lambda a:["200 OK","401 Unauthorized","200 OK","404 Not Found","200 OK"][a%5]);bg(c,60,40)
def dnserr(c,n,rc,tag,t0,srv=DNS,step=1.3,cp=57000,src=C):
    for a in range(n): nm=f"{tag}{a}.example.com";c.udp(t0+a*step,src,cp+a,srv,53,dns_q(3000+a,nm));c.udp(t0+a*step+.008,srv,53,src,cp+a,dns_r(3000+a,nm,rc),ttl=60)
@mixed("f10_dns_mix","한 DNS 서버가 이름 12개는 SERVFAIL, 8개는 REFUSED",[SF(n=[12],kind="dns_servfail"),SF(n=[8],kind="dns_refused")],"종류마다 결론 하나다.",kinds={"dns_servfail":1,"dns_refused":1})
def _(c): bg(c,60,45);dnserr(c,12,2,"sv",10);dnserr(c,8,5,"rf",30,cp=58000)
@mixed("f10_dns_http","둘째 DNS 서버의 REFUSED 와 웹 서버의 503",[SF("198.51.100.54",n=[9]),H5(A3,n=[11])],"서로 다른 두 문제다.",kinds={"dns_refused":1,"http_error":1})
def _(c): bg(c,60,45);dnserr(c,9,5,"in",5,"198.51.100.54");http(c,A3,22,lambda a:"503 Service Unavailable" if a%2 else "200 OK",1,2.2)
# ── 섞인 실제 같은 캡처 ──
DB,FS,SW="198.51.100.120","198.51.100.121","198.51.100.122"
@mixed("f10_mix_office","DB 거절, 느린 업무 웹, DNS SERVFAIL",[REF(DB,1433,n=[8]),SLOW(S,n=[10]),SF(n=[6],kind="dns_servfail")],"PC 5대의 정상 통신 150건에 세 문제가 섞였다.")
def _(c):
    bg(c,150,150);[refused(c,20+a*9,ISN(100+a),cp=51000+a,s=DB,sp=1433,src=PC[a%2]) for a in range(8)]
    for a in range(24): y=K(c,ISN(200+a),cp=52000+a,src=PC[2]);t=y.open(10+a*5.7);y.close(y.req(t+.001,http_req("/erp"),http_resp(4000),R.uniform(4.5,6) if a%12<5 else .02)+.05)
    dnserr(c,6,2,"hr",70,src=PC[3])
@mixed("f10_mix_file","파일 서버 무응답, 손실이 큰 내려받기",[NOA(FS,445,n=[9]),E([None,"response"],"network",[],S,80)],"PC 3대가 파일 서버에 접속하지 못하고, 다른 PC 의 내려받기는 5% 가 다시 왔다.")
def _(c):
    bg(c,120,110);[dead(c,15+a*10,ISN(100+a),(0,1,3),cp=51000+a,s=FS,sp=445,src=PC[a%3]) for a in range(9)]
    for a in range(6): pull(c,10+a*15,ISN(200+a),500,pick(500,25,a),cp=52000+a,src=PC[4])
@mixed("f10_mix_tls","TLS 거절, 503, 드문 SYN 재전송",[E(["tls"],"server",["unknown"],A2,8443,n=[7]),H5(S,n=[9])],"SYN 재전송 두 번은 문제가 아니다.",kinds={"http_error":1,"tls_alert":1})
def _(c):
    bg(c,120,120);[ok(c,30+a*41,ISN(300+a),late=(0,1),cp=53000+a,s=SV[4],src=PC[1]) for a in range(2)]
    for a in range(7):
        y=K(c,ISN(100+a),8443,cp=51000+a,s=A2,src=PC[0]);t=y.cs(y.open(12+a*14)+.0005,client_hello());y.sc(t+.01);y.sc(t+.011,alert(2,40));y.sc(t+.0111,flags=FIN|ACK);y.cs(t+.0112);y.cs(t+.0113,flags=FIN|ACK);y.sc(t+.0213)
    http(c,S,30,lambda a:"503 Service Unavailable" if 10<=a<19 else "200 OK",5,3.5,cp=52000,src=PC[2])
@mixed("f10_mix_ops","SNMP 중단, 느린 DNS 서버, 방화벽 관리 포트 거절",[UDPX(161,SW,n=[25,75]),E(["dns"],"unknown",["server","network"],"198.51.100.54",53),REF(DB,22,n=[5])],"스위치가 도중부터 SNMP 에 답하지 않는다. 둘째 DNS 서버의 답은 4초 걸린다.")
def _(c):
    bg(c,300,130);snmp(c,60,set(range(35,60)),False,k=3,step=5,s=SW,src=PC[0]);[refused(c,40+a*30,ISN(100+a),cp=51000+a,s=DB,sp=22,src=PC[1]) for a in range(5)]
    for a in range(12): nm=f"far{a}.example.com";c.udp(20+a*20,PC[3],57000+a,"198.51.100.54",53,dns_q(3000+a,nm));c.udp(24.1+a*20,"198.51.100.54",53,PC[3],57000+a,dns_r(3000+a,nm,0,S),ttl=60)
@mixed("f10_mix_noise","접속 거절 하나에 정상 잡음이 많음",[REF(DB,3306,n=[10])],"VPN, 롱 폴링, 404, 끝에 걸린 SYN 은 문제가 아니다.",kinds={"tcp_refused":1})
def _(c):
    bg(c,100,110);vpn(c,120);[refused(c,10+a*8,ISN(100+a),cp=51000+a,s=DB,sp=3306,src=PC[2]) for a in range(10)]
    http(c,A1,20,lambda a:"404 Not Found" if a%2 else "200 OK",3,4,cp=52000,src=PC[3]);hang(c,82,"/events/poll?timeout=60",18,cp=54000);dead(c,99.8,ISN(900),(0,),cp=55000,s=SV[5],src=PC[1])
@mixed("f10_mix_repro","느린 서버가 있고, 끝에 새 서버 접속을 재현하다 멈춤",[SLOW(S,n=[9])],"느린 답이 확실한 문제다. 끝의 무응답은 판단 불가로 함께 알려도 된다.",extra_ok=[NOA(DB,443)])
def _(c):
    bg(c,92.5,100)
    for a in range(15): y=K(c,ISN(200+a),cp=52000+a,src=PC[2]);t=y.open(4+a*5);y.close(y.req(t+.001,http_req("/order"),http_resp(3000),5.2 if a%5<3 else .02)+.05)
    dead(c,90,ISN(1),(0,1),cp=50001,sp=443,s=DB,src=PC[0]);ok(c,92.4,ISN(2),cp=50002,s=O)
@h("정상 잡음만 많은 사무실 캡처",[N,I],None,"SYN 재전송 1번, DNS 재시도 1번, SNMP 유실 1번, 404, 끝난 롱 폴링, VPN 이 있지만 장애는 없다.")
def n10_mix(c):
    bg(c,200,220);vpn(c,150);ok(c,50,ISN(300),late=(0,1),cp=53000,s=SV[4],src=PC[1]);snmp(c,33,{12},True,s=SW,src=PC[0]);http(c,A1,20,lambda a:"404 Not Found" if a%2 else "200 OK",3,4,cp=52000,src=PC[3])
    q=dns_q(7000,"once.example.com");c.udp(90,PC[2],59000,DNS,53,q);c.udp(92,PC[2],59000,DNS,53,q);c.udp(92.007,DNS,53,PC[2],59000,dns_r(7000,"once.example.com",0,S),ttl=60)
    y=K(c,ISN(400),cp=54000);t=y.open(20)
    for a in range(5): t=y.req(t+.1,http_req("/events/poll?timeout=30"),b"HTTP/1.1 204 No Content\r\n\r\n",30)
    y.close(t+.1)
@h("정상 PC 5대의 사무실 캡처, 문제 없음",[N],None,"재전송도 오류도 없다.")
def n10_office(c): bg(c,180,260)


def _seeded(name, fn):
    """무작위 값이 부르는 순서와 상관없이 늘 같게 한다."""
    def run(cap):
        R.seed(name)
        holdout9.R.seed(name)
        fn(cap)
    return run


for _i in list(H):
    H[_i] = _seeded(_i, H[_i])
