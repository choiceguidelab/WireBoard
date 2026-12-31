# -*- coding: utf-8 -*-
"""왕복 시간·손실률·멈춘 시간을 바꿔 가며 훑는 시험. 손실을 놓치는지와 거짓 경보를 함께 잰다.

전송은 TCP 가 하는 대로 만든다: 받는 쪽은 빈자리를 보면 중복 ACK 를 보내고, 보내는 쪽은 그것을 받은 뒤
(왕복 한 번 뒤) 다시 보낸다. 캡처 지점은 클라이언트다.
"""
import random

import pytest
from test_diagnosis import ACK, C, GET, OK200, PSH, RST, S, Cap, Conn, only, web

MSS = 1460


@pytest.fixture
def run():
    """HTTP 를 거치지 않고 파서와 진단을 바로 부른다. 응답 형태와 증거 연결은 test_diagnosis.py 가 확인한다."""
    from services.diagnosis import diagnose
    from services.normalizer import SessionNormalizer
    from services.parser.pcap_parser import PcapParser
    from store.session_store import ParsedCapture

    def _run(cap):
        parser = PcapParser()
        sessions, pkts = SessionNormalizer().normalize(*parser.parse(cap.bytes()))
        out = diagnose(ParsedCapture(sessions=sessions, source_type="pcap", packet_map=pkts,
                                     capture_stats=parser.capture_stats))
        for f in out["findings"]:
            for e in f["evidence"]:
                assert 0 <= e["packet_index"] < len(pkts[e["session_id"]])
        return out
    return _run


RTTS = [.001, .005, .018, .03, .08, .2]


def transfer(way, rtt, n=1500, loss=0.0, window=20, stalls=(), stall=0.0, reorder=0, ids="count", seed=1, cap=None,
             finish=True, sp=50000):
    """n 조각을 창 단위로 보낸다. way: down=서버가 보냄, up=클라이언트가 보냄.

    down 의 손실은 캡처 지점 앞에서 사라져 빈자리로, up 의 손실은 같은 조각이 두 번 보이는 것으로 나타난다.
    reorder: 이만큼 뒤로 밀린 조각이 섞인다. ids: count=보낸 순서대로, zero=항상 0.
    """
    rnd = random.Random(seed)
    cap = cap or Cap()
    c = Conn(cap, dp=80, rtt=rtt, sp=sp)
    t = rtt * 1.5
    c.c(t, GET)
    t += rtt * 1.2
    down, step = way == "down", min(2e-5, rtt / (window * 4))
    me, peer = (S, 80), (C, c.sp)
    if not down:
        me, peer = peer, me
    base = c.ss if down else c.cs
    ack = c.cs if down else c.ss
    ident = [100]
    lost = set(rnd.sample(range(5, n - window), int(n * loss))) | set(stalls)

    def ip_id():
        ident[0] += 1
        return 0 if ids == "zero" else ident[0]

    def data(at, k, i):
        cap.tcp(at, *me, *peer, ACK, base + k * MSS, ack, bytes(MSS), ttl=60 if down else 64, ipid=i)

    def acks(at, k):
        cap.tcp(at, *peer, *me, ACK, ack, base + k * MSS, ttl=64 if down else 60)

    k = 0
    while k < n:
        block = list(range(k, min(k + window, n)))
        sent = [(j, t + x * step, ip_id()) for x, j in enumerate(block)]
        if reorder and len(block) > reorder + 1:        # 한 조각이 몇 조각 뒤에 도착
            j, _, i = sent[1]
            sent[1] = (j, t + (1 + reorder) * step + step / 2, i)
        got, high = set(), k
        back = 0 if down else rtt                       # 받는 쪽의 ACK 가 캡처에 보일 때까지
        for j, at, i in sorted(sent, key=lambda x: x[1]):
            if not (down and j in lost):
                data(at, j, i)
            if j not in lost:
                got.add(j)
                while high in got:
                    high += 1
            acks(at + back + step / 10, high) if j not in lost else None
        t += len(block) * step + back
        for j in [j for j in block if j in lost]:
            t += (stall if j in stalls else 0) + (rtt if down else step)
            data(t, j, ip_id())
            got.add(j)
            while high in got:
                high += 1
            t += back + step
            acks(t, high)
        t += rtt
        k += len(block)
    if down:
        c.ss = base + n * MSS
    else:
        c.cs = base + n * MSS
        c.s(t, OK200)
    if finish:
        c.close(t + rtt)
    return cap, c, t


def kinds(out):
    return {f["kind"] for f in out["findings"] if f["category"] == "failure"}


@pytest.mark.parametrize("way", ["down", "up"])
@pytest.mark.parametrize("rtt", RTTS)
@pytest.mark.parametrize("ids", ["count", "zero"])
class TestLossSweep:
    @pytest.mark.parametrize("loss", [.03, .06, .1])
    def test_loss_is_found(self, run, way, rtt, ids, loss):
        out = run(transfer(way, rtt, loss=loss, ids=ids)[0])
        assert kinds(out) == {"packet_loss"}, out["findings"]
        assert out["findings"][0]["side"] == "network"

    @pytest.mark.parametrize("loss", [0, .005, .01])
    def test_little_loss_is_not_a_problem(self, run, way, rtt, ids, loss):
        assert run(transfer(way, rtt, loss=loss, ids=ids)[0])["status"] == "no_problem_found"


@pytest.mark.parametrize("rtt", RTTS)
class TestReorderSweep:
    @pytest.mark.parametrize("depth", [1, 2, 5, 12])
    @pytest.mark.parametrize("ids", ["count", "zero"])
    def test_reordering_is_never_loss(self, run, rtt, depth, ids):
        """중복 ACK 가 3개를 넘게 나올 만큼 밀려도 왕복 한 번보다 빨리 오면 손실이 아니다."""
        assert run(transfer("down", rtt, reorder=depth, ids=ids)[0])["status"] == "no_problem_found"

    def test_reordering_later_than_a_round_trip(self, run, rtt):
        """왕복보다 늦게 와도 IP ID 가 먼저 보낸 것임을 말해 주면 순서 바뀜이다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=rtt); c.c(rtt * 2, GET); t = rtt * 4
        for i in range(400):
            t += rtt / 4
            late = t + rtt * 1.6 if i % 8 == 3 else t
            cap.tcp(late, S, 80, C, c.sp, ACK, c.ss, c.cs, bytes(1000), ttl=60, ipid=500 + i); c.ss += 1000
        c.c(t + rtt * 3, flags=ACK); c.close(t + rtt * 4)
        assert "packet_loss" not in kinds(run(cap))


@pytest.mark.parametrize("way", ["down", "up"])
@pytest.mark.parametrize("rtt", [.001, .03, .2])
class TestStallSweep:
    @pytest.mark.parametrize("stall,times,bad", [(.3, 5, False), (1.2, 4, True), (3, 1, True), (3, 5, True), (12, 1, True)])
    def test_time_lost_waiting(self, run, way, rtt, stall, times, bad):
        """재전송은 0.3% 이하지만 기다린 시간이 길면 문제다."""
        cap, _, _ = transfer(way, rtt, stalls=[300 + 100 * i for i in range(times)], stall=stall)
        out = run(cap)
        assert out["status"] == ("problem" if bad else "no_problem_found"), out["findings"]
        if bad:
            f = only(out)
            assert f["kind"] == "loss_stall" and f["side"] == "network"
            assert f"{times}번" in f["title"]
            assert float(f["title"].split("모두 ")[1].split("초")[0]) == pytest.approx(stall * times, abs=times * (rtt * 3 + .05))

    def test_blackout_before_the_capture_point(self, run, way, rtt):
        """받는 쪽 캡처: 끊긴 동안 다시 보낸 조각은 안 보이고, 순번이 이어진 채 IP ID 만 건너뛴다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=rtt); t = rtt * 2; c.c(t, GET); t += rtt * 1.2; ident = 100
        for i in range(400):
            t += .001 + (6 if i == 250 else 0); ident += 5 if i == 250 else 1
            c.s(t, bytes(MSS), ipid=ident)
        c.close(t + .1)
        assert only(run(cap))["kind"] == "loss_stall"

    def test_blackout_seen_by_sequence(self, run, way, rtt):
        """IP ID 가 없어도, 확인 패킷의 순번이 본 데이터보다 앞서면 못 본 데이터가 있었다는 뜻이다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=rtt); t = rtt * 2; c.c(t, GET); t += rtt * 1.2
        for i in range(400):
            t += .001 + (6 if i == 250 else 0)
            if i == 250:
                cap.tcp(t - 1, S, 80, C, c.sp, ACK, c.ss + 20 * MSS, c.cs, ttl=60, ipid=0)
            c.s(t, bytes(MSS), ipid=0)
        c.close(t + .1)
        assert only(run(cap))["kind"] == "loss_stall"

    def test_idle_application_is_not_a_stall(self, run, way, rtt):
        """보낼 것이 없어 쉰 시간은 손실 때문에 멈춘 시간이 아니다."""
        cap, c, t = transfer(way, rtt, finish=False)
        for i in range(5):
            t += 20; c.c(t, GET); c.s(t + rtt * 1.5, OK200)
        c.close(t + 1)
        assert run(cap)["status"] == "no_problem_found"


@pytest.mark.parametrize("n", [60, 1500])      # 저장 상한 안쪽과 바깥쪽에서 같은 결론이 나와야 한다
@pytest.mark.parametrize("rtt", [.001, .03, .2])
class TestEndStates:
    def test_server_reset_mid_download(self, run, n, rtt):
        cap, c, t = transfer("down", rtt, n, finish=False)
        c.s(t + .001, flags=RST | ACK)
        f = only(run(cap))
        assert (f["kind"], f["side"], f["confidence"]) == ("reset_mid_transfer", "server", "likely")

    def test_reset_before_the_promised_size(self, run, n, rtt):
        """마지막 조각이 작아도 Content-Length 만큼 오지 않았으면 도중에 끊긴 것이다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=rtt); t = rtt * 2; c.c(t, GET); t += rtt * 1.2
        c.s(t, b"HTTP/1.1 200 OK\r\nContent-Length: 9000000\r\n\r\n" + bytes(500))
        for _ in range(n):
            t += .001; c.s(t, bytes(MSS))
        c.s(t + .001, bytes(700)); c.s(t + .2, flags=RST | ACK)
        f = only(run(cap))
        assert (f["kind"], f["confidence"]) == ("reset_mid_transfer", "likely") and "9,000,000" in f["why"][0]

    def test_foreign_reset_mid_download(self, run, n, rtt):
        cap, c, t = transfer("down", rtt, n, finish=False)
        c.s(t + .001, flags=RST | ACK, ttl=250)
        assert only(run(cap))["side"] == "network"

    def test_reset_mid_upload(self, run, n, rtt):
        cap = Cap(); c = Conn(cap, dp=80, rtt=rtt); t = rtt * 2
        c.c(t, GET.replace(b"GET", b"PUT"))
        for _ in range(n):
            t += .001; c.c(t, bytes(MSS), flags=ACK)
        c.s(t + rtt * 1.1, flags=RST | ACK)
        f = only(run(cap))
        assert f["side"] == "server" and f["failed_stage"] in ("response", "teardown")

    def test_reset_after_finished_download(self, run, n, rtt):
        """다 받은 뒤(마지막 조각이 작음) 클라이언트가 RST 로 닫는 것은 흔한 정상 동작."""
        cap, c, t = transfer("down", rtt, n, finish=False)
        c.s(t, bytes(300)); c.c(t + .5, flags=RST | ACK)
        assert run(cap)["status"] == "no_problem_found"

    def test_upload_never_acknowledged(self, run, n, rtt):
        cap, c, t = transfer("up", rtt, n, finish=False)
        for dt in (0, .3, .9, 2.1, 4.5):
            cap.tcp(t + 1 + dt, C, c.sp, S, 80, PSH | ACK, c.cs, c.ss, bytes(MSS))
        f = only(run(cap))
        assert f["kind"] in ("data_not_acked", "large_packet_stall") and f["confidence"] == "likely"

    @pytest.mark.parametrize("answered", [False, True])
    def test_keepalive(self, run, n, rtt, answered):
        cap, c, t = transfer("down", rtt, n, finish=False)
        for i in range(6):
            cap.tcp(t + 10 + i * 10, C, c.sp, S, 80, ACK, c.cs - 1, c.ss)
            if answered:
                c.s(t + 10 + i * 10 + rtt, flags=ACK)
        if answered:
            c.close(t + 80)
            assert run(cap)["status"] == "no_problem_found"
        else:
            f = only(run(cap))
            assert (f["kind"], f["side"], f["confidence"]) == ("peer_silent", "unknown", "likely")

    def test_upload_without_reply(self, run, n, rtt):
        cap = Cap(); c = Conn(cap, dp=80, rtt=rtt); t = rtt * 2; c.c(t, b"PUT /a HTTP/1.1\r\nHost: a\r\n\r\n")
        for _ in range(n):
            t += .001; c.c(t, bytes(MSS))
        c.close(t + 30)
        f = only(run(cap))
        assert (f["kind"], f["side"], f["confidence"]) == ("no_reply", "server", "likely")

    def test_small_last_piece_still_counts(self, run, n, rtt):
        """업로드의 끝 조각이 작아도 그 뒤의 느린 답을 놓치지 않는다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=rtt); t = rtt * 2; c.c(t, b"PUT /a HTTP/1.1\r\nHost: a\r\n\r\n")
        for _ in range(n):
            t += .001; c.c(t, bytes(MSS))
        c.c(t + .001, bytes(20)); c.s(t + 5, OK200); c.close(t + 5.1)
        assert kinds(run(cap)) == {"slow_response"}

    def test_websocket_silence_is_normal(self, run, n, rtt):
        cap = Cap(); c = Conn(cap, dp=80, rtt=rtt); t = rtt * 2; c.c(t, GET)
        c.s(t + rtt * 1.5, b"HTTP/1.1 101 Switching Protocols\r\n\r\n"); t += rtt * 3
        for _ in range(n):
            t += .01; c.s(t, bytes(200)); c.c(t + .001, bytes(100))
        c.close(t + 40)
        assert run(cap)["status"] == "no_problem_found"

    def test_reply_after_half_close(self, run, n, rtt):
        """보낼 것을 다 보내고 먼저 닫은 뒤(half-close) 온 답은 '답 없음'이 아니라 '느린 답'이다."""
        cap = Cap(); c = Conn(cap, dp=80, rtt=rtt); t = rtt * 2; c.c(t, b"PUT /a HTTP/1.1\r\nHost: a\r\n\r\n")
        for _ in range(n):
            t += .001; c.c(t, bytes(MSS))
        c.c(t + rtt * 2, flags=1 | ACK); c.cs += 1; c.s(t + 5, OK200); c.s(t + 5.1, flags=1 | ACK)
        assert kinds(run(cap)) == {"slow_response"}

    def test_slow_reply_and_error(self, run, n, rtt):
        cap, c, t = transfer("down", rtt, n, finish=False)
        c.c(t + 1, GET * 2); c.s(t + 6, OK200); c.c(t + 7, GET * 2)
        c.s(t + 7 + rtt * 1.5, b"HTTP/1.1 503 Service Unavailable\r\n\r\n"); c.close(t + 8)
        assert kinds(run(cap)) == {"slow_response", "http_error"}

    def test_receiver_stops_reading(self, run, n, rtt):
        cap, c, t = transfer("down", rtt, n, finish=False)
        c.c(t + .1, flags=ACK, win=0); c.c(t + 6, flags=ACK, win=8192); c.close(t + 7)
        f = only(run(cap))
        assert (f["kind"], f["side"]) == ("zero_window", "client")


class TestUnseenIsNotFine:
    def test_silent_halt_is_undecided(self, run):
        """다운로드가 조각 중간에서 멎고 아무 말이 없으면 끝난 것인지 멈춘 것인지 모른다."""
        cap, _, t = transfer("down", .02, finish=False)
        web(cap, t + 60, 51000); web(cap, t + 61, 51001)
        assert run(cap)["status"] == "inconclusive"

    def test_port_reused_after_the_limit(self, run):
        cap, c, t = transfer("down", .02)
        cap.tcp(t + 60, C, c.sp, S, 80, 2, 99)
        cap.tcp(t + 61, C, c.sp, S, 80, 2, 99)
        web(cap, t + 70, 51000); web(cap, t + 71, 51001)
        assert kinds(run(cap)) == {"tcp_no_response"}

    def test_dropped_sessions(self):
        from services.diagnosis import diagnose
        from services.parser.pcap_parser import PcapParser
        from store.session_store import ParsedCapture
        cap = Cap(); web(cap); sessions, pkts = PcapParser().parse(cap.bytes())
        for dropped, status in ((0, "no_problem_found"), (5, "inconclusive")):
            got = diagnose(ParsedCapture(sessions=sessions, source_type="pcap", packet_map=pkts,
                                         capture_stats={"dropped_flow_packets": dropped}))
            assert got["status"] == status

    def test_slow_connect(self, run):
        cap = Cap()
        for t in (0, 1, 3):
            cap.tcp(t, C, 50000, S, 80, 2, 1000)
        c = Conn(cap, 3.0001, dp=80, rtt=.01); c.c(3.1, GET); c.s(3.2, OK200); c.close(3.3)
        cap.pkts = [p for i, p in enumerate(cap.pkts) if i != 3]
        f = only(run(cap))
        assert (f["kind"], f["side"]) == ("slow_connect", "unknown")
