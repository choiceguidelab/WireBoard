"""진단 결과(/api/diagnosis 의 답)를 영어 보고서 줄로 옮긴다. 여기서 새로 판정하지 않는다.

결론과 근거의 문장은 services/diagnosis/messages 의 영어 문구다. 화면이 직접 쓰는 글자(UI)와 횟수(scope)는
frontend/src/diagnosis 의 ui.ts, rules.ts 와 같아야 하고, 다르면 tests/test_first_screen.py 가 실패한다.
"""
from __future__ import annotations

import re
import time

from services.diagnosis.commands import in_language
from services.diagnosis.messages import render
from services.report.lines import Code, Head

MAX_DETAILS = 10        # 자세히 적는 결론의 수. 나머지는 제목만 적는다
_NAMES = 5

UI = {
    "answer.none": "No failed or slow traffic was found in this capture",
    "answer.none.why.no_time": "This does not mean the network is healthy. {n} {n|session|sessions} passing this point {n|was|were} checked.",
    "answer.unsure": "This capture is not enough to tell",
    "answer.unsure.one": "This traffic cannot be judged",
    "answer.unsure.partial": "No problem is visible in the part that was read. That does not mean there is no problem.",
    "answer.partial": "Partly read", "answer.partial.groups": "Partly listed", "cannot.unread": "The part that was not read.",
    "conf.confirmed": "Confirmed", "conf.likely": "Likely", "conf.inconclusive": "Inconclusive",
    "side.server": "Server side", "side.client": "Client side", "side.network": "Network path", "side.unknown": "Cannot tell",
    "side.reject.server": "Rejected by server side", "side.reject.client": "Rejected by client side",
    "time.none": "Time not recorded", "who.browser": "Browser", "who.no_address": "Address not recorded", "who.unknown": "Unknown",
    "fact.pcs": "{n} {n|PC|PCs}",
    "steps.resave": "Save the capture again or get the original file again",
    "steps.both": "Capture both directions: start the capture first, then reproduce the symptom",
    "where.fortigate": "FortiGate CLI", "where.linux_server": "Linux server", "where.linux": "Linux", "where.windows": "Windows PowerShell",
}
_FILL = re.compile(r"\{(\w+)(?:\|([^{}|]*)\|([^{}|]*))?\}")


def ui(key: str, **v) -> str:
    return _FILL.sub(lambda m: f"{v[m[1]]:,}" if m[2] is None else m[2] if v[m[1]] == 1 else m[3], UI[key])


def _msg(m: dict) -> str:
    return render("en", m["key"], m["params"])


# ── 횟수. rules.ts 의 scope 와 같은 규칙 ──────────────────────────────────────

_ATTEMPTS = {"tcp_no_response", "tcp_refused", "icmp_blocked", "synack_not_acked", "slow_connect", "client_wide", "many_ports", "many_hosts"}
_SLOW = {"slow_response", "slow_connect", "dns_slow", "high_latency", "packet_loss", "loss_stall", "zero_window"}
_NO_OK_COUNT = {"one_way", "dns_servfail", "dns_refused", "dns_nxdomain"}


def scope(f: dict, har: bool) -> str:
    kind, n, ok, info = f["kind"], f["affected_sessions"], f.get("ok_count"), f["category"] == "info"
    unit = "request" if har or kind == "udp_no_response" else "attempt" if kind in _ATTEMPTS else "lookup" if kind.startswith("dns_") else \
        "flow" if kind in ("udp_icmp", "ping_no_reply") or kind.startswith("security_") else "connection"
    count = f"{n:,} {unit}{'' if n == 1 else 's'}"
    if f["confidence"] == "inconclusive":
        return count
    what, fine = "failed", "OK"
    if kind == "dns_no_response":
        fine = "answered"
    elif kind == "dns_slow":
        what, fine = "delayed", "answered"
    elif kind == "udp_no_response":
        what, fine = "unanswered" if info else what, "answered"
    elif kind in ("packet_loss", "loss_stall"):
        what = "with loss"
    elif kind in _SLOW:
        what = "slow"
    elif kind == "tcp_no_response" and info:
        what = "retried"
    if ok is None or len(f["servers"]) > 1 or kind in _NO_OK_COUNT:
        return f"{count} {what}"
    return f"{count} {what} · {ok:,} {fine}"


def side(f: dict) -> str:
    s = f["side"]
    if f["kind"] == "tls_alert" and s in ("server", "client"):
        return UI[f"side.reject.{s}"]
    return UI[f"side.{s}" if s in ("server", "client", "network") else "side.unknown"]


# ── 줄 ───────────────────────────────────────────────────────────────────────

def utc(ts, form: str) -> str:
    """UTC 시각. 날짜로 바꿀 수 없는 값이면 시각 기록이 없다고 적는다."""
    try:
        return time.strftime(form, time.gmtime(float(ts)))
    except (OverflowError, OSError, ValueError, TypeError):
        return UI["time.none"]


def _when(a, b) -> str:
    if a is None or b is None:
        return UI["time.none"]
    x, y = (utc(t, "%Y-%m-%d %H:%M:%S") for t in (a, b))
    return f"{x} UTC" if x == y else f"{x} - {y[11:] if x[:10] == y[:10] else y} UTC"


def _ends(f: dict, har: bool) -> str:
    e = f["endpoints"]
    who = e["src"] or UI["who.browser" if har else "who.unknown"]
    where = e["dst"] or UI["who.no_address" if har else "who.unknown"]
    if e["dst"] and e["dport"]:
        where = f"[{where}]:{e['dport']}" if ":" in where else f"{where}:{e['dport']}"
    more = [f" (+{len(x) - 1})" if len(x) > 1 else "" for x in (f["clients"], f["servers"])]
    return f"{who}{more[0]} -> {where}{more[1]}"


def _steps(steps: list[dict], pad: str) -> list[str]:
    out = []
    for i, s in enumerate(steps, 1):
        where = UI.get(f"where.{s['where']}")
        out.append(f"{pad}{i}. {_msg(s['text_msg'])}{f' [{where}]' if where else ''}")
        if s["command_status"] == "ok":
            out += [Code(f"{pad}   {line}") for line in in_language(s["command"], "en").split("\n")]
            if s["stop_command"]:
                out += [f"{pad}   To stop:"] + [Code(f"{pad}   {line}") for line in s["stop_command"].split("\n")]
        if s["notices_msg"]:
            out.append(f"{pad}   Note: {' '.join(_msg(m) for m in s['notices_msg'])}")
    return out


def _finding(n: int, f: dict, har: bool, unread: bool) -> list[str]:
    title, unsure = _msg(f["title_msg"]), f["confidence"] == "inconclusive"
    # 근거가 모자란 결론은 실패처럼 읽히지 않게, 판단할 수 없다는 말을 먼저 한다
    out = ["", Head(f"{n}. {UI['answer.unsure.one'] if unsure else title}")]
    if unsure:
        out.append(f"   Seen: {title}")
    out.append(f"   Basis: {' '.join(_msg(m) for m in f['why_msg'])}")
    out.append(f"   Endpoints: {_ends(f, har)}")
    if f["names_total"] > 1:
        rest = f["names_total"] - len(f["names"][:_NAMES])
        out.append(f"   Names ({f['names_total']:,}): {', '.join(f['names'][:_NAMES])}{f' and {rest:,} more' if rest else ''}")
    pcs = f" · {ui('fact.pcs', n=len(f['clients']))}" if f["clients"] else ""
    out += [f"   Which side: {side(f)}", f"   Confidence: {UI['conf.' + f['confidence']]}", f"   Scope: {scope(f, har)}{pcs}",
            f"   Time: {_when(f['first_seen'], f['last_seen'])}"]
    cannot = ([UI["cannot.unread"]] if unread else []) + [_msg(m) for m in f["cannot_tell_msg"]]
    if cannot:
        out += ["   Cannot tell from this capture:"] + [f"     - {x}" for x in cannot]
    if f["next_steps"]:
        out += ["   What to do next:"] + _steps(f["next_steps"], "     ")
    return out


def _listed(findings: list[dict], har: bool, unread: bool) -> list[str]:
    out = []
    for i, f in enumerate(findings[:MAX_DETAILS], 1):
        out += _finding(i, f, har, unread)
    if len(findings) > MAX_DETAILS:
        out += ["", f"The other {len(findings) - MAX_DETAILS}, titles only. Open the capture in WireBoard for details:"]
        for f in findings[MAX_DETAILS:]:
            unsure = f"{UI['answer.unsure.one']}: " if f["confidence"] == "inconclusive" else ""
            out.append(f"  - {unsure}{_msg(f['title_msg'])} ({scope(f, har)})")
    return out


def diagnosis_lines(d: dict | None, har: bool) -> list[str]:
    """보고서 맨 앞에 넣을 줄. d 가 없으면 진단하지 못한 것이고, 그것은 문제가 없다는 뜻이 아니다."""
    out = [Head("=== DIAGNOSIS ===")]
    if d is None:
        return out + ["Status: not available", "The diagnosis could not be created. This does not mean there is no problem."]
    failures, notes, security = ([f for f in d["findings"] if f["category"] == c] for c in ("failure", "info", "security"))
    problems = sum(f["confidence"] != "inconclusive" for f in failures)
    partly = [x for x in d["limits"] if x["partial"]]
    # 문제가 너무 많아 다 정리하지 못한 것은 읽지 못한 것이 아니다
    unread = d["partial"] and any(x["key"] != "limit.groups" for x in partly)
    label = UI["answer.partial" if unread else "answer.partial.groups"] if d["partial"] else ""
    out.append(f"Status: {d['status']}{f' ({label.lower()})' if label else ''}")
    if d["status"] == "problem":
        more = "+" if d["partial"] and not unread else ""
        out.append(Head(f"Result: {problems}{more} {'problem' if problems == 1 and not more else 'problems'} found{' in the part that was read' if unread else ''}"))
    elif d["status"] == "no_problem_found" and not d["partial"]:
        out += [Head(f"Result: {UI['answer.none']}"), ui("answer.none.why.no_time", n=d["coverage"]["sessions"])]
    else:
        out.append(Head(f"Result: {UI['answer.unsure']}"))
        if d["partial"] and not failures:
            out.append(UI["answer.unsure.partial"])
    out.append(f"Capture time: {_when(d['capture']['start'], d['capture']['end'])}")
    if partly:
        out += [f"{label}:"] + [f"  - {_msg(x)}" for x in partly]
    others = [x for x in d["limits"] if not x["partial"]]
    if others:
        out += ["Limits of this capture:"] + [f"  - {_msg(x)}" for x in others]
    if security:
        out.append(f"Security signals: {len(security)}, not counted as failures. See SECURITY DETECTION below.")
    out += _listed(failures, har, unread)
    if d["status"] != "problem":
        local = [UI["steps.resave"]] if d["partial"] else [UI["steps.both"]] if d["status"] == "inconclusive" else []
        if local or d["next_steps"]:
            out += ["", "What to do next:"] + [f"  - {x}" for x in local] + _steps(d["next_steps"], "  ")
    if notes:
        out += ["", Head("Notes: rare, not counted as problems")] + _listed(notes, har, unread)
    return out


def security_lines(d: dict | None, attacks: list[dict], target: str, har: bool = False) -> list[str]:
    """보안 탐지. 접속이 되는지에 대한 판정이 아니므로 진단과 나눠 적는다."""
    out = [Head("=== SECURITY DETECTION ==="),
           "Pattern matching only. It is separate from the diagnosis above and does not say whether connections work."]
    if har:
        return out[:1] + ["A HAR has no packets, so security patterns were not checked."]
    # CommFailure 는 접속 실패를 공격처럼 적은 옛 판정이다. 접속은 위의 진단이 말한다
    attacks = [a for a in attacks if a.get("attack_type", a.get("type")) != "CommFailure"]
    seen = {f"security_{str(a.get('attack_type', a.get('type', ''))).lower()}" for a in attacks}
    signals = [f for f in (d or {}).get("findings", []) if f["category"] == "security" and f["kind"] not in seen]
    for a in attacks:
        out.append(f"[{str(a.get('severity', '?')).upper()}] {a.get('attack_type', a.get('type', 'Unknown'))} ({a.get('mitre_id') or 'no MITRE ID'})")
        if a.get("description"):
            out.append(f"  Detail: {a['description']}")
    for f in signals:
        out += [f"- {_msg(f['title_msg'])}", f"  {' '.join(_msg(m) for m in f['why_msg'])}"]
    if not attacks and not signals:
        out.append(f"No known pattern was matched{f' for target IP {target}' if d is None and target else ''}. This does not mean the traffic is safe.")
    return out
