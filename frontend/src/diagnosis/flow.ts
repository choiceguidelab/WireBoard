// 패킷 그림에 그릴 것을 고른다. 어떤 패킷이 증거인지는 API 가 정하고, 여기서는 그 앞뒤에 이어지는 패킷만 더한다
import type { FlowData, FlowPacket } from '../api.ts'
import type { Finding, Lang } from './types.ts'
import { say } from './say.ts'
import { took } from './took.ts'
import { translator, type T } from './ui.ts'

export interface FlowStep {
  time: string; fwd: boolean; text: string; note?: string; index?: string; label?: string
  state: 'ok' | 'bad' | 'slow' | 'unk'
  lost?: boolean; middle?: boolean; gap?: string; gapState?: 'unk' | 'warn'; open?: () => void
}
export interface Flow { src: string; dst: string; steps: FlowStep[]; start?: string; end?: string; endState?: 'bad' | 'unk' }

const MAX_STEPS = 7
/** 보낸 것이 도착했는지 알 수 없는 종류 */
const LOST = new Set(['tcp_no_response', 'client_wide', 'many_ports', 'many_hosts', 'icmp_blocked', 'dns_no_response', 'udp_no_response', 'udp_icmp',
  'data_not_acked', 'large_packet_stall', 'synack_not_acked', 'ping_no_reply'])
/** 상대가 답은 한 종류. 물은 패킷은 잘못이 없으므로 답만 색을 넣는다 */
const ANSWERED = new Set(['dns_servfail', 'dns_refused', 'dns_nxdomain', 'tls_alert', 'tls_reset', 'tls_closed', 'http_error', 'reset_on_request', 'closed_without_reply', 'slow_response'])
const SLOW = new Set(['slow_response', 'slow_connect', 'dns_slow', 'high_latency', 'packet_loss', 'loss_stall', 'zero_window'])

/** 폭에 맞게 자른다. 한글은 넓고 영문은 좁은 것만 어림한다 */
export function fit(text: string, width: number, mono = false): string {
  let used = 0
  for (let i = 0; i < text.length; i++) {
    used += text.charCodeAt(i) > 0x1100 ? 12.6 : mono ? 7.3 : 7
    if (used > width) return `${text.slice(0, Math.max(i - 1, 1))}…`
  }
  return text
}

const has = (p: FlowPacket, flag: string) => p.flags.includes(flag)

/** 패킷 하나를 부르는 이름. seen: 앞에 나온 이름 */
export function packetName(p: FlowPacket, port: number, lang: Lang, seen: Set<string>): string {
  const t = translator(lang), size = p.payload_len ? ` ${p.payload_len.toLocaleString('en-US')} B` : ''
  let name: string
  if (p.proto === 'ICMP' || p.proto === 'ICMP6') name = /^(8|128)\//.test(p.flags) ? t('flow.ping') : /^(0|129)\//.test(p.flags) ? t('flow.pong') : `ICMP ${p.flags}`
  else if (p.proto === 'UDP') name = port === 53 ? t(p.direction === 'fwd' ? 'flow.dns' : 'flow.dns.reply') : t(p.direction === 'fwd' ? 'flow.request' : 'flow.reply') + size
  else if (has(p, 'SYN')) name = has(p, 'ACK') ? 'SYN+ACK' : 'SYN'
  else if (has(p, 'RST')) name = 'RST'
  else if (p.payload_len) {
    const hex = p.payload_hex.toLowerCase()
    name = hex.startsWith('1603') ? t(hex.slice(10, 12) === '01' ? 'flow.tls' : 'flow.tls.reply') + size : hex.startsWith('1503') ? t('flow.tls.alert') + size : hex.startsWith('1703') ? t('flow.tls.data') + size : t('flow.data') + size
  } else name = has(p, 'FIN') ? t('flow.fin') : 'ACK'
  const again = name === 'SYN' && seen.has(name)
  seen.add(name)
  return again ? t('flow.syn.again') : name
}

/** 연결 하나를 보여 주는 패킷들: 접속, 첫 요청, 첫 답, 끝 */
export function keyPackets(packets: FlowPacket[]): number[] {
  const find = (from: number, ok: (p: FlowPacket) => boolean) => { const i = packets.findIndex((p, n) => n >= from && ok(p)); return i < 0 ? null : i }
  if (packets[0]?.proto !== 'TCP') {
    const reply = find(1, p => p.direction !== packets[0].direction)
    return reply === null ? packets.slice(0, 4).map((_, i) => i) : [0, reply]
  }
  const syn = find(0, p => has(p, 'SYN') && !has(p, 'ACK'))
  if (syn === null) return packets.slice(0, 5).map((_, i) => i)
  const asker = packets[syn].direction, out = [syn]
  const next = (ok: (p: FlowPacket) => boolean) => { const i = find(out[out.length - 1] + 1, ok); if (i !== null) out.push(i) }
  next(p => has(p, 'SYN') && has(p, 'ACK'))
  next(p => p.payload_len > 0 && p.direction === asker)
  next(p => p.payload_len > 0 && p.direction !== asker)
  next(p => has(p, 'FIN') || has(p, 'RST'))
  return out
}

export interface Drawing { flow: Flow; others: { session_id: string; packet_index: number }[] }
type Open = (sessionId: string, packet: number) => void

function relative(p: FlowPacket, first: FlowPacket, lang: Lang): string { return `+${took(Math.max(0, (p.ts - first.ts) * 1000), lang).replace('<1 ms', '0 ms')}` }

/** 고른 결론의 증거. 대표 세션의 것을 그리고, 다른 세션의 증거는 따로 돌려준다 */
export function drawFinding(f: Finding, flows: Record<string, FlowData>, lang: Lang, t: T, onOpen: Open): Drawing | null {
  const id = f.evidence[0]?.session_id, main = flows[id]
  if (!main?.packets.length) return null
  const { packets, session } = main
  const mine = new Map(f.evidence.filter(e => e.session_id === id).map(e => [e.packet_index, e]))
  const first = Math.min(...mine.keys()), last = Math.max(...mine.keys())
  const before = keyPackets(packets).filter(i => i < first && !mine.has(i))
  const shown = [...before.slice(0, Math.max(0, MAX_STEPS - mine.size)), ...mine.keys()].filter(i => packets[i]).sort((a, b) => a - b).slice(0, MAX_STEPS)
  const seen = new Set<string>(), grey = f.category === 'info' || f.confidence === 'inconclusive'
  const main_state = grey ? 'unk' : SLOW.has(f.kind) ? 'slow' : 'bad'
  const bySource = (p: FlowPacket) => (p.direction === 'fwd' ? session.src_ip : session.dst_ip) !== f.servers[0] || session.src_ip === session.dst_ip && p.direction === 'fwd'
  const rows: (FlowStep & { ts: number })[] = shown.map(i => {
    const p = packets[i], e = mine.get(i), text = packetName(p, session.dst_port, lang, seen), note = e ? say(lang, e.note_msg, e.note) : ''
    return {
      ts: p.ts, time: '', fwd: bySource(p), text, note: note === text ? '' : note, state: e && !(ANSWERED.has(f.kind) && i < last && bySource(p)) ? main_state : 'unk', lost: !!e && LOST.has(f.kind) && p.proto !== 'ICMP',
      index: String(i + 1), label: [text, note, t('evidence.index', { n: i + 1 })].filter(Boolean).join(' · '), open: () => onOpen(id, i),
    }
  })
  const others: Drawing['others'] = []
  for (const e of f.evidence) {
    if (e.session_id === id) continue
    const other = flows[e.session_id], p = other?.packets[e.packet_index]
    if (p && other.session.protocol.startsWith('ICMP') && session.protocol !== other.session.protocol) {
      const from = p.direction === 'fwd' ? other.session.src_ip : other.session.dst_ip, note = say(lang, e.note_msg, e.note)
      rows.push({ ts: p.ts, time: '', fwd: false, middle: from !== f.servers[0], text: `ICMP · ${from}`, note, state: main_state, label: `${from} · ${note}`, open: () => onOpen(e.session_id, e.packet_index) })
    } else others.push(e)
  }
  rows.sort((a, b) => a.ts - b.ts)
  rows.forEach((r, i) => {
    r.time = relative({ ts: r.ts } as FlowPacket, { ts: rows[0].ts } as FlowPacket, lang)
    const wait = i ? r.ts - rows[i - 1].ts : 0
    if (wait >= 1 && !r.lost) { r.gap = t('flow.gap', { time: took(wait * 1000, lang) }); r.gapState = main_state === 'slow' ? 'warn' : 'unk' }
  })
  const whole = session.packet_count <= packets.length, silent = whole && packets.every(p => p.direction === packets[0].direction)
  const syn = session.protocol !== 'TCP' || packets.some(p => has(p, 'SYN'))
  const client = f.endpoints.src || session.src_ip, server = f.endpoints.dst || session.dst_ip, port = f.endpoints.dport || (server === session.dst_ip ? session.dst_port : session.src_port)
  return {
    flow: { src: client, dst: port ? `${server.includes(':') ? `[${server}]` : server}:${port}` : server, steps: rows, start: syn ? undefined : t('flow.no_start'), end: silent ? t('flow.no_answer') : undefined, endState: main_state === 'unk' ? 'unk' : 'bad' },
    others,
  }
}

/** 문제를 찾지 못했거나 판단하지 못한 연결 하나. dns: 53번 포트의 내용이 DNS 인가 */
export function drawOne(data: FlowData, client: string, state: 'ok' | 'unk', lang: Lang, t: T, onOpen: Open, dns = true): Flow {
  const { packets, session } = data, id = session.session_id, seen = new Set<string>()
  const list = keyPackets(packets)
  const left = client || session.src_ip, fwdIsLeft = session.src_ip === left
  const server = fwdIsLeft ? session.dst_ip : session.src_ip, port = fwdIsLeft ? session.dst_port : session.src_port
  return {
    src: left, dst: port ? `${server.includes(':') ? `[${server}]` : server}:${port}` : server,
    start: session.protocol === 'TCP' && !packets.some(p => has(p, 'SYN')) ? t('flow.no_start') : undefined,
    end: session.packet_count <= packets.length && packets.length > 0 && packets.every(p => p.direction === packets[0].direction) ? t('flow.no_answer') : undefined, endState: 'unk',
    steps: list.map(i => {
      const p = packets[i], text = packetName(p, dns ? port : 0, lang, seen)
      return { time: relative(p, packets[list[0]], lang), fwd: (p.direction === 'fwd') === fwdIsLeft, text, state, index: String(i + 1), label: `${text} · ${t('evidence.index', { n: i + 1 })}`, open: () => onOpen(id, i) }
    }),
  }
}

/** 비교할 실제 연결이 없을 때. 번호와 시간을 넣지 않아 증거와 구분한다 */
export function example(f: Finding | undefined, t: T): Flow {
  const step = (fwd: boolean, text: string): FlowStep => ({ time: '', fwd, text, state: 'ok' })
  const ends = { src: 'PC', dst: t('flow.server') }
  if (f?.kind.startsWith('dns_') || f?.endpoints.dport === 53) return { ...ends, steps: [step(true, t('flow.dns')), step(false, t('flow.dns.reply'))] }
  if (f && f.endpoints.proto !== 'TCP' && f.endpoints.proto) return { ...ends, steps: [step(true, t('flow.request')), step(false, t('flow.reply'))] }
  return { ...ends, steps: [step(true, 'SYN'), step(false, 'SYN+ACK'), step(true, t('flow.data')), step(false, t('flow.data.reply')), step(true, t('flow.fin'))] }
}
