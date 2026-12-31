// 진단 API 의 값을 화면의 자리와 글자로 바꾸는 규칙. 새로 판정하지 않는다. 뜻은 docs/design/first-screen/SPEC.md
import type { Diagnosis, Evidence, Finding, Group, Lang, Limit, Span, Stage, StageName } from './types.ts'
import { clean } from './clean.ts'
import { say } from './say.ts'
import { portName } from './ports.ts'
import { took } from './took.ts'
import { translator, type T, type UiKey } from './ui.ts'

/** 다음에 할 일 가운데 처음부터 펼쳐 둘 개수. 모두 펼치려면 Infinity */
export const OPEN_STEPS = 1
export const MAX_ROWS = 20
export const STAGES: StageName[] = ['dns', 'tcp', 'tls', 'response', 'teardown']

const LABELS: Record<string, [ko: string, en: string]> = {
  tcp_no_response: ['무응답', 'No reply'], tcp_refused: ['거부됨', 'Refused'], icmp_blocked: ['전달 불가', 'Undeliverable'],
  synack_not_acked: ['연결 미완료', 'Not completed'], client_wide: ['모든 서버 무응답', 'No reply anywhere'],
  dns_no_response: ['DNS 무응답', 'No DNS reply'], dns_servfail: ['DNS 서버 오류', 'DNS SERVFAIL'], dns_refused: ['DNS 거절', 'DNS refused'],
  dns_nxdomain: ['없는 이름', 'Name not found'], dns_slow: ['DNS 느림', 'Slow DNS'],
  udp_icmp: ['전달 불가', 'Undeliverable'], udp_no_response: ['UDP 무응답', 'No UDP reply'],
  tls_alert: ['TLS 거절', 'TLS rejected'], tls_wrong_protocol: ['TLS 아님', 'Not TLS'], tls_reset: ['TLS 중 끊김', 'Reset in TLS'],
  tls_closed: ['TLS 중 닫힘', 'Closed in TLS'], tls_no_reply: ['TLS 무응답', 'No TLS reply'], tls_unfinished: ['TLS 미완료', 'TLS unfinished'],
  large_packet_stall: ['큰 패킷 막힘', 'Large packets lost'], data_not_acked: ['전송 멈춤', 'Transfer stalled'], missing_data: ['데이터 빠짐', 'Data missing'],
  no_reply: ['답 없음', 'No response'], reset_on_request: ['요청 뒤 끊김', 'Reset on request'], closed_without_reply: ['답 없이 닫힘', 'Closed, no reply'],
  http_error: ['서버 오류', 'Server error'], reset_mid_transfer: ['전송 중 끊김', 'Reset mid-transfer'], zero_window: ['받기 멈춤', 'Receiver paused'],
  slow_response: ['응답 느림', 'Slow response'], packet_loss: ['패킷 손실', 'Packet loss'], high_latency: ['왕복 느림', 'High latency'],
  slow_connect: ['연결 느림', 'Slow connect'], loss_stall: ['손실로 멈춤', 'Stalled by loss'], peer_silent: ['답이 끊김', 'Peer went silent'],
  transfer_halted: ['전송이 조용해짐', 'Transfer went quiet'], many_ports: ['여러 포트 실패', 'Many ports failed'],
  many_hosts: ['여러 서버 무응답', 'Many hosts silent'], one_way: ['한쪽만 보임', 'One direction only'],
  ping_no_reply: ['핑 무응답', 'No ping reply'], har_no_status: ['상태 기록 없음', 'No status'],
}
const has = (kind: string) => Object.prototype.hasOwnProperty.call(LABELS, kind)
const SLOW = new Set(['slow_response', 'slow_connect', 'dns_slow', 'high_latency', 'packet_loss', 'loss_stall', 'zero_window'])

export const isSlow = (kind: string) => SLOW.has(kind)

export function kindLabel(kind: string, lang: Lang): string {
  if (kind.startsWith('security_')) return lang === 'ko' ? '보안 신호' : 'Security signal'
  return has(kind) ? LABELS[kind][lang === 'ko' ? 0 : 1] : translator(lang)('cell.problem')
}
export const knownKinds = Object.keys(LABELS)

// ── 횟수 ────────────────────────────────────────────────────────────────────

const UNITS = {
  attempt: ['접속', 'attempt', 'attempts'], lookup: ['조회', 'lookup', 'lookups'], request: ['요청', 'request', 'requests'],
  flow: ['통신', 'flow', 'flows'], connection: ['연결', 'connection', 'connections'],
} as const
const ATTEMPTS = new Set(['tcp_no_response', 'tcp_refused', 'icmp_blocked', 'synack_not_acked', 'slow_connect', 'client_wide', 'many_ports', 'many_hosts'])
const DNS_ERRORS = new Set(['dns_servfail', 'dns_refused', 'dns_nxdomain'])

function unitOf(kind: string, har: boolean): keyof typeof UNITS {
  if (har || kind === 'udp_no_response') return 'request'
  if (ATTEMPTS.has(kind)) return 'attempt'
  if (kind.startsWith('dns_')) return 'lookup'
  if (kind === 'udp_icmp' || kind === 'ping_no_reply' || !has(kind)) return 'flow'
  return 'connection'
}

/** 실패한 수와 문제없는 수. 둘을 더하거나 비율을 만들지 않는다. short: 표의 작은 글씨 */
export function scope(f: Finding, lang: Lang, har: boolean, short = false): string {
  const ko = lang === 'ko', m = f.affected_sessions
  const [unit, one, many] = UNITS[unitOf(f.kind, har)]
  const n = (x: number) => x.toLocaleString('en-US')
  const count = ko ? `${unit} ${n(m)}건` : short ? n(m) : `${n(m)} ${m === 1 ? one : many}`
  if (f.confidence === 'inconclusive') return ko || !short ? count : `${n(m)} ${m === 1 ? one : many}`
  const info = f.category === 'info'
  let what: [string, string] = ['실패', 'failed'], ok: [string, string] = [`문제없음`, 'OK']
  if (f.kind === 'dns_no_response') ok = ['답을 받은 조회', 'answered']
  else if (f.kind === 'dns_slow') { what = ['늦음', 'delayed']; ok = ['답을 받은 조회', 'answered'] }
  else if (f.kind === 'udp_no_response') { what = info ? ['답 없음', 'unanswered'] : what; ok = ['답을 받은 요청', 'answered'] }
  else if (f.kind === 'packet_loss' || f.kind === 'loss_stall') what = ['손실', 'with loss']
  else if (SLOW.has(f.kind)) what = ['느림', 'slow']
  else if (f.kind === 'tcp_no_response' && info) what = ['다시 시도', 'retried']
  const first = `${count} ${what[ko ? 0 : 1]}`
  const k = f.ok_count
  if (k === null || k === undefined || f.servers.length > 1 || f.kind === 'one_way' || DNS_ERRORS.has(f.kind)) return first
  return ko ? `${first} · ${ok[0]} ${n(k)}건` : `${first} · ${n(k)} ${ok[1]}`
}

export function pcs(f: Finding, t: T): string {
  return f.clients.length ? t('fact.pcs', { n: f.clients.length }) : ''
}

// ── 누가 어디로 ──────────────────────────────────────────────────────────────

export function endpoint(ip: string, port: number): string {
  if (!ip) return ''
  const host = ip.includes(':') && port ? `[${ip}]` : ip
  return port ? `${host}:${port}` : host
}

/** hostOf: HAR 의 요청에 적힌 이름 */
export function whoWhere(f: Finding, t: T, har: boolean, hostOf?: (e: Evidence) => string | undefined): { who: string; where: string } {
  const { src, dst, dport } = f.endpoints, security = f.category === 'security'
  let who = src || t(har ? 'who.browser' : security ? 'who.many_src' : 'who.unknown')
  if (src && f.clients.length > 1) who += ` ${t('who.more', { n: f.clients.length - 1 })}`
  let where = endpoint(dst, dport)
  if (!where) {
    const host = har ? f.evidence.map(e => hostOf?.(e)).find(Boolean) : undefined
    where = host || t(har ? 'who.no_address' : security ? 'who.many_dst' : 'who.unknown')
  } else if (f.servers.length > 1) where += ` ${t('who.more_dst', { n: f.servers.length - 1 })}`
  return { who, where }
}

// ── 단계 칸 ──────────────────────────────────────────────────────────────────

export type CellState = 'ok' | 'bad' | 'slow' | 'unk' | 'skip' | 'info'
export const MARK: Record<CellState, string> = { ok: '✓', bad: '✕', slow: '!', unk: '?', skip: '–', info: 'i' }
export interface Cell { state: CellState; mark?: string; text: string; label: string }

export function stageCell(f: Finding, stage: StageName, lang: Lang): Cell {
  const t = translator(lang)
  const cell = (state: CellState, text: string, label?: string): Cell => ({ state, text, label: label ?? `${t(`state.${state}` as UiKey)}: ${text}` })
  const skip = (key: UiKey) => cell('skip', '', t(key))
  if (f.category === 'security') return skip('state.skip')
  const failed = f.failed_stage === stage
  if (f.category === 'info') {
    if (!failed) return skip('state.skip')
    const seconds = f.title_msg?.params?.seconds
    return cell('info', f.kind === 'tcp_no_response' ? t('cell.retried') : f.kind === 'udp_no_response' ? t('cell.rare')
      : typeof seconds === 'number' ? (lang === 'ko' ? `${seconds.toFixed(1)}초` : `${seconds.toFixed(1)} s`) : kindLabel(f.kind, lang))
  }
  if (failed) return cell(SLOW.has(f.kind) ? 'slow' : f.confidence === 'inconclusive' ? 'unk' : 'bad', kindLabel(f.kind, lang))
  const found = f.stages.find(s => s.name === stage), result = found?.result
  if (result === 'ok') return okCell(found!, lang, false)
  if (found?.unused) return skip('cell.unused')
  if (result === 'not_seen' && f.failed_stage && STAGES.indexOf(stage) > STAGES.indexOf(f.failed_stage)) return skip('cell.not_started')
  return cell('unk', t('cell.not_seen'), t('cell.not_seen'))
}

/** 된 단계. SYN 을 다시 보내고서야 연결됐으면 초록색을 쓰지 않고 그 사실을 적는다 */
function okCell(s: Stage, lang: Lang, calm: boolean): Cell {
  const t = translator(lang), time = typeof s.ms === 'number' ? took(s.ms, lang) : t('cell.ok')
  if (s.resent > 0) return { state: 'unk', mark: MARK.ok, text: t('cell.resent', { time }), label: t('cell.resent.label', { time, n: s.resent }) }
  return { state: calm ? 'unk' : 'ok', mark: MARK.ok, text: time, label: `${t('state.ok')}: ${time}` }
}

/** 정상 줄의 칸. 일부만 읽었으면 초록색을 쓰지 않는다 */
export function groupCell(g: Group, stage: StageName, lang: Lang, calm: boolean): Cell {
  const t = translator(lang), s = g.stages.find(x => x.name === stage)
  if (s?.unused) return { state: 'skip', text: '', label: t('cell.unused') }
  if (s?.result !== 'ok') return { state: 'unk', text: t('cell.not_seen'), label: t('cell.not_seen') }
  return okCell(s, lang, calm)
}

export function groupEnds(g: Group, t: T): { who: string; where: string } {
  return {
    who: g.kind === 'har' ? t('who.browser') : g.client || t('fact.pcs', { n: g.clients_total }),
    where: g.kind === 'har' ? g.name || endpoint(g.server, g.port) || t('who.no_address') : endpoint(g.server, g.port) || t('who.unknown'),
  }
}

/** 상대가 이보다 많거나, 문제 줄과 합쳐 TABLE_ROWS 를 넘으면 정상 통신은 한 줄로 묶는다. 패킷 그림의 자리를 남긴다 */
export const GROUP_ROWS = 4
export const TABLE_ROWS = 5

// ── 시간 띠 ──────────────────────────────────────────────────────────────────

export interface Band { id: number | null; label: string; state: 'ok' | 'bad' | 'slow' | 'unk'; spans: Span[] }
const BAND_ROWS = 6

/** 문제마다 한 줄, 정상 통신 한 줄. 없는 이름은 한 줄로 합친다. 참고는 골랐을 때만 그린다 */
export function bandsOf(d: Diagnosis, picked: number | null, lang: Lang): Band[] {
  const t = translator(lang), out: Band[] = []
  d.findings.forEach((f, i) => {
    if (!f.spans.length || f.category === 'security' || (f.category === 'info' && i !== picked)) return
    const same = f.kind === 'dns_nxdomain' ? out.find(b => b.id !== null && d.findings[b.id].kind === f.kind) : undefined
    if (same) { same.spans = [...same.spans, ...f.spans]; if (i === picked) same.id = i; return }
    if (out.length >= BAND_ROWS && i !== picked) return
    const state = f.category === 'info' || f.confidence === 'inconclusive' ? 'unk' : isSlow(f.kind) ? 'slow' : 'bad'
    out.push({ id: i, label: f.category === 'info' ? t('answer.note.short') : kindLabel(f.kind, lang), state, spans: f.spans })
  })
  const { normal, unjudged } = d.traffic
  const calm = isPartlyRead(d)
  if (normal.spans.length) out.push({ id: null, label: t(calm ? 'band.read' : 'band.normal'), state: calm ? 'unk' : 'ok', spans: normal.spans })
  if (unjudged.spans.length) out.push({ id: null, label: t('band.unjudged'), state: 'unk', spans: unjudged.spans })
  return out
}

// ── 결론과 한계의 자리 ────────────────────────────────────────────────────────

export type Mode = 'problem' | 'none' | 'unsure'

/** 일부만 읽었으면 문제가 없다고 하지 않는다 */
export function modeOf(d: Diagnosis): Mode {
  if (d.status === 'problem') return 'problem'
  return d.status === 'no_problem_found' && !d.partial ? 'none' : 'unsure'
}

/** 읽지 못한 부분이 있는가. 문제가 너무 많아 다 정리하지 못한 것은 읽지 못한 것이 아니다 */
export const isPartlyRead = (d: Diagnosis) => d.partial && !d.limits.every(x => !x.partial || x.key === 'limit.groups')

/** 다시 캡처할 때 10초 이상 기다리라는 안내가 온, 짧게 끊긴 캡처의 결론 */
export const isShortCapture = (f: Finding) => f.next_steps.some(s => s.text_msg?.key === 'step.capture_longer')

export interface LimitPlaces { partly: Limit[]; body: Limit[]; band: Limit[]; folded: Limit[] }

export function placeLimits(d: Diagnosis): LimitPlaces {
  const out: LimitPlaces = { partly: [], body: [], band: [], folded: [] }
  for (const x of d.limits) {
    if (x.partial) out.partly.push(x)
    else if (x.key === 'limit.har') out.band.push(x)
    // 찾지 못했다는 결론은 한계와 함께 읽어야 하므로 접지 않는다
    else if (d.status !== 'problem' || x.key === 'limit.only_ping' || x.key === 'limit.findings_cut') out.body.push(x)
    else out.folded.push(x)
  }
  out.partly.sort((a, b) => Number(b.key === 'limit.cut') - Number(a.key === 'limit.cut'))
  return out
}

export function limitText(x: Limit, d: Diagnosis, lang: Lang): string {
  const fallback = d.capture_limits[d.limits.indexOf(x)] ?? x.key
  if (x.key === 'limit.cut' && d.capture.end !== null) return translator(lang)('answer.cut', { time: clock(d.capture.end) })
  return say(lang, x, fallback)
}

export const isProblem = (f: Finding) => f.category === 'failure' && f.confidence !== 'inconclusive'

export interface Rows { name: number[]; address: number[]; main: number[]; notes: number[]; security: number[]; grouped: boolean }

/** 표의 줄. 순서는 API 가 준 그대로이고 나누기만 한다. 번호는 findings 의 순번이다 */
export function rowsOf(d: Diagnosis): Rows {
  const all = d.findings.map((_, i) => i), of = (c: string) => all.filter(i => d.findings[i].category === c)
  const s = d.search
  const listed = s && (s.result === 'finding' || (s.result === 'inconclusive' && s.findings.length > 0))
  if (s?.result === 'no_problem' && modeOfSearch(d) === 'no_problem') return { name: [], address: [], main: [], notes: s.notes, security: [], grouped: false }
  if (!s || !listed) return { name: [], address: [], main: of('failure'), notes: of('info'), security: of('security'), grouped: false }
  const address = s.findings.filter(i => s.by_address.includes(i)), name = s.findings.filter(i => !s.by_address.includes(i))
  const grouped = s.by_address.length > 0
  return { name: grouped ? name : [], address: grouped ? address : [], main: grouped ? [] : s.findings, notes: s.notes.filter(i => !s.findings.includes(i)), security: [], grouped }
}

/** 일부만 읽은 캡처에서는 찾은 통신도 문제가 없다고 하지 않는다 */
export function modeOfSearch(d: Diagnosis): NonNullable<Diagnosis['search']>['result'] | null {
  if (!d.search) return null
  return d.search.result === 'no_problem' && d.partial ? 'inconclusive' : d.search.result
}

/** 자동으로 고를 줄. 참고와 보안 신호는 고르지 않는다 */
export function firstRow(d: Diagnosis): number | null {
  const pool = d.search ? (d.search.result === 'finding' || d.search.result === 'inconclusive' ? d.search.findings : []) : d.findings.map((_, i) => i)
  const failures = pool.filter(i => d.findings[i]?.category === 'failure')
  return failures.find(i => isProblem(d.findings[i])) ?? failures[0] ?? null
}

// ── 시각 ────────────────────────────────────────────────────────────────────

const two = (n: number) => String(n).padStart(2, '0')
export function clock(ts: number): string {
  const d = new Date(ts * 1000)
  return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`
}
export function day(ts: number): string {
  const d = new Date(ts * 1000)
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`
}
export function zone(ts: number): string {
  const m = -new Date(ts * 1000).getTimezoneOffset()
  if (m === 0) return 'UTC'
  return `UTC${m > 0 ? '+' : '-'}${Math.floor(Math.abs(m) / 60)}${m % 60 ? `:${two(Math.abs(m) % 60)}` : ''}`
}
/** 날짜가 바뀌면 날짜도 쓴다 */
export function span(a: number | null, b: number | null, withDay = false): string | null {
  if (a === null || b === null) return null
  const many = day(a) !== day(b), start = `${withDay || many ? `${day(a)} ` : ''}${clock(a)}`
  const end = `${many ? `${day(b)} ` : ''}${clock(b)}`
  return start === end ? start : `${start} ~ ${end}`
}
export function lengthOf(seconds: number, t: T): string {
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return t('answer.length.s', { n: s })
  if (s < 3600) return t('answer.length.m', { m: Math.floor(s / 60), s: s % 60 })
  return t('answer.length.h', { h: Math.floor(s / 3600), m: Math.floor(s % 3600 / 60) })
}

export function sideText(f: Finding, t: T): string {
  if (f.kind === 'tls_alert' && (f.side === 'server' || f.side === 'client')) return t(`side.reject.${f.side}`)
  return t(f.side === 'server' || f.side === 'client' || f.side === 'network' ? `side.${f.side}` : 'side.unknown')
}

// ── 전달문 ──────────────────────────────────────────────────────────────────

const NAMES_IN_NOTE = 5
/** 눌러서 열리지 않게 하고, 요청의 ? 와 # 뒤는 뺀다. 보이지 않는 글자는 서버가 이미 바꿨다 */
const defang = (s: string) => s.replace(/[?#].*$/s, '').replace(/^(\w+:\/\/)[^/@]*@/, '$1').replace(/\./g, '[.]')

/** 찾은 글자를 전달문에 쓸 때. URL 에는 로그인 값이 있을 수 있으므로 서버 이름만 남기고, 이름은 눌러지지 않게 쓴다 */
export function askedHost(text: string): string {
  const range = /^[\da-f.:]+\/\d{1,3}$/i.test(text.trim())
  const host = range ? text.trim() : text.trim().replace(/^([a-z][\w+.-]*:)?\/\//i, '').replace(/[/?#\\].*$/s, '').replace(/^.*@/s, '')
  return /[a-z\u0080-\uffff]/i.test(host) && (host.match(/:/g)?.length ?? 0) < 2 ? host.replace(/\./g, '[.]') : host
}

export interface NoteContext { d: Diagnosis; lang: Lang; har: boolean; file: string; byAddress: boolean }

function tail(d: Diagnosis, lang: Lang): string[] {
  const t = translator(lang), ko = lang === 'ko'
  return d.limits.map(x => `[${ko ? '한계' : 'Limits'}] ${x.partial ? `${t(x.key === 'limit.groups' ? 'answer.partial.groups' : 'answer.partial')}. ` : ''}${limitText(x, d, lang)}`)
}

/** 근거가 모자란 결론. 큰 제목에는 판단할 수 없다는 말만 쓰고, 본 것은 그 아래에 쓴다 */
export const isUnsure = (f: Finding) => f.category === 'failure' && f.confidence === 'inconclusive'
export const unsureTitle = (d: Diagnosis): UiKey => d.status === 'problem' ? 'answer.unsure.one' : 'answer.unsure'

/** DNS 결론의 전달문 제목. 이름 대신 개수를 쓰므로 문장을 따로 둔다 */
function dnsTitle(f: Finding, lang: Lang): string | null {
  const ko = lang === 'ko', n = f.names_total, server = f.endpoints.dst || (ko ? '(주소 없음)' : '(no address)')
  const names = ko ? (n ? `이름 ${n}개` : '읽지 못한 이름') : n ? `${n} ${n === 1 ? 'name' : 'names'}` : 'unreadable names'
  const answers: Record<string, [string, string]> = {
    dns_servfail: [`의 답은 SERVFAIL입니다`, `DNS server ${server} answered SERVFAIL`],
    dns_refused: [`의 답은 거절(REFUSED)입니다`, `DNS server ${server} answered REFUSED`],
    dns_nxdomain: [`의 답은 없는 이름(NXDOMAIN)입니다`, `DNS server ${server} answered that ${n === 1 ? 'it does' : 'they do'} not exist (NXDOMAIN)`],
    dns_no_response: [`의 답이 없습니다`, `No answer from DNS server ${server}`],
  }
  const pcs = f.clients.length < 2 ? '' : ko ? `PC ${f.clients.length}대에서 ` : ` on ${f.clients.length} PCs`
  if (f.kind === 'dns_slow') return ko ? `${pcs}${names} 조회가 늦어졌습니다. DNS 서버 ${server}` : `Lookup was delayed for ${names}${pcs}. DNS server ${server}`
  const a = Object.prototype.hasOwnProperty.call(answers, f.kind) ? answers[f.kind] : null
  return a && (ko ? `${pcs}${names} 조회 실패. DNS 서버 ${server}${a[0]}` : `Lookup failed for ${names}${pcs}. ${a[1]}`)
}

// ── TLS 거절의 뜻 ────────────────────────────────────────────────────────────

const VERSIONS = new Set(['handshake_failure', 'protocol_version', 'insufficient_security'])
const CERTIFICATES = new Set(['bad_certificate', 'unsupported_certificate', 'certificate_revoked', 'certificate_expired', 'certificate_unknown', 'unknown_ca'])

/** 알림의 뜻과 맡길 담당. 알림만으로 원인을 확정하지 않는다 */
export function tlsMeaning(f: Finding, t: T): string {
  const alert = f.title_msg?.params?.alert, name = typeof alert === 'string' ? alert : ''
  const why = t(VERSIONS.has(name) ? 'tls.why.version' : CERTIFICATES.has(name) ? 'tls.why.certificate' : name === 'unrecognized_name' ? 'tls.why.name' : 'tls.why.other')
  if (f.side !== 'server' && f.side !== 'client') return why
  return `${why} ${t(CERTIFICATES.has(name) ? `tls.to.certificate.${f.side}` : `tls.to.${f.side}`)}`
}

/** 결론과 근거에는 주소와 숫자만 쓰고, 캡처에서 온 이름은 따로 한 줄에 적는다 */
export function handoff(f: Finding, { d, lang, har, file, byAddress }: NoteContext): string {
  const t = translator(lang), ko = lang === 'ko', info = f.category === 'info'
  const seen: string[] = []
  const hide = (text: string) => {
    if (text && !seen.includes(text)) seen.push(text)
    return ko ? '(아래 이름)' : '(name below)'
  }
  const total = Math.max(f.names_total ?? 0, 0)
  const names = f.names ?? []
  let title = say(lang, f.title_msg, ko ? '문제' : 'Problem', hide)
  if (f.kind.startsWith('dns_')) title = dnsTitle(f, lang) ?? title
  const why = f.why.map((_, i) => say(lang, f.why_msg?.[i], '', hide)).filter(Boolean).join(' ')
  const evidence = f.evidence.map((e, i) => `  ${i + 1}. ${say(lang, e.note_msg, '', hide)}${har ? '' : ` (${t('evidence.index', { n: e.packet_index + 1 })})`}`)
  const cannot = f.cannot_tell.map((_, i) => say(lang, f.cannot_tell_msg?.[i], '', hide)).filter(Boolean)
  const shown = names.length ? names.slice(0, NAMES_IN_NOTE) : seen.slice(0, NAMES_IN_NOTE)
  const { who, where } = whoWhere(f, t, har)
  const server = f.endpoints.dst ? where : ko ? '서버 (HAR에 적힌 주소)' : 'server (address in the HAR)'
  const from = f.clients.length > 1 ? f.clients.slice(0, NAMES_IN_NOTE).join(', ') + (f.clients.length > NAMES_IN_NOTE ? ` ${t('who.more', { n: f.clients.length - NAMES_IN_NOTE })}` : '') : who
  const time = span(f.first_seen, f.last_seen, true), unsure = isUnsure(f), port = har ? '' : portName(f.endpoints.dport, f.endpoints.proto, lang)
  const ask = isShortCapture(f) ? t('note.short') : f.side === 'server' ? (ko ? '위 시각 이 통신의 서버 로그와 상태를 확인해 주세요.' : 'Please check the server logs and status for this traffic at the time above.')
    : f.side === 'client' ? (ko ? '위 시각 이 PC의 프로그램과 설정을 확인해 주세요.' : 'Please check the program and settings on this PC at the time above.')
      : (ko ? '위 시각에 이 통신이 장비를 지났는지, 막혔다면 어떤 정책인지 확인해 주세요.' : 'Please check whether this traffic passed the device at the time above and, if blocked, by which policy.')
  const L = (k: string, e: string) => `[${ko ? k : e}]`
  return [
    info ? `${L('참고', 'Note')} ${ko ? '문제로 세지 않음.' : 'Not counted as a problem.'} ${title}` : `${L('결론', 'Finding')} ${unsure ? t(unsureTitle(d)) : title}`,
    unsure ? `${L('본 것', 'Seen')} ${title}` : '',
    `${L('근거', 'Basis')} ${why}`,
    `${L('대상', 'Endpoints')} ${from} → ${har && !f.endpoints.dst ? server : where}${port ? ` · ${port}` : ''}`,
    byAddress ? `${L('찾은 방법', 'Matched by')} ${ko ? '이름이 아니라 같은 주소로 찾음' : 'Same address, not the name'}` : '',
    shown.length ? `${L('캡처에 적힌 이름', 'Names in the capture')} ${shown.map(n => `"${defang(n)}"`).join(', ')}` : '',
    total > shown.length && shown.length ? `${L('이름', 'Names')} ${ko ? `처음 ${shown.length}개만 적음. 모두 ${total}개` : `First ${shown.length} only. ${total} in total`}` : '',
    `${L('범위', 'Scope')} ${[scope(f, lang, har), pcs(f, t)].filter(Boolean).join(' · ')}`,
    `${L('시각', 'Time')} ${time ? `${time} ${zone(f.first_seen!)}` : t('time.none')}`,
    `${L('확실한 정도', 'Confidence')} ${t(`conf.${f.confidence}`)}`,
    `${L('어느 쪽', 'Which side')} ${sideText(f, t)}`,
    `${L('증거', 'Evidence')} ${ko ? '파일' : 'File'} "${clean(file)}"`,
    ...evidence,
    cannot.length ? `${L('이 캡처로 알 수 없는 것', 'Cannot tell from this capture')} ${cannot.join(' / ')}` : '',
    ...tail(d, lang),
    info ? '' : `${L('요청', 'Request')} ${ask}`,
  ].filter(Boolean).join('\n')
}

/** 고른 줄이 없을 때의 전달문 */
export function handoffPlain(title: string, why: string, { d, lang, file }: Pick<NoteContext, 'd' | 'lang' | 'file'>, checked: string[] = []): string {
  const t = translator(lang), ko = lang === 'ko', time = span(d.capture.start, d.capture.end, true)
  return [
    `[${ko ? '결론' : 'Finding'}] ${title}`, why ? `[${ko ? '근거' : 'Basis'}] ${why}` : '',
    ...checked.map(x => `[${ko ? '확인한 것' : 'Checked'}] ${x}`),
    `[${ko ? '시각' : 'Time'}] ${time ? `${time} ${zone(d.capture.start!)}` : t('time.none')}`,
    `[${ko ? '증거' : 'Evidence'}] ${ko ? '파일' : 'File'} "${clean(file)}"`,
    ...tail(d, lang),
    `[${ko ? '요청' : 'Request'}] ${ko ? '증상이 있었던 정확한 시각과 PC 주소를 알려 주세요.' : 'Please send the exact time of the symptom and the PC address.'}`,
  ].filter(Boolean).join('\n')
}
