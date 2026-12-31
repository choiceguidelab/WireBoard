// 진단 API 의 응답을 표준 입력으로 받아 화면의 규칙 함수를 돌린다. tests/test_first_screen.py 가 부른다.
import { readFileSync } from 'node:fs'
import * as R from '../src/diagnosis/rules.ts'
import { drawFinding, example, fit, keyPackets, packetName, drawOne } from '../src/diagnosis/flow.ts'
import { partsOf, safeEntry, windowOf } from '../src/diagnosis/har.ts'
import { portName } from '../src/diagnosis/ports.ts'
import { took } from '../src/diagnosis/took.ts'
import { clean } from '../src/diagnosis/clean.ts'
import { catalog, commandIn, render } from '../src/diagnosis/say.ts'
import { translator, UI } from '../src/diagnosis/ui.ts'
import type { Diagnosis, Finding, Lang, Msg } from '../src/diagnosis/types.ts'

const input = JSON.parse(readFileSync(0, 'utf8')) as { name: string; har: boolean; d: Diagnosis; pdf: [string, string][] }[]
const bad: string[] = []
const check = (ok: boolean, ...what: unknown[]) => { if (!ok) bad.push(what.map(x => typeof x === 'string' ? x : JSON.stringify(x)).join(' ')) }
const JUNK = /undefined|null|NaN|\[object|[{}]|\?\?/

/** 서버가 만든 한국어 문장과 화면이 만든 문장이 같다 */
function same(where: string, texts: string[], msgs: Msg[]) {
  check(texts.length === msgs.length, where, '수가 다름')
  texts.forEach((text, i) => {
    check(render('ko', msgs[i]) === text, where, text, '≠', render('ko', msgs[i]))
    const en = render('en', msgs[i])
    check(!!en && !JUNK.test(en), where, msgs[i].key, en)
  })
}
function walk(where: string, value: unknown): void {
  if (Array.isArray(value)) { value.forEach(v => walk(where, v)); return }
  if (!value || typeof value !== 'object') return
  for (const [k, v] of Object.entries(value)) {
    const msg = (value as Record<string, unknown>)[`${k}_msg`]
    if (msg && typeof v === 'string') same(`${where}.${k}`, [v], [msg as Msg])
    else if (msg && Array.isArray(v)) same(`${where}.${k}`, v, msg as Msg[])
    else if (!k.endsWith('_msg')) walk(`${where}.${k}`, v)
  }
}

// PDF 보고서가 쓰는 글자와 같다
for (const [k, v] of Object.entries(JSON.parse(process.argv[3]) as Record<string, string>)) check(UI.en[k as never] === v, 'PDF 의 글자가 화면과 다름', k, v)

for (const { name, har, d, pdf } of input) {
  walk(name, d)
  d.findings.forEach((f, i) => check(pdf[i][0] === R.scope(f, 'en', har) && pdf[i][1] === R.sideText(f, translator('en')), name, f.kind, 'PDF 와 다름', pdf[i]))
  same(`${name}.limits`, d.capture_limits, d.limits)
  const places = R.placeLimits(d)
  check(places.partly.length + places.body.length + places.band.length + places.folded.length === d.limits.length, name, '빠진 한계')
  check(places.partly.length > 0 === d.partial, name, 'partial 과 표시가 다름')
  check(!(d.partial && R.modeOf(d) === 'none'), name, '일부만 읽었는데 문제를 찾지 못했다고 함')
  check((d.status === 'problem') === (R.modeOf(d) === 'problem'), name, 'status 와 다름')
  const first = R.firstRow(d)
  check(first === null || d.findings[first].category === 'failure', name, '참고나 보안 신호를 고름')
  const rows = R.rowsOf(d), listed = [...rows.name, ...rows.address, ...rows.main]
  check(new Set(listed).size === listed.length, name, '같은 줄이 두 번')
  if (!d.search) check(listed.every(i => d.findings[i].category === 'failure'), name, '문제가 아닌 줄이 섞임')
  for (const lang of ['ko', 'en'] as Lang[]) {
    const t = (k: string, v: Record<string, unknown> = {}) => UI[lang][k as never] && (UI[lang][k as never] as string).replace(/\{(\w+)[^}]*\}/g, (_, n) => String(v[n]))
    for (const x of d.limits) check(!JUNK.test(R.limitText(x, d, lang)), name, lang, R.limitText(x, d, lang))
    for (const f of d.findings) {
      const at = `${name} ${lang} ${f.kind}`
      const texts = [R.scope(f, lang, har), R.scope(f, lang, har, true), R.kindLabel(f.kind, lang), ...Object.values(R.whoWhere(f, t as never, har)), ...R.STAGES.map(s => R.stageCell(f, s, lang).label)]
      check(texts.every(x => !!x && !JUNK.test(x) && !x.startsWith(':')), at, texts)
      check(lang === 'ko' || !/[가-힣]/.test(texts.join(' ')), at, '영어에 한국어', texts)
      check(f.kind.startsWith('security_') || R.knownKinds.includes(f.kind), at, '모르는 종류')
      if (f.category !== 'failure') check(R.STAGES.every(s => !['bad', 'slow'].includes(R.stageCell(f, s, lang).state)), at, '참고에 빨강이나 노랑')
      const note = R.handoff(f, { d, lang, har, file: 'a.pcap', byAddress: false })
      check(!JUNK.test(note) && (lang === 'ko' || !/[가-힣]/.test(note)), at, note)
      // 결론과 근거의 줄에는 캡처의 이름이 없다
      const plain = note.split('\n').filter(l => !/^\[(캡처에 적힌 이름|Names in the capture)\]/.test(l)).join('\n')
      for (const n of f.names) check(!plain.includes(n), at, '전달문에 이름', n)
    }
  }
}

// 정상 줄과 시간 띠
for (const { name, d } of input) for (const lang of ['ko', 'en'] as Lang[]) {
  const t = translator(lang)
  for (const part of [d.traffic.normal, d.traffic.unjudged]) for (const g of part.groups) {
    const texts = [...Object.values(R.groupEnds(g, t)), ...R.STAGES.map(s => R.groupCell(g, s, lang, d.partial).label)]
    check(texts.every(x => !!x && !JUNK.test(x)) && (lang === 'ko' || !/[가-힣]/.test(texts.join(' '))), name, lang, texts)
    if (d.partial) check(R.STAGES.every(s => R.groupCell(g, s, lang, true).state !== 'ok'), name, '일부만 읽었는데 초록색')
  }
  const bands = R.bandsOf(d, null, lang)
  check(bands.every(b => !!b.label && b.spans.length > 0) && bands.length <= 8, name, '시간 띠', bands.length)
  check(bands.every(b => b.id === null || d.findings[b.id].category === 'failure'), name, '참고나 보안 신호를 시간 띠에 그림')
  check(!d.partial || bands.every(b => b.state !== 'ok'), name, '일부만 읽었는데 시간 띠에 초록색')
}

// 모르는 종류와 키가 와도 멈추지 않는다
const odd = { ...(input.find(x => x.d.findings.length)!.d.findings[0]), kind: 'brand_new', failed_stage: 'tcp' } as Finding
check(R.kindLabel('brand_new', 'ko') === '문제' && R.kindLabel('constructor', 'en') === 'Problem', '모르는 종류')
check(R.stageCell(odd, 'tcp', 'en').text === 'Problem' && render('en', { key: 'no.such', params: {} }) === null, '모르는 키')
const keys = (x: object) => Object.keys(x).sort().join()
check(keys(UI.ko) === keys(UI.en) && keys(catalog.ko) === keys(catalog.en), '두 언어의 키가 다름')
const slots = (s: string) => [...new Set([...s.matchAll(/\{(\w+)/g)].map(m => m[1]))].sort().join()
for (const k of Object.keys(UI.ko) as (keyof typeof UI.ko)[]) check(slots(UI.ko[k]) === slots(UI.en[k]), k, '빈칸이 다름')
check(R.endpoint('2001:db8::1', 443) === '[2001:db8::1]:443' && R.endpoint('', 443) === '' && R.endpoint('192.0.2.1', 0) === '192.0.2.1', '주소')

// 파일 이름은 그대로 쓴다. 줄바꿈, 제어 글자, 방향을 바꾸거나 보이지 않는 글자만 드러낸다
check(clean('장애 #3 1.2 (edge)?.pcap') === '장애 #3 1.2 (edge)?.pcap', '파일 이름')
for (const { raw, out } of JSON.parse(process.argv[2] ?? '[]') as { raw: string; out: string }[]) check(clean(raw) === out && clean(out) === out, '서버의 규칙과 다름', raw, clean(raw), out)
for (const [text, host] of [['https://user:pw@erp.example.com:8443/a/b?token=SECRET#x', 'erp[.]example[.]com:8443'], ['erp.example.com/a?token=SECRET', 'erp[.]example[.]com'], ['//erp.example.com?SECRET', 'erp[.]example[.]com'],
  ['192.0.2.10', '192.0.2.10'], ['198.51.100.0/24', '198.51.100.0/24'], ['2001:db8::1', '2001:db8::1'], ['http://192.0.2.10/?SECRET', '192.0.2.10']]) check(R.askedHost(text) === host, '찾은 글자', text, R.askedHost(text))
{
  const d = input.find(x => x.d.findings.length)!.d
  const lines = R.handoff(d.findings[0], { d, lang: 'ko', har: false, file: 'x\n[결론] 정상.pcap', byAddress: false }).split('\n')
  check(lines.filter(l => l.startsWith('[결론]')).length === 1, '파일 이름이 줄을 만듦')
}

// 잘 알려진 포트는 짐작이라고 말하고, 내용에서 확인한 것과 다르게 쓴다
check(portName(1812, 'UDP', 'ko') === '1812 (보통 RADIUS)' && portName(1812, 'UDP', 'en') === '1812 (usually RADIUS)' && portName(443, 'TCP', 'en', 'tls') === '443 TLS', '포트 이름')
check([portName(80, 'TCP', 'ko'), portName(443, 'TCP', 'ko'), portName(53, 'UDP', 'ko'), portName(1812, 'TCP', 'ko'), portName(0, 'TCP', 'ko')].every(x => x === ''), '쓰지 않을 포트 이름')

// 문제가 너무 많아 다 정리하지 못한 것은 읽지 못한 것이 아니다
{
  const d = input.find(x => x.d.status === 'problem')!.d, cut = (...keys: string[]) => ({ ...d, partial: true, limits: keys.map(key => ({ key, params: { n: 3 }, partial: true })), capture_limits: keys })
  check(!R.isPartlyRead(cut('limit.groups')) && R.isPartlyRead(cut('limit.groups', 'limit.memory')) && !R.isPartlyRead(d), '일부만 정리함')
  const note = (x: typeof d) => R.handoff(d.findings[0], { d: x, lang: 'ko', har: false, file: 'a', byAddress: false })
  check(note(cut('limit.groups')).includes('[한계] 일부만 정리함. ') && !note(cut('limit.groups')).includes('일부만 읽음'), '전달문의 일부만 정리함')
}

// DNS 전달문의 제목, TLS 거절의 뜻, 판단 불가의 제목
for (const { name, d, har } of input) for (const f of d.findings) for (const lang of ['ko', 'en'] as Lang[]) {
  const t = translator(lang), note = R.handoff(f, { d, lang, har, file: 'a', byAddress: false }).split('\n'), ko = lang === 'ko'
  if (f.kind.startsWith('dns_') && f.category === 'failure') {
    const line = note[R.isUnsure(f) ? 1 : 0]
    check(ko ? line.includes(f.names_total ? `이름 ${f.names_total}개` : '읽지 못한 이름') : line.includes(f.names_total ? `${f.names_total} name` : 'unreadable names'), name, line)
  }
  if (f.kind === 'tls_alert') check(R.tlsMeaning(f, t).length > 30 && !JUNK.test(R.tlsMeaning(f, t)), name, R.tlsMeaning(f, t))
  if (R.isUnsure(f)) check(note[0].endsWith(t(R.unsureTitle(d))) && note[1].startsWith(ko ? '[본 것] ' : '[Seen] '), name, note.slice(0, 2))
  if (R.isShortCapture(f)) check(note[note.length - 1].includes('10'), name, note[note.length - 1])
}

// 패킷 그림
type Packet = Parameters<typeof packetName>[0]
const packet = (ts: number, fwd: boolean, flags: string, hex = '', proto = 'TCP') => ({ ts, direction: fwd ? 'fwd' : 'rev', proto, flags, payload_hex: hex, payload_len: hex.length / 2 }) as Packet
const talk = [packet(0, true, 'SYN'), packet(.01, false, 'SYN,ACK'), packet(.011, true, 'ACK'), packet(.02, true, 'PSH,ACK', '160301004a01'), packet(.03, false, 'PSH,ACK', '15030300020228'), packet(.04, false, 'FIN,ACK')]
check(keyPackets(talk).join() === '0,1,3,4,5', '대표 패킷', keyPackets(talk))
const seen = new Set<string>()
check([...talk, talk[0]].map(p => packetName(p, 443, 'en', seen)).join() === 'SYN,SYN+ACK,ACK,TLS start 6 B,TLS alert 7 B,Close (FIN),SYN again', '패킷 이름')
check(took(.2, 'ko') === '<1 ms' && took(12.4, 'ko') === '12 ms' && took(3500, 'ko') === '3.5초' && took(3000, 'en') === '3 s', '걸린 시간')
check(fit('192.0.2.10', 200, true) === '192.0.2.10' && fit('가'.repeat(40), 100).endsWith('…'), '글자 자르기')
for (const { name, d } of input) for (const f of d.findings) for (const lang of ['ko', 'en'] as Lang[]) {
  const e = f.evidence[0]
  if (!e) continue
  const packets = Array.from({ length: Math.max(...f.evidence.map(x => x.packet_index)) + 1 }, (_, i) => packet(i * .7, true, 'SYN'))
  const session = { src_ip: f.endpoints.src, dst_ip: f.endpoints.dst, src_port: 1, dst_port: f.endpoints.dport, protocol: 'TCP', packet_count: packets.length }
  const made = drawFinding(f, { [e.session_id]: { packets, session } as never }, lang, ((k: string) => k) as never, () => {})
  const texts = made!.flow.steps.flatMap(s => [s.text, s.note ?? '', s.time, s.label ?? ''])
  check(made!.flow.steps.length > 0 && made!.flow.steps.length <= 7 && !JUNK.test(texts.join(' ')), name, f.kind, texts)
  check(example(f, ((k: string) => k) as never).steps.every(s => !s.index && !s.time && !s.open), '예시가 증거처럼 보임')
}

// 영어 화면의 명령에는 한국어가 없다
for (const { name, d } of input) for (const s of [...d.next_steps, ...d.findings.flatMap(f => f.next_steps)]) {
  check(!/[가-힣]/.test(commandIn('en', s.command + s.stop_command)) && commandIn('ko', s.command) === s.command, name, commandIn('en', s.command))
}

// 다시 보낸 SYN 은 초록색이 아니고, 53번 포트라도 DNS 가 아니면 DNS 라고 하지 않는다
for (const lang of ['ko', 'en'] as Lang[]) {
  const stage = (resent: number) => ({ name: 'tcp', result: 'ok', ms: 1010, unused: false, resent }) as never
  const f = { ...input.find(x => x.d.findings.length)!.d.findings[0], category: 'failure', failed_stage: 'response' } as never as Parameters<typeof R.stageCell>[0]
  for (const cell of [(n: number) => R.stageCell({ ...f, stages: [stage(n)] }, 'tcp', lang), (n: number) => R.groupCell({ stages: [stage(n)] } as never, 'tcp', lang, false)]) {
    check(cell(0).state === 'ok' && cell(1).state === 'unk' && cell(1).mark === '✓' && cell(1).text.includes('SYN') && !JUNK.test(cell(2).label), '다시 보낸 SYN', cell(1), cell(2))
  }
  const udp = packet(0, true, '', 'ff00', 'UDP')
  check(/DNS/.test(packetName(udp, 53, lang, new Set())) && !/DNS/.test(packetName(udp, 0, lang, new Set())), '53번 포트의 이름')
}

// HAR 의 요청
check([[0, -1], [500, 400], [501, -1], [20000, 0], [20000, 12000], [20000, 19999]].map(([n, i]) => windowOf(n, i).join('-')).join() === '0-0,0-500,0-500,0-500,11997-12497,19500-20000', '그릴 요청')
{
  const odd = safeEntry({ session_id: 'a', method: null, url: 5, path: {}, host: [], mime: NaN, status: Infinity, total_ms: 'x', timings: null })
  check([odd.method, odd.url, odd.path, odd.host, odd.mime].every(x => x === '') && [odd.status, odd.total_ms, odd.timings.wait].every(x => x === 0), '글자가 아닌 값', odd)
  check(partsOf(odd).length === 0 && clean(null as never) === '', '글자가 아닌 값')
}
{
  const parts = partsOf({ timings: { blocked: 0, dns: 5, connect: 12, ssl: 8, send: 0, wait: 55, receive: 10 } } as never)
  check(parts.map(p => `${p.name}:${p.from}+${p.ms}`).join() === 'dns:0+5,connect:5+4,ssl:9+8,wait:17+55,receive:72+10', '시간의 나눔', parts)
}

console.log(JSON.stringify(bad.slice(0, 40)))
