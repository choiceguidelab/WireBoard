// 진단 API 의 응답을 표준 입력으로 받아 화면의 규칙 함수를 돌린다. tests/test_first_screen.py 가 부른다.
import { readFileSync } from 'node:fs'
import * as R from '../src/diagnosis/rules.ts'
import { catalog, render } from '../src/diagnosis/say.ts'
import { UI } from '../src/diagnosis/ui.ts'
import type { Diagnosis, Finding, Lang, Msg } from '../src/diagnosis/types.ts'

const input = JSON.parse(readFileSync(0, 'utf8')) as { name: string; har: boolean; d: Diagnosis }[]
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

for (const { name, har, d } of input) {
  walk(name, d)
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

// 모르는 종류와 키가 와도 멈추지 않는다
const odd = { ...(input.find(x => x.d.findings.length)!.d.findings[0]), kind: 'brand_new', failed_stage: 'tcp' } as Finding
check(R.kindLabel('brand_new', 'ko') === '문제' && R.kindLabel('constructor', 'en') === 'Problem', '모르는 종류')
check(R.stageCell(odd, 'tcp', 'en').text === 'Problem' && render('en', { key: 'no.such', params: {} }) === null, '모르는 키')
const keys = (x: object) => Object.keys(x).sort().join()
check(keys(UI.ko) === keys(UI.en) && keys(catalog.ko) === keys(catalog.en), '두 언어의 키가 다름')
const slots = (s: string) => [...new Set([...s.matchAll(/\{(\w+)/g)].map(m => m[1]))].sort().join()
for (const k of Object.keys(UI.ko) as (keyof typeof UI.ko)[]) check(slots(UI.ko[k]) === slots(UI.en[k]), k, '빈칸이 다름')
check(R.endpoint('2001:db8::1', 443) === '[2001:db8::1]:443' && R.endpoint('', 443) === '' && R.endpoint('192.0.2.1', 0) === '192.0.2.1', '주소')

console.log(JSON.stringify(bad.slice(0, 40)))
