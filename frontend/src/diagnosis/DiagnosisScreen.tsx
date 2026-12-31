import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { getDiagnosis, getFlow, getHar, HttpError, type FlowData, type HarEntry } from '../api'
import type { Diagnosis, Evidence, Finding, Group, Lang, Limit, Step } from './types'
import { clean } from './clean'
import { commandIn, say } from './say'
import { translator, type T, type UiKey } from './ui'
import { drawFinding, drawOne, example, type Flow } from './flow'
import { DRAWN, windowOf } from './har'
import { FlowPicture, Requests, TimeBand } from './Picture'
import { RequestWindow } from './RequestWindow'
import { portName } from './ports'
import { took } from './took'
import {
  askedHost, bandsOf, clock, firstRow, GROUP_ROWS, TABLE_ROWS, groupCell, groupEnds, handoff, handoffPlain, isPartlyRead, isProblem, isSlow, isUnsure, kindLabel, lengthOf, limitText, MARK, MAX_ROWS, modeOf, modeOfSearch, OPEN_STEPS, pcs,
  placeLimits, rowsOf, scope, sideText, span, stageCell, STAGES, tlsMeaning, unsureTitle, whoWhere, zone,
} from './rules'
import './diagnosis.css'

interface Props {
  uploadId: string; filename: string; sourceType: string
  lang: Lang; onLang: (lang: Lang) => void
  onFlow: (sessionId: string, packet: number | null) => void
  onPackets: () => void; onTools: () => void; onNew: () => void
  exports: { label: string; run: () => void }[]
  /** 다른 화면에 갔다 와도 남길, 찾던 글자 */
  asked: { current: { id: string; text: string } }
  toast: (text: string) => void
}

const NAMES_SHOWN = 5
const isName = (q: string) => /[a-z\u0080-\uffff]/i.test(q) && (q.match(/:/g)?.length ?? 0) < 2

async function copyText(text: string): Promise<boolean> {
  try { await navigator.clipboard.writeText(text); return true } catch { /* 권한이 없으면 아래로 */ }
  const area = document.createElement('textarea')
  area.value = text
  document.body.appendChild(area); area.select()
  let done = false
  try { done = document.execCommand('copy') } catch { /* 아래에서 알린다 */ }
  area.remove()
  return done
}

export function DiagnosisScreen({ uploadId, filename, sourceType, lang, onLang, onFlow, onPackets, onTools, onNew, exports, asked, toast }: Props) {
  const t = useMemo(() => translator(lang), [lang])
  const har = sourceType === 'har'
  const [base, setBase] = useState<Diagnosis | null>(null)
  const [found, setFound] = useState<{ text: string; d: Diagnosis } | null>(null)
  const [error, setError] = useState<number | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [searchFailed, setSearchFailed] = useState(false)
  const [sel, setSel] = useState<number | null>(null)
  const [all, setAll] = useState(false)
  const [openNotes, setOpenNotes] = useState(false)
  const [group, setGroup] = useState<Group | null>(null)
  const [openGroups, setOpenGroups] = useState(false)
  const [openUnsure, setOpenUnsure] = useState(false)
  const [openSecurity, setOpenSecurity] = useState(false)
  const [entries, setEntries] = useState<HarEntry[]>([])
  const search = useRef<AbortController | null>(null)
  const whole = useRef<Diagnosis | null>(null)

  const ask = useCallback((text: string) => {
    search.current?.abort()
    setSearchFailed(false); setOpenNotes(false); setAll(false); setGroup(null); setOpenGroups(false); setOpenUnsure(false)
    const q = text.trim()
    asked.current = { id: uploadId, text: q }
    if (!q) { setBusy(false); setFound(null); setSel(whole.current ? firstRow(whole.current) : null); return }
    const stop = search.current = new AbortController()
    setBusy(true)
    getDiagnosis(uploadId, q, stop.signal)
      .then(d => { setFound({ text: q, d }); setSel(firstRow(d)); setOpenNotes(!!d.search?.notes.length); setBusy(false) })
      .catch(() => { if (!stop.signal.aborted) { setBusy(false); setSearchFailed(true) } })
  }, [uploadId, asked])

  useEffect(() => {
    const stop = new AbortController()
    setBase(null); setFound(null); setError(null); setInput(''); setSel(null); setEntries([]); setGroup(null); setOpenGroups(false); setOpenUnsure(false)
    getDiagnosis(uploadId, undefined, stop.signal)
      .then(d => { setBase(d); setSel(firstRow(d)); if (asked.current.id === uploadId && asked.current.text) { setInput(asked.current.text); ask(asked.current.text) } })
      .catch(e => { if (!stop.signal.aborted) setError(e instanceof HttpError ? e.status : 0) })
    if (har) {
      getHar(uploadId).then(h => { if (!stop.signal.aborted) setEntries(h.entries) }).catch(() => { /* 없으면 주소 기록 없음 */ })
    }
    return () => { stop.abort(); search.current?.abort() }
  }, [uploadId, har, attempt, ask, asked])

  const copy = useCallback(async (text: string) => toast(await copyText(text) ? t('copied') : t('copy.failed')), [t, toast])

  whole.current = base
  const d = found?.d ?? base
  const hosts = useMemo(() => Object.fromEntries(entries.map(e => [e.session_id, clean(e.host)])), [entries])
  const hostOf = useCallback((e: Evidence): string | undefined => hosts[e.session_id], [hosts])
  const header = (
    <header className="dx-head">
      <b className="dx-brand">WireBoard</b>
      <span className="dx-mono dx-file" title={filename}>{filename}</span>
      {d && <span className="dx-t2">{t(har ? 'head.requests' : isPartlyRead(d) ? 'head.read' : 'head.connections', { n: d.coverage.connections })} · {
        span(d.capture.start, d.capture.end, true) ?? t('time.none')}{d.capture.start !== null && ` (${zone(d.capture.start)})`}</span>}
      <nav>
        <button className="dx-b" onClick={onPackets}>{t('nav.packets')}</button>
        <button className="dx-b" onClick={onTools}>{t('nav.tools')}</button>
        <details className="dx-menu">
          <summary className="dx-b">{t('nav.export')}</summary>
          <div>{exports.map(x => <button key={x.label} className="dx-b" onClick={x.run}>{x.label}</button>)}</div>
        </details>
        <button className="dx-b" onClick={onNew}>{t('nav.new')}</button>
        <button className="dx-b" lang={lang === 'ko' ? 'en' : 'ko'} onClick={() => onLang(lang === 'ko' ? 'en' : 'ko')}>{t('nav.lang')}</button>
      </nav>
    </header>
  )

  if (error !== null) {
    return (
      <div className="dx" lang={lang}>{header}
        <main className="dx-center"><section className="dx-card" role="alert">
          <h1>{t('fail.title')}</h1>
          <p className="dx-t2">{t('fail.code', { code: error || 'network' })}</p>
          <button className="dx-b dx-p" onClick={() => setAttempt(n => n + 1)}>{t('fail.retry')}</button>
        </section></main>
      </div>
    )
  }
  if (!d) {
    return <div className="dx" lang={lang}>{header}<main className="dx-center"><Waiting t={t} label={t('load.analyze')} /></main></div>
  }

  const places = placeLimits(d), rows = rowsOf(d)
  const picked = sel !== null ? d.findings[sel] : undefined
  const problems = d.findings.filter(isProblem).length
  const result = modeOfSearch(d)

  let besides: string
  if (busy) besides = t('ask.busy')
  else if (searchFailed) besides = t('ask.failed')
  else if (result && d.search) {
    const count = (list: number[]) => list.filter(i => isProblem(d.findings[i])).length
    besides = result === 'finding'
      ? rows.grouped ? t('ask.found.name', { a: count(rows.name), b: count(rows.address) }) : t('ask.found', { n: count(d.search.findings) })
      : result === 'no_problem' ? t('ask.none') : result === 'inconclusive' ? d.search.title_msg.key === 'search.some_unjudged' ? t('ask.mixed', { n: d.search.unjudged }) : t('ask.unsure') : ''
  } else {
    const mode = modeOf(d)
    besides = mode === 'problem' ? t(isPartlyRead(d) ? 'ask.count.partial' : d.partial ? 'ask.count.groups' : 'ask.count', { n: problems })
      : mode === 'none' ? t('ask.none') : t(d.partial ? 'ask.unsure.partial' : 'ask.unsure')
  }

  const pick = (i: number) => { setSel(i); setGroup(null) }
  const { normal, unjudged } = d.traffic
  // 문제가 없으면 첫 통신의 흐름을 보여 준다. 오른쪽 답은 그대로다
  const problem = picked && !group
  const trouble = rows.main.length + rows.name.length + rows.address.length
  const room = !trouble || (normal.groups_total <= GROUP_ROWS && trouble + normal.groups_total <= TABLE_ROWS)
  const groups = openGroups ? normal.groups : room ? normal.groups.slice(0, GROUP_ROWS) : []
  // 문제가 있으면 한 줄로 접는다. 없으면 판단하지 못한 것이 있다는 것이 바로 보여야 한다
  const unsure = openUnsure ? unjudged.groups : [...rows.main, ...rows.name, ...rows.address].some(i => isProblem(d.findings[i])) ? [] : unjudged.groups.slice(0, Math.max(1, modeOf(d) === 'unsure' ? GROUP_ROWS : TABLE_ROWS - groups.length))
  const unseen = unjudged.groups_total - unsure.length
  const shownGroup = group ?? (picked ? null : groups[0] ?? unsure[0] ?? null)
  const calm = isPartlyRead(d)
  const groupRow = (g: Group, judged: boolean) => <GroupRow key={`${judged}${g.session_id}`} g={g} selected={g === shownGroup} onPick={() => { setGroup(g); setSel(null) }}
    lang={lang} t={t} calm={calm || !judged} count={!judged && (g.pings || g.packets) ? `${t('band.unjudged')} · ${amountOf(g, t)}` : t(!judged ? 'unjudged.count' : calm ? 'normal.count.partial' : 'normal.count', { n: g.connections })} />
  const hidden = normal.groups_total - groups.length, listed = groups.reduce((n, g) => n + g.connections, 0)
  const row = (i: number) => <Row key={i} f={d.findings[i]} selected={i === sel} onPick={() => pick(i)} lang={lang} t={t} har={har} hostOf={hostOf} />
  const limit = all ? Infinity : MAX_ROWS
  const judgedKey: UiKey | null = d.search || normal.groups.length || unsure.length ? null
    : d.findings.some(f => f.category === 'failure') ? (d.partial ? 'row.judged.partial' : 'row.judged') : (d.partial ? 'row.judged.only.partial' : 'row.judged.only')
  const bands = bandsOf(d, sel, lang)
  const tryPcs = result === 'inconclusive' || result === 'not_in_capture'
    ? d.traffic.pcs.slice(0, 8) : []

  return (
    <div className="dx" lang={lang}>{header}
      {places.band.length > 0 && <div className="dx-band">{places.band.map(x => limitText(x, d, lang)).join(' ')}</div>}
      <main className="dx-main">
        <form className="dx-ask" role="search" onSubmit={e => { e.preventDefault(); ask(input) }}>
          <label htmlFor="dx-q">{t(har ? 'ask.label.har' : 'ask.label')}</label>
          <input id="dx-q" value={input} placeholder={t('ask.hint')} autoComplete="off" spellCheck={false} maxLength={300} list="dx-pcs"
            onChange={e => { setInput(e.target.value); if (!e.target.value && found) ask('') }} />
          <datalist id="dx-pcs">{d.traffic.pcs.map(ip => <option key={ip} value={ip} />)}</datalist>
          <button className="dx-b" type="submit">{t('ask.go')}</button>
          {found && <button className="dx-b" type="button" onClick={() => { setInput(''); ask('') }}>{t('ask.clear')}</button>}
          <span className="dx-t2" role="status">{besides}</span>
        </form>
        {tryPcs.length > 0 && (
          <div className="dx-chips"><span className="dx-t2">{t('ask.try')}</span>
            {tryPcs.map(ip => <button key={ip} className="dx-b dx-mono" onClick={() => { setInput(ip); ask(ip) }}>{ip}</button>)}
          </div>
        )}
        <div className="dx-grid">
          <div className="dx-left">
            <section className="dx-card dx-table">
              <table>
                <thead><tr><th scope="col">{t('col.who')}</th>{STAGES.map(s => <th key={s} scope="col">{t(`col.${s}`)}</th>)}</tr></thead>
                <tbody>
                  {rows.grouped && <GroupTitle text={t('group.name', { text: found?.text ?? '' })} empty={rows.name.length ? '' : t('group.none')} />}
                  {rows.name.map(row)}
                  {rows.grouped && <GroupTitle text={t('group.address')} />}
                  {rows.address.map(row)}
                  {rows.main.slice(0, limit).map(row)}
                  {rows.main.length > limit && <Line><button className="dx-more" onClick={() => setAll(true)}>{t('row.more', { n: rows.main.length - MAX_ROWS })}</button></Line>}
                  {judgedKey && <Line><span className="dx-pad dx-t2">{t(judgedKey, { n: d.coverage.judged })}</span></Line>}
                  {groups.map(g => groupRow(g, true))}
                  {hidden > 0 && !openGroups && <Line><button className="dx-more" onClick={() => setOpenGroups(true)}>▸ {groups.length ? t('normal.rest', { n: hidden, m: t(calm ? 'normal.count.partial' : 'normal.count', { n: normal.connections - listed }) })
                    : t(calm ? 'normal.fold.partial' : 'normal.fold', { n: normal.servers_total, m: t(calm ? 'normal.count.partial' : 'normal.count', { n: normal.connections }) })}</button></Line>}
                  {hidden > 0 && openGroups && <Line><span className="dx-pad dx-t2">{t('normal.unlisted', { n: hidden })}</span></Line>}
                  {unsure.map(g => groupRow(g, false))}
                  {unseen > 0 && !openUnsure && <Line><button className="dx-more" onClick={() => setOpenUnsure(true)}>▸ {t('unjudged.fold', { n: unseen, m: unjudged.connections - unsure.reduce((n, g) => n + g.connections, 0) })}</button></Line>}
                  {unseen > 0 && openUnsure && <Line><span className="dx-pad dx-t2">{t('normal.unlisted', { n: unseen })}</span></Line>}
                  {rows.notes.length > 0 && <Line><button className="dx-more" aria-expanded={openNotes} onClick={() => setOpenNotes(v => !v)}>
                    {openNotes ? '▾' : '▸'} {t('row.notes', { n: rows.notes.length })}</button></Line>}
                  {openNotes && rows.notes.map(row)}
                  {rows.security.length > 0 && <Line><button className="dx-more" aria-expanded={openSecurity} onClick={() => setOpenSecurity(v => !v)}>
                    {openSecurity ? '▾' : '▸'} {t('row.security', { n: rows.security.length })}</button></Line>}
                  {openSecurity && rows.security.map(row)}
                </tbody>
              </table>
            </section>
            {!har && d.capture.start !== null && d.capture.end !== null && bands.length > 0 && (
              <section className="dx-card dx-when"><h2>{t('band.title')}</h2>
                <TimeBand bands={bands} start={d.capture.start} end={d.capture.end} cut={d.limits.some(x => x.key === 'limit.cut')} picked={problem ? sel : null}
                  label={t('band.title')} unread={t('band.unread')} clock={clock} onPick={pick} /></section>
            )}
            <PictureCard key={shownGroup?.session_id ?? sel ?? 'none'} uploadId={uploadId} d={d} f={problem ? picked : undefined} g={shownGroup} unsure={!!shownGroup && unjudged.groups.includes(shownGroup)} t={t} lang={lang} har={har} entries={entries} onFlow={onFlow} onAsk={text => { setInput(text); ask(text) }} />
          </div>
          <Answer key={`${sel}-${group?.session_id ?? ''}-${found?.text ?? ''}`} d={d} f={picked} g={rows.main.length || rows.grouped ? group : null} unsure={!!group && unjudged.groups.includes(group)} asked={found?.text ?? ''} byAddress={!!d.search && sel !== null && d.search.by_address.includes(sel)}
            t={t} lang={lang} har={har} file={filename} hostOf={hostOf} copy={copy} onPick={i => { setOpenNotes(true); pick(i) }} />
        </div>
      </main>
    </div>
  )
}

// ── 표 ──────────────────────────────────────────────────────────────────────

const Line = ({ children }: { children: ReactNode }) => <tr className="dx-line"><td colSpan={6}>{children}</td></tr>
const GroupTitle = ({ text, empty = '' }: { text: string; empty?: string }) =>
  <><tr className="dx-group"><th colSpan={6} scope="colgroup">{text}</th></tr>{empty && <Line><span className="dx-pad dx-t2">{empty}</span></Line>}</>

type HostOf = (e: Evidence) => string | undefined

function Row({ f, selected, onPick, lang, t, har, hostOf }: { f: Finding; selected: boolean; onPick: () => void; lang: Lang; t: T; har: boolean; hostOf: HostOf }) {
  const { who, where } = whoWhere(f, t, har, hostOf)
  const names = f.kind.startsWith('dns_') && f.names?.length ? say(lang, f.title_msg?.params?.names as never, f.names[0]) : ''
  // 어느 단계인지 정해지지 않은 종류는 이름 아래에 적는다
  const label = f.category === 'security' ? say(lang, f.title_msg, f.title) : f.failed_stage ? '' : kindLabel(f.kind, lang)
  const small = [names, label, f.category === 'security' ? '' : scope(f, lang, har, true)].filter(Boolean).join(' · ')
  return (
    <tr className={selected ? 'dx-on' : ''} onClick={onPick}>
      <td><button className="dx-who" aria-pressed={selected} onClick={e => { e.stopPropagation(); onPick() }}>
        <Ends who={who} where={where} /><small>{small}</small></button></td>
      {STAGES.map(s => {
        const c = stageCell(f, s, lang)
        return <td key={s}><span className={`dx-tag dx-${c.state}`} title={c.label} aria-label={c.label}>{c.mark ?? MARK[c.state]}{c.text && ` ${c.text}`}</span></td>
      })}
    </tr>
  )
}

/** 주소와 포트는 숫자 중간에서 나뉘지 않게 한 덩어리로 둔다. 긴 이름은 접힌다 */
const Ends = ({ who, where }: { who: string; where: string }) =>
  <span className="dx-mono"><span className="dx-end">{who} →</span> <span className={where.length <= 21 ? 'dx-end dx-nw' : 'dx-end'}>{(where.match(/:/g)?.length ?? 0) > 1 ? where.split(':').map((x, i) => <span key={i}>{i > 0 && <>:<wbr /></>}{x}</span>) : where}</span></span>

/** 판단하지 못한 묶음에서 본 수 */
const amountOf = (g: Group, t: T) => g.pings ? t('unjudged.pings', { a: g.pings.sent, b: g.pings.answered }) : g.packets ? t('unjudged.packets', { a: g.packets.out, b: g.packets.in }) : ''

function GroupRow({ g, selected, onPick, lang, t, calm, count }: { g: Group; selected: boolean; onPick: () => void; lang: Lang; t: T; calm: boolean; count: string }) {
  const { who, where } = groupEnds(g, t)
  const small = [g.kind === 'dns' ? t('normal.dns') : g.kind === 'ping' ? 'ICMP' : g.kind === 'har' ? '' : g.name, count, g.resent > 0 && t('normal.resent', { n: g.resent })].filter(Boolean).join(' · ')
  return (
    <tr className={selected ? 'dx-on' : ''} onClick={onPick}>
      <td><button className="dx-who" aria-pressed={selected} onClick={e => { e.stopPropagation(); onPick() }}>
        <Ends who={who} where={where} /><small>{small}</small></button></td>
      {STAGES.map(s => {
        const c = groupCell(g, s, lang, calm)
        return <td key={s}><span className={`dx-tag dx-${c.state}`} title={c.label} aria-label={c.label}>{c.mark ?? MARK[c.state]}{c.text && ` ${c.text}`}</span></td>
      })}
    </tr>
  )
}

// ── 패킷 그림 ─────────────────────────────────────────────────────────────────────

function PictureCard({ uploadId, d, f, g, unsure, t, lang, har, entries, onFlow, onAsk }: {
  uploadId: string; d: Diagnosis; f?: Finding; g: Group | null; unsure: boolean; t: T; lang: Lang; har: boolean; entries: HarEntry[]; onFlow: Props['onFlow']; onAsk: (text: string) => void
}) {
  const [flows, setFlows] = useState<Record<string, FlowData>>({})
  useEffect(() => {
    if (har) return
    let gone = false
    const ids = f ? [...f.evidence.map(e => e.session_id), f.compare?.session_id] : [g?.session_id]
    for (const id of new Set(ids)) {
      if (!id) continue
      getFlow(uploadId, id).then(x => { if (!gone) setFlows(v => ({ ...v, [id]: x })) }).catch(() => { /* 그리지 못하면 목록으로 남는다 */ })
    }
    return () => { gone = true }
  }, [uploadId, f, g, har])

  if (har) return <HarCard d={d} f={f} g={g} t={t} lang={lang} entries={entries} />
  if (!f && g) {
    const data = flows[g.session_id]
    const calm = isPartlyRead(d)
    const flow = data?.packets.length ? drawOne(data, data.session.src_ip === g.server && data.session.dst_ip !== g.server ? data.session.dst_ip : data.session.src_ip, unsure || calm ? 'unk' : 'ok', lang, t, onFlow, g.kind === 'dns') : null
    const title = t(unsure ? 'flow.title.seen' : calm ? 'flow.normal.partial' : 'flow.normal')
    const one = <div><h2>{title} <small>{t('evidence.hint')}</small></h2>{flow && <FlowPicture flow={flow} label={title} tall={150} />}</div>
    return (
      <section className="dx-card dx-pic"><div className="dx-pair dx-with-hosts">{one}<Hosts d={d} t={t} lang={lang} onAsk={onAsk} /></div></section>
    )
  }
  if (!f?.evidence.length) return null
  const other = f.compare && flows[f.compare.session_id]
  let beside: Flow | null = null
  if (f.compare && other?.packets.length) beside = drawOne(other, f.compare.client, isPartlyRead(d) ? 'unk' : 'ok', lang, t, onFlow)
  const drawn = drawFinding(f, flows, lang, t, onFlow)
  const state = stateOf(f)
  return (
    <section className="dx-card dx-pic">
      <div className="dx-pair">
        <div><h2>{t(state === 'bad' ? 'flow.title' : state === 'slow' ? 'flow.title.slow' : 'flow.title.seen')} <small>{t('evidence.hint')}</small></h2>
          {drawn && <FlowPicture flow={drawn.flow} label={t('flow.title.seen')} />}</div>
        {beside && f.compare ? <div><h2>{t('flow.compare')} <small>{t(`compare.${f.compare.relation}`)}</small></h2><FlowPicture flow={beside} label={t('flow.compare')} /></div>
          : <div><h2>{t('flow.example')}</h2><FlowPicture flow={example(f, t)} label={t('flow.example')} example /></div>}
      </div>
      {drawn && drawn.others.length > 0 && (
        <div className="dx-others"><span className="dx-t2">{t('flow.others')}</span>
          {drawn.others.map((e, i) => {
            const x = flows[e.session_id], p = x?.packets[e.packet_index]
            return <button key={i} className="dx-b dx-mono" onClick={() => onFlow(e.session_id, e.packet_index)}>
              {p ? `${clock(p.ts)} ${p.direction === 'fwd' ? x.session.src_ip : x.session.dst_ip}` : t('evidence.index', { n: e.packet_index + 1 })}</button>
          })}
        </div>
      )}
    </section>
  )
}

/** HAR 의 요청마다 걸린 시간. 많으면 고른 요청의 앞뒤만 그리고 나머지 수를 알린다 */
function HarCard({ d, f, g, t, lang, entries }: { d: Diagnosis; f?: Finding; g: Group | null; t: T; lang: Lang; entries: HarEntry[] }) {
  const [open, setOpen] = useState<HarEntry | null>(null)
  const at = (e: HarEntry) => d.capture.start !== null ? clock(d.capture.start + e.start_offset_ms / 1000) : ''
  const states = useMemo(() => new Map(d.findings.filter(x => x.category === 'failure').reverse().flatMap(x => x.evidence.map(e => [e.session_id, stateOf(x)] as const))), [d])
  if (!entries.length) return null
  const picked = new Set(f ? f.evidence.map(e => e.session_id) : g ? [g.session_id] : [])
  const [from, to] = windowOf(entries.length, entries.length > DRAWN ? entries.findIndex(e => picked.has(e.session_id)) : -1)
  const shown = entries.slice(from, to), start = shown[0].start_offset_ms
  const list = shown.map(e => ({
    id: e.session_id, name: clean(e.path), at: at(e), start: from ? e.start_offset_ms - start : e.start_offset_ms, ms: Math.max(e.total_ms, 0), status: e.status ? String(e.status) : '–',
    state: states.get(e.session_id) ?? 'unk' as const, on: picked.has(e.session_id),
  }))
  return (
    <section className="dx-card dx-pic"><h2>{t('flow.requests')} <small>{t('evidence.hint')}</small></h2>
      {shown.length < entries.length && <p className="dx-t2 dx-s" role="status">{t('flow.cut', { n: entries.length, m: shown.length, a: from, b: entries.length - to })}</p>}
      <Requests list={list} label={t('flow.requests')} seconds={ms => took(ms, lang)} onOpen={id => setOpen(shown.find(x => x.session_id === id) ?? null)} />
      {open && <RequestWindow e={open} at={at(open)} t={t} lang={lang} onClose={() => setOpen(null)} />}
    </section>
  )
}

const PC_ROWS = 20, SERVER_ROWS = 10

/** 이 캡처에 나온 PC와 서버. 신고받은 주소가 들어 있는지 보고, 누르면 그 통신만 찾는다 */
function Hosts({ d, t, lang, onAsk }: { d: Diagnosis; t: T; lang: Lang; onAsk: (text: string) => void }) {
  const servers = new Map<string, { ports: Set<string>; names: Set<string> }>()
  for (const g of [...d.traffic.normal.groups, ...d.traffic.unjudged.groups]) {
    if (!g.server) continue
    const s = servers.get(g.server) ?? { ports: new Set<string>(), names: new Set<string>() }
    if (g.port && s.ports.size < 5) s.ports.add(portName(g.port, g.proto, lang, g.app) || String(g.port))
    if (g.name) s.names.add(g.name)
    servers.set(g.server, s)
  }
  const total = Math.max(d.traffic.normal.servers_total, d.traffic.unjudged.servers_total, servers.size)
  const pcs = d.traffic.pcs.slice(0, PC_ROWS), list = [...servers].slice(0, SERVER_ROWS)
  return (
    <div><h2>{t('hosts.title')} <small>{t('hosts.hint')}</small></h2>
      <div className="dx-hosts">
        <div><b>{t('hosts.pcs', { n: d.traffic.pcs_total })}</b>
          <div className="dx-chips">{pcs.map(ip => <button key={ip} className="dx-b dx-mono" onClick={() => onAsk(ip)}>{ip}</button>)}
            {d.traffic.pcs_total > pcs.length && <span className="dx-t2">{t('hosts.more.pcs', { n: d.traffic.pcs_total - pcs.length })}</span>}</div></div>
        <div><b>{t('hosts.servers', { n: total })}</b>
          <ul>{list.map(([ip, s]) => <li key={ip}><button className="dx-b dx-mono" onClick={() => onAsk(ip)}>{ip}</button>
            <span className="dx-t2">{[[...s.ports].join(', '), ...[...s.names].slice(0, 1)].filter(Boolean).join(' · ')}</span></li>)}</ul>
          {total > list.length && <span className="dx-t2">{t('hosts.more.servers', { n: total - list.length })}</span>}</div>
      </div></div>
  )
}

const stateOf = (f: Finding): 'bad' | 'slow' | 'unk' => {
  if (f.category !== 'failure' || f.confidence === 'inconclusive') return 'unk'
  return isSlow(f.kind) ? 'slow' : 'bad'
}

// ── 답 ──────────────────────────────────────────────────────────────────────

interface AnswerProps {
  d: Diagnosis; f?: Finding; g: Group | null; unsure: boolean; asked: string; byAddress: boolean
  t: T; lang: Lang; har: boolean; file: string; hostOf: HostOf
  copy: (text: string) => void; onPick: (i: number) => void
}

/** 펼칠 것이 있는 할 일 */
const canOpen = (s: Step) => s.command_status !== 'none' || s.notices.length > 0
const localStep = (text: string): Step => ({ text, text_msg: undefined as never, command: '', stop_command: '', command_status: 'none', where: '', notices: [], notices_msg: [] })

function Answer({ d, f, g, unsure, asked, byAddress, t, lang, har, file, hostOf, copy, onPick }: AnswerProps) {
  const places = placeLimits(d), s = d.search, result = modeOfSearch(d), info = f?.category === 'info'
  const lines = (list: Limit[]) => list.map(x => limitText(x, d, lang))
  let title = '', lead = '', body: string[] = [], steps: Step[], cannot: string[] = []
  const above: string[] = []
  /** text: 찾은 글자를 어떻게 쓸지. 전달문에는 URL 의 뒷부분을 넣지 않는다 */
  const searchTitle = (text: string) => !s ? '' : result === 'no_problem' ? t('answer.search.none') : result === 'not_in_capture' ? t('answer.search.absent', { text })
    : say(lang, s.result === 'no_problem' ? { key: 'search.partly_read', params: { text: { text } } } : s.title_msg, s.title, () => text)
  const inGroup = !!f && !!asked && !byAddress && f.kind.startsWith('dns_') && f.names_total > 1 && isName(asked) && f.names[0]?.toLowerCase() !== asked.toLowerCase()

  if (f) {
    title = say(lang, f.title_msg, f.title)
    body = f.why.slice(0, 2).map((x, i) => say(lang, f.why_msg?.[i], x))
    // 근거가 모자란 결론은 실패처럼 읽히지 않게, 판단할 수 없다는 말을 먼저 한다
    if (isUnsure(f)) { lead = title; title = t(unsureTitle(d)); body = body.slice(0, 1) }
    if (f.kind === 'tls_alert') body = [body[0], tlsMeaning(f, t)]
    cannot = f.cannot_tell.map((x, i) => say(lang, f.cannot_tell_msg?.[i], x))
    steps = f.next_steps
    if (byAddress) above.push(f.kind.startsWith('dns_') ? t('answer.by_address.dns') : t('answer.by_address', { text: asked }))
    if (inGroup) above.push(t('answer.in_group', { text: asked }))
    const dnsLimit = d.limits.find(x => x.key === 'limit.dns_addresses')
    if (dnsLimit && f.category === 'failure' && stageCell(f, 'dns', lang).state === 'unk') cannot.push(limitText(dnsLimit, d, lang))
  } else if (g) {
    const { who, where } = groupEnds(g, t)
    title = t(unsure ? 'unjudged.title' : isPartlyRead(d) ? 'normal.partial' : 'answer.search.none')
    body = [`${who} → ${where}`]
    steps = []
  } else if (s) {
    title = searchTitle(asked)
    if (result === 'not_in_capture') body = [t('answer.search.absent.why')]
    if (result === 'no_problem') body = [span(d.capture.start, d.capture.end) ?? t('time.none')]
    steps = s.next_steps
  } else {
    const mode = modeOf(d), n = d.coverage.sessions
    title = t(mode === 'none' ? 'answer.none' : 'answer.unsure')
    if (mode === 'none') {
      const { start, end } = d.capture
      body = [start !== null && end !== null ? t('answer.none.why', { start: clock(start), length: lengthOf(end - start, t), n }) : t('answer.none.why.no_time', { n })]
    } else body = [d.partial ? t('answer.unsure.partial') : '']
    steps = [...(d.partial ? [localStep(t('steps.resave'))] : mode === 'unsure' ? [localStep(t('steps.both'))] : []), ...d.next_steps]
  }
  if (result === 'unsupported') steps = []
  if (isPartlyRead(d)) cannot = [t('cannot.unread'), ...cannot]

  const notes = !f && s ? s.notes : []
  const missing = lines(places.body)
  const checked = !f && !g && !s && modeOf(d) === 'none' ? (['tcp', 'dns', 'udp', 'ping', 'har'] as const).filter(k => d.traffic.normal.kinds[k]).map(k => t(`checked.${k}`, { n: d.traffic.normal.kinds[k]! })) : []
  const note = result === 'unsupported' || (g && !f) ? '' : f ? handoff(f, { d, lang, har, file, byAddress }) : handoffPlain(s ? searchTitle(askedHost(asked)) : title, [...body, ...(s ? [] : missing)].filter(Boolean).join(' '), { d, lang, file }, checked)
  const about = f ?? g, time = about && span(about.first_seen, about.last_seen)

  return (
    <section className="dx-card dx-answer" aria-live="polite">
      <div>
        {info && <span className="dx-itag">{t('answer.note')}</span>}
        {above.map(x => <p key={x} className="dx-t2 dx-s">{x}</p>)}
        <h1>{title}</h1>
        {lead && <p><b>{lead}</b></p>}
        {body.filter(Boolean).map((x, i) => <p key={i} className="dx-t2">{x}</p>)}
      </div>
      {places.partly.length > 0 && <div className="dx-partly" role="note"><b>{t(isPartlyRead(d) ? 'answer.partial' : 'answer.partial.groups')}</b> {lines(places.partly).join(' ')}</div>}
      {missing.length > 0 && <p><b>{t(d.status === 'inconclusive' ? 'answer.missing' : 'answer.limits.title')}:</b> <span className="dx-t2">{missing.join(' ')}</span></p>}
      {notes.map(i => (
        <p key={i} className="dx-noteline"><b>{t('answer.note.short')}</b> <span className="dx-t2">{say(lang, d.findings[i].title_msg, d.findings[i].title)}</span>{' '}
          <button className="dx-b" onClick={() => onPick(i)}>{t('answer.details')}</button></p>
      ))}
      {f && f.names_total > 1 && <Names f={f} t={t} />}
      {f && (
        <dl className="dx-facts">
          {f.category !== 'security' && <div><dt>{t('fact.side')}</dt><dd>{sideText(f, t)}</dd></div>}
          <div><dt>{t('fact.confidence')}</dt><dd>{t(`conf.${f.confidence}`)}</dd></div>
          {!har && portName(f.endpoints.dport, f.endpoints.proto, lang) && <div><dt>{t('fact.port')}</dt><dd>{portName(f.endpoints.dport, f.endpoints.proto, lang)}</dd></div>}
          {f.category !== 'security' && <div><dt>{t('fact.scope')}</dt><dd>{[scope(f, lang, har), pcs(f, t)].filter(Boolean).join(' · ')}</dd></div>}
          <div><dt>{t('fact.time')}{f.first_seen !== null && ` (${zone(f.first_seen)})`}</dt><dd className="dx-mono">{time ?? t('time.none')}</dd></div>
          {har && !f.endpoints.dst && <div><dt>{t('col.who')}</dt><dd>{whoWhere(f, t, har, hostOf).where}</dd></div>}
        </dl>
      )}
      {!f && g && (
        <dl className="dx-facts">
          <div><dt>{t('fact.scope')}</dt><dd>{[unsure && g.pings ? amountOf(g, t) : t(unsure ? 'unjudged.count' : isPartlyRead(d) ? 'normal.count.partial' : 'normal.count', { n: g.connections }), g.clients_total ? t('fact.pcs', { n: g.clients_total }) : ''].filter(Boolean).join(' · ')}</dd></div>
          <div><dt>{t('fact.time')}{g.first_seen !== null && ` (${zone(g.first_seen)})`}</dt><dd className="dx-mono">{time ?? t('time.none')}</dd></div>
          {g.names_total > 0 && <div><dt>{t('fact.name')}</dt><dd className="dx-mono">{g.name}{g.names_total > 1 && ` +${g.names_total - 1}`}</dd></div>}
        </dl>
      )}
      {checked.length > 0 && <div className="dx-checked"><h2>{t('checked.title')}</h2><ul>{checked.map(x => <li key={x}>{x}</li>)}</ul></div>}
      {cannot.length === 1 && <p><b>{t('cannot.title')}:</b> <span className="dx-t2">{cannot[0]}</span></p>}
      {cannot.length > 1 && <div className="dx-cannot"><b>{t('cannot.title')}</b><ul>{cannot.map(x => <li key={x}>{x}</li>)}</ul></div>}
      {places.folded.length > 0 && (
        <details className="dx-limits"><summary>{t('answer.limits', { n: places.folded.length })}</summary>
          <ul>{lines(places.folded).map(x => <li key={x}>{x}</li>)}</ul></details>
      )}
      {steps.length > 0 && <Steps steps={steps} title={t(info ? 'steps.title.note' : 'steps.title')} open={info ? 0 : OPEN_STEPS} t={t} lang={lang} copy={copy} />}
      {note && (
        <div className="dx-handoff">
          <div className="dx-top"><h2>{t('note.title')}</h2><button className="dx-b dx-p" onClick={() => copy(note)}>{t('note.copy')}</button></div>
          <pre tabIndex={0}>{note}</pre>
        </div>
      )}
    </section>
  )
}

function Names({ f, t }: { f: Finding; t: T }) {
  const rest = f.names.slice(NAMES_SHOWN)
  return (
    <div className="dx-names">
      <b>{t('answer.names', { n: f.names_total })}</b> <span className="dx-mono">{f.names.slice(0, NAMES_SHOWN).join(', ')}</span>
      {rest.length > 0 && <details><summary>{t('answer.names.rest', { n: rest.length })}</summary><div className="dx-mono">{rest.join(', ')}</div>
        {f.names_total > f.names.length && <p className="dx-t2 dx-s">{t('answer.names.unlisted', { n: f.names_total, m: f.names.length })}</p>}</details>}
    </div>
  )
}

// ── 다음에 할 일 ──────────────────────────────────────────────────────────────

const WHERE = new Set(['fortigate', 'linux_server', 'linux', 'windows'])

function Steps({ steps, title, open, t, lang, copy }: { steps: Step[]; title: string; open: number; t: T; lang: Lang; copy: (text: string) => void }) {
  // 펼칠 것이 있는 할 일만 센다. 글자뿐인 할 일은 늘 보인다
  const ranks = steps.map((s, i) => canOpen(s) ? i : -1).filter(i => i >= 0)
  const shown = open <= 0 ? 0 : ranks.length ? (ranks[Math.min(open, ranks.length) - 1] + 1) : 1
  const one = (s: Step, i: number) => {
    const head = <>{s.text_msg ? say(lang, s.text_msg, s.text) : s.text}{WHERE.has(s.where) && <span className="dx-where">{t(`where.${s.where}` as UiKey)}</span>}</>
    // 명령이 없는 할 일은 펼칠 것이 없다
    if (!canOpen(s)) return <p key={i} className="dx-step">{head}</p>
    return <details key={i} className="dx-step" open={i < shown}><summary>{head}</summary><StepBody s={s} t={t} lang={lang} copy={copy} /></details>
  }
  // 낮은 창에서는 나머지 할 일을 전달문 아래로 내린다 (diagnosis.css)
  const first = Math.max(1, shown)
  return (
    <>
      <div className="dx-steps"><h2>{title}</h2>{steps.slice(0, first).map(one)}</div>
      {steps.length > first && <div className="dx-rest">{steps.slice(first).map((s, i) => one(s, first + i))}</div>}
    </>
  )
}

function StepBody({ s, t, lang, copy }: { s: Step; t: T; lang: Lang; copy: (text: string) => void }) {
  const notices = s.notices.map((x, i) => say(lang, s.notices_msg?.[i], x)).join(' ')
  const command = commandIn(lang, s.command)
  if (s.command_status === 'blocked') return <p className="dx-nocmd">{notices || t('steps.blocked')}</p>
  if (s.command_status !== 'ok') return <p className="dx-t2 dx-s">{notices}</p>
  if (s.stop_command) {
    return (
      <div className="dx-dbg">
        <pre>{command}</pre>
        <div>
          <button className="dx-b" onClick={() => copy(command)}>{t('steps.copy.start')}</button>
          <p className="dx-t2 dx-s">{notices}</p>
          <div className="dx-stop"><div><b>{t('steps.stop')}</b><button className="dx-b" onClick={() => copy(s.stop_command)}>{t('steps.copy')}</button></div><pre>{s.stop_command}</pre></div>
        </div>
      </div>
    )
  }
  return (
    <>
      {notices && <p className="dx-t2 dx-s">{notices}</p>}
      <div className="dx-cmd"><pre>{command.split(' ').map((w, i) => <span key={i}>{i > 0 && ' '}<span className="dx-nw">{w}</span></span>)}</pre><button className="dx-b" onClick={() => copy(command)}>{t('steps.copy')}</button></div>
    </>
  )
}

// ── 기다림과 파일 오류 ─────────────────────────────────────────────────────────

/** 서버는 얼마나 남았는지 알려 주지 않으므로 지난 시간을 보인다. sent: 올린 비율 */
export function Waiting({ t, label, sent }: { t: T; label: string; sent?: number }) {
  const [seconds, setSeconds] = useState(0)
  useEffect(() => {
    const id = window.setInterval(() => setSeconds(n => n + 1), 1000)
    return () => window.clearInterval(id)
  }, [])
  const known = sent !== undefined && sent < 1
  return (
    <section className="dx-card dx-wait" role="status">
      <h1>{label}</h1>
      <div className={`dx-bar${known ? '' : ' dx-run'}`} role="progressbar" aria-label={label} aria-valuenow={known ? Math.round(sent * 100) : undefined}>
        <i style={known ? { width: `${sent * 100}%` } : undefined} /></div>
      <p className="dx-t2" aria-hidden>{known ? `${Math.round(sent * 100)}% · ` : ''}{t('load.elapsed', { n: seconds })}{seconds >= 5 && ` · ${t('load.long')}`}</p>
    </section>
  )
}

export function FileError({ t, status, lang, onLang, onNew }: { t: T; status: number; lang: Lang; onLang: (l: Lang) => void; onNew: () => void }) {
  const why: UiKey = status === 422 ? 'file.422' : status === 413 ? 'file.413' : status === 400 || status === 415 ? 'file.400' : 'file.other'
  return (
    <div className="dx" lang={lang}>
      <header className="dx-head"><b className="dx-brand">WireBoard</b><nav>
        <button className="dx-b" onClick={onNew}>{t('nav.new')}</button>
        <button className="dx-b" lang={lang === 'ko' ? 'en' : 'ko'} onClick={() => onLang(lang === 'ko' ? 'en' : 'ko')}>{t('nav.lang')}</button></nav></header>
      <main className="dx-center"><section className="dx-card" role="alert">
        <h1>{t('file.title')}</h1><p>{t(why)}</p><p className="dx-t2">{t('file.why')}</p>
        <h2>{t('steps.title')}</h2>
        <ul>{(['file.step.resave', 'file.step.wireshark', 'file.step.fortigate'] as const).map(k => <li key={k}>{t(k)}</li>)}</ul>
        <button className="dx-b dx-p" onClick={onNew}>{t('nav.new')}</button>
      </section></main>
    </div>
  )
}
