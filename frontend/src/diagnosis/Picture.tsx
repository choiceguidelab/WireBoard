import { useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { fit, type Flow, type FlowStep } from './flow'
import type { Band } from './rules'

/** 칸의 실제 크기. 그림은 이 크기로 다시 그리고, 확대해서 글자를 키우지 않는다 */
export function Sized({ children, className = '' }: { children: (w: number, h: number) => ReactNode; className?: string }) {
  const box = useRef<HTMLDivElement>(null)
  const [size, setSize] = useState<[number, number]>([0, 0])
  useLayoutEffect(() => {
    const el = box.current
    if (!el) return
    const read = () => setSize(old => old[0] === el.clientWidth && old[1] === el.clientHeight ? old : [el.clientWidth, el.clientHeight])
    read()
    const watch = new ResizeObserver(read)
    watch.observe(el)
    return () => watch.disconnect()
  }, [])
  return <div ref={box} className={`dx-sized ${className}`}>{size[0] > 0 && children(...size)}</div>
}

const COLOR = { ok: 'var(--ok)', bad: 'var(--bad)', slow: 'var(--warn)', unk: 'var(--unk)' }
const onKey = (run: () => void) => (e: KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); run() } }

/** 두 주소 사이를 오간 패킷. 도착했는지 모르는 화살표는 중간에서 끊는다 */
export function FlowPicture({ flow, label, example = false, tall = 96 }: { flow: Flow; label: string; example?: boolean; tall?: number }) {
  return (
    <Sized className="dx-flow">{(W, H) => {
      const x1 = example ? 22 : 66, x2 = W - (example ? 22 : 40), mid = (x1 + x2) / 2
      const gaps = flow.steps.filter(s => s.gap).length
      const fixed = 32 + (flow.start ? 32 : 0) + gaps * 34 + (flow.end ? 24 : 4)
      const row = Math.max(23, Math.min(tall, (H - fixed) / Math.max(flow.steps.length, 1)))
      const height = Math.max(fixed + row * flow.steps.length, Math.min(H, 60))
      let y = 30
      const shapes: ReactNode[] = []
      if (flow.start) {
        shapes.push(<g key="start"><rect x={x1} y={y} width={x2 - x1} height="24" fill="var(--unk-bg)" /><text className="dx-k" x={mid} y={y + 16} textAnchor="middle">{fit(flow.start, x2 - x1 - 8)}</text></g>)
        y += 32
      }
      flow.steps.forEach((s, i) => {
        if (s.gap) {
          shapes.push(<g key={`g${i}`}><rect x={x1} y={y + 6} width={x2 - x1} height="24" fill={`var(--${s.gapState ?? 'unk'}-bg)`} />
            <text className="dx-k" x={mid} y={y + 22} textAnchor="middle">{fit(s.gap, x2 - x1 - 8)}</text></g>)
          y += 34
        }
        shapes.push(<Arrow key={i} s={s} y={y} row={row} W={W} x1={x1} x2={x2} />)
        y += row
      })
      return (
        <svg width={W} height={height} role="group" aria-label={label}>
          {[x1, x2].map(x => <line key={x} x1={x} x2={x} y1="22" y2={y + 4} stroke="var(--dline)" strokeWidth="2" />)}
          <text className="dx-k dx-m" x={example ? 4 : x1 - 30} y="13">{fit(flow.src, (W - 12) / 2, true)}</text>
          <text className="dx-k dx-m" x={W - 4} y="13" textAnchor="end">{fit(flow.dst, (W - 12) / 2, true)}</text>
          {shapes}
          {flow.end && <text className="dx-k" x={x2 - 4} y={y + 18} textAnchor="end" style={{ fill: `var(--${flow.endState ?? 'bad'})` }}>{flow.end}</text>}
        </svg>
      )
    }}</Sized>
  )
}

function Arrow({ s, y, row, W, x1, x2 }: { s: FlowStep; y: number; row: number; W: number; x1: number; x2: number }) {
  const at = y + row - (s.note && row >= 44 ? 24 : 9), color = COLOR[s.state], way = s.fwd ? 1 : -1
  // 중간 장비가 보낸 것은 가운데서 시작한다
  const from = s.middle ? x1 + (x2 - x1) * .6 : s.fwd ? x1 : x2, end = s.fwd ? x2 : x1
  const to = s.lost ? from + (end - from) * .74 : end, center = (from + to) / 2
  const body = (
    <>
      <rect className="dx-hit" x="0" y={y + 1} width={W} height={Math.max(row - 2, 1)} rx="4" />
      <text className="dx-m" x={x1 - 6} y={at + 4} textAnchor="end">{s.time}</text>
      <text className={s.state === 'ok' ? '' : 'dx-k'} x={s.middle ? (x1 + x2) / 2 : center} y={at - 6} textAnchor="middle">{fit(s.text, x2 - x1 - 10)}</text>
      <line x1={from} x2={to - (s.lost ? 0 : 8 * way)} y1={at} y2={at} stroke={color} strokeWidth="2" strokeDasharray={s.lost ? '6 4' : undefined} />
      {s.lost ? <text x={to + 8 * way} y={at + 5} textAnchor={s.fwd ? 'start' : 'end'} style={{ fill: color, fontWeight: 700, fontSize: 15 }}>?</text>
        : <path d={`M${to} ${at}l${-9 * way} -5v10z`} fill={color} />}
      {s.note && row >= 44 && <text className="dx-n" x={s.middle ? (x1 + x2) / 2 : center} y={at + 15} textAnchor="middle">{fit(s.note, x2 - x1 - 10)}</text>}
      {s.index && <text className="dx-m" x={W - 2} y={at + 4} textAnchor="end">{s.index}</text>}
    </>
  )
  if (!s.open) return <g>{body}</g>
  return <g className="dx-step-row" tabIndex={0} role="button" aria-label={s.label} onClick={s.open} onKeyDown={onKey(s.open)}><title>{s.label}</title>{body}</g>
}

/** 문제와 정상 통신이 언제 있었는지. 가로축은 캡처 전체다 */
export function TimeBand({ bands, start, end, cut, picked, label, unread, clock, onPick }: {
  bands: Band[]; start: number; end: number; cut: boolean; picked: number | null; label: string; unread: string; clock: (ts: number) => string; onPick: (i: number) => void
}) {
  const row = 21, height = bands.length * row + 20
  return (
    <div style={{ height }} className="dx-band-box"><Sized>{W => {
      const left = 126, edge = W - 8, right = cut ? edge - 110 : edge, total = Math.max(end - start, .001)
      const X = (ts: number) => left + (right - left) * Math.min(1, Math.max(0, (ts - start) / total))
      return (
        <svg width={W} height={height} role="group" aria-label={label}>
          {bands.map((b, i) => {
            const y = i * row, on = b.id !== null && b.id === picked, id = b.id
            const body = <>
              <rect className="dx-hit" x="0" y={y} width={W} height={row - 1} rx="4" />
              <text className={on ? 'dx-k' : ''} x="4" y={y + 14}>{fit(b.label, left - 12)}</text>
              <line x1={left} x2={right} y1={y + 10} y2={y + 10} stroke="var(--dline)" />
              {b.spans.map(([from, to], k) => <rect key={k} x={Math.min(X(from), right - 3)} y={y + 5} width={Math.max(3, X(to) - X(from))} height="10" rx="1.5" fill={COLOR[b.state]} />)}
            </>
            return id === null ? <g key={i}>{body}</g>
              : <g key={i} className={`dx-step-row${on ? ' dx-sel' : ''}`} tabIndex={0} role="button" aria-label={b.label} onClick={() => onPick(id)} onKeyDown={onKey(() => onPick(id))}>{body}</g>
          })}
          {cut && <g><rect x={right} y="0" width={edge - right} height={bands.length * row} fill="var(--unk-bg)" /><path d={`M${right} 0V${bands.length * row}`} stroke="var(--warn)" strokeWidth="2" />
            <text className="dx-k" x={(right + edge) / 2} y={bands.length * row / 2 + 4} textAnchor="middle">{unread}</text></g>}
          {[0, .25, .5, .75, 1].map(q => <text key={q} x={left + (right - left) * q} y={height - 4} textAnchor={q === 0 ? 'start' : q === 1 ? 'end' : 'middle'}>{clock(start + total * q)}</text>)}
        </svg>
      )
    }}</Sized></div>
  )
}

/** 고른 요청이 보이는 곳까지 그림의 칸을 내린다. 사람이 내린 것은 다른 요청을 고를 때까지 그대로 둔다 */
function Reveal({ y }: { y: number }) {
  const mark = useRef<SVGGElement>(null)
  // eslint-disable-next-line react-hooks/exhaustive-deps -- 처음 그릴 때만
  useLayoutEffect(() => { mark.current?.closest('.dx-sized')?.scrollTo(0, y) }, [])
  return <g ref={mark} />
}

/** HAR 의 요청마다 시작과 걸린 시간 */
export interface Request { id: string; name: string; at: string; start: number; ms: number; status: string; state: 'bad' | 'slow' | 'unk'; on: boolean }
export function Requests({ list, label, seconds, onOpen }: { list: Request[]; label: string; seconds: (ms: number) => string; onOpen: (id: string) => void }) {
  return (
    <Sized className="dx-fall">{(W, H) => {
      const row = Math.max(22, Math.min(34, (H - 24) / Math.max(list.length, 1))), left = Math.min(300, W * .42), right = W - 96
      const total = Math.max(...list.map(r => r.start + r.ms), 1), X = (ms: number) => left + (right - left) * ms / total
      const height = row * list.length + 22
      const first = list.findIndex(r => r.on)
      return (
        <svg width={W} height={height} role="group" aria-label={label}>
          <Reveal key={list[first]?.id ?? ''} y={Math.max(0, first - 2) * row} />
          {list.map((r, i) => {
            const y = i * row, text = [r.status, seconds(r.ms)].filter(Boolean).join(' · ')
            return (
              <g key={r.id} className={`dx-step-row${r.on ? ' dx-sel' : ''}`} tabIndex={0} role="button" aria-label={`${r.at} ${r.name} ${text}`} onClick={() => onOpen(r.id)} onKeyDown={onKey(() => onOpen(r.id))}>
                <title>{r.name}</title><rect className="dx-hit" x="0" y={y} width={W} height={row} />
                <text className={`dx-m${r.on ? ' dx-k' : ''}`} x="4" y={y + row / 2 + 4}>{r.at && <tspan>{r.at} </tspan>}{fit(r.name, left - (r.at ? 82 : 12), true)}</text>
                <rect x={X(r.start)} y={y + row * .25} width={Math.max(3, X(r.start + r.ms) - X(r.start))} height={row * .5} rx="2" fill={COLOR[r.state]} />
                <text className={r.state === 'unk' ? '' : 'dx-k'} x={W - 4} y={y + row / 2 + 4} textAnchor="end">{text}</text>
              </g>
            )
          })}
          {[0, .25, .5, .75, 1].map(q => <text key={q} x={left + (right - left) * q} y={height - 5} textAnchor={q === 0 ? 'start' : q === 1 ? 'end' : 'middle'}>+{seconds(total * q)}</text>)}
        </svg>
      )
    }}</Sized>
  )
}
