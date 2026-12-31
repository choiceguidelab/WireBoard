// HAR 의 요청을 그림과 창에 쓰는 규칙
import type { HarEntry } from '../api.ts'
import { clean } from './clean.ts'

/** 한꺼번에 그릴 요청의 상한. 더 많으면 고른 요청의 앞뒤만 그린다 */
export const DRAWN = 500

/** 그릴 구간 [시작, 끝). first: 고른 요청의 순번. 없으면 -1 */
export function windowOf(total: number, first: number): [number, number] {
  const from = total <= DRAWN || first < 0 ? 0 : Math.min(Math.max(0, first - 3), total - DRAWN)
  return [from, Math.min(total, from + DRAWN)]
}

const bare = (url: string) => url.replace(/[?#].*$/s, '')
/** 이름과 ? 뒤를 뺀 것 */
export const pathOf = (url: string) => clean(bare(url).replace(/^\w+:\/\/[^/]*/, '') || '/')
/** 로그인 값과 ? 뒤를 뺀 주소 */
export const urlOf = (url: string) => clean(bare(url).replace(/^(\w+:\/\/)[^/]*@/, '$1'))

export const sizeOf = (n: number) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`

const PARTS = ['blocked', 'dns', 'connect', 'ssl', 'send', 'wait', 'receive'] as const
export interface Part { name: typeof PARTS[number]; from: number; ms: number }

/** 걸린 시간의 나눔. HAR 에서 connect 는 ssl 을 품으므로 빼서 두 번 세지 않는다 */
export function partsOf(e: HarEntry): Part[] {
  let from = 0
  return PARTS.map(name => {
    const own = Math.max(e.timings[name] || 0, 0), ms = name === 'connect' ? Math.max(own - Math.max(e.timings.ssl || 0, 0), 0) : own
    const part = { name, from, ms }
    from += ms
    return part
  }).filter(p => p.ms > 0)
}
