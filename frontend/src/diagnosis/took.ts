import type { Lang } from './types.ts'

/** 걸린 시간을 읽기 쉬운 단위로 */
export function took(ms: number, lang: Lang): string {
  if (ms < 1) return '<1 ms'
  if (ms < 1000) return `${Math.round(ms)} ms`
  const s = ms / 1000, n = s >= 100 ? String(Math.round(s)) : s.toFixed(1).replace(/\.0$/, '')
  return lang === 'ko' ? `${n}초` : `${n} s`
}
