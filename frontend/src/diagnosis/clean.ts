// 캡처나 파일에서 온 글자를 화면에 쓰기 전에 거르는 규칙. 서버의 services/diagnosis/wording.py 의 clean 과 같다
const MAX = 120
/** 글자로 분류되지만 아무것도 그리지 않는 것 */
const INVISIBLE = /[\u034F\u115F\u1160\u17B4\u17B5\u2800\u3164\uFFA0\u{1D159}\uFE00-\uFE0F\u180B-\u180F\u{E0100}-\u{E01EF}]/u
const HIDDEN = /[\p{C}\p{Z}]/u
const SHORT: Record<string, string> = { '\n': '\\n', '\r': '\\r', '\t': '\\t' }

/** 줄바꿈, 제어 글자, 방향을 바꾸는 글자, 보이지 않는 글자를 \u202e 처럼 보이게 적고 120자에서 자른다 */
export function clean(text: string): string {
  if (typeof text !== 'string') return ''
  const out = Array.from(text).slice(0, MAX + 1).flatMap(c => {
    if (c === ' ' || !(HIDDEN.test(c) || INVISIBLE.test(c))) return [c]
    const n = c.codePointAt(0)!, hex = n.toString(16)
    return Array.from(SHORT[c] ?? (n < 0x10000 ? `\\u${hex.padStart(4, '0')}` : `\\U${hex.padStart(8, '0')}`))
  })
  return out.length <= MAX ? out.join('') : `${out.slice(0, MAX).join('')}…`
}
