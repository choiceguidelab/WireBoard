// 문구 키와 값으로 문장을 만든다. 서버의 services/diagnosis/messages/__init__.py 의 render 와 같은 규칙이다.
import type { Lang, Msg, Param } from './types.ts'
import catalogJson from './catalog.json' with { type: 'json' }

export const catalog = catalogJson as Record<Lang, Record<string, string>>
const SLOT = /\{(\w+)(?::([^{}|]+)|\|([^{}|]*)\|([^{}|]*))?\}/g

/** 파이썬의 f"{v:.nf}" 와 같게: 정확히 가운데면 짝수로 */
function fixed(v: number, digits: number): string {
  const scaled = v * 10 ** digits
  if (Number.isSafeInteger(scaled * 2) && !Number.isInteger(scaled)) {
    const low = Math.floor(scaled)
    return ((low % 2 === 0 ? low : low + 1) / 10 ** digits).toFixed(digits)
  }
  return v.toFixed(digits)
}

function format(v: number, spec: string): string {
  if (spec === ',') return v.toLocaleString('en-US')
  if (spec === '%') return `${fixed(v * 100, 1)}%`
  return fixed(v, Number(spec.slice(1)))
}

/** 캡처에서 온 글자를 어떻게 보일지. 전달문에서는 결론에 이름을 섞지 않는다 */
export type ShowCaptured = (text: string) => string

export function render(lang: Lang, msg: Msg, captured: ShowCaptured = t => t): string | null {
  const template = catalog[lang][msg.key]
  if (template === undefined) return null
  return template.replace(SLOT, (_, name: string, spec?: string, one?: string, many?: string) => {
    const v: Param | undefined = msg.params[name]
    if (one !== undefined) return v === 1 ? one : many ?? ''
    if (v === null || v === undefined) return '?'
    if (typeof v === 'object') return 'key' in v ? render(lang, v, captured) ?? '?' : captured(v.text)
    if (typeof v === 'number' && spec) return format(v, spec)
    return String(v)
  })
}

const reported = new Set<string>()

/** 문장 하나. 모르는 키면 서버가 준 한국어 문장을 그대로 보이고 오류를 남긴다 */
export function say(lang: Lang, msg: Msg | undefined, fallback: string, captured?: ShowCaptured): string {
  const text = msg && render(lang, msg, captured)
  if (text !== null && text !== undefined) return text
  if (msg && !reported.has(msg.key)) {
    reported.add(msg.key)
    console.error('Unknown diagnosis message key:', msg.key)
  }
  return fallback
}

/** 명령에서 사람이 채울 자리의 이름을 그 언어로 바꾼다. 서버의 commands.py 의 in_language 와 같은 규칙이다 */
export const commandIn = (lang: Lang, command: string) => command.split(catalog.ko['step.nslookup.blank']).join(catalog[lang]['step.nslookup.blank'])
