// 진단 API 의 응답. 뜻은 docs/diagnosis-api.md
export type Lang = 'ko' | 'en'
export type Param = string | number | null | Msg | { text: string }
export interface Msg { key: string; params: Record<string, Param> }

export type StageName = 'dns' | 'tcp' | 'tls' | 'response' | 'teardown'
export interface Step {
  text: string; text_msg: Msg
  command: string; stop_command: string
  command_status: 'ok' | 'none' | 'blocked'
  where: string
  notices: string[]; notices_msg: Msg[]
}
export interface Evidence { session_id: string; packet_index: number; note: string; note_msg: Msg }
export interface Finding {
  kind: string
  category: 'failure' | 'info' | 'security'
  title: string; title_msg: Msg
  failed_stage: StageName | null
  side: string
  confidence: 'confirmed' | 'likely' | 'inconclusive'
  why: string[]; why_msg: Msg[]
  endpoints: { src: string; sport: number; dst: string; dport: number; proto: string }
  stages: { name: StageName; result: string }[]
  evidence: Evidence[]
  cannot_tell: string[]; cannot_tell_msg: Msg[]
  next_steps: Step[]
  affected_sessions: number
  ok_count?: number | null
  names: string[]; names_total: number
  clients: string[]; servers: string[]
  first_seen: number | null; last_seen: number | null
}
export interface Limit extends Msg { partial: boolean }
export interface Search {
  result: 'finding' | 'no_problem' | 'inconclusive' | 'not_in_capture' | 'unsupported'
  title: string; title_msg: Msg
  findings: number[]; notes: number[]; by_address: number[]
  sessions: number; judged: number
  next_steps: Step[]
}
export interface Diagnosis {
  status: 'problem' | 'no_problem_found' | 'inconclusive'
  partial: boolean
  capture: { start: number | null; end: number | null }
  capture_limits: string[]
  limits: Limit[]
  coverage: { sessions: number; judged: number; not_judged: number; connections: number }
  findings: Finding[]
  next_steps: Step[]
  search?: Search
}
