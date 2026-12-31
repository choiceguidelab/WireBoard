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
  stages: Stage[]
  evidence: Evidence[]
  cannot_tell: string[]; cannot_tell_msg: Msg[]
  next_steps: Step[]
  affected_sessions: number
  ok_count?: number | null
  names: string[]; names_total: number
  clients: string[]; servers: string[]
  first_seen: number | null; last_seen: number | null
  spans: Span[]
  compare: Compare | null
}
export type Span = [start: number, end: number]
export interface Stage { name: StageName; result: string; ms: number | null; unused: boolean; /** 연결되기 전에 다시 보낸 SYN 의 수 */ resent: number }
export interface Compare { relation: 'same_server' | 'same_client' | 'nearby'; session_id: string; client: string; server: string; port: number; proto: string }
/** 문제를 찾지 못했거나 판단하지 못한 통신을 상대마다 묶은 것 */
export interface Group {
  kind: 'tcp' | 'dns' | 'udp' | 'ping' | 'har'; clients_total: number; client: string; server: string; port: number; proto: string
  name: string; name_source: string; names_total: number; connections: number; /** SYN 을 다시 보낸 연결의 수 */ resent: number
  app: 'tls' | 'http' | 'dns' | null; packets: { out: number; in: number } | null; pings: { sent: number; answered: number } | null
  first_seen: number | null; last_seen: number | null; session_id: string; stages: Stage[]
}
export interface Part {
  connections: number; clients_total: number; servers_total: number; groups_total: number
  kinds: Partial<Record<Group['kind'], number>>; groups: Group[]; spans: Span[]
}
export interface Limit extends Msg { partial: boolean }
export interface Search {
  result: 'finding' | 'no_problem' | 'inconclusive' | 'not_in_capture' | 'unsupported'
  title: string; title_msg: Msg
  findings: number[]; notes: number[]; by_address: number[]
  sessions: number; judged: number; unjudged: number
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
  traffic: { normal: Part; unjudged: Part; pcs: string[]; pcs_total: number }
  next_steps: Step[]
  search?: Search
}
