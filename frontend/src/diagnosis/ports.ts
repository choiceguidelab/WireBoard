// 잘 알려진 포트의 이름. 포트만 보고 짐작한 것이므로 늘 "보통"을 붙인다. 80, 443, 53 은 단계 표가 이미 말한다
import type { Lang } from './types.ts'

const TCP: Record<number, string> = {
  22: 'SSH', 25: 'SMTP', 88: 'Kerberos', 110: 'POP3', 143: 'IMAP', 389: 'LDAP', 445: 'SMB', 465: 'SMTP', 587: 'SMTP', 636: 'LDAPS', 993: 'IMAPS',
  1433: 'SQL Server', 1521: 'Oracle', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 6379: 'Redis',
}
const UDP: Record<number, string> = {
  67: 'DHCP', 68: 'DHCP', 69: 'TFTP', 88: 'Kerberos', 123: 'NTP', 161: 'SNMP', 162: 'SNMP', 500: 'IKE', 514: 'syslog', 1812: 'RADIUS', 1813: 'RADIUS accounting', 4500: 'IPsec',
}

/** 1812 (보통 RADIUS). app: 내용에서 확인한 것. 이름을 모르면 빈 글자 */
export function portName(port: number, proto: string, lang: Lang, app: string | null = null): string {
  if (!port) return ''
  if (app) return `${port} ${app.toUpperCase()}`
  let name = (proto === 'UDP' ? UDP : proto === 'TCP' ? TCP : {})[port]
  if (!name) return ''
  if (port === 1813 && lang === 'ko') name = 'RADIUS 과금(accounting)'
  return lang === 'ko' ? `${port} (보통 ${name})` : `${port} (usually ${name})`
}
