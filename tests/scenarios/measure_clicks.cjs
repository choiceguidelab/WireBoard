// 답이 보일 때까지 몇 번 눌러야 하는지 실제 브라우저로 잰다.
//   python tests/scenarios/build_scenarios.py OUT
//   (backend 에서) python -m uvicorn main:app --port 8764
//   node tests/scenarios/measure_clicks.cjs OUT http://127.0.0.1:8764 [결과.json] [스크린샷 폴더]
// 분석이 끝난 첫 화면이 0번이다. 파일 고르기와 스크롤은 세지 않는다.
// answer = 원인을 말로 알려 주는 글, clue = 사용자가 뜻을 풀어야 하는 표시. 규칙은 docs/qa/README.md.
const { chromium } = require('playwright')
const fs = require('fs')
const path = require('path')
const [dir, base, outJson, shots] = process.argv.slice(2)
if (!dir || !base) { console.error('사용법: node measure_clicks.cjs PCAP_DIR BASE_URL [out.json] [shots_dir]'); process.exit(2) }

const LOSS = { answer: /suspected packet loss|Retransmissions detected/, clue: /\b(RETX|LOST|DUP-ACK)\b/ }
const WANT = {
  syn_no_response: { answer: /No connection response \(SYN timeout\)/ },
  syn_rst_server: { answer: /Connection refused \(server RST\)/ },
  syn_icmp_prohibited: { answer: /Administratively prohibited/i, clue: /No connection response/ },
  rst_middlebox: { answer: null, clue: /RST after ClientHello|RST during data transfer/ },
  slow_server: { answer: /APPLICATION\/SERVER slowdown|application\/server-side bottleneck/, clue: /Server delay\s*\d{4}/ },
  slow_network: { answer: /Critical RTT/, clue: /60\d\.\d ?ms/ },
  loss_download: LOSS,
  loss_upload: LOSS,
  zero_window_client: { answer: /Zero window/i, clue: /ZWIN/ },
  mtu_blackhole: { answer: null, clue: /Very high retransmit rate/ },
  tls_alert_server: { answer: /alert: ?handshake_failure/i, clue: /✗ failed/ },
  tls_client_rejects_cert: { answer: /alert: ?unknown_ca/i, clue: /✗ failed/ },
  tls_no_server_hello: { answer: /✗ no server response/, clue: /✗ failed/ },
  http_503: { answer: /503 Service Unavailable/, clue: /\b503\b/ },
  idle_drop: { answer: null, clue: /Very high retransmit rate/ },
  dns_no_response: { answer: /No UDP response/ },  // 카드 이름 'No Response' 는 답이 아니다
  dns_nxdomain: { answer: /\bNXDOMAIN\b/, only: '.badge-err' },
  dns_servfail: { answer: /\bSERVFAIL\b/, only: '.badge-err' },
  mixed_large: { answer: /No connection response \(SYN timeout\)/ },
}

const nav = t => p => p.click(`.layer-btn:has-text("${t}")`)
const sub = t => p => p.click(`.sub-btn:has-text("${t}")`)
const first = s => p => p.locator(s).first().click({ timeout: 1500 })
const flowTab = t => p => p.click(`.flow-tab:has-text("${t}")`, { timeout: 3000 })
const card = first('.to-stat:has-text("No Response")')   // 첫 화면의 숫자 카드 → Health Diagnostics
const diag = p => p.click('button:has-text("Run connection health diagnostics")')
const ready = p => p.waitForSelector('.flow-tab', { timeout: 10000 })
const flowRow = async p => { await first('.to-row')(p); await ready(p) }                         // 첫 화면의 문제 세션 → 흐름 보기
const sess = [nav('Investigate'), first('.se-session-row')]
const openFlow = async p => { await first('.se-flow-btn')(p); await ready(p) }
// 누르는 횟수가 적은 길부터
const ROUTES = [
  ['첫 화면', []],
  ['Investigate', [nav('Investigate')]],
  ['첫 화면 문제 세션', [flowRow]],
  ['숫자 카드 > 진단 실행', [card, diag]],
  ['Investigate > 세션', sess],
  ['Investigate > Protocol', [nav('Investigate'), sub('Protocol')]],
  ['Investigate > Traffic', [nav('Investigate'), sub('Traffic')]],
  ...['Packets', 'Follow Stream', 'Connection Analysis'].map(t => [`첫 화면 문제 세션 > ${t}`, [flowRow, flowTab(t)]]),
  ['숫자 카드 > 진단 실행 > 세션', [card, diag, first('.nh-session-row')]],
  ['Investigate > 세션 > 흐름', [...sess, openFlow]],
  ...['Packets', 'Follow Stream', 'Connection Analysis'].map(t => [`Investigate > 세션 > 흐름 > ${t}`, [...sess, openFlow, flowTab(t)]]),
]

async function reset(page) {
  const x = page.locator('.flow-close-btn')
  if (await x.count()) await x.first().click()
  await nav('Investigate')(page)
  await sub('Sessions/Packets')(page)  // 앞 경로에서 연 탭이 남지 않게
  await nav('Overview')(page)
  await page.waitForSelector('.to-row, .to-clean')
}

async function main() {
  const browser = await chromium.launch()
  const result = {}
  const errors = []
  const ids = fs.readdirSync(dir).filter(f => f.endsWith('.pcap')).map(f => f.slice(0, -5))
  const work = async () => {
    while (ids.length) {
      const id = ids.shift()
      const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: shots ? 2 : 1 })
      page.on('pageerror', e => errors.push(`${id}: ${e.message}`))
      await page.goto(base)
      const t0 = Date.now()
      await page.setInputFiles('#pcap-input', path.join(dir, `${id}.pcap`))
      await page.waitForSelector('.to-row, .to-clean', { timeout: 120000 })
      const r = { ms: Date.now() - t0, saysClean: await page.locator('.to-clean').count() > 0, answer: null, clue: null }
      if (shots) { fs.mkdirSync(shots, { recursive: true }); await page.screenshot({ path: path.join(shots, `${id}.png`) }) }
      const w = WANT[id]
      if (w) for (const [name, steps] of ROUTES) {
        if (r.answer || (!w.answer && r.clue)) break
        try {
          for (const s of steps) { await s(page); await page.waitForTimeout(150) }
          await page.waitForLoadState('networkidle')
          await page.waitForTimeout(steps.length ? 300 : 0)
        } catch { await reset(page); continue }  // 그 화면에 누를 것이 없음
        const text = (await page.locator(w.only || 'body').allInnerTexts()).join('\n')
        for (const k of ['answer', 'clue']) {
          const m = !r[k] && w[k] && text.match(w[k])
          if (m) r[k] = { clicks: steps.length, where: name, text: m[0] }
        }
        await reset(page)
      }
      r.measured = !!w
      result[id] = r
      await page.close()
    }
  }
  await Promise.all([work(), work(), work()])
  await browser.close()
  const show = v => v ? `${v.clicks}번 (${v.where}: ${v.text.replace(/\s+/g, ' ')})` : '없음'
  for (const id of Object.keys(result).sort()) {
    const r = result[id]
    console.log(`${id.padEnd(28)} 첫 화면 "이상 없음": ${r.saysClean ? '예' : '아니오'}` + (r.measured ? ` | 답 ${show(r.answer)} | 단서 ${show(r.clue)}` : ''))
  }
  console.log(`페이지 오류 ${errors.length}건`, errors.slice(0, 5))
  if (outJson) fs.writeFileSync(outJson, JSON.stringify(result, null, 1) + '\n')
}
main().catch(e => { console.error(e); process.exit(1) })
