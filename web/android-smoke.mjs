// Run after npm run build. No connection to a real server or phone.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const now = Date.now()
const fingerprint = 'a'.repeat(64)
const appIdentity = {
  application: 'example.app', code: 'example.app', label: 'Example', team: 'sha256:' + fingerprint,
}
const event = {
  id: 1, application: 'example.app', source: 'Phone', target: 'example.org:443',
  client: 'example.app', start: now - 100, up: 120, down: 120, exit: 'direct', appIdentity,
}
const android = {
  signed: 2, unsigned: 0, missing: 0, hidden: 0, shared: 1,
  sleep: {seconds: 3900, active: true, bytes: 60000, drop: 1, gap: 10, reconnects: 0},
}
const settings = {scope: 'full', udp: 'rules'}
const state = {
  host: 'server', revision: 'a', history: {events: [event], active: 1, errors: 0, up: 120, down: 120},
  exits: [{id: 'direct', devices: ['eth0']}], dns: {},
  config: {
    routing: {names: {lan: 'LAN', default: 'Network'}, chains: {lan: ['direct']}, defaultGroups: ['default']},
    groups: {default: ['lan']}, rules: [], exits: {direct: {type: 'physical'}},
  },
  devices: {Phone: 'default'},
  clients: [{
    id: 'Phone', label: 'Phone', role: 'client', online: true, paired: true, public: 'default',
    last: now, updated: now, checks: ['example.org:443'], settings,
    runtime: {...settings, state: 'connected', interface: 'tun0', build: 'Android 3', android},
  }],
}
const browser = await chromium.launch()
try {
  const page = await browser.newPage({viewport: {width: 1440, height: 900}})
  page.setDefaultTimeout(5000)
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  await page.route('**/*', r => {
    const {pathname} = new URL(r.request().url())
    if (pathname === '/api/state') return r.fulfill({json: state})
    if (!['/', '/app.css', '/app.js'].includes(pathname)) return r.abort()
    const name = pathname === '/' ? '/index.html' : pathname
    return r.fulfill({path: fileURLToPath(new URL('../cmd/server/static' + name, import.meta.url))})
  })
  // The console polls only for an authenticated, visible tab.
  await page.addInitScript(() => localStorage.setItem('mp-access', 'test-only'))
  await page.goto('http://localhost/#clients')
  await page.locator('tbody tr').first().click()
  await page.getByRole('tab', {name: 'Диагностика'}).click()
  await page.getByText('Фоновая работа').waitFor()
  // A new tunnel can replace the old one while this drawer remains open.
  const tun = page.locator('dt').filter({hasText: 'Интерфейс TUN'}).locator('xpath=following-sibling::dd[1]')
  assert.equal(await tun.innerText(), 'tun0')
  const checkSites = page.getByRole('button', {name: 'Проверить с устройства'})
  assert.ok(await checkSites.isEnabled())
  state.clients[0].tun = true
  state.clients[0].checks = []
  state.clients[0].runtime.interface = 'tun1'
  state.clients[0].updated = Date.now()
  await tun.filter({hasText: /^tun1$/}).waitFor({timeout: 12000})
  assert.ok(await checkSites.isDisabled())
  await page.getByText('2 из 3', {exact: true}).waitFor()
  await page.getByText('1 ч 5 мин 0 с', {exact: true}).waitFor()
  await page.keyboard.press('Escape')
  await page.locator('aside a[href="#log"]').click()
  await page.getByText('Приложения', {exact: true}).first().click()
  await page.getByRole('button', {name: 'Создать правило'}).click()
  const details = await page.getByText(/SHA-256 сертификата/).innerText()
  assert.ok(details.includes(appIdentity.application))
  assert.ok(details.includes(fingerprint))
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
