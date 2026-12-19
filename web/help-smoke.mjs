import assert from 'node:assert/strict'
import { chromium } from 'playwright'
import { fileURLToPath } from 'node:url'

const chapters = {
  diagram: 'diagram',
  connections: 'interfaces',
  clients: 'devices',
  queues: 'queues',
  rules: 'rules',
  'system-routes': 'system',
  log: 'log',
  tests: 'tests',
  settings: 'settings',
}
const browser = await chromium.launch()
try {
  const errors = []
  const ctx = await browser.newContext()
  const base = 'http://localhost/'
  const state = {
    host: 'server',
    revision: 'one',
    clients: [],
    devices: {},
    exits: [],
    dns: {},
    network: { available: true },
    pairEnabled: true,
    history: { events: [] },
    config: {
      exits: { direct: { type: 'physical' } },
      groups: { default: ['p'] },
      routing: {
        connections: true,
        chains: { p: ['direct'] },
        names: { direct: 'Auto', p: 'Auto', default: 'Network' },
      },
      rules: [],
      timeoutSeconds: 5,
    },
  }
  const panel = await ctx.newPage()
  ctx.setDefaultTimeout(4000)
  ctx.on('page', (p) => p.on('pageerror', (e) => errors.push(e.message)))
  panel.on('pageerror', (e) => errors.push(e.message))
  await ctx.route('**/*', (r) => {
    const req = r.request(),
      path = new URL(req.url()).pathname
    if (path === '/api/state' && req.frame().page() === panel) return r.fulfill({ json: state })
    if (!req.url().startsWith(base) || !['/', '/app.js', '/app.css'].includes(path)) {
      errors.push(path)
      return r.abort()
    }
    return r.fulfill({
      path: fileURLToPath(
        new URL('../cmd/server/static' + (path === '/' ? '/index.html' : path), import.meta.url),
      ),
      headers: {
        'Content-Security-Policy':
          "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
      },
    })
  })
  for (const [page, id] of Object.entries(chapters)) {
    await panel.goto(base + '#' + page)
    const button = panel.getByRole('link', { name: 'Помощь', exact: true })
    await panel.locator('.mpHelp[href="#help/' + id + '"]').waitFor()
    const [guide] = await Promise.all([ctx.waitForEvent('page'), button.click()])
    await guide.locator('article#' + id + ' h1').waitFor()
    assert.equal(guide.url(), base + '#help/' + id)
    assert.equal(await guide.evaluate(() => window.opener === null), true)
    assert.equal(await guide.locator('article').count(), 10)
    if (id === 'queues') {
      await guide.locator('#try').click()
      assert.equal(await guide.locator('#normal').textContent(), 'Физическая сеть')
      await guide.setViewportSize({ width: 360, height: 780 })
      await guide.getByRole('searchbox').fill('DNS')
      await guide.locator('#results a[href="#help/system-4"]').click()
      await guide.locator('#system-4').waitFor()
      assert.equal(await guide.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
    }
    await guide.close()
    assert.equal(panel.url(), base + '#' + page)
  }
  assert.deepEqual(errors, [])
  console.log('OK: all panel sections, isolated help, search and queue example')
} finally {
  await browser.close()
}
