// Run after npm run build. All traffic stays in this in-memory fixture.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const browser = await chromium.launch()
try {
  const page = await browser.newPage()
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  page.setDefaultTimeout(5000)
  const state = {
    host: 'test', revision: 'a', clients: [], devices: {}, dns: {},
    config: { routing: { names: {}, chains:{}, defaultGroups:['default'] }, exits: { direct: { type: 'physical' } }, groups: { default: ['direct'] }, rules: [] },
    history: { events: [] }, exits: [{ id: 'direct', devices: ['en0'] }],
  }
  let status = 403
  await page.route('**/*', r => {
    const { pathname } = new URL(r.request().url())
    if (pathname === '/api/state') return r.fulfill({ json: state })
    if (pathname === '/api/probe') {
      const steps = [
        { status:302, url:'https://mail.example/' },
        { status:302, url:'https://mail.example/owa/' },
        { status, url:'https://mail.example/owa/auth/login.aspx', device:'en0', exit:'direct' },
      ]
      const row = { id: status, target:'mail.example:443', steps, status, client:'Диагностика', start: 101, end: 252, via:'auto', exit:'direct' }
      state.history.events.unshift(row)
      return r.fulfill({ json: row })
    }
    if (!['/', '/app.css', '/app.js'].includes(pathname)) return r.abort()
    const name = pathname === '/' ? '/index.html' : pathname
    return r.fulfill({ path:fileURLToPath(new URL('../cmd/server/static'+name, import.meta.url)) })
  })
  await page.goto('http://localhost/#tests')
  await page.getByLabel('Адрес сайта').fill('mail.example')
  for (const code of [403, 200]) {
    status = code
    await page.locator('.quick button[type=submit]').click()
    await page.locator('.answer').getByText('Итог · HTTP '+code,{exact:false}).waitFor()
    await page.getByText(code===403?/отказал в доступе/:/получен ответ сайта/).waitFor()
    const steps = page.locator('.answer .probeSteps li')
    assert.equal(await steps.count(), 3)
    assert.equal(await page.locator('.answer.bad').count(), code===403 ? 1:0)
    for (const width of [1366, 390]) {
      await page.setViewportSize({ width, height:800 })
      assert.ok(await steps.last().evaluate(el=>el.scrollWidth<=el.clientWidth))
    }
    await page.locator('.answer button').click()
    const details = page.getByRole('dialog').locator('.probeSteps')
    await details.waitFor()
    assert.match(await details.innerText(), /login\.aspx/)
    assert.match(await details.innerText(), /en0/)
    await page.keyboard.press('Escape')
    await details.waitFor({ state:'hidden' })
  }
  assert.deepEqual(errors,[])
  console.log('Diagnostic summary and drawer OK, 403 and 200')
} finally {
  await browser.close()
}
