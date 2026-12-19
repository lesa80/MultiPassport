// Run after npm run build. All HTTP requests stay inside the fixture.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const events = [
  { target: 'one.example:443', remote: '192.0.2.1:443', exit: 'vpn' },
  { target: 'one.example:80', remote: '192.0.2.2:80', exit: 'vpn' },
  { target: 'two.example:443', remote: '192.0.2.1:443', exit: 'vpn', network: 'udp4' },
  { target: 'wait.example:443' },
  { target: 'done.example:443', exit: 'net', end: 1500 },
  { target: 'error.example:443', end: 1500, error: 'timeout' },
].map((e,id) => ({ id, start: 1000, client: 'Browser', up: 64, down: 512, ...e }))
const state = {
  host: 'server', history: { events }, exits: [{id:'vpn'}, {id:'net'}], dns: {},
  config: {
    routing: { names: {vpn:'VPN',net:'LAN'} }, groups: {},
    exits: {vpn:{type:'vpn'},net:{type:'physical'}},
  },
}
const browser = await chromium.launch()
try {
  const page = await browser.newPage()
  page.setDefaultTimeout(4000)
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  await page.route('**/*', r => {
    const { pathname } = new URL(r.request().url())
    if (pathname === '/api/login') return r.fulfill({body:'test-session'})
    if (pathname === '/api/state') return r.fulfill({json:state})
    if (!['/', '/app.css', '/app.js'].includes(pathname)) return r.abort()
    const name = pathname === '/' ? '/index.html' : pathname
    return r.fulfill({path: fileURLToPath(new URL('../cmd/server/static'+name, import.meta.url))})
  })
  const start = 'http://localhost/'
  for (const hash of ['', '#key=test', '#login=test']) {
    await page.goto(start + hash)
    await page.locator('article.diagramPage').waitFor()
    assert.equal(page.url(), start)
    assert.equal(await page.locator('aside a').first().innerText(), 'Схема подключений')
    assert.equal(await page.locator('aside a.current').getAttribute('href'), '#diagram')
    await page.goto('about:blank')
  }
  await page.goto(start)
  await page.locator('aside a[href="#connections"]').click()
  await page.getByRole('heading', {name:'Подключения', level:1}).waitFor()
  await page.goBack()
  await page.locator('article.diagramPage').waitFor()
  const button = name => page.getByRole('button',{name,exact:true})
  const targets = page.locator('.diagramTarget b')
  await targets.first().waitFor()
  assert.deepEqual(await targets.allTextContents(), ['one.example','two.example','wait.example'])
  await button('Приостановить обновление').click()
  events.push({ ...events[0], id: 20, target:'new.example:443' })
  const response = page.waitForResponse('**/api/state')
  await button('Обновить').click()
  await response
  assert.equal(await targets.count(), 3)
  await button('Возобновить обновление').click()
  await page.locator('.diagramTarget').getByText('new.example').waitFor()
  await button('Развернуть схему').click()
  await page.locator('.diagramTools label').getByText('IP',{exact:true}).click()
  assert.deepEqual(await targets.allTextContents(), ['192.0.2.1','192.0.2.2','wait.example'])
  await targets.first().click()
  await page.locator('.diagramRecord').first().waitFor()
  assert.equal(await page.locator('.diagramRecord').count(),3)
  await page.locator('.diagramRecord').first().click()
  await page.getByText('Детали соединения').waitFor()
  await page.keyboard.press('Escape')
  await page.getByRole('dialog').first().waitFor({state:'hidden'})
  await button('Выйти из полноэкранного режима').waitFor()
  await page.keyboard.press('Escape')
  await button('Развернуть схему').waitFor()
  await page.getByRole('combobox',{name:'Состояние соединений'}).click()
  await page.getByRole('option',{name:/Ошибки/}).click()
  assert.deepEqual(await targets.allTextContents(), ['error.example'])
  await page.getByLabel('Поиск на схеме').fill('nothing')
  await button('Сбросить фильтры').click()
  for (const width of [1440,1060,390]) {
    await page.setViewportSize({width,height:820})
    await page.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth)
    assert.ok(await page.locator('.diagramScroll').evaluate(el=>el.scrollWidth <= el.clientWidth))
  }
  for (const [role, name] of [['observer','Общий журнал'], ['client','Мои соединения']]) {
    state.access = {role, label:'Browser'}
    await page.reload()
    await page.getByRole('heading', {name, level:1}).waitFor()
    assert.equal(await page.locator('article.diagramPage').count(), 0)
  }
  assert.deepEqual(errors,[])
  console.log('Diagram smoke test passed')
} finally {
  await browser.close()
}
