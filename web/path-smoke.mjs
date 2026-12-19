// Run after npm run build. Serve only the built assets and this fixture.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const local = 'Напрямую с устройства'
const proxy = 'Через прокси-сервер'
const now = Date.now()
const events = Array.from({length: 7}, (_, id) => ({
  id: id + 1, target: 'site' + id + '.example:443', start: now - 100 - id, end: now - id,
  client: 'Browser', source: 'MacBook', up: 20, down: 32,
  exit: 'direct', via: 'default', device: 'eth0',
}))
Object.assign(events[0], {exit: 'vpn', device: 'tun0'})
Object.assign(events[6], {
  target: 'media.example:10000', network: 'udp4', exit: '@device', via: '@device',
  device: 'en0', path: ['Устройство', 'Wi-Fi'], end: 0,
})
const state = {
  host: 'server', revision: 'a', history: {events, active: 1, errors: 0, up: 140, down: 224},
  exits: [{id:'direct', devices:['eth0']}, {id:'vpn', devices:['tun0']}], dns: {},
  config: {
    routing: {names: {vpn:'VPN',direct:'LAN'}, chains:{}}, groups: {}, rules: [],
    exits: {direct:{type:'physical'},vpn:{type:'vpn',transport:'direct'}},
  },
}
const browser = await chromium.launch()
try {
  const page = await browser.newPage({viewport:{width:1440,height:900}})
  page.setDefaultTimeout(5000)
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  await page.route('**/*', r => {
    const {pathname} = new URL(r.request().url())
    if (pathname === '/api/state') return r.fulfill({json:state})
    if (!['/', '/app.css', '/app.js'].includes(pathname)) return r.abort()
    const name = pathname === '/' ? '/index.html' : pathname
    return r.fulfill({path:fileURLToPath(new URL('../cmd/server/static'+name,import.meta.url))})
  })
  const filter = async name => {
    await page.getByRole('button',{name:'Фильтр · Путь'}).click()
    const checkbox = page.getByRole('checkbox',{name,exact:true})
    await checkbox.check()
    await page.keyboard.press('Escape')
    await checkbox.waitFor({state:'hidden'})
  }
  const icons = page.locator('tbody tr td [role=img]')
  const hints = () => icons.evaluateAll(xs => xs.map(x=>x.getAttribute('aria-label')))
  await page.goto('http://localhost/#overview')
  await page.getByRole('heading',{name:'Подключения',level:1}).waitFor()
  await page.goto('http://localhost/#log')
  await page.getByLabel('Статус',{exact:true}).selectOption('all')
  await icons.first().waitFor()
  assert.equal(await icons.count(),7)
  assert.equal((await hints())[1], proxy + ' · LAN · eth0')
  await filter(local)
  assert.deepEqual(await hints(), [local + ' · Wi-Fi · en0'])
  await page.setViewportSize({width:390,height:844})
  assert.ok(await icons.first().isVisible())
  assert.ok(await page.locator('.eventPath').getByText('en0',{exact:true}).isVisible())
  assert.match(await page.locator('.eventPath').innerText(), /Wi-Fi\s+en0/)
  assert.ok(await page.getByText('media.example:10000',{exact:true}).isVisible())
  await page.getByRole('button',{name:'Сбросить фильтры'}).click()
  await page.setViewportSize({width:1440,height:900})

  await page.getByRole('button',{name:'Сортировать · Путь'}).click()
  assert.equal(await icons.count(),7)
  await filter(proxy)
  assert.equal(await icons.count(),6)
  assert.ok((await hints()).every(name=>name.startsWith(proxy)))
  await page.getByRole('button',{name:'Сбросить фильтры'}).click()
  await filter(local)
  assert.deepEqual(await hints(),[local + ' · Wi-Fi · en0'])
  await icons.first().hover()
  await page.getByRole('tooltip',{name:local + ' · Wi-Fi · en0'}).waitFor()
  await icons.first().click()
  await page.getByRole('dialog').getByText('media.example:10000',{exact:true}).first().waitFor()
  assert.deepEqual(errors,[])
  console.log('OK: overview redirect, log filters, server LAN, device Wi-Fi, details')
} finally {
  await browser.close()
}
