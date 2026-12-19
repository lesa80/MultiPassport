// Isolated panel, no real token or camera access.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const local = '192.168.1.5:18784'
const external = '203.0.113.10:9999'
const state = {
  host: 'server', revision: 'a', history: {events: []}, devices: {}, clients: [],
  serverInfo: {name: 'Home', external}, pairAddress: local, pairEnabled: true, dns: {}, exits: [],
  config: {rules: [], groups: {default:['p']}, routing: {names: {default:'Сеть'}, chains: {p:['direct']}}, exits: {}},
}
const browser = await chromium.launch()
try {
  const page = await browser.newPage()
  page.setDefaultTimeout(4500)
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  let request
  await page.route('**/*', r => {
    const {pathname} = new URL(r.request().url())
    if (pathname === '/api/state') return r.fulfill({json: state})
    if (pathname === '/api/config') {
      const data = r.request().postDataJSON()
      assert.equal(data.apply, true)
      state.serverInfo = data.serverInfo
      return r.fulfill({json: state.serverInfo})
    }
    if (pathname === '/api/clients') {
      request = r.request().postDataJSON()
      const addresses = [!request.externalOnly && local, request.external && external].filter(Boolean)
      const code = ['MP2', Buffer.from(addresses.join('\n')).toString('base64url'),
        Buffer.alloc(32).toString('base64url'), Buffer.alloc(24).toString('base64url')].join('.')
      return r.fulfill({json: {id: 'Phone', code, addresses, expires: Date.now() + 600000}})
    }
    if (!['/', '/app.css', '/app.js'].includes(pathname)) return r.abort()
    const name = pathname === '/' ? '/index.html' : pathname
    return r.fulfill({path: fileURLToPath(new URL('../cmd/server/static' + name, import.meta.url))})
  })
  await page.goto('http://localhost/#settings')
  await page.getByRole('button',{name:/Подключение клиентов/}).click()
  assert.equal(await page.getByLabel('Локальный адрес', {exact:true}).isEditable(), false)
  await page.getByLabel('Название сервера').fill('Дом')
  await page.getByLabel('Внешний IPv4 и порт').fill(external)
  await page.getByRole('button',{name:'Проверить изменения',exact:true}).click()
  await page.getByRole('button', {name:'Сохранить и применить', exact:true}).click()
  await page.getByRole('button', {name:'Сохранить и применить', exact:true}).waitFor({state:'hidden'})
  assert.deepEqual(state.serverInfo, {name:'Дом',external})
  for (const mode of ['В сети сервера', 'Через интернет', 'Оба']) {
    await page.goto('http://localhost/#clients')
    await page.reload()
    await page.getByRole('button', {name: 'Добавить устройство'}).click()
    const dialog = page.getByRole('dialog')
    assert.ok(await page.locator('.brand img').evaluate(img => img.naturalWidth > 0))
    await dialog.getByLabel('Имя устройства').fill('Phone')
    assert.equal(await dialog.getByLabel('Доступ · Сеть').count(),0)
    await dialog.getByText(mode, {exact:true}).click()
    const input = dialog.getByLabel('Внешний IPv4 и порт')
    assert.equal(await input.count(), 0)
    assert.equal(await dialog.locator('details,textarea').count(),0)
    assert.equal(await dialog.getByLabel('Ограничить по локальному IP клиента').count(),0)
    assert.equal(await dialog.getByRole('switch',{name:'Веб-панель извне'}).count(),mode==='В сети сервера'?0:1)
    await dialog.getByRole('switch',{name:'Интернет вне правил'}).click()
    if(mode==='Оба'){
      await page.setViewportSize({width:390,height:790})
      assert.ok(await dialog.evaluate(el=>el.scrollWidth<=el.clientWidth))
    }
    const last=request
    await dialog.getByRole('button',{name:'Проверить изменения'}).click()
    await dialog.locator('.setupSummary').waitFor()
    assert.equal((await dialog.innerText()).includes(external),mode!=='В сети сервера')
    assert.equal((await dialog.innerText()).includes(local),mode!=='Через интернет')
    assert.equal(request,last)
    await dialog.getByRole('button',{name:'Назад'}).click()
    assert.equal(await dialog.getByLabel('Имя устройства').inputValue(),'Phone')
    await dialog.getByRole('button',{name:'Проверить изменения'}).click()
    await dialog.getByRole('button', {name: 'Получить код'}).click()
    const qr = page.locator('svg').filter({has: page.locator('title', {hasText:'Одноразовая привязка'})})
    await qr.waitFor()
    assert.equal(request.external, mode !== 'В сети сервера')
    assert.equal(request.externalOnly, mode === 'Через интернет')
    assert.equal(request.public,true)
    assert.equal(request.private,false)
    assert.equal(request.tun,true)
    assert.deepEqual(request.checks,[])
    assert.equal(request.localGroups,false)
    assert.equal(request.externalPanel, false)
    assert.equal(request.externalAddress, undefined)
    if (process.env.MP_TEST_QR && mode === 'Оба') await qr.screenshot({path: process.env.MP_TEST_QR, animations: 'disabled'})
  }
  assert.deepEqual(errors, [])
  console.log('OK: local, remote, dual, server icon and QR')
} finally { await browser.close() }
