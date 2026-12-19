// Run after npm run build. Use a fake control socket response to test disruptive SSH changes.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const original = { match: 'old.example.org', via: 'default', port: 0, name: '' }
const config = {
  timeoutSeconds: 6, rules: [original],
  routing: {
    names: { default: 'Физическая сеть', secondary: 'VPN Сервис', lan: 'Авто', tunnel: 'VPN' },
    chains: { lan: ['direct'], tunnel: ['direct', 'sota'] },
    defaultGroups: ['default', 'secondary'],
  },
  groups: { default: ['lan'], secondary: ['tunnel'] },
  exits: { direct: { type: 'physical' }, sota: { type: 'vpn' } },
}
const state = {
  sshReturn: {available: true, configured: true, enabled: true, active: true, revision: '0',
    address:'192.168.1.20', interface:'wlan0', gateway:'192.168.1.1', port:22},
  host: 'server', since: Date.now(), revision: 'first', devices: { MacBook: 'default' }, config,
  history: { events: [] }, exits: [{ id: 'direct', devices: ['en0'] }, { id: 'sota' }], dns: {},
}
const browser = await chromium.launch()
const page = await browser.newPage()
const errors = []
page.on('pageerror', e => errors.push(e.message))
page.setDefaultTimeout(4500)
try {
  await page.route('**/*', r => {
    const { pathname } = new URL(r.request().url())
    if (pathname === '/api/state') return r.fulfill({ json: state })
    if (pathname === '/api/config') {
      const { apply, sshReturn } = r.request().postDataJSON()
      assert.equal(apply, true)
      const before = state.sshReturn
      assert.equal(sshReturn.revision, before.revision)
      const { action, port } = sshReturn
      assert.ok(['enable','disable','remove'].includes(action))
      if (action === 'enable') assert.ok(Number.isInteger(port) && port >= 1 && port <= 65535)
      else assert.equal(port, undefined)
      state.sshReturn = {
        ...before, configured: action !== 'remove', revision: String(Number(before.revision) + 1),
        enabled: action === 'enable', active: action === 'enable',
        port: action === 'remove' ? undefined : port || before.port,
      }
      return r.fulfill({ json: state.sshReturn })
    }
    if (!['/', '/app.css', '/app.js'].includes(pathname)) return r.abort()
    const name = pathname === '/' ? '/index.html' : pathname
    return r.fulfill({ path: fileURLToPath(new URL('../cmd/server/static'+name, import.meta.url)) })
  })
  await page.goto('http://localhost/#system-routes')
  await page.getByRole('button',{name:/Обратный маршрут SSH/}).click()
  const card = page.locator('.mantine-Drawer-content section.box').filter({hasText:'Обратный маршрут SSH'})
  const dialog = page.locator('.mantine-Modal-content')
  const button = (element,name) => element.getByRole('button',{name,exact:true})
  async function save(name) {
    await button(dialog,name).click()
    await dialog.waitFor({state:'hidden'})
    await button(card, state.sshReturn.configured ? 'Удалить' : 'Настроить').waitFor()
  }
  await card.getByText('TCP / 22',{exact:true}).waitFor()
  for (const width of [1366,390]) {
    await page.setViewportSize({width,height:840})
    assert.ok(await card.evaluate(el=>el.scrollWidth<=el.clientWidth))
    await page.screenshot({path:'build/settings-'+width+'.png',fullPage:true})
  }
  await button(card,'Изменить порт').click()
  const port = dialog.getByLabel('Локальный TCP-порт SSH')
  await port.fill('65536')
  assert.ok(await button(dialog,'Применить порт').isDisabled())
  await port.fill('2222')
  await save('Применить порт')
  await card.getByText('TCP / 2222',{exact:true}).waitFor()
  await button(card,'Выключить').click()
  await save('Выключить маршрут')
  await button(card,'Включить').click()
  assert.equal(await port.inputValue(),'2222')
  await save('Включить маршрут')
  await button(card,'Удалить').click()
  await button(dialog,'Отмена').click()
  assert.equal(state.sshReturn.port,2222)
  await button(card,'Удалить').click()
  await save('Удалить настройку')
  await button(card,'Настроить').click()
  assert.equal(await port.inputValue(),'')
  assert.ok(await button(dialog,'Включить маршрут').isDisabled())
  await port.fill('2223')
  await save('Включить маршрут')
  assert.equal(state.sshReturn.revision,'5')
  assert.deepEqual(errors, [])
  console.log('OK: SSH change, validation, disable, re-enable, cancel, remove, recreate')
} catch (e) {
  console.error(errors,(await page.locator('body').innerText()).slice(0,610))
  throw e
} finally {
  await browser.close()
}
