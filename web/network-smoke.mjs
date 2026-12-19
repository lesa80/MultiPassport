// Run after npm run build. Use a fake control socket response to test network rule review.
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
  exits: { direct: { type: 'physical' }, sota: { type: 'vpn' }, backup:{type:'vpn',peer:'1.1.1.1',transport:'direct'} },
}
const state = {
  network:{automatic:true,available:true,legacy:{"#dns":"DNS Wi-Fi"},rows:[]},
  sshReturn: {available: true, configured: true, enabled: true, active: true, revision: '0',
    address:'192.168.1.20', interface:'wlan0', gateway:'192.168.1.1', port:22},
  host: 'server', since: Date.now(), revision: 'first', devices: { MacBook: 'default' }, config,
  history: { events: [] }, exits: [{ id: 'direct', devices: ['en0'] }, { id: 'sota' }], dns: {},
}
const pin={device:'eth0',source:'192.168.8.55',gateway:'192.168.8.1',mac:'aa:bb:cc:dd:ee:ff',resolvers:['192.168.8.1','192.168.8.2']}
let changed=false,dnsBlock='absent'
const browser = await chromium.launch()
const page = await browser.newPage()
const errors = []
page.on('pageerror', e => errors.push(e.message))
page.setDefaultTimeout(4500)
try {
  await page.route('**/*', r => {
    const { pathname } = new URL(r.request().url())
    if (pathname === '/api/route-options')return r.fulfill({json:{dnsBlock}})
    if (pathname === '/api/state') return r.fulfill({ json: state })
    if (pathname === '/api/route-confirm') {
      const {id,action}=r.request().postDataJSON()
      assert.equal(id,state.network.confirmation.id)
      if(action==='confirm')commit(state.pending)
      delete state.network.confirmation
      return r.fulfill({json:state.network})
    }
    if (pathname === '/api/config') {
      const body=r.request().postDataJSON()
      const { apply,systemRoutes,revision,reviewed,bindDNS }=body
      assert.equal(revision,state.revision)
      assert.ok(Array.isArray(systemRoutes))
      assert.ok(!bindDNS||['capture','clear'].includes(bindDNS))
      const binding=bindDNS?{locked:false,pin:bindDNS==='capture'?pin:null}:state.network.binding
      const rows=systemRoutes.filter(x=>!x.disabled).map(rule=>({kind:config.exits[rule.exit]?.peer?'peer':rule.kind,
        device:'eth0',addresses:rule.auto?['8.8.8.8']:['192.168.8.1'],...(rule.auto?{protocol:'udp',port:33445}:{}),waiting:rule.kind==='dns'?'Нет блокировки DNS':''}))
      const guarded=config.systemRoutes?.some(x=>x.kind==='return'&&!x.disabled&&!systemRoutes.some(y=>!y.disabled&&y.port===x.port))
      const planned={available:true,reviewed:'approved',rows,binding,guarded}
      if(apply){
        assert.equal(reviewed,'approved')
        if(changed)return r.fulfill({status:400,body:'Сеть изменилась. Повторите проверку.'})
        const proposal={systemRoutes,rows,binding}
        if(guarded){
          state.pending=proposal
          state.network.confirmation=planned.confirmation={id:'test',until:Date.now()+60000}
        }else commit(proposal)
      }
      return r.fulfill({json:planned})
    }
    if (!['/', '/app.css', '/app.js'].includes(pathname)) return r.abort()
    const name = pathname === '/' ? '/index.html' : pathname
    return r.fulfill({ path: fileURLToPath(new URL('../cmd/server/static'+name, import.meta.url)) })
  })
  function commit({systemRoutes,rows,binding}){
    config.systemRoutes=systemRoutes
    Object.assign(state.network,{rows,binding})
    state.revision+='1'
  }
  const click=name=>page.getByRole('button',{name,exact:true}).click()
  const dialog=page.getByRole('dialog')
  const closed=()=>dialog.waitFor({state:'hidden'})
  const done=async()=>{await dialog.getByRole('button',{name:'Готово'}).waitFor();assert.equal(await dialog.getByText(/подтвердить текущее состояние не удалось/).count(),0);await click('Готово');await closed()}
  const close=async()=>{await dialog.locator('.mantine-Drawer-close').click();await closed()}
  const row=text=>page.locator('button.srRow').filter({hasText:text})
  const apply=async()=>{await click('Сохранить и применить');await done()}
  const check=async()=>{await click('Проверить изменения');await dialog.getByText('Проверка изменений').waitFor()}
  const add=async task=>{await click('Добавить маршрут');await dialog.getByText(task,{exact:true}).click()}
  const visibleFooter=async()=>{const f=await dialog.locator('.srFooter').boundingBox();assert(f&&f.y+f.height<=page.viewportSize().height+1)}
  await page.goto('http://localhost/#system-routes')
  await click('Подобрать из подключений')
  await click('Проверить изменения')
  await dialog.getByText(/1.1.1.1 · UDP/).first().waitFor()
  await close()
  assert.equal(config.systemRoutes,undefined)
  await add('Подключение VPN')
  const host=page.getByLabel('Адрес шлюза VPN',{exact:true})
  await host.fill('https://vpn.example.org')
  assert(await dialog.getByRole('button',{name:'Проверить изменения'}).isDisabled())
  await host.fill('vpn.example.net')
  assert(await dialog.getByRole('button',{name:'Проверить изменения'}).isDisabled())
  await page.getByRole('combobox',{name:'Протокол',exact:true}).click()
  await page.getByRole('option',{name:'TCP'}).click()
  await page.getByLabel('Порт VPN',{exact:true}).fill('443')
  await check()
  await click('Назад')
  assert.equal(await host.inputValue(),'vpn.example.net')
  await check()
  await apply()
  assert.deepEqual(config.systemRoutes,[{kind:'gateway',exit:'sota',via:'direct',host:'vpn.example.net',port:443,protocol:'tcp'}])
  await row('vpn.example.net').click()
  await click('Изменить маршрут')
  await page.getByLabel('Порт VPN',{exact:true}).fill('8443')
  await check()
  await dialog.locator('del').getByText('443').waitFor()
  await apply()
  await add('Доступ к службе')
  const port=page.getByLabel('Локальный порт',{exact:true})
  assert.equal(await port.inputValue(),'')
  assert.equal(await dialog.locator('details').count(),0)
  assert.ok(await dialog.getByRole('button',{name:'Проверить изменения'}).isDisabled())
  await port.fill('22')
  await dialog.getByText(/порт уже обслуживает/).waitFor()
  await port.fill('2222')
  await check()
  await apply()
  await add('Доступ к службе')
  await port.fill('2222')
  await click('Открыть маршрут')
  await dialog.getByText('Сведения о маршруте').waitFor()
  await click('Удалить маршрут')
  await dialog.getByText(/потеря удалённого доступа/).waitFor()
  await click('Применить на 60 секунд')
  await click('Вернуть прежний')
  await done()
  assert.equal(config.systemRoutes.length,2)
  await row('2222').click()
  await dialog.getByRole('switch',{name:'Использовать маршрут'}).click()
  await click('Применить на 60 секунд')
  await click('Доступ работает')
  await done()
  await row('Выключен').waitFor()
  assert(config.systemRoutes[1].disabled)
  await row('Выключен').click()
  await dialog.getByRole('switch',{name:'Использовать маршрут'}).click()
  await apply()
  assert(!config.systemRoutes[1].disabled)
  state.network.legacy={}
  state.network.binding={locked:false,pin:null}
  state.sshReturn=null
  await page.reload()
  await click('Добавить маршрут')
  await dialog.getByText('Доступ к службе',{exact:true}).waitFor()
  await dialog.getByText('Проверяем блокировку DNS…').waitFor({state:'hidden'})
  assert.equal(await dialog.getByText('Исключение DNS',{exact:true}).count(),0)
  await close()
  dnsBlock='ambiguous'
  await click('Добавить маршрут')
  await dialog.getByText(/DNS блокируют несколько фильтров/).waitFor()
  assert.equal(await dialog.getByText('Исключение DNS',{exact:true}).count(),0)
  await close()
  dnsBlock='unknown'
  await click('Добавить маршрут')
  await dialog.getByText(/Не удалось проверить блокировку/).waitFor()
  assert.equal(await dialog.getByText('Исключение DNS',{exact:true}).count(),1)
  await close()
  dnsBlock='detected'
  await add('Исключение DNS')
  assert.equal(await dialog.locator('details').count(),0)
  await check()
  await dialog.getByText(pin.mac).waitFor()
  assert.equal(state.network.binding.pin,null)
  changed=true
  await click('Сохранить и применить')
  await dialog.getByText(/Сеть изменилась/).waitFor()
  assert.equal(state.network.binding.pin,null)
  assert.equal(config.systemRoutes.length,2)
  changed=false
  await check()
  await apply()
  assert.deepEqual(config.systemRoutes[2],{kind:'dns',exit:'direct'})
  assert.deepEqual(state.network.binding.pin,pin)
  dnsBlock='absent'
  await row('В резерве').click()
  await click('Проверить ещё раз')
  await done()
  await page.setViewportSize({width:390,height:770})
  await row('Только сохранённая сеть').click()
  await click('Настроить DNS')
  await dialog.getByLabel('Где разрешать исключение').click()
  await page.getByRole('option',{name:'В любой физической сети'}).click()
  await check()
  await visibleFooter()
  await close()
  assert.deepEqual(state.network.binding.pin,pin)
  await row('В резерве').click()
  await click('Настроить DNS')
  await dialog.getByLabel('Где разрешать исключение').click()
  await page.getByRole('option',{name:'В любой физической сети'}).click()
  await check()
  await apply()
  assert.equal(state.network.binding.pin,null)
  state.network.binding={locked:true,pin}
  await page.reload()
  await row('В резерве').click()
  await dialog.getByText('multipassport manage-dns').waitFor()
  await click('Удалить маршрут')
  state.revision='server-changed'
  await page.evaluate(()=>document.querySelector('header [title="Обновить"],header [aria-label="Обновить"]').click())
  await dialog.getByText(/Профиль или привязка изменились/).waitFor()
  assert.equal(await dialog.getByRole('button',{name:'Удалить маршрут'}).count(),0)
  await close()
  config.exits.test={type:'vpn',autoLink:'unit:sample.service',service:'sample.service',transport:'direct'}
  config.routing.names.test='Sample'
  config.systemRoutes=[]
  state.network.rows=[]
  await page.reload()
  await click('Подобрать из подключений')
  await dialog.getByText(/Подключение Sample/).first().waitFor()
  await check()
  await dialog.getByText('UDP · 33445').first().waitFor()
  await apply()
  assert(config.systemRoutes.some(r=>r.exit==='test'&&r.auto&&!r.host))
  await row('8.8.8.8 UDP 33445').click()
  await click('Изменить маршрут')
  await dialog.getByRole('combobox',{name:'Как определить шлюз'}).click()
  await page.getByRole('option',{name:'Вручную'}).click()
  await host.fill('vpn.example.org')
  await page.getByRole('combobox',{name:'Протокол',exact:true}).click()
  await page.getByRole('option',{name:'UDP'}).click()
  await page.getByLabel('Порт VPN',{exact:true}).fill('33345')
  await check()
  await apply()
  assert(config.systemRoutes.some(r=>r.exit==='test'&&!r.auto&&r.port===33345))
  state.network.available=false
  await page.reload()
  await page.getByText('multipassport enable-network').waitFor()
  assert.equal(await page.getByRole('button',{name:'Добавить маршрут'}).count(),0)
  assert.deepEqual(errors,[])
  console.log('OK: wizard, previews, retry, return guard, toggle, scoped DNS, cancel, narrow viewport, stale state')
} catch(e){
  console.log(errors,(await page.locator('body').innerText()).slice(-690));throw e
}finally{await browser.close()}
