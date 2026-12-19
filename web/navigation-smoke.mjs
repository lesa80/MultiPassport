// Local browser fixture. No requests to the real server.
import assert from 'node:assert/strict'
import { chromium } from 'playwright'
import { fileURLToPath } from 'node:url'
const names={direct:'Авто',vpn:'VPN',sota:'Сервис',main:'Основная',backup:'Резервная',default:'Физическая сеть',outside:'Внешняя',lan:'Кабель','wifi:direct':'Wi-Fi','lan:direct':'LAN'}
const long='Сеть с очень длинным названием '.repeat(2)
const config={
  exits:{direct:{type:'physical',probe:'https://one.example'},vpn:{type:'vpn',transport:'sota',peer:'192.0.2.1'},sota:{type:'vpn',transport:'direct',address:'10.0.0.2'}},
  routing:{names,chains:{main:['direct','vpn'],backup:['direct','sota','vpn'],lan:['direct']},failover:'outside',defaultGroups:['default']},
  groups:{default:['lan'],outside:['main','backup']},timeoutSeconds:4,
  rules:[{match:'*.example.org',name:'Mail',via:'outside',port:443},{match:'other.example',via:'default',port:0}],
}
const state={host:'server',revision:'rev',clients:[],devices:{},config,serverInfo:{name:long,external:''},pairEnabled:true,pairAddress:'192.0.2.2:18784',peerRoute:{id:'vpn'},
  history:{events:[
    {id:1,start:10,target:'mail.example.org:443',client:'Browser',application:'Browser',rule:'Mail',condition:'*.example.org:443',exit:'vpn',up:0,down:20},
    {id:2,start:5,target:'camera.example:999',client:'Calls',exit:'@device',device:'en0',path:['Устройство','Wi-Fi']},
    {id:3,start:1,end:5,target:'other.example:80',client:'App',error:'DNS timeout'},
  ]},exits:[{id:'direct',devices:['eth0']},{id:'vpn',path:['LAN','SOTA','VPN']},{id:'sota',error:'offline'}],dns:{}}
const browser=await chromium.launch()
try{
 const page=await browser.newPage({viewport:{width:1280,height:800}})
 page.setDefaultTimeout(4000)
 const errors=[]
 let previews=0
 let writes=0
 page.on('pageerror',e=>errors.push(e.message))
 await page.route('**/*',r=>{
   const path=new URL(r.request().url()).pathname
   if(path==='/api/state')return r.fulfill({json:state})
   if(path==='/api/probe')return r.fulfill({json:{status:403,start:1,end:2,exit:'direct'}})
   if(path==='/api/config'){
     const conf=r.request().postDataJSON()
     if(conf.discoverExits)return r.fulfill({json:[{kind:'auto',name:'New VPN',device:'tun7',unit:'new.service',autoLink:'unit:new.service',address:'10.42.0.42',physical:true}]})
     if(conf.serverInfo)state.serverInfo=conf.serverInfo
     else if(conf.apply){
       assert.equal(conf.reviewed,'checked')
       assert.equal(conf.revision,state.revision)
       writes++
       state.config.timeoutSeconds=conf.timeoutSeconds
       state.revision+='1'
     }else previews++
     return r.fulfill({json:{revision:'checked'}})
   }
   if(!['/','/app.css','/app.js'].includes(path))return r.abort()
   return r.fulfill({path:fileURLToPath(new URL('../cmd/server/static'+(path==='/'?'/index.html':path),import.meta.url))})
 })
 const click=name=>page.getByRole('button',{name,exact:true}).click()
 const nav=name=>page.locator('aside a[href="#'+name+'"]').click()
 const dialog=page.getByRole('dialog')
 const close=async()=>{await page.keyboard.press('Escape');await dialog.first().waitFor({state:'hidden'})}
 await page.goto('http://localhost/')
 await page.getByRole('button',{name:'Лицензии'}).click()
 const notices=await dialog.locator('pre').textContent()
 for(const name of ['Project Nayuki','Feather','Anton Korzunov','BRANDING.md','Go Authors','MIT License']) assert.ok(notices.includes(name),name)
 await close()
 await page.locator('[data-local=true]').waitFor()
 assert.equal(await page.locator('aside a').count(),9)
 await page.getByLabel('Поиск на схеме').fill('mail')
 await click('Показать списком')
 await page.locator('tbody tr').first().click()
 await click('К правилу')
 await dialog.getByText('*.example.org:443',{exact:false}).or(dialog.getByText('.example.org:443',{exact:false})).first().waitFor()
 await close()
 await page.goBack()
 await page.locator('[data-grid=events]').waitFor()
 assert.equal(await page.getByLabel('Поиск',{exact:true}).inputValue(),'mail')
 await click('Сбросить отбор соединений')
 await click('Ошибки')
 assert.equal(await page.locator('tbody tr').count(),1)
 await click('На схему')
 await page.getByText('other.example',{exact:true}).waitFor()
 await nav('connections')
 await click('Добавить подключение')
 await dialog.getByRole('button',{name:/New VPN/}).click()
 const tunnel=dialog.getByText('new.service',{exact:true})
 await tunnel.waitFor()
 assert.equal(await dialog.getByLabel('IPv4 туннеля').count(),0)
 await dialog.getByText('IPv4',{exact:true}).click()
 assert.equal(await dialog.getByLabel('IPv4 туннеля').inputValue(),'10.42.0.42')
 await dialog.getByText('Автоматически',{exact:true}).click()
 await click('Проверить изменения')
 await dialog.getByText('Проверка пройдена').waitFor()
 assert.equal(writes,0)
 await click('Назад')
 await tunnel.waitFor()
 await close()
 await page.locator('.exitLine').filter({hasText:'Авто'}).getByRole('button',{name:'Проверить'}).click()
 await page.getByText('HTTP 403',{exact:true}).waitFor()
 await click('VPN')
 await page.getByText('Резервный путь · Авто → Сервис → VPN').waitFor()
 assert.ok(await page.getByRole('button',{name:'Вернуть основной путь'}).isEnabled())
 await close()
 await page.locator('.connectionLine').filter({hasText:'Внешняя'}).click()
 await dialog.getByRole('link',{name:/Связанные условия/}).click()
 await page.locator('tbody tr:not(.gridGroup)').first().waitFor()
 assert.equal(await page.locator('tbody tr:not(.gridGroup)').count(),1)
 await nav('connections')
 await page.locator('.connectionLine').filter({has:page.getByText('Физическая сеть',{exact:true})}).click()
 await page.getByLabel('Название подключения').fill(long)
 await click('В черновик')
 await nav('diagram')
 await click('Проверить и применить')
 await dialog.getByText(/Подключение · Сеть/).waitFor()
 await close()
 await click('Отменить')
 await nav('settings')
 await page.getByRole('button',{name:/Время ожидания подключения/}).click()
 await page.getByLabel('Тайм-аут выхода, с').fill('9')
 const before=previews
 await click('Проверить изменения')
 await dialog.getByText('Тайм-аут · 9 с').waitFor()
 assert.equal(previews,before+1)
 assert.equal(writes,0)
 await click('Сохранить и применить')
 await page.getByText('Изменения применены').waitFor()
 assert.equal(writes,1)
 assert.equal(state.config.timeoutSeconds,9)
 await nav('rules')
 await click('Добавить правило')
 await page.getByLabel(/Домен, маска/).fill('help.example.org')
 assert.equal(await dialog.locator('.ruleLimits').evaluate(el=>el.open),false)
 await page.getByLabel(/Домен, маска/).press('Enter')
 await dialog.getByText(/Проверьте все изменения/).waitFor()
 await dialog.getByText('Добавить · help.example.org + поддомены · Все устройства · Физическая сеть',{exact:true}).waitFor()
 await click('Назад')
 assert.equal(await page.getByLabel(/Домен, маска/).inputValue(),'help.example.org')
 await close()
 assert.equal(writes,1)
 assert.equal(await page.locator('.draftBar').count(),0)
 await nav('clients')
 assert.equal((await page.locator('aside a[href="#clients"]').innerText()).trim(), 'Устройства')
 await click('Добавить устройство')
 await page.getByLabel('Имя устройства').fill('Phone')
 await click('Задать внешний адрес')
 await page.getByLabel('Внешний IPv4 и порт').fill('203.0.113.42:9999')
 await click('Проверить изменения')
 await click('Сохранить и применить')
 await page.getByLabel('Внешний IPv4 и порт').waitFor({state:'hidden'})
 assert.equal(await page.getByLabel('Имя устройства').inputValue(),'Phone')
 await page.getByText('Через интернет',{exact:true}).click()
 await click('Проверить изменения')
 await page.getByText(/203.0.113.42/).waitFor()
 await click('Назад')
 await close()
 state.history.events=[]
 await page.goto('http://localhost/')
 await page.reload()
 await click('Показать завершённые')
 await click('Сбросить фильтры')
 assert.deepEqual(errors,[])
 console.log('OK: navigation, filters, rule, reserve, draft, invitation, empty state')
}finally{await browser.close()}
