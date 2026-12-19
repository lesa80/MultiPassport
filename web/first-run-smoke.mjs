// Local panel fixture. No live keys, system operations or outbound requests.
import {chromium} from 'playwright'
import {fileURLToPath} from 'node:url'
import assert from 'node:assert/strict'

const browser=await chromium.launch()
try {
 const page=await browser.newPage({viewport:{width:1100,height:850}})
 const errors=[]
 page.on('pageerror',err=>errors.push(err.message))
 page.setDefaultTimeout(3500)
 const cfg={firstRun:true,exits:{direct:{type:'physical',probe:'https://example.org/'}},groups:{default:['p']},
    routing:{connections:true,names:{default:'Сеть',direct:'Авто',p:'Авто'},chains:{p:['direct']}},rules:[],timeoutSeconds:5}
 const state={host:'server',revision:'r',clients:[],devices:{},config:cfg,serverInfo:{name:'Server'},access:{role:'admin'},
   pairEnabled:true,pairAddress:'192.168.1.2:18784',network:{automatic:true,available:true},history:{events:[]},
   exits:[{id:'direct',devices:['eth0']}],dns:{direct:['192.168.1.1']}}
 let body
 await page.route('**/*',async r=>{
  const path=new URL(r.request().url()).pathname
  if(path==='/api/state')return r.fulfill({json:state})
  if(path==='/api/setup'){
   const q=r.request().postDataJSON()
   if(q.action==='discover')return r.fulfill({json:[{kind:'auto',name:'Work',autoLink:'unit:work.service',device:'tun5',physical:true}]})
   assert.equal(q.interfaces[0].autoLink,'unit:work.service')
   assert.equal(q.interfaces[0].autoGateway,true)
   assert.equal(q.interfaces[0].gateway,undefined)
   const routes=[{device:'eth0',addresses:['1.1.1.1'],protocol:'udp',port:41550}]
   return r.fulfill({json:q.action==='preview'?{reviewed:'verified',routes}:{routes,checks:[{name:'Work',https:'HTTP 200'}],confirmation:{id:'one',until:Date.now()+60000}}})
  }
  if(path==='/api/route-confirm'){
   assert.equal(r.request().postDataJSON().action,'confirm')
   delete cfg.firstRun
   cfg.groups.work=['w'];cfg.routing.names.work='Work';cfg.routing.chains.w=['vpn']
   cfg.exits.vpn={type:'vpn',device:'tun5'};cfg.routing.names.vpn='Work';cfg.routing.names.w='Work'
   return r.fulfill({json:{}})
  }
  if(path==='/api/clients'){body=r.request().postDataJSON();return r.fulfill({json:{id:'Tablet'}})}
  if(!['/','/app.js','/app.css'].includes(path))return r.abort()
  return r.fulfill({path:fileURLToPath(new URL('../cmd/server/static'+(path==='/'?'/index.html':path),import.meta.url))})
 })
 const click=name=>page.getByRole('button',{name,exact:true}).click()
 await page.goto('http://localhost/#connections')
 assert.equal(await page.locator('.ifWelcome').count(),0)
 await click('Настроить по шагам')
 await page.locator('.mpHelp[href="#help/start"]').waitFor()
 await page.getByText('Work',{exact:true}).waitFor()
 await click('К маршрутам')
 await click('Посмотреть план')
 await page.getByText(/UDP 41550/).waitFor()
 await click('Проверить связь')
 await click('Сохранить и завершить')
 await click('Добавить устройство')
 await page.getByLabel('Имя устройства').fill('Tablet')
 assert.equal(await page.locator('.deviceForm details').count(),0)
 await page.getByRole('switch',{name:'Интернет вне правил'}).click()
 assert.equal(await page.locator('.ifWires').count(),0)
 await click('Проверить изменения')
 await Promise.all([page.waitForResponse('**/api/clients'),click('Получить код')])
 assert.equal(body.public,true)
 assert.equal('interfaceAccess' in body,false)
 assert.equal('deviceQueue' in body,false)
 await page.reload()
 await page.locator('aside').waitFor({state:'attached'})
 assert.equal(await page.locator('.ifWelcome').count(),0)
 assert.deepEqual(errors,[])
 console.log('First admin run, setup confirmation, inherited order and reload OK')
}finally{await browser.close()}
