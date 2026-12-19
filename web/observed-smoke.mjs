// Browser-only fixture, no network and no changes to a real profile.
import assert from 'node:assert/strict'
import {chromium} from 'playwright'
import {fileURLToPath} from 'node:url'
const names={direct:'Авто','wifi:direct':'Wi-Fi','lan:direct':'LAN',base:'Сеть',one:'Сервис',two:'Сервер',three:'Работа',default:'Физическая сеть',shared:'Первый VPN',custom:'Второй VPN',work:'Рабочая сеть'}
const config={exits:{direct:{type:'physical'},one:{type:'vpn',autoLink:'unit:one.service',service:'one.service',transport:'direct'},two:{type:'vpn',device:'vpn0'},three:{type:'vpn',device:'tun8'}},
 routing:{names,connections:true,chains:{base:['direct'],p1:['direct','one'],p2:['two'],p3:['three']},defaultGroups:['default','shared']},
 groups:{default:['base'],shared:['p1'],custom:['p2'],work:['p3']},rules:[],timeoutSeconds:4}
const state={host:'demo',revision:'rev',clients:[],devices:{},config,serverInfo:{name:'Demo'},history:{events:[]},dns:{},
 exits:[{id:'direct',devices:['wlan0'],observed:{device:'wlan0',source:'system',medium:'wifi'}},
 {id:'one',devices:['tun4'],observed:{device:'tun4',parent:'wlan0',unit:'one.service',medium:'wifi',source:'socket'}},
 {id:'two',devices:['vpn0'],observed:{device:'vpn0',parent:'tun4',unit:'two.service',source:'kernel'}},
 {id:'three',devices:['tun8'],observed:{device:'tun8'}}]}
const browser=await chromium.launch()
try{
 const page=await browser.newPage({viewport:{width:1280,height:850}})
 page.setDefaultTimeout(4500)
 const errors=[]
 let draft
 page.on('pageerror',e=>errors.push(e.message))
 await page.route('**/*',r=>{
   const path=new URL(r.request().url()).pathname
   if(path==='/api/state')return r.fulfill({json:state})
   if(path==='/api/config'){
     draft=r.request().postDataJSON()
     return r.fulfill({json:{revision:'checked'}})
   }
   if(!['/','/app.css','/app.js'].includes(path))return r.abort()
   return r.fulfill({path:fileURLToPath(new URL('../cmd/server/static'+(path==='/'?'/index.html':path),import.meta.url))})
 })
 await page.goto('http://localhost/#connections')
 const row=page.locator('button.connectionLine').filter({hasText:'Второй VPN'})
 await row.waitFor()
 assert.deepEqual(await row.locator('.mpHop').allTextContents(),['Wi-Fiwlan0','Сервисtun4','Серверvpn0'])
 await page.getByText('Транспорт не подтверждён',{exact:true}).waitFor()
 if(process.env.MP_PATH_SCREEN) await page.screenshot({path:process.env.MP_PATH_SCREEN})
 await row.click()
 const dialog=page.getByRole('dialog')
 await dialog.getByLabel('Подключаться через').click()
 assert.equal(await page.getByRole('option',{name:'Первый VPN'}).count(),0)
 await page.getByRole('option',{name:'Физическая сеть · Авто'}).click()
 await dialog.getByRole('button',{name:'Проверить изменения'}).click()
 await dialog.getByText('Проверка пройдена').waitFor()
 assert.deepEqual(draft.routing.chains.p2,['direct','two'])
 assert.equal(draft.exitEdits.two.autoLink,'unit:two.service')
 assert.equal(draft.apply,false)
 // Transition from an attached tunnel to an installed route and a fresh HTTP result.
 config.exits.one.probe='https://one.example'
 config.systemRoutes=[{kind:'gateway',exit:'one',auto:true}]
 state.network={available:true,rows:[{kind:'gateway',waiting:'Шлюз VPN не определён'}]}
 await page.evaluate(()=>localStorage.setItem('mp-access','fixture'))
 state.recovery={states:{one:{since:100}},events:[]}
 await page.reload()
 const link=page.locator('.exitLine').filter({hasText:'tun4'})
 await link.getByText('Шлюз VPN не определён',{exact:false}).last().waitFor()
 assert.match(await link.innerText(),/Ожидание маршрута/)
 state.network.rows[0].directDevice='wlan0'
 state.recovery.states.one={since:110,pending:true,result:{error:'timeout',dnsTimeout:true,end:115}}
 await link.getByText('Ожидание DNS…',{exact:true}).waitFor()
 assert.match(await link.innerText(),/Напрямую/)
 delete state.network.rows[0].directDevice
 state.network.rows[0].waiting=''
 state.network.rows[0].prepared=true
 state.recovery.states.one={since:150,result:{start:155,end:190,status:200,steps:[]}}
 await link.getByText('Подготовлен',{exact:false}).last().waitFor()
 assert.doesNotMatch(await link.innerText(),/HTTP 200/)
 assert.equal(await link.getByRole('button',{name:'Проверить',exact:true}).count(),0)
 state.network.rows[0].prepared=false
 state.recovery.states.one={since:200,pending:true}
 await link.getByText('Проверяем…',{exact:true}).waitFor()
 state.recovery.states.one={since:200,result:{start:202,end:600,status:200,steps:[]}}
 state.recovery.events=[{id:'one',state:'ready',time:200,message:'Маршрут подтверждён · ожидание 350 мс'}]
 await link.getByText('HTTP 200',{exact:true}).waitFor()
 assert.match(await link.innerText(),/Готов/)
 await link.getByRole('button',{name:'Сервис',exact:true}).click()
 await dialog.getByText(/История восстановления/).click()
 await dialog.getByText(/ожидание 350 мс/).waitFor()
 await page.reload()
 await page.setViewportSize({width:375,height:830})
 await row.waitFor()
 assert.ok(await row.evaluate(e=>e.scrollWidth<=e.clientWidth+1))
 assert.deepEqual(errors,[])
 console.log('OK: active route, unknown parent, promote manual binding, transport preview, live recovery, narrow layout')
}finally{await browser.close()}
