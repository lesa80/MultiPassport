import assert from 'node:assert/strict'
import test from 'node:test'
import {changeAt,describe,differences,routeRows,proposals,routeStatus,ruleKey,validHost} from './systemRoutes.mjs'

const cfg={routing:{names:{direct:'Авто',peer:'VPN B',service:'VPN A'}},exits:{
  direct:{type:'physical'},
  service:{type:'vpn',transport:'direct',gatewayHost:'vpn.example.org'},
  peer:{type:'vpn',transport:'service',peer:'192.0.2.9'},
  proxy:{type:'vpn',httpProxy:'localhost:3128',transport:'direct',gatewayHost:'proxy.example.org'},
}}
test('gateway suggestions follow the current parent without fixing a reserve path',()=>{
  const [vpn,peer]=proposals(cfg,{},[])
  assert.deepEqual(peer,{kind:'gateway',exit:'peer'})
  assert.equal(describe(cfg,peer).path,'VPN A')
  assert.equal(describe(cfg,vpn).path,'Авто')
  assert.equal(describe(cfg,vpn).medium,'Физическая сеть')
  assert.deepEqual(proposals(cfg,{service:'external'},[peer]),[])
  assert.equal(ruleKey(vpn,cfg),ruleKey({...vpn,host:vpn.host.toUpperCase()},cfg))
})
test('waiting, no data and conditional DNS are distinct from active routes',()=>{
  assert.equal(routeStatus({kind:'dns',waiting:'Нет блокировки DNS'}).label,'В резерве')
  assert.equal(routeStatus({waiting:'Ожидание интерфейса'}).tone,'warn')
  assert.equal(routeStatus(null).label,'Нет данных')
  assert.equal(routeStatus({},true).label,'Готов к применению')
  assert.equal(routeStatus({waiting:''}).label,'Активен')
})
test('route comparison is independent of field order and ignores cancelled additions',()=>{
  const a={kind:'return',port:22,protocol:'tcp'}
  assert.equal(changeAt(a,{protocol:'tcp',port:22,kind:'return'}),'')
  assert.equal(changeAt(a,null),'Удаление')
  assert.equal(changeAt(null,null),'')
  assert.equal(changeAt(a,{...a,port:2222}),'Изменение')
  assert.equal(changeAt(null,a),'Добавление')
})
test('gateway input expects a hostname or public IPv4, never a URL or socket',()=>{
  for(const host of ['vpn.example.org','vpn-1.example','1.1.1.1'])assert.ok(validHost(host),host)
  for(const host of ['vpn','vpn.example:443','https://vpn.example','::1','127.0.0.1','0.0.0.0','192.168.0.1','172.16.1.1','10.0.1.1','100.64.0.1','1.999.2.3','224.1.1.1'])assert.ok(!validHost(host),host)
})
test('disabled routes never shift the helper status of an active route',()=>{
 const rules=[{kind:'return',disabled:true},{kind:'gateway',exit:'peer'},{kind:'dns',exit:'direct'}]
 const net={available:true,rows:[{kind:'peer',device:'tun5'},{kind:'dns',device:'eth0'}]}
 const rows=routeRows(cfg,rules,net)
 assert.equal(routeStatus(rows[0]).label,'Выключен')
 assert.equal(rows[1].device,'tun5')
 assert.equal(rows[2].device,'eth0')
 assert.equal(routeRows(cfg,rules,{...net,rows:[]})[2],null)
 assert.equal(routeRows(cfg,rules,{...net,confirmation:{}})[1],null)
 assert.deepEqual(differences(cfg,{port:22},{port:2222}),[['Порт','22','2222']])
 assert.equal(changeAt({kind:'dns'},{kind:'dns',disabled:true}),'Выключение')
})

test('automatic gateway follows a service, respects manual and disabled routes',()=>{
  const c={...cfg,exits:{direct:cfg.exits.direct,link:{type:'vpn',transport:'direct',autoLink:'unit:test.service',service:'test.service'}}}
  const [rule]=proposals(c,{},[])
  assert.deepEqual(rule,{kind:'gateway',exit:'link',auto:true})
  assert.equal(describe(c,rule).detail,'Автоматически')
  assert.deepEqual(proposals(c,{},[{...rule,disabled:true}]),[])
  const manual={kind:'gateway',exit:'link',host:'example.org',port:8443,protocol:'tcp'}
  assert.deepEqual(proposals(c,{},[manual]),[])
  assert.equal(changeAt(manual,rule),'Изменение')
  assert.match(routeStatus({kind:'gateway',waiting:'Шлюз VPN не определён'}).hint,/вручную/)
})
test('installed reconnect route is distinguished from live and waiting',()=>{
  assert.equal(routeStatus({kind:'gateway',prepared:true}).label,'Подготовлен')
  assert.equal(routeStatus({kind:'gateway',prepared:true,waiting:'Ожидание шлюза'}).label,'Ожидание')
})

test('a local port alone cannot identify an application',()=>{
 for (const port of [22,2222,8080]) {
   const row=describe(cfg,{kind:'return',protocol:'tcp',port})
   assert.equal(row.title,'Доступ к службе')
   assert.ok(row.detail.includes(String(port)))
 }
})
