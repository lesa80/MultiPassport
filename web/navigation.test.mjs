import assert from 'node:assert/strict'
import test from 'node:test'
import {placeInterface,clientLocks} from './interfaceAccess.mjs'
import {diagram,states} from './diagram.mjs'
import {trafficRows,findRule,reservePath,changeList} from './navigation.mjs'

const d={clients:[{id:'a',label:'Phone'}],exits:[],config:{exits:{},routing:{names:{}}},history:{events:[
  {source:'a',target:'one.example:443',exit:'@device'},
  {target:'two.example:80',exit:'direct',via:'first',group:'second',externalIP:'192.0.2.3',end:42},
  {target:'three.example:443',status:403,end:12},
  {target:'pending.example:443'},
]}}
test('list and diagram select identical traffic across state, source and exit filters',()=>{
  for(const status of Object.keys(states))for(const search of ['','phone','example','192.0.2.3'])for(const outlet of ['','direct','@device']){
    const filter={status,search,outlet}
    assert.equal(trafficRows(d,filter).length,diagram(d,filter).total.count)
  }
})
test('rule links require an unambiguous matching condition and scope',()=>{
  const rule={match:'*.example.org',name:'Mail',device:'a',protocol:'tcp',port:443}
  const e={condition:'*.example.org:443',rule:'Mail',source:'a',network:'tcp4'}
  assert.equal(findRule(e,[rule]),rule)
  for(const overrides of [{protocol:'udp'},{device:'b'},{name:'old'},{port:53},{disabled:true},{appMatch:{kind:'application',id:'app'}}]){
    assert.equal(findRule(e,[{...rule,...overrides}]),undefined)
  }
  assert.equal(findRule(e,[rule,{...rule,device:''}]),undefined)
  assert.equal(findRule({...e,condition:''},[rule]),undefined)
})
test('reserve is determined by current transport and not just the group order',()=>{
  const config={groups:{vpn:['main','other']},routing:{names:{lan:'LAN',a:'A',b:'B'},failover:'vpn',chains:{main:['lan','a'],other:['lan','b','a']}},exits:{a:{transport:'b'}}}
  assert.equal(reservePath({config}).path,'LAN → B → A')
  config.exits.a.transport='lan'
  assert.equal(reservePath({config}).reserve,false)
  assert.equal(reservePath({config}).path,'LAN → A')
})
test('review lists deleted rules and changed control sites, ignores revision',()=>{
  const cfg={rules:[{match:'host.example'}],routing:{names:{lan:'LAN'},chains:{}},groups:{},exits:{lan:{probe:'old'}}}
  assert.deepEqual(changeList(cfg,{...cfg,revision:'new'}),{count:0,details:[]})
  const result=changeList(cfg,{...cfg,rules:[],exits:{lan:{probe:'new'}}})
  assert.equal(result.count,2)
  assert.match(result.details.join(' '),/LAN.*new.*Удалить.*host.example/)
})

import {probeMessage,usageText} from './navigation.mjs'
test('diagnostics separate a website response from an authenticated session',()=>{
  assert.match(probeMessage({status:200,steps:[{},{}]}),/перенаправления/)
  assert.match(probeMessage({status:403}),/отказал/)
  assert.match(probeMessage({error:'lookup host: timeout',status:200}),/DNS/)
  assert.match(probeMessage({error:'x509 certificate'}),/сертификат/)
  assert.match(probeMessage({status:302}),/не подтверждено/)
})
test('queue position and explicit rule usage are counted independently',()=>{
  const cfg={routing:{defaultGroups:['a','b']}, rules:[{match:'a.example',via:'a',fallbackGroups:['b']},{disabled:true,match:'b.example',via:'b'}]}
  assert.equal(usageText(cfg,'b'),'Общая очередь · № 2 · Правил · 1')
  assert.match(usageText(cfg,'c'),/Вне очереди/)
})

test('review includes the device label, direct interface and ordered fallback',()=>{
  const cfg={routing:{names:{a:'VPN',b:'LAN'},chains:{}},groups:{},exits:{},rules:[]}
  const after={...cfg,rules:[{match:'mail.example',device:'phone',localInterface:'ethernet'},
    {match:'wiki.example',via:'a',fallbackGroups:['b']}]}
  const {details}=changeList(cfg,after,[{id:'phone',label:'Телефон'}])
  assert.match(details[0],/Телефон.*Ethernet/)
  assert.match(details[1],/VPN → LAN/)
})

test('one change per domain pair without hiding a separately edited subdomain',()=>{
  const cfg={routing:{names:{a:'Сеть',b:'VPN'},chains:{}},groups:{},exits:{},rules:[]}
  const root={match:'example.org',via:'a',port:443,protocol:'tcp'}
  const mask={...root,match:'*.example.org'}
  const pair={...cfg,rules:[root,mask]}
  assert.deepEqual(changeList(cfg,pair).details,['Добавить · example.org:443 + поддомены · TCP · Все устройства · Сеть'])
  assert.deepEqual(changeList(pair,{...cfg,rules:[root,{...mask,via:'b'}]}).details,['Изменить · .example.org:443 · TCP · Все устройства · VPN'])
})

test('queue slots survive multiple disables, restores and cross-section moves',()=>{
  let current={ids:['a','b','c'],off:{}}
  function place(id,lane,index){
    current=placeInterface(current.ids,current.off,id,lane,index)
  }
  place('a','off')
  place('b','off')
  place('d','off')
  assert.deepEqual(current,{ids:['c'],off:{a:1,b:2,d:0}})
  place('a','restore')
  place('d','restore')
  place('b','restore')
  assert.deepEqual(current,{ids:['a','b','c'],off:{}})
  place('b','off')
  place('b','rules')
  place('d','queue',1)
  assert.deepEqual(current,{ids:['a','d','c'],off:{}})
})

test('delegated sections respect locks and keep the default order separate',()=>{
  const ids=['home','office','vpn','off'], order=['home','vpn'], off={off:0}
  assert.deepEqual(clientLocks({},ids,order,off,false),['office','off'])
  assert.deepEqual(clientLocks({},ids,order,off,true),['off'])
  assert.deepEqual(clientLocks({rulesOnly:['office']},ids,order,off,true),['office','off'])
  assert.deepEqual(clientLocks({interfaceAccess:{queue:order,rulesOnly:['office']}},ids,order,off,true),['office','off'])
  assert.deepEqual(clientLocks({},ids,[],off,true),ids)
  let state=placeInterface(order,off,'office','queue',0)
  assert.deepEqual(state.ids,['office','home','vpn'])
  state=placeInterface(state.ids,state.off,'office','off')
  assert.deepEqual(state.ids,order)
  state=placeInterface(state.ids,state.off,'office','restore')
  assert.deepEqual(state.ids,['office','home','vpn'])
  state=placeInterface(state.ids,state.off,'office','rules')
  assert.deepEqual(state,{ids:order,off})
})
