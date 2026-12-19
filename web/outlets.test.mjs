import test from 'node:test'
import assert from 'node:assert/strict'
import {outletDraft,dependencies} from './outlets.mjs'
import {changeList} from './navigation.mjs'

const profile={exits:{direct:{type:'physical',probe:'https://example.org/'}},routing:{names:{direct:'Авто',main:'Авто',default:'Сеть'},chains:{main:['direct']}},groups:{default:['main']},rules:[]}
const vpn={name:'SOTA',kind:'sota',address:'172.19.0.1',probe:'https://example.org/'}
const add=(input=vpn)=>({...profile,...outletDraft(profile,profile,'',input)})

test('new VPN is visible in chains without changing groups or original data',()=>{
  const draft=add()
  assert.deepEqual(Object.values(draft.routing.chains),[['direct'],['direct','sota']])
  assert.deepEqual(draft.exitEdits.sota,{action:'add',kind:'sota',address:'172.19.0.1'})
  assert.deepEqual(draft.groups,profile.groups)
  assert.equal(profile.exits.sota,undefined)
  assert.match(changeList(profile,draft).details[0],/Добавить выход.*SOTA/)
  const removed={...draft,...outletDraft(draft,profile,'sota',null)}
  assert.deepEqual(removed.exitEdits,{})
  assert.equal(changeList(profile,removed).count,0)
})

test('editing a binding appears in review, references block removal',()=>{
  const saved=add()
  saved.exits.sota.service='sota-connect.service'
  const next={...saved,...outletDraft(saved,saved,'sota',{...vpn,address:'10.1.2.3'})}
  assert.equal(next.exitEdits.sota.action,'update')
  assert.equal(changeList(saved,next).count,1)
  const [path]=dependencies(next,'sota').affected
  next.groups={default:[path]}
  assert.throws(()=>outletDraft(next,saved,'sota',null),/Сеть/)
  next.groups=profile.groups
  const deleted={...next,...outletDraft(next,saved,'sota',null)}
  assert.equal(deleted.exitEdits.sota.action,'remove')
  assert.match(changeList(saved,deleted).details[0],/Удалить выход/)
})

test('manual interface stays standalone and names must be distinct',()=>{
  const draft=add({...vpn,name:'Office',kind:'manual',address:'',device:'wg0'})
  const [id]=Object.keys(draft.exitEdits)
  assert.deepEqual(Object.values(draft.routing.chains).at(-1),[id])
  assert.throws(()=>add({...vpn,name:'авто'}),/уже есть/)
})

test('adding a connection leaves current queues and rules untouched',()=>{
  const source={...profile,routing:{...profile.routing,connections:true}}
  const next={...source,...outletDraft(source,source,'',vpn)}
  const id=Object.keys(next.groups).find(k=>k!=='default')
  assert.equal(next.routing.names[id],'SOTA')
  assert.deepEqual(next.routing.chains[next.groups[id][0]],['direct','sota'])
  assert.equal(next.routing.defaultGroups,undefined)
  assert.deepEqual(next.groups.default,source.groups.default)
  assert.equal(next.rules,source.rules)
  assert.equal(Object.keys(source.groups).length,1)
})

test('automatic identity survives renumbering without saving the transient address',()=>{
  const auto={kind:'auto',name:'Example',autoLink:'unit:other.service',physical:true,device:'tun7',address:'10.0.0.2',probe:vpn.probe}
  const draft=add(auto)
  const [id]=Object.keys(draft.exitEdits)
  assert.deepEqual(draft.exitEdits[id],{action:'add',kind:'auto',autoLink:auto.autoLink,physical:true})
  assert.equal(draft.exits[id].address,undefined)
  assert.equal(draft.exits[id].device,undefined)
  assert.deepEqual(Object.values(draft.routing.chains).at(-1),['direct',id])
  const saved={...draft,exitEdits:{}}
  const edit=outletDraft(saved,saved,id,{...auto,name:'New',device:'tun8',address:'10.1.0.2'})
  assert.deepEqual(edit.exitEdits,{})
  const standalone=add({...auto,physical:false})
  assert.equal(Object.values(standalone.routing.chains).at(-1).length,1)
})
