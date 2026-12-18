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
