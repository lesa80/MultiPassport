import test from 'node:test'
import assert from 'node:assert/strict'
import {saveGroup,changeRules} from './ruleGroups.mjs'
import {ruleRows} from './conditions.mjs'
import {connectionEdit} from './connections.mjs'

const cfg={
  rules:[{match:'a.example',via:'default'},{match:'*.example',via:'default',disabled:true},
    {match:'*.a.example',via:'default'},{match:'a.example',via:'default',device:'mobile'}],
  groups:{default:['directPath'],vpn:['vpnPath'],service:['servicePath']},
  exits:{lan:{type:'physical'},tunnel:{type:'vpn',transport:'lan'},serviceVPN:{type:'vpn',address:'192.0.2.2',transport:'lan'}},
  routing:{connections:true,names:{default:'Network',vpn:'VPN',service:'Service',tunnel:'Tunnel'},
    chains:{directPath:['lan'],vpnPath:['lan','tunnel'],servicePath:['lan','serviceVPN']}}
}
test('shared routes leave specificity, disabled flags, client scopes and paired sources intact',()=>{
  let a={...cfg,...saveGroup(cfg,'main',{name:'Sites',via:'vpn',fallbackGroups:['default']},new Set([0,2]))}
  assert.deepEqual(ruleRows(a.rules)[0].sources,[0,2])
  assert.deepEqual(a.rules.map(r=>r.match),cfg.rules.map(r=>r.match))
  assert.equal(a.rules[1],cfg.rules[1])
  assert.equal(a.rules[3],cfg.rules[3])
  assert.throws(()=>changeRules(a,new Set([3]),'move','main'))
  assert.throws(()=>saveGroup(a,'other',{name:'sites',via:'auto'}))
  assert.equal(ruleRows(changeRules(a,new Set([0]),'move','').rules).length,4)
  a={...a,...saveGroup(a,'main',{name:'DNS',localInterface:'wifi'})}
  assert.equal(a.rules[2].via,'')
  assert.equal(a.rules[0].fallbackGroups,undefined)
  const removed=saveGroup(a,'main',null)
  assert.equal(removed.rules[0].localInterface,'wifi')
  assert.equal(removed.rules[0].ruleGroup,undefined)
  a={...a,...saveGroup(a,'main',{name:'Queue',via:'auto'})}
  assert.equal(a.rules[0].localInterface,undefined)
  assert.equal(a.rules[0].via,'auto')
  assert.equal(changeRules(a,new Set([0,2]),'disable').rules[2].disabled,true)
  assert.equal(changeRules(a,new Set([0,2]),'remove').rules.length,2)
})
test('transport changes preserve connection IDs, support failover and prevent loops',()=>{
  const d={peerRoute:{id:'tunnel'}}
  const form={name:'VPN',steps:['lan','tunnel'],reserve:'serviceVPN'}
  const result=connectionEdit(cfg,'vpn',form,d)
  assert.equal(result.routing.failover,'vpn')
  assert.deepEqual(result.routing.chains[result.groups.vpn[1]],['lan','serviceVPN','tunnel'])
  assert.equal(cfg.groups.vpn.length,1)
  const off=connectionEdit({...cfg,...result},'vpn',{...form,reserve:''},d)
  assert.deepEqual(off.groups,cfg.groups)
  assert.deepEqual(off.routing.chains,cfg.routing.chains)
  assert.throws(()=>connectionEdit(cfg,'vpn',{name:'VPN',steps:['lan','tunnel','tunnel']},d))
  assert.throws(()=>connectionEdit(cfg,'default',null,d))
})

import {groupOrder,routeFields,explicitPath} from './ruleGroups.mjs'
test('mixed order survives group changes and removal without merging different paths',()=>{
  for(const ids of [['@device','vpn'],['vpn','@device'],['vpn','@device','default']]){
    const fields=routeFields(ids,'wifi')
    const next=saveGroup(cfg,'sites',{name:'Sites',...fields},new Set([0,2]))
    const [r]=next.rules
    assert.deepEqual(groupOrder(r),ids)
    assert.equal(explicitPath(r,cfg.routing.names),ids.map(k=>k==='@device'?'Без прокси · Wi-Fi':cfg.routing.names[k]).join(' → '))
    assert.deepEqual(groupOrder(saveGroup({...cfg,...next},'sites',null).rules[0]),ids)
    assert.equal(saveGroup({...cfg,...next},'sites',{name:'Sites',via:'auto'}).rules[0].directStep,undefined)
    assert.equal(ruleRows([r,{...next.rules[2],directStep:{...r.directStep,interface:'ethernet'}}]).length,2)
  }
})
