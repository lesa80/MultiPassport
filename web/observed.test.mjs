import test from 'node:test'
import assert from 'node:assert/strict'
import {observedPath} from './observed.mjs'
import {connectionEdit} from './connections.mjs'

test('observed path follows current parents, never configured hops',()=>{
  const states=[
    {id:'a',observed:{device:'tun4',parent:'en0',medium:'lan',source:'socket'}},
    {id:'b',observed:{device:'vpn0',parent:'tun4',source:'kernel',mismatch:true}},
  ]
  const p=observedPath(states,'b')
  assert.deepEqual(p.steps.map(i=>i.device),['en0','tun4','vpn0'])
  assert.equal(p.mismatch,true)
  assert.equal(p.unknown,false)
  assert.equal(observedPath([states[1]],'b').unknown,true)
  states[0].observed={device:'tun4',parent:'vpn0',source:'socket'}
  assert.equal(observedPath(states,'a').unknown,true)
  assert.deepEqual(observedPath([{id:'a',path:['eth0','a']}],'a').steps,[])
})

test('manual binding switches to a checked service only on a transport selection',()=>{
  const cfg={groups:{a:['path']},exits:{vpn:{device:'tun1',type:'vpn'}},routing:{names:{a:'Tunnel'},chains:{path:['vpn']}}}
  const selection=connectionEdit(cfg,'a',{name:'Tunnel',steps:['direct','vpn'],bind:'example.service'}, {})
  assert.equal(selection.exitEdits.vpn.autoLink,'unit:example.service')
  assert.equal(selection.exits.vpn.device,undefined)
  assert.deepEqual(selection.routing.chains.path,['direct','vpn'])
  assert.equal(cfg.exits.vpn.device,'tun1')
})
