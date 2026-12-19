import test from 'node:test'
import assert from 'node:assert/strict'
import {exitStatus} from './exitStatus.mjs'

const config={exits:{x:{type:'vpn',probe:'https://example.org'}},systemRoutes:[{kind:'gateway',exit:'x'}]}
const s={id:'x',devices:['tun1']}
const network={available:true,rows:[{kind:'gateway'}]}
const d={config,network}
test('tunnel is up before gateway, old status is hidden',()=>{
  const row=exitStatus({...d,network:{available:true,rows:[{kind:'gateway',waiting:'Нет шлюза'}]}},
    {id:'x',attached:true,error:'no route'},{status:200,checked:100})
  assert.equal(row.up,true)
  assert.equal(row.route,'Нет шлюза')
  assert.equal(row.ready,false)
  assert.equal(row.last,null)
})
test('new route replaces stale manual results, including late responses',()=>{
  const data={...d,recovery:{states:{x:{since:200,result:{status:200,end:250}}}}}
  assert.equal(exitStatus(data,s,{status:403,start:150,checked:300}).last.status,200)
  assert.equal(exitStatus(data,s,{status:403,start:301,checked:310}).last.status,403)
  assert.equal(exitStatus(data,s,{pending:true,generation:100}).pending,false)
})
test('site errors do not change route status, waiting tunnel does',()=>{
  assert.equal(exitStatus(d,s,{error:'timeout',checked:10}).ready,true)
  assert.equal(exitStatus(d,{id:'x',error:'no device'}).up,false)
  assert.equal(exitStatus({...d,network:{available:false}},s).ready,false)
})
test('preinstalled route does not count as a successful connection',()=>{
  const data={...d,network:{available:true,rows:[{kind:'gateway',prepared:true}]}}
  for (const state of [s,{id:'x',error:'no device'}]) {
    const row=exitStatus(data,state,{checked:50,status:200})
    assert.equal(row.route,'Подготовлен')
    assert.equal(row.ready,false)
    assert.equal(row.last,null)
  }
})

test('bound service can check DNS while the automatic gateway is ambiguous',()=>{
 const state={...s,observed:{device:'tun1',parent:'eth0'}}
 const data={...d,config:{...config,systemRoutes:[{kind:'gateway',exit:'x',auto:true}]},
 network:{available:true,rows:[{kind:'gateway',directDevice:'eth0',waiting:'Шлюз VPN не определён'}]}}
 assert.equal(exitStatus(data,state).route,'Напрямую')
 assert.equal(exitStatus(data,state).ready,true)
 assert.equal(exitStatus(data,{...state,observed:{...state.observed,mismatch:true}}).ready,false)
})
