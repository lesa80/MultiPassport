import test from 'node:test'
import assert from 'node:assert/strict'
import {address, diagram, missingExit} from './diagram.mjs'

const d = {config:{routing:{names:{vpn:'Защита'}},exits:{net:{type:'physical'},vpn:{type:'vpn'}}},
  exits:[{id:'vpn'},{id:'net'}],history:{events:[
    {id:5,target:'A.Example.:443',network:'udp4',remote:'192.0.2.1:443',exit:'vpn',down:3},
    {id:4,target:'a.example:80',remote:'192.0.2.2:80',exit:'vpn',down:7},
    {id:3,target:'b.example:443',remote:'192.0.2.1:443',exit:'vpn',up:6},
    {id:2,target:'[2001:db8::1]:90',via:'vpn',end:1,error:'timeout'},
    {id:1,target:'c.example:443',via:'vpn'},
    {id:0,target:'a.example:443',exit:'vpn',path:['Old LAN','Old VPN'],end:1},
  ]}}

test('current groups combine ports, protocols and bytes and leave pending traffic unassigned',()=>{
  const v=diagram(d)
  assert.deepEqual(v.total,{count:4,down:10,up:6})
  assert.deepEqual(v.counts,{current:4,active:3,pending:1,done:1,error:1,all:6,deviceDirect:0,external:0,reserve:0})
  assert.deepEqual(v.routes.map(r=>[r.id,r.count]),[['net',0],['vpn',3],['',1]])
  const target=v.routes[1].targets[0]
  assert.equal(target.host,'a.example')
  assert.equal(target.down,10)
  assert.deepEqual([...target.protocols],['UDP','TCP'])
  assert.deepEqual([...target.ports],['443','80'])
})
test('IP grouping combines shared IPs and preserves unresolved targets and IPv6',()=>{
  const v=diagram(d,{mode:'ip'})
  assert.equal(v.routes[1].targets[0].rows.length,2)
  assert.equal(v.routes[2].targets[0].unresolved,true)
  assert.equal(diagram(d,{mode:'ip', status:'error'}).routes[0].targets[0].host,'2001:db8::1')
  assert.equal(address('2001:db8::21'),'2001:db8::21')
})
test('history is isolated from current paths, filtering precedes aggregation',()=>{
  assert.equal(diagram(d,{status:'all'}).routes.filter(r=>r.id==='vpn').length,2)
  assert.equal(diagram(d,{status:'done'}).routes[0].path[0],'Old LAN')
  assert.equal(diagram(d,{status:'active',search:'192.0.2.2'}).total.down,7)
  assert.equal(diagram(d,{status:'pending',outlet:'vpn'}).routes.length,0)
  assert.equal(diagram(d,{search:'защита',status:'active'}).total.count,3)
  assert.equal(diagram(d,{search:'missing'}).routes.length,0)
})

test('empty and filtered views distinguish an idle exit from an unassigned connection',()=>{
  const noEvents={...d,history:{events:[]}}
  assert.deepEqual(diagram(noEvents).routes.map(r=>r.count),[0,0])
  assert.equal(diagram(noEvents,{status:'active'}).routes.length,0)
  const pending=diagram(d,{outlet:missingExit})
  assert.equal(pending.routes.length,1)
  assert.equal(pending.total.count,1)
  assert.equal(pending.counts.error,1)
  assert.equal(pending.routes[0].exit,undefined)
})

test('one destination on multiple paths counts once, devices and application can be searched',()=>{
  const sample = {...d,clients:[{id:'mac',label:'Ноутбук'}],history:{events:[
    {id:1,target:'test.example:443',source:'mac',application:'Browser',exit:'vpn',device:'tun1'},
    {id:2,target:'test.example:80',exit:'net',device:'eth0',status:502,end:10},
  ]}}
  const view=diagram(sample,{status:'all'})
  assert.equal(view.destinations,1)
  assert.equal(view.routes.length,2)
  assert.equal(view.counts.error,1)
  for (const search of ['НОУТ','browser','tun1']) {
    assert.equal(diagram(sample,{search,status:'all'}).total.count,1)
  }
})
