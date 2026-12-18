import {test} from 'node:test'
import assert from 'node:assert/strict'
import {components, signedChoice, matchesIdentity, toggleComponent, appKey} from './appRules.mjs'
import {describe, ruleRows, saveRule} from './conditions.mjs'

const team='DEV1234567'
const owner={team,code:'suite.helper',application:'suite',label:'Suite'}
const event={application:'Helper',appIdentity:owner}
const app=signedChoice(event)
const process=signedChoice(event,'process')
const developer=signedChoice(event,'developer')

test('only verified components in the same team are grouped automatically',()=>{
  assert.equal(app.app,'Suite')
  assert.equal(appKey(app.appMatch),'application/DEV1234567/suite')
  assert.equal(process.app,'Helper')
  assert.deepEqual(signedChoice({application:'Legacy'}), {app:'Legacy'})
  const other={...owner,code:'cli',application:'cli'}
  assert.equal(matchesIdentity(app.appMatch,other),false)
  assert.equal(matchesIdentity(developer.appMatch,other),true)
  const parts=components([event,{application:'CLI',appIdentity:other},{application:'Wrong',appIdentity:{...other,team:'BAD1234567'}}],app.appMatch)
  assert.deepEqual(parts.map(p=>p.name),['Helper','CLI'])
  const m=toggleComponent(toggleComponent(app.appMatch,parts[0],false),parts[1],true)
  assert.equal(matchesIdentity(m,owner),false)
  assert.equal(matchesIdentity(m,other),true)
  assert.equal(matchesIdentity(m,{...other,team:'BAD1234567'}),false)
  assert.deepEqual(components([],m).map(p=>p.code),['suite.helper','cli'])
  assert.deepEqual(toggleComponent(toggleComponent(m,parts[0],true),parts[1],false),app.appMatch)
})

test('scope and process priority match the gateway, even after labels change',()=>{
  const rows=describe([app,process,developer,{...process,app:'Renamed'},{...app,appMatch:{...app.appMatch,team:'ABC1234567'}}].map(r=>({...r,match:''})))
  assert.equal(rows[1].conflict,true)
  assert.equal(rows[4].links.length,0)
  assert.ok(rows[1].priority>rows[0].priority && rows[0].priority>rows[2].priority)
})

test('domain pairs preserve selectors and stay separate for unrelated signers',()=>{
  const form={...app,appKind:'application',match:'example.org',via:'auto',includeSubdomains:true}
  const saved=saveRule([],[],form)
  assert.equal(saved[0].appKind,undefined)
  assert.deepEqual(saved[0].appMatch,app.appMatch)
  assert.equal(ruleRows(saved).length,1)
  saved[1].appMatch={...app.appMatch,team:'BAD1234567'}
  assert.equal(ruleRows(saved).length,2)
})

test('a linked process conflicts with its own standalone application in the same scope',()=>{
  const linked={...app,match:'',appMatch:{...app.appMatch,include:['cli']}}
  const cli={...app,match:'',appMatch:{...app.appMatch,id:'cli'}}
  assert.deepEqual(describe([linked,cli]).map(r=>r.conflict),[true,true])
  assert.deepEqual(describe([linked,{...cli,port:443}]).map(r=>r.conflict),[false,false])
})

test('Android choices pin the complete signer and exact package independently of label',()=>{
  const team='sha256:'+'a'.repeat(64)
  const pkg='example.app'
  const id={code:pkg,application:pkg,team,label:'Почта'}
  const event={appIdentity:id,application:pkg}
  const a=signedChoice(event)
  assert.deepEqual(a,{app:'Почта',appMatch:{kind:'android',team,id:pkg}})
  assert.equal(matchesIdentity(a.appMatch,{...id,label:'Mail'}),true)
  assert.equal(matchesIdentity(a.appMatch,{...id,team:team.slice(0,-1)+'b'}),false)
  assert.equal(matchesIdentity(a.appMatch,{...id,code:'another.app',application:'another.app'}),false)
  assert.equal(signedChoice(event,'developer').appMatch,undefined)
  assert.equal(signedChoice({appIdentity:owner},'android').appMatch,undefined)
  const list=describe([{...a,match:''},{app:pkg,match:''}])
  assert.ok(list[0].priority>list[1].priority)
})
