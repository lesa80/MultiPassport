import { test } from 'node:test'
import assert from 'node:assert/strict'
import { describe, privateDestination, describeRows, isDomain, ruleDestination, ruleRows, ruleTitle, saveRule } from './conditions.mjs'

test('destination puts the app first and keeps separate grid fields out of the address', () => {
  const r = {app:'Browser', match:'example.org', includeSubdomains:true, port:443, protocol:'tcp'}
  assert.equal(ruleDestination(r), 'Browser → example.org')
  assert.equal(ruleTitle(r), 'Browser → example.org:443 + поддомены · TCP')
  assert.equal(ruleDestination({app:'Install',match:''}), 'Install → Любой адрес')
  assert.equal(ruleDestination({app:'Install',match:'*.test'}), 'Install → .test')
  assert.equal(ruleDestination({app:'Install',match:'10.0.0.0/8'}), 'Install → 10.0.0.0/8')
  assert.equal(ruleDestination({match:'example.org'}), 'example.org')
  assert.equal(ruleTitle({...r,match:'2001:db8::1',includeSubdomains:false}), 'Browser → [2001:db8::1]:443 · TCP')
})

test('an app can route all remaining destinations without capturing address rules', () => {
  const rules = saveRule([], [], { anyAddress:true, match:'example.org', includeSubdomains:true,
    app:' Browser ', device:'Mac', via:'vpn' })
  assert.deepEqual(rules, [{match:'', app:'Browser', device:'Mac', via:'vpn', port:0}])
  const rows = describeRows([...rules, {match:'x.org'}, {match:'0.0.0.0/0'},
    {match:'*.org', app:'Browser'}, {match:'', app:'Other'}])
  assert.equal(ruleTitle(rows[0]), 'Browser → Любой адрес')
  assert.equal(rows[0].family, 'Любой адрес')
  assert.deepEqual(rows[0].links, [1,2,3].map(index => ({index, kind:'child'})))
  assert.deepEqual(rows[1].links.find(link=>link.index===3), {index:3, kind:'child'})
})

test('a suffix covers nested hosts, excluding the apex and unrelated suffixes', () => {
  const hosts = ['*.test', 'xyz.test', '*.xyz.test', 'test.xyz.test', 'other.test.example', 'XYZ.test']
  const rows = describe(hosts.map((match) => ({ match })))
  assert.deepEqual(
    rows[0].links.map((l) => l.index),
    [1, 2, 3, 5],
  )
  assert.deepEqual(rows[2].links, [
    { index: 0, kind: 'parent' },
    { index: 3, kind: 'child' },
  ])
  assert.equal(rows[3].family, 'test')
  assert.equal(rows[5].conflict, true)
  assert.equal(rows[4].links.length, 0)
})

test('a host and its /32 are equivalent and inherit their containing network', () => {
  const rows = describe(
    ['10.0.0.0/8', '10.1.0.0/16', '10.1.1.1', '10.1.1.1/32', '11.0.0.1'].map((match) => ({ match })),
  )
  assert.equal(rows[2].family, '10.0.0.0/8')
  assert.deepEqual(
    rows[2].links.map((l) => l.kind),
    ['parent', 'parent', 'conflict'],
  )
  assert.equal(rows[4].links.length, 0)
})

test('device, application, port and disabled state restrict intersections', () => {
  const base = { match: 'x.test', device: 'Mac', app: 'Chrome', port: 443, via: 'A' }
  const rows = describe([
    base,
    { ...base, via: 'B' },
    { ...base, app: 'chrome' },
    { ...base, device: 'Tablet' },
    { ...base, port: 80 },
    { ...base, disabled: true },
    { match: 'x.test' },
    { ...base, match: '*.test' },
  ])
  assert.deepEqual(rows[0].links, [
    { index: 1, kind: 'conflict' },
    { index: 6, kind: 'parent' },
    { index: 7, kind: 'parent' },
  ])
  assert.equal(rows[5].links.length, 0)
  assert.ok(rows[6].links.some((l) => l.index === 7 && l.kind === 'child'))
})

test('IPv6 prefixes, aliases and protocol filters',()=>{
 const rows=describe([
  {match:'2001:db8::/48'},
  {match:'2001:db8::1',protocol:'tcp'},
  {match:'2001:db8::1',protocol:'udp'},
  {match:'2001:0db8:0:0::1/128',protocol:'udp'},
  {match:'2001:db8::2',protocol:'udp'},
  {match:'0.0.0.0/0'},
 ])
 assert.deepEqual(rows[1].links,[{index:0,kind:'parent'}])
 assert.equal(rows[2].conflict,true)
 assert.deepEqual(rows[4].links,[{index:0,kind:'parent'}])
 assert.deepEqual(rows[5].links,[])
})

test('only explicit private addresses and contained subnets get an access hint', () => {
  for (const match of ['10.6.0.42', '172.16.0.0/12', '172.31.255.255', '192.168.0.0/24', 'FC00::/7', 'fd01::1'])
    assert.equal(privateDestination(match), true, match)
  for (const match of ['172.32.0.1', '172.0.0.0/8', '0.0.0.0/0', '::/0', '::1', 'test.example.org', '*.test', ''])
    assert.equal(privateDestination(match), false, match)
})

test('dot syntax is suffix-only, legacy masks and IPs never expand', () => {
  for (const match of ['.test', '*.test', '.com.test', '.example.org', '*.example.org', '10.1.1.1', '10.0.0.0/8', '2001:db8::1']) {
    assert.equal(isDomain(match), false, match)
    const saved = saveRule([], [], { match, includeSubdomains: true })
    assert.deepEqual(saved.map(r => r.match), [match.startsWith('.') ? '*' + match : match])
    assert.equal(ruleRows(saved)[0].match, match.replace(/^\*/, ''))
  }
  assert.equal(isDomain('domain.com'), true)
  assert.equal(isDomain('*domain.com'), false)
  const exact = saveRule([], [], { match: 'Domain.COM', includeSubdomains: false })
  assert.deepEqual(exact.map(r => r.match), ['domain.com'])
  assert.equal(ruleRows(exact)[0].includeSubdomains, false)
})

test('folding preserves apex, zone and nested exceptions and reports conflicts', () => {
  const rows = describeRows([
    {match:'*.test', via:'direct'}, {match:'corp.test', via:'vpn'}, {match:'*.corp.test', via:'vpn'},
    {match:'mail.corp.test', via:'custom'}, {match:'othercorp.test', via:'direct'},
  ])
  assert.deepEqual(rows.map(r => r.match), ['.test','corp.test','mail.corp.test','othercorp.test'])
  assert.equal(rows[1].includeSubdomains, true)
  assert.deepEqual(rows[1].links, [{index:0,kind:'parent'}, {index:2,kind:'child'}])
  assert.equal(rows[3].links.length, 1)
  const pair = saveRule([], [], {match:'corp.test', via:'vpn', includeSubdomains:true})
  assert.deepEqual(pair.map(r => r.match), ['corp.test','*.corp.test'])
  assert.equal(describeRows([...pair, {match:'*.corp.test', via:'direct'}])[0].conflict,true)
})

test('pair editing preserves unrelated positions, log names and all routing differences', () => {
  const apex = {name:'A', match:'d.test', via:'vpn', fallbackGroups:['x','y']}
  const mask = {...apex, name:'B', match:'*.d.test'}
  for (const diff of [{device:'Mac'}, {app:'Chrome'}, {port:80}, {protocol:'udp'}, {via:'auto'},
                      {fallbackGroups:['y','x']}, {disabled:true}])
    assert.equal(ruleRows([apex,{...mask,...diff}]).length,2)
  const other = {match:'unrelated.org'}
  const rules = [mask,other,apex]
  const {sources, ...form} = ruleRows(rules)[0]
  const updated = saveRule(rules, sources, {...form, match:'new.test', port:80})
  assert.deepEqual(updated.map(r=>r.match), ['*.new.test','unrelated.org','new.test'])
  assert.deepEqual(updated.map(r=>r.name), ['B',undefined,'A'])
  assert.equal(updated[1],other)
  assert.deepEqual(saveRule(rules,sources,{...form,includeSubdomains:false}).map(r=>r.match), ['unrelated.org','d.test'])
  assert.deepEqual(rules.map(r=>r.match), ['*.d.test','unrelated.org','d.test'])
})
