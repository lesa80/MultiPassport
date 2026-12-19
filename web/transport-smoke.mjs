// Only use a disposable preview server (no registered device listeners).
import { chromium } from 'playwright'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'

if (process.env.MP_ALLOW_LIVE_TEST !== 'yes') throw new Error('Use an isolated test server and set MP_ALLOW_LIVE_TEST=yes')
const sshAlias = process.env.MP_HOST || ''
assert.match(sshAlias, /^[A-Za-z0-9][A-Za-z0-9_.-]*$/, 'Set MP_HOST to a test SSH alias')

const dir = process.env.MP_ROUTE_TEST
assert.match(dir || '', /^\.local\/share\/multipassport\/transport-ui-[0-9]+$/)
const key = execFileSync('ssh', ['-o','BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',sshAlias,
  'cat '+dir+'/runtime/multipassport2/web.key'], { encoding:'utf8' }).trim()
const base = 'http://127.0.0.1:18789'
const browser = await chromium.launch()
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1010 } })
  page.setDefaultTimeout(6500)
  const errors = []
  page.on('pageerror',e=>errors.push(e.message))
  const state = async () => {
    const res = await page.request.get(base+'/api/state', { headers: { Authorization: 'Bearer '+key } })
    assert.ok(res.ok())
    const s = await res.json()
    assert.deepEqual(s.devices, {})
    return s
  }
  const initial=await state()
  const btn = name=>page.getByRole('button',{name,exact:true})
  await page.addInitScript(k=>localStorage.setItem('mp-access',k),key)
  await page.goto(base+'/#connections')
  const shot=async name=>page.screenshot({path:'../build/smoke/mp-routing-'+name+'.png',fullPage:true})
  const named = async name=>page.getByLabel('Название подключения').fill(name)
  const draft = async()=>{await btn('В черновик').click();await page.getByRole('dialog').waitFor({state:'hidden'})}
  const review = async()=>btn('Проверить и применить').click()
  const apply = async()=>{await review();await btn('Сохранить и применить').click();await page.getByText('Изменения применены').waitFor()}
  const section=name=>page.locator('aside a').getByText(name,{exact:true}).click()
  const {groups,routing}=initial.config
  const id=Object.keys(groups).find(k=>groups[k].length===1 && routing.chains[groups[k][0]].at(-1)==='sota')
  assert.ok(id,'Fixture needs a SOTA connection')
  const edit=name=>page.locator('.connectionLine').filter({has:page.getByText(name,{exact:true})}).first().click()
  await btn('Добавить подключение').waitFor()
  await shot('desktop')
  for(const width of [1024,390,1440]){
    await page.setViewportSize({width,height:915})
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width)
  }
  await edit(routing.names[id])
  await named('Резерв')
  await shot('builder')
  await draft()
  assert.equal((await state()).revision,initial.revision)
  await section('Правила')
  await btn('Настроить порядок').click()
  await page.getByRole('combobox',{name:'Добавить подключение'}).click()
  await page.getByRole('option',{name:'Резерв',exact:true}).click()
  await draft()
  await btn('Добавить правило').click()
  await page.getByLabel(/Домен, маска/).fill('test.example.org')
  await page.getByRole('combobox',{name:'Подключение',exact:true}).click()
  await page.getByRole('option',{name:'Резерв',exact:true}).click()
  await page.getByRole('combobox',{name:'Добавить подключение'}).click()
  assert.equal(await page.getByRole('option',{name:'Резерв',exact:true}).count(),0)
  const fallback = routing.names.default
  await page.getByRole('option',{name:fallback,exact:true}).click()
  await btn('Выше · '+fallback).click()
  assert.equal(await page.getByRole('combobox',{name:'Подключение',exact:true}).inputValue(),fallback)
  await btn('Ниже · '+fallback).click()
  await draft()
  await apply()
  const config=(await state()).config
  const saved=config.rules.find(r=>r.match==='test.example.org')
  assert.deepEqual(saved.fallbackGroups,['default'])
  assert.equal(saved.via,id)
  assert.equal(config.routing.names[id],'Резерв')
  assert.deepEqual(config.routing.defaultGroups,['default',id])
  assert.deepEqual(config.routing.chains,routing.chains)
  await page.reload()
  await page.getByLabel(/^Выбрать · .*test\.example\.org/).first().check()
  await btn('Создать группу из выбранных').click()
  await page.getByLabel('Название группы').fill('Пример')
  await draft()
  await apply()
  const members=async()=> (await state()).config.rules.filter(r=>r.match.endsWith('test.example.org'))
  const grouped=await members()
  assert.equal(grouped.length,2)
  assert.ok(grouped.every(r=>r.ruleGroup && r.ruleGroup===grouped[0].ruleGroup && r.via===id))
  await page.reload()
  await page.getByLabel('Настроить группу · Пример').click()
  await page.getByRole('switch',{name:'Использовать общую очередь'}).click()
  await draft()
  await apply()
  assert.ok((await members()).every(r=>r.via==='auto' && !r.fallbackGroups))
  await page.getByLabel('Настроить группу · Пример').click()
  await btn('Расформировать с сохранением маршрутов').click()
  await apply()
  assert.ok((await members()).every(r=>r.via==='auto' && !r.ruleGroup))
  await section('Подключения')
  await edit('Резерв')
  assert.equal(await btn('Убрать').count(),0)
  assert.deepEqual(errors,[])
  console.log('OK: layout, connection, queue, rule group, inheritance, ungroup, priority, preserved transports')
} finally { await browser.close() }
