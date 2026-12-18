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
  await page.goto(base+'/#routes')
  const shot=async name=>page.screenshot({path:'../build/smoke/mp-routing-'+name+'.png',fullPage:true})
  const named = async name=>page.getByLabel('Название').fill(name)
  const draft = async()=>{await btn('В черновик').click();await page.getByRole('dialog').waitFor({state:'hidden'})}
  const review = async()=>btn('Проверить и применить').click()
  const apply = async()=>{await review();await btn('Подтвердить').click();await page.getByText('Изменения применены').waitFor()}
  const section=name=>page.locator('aside a').getByText(name,{exact:true}).click()
  await btn('Создать группу').waitFor()
  await section('Цепочки')
  await btn('Создать цепочку').waitFor()
  await shot('desktop')
  for(const width of [1024,390,1440]){
    await page.setViewportSize({width,height:915})
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width)
  }
  await btn('Создать цепочку').click()
  await named('Каскад')
  for(const k of ['Wi-Fi','SOTA','Amnezia'])await btn(k).click()
  await shot('builder')
  await draft()
  await section('Группы')
  await btn('Создать группу').click()
  await named('Резерв')
  for(const k of ['SOTA','Каскад'])await btn(k).click()
  await btn('Выше · Каскад').click()
  await draft()
  await review()
  await page.getByText(/задают разные транспорты/).waitFor()
  assert.equal((await state()).revision,initial.revision)
  await btn('Группа · Резерв').click()
  await btn('Убрать · Каскад').click()
  await btn('Авто').click()
  await btn('Выше · Авто').click()
  await draft()
  await section('Цепочки')
  await btn('Цепочка · SOTA').click()
  assert.ok(await btn('Удалить').isDisabled())
  await btn('Отмена').click()
  await page.locator('aside a').getByText('Правила',{exact:true}).click()
  await btn('Настроить порядок').click()
  await page.getByRole('combobox',{name:'Добавить резервную группу'}).click()
  await page.getByRole('option',{name:'Резерв',exact:true}).click()
  await draft()
  await btn('Добавить правило').click()
  await page.getByLabel('Домен, маска, IPv4, IPv6 или подсеть').fill('test.example.org')
  await page.getByRole('combobox',{name:'Группа',exact:true}).click()
  assert.equal(await page.getByRole('option',{name:'Amnezia',exact:true}).count(),0)
  await page.getByRole('option',{name:'Резерв',exact:true}).click()
  const fallback = initial.config.routing.names.default
  await page.getByRole('combobox',{name:'Добавить резервную группу'}).click()
  assert.equal(await page.getByRole('option',{name:'Резерв',exact:true}).count(),0)
  await page.getByRole('option',{name:fallback,exact:true}).click()
  await btn('Выше · '+fallback).click()
  assert.equal(await page.getByRole('combobox',{name:'Группа',exact:true}).inputValue(),fallback)
  await btn('Ниже · '+fallback).click()
  await draft()
  await apply()
  const config=(await state()).config
  const saved=config.rules.find(r=>r.match==='test.example.org')
  assert.deepEqual(saved.fallbackGroups,['default'])
  const group=saved.via
  assert.equal(config.routing.names[group],'Резерв')
  assert.deepEqual(config.routing.defaultGroups,['default',group])
  assert.deepEqual(config.groups[group].map(id=>config.routing.names[id]),['Авто','SOTA'])
  await page.reload()
  await section('Цепочки')
  await btn('Цепочка · Amnezia').click()
  await btn('SOTA').click()
  await btn('Выше · SOTA').click()
  await draft()
  await apply()
  assert.equal((await state()).config.exits.amnezia.transport,'sota')
  assert.deepEqual(errors,[])
  console.log('OK: layout, chain, group, conflict, dependency, rule, priority, transport')
} finally { await browser.close() }
