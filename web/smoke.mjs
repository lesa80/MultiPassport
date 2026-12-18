import { chromium } from 'playwright'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'

if (process.env.MP_ALLOW_LIVE_TEST !== 'yes') throw new Error('Use an isolated test server and set MP_ALLOW_LIVE_TEST=yes')
const sshAlias = process.env.MP_HOST || ''
assert.match(sshAlias, /^[A-Za-z0-9][A-Za-z0-9_.-]*$/, 'Set MP_HOST to a test SSH alias')

const test = process.argv.includes('--isolated')
const base = 'http://127.0.0.1:' + (test ? 18783 : 18782)
const secret = execFileSync(
  'ssh',
  [
    '-o',
    'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
    sshAlias,
    'cat "$XDG_RUNTIME_DIR/' + (test ? 'mp-ui-test/' : '') + 'multipassport2/web.key"',
  ],
  { encoding: 'utf8' },
).trim()
const browser = await chromium.launch()
try {
  const p = await browser.newPage({ viewport: { width: 1440, height: 920 } })
  const errors = []
  p.on('pageerror', (e) => {
    errors.push(e.message)
    console.error(e.message)
  })
  p.setDefaultTimeout(7000)
  await p.addInitScript((key) => localStorage.setItem('mp-access', key), secret)
  await p.goto(base)
  await p.waitForSelector('article h1')
  const btn = (name) => p.getByRole('button', { name, exact: true })
  const tab = async (name) => {
    await p.locator('aside a').getByText(name, { exact: true }).click()
    await p.getByRole('heading', { name, exact: true, level: 1 }).waitFor()
  }
  const shot = (name) => p.screenshot({ path: '../build/smoke/mp-' + name + '.png', fullPage: true })
  await p.locator('article.diagramPage').waitFor()
  await shot('start')
  await tab('Выходы')
  await btn('Проверить доступные').click()
  await pageWaitForProbes()
  async function pageWaitForProbes() {
    await p.locator('.exitList').getByText(/HTTP [1-5]/).first().waitFor({timeout:85000})
  }
  await shot('exits')
  await tab('Соединения')
  await p.getByLabel('Статус',{exact:true}).selectOption('all')
  await p.locator('tbody tr').first().click()
  await p.getByText('Детали соединения').waitFor()
  await p.keyboard.press('Escape')
  await p.waitForTimeout(260)
  for (const section of [
    'Выходы',
    'Группы',
    'Цепочки',
    'Правила',
    'Устройства',
    'Соединения',
    'Диагностика',
    'Настройки',
  ]) {
    await tab(section)
    console.log(section, await p.locator('article').evaluate((el) => el.scrollWidth - el.clientWidth))

  }
  if (test) {
    await tab('Правила')
    await btn('Добавить правило').click()
    await p.getByLabel('Домен, маска, IPv4, IPv6 или подсеть').fill('example.org')
    await btn('В черновик').click()
    await btn('Проверить и применить').click()
    await btn('Подтвердить').click()
    await p.getByText('Изменения применены').waitFor()
    await p.reload()
    await p.getByText('example.org', { exact: true }).first().waitFor()
    await shot('rules')
    await tab('Диагностика')
    await p.getByLabel('Адрес сайта').fill('https://example.org/')
    await p.getByRole('combobox', { name: 'С сервера через', exact: true }).click()
    await p.getByRole('option', { name: 'По правилам' }).click()
    await btn('Проверить').first().click()
    await p.locator('.answer').waitFor({ timeout: 80000 })
    console.log(await p.locator('.answer').innerText())
    await p.locator('.answer button').click()
    await p.getByRole('dialog').getByText(/example\.org/).first().waitFor()
    await p.keyboard.press('Escape')
    await p.waitForTimeout(260)
  }
  await tab('Схема подключений')
  for (const width of [1280, 1024, 390]) {
    await p.setViewportSize({ width, height: 900 })
    console.log(
      width,
      await p.evaluate(() => [
        document.documentElement.scrollWidth,
        document.querySelector('.diagramScroll').scrollWidth - document.querySelector('.diagramScroll').clientWidth,
      ]),
    )
    await shot('w' + width)
  }
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
