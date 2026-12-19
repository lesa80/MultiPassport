import React from 'react'
import { CircleHelp } from 'lucide-react'
import guide from './guide.html'
import styles from './guide.help.css'
import icon from '../../tray/multipassport-server.svg'

// A separate tab keeps drafts, wizard state and one-time login fragments in the panel.
export function Help({ page }) {
  const chapter = { clients: 'devices', connections: 'interfaces', 'system-routes': 'system' }[page] || page
  return (
    <a
      className="mpHelp"
      href={'#help/' + chapter}
      target="_blank"
      rel="noopener noreferrer"
      aria-label="Помощь"
      title="Помощь по разделу в новой вкладке"
    >
      <CircleHelp size={17} />
      <span>Помощь</span>
    </a>
  )
}

// Same three static panel resources, including on older clients with a strict path allowlist.
// Only the bundled handbook is HTML. Search terms and location fragments remain text.
export function showHelp(host) {
  const root = host.attachShadow({ mode: 'open' })
  const sheet = document.createElement('style')
  sheet.textContent = styles
  const template = document.createElement('template')
  template.innerHTML = guide
  root.append(sheet, template.content)
  root.querySelector('.brand img').src = icon
  const $ = (s) => root.querySelector(s),
    all = (s) => Array.from(root.querySelectorAll(s)),
    pages = all('article'),
    q = $('input'),
    res = $('#results'),
    side = $('.side'),
    menu = $('.menu')
  let current
  function openMenu(v) {
    side.classList.toggle('open', v)
    menu.setAttribute('aria-expanded', v)
    menu.textContent = v ? 'Закрыть' : 'Разделы'
  }
  menu.onclick = () => openMenu(!side.classList.contains('open'))
  function position() {
    if (!current) return
    let heading = Array.from(current.querySelectorAll('h2'))
      .filter((h) => h.getBoundingClientRect().top <= 140)
      .pop()
    current.querySelectorAll('.local a').forEach((a) => {
      if (heading && a.hash === '#help/' + heading.id) a.setAttribute('aria-current', 'location')
      else a.removeAttribute('aria-current')
    })
  }
  function show() {
    openMenu(false)
    q.value = ''
    res.hidden = true
    const target = root.getElementById(location.hash.slice(6))
    current = target?.closest('article') || pages[0]
    pages.forEach((p) => (p.hidden = p !== current))
    all('.side a').forEach((a) => {
      if (a.hash === '#help/' + current.id) a.setAttribute('aria-current', 'page')
      else a.removeAttribute('aria-current')
    })
    document.title = current.dataset.name + ' · MultiPassport'
    if (target && target.tagName === 'H2') target.scrollIntoView()
    else window.scrollTo(0, 0)
    position()
  }
  root.addEventListener('click', (e) => {
    let a = e.target.closest('a')
    if (!a || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return
    if (a.hash === location.hash) {
      e.preventDefault()
      show()
    }
  })
  window.addEventListener('hashchange', show)
  window.addEventListener('scroll', position, { passive: true })
  function norm(t) {
    return t
      .toLowerCase()
      .replaceAll('ё', 'е')
      .replace(/[-‑–—\s]+/g, ' ')
  }
  let entries = []
  for (const page of pages) {
    let o
    for (const e of page.querySelector('.body').children) {
      if (e.tagName === 'FOOTER' || e.className === 'crumb') continue
      if (!o || e.tagName === 'H2') {
        o = { id: e.id || page.id, label: page.dataset.name + ' · ' + e.textContent, text: '' }
        entries.push(o)
      } else
        o.text +=
          ' ' +
          (e.matches('ol,figure,.table')
            ? [...e.querySelectorAll('li,th,td,b,figcaption')].map((l) => l.textContent).join(' ')
            : e.textContent)
    }
  }
  q.oninput = () => {
    let term = norm(q.value.trim())
    if (!term) {
      show()
      return
    }
    openMenu(false)
    pages.forEach((p) => (p.hidden = true))
    res.hidden = false
    res.replaceChildren()
    window.scrollTo(0, 0)
    let hits = entries.filter((e) => term.split(' ').every((s) => norm(e.label + ' ' + e.text).includes(s)))
    let h = document.createElement('h2')
    h.textContent = hits.length ? 'Найдено в руководстве · ' + hits.length : 'Совпадений нет'
    res.append(h)
    if (!hits.length) res.append('Попробуйте «очередь», «QR-код» или «DNS».')
    for (const entry of hits) {
      let a = document.createElement('a')
      a.href = '#help/' + entry.id
      a.textContent = entry.label
      let p = document.createElement('p'),
        start = Math.max(0, norm(entry.text).indexOf(term) - 48)
      p.textContent =
        (start ? '…' : '') +
        entry.text.slice(start, start + 172) +
        (entry.text.length > start + 172 ? '…' : '')
      a.append(p)
      res.append(a)
    }
  }
  q.onkeydown = (e) => {
    if (!res.hidden && e.key === 'Enter') res.querySelector('a')?.click()
  }
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (q.value) show()
      openMenu(false)
      q.blur()
    }
  })
  $('#try').onclick = function () {
    let on = this.getAttribute('aria-pressed') !== 'true'
    this.setAttribute('aria-pressed', on)
    this.querySelector('span').textContent = 'VPN в очереди ' + (on ? 'включён' : 'выключен')
    $('#normal').textContent = on ? 'VPN' : 'Физическая сеть'
  }
  show()
}
