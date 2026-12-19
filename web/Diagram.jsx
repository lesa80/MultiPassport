import React, { useState, useLayoutEffect, useEffect, useRef } from 'react'
import { ActionIcon, Drawer, SegmentedControl, Select, TextInput } from '@mantine/core'
import { ArrowDown, ArrowUp, ChevronRight, Maximize2, Minimize2, Network,
  List, Pause, Play, Search, Server, Shield, Unplug, Waypoints, X } from 'lucide-react'
import { address, connectionState, diagram, states, missingExit } from './diagram.mjs'
import { unhealthy } from './Health'
import './diagram.css'

const statusText = {active:'Активно',pending:'Подключение',done:'Завершено',error:'Ошибка'}
const shortList = items => Array.from(items).join(', ')
const limit = 3

// Draw links in canvas coordinates. Cards stay native buttons with keyboard
// navigation, text selection in drawers and responsive wrapping.
function useLinks(canvas, routes) {
  useLayoutEffect(() => {
    const root = canvas.current
    if (!root) return
    const host = root.querySelector('.diagramHost')
    const svg = root.querySelector('svg.diagramLinks')
    const routeEls = root.querySelectorAll('.diagramRoute')
    function draw(redrawTargets = true) {
      const origin = root.getBoundingClientRect()
      const point = (el,right) => {
        const r = el.getBoundingClientRect()
        return [r[right ? 'right' : 'left']-origin.left,r.top+r.height/2-origin.top]
      }
      const link = (a,b) => {
        const [x,y] = point(a,true), [u,v] = point(b,false)
        const mid = (x+u)/2
        return 'M'+x+' '+y+' C'+mid+' '+y+' '+mid+' '+v+' '+u+' '+v
      }
      routeEls.forEach((route,i) => {
        const node = route.querySelector('.diagramExit')
        const [source,targets] = svg.children[i].children
        source.setAttribute('d',route.dataset.local ? '' : link(host,node))
        if (redrawTargets) {
          targets.setAttribute('d',Array.from(route.querySelectorAll('.diagramTarget'),t=>link(node,t)).join(''))
        }
      })
    }
    const observer = new ResizeObserver(()=>draw())
    observer.observe(root)
    routeEls.forEach(r => observer.observe(r))
    draw()
    const scroll = root.parentElement
    const moveHost = () => draw(false)
    scroll.addEventListener('scroll',moveHost,{passive:true})
    return () => { observer.disconnect(); scroll.removeEventListener('scroll',moveHost) }
  },[canvas,routes])
}

function Target({group,mode,open,size}) {
  const names = mode === 'ip' ? group.hosts : group.ips
  const other = [...names].filter(x=>x!==group.host)
  const detail = [shortList(group.protocols), shortList(group.ports),
    group.unresolved?'IP не определён':other.length>1?other.length+(mode==='ip'?' дом.':' IP'):other[0]].filter(Boolean)
  return <button className="diagramTarget" onClick={open} title={[group.host,...other].join(' · ')}>
    <span className="diagramDots">{Array.from(group.states).sort().map(s=>
      <i className={'diagramDot '+s} title={statusText[s]} aria-label={statusText[s]} key={s}/>)}</span>
    <span className="diagramLabel"><b>{group.host}</b><small>{detail.join(' · ')}</small></span>
    <small className="diagramVolume">{size(group.up+group.down)}</small>
    <span className="diagramCount">{group.rows.length}</span>
    <ChevronRight size={14}/>
  </button>
}

function Branch({route,d,label,size,mode,selectExit,open,expanded,toggle}) {
  const {id,exit,device,path,targets}=route
  const physical=id==='@device' || d.config.exits[id]?.type==='physical'
  const Icon = !id ? Unplug : physical ? Network : Shield
  const unknown = !id && targets.every(t=>t.states.size===1 && t.states.has('pending'))
  const name = id==='@device' ? 'Напрямую с устройства' : id ? label(id) : unknown ? 'Выбор выхода' : 'Без выхода'
  const transport=path.slice(0,-1).map(p=>p.replace(/ \([^)]+\)$/,'')).join(' → ')
  const details= [transport,device].filter(Boolean).join(' → ')
  const unavailable = exit && (exit.error || unhealthy(d,id))
  return <div className="diagramRoute" data-local={id==='@device'?'true':undefined}>
    <button className={'diagramExit '+(!id?'unknown':physical?'physical':'vpn')}
      disabled={!exit} title={exit?.error || path.join(' → ') || details}
      onClick={()=>selectExit(exit)}>
      <span className="diagramIcon"><Icon size={20}/></span>
      <span className="diagramLabel"><b>{name}</b>
        <small>{details || (exit ? 'Нет интерфейса' : 'Маршрут не установлен')}</small>
        {unavailable && <small className="diagramWarning">Сейчас недоступен</small>}
      </span>
      <span className="diagramCount">{route.count}</span>
    </button>
    <div className="diagramTargets">
      {!targets.length && <small className="diagramIdle">Нет соединений</small>}
      {targets.slice(0,expanded?undefined:limit).map(g=>
        <Target key={g.key} group={g} mode={mode} size={size} open={()=>open(g)}/>)}
      {targets.length>limit && <button className="link diagramMore" aria-expanded={expanded} onClick={toggle}>
        {expanded?'Свернуть':'Ещё '+(targets.length-limit)}
      </button>}
    </div>
  </div>
}

export default function Diagram({d, selectExit, pick, label, size, time, appOf, networkOf, traffic, filter, list}) {
  const {status,mode,search,outlet}=traffic
  const setStatus=status=>filter(f=>({...f,status}))
  const setSearch=search=>filter(f=>({...f,search}))
  const setMode=mode=>filter(f=>({...f,mode}))
  const setOutlet=outlet=>filter(f=>({...f,outlet}))
  const [snapshot,freeze]=useState(null)
  const [full,expand]=useState(false)
  const [expanded,show]=useState([])
  const [group,open]=useState(null)
  const canvas=useRef(null)
  const data=snapshot || d
  const {routes,counts,total,destinations}=diagram(data,{mode,status,search,outlet})
  const direct=routes.filter(r=>r.id==='@device')
  const server=routes.filter(r=>r.id!=='@device')
  const visible=[...server,...direct]
  useLinks(canvas,visible)
  useEffect(()=>{
    if (!full) return
    const escape = e => {
      if (e.key !== 'Escape' || e.defaultPrevented) return
      const overlays = document.querySelectorAll('[role=dialog], [role=listbox]')
      if (![...overlays].some(el => el.getClientRects().length)) expand(false)
    }
    window.addEventListener('keydown',escape,true)
    return ()=>window.removeEventListener('keydown',escape,true)
  },[full])
  useEffect(()=>{
    canvas.current?.parentElement.scrollTo(0,0)
    show([])
  },[mode,status,outlet,search])
  const stamp = time(data.updated)
  const details = (e,updated) => pick({...e,frozen:true,elapsed:(e.end||updated)-e.start})
  const select = g => {
    if (g.rows.length===1) return details(g.rows[0],data.updated)
    open({...g,updated:data.updated})
  }
  const reset=()=>{setStatus('current');setSearch('');setOutlet(null)}
  const toggle=key=>show(ids=>ids.includes(key)?ids.filter(id=>id!==key):[...ids,key])
  const pauseLabel=snapshot?'Возобновить обновление':'Приостановить обновление'
  const fullLabel=full?'Выйти из полноэкранного режима':'Развернуть схему'
  return <section className={'diagram'+(full?' diagramFull':'')} aria-label="Схема подключений">
    <div className="diagramTools">
      <TextInput aria-label="Поиск на схеме" placeholder="Домен, IP, приложение" size="sm" leftSection={<Search size={16}/>}
        value={search} onChange={e=>setSearch(e.target.value)} rightSection={search&&
          <ActionIcon variant="subtle" color="gray" aria-label="Очистить поиск" onClick={()=>setSearch('')}><X size={15}/></ActionIcon>}/>
      <Select aria-label="Состояние соединений" value={status} onChange={setStatus}
        data={Object.entries(states).map(([value,text])=>({value,label:text+' · '+counts[value]}))}/>
      <Select aria-label="Выход" value={outlet || '::all'} onChange={v=>setOutlet(v==='::all'?null:v)}
        data={[
          {value:'::all',label:'Все выходы'},
          ...Array.from(new Set([...data.exits.map(s=>s.id),...data.history.events.map(e=>e.exit || '')]),
            id=>({value:id || missingExit,label:id ? label(id) : 'Без выхода'})),
        ]}/>
      <SegmentedControl aria-label="Группировка назначений" value={mode} onChange={setMode}
        data={[{value:'host',label:'Домены'},{value:'ip',label:'IP'}]}/>
      <div className="diagramActions">
        <ActionIcon variant="default" size="lg" aria-label="Показать списком" title="Показать списком" onClick={list}><List size={17}/></ActionIcon>
        <ActionIcon variant={snapshot?'light':'default'} size="lg" title={pauseLabel} aria-label={pauseLabel}
          onClick={()=>freeze(snapshot?null:d)}>{snapshot?<Play size={17}/>:<Pause size={17}/>}</ActionIcon>
        <ActionIcon variant="default" size="lg" title={fullLabel} aria-label={fullLabel} onClick={()=>expand(!full)}>
          {full?<Minimize2 size={17}/>:<Maximize2 size={17}/>}
        </ActionIcon>
      </div>
    </div>
    <div className="diagramScroll">
      {total.count ? <div className="diagramCanvas" ref={canvas}>
        <svg className="diagramLinks" aria-hidden="true">
          {visible.map(r=><g key={r.key} className={!r.count?'idle':!r.id?'unknown':''}><path/><path/></g>)}
        </svg>
        <div className="diagramHost">
          <Server size={24}/>
          <b>{data.serverInfo?.name||data.host}</b>
          <span>Через сервер <strong>{server.reduce((n,r)=>n+r.count,0)}</strong></span>
          {direct.length>0&&<span>Напрямую <strong>{direct.reduce((n,r)=>n+r.count,0)}</strong></span>}
          <span>{mode==='ip'?'IP-адреса':'Назначения'} <strong>{destinations}</strong></span>
          <div><ArrowDown size={13}/>{size(total.down)} <ArrowUp size={13}/>{size(total.up)}</div>
        </div>
        <div className="diagramBranches">
          {visible.map(route=><Branch key={route.key} {...{route,d:data,label,size,mode,selectExit,open:select}}
            expanded={expanded.includes(route.key)} toggle={()=>toggle(route.key)}/>)}
        </div>
      </div> : <div className="diagramEmpty"><Waypoints size={32}/>{
        !search&&!outlet&&status==='current'?<>Сейчас нет соединений
          {!snapshot&&!data.clients?.length&&data.pairEnabled?<a className="link" href="#clients">Подключить первое устройство</a>:
            <small>{snapshot?'Схема на паузе. Возобновите обновление для просмотра новых соединений.':'Откройте сайт с подключённого устройства, чтобы увидеть путь запроса.'}</small>}
          <button className="link" onClick={()=>setStatus('done')}>Показать завершённые</button></>:
        <>Нет соединений по выбранным фильтрам
          <button className="link" onClick={reset}>Сбросить фильтры</button></>}</div>}
    </div>
    <div className="diagramLegend">
      {Object.entries(statusText).map(([key,text])=><button key={key} className="plain" aria-pressed={status===key}
        onClick={()=>setStatus(status===key?'current':key)}><i className={'diagramDot '+key}/>{text} · {counts[key]}</button>)}
      {(outlet||search)&&<button className="link" onClick={reset}>Сбросить отбор</button>}
      <small>{snapshot?'Пауза · '+stamp:status==='current'||status==='active'||status==='pending'?'Обновление каждые 5 с':'До 300 завершённых соединений'}</small>
    </div>
    <Drawer position="right" title={group?.host} opened={!!group} onClose={()=>open(null)}>
      {group && <div className="stack">
        <small>Соединения · {group.rows.length} · на {time(group.updated)}</small>
        {group.rows.map(e=><button className="diagramRecord" key={e.id} onClick={()=>{open(null);details(e,group.updated)}}>
          <span className="diagramLabel"><b>{e.target}</b>
            <small>{[address(e.remote),networkOf(e),appOf(e)].filter(Boolean).join(' · ')}</small>
            <small>{[time(e.start),e.source,label(e.exit),e.device].filter(Boolean).join(' · ')}</small>
            <small>{statusText[connectionState(e)]} · ↓ {size(e.down)} · ↑ {size(e.up)}</small></span>
          <ChevronRight size={16}/>
        </button>)}
      </div>}
    </Drawer>
  </section>
}
