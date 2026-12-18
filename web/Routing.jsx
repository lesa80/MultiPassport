import { ruleRows, ruleTitle } from './conditions.mjs'
import React, { useState } from 'react'
import { Switch, Button, Drawer, TextInput, Alert, ActionIcon, Tooltip } from '@mantine/core'
import { Network, Cable, Wifi, Shield, ArrowRight, Plus, Pencil, Layers, GripVertical, ArrowUp, ArrowDown, X, Trash2, Route } from 'lucide-react'
import './routing.css'
import {unhealthy} from './Health.jsx'

const keyFor = prefix => prefix + '-' + crypto.randomUUID()
const without = (obj, key) => Object.fromEntries(Object.entries(obj).filter(([id]) => id !== key))
const base = id => id.replace(/^(wifi|lan):/, '')
function IconButton({title, icon:Icon, ...props}) {
  return <Tooltip label={title}><ActionIcon aria-label={title} size={28} color="gray" variant="subtle" {...props}><Icon size={16}/></ActionIcon></Tooltip>
}

export default function Routing({d,cfg,patch,groupsPage}) {
  const { names, chains } = cfg.routing
  const { groups, exits } = cfg
  const rules = ruleRows(cfg.rules || [])
  const chosen = cfg.routing.failover
  const savedGroup = d.config.routing.failover
  const pair = d.config.groups[savedGroup]?.slice(0,2) || []
  const live = d.config.routing.chains
  const endpoint = live[pair[0]]?.at(-1)
  const reserve = endpoint && d.config.exits[endpoint].transport===live[pair[1]]?.[1]
  const active = pair[reserve?1:0]
  const switching = d.health?.states[endpoint]?.state==='switching'
  const [edit, set] = useState(()=>{
    const id=location.hash.split('/')[1]
    const data=groupsPage?groups:chains
    if(!id||!Object.hasOwn(data,id))return null
    return {id,kind:groupsPage?'group':'chain',name:names[id],parts:data[id],failover:id===chosen,notify:chosen?!!cfg.routing.notify:true}
  })
  const [over,setOver] = useState(-1)
  const media = d.media || {}
  const interfaces = Object.keys(exits).sort((a,b)=>exits[a].type.localeCompare(exits[b].type)).flatMap(id=>exits[id].type==='physical'?[id,'lan:'+id,'wifi:'+id]:[id])
  const state = id=>d.exits.find(x=>x.id===base(id))
  const devices = id=>(state(id)?.devices||[]).filter(dev=>!id.includes(':') || id.startsWith(media[dev]+':'))
  const fixed = id=>exits[id]?.gatewayClient || cfg.exitEdits?.[id]?.kind==='ngate'
  const icon = id=>id.startsWith('wifi:')? Wifi : id.startsWith('lan:')? Cable : exits[id]?.type==='vpn'? Shield : Network
  const uses = (kind,id) => kind==='chain'
    ? Object.keys(groups).filter(g=>groups[g].includes(id)).map(g=>names[g])
    : kind==='group' ? rules.filter(r=>r.via===id || r.fallbackGroups?.includes(id) || (r.via==='auto' && defaultGroups.includes(id))).map(r=>(r.via==='auto'?'Общая очередь · ':r.via===id?'':'Резерв · ')+ruleTitle(r))
    : Object.keys(chains).filter(k=>chains[k].includes(id)).map(k=>names[k])
  const defaultGroups=cfg.routing.defaultGroups||['default']
  const protectedGroup = id=> id==='default'||Object.values(d.devices||{}).includes(id)||defaultGroups.includes(id)
  const label = kind=>({chain:'Цепочка',group:'Группа',interface:'Интерфейс'})[kind]
  function open(kind,id) {
    const data=kind==='chain'?chains:groups
    set({kind,id,notify:chosen?!!cfg.routing.notify:true,failover:!!id && id===chosen,name:id?names[id]:'',parts:id&&kind!=='interface'?data[id]:[]})
  }
  function chips(parts,group=false) {
    return <div className="mp-chips">{parts.map((step,i)=>{
      const Icon=group?Route:icon(step)
      return <React.Fragment key={step}>
        {i>0 && !group && <ArrowRight size={14} color="#8496ac"/>}
        <span className={'mp-chip '+(group?'priority':Icon===Shield?'vpn':'')}>
          {group?<b>{i+1}</b>:<Icon size={14}/>}{names[step]}
        </span>
      </React.Fragment>
    })}</div>
  }
  function section(group){
    const kind=group?'group':'chain'
    const items=group?groups:chains
    const keys=Object.keys(items).sort((a,b)=>names[a].localeCompare(names[b],'ru'))
    return <section className="box routeList">
      <div className="boxhead">
        <span>{group?'Цепочки в порядке попыток':'Интерфейсы от сети до выхода'}</span>
        <Button size="sm" leftSection={<Plus size={15}/>} onClick={()=>open(kind)}>{group?'Создать группу':'Создать цепочку'}</Button>
      </div>
      {keys.map(id=>{
        const parts=items[id], refs=uses(kind,id)
        const last=state(parts.at(-1))
        const first=parts[0], links=devices(first)
        const matches=group || !first.includes(':') || (parts.length===1 ? links.length>0 : links.some(dev=>last?.path?.[0]?.endsWith('('+dev+')')))
        const saved=JSON.stringify(d.config.routing.chains[id])===JSON.stringify(parts)
        const idle=pair.includes(id)&&id!==active
        const desc=group? (id===chosen?'Резервирование · ':'')+'Правил · '+refs.length + (defaultGroups.includes(id)?'  ·  Общая очередь №'+(defaultGroups.indexOf(id)+1):'')
          : !refs.length?'Вне групп':!saved?'Черновик':idle?(id===pair[1]?'Резерв · проверка при переключении':'Основной путь · возврат вручную'):switching&&pair.includes(id)?'Переключение…':last?.error||!matches?'Путь не подтверждён':
          (unhealthy(d,parts.at(-1))?'Сбой проверки · ':id===active?'Выбрана · ':'')+(last?.path?.join(' → ')||links.join(', ')||'Нет подключения')
        return <button key={id} type="button" className="mp-row"
          onClick={()=>open(kind,id)} aria-label={label(kind)+' · '+names[id]}>
          <span className="mp-row-title"><strong>{names[id]}</strong><Pencil size={15}/></span>
          {chips(parts,group)}
          <small title={refs.join(', ')}>{desc}</small>
        </button>
      })}
    </section>
  }
  function editor(){
    const {id,kind,parts,name}=edit
    const isGroup=kind==='group', isFace=kind==='interface'
    const all=isGroup?groups:chains, options=isGroup?Object.keys(chains):interfaces
    const refs=id?uses(kind,id):[]
    const blocked=refs.length>0 || (isGroup && protectedGroup(id))
    const pool=isFace?interfaces:Object.keys(all)
    const duplicate=pool.some(k=>k!==id && names[k].toLowerCase()===name.trim().toLowerCase())
    const a=chains[parts[0]], b=chains[parts[1]]
    const vpn=a?.[1]
    const eligible=isGroup && a?.length===2 && b?.length===3 && a[0]===b[0] && a[1]===b[2] && exits[a[0]]?.type==='physical' && !!exits[b[1]]?.address && vpn===d.peerRoute?.id
    const health=cfg.health?.[vpn]
    const error=edit.failover && !eligible?'Первыми поставьте прямую и резервную цепочки с одним конечным VPN.':duplicate?'Это название уже используется':isFace||isGroup?'':parts.some((k,i)=>{
      const e=exits[base(k)]
      if(e.type==='physical')return i!==0
      if(!e.transport)return parts.length!==1
      return !i || (fixed(k) && base(parts[i-1])!==e.transport)
    })?'Первой должна быть физическая сеть. Проверьте закреплённые транспорты VPN.':''
    const change=next=>set({...edit,parts:next,remove:false})
    function move(i,j){
      const a=parts.slice()
      a.splice(j,0,...a.splice(i,1))
      change(a)
    }
    const nextStep = k=>{
      if(parts.includes(k))return 'Уже добавлено'
      if(isGroup)return ''
      const e=exits[base(k)]
      if(parts.some(p=>base(p)===base(k)) && e.type!=='physical')return 'Повтор создаёт цикл'
      if(parts.length && exits[base(parts[0])].type!=='physical')return 'Этот выход используется отдельно'
      if(e.type==='physical') {
        if(parts[1] && fixed(parts[1]) && base(k)!==exits[parts[1]].transport)return 'Закреплён другой транспорт'
        return ''
      }
      if(!e.transport)return parts.length?'Используется отдельно':''
      if(!parts.length)return 'Сначала выберите физическую сеть'
      if(fixed(k)&&base(parts.at(-1))!==e.transport)return 'Требуется '+names[e.transport]
      return ''
    }
    function commit(remove=false){
      const key=id||keyFor(kind)
      const next = remove?without(all,key):{...all,[key]:parts}
      const routing={...cfg.routing,names:remove?without(names,key):{...names,[key]:name.trim()}}
      if(kind==='chain') routing.chains=next
      if(isGroup) {
        if(edit.failover&&!remove){
          routing.failover=key
          routing.notify=edit.notify
        } else if(id===chosen){
          delete routing.failover
          delete routing.notify
          if(eligible&&!remove)next[key]=parts.filter(k=>k!==parts[exits[vpn].transport===b[1]?0:1])
        }
      }
      patch(isGroup?{routing,groups:next}:{routing})
      set(null)
    }
    return <div className="stack">
      <TextInput autoFocus label="Название" maxLength={80} value={name} onChange={e=>set({...edit,name:e.currentTarget.value})}/>
      {isFace ? <Alert color="blue">{id.startsWith('wifi:')?'Только Wi-Fi':id.startsWith('lan:')?'Только проводная сеть':exits[id].type==='physical'?'Физическая сеть по метрике Linux':state(id)?.error || state(id)?.path?.join(' → ') || id}
        <div>Устройства · {devices(id).join(', ')||'нет активных'}</div></Alert> : <>
        <div><b>{isGroup?'Приоритет цепочек':'Порядок интерфейсов'}</b>
          <small>{isGroup?'Если подключиться не удалось, сервер пробует следующую цепочку.':'Начните с физической сети. Порядок можно изменить перетаскиванием или стрелками.'}</small></div>
        <div className="mp-builder">
          {!parts.length&&<small>Выберите {isGroup?'цепочку':'интерфейс'} ниже</small>}
          {parts.map((k,i)=><div key={k} className={'mp-step'+(over===i?' over':'')} draggable
              onDragStart={e=>e.dataTransfer.setData('text/plain',k)}
              onDragOver={e=>{e.preventDefault();setOver(i)}} onDragEnd={()=>setOver(-1)}
              onDrop={e=>{e.preventDefault();setOver(-1); const n=parts.indexOf(e.dataTransfer.getData('text/plain'));if(n>=0)move(n,i)}}>
            <GripVertical size={16}/><span className="mp-order">{i+1}</span>
            <div className="mp-grow"><b>{names[k]}</b><small>{isGroup?chains[k].map(x=>names[x]).join(' → '):devices(k).join(', ')||'Нет подключения'}</small></div>
            <IconButton title={'Выше · '+names[k]} disabled={!i} icon={ArrowUp} onClick={()=>move(i,i-1)}/>
            <IconButton title={'Ниже · '+names[k]} disabled={i===parts.length-1} icon={ArrowDown} onClick={()=>move(i,i+1)}/>
            <IconButton title={'Убрать · '+names[k]} icon={X} onClick={()=>change(parts.filter(x=>x!==k))}/>
          </div>)}
        </div>
        {isGroup&&(eligible||edit.failover)&&<div className="mp-reserve">
          <Switch label="Резервный транспорт VPN" checked={edit.failover}
            disabled={!edit.failover&&!!chosen&&chosen!==id}
            onChange={e=>set({...edit,failover:e.currentTarget.checked})}/>
          {chosen&&chosen!==id?<small>Уже настроен в группе «{names[chosen]}».</small>:
            <small>При сбое первой цепочки сервер переводит {names[vpn]||'VPN'} на вторую для всех устройств. Возврат вручную.</small>}
          {!edit.failover&&id&&chosen===id&&eligible&&<small>Из группы будет убран неиспользуемый путь. Обе цепочки сохранятся в списке.</small>}
          {edit.failover&&<Switch label="Уведомления на сервере" checked={edit.notify} onChange={e=>set({...edit,notify:e.currentTarget.checked})}/>}
          {edit.failover&&(health?.autoReconnect?
            <small>Проверка каждые {health.interval} с · сбоев подряд для перехода — {health.threshold}. Порог задаётся в настройках VPN.</small>:
            <small className="vpnError">Включите автовосстановление для {names[vpn]} в «Настройках» перед применением.</small>)}
        </div>}
        <b>{isGroup?'Добавить цепочку':'Добавить интерфейс'}</b>
        <div className="mp-chips">{options.map(k=>{
          const e=exits[base(k)]
          const physical=!isGroup && e.type==='physical'
          const replace=physical && !!parts.length && exits[base(parts[0])].type==='physical'
          const disabled=!!nextStep(k)
          if(disabled)return null
          const Icon=isGroup?Layers:icon(k)
          return <Button key={k} size="xs" variant="default" disabled={disabled} leftSection={<Icon size={14}/>}
            onClick={()=>change(physical?[k,...parts.slice(replace?1:0)]:[...parts,k])}>{names[k]}</Button>
        })}</div>
        {!isGroup&&options.some(k=>!parts.includes(k)&&nextStep(k))&&<details><summary>Недоступные интерфейсы</summary>
          {options.filter(k=>!parts.includes(k)&&nextStep(k)).map(k=><small key={k}>{names[k]} · {nextStep(k)}</small>)}
        </details>}
        {!isGroup&&<small>Выбор сети заменяет первый блок. Для VPN сервер проверяет фактическую сеть подключения. При несовпадении он пропускает цепочку.</small>}
        {!isGroup&&parts.some(k=>base(k)===d.peerRoute?.id)&&<small>После подтверждения помощник обновит маршрут к шлюзу VPN. Адрес закреплён в системной конфигурации.</small>}
      </>}
      {id&&kind==='group'&&<div className="line wrap">{groups[id].map(k=><a key={k} className="link" href={'#chains/'+k}>{names[k]} ↗</a>)}</div>}
      {id&&kind==='chain'&&<div className="line wrap">{Object.keys(groups).filter(k=>groups[k].includes(id)).map(k=><a key={k} className="link" href={'#groups/'+k}>{names[k]} ↗</a>)}</div>}
      {id&&isGroup&&refs.length>0&&<a className="link" href={'#rules/'+id}>Связанные правила · {refs.length}</a>}
      {error&&<Alert color="red">{error}</Alert>}
      {refs.length>0&&<div className="mp-ref"><b>{isFace?'Цепочки':isGroup?'Правила':'Группы'} · {refs.length}</b><small>{refs.join(' · ')}</small></div>}
      {id&&isGroup&&protectedGroup(id)&&<small>{defaultGroups.includes(id)?'Эта группа входит в общую очередь.':'Эта группа нужна для исходных настроек сервера или устройства.'}</small>}
      {edit.remove?<Alert color="red">Удалить «{names[id]}» из черновика?
         <div className="mp-foot"><Button variant="default" onClick={()=>set({...edit,remove:false})}>Отмена</Button><Button color="red" onClick={()=>commit(true)}>Удалить</Button></div></Alert>:
      <div className="mp-foot">
        {id&&!isFace&&<Tooltip label={blocked?'Сначала уберите все ссылки':'Удалить'}><span><ActionIcon aria-label="Удалить" size="lg" variant="light" color="red" disabled={blocked} onClick={()=>set({...edit,remove:true})}><Trash2 size={16}/></ActionIcon></span></Tooltip>}
        <span className="mp-grow"/><Button variant="default" onClick={()=>set(null)}>Отмена</Button>
        <Button disabled={!name.trim()||!!error||(!isFace&&!parts.length)} onClick={()=>commit()}>В черновик</Button>
      </div>}
    </div>
  }
  return <>
    {section(groupsPage)}
    {!groupsPage&&<a className="link" href="#connections">Добавить VPN в разделе «Выходы» ↗</a>}
    {!groupsPage&&<details className="box interfaceSettings">
      <summary>Настроить названия интерфейсов</summary>
      <div className="mp-interfaces">{interfaces.map(id=>{
        const Icon=icon(id),dev=devices(id)
        return <button key={id} className="mp-interface" aria-label={'Интерфейс · '+names[id]} onClick={()=>open('interface',id)}>
          <Icon size={19}/><span><strong>{names[id]}</strong><small>{unhealthy(d,id)?'Сбой проверки':dev.join(', ')||'Недоступен'}</small></span><i className={dev.length&&!unhealthy(d,id)?'on':''}/>
        </button>
      })}</div>
      {d.peerRoute&&<div className="mp-peer"><Route size={15}/>{names[d.peerRoute.id]} · {d.peerRoute.error || 'UDP к '+exits[d.peerRoute.id].peer+' через '+d.peerRoute.device}</div>}
    </details>}
    <Drawer position="right" size={480} padding="lg" title={edit&&label(edit.kind)} opened={!!edit} onClose={()=>set(null)}>{edit&&editor()}</Drawer>
  </>
}
