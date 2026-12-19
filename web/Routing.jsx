import {ObservedPath} from './ObservedPath.jsx'
import {SetupDrawer} from './SetupDrawer.jsx'
import React,{useState} from 'react'
import {Alert,Button,Select,Switch,TextInput} from '@mantine/core'
import {ReviewActions} from './ReviewActions.jsx'
import {usageText} from './navigation.mjs'
import {ChevronRight} from 'lucide-react'
import {managedPeer,base,connectionEdit,pathsOf,referenced,routeText} from './connections.mjs'

function parentName(cfg,id) {
  if(cfg.exits[id]?.type==='physical')return 'Физическая сеть · '+(cfg.routing.names[id]||'Авто')
  return cfg.routing.names[id]||id
}

function ConnectionForm({cfg,id,d,patch,close}){
  const {names,failover}=cfg.routing
  const paths=pathsOf(cfg,id)
  const original=paths[0]
  const vpn=base(original.at(-1))
  const exit=cfg.exits[vpn]
  const physical=exit.type==='physical'
  const fixed=exit.gatewayClient||exit.httpProxy
  const unit=d.exits?.find(s=>s.id===vpn)?.observed?.unit
  const bind=!exit.autoLink&&!exit.service&&!exit.nmConnection&&unit&&!physical&&!fixed
  const flexible=!fixed&&!exit.peer&&!exit.trayExecutable&&(exit.autoLink?.startsWith('unit:')||bind)
  const canChoose=physical||!!exit.transport||flexible
  const pair=failover===id
  const editable=paths.length===1 || pair && paths.length===2
  const [name,setName]=useState(names[id])
  const [reserve,setReserve]=useState(pair?paths[1][1]:'')
  const [notify,setNotify]=useState(!!cfg.routing.notify)
  const [error,warn]=useState('')
  const [steps,setSteps]=useState(original)
  const [remove,ask]=useState(false)
  const parents=Object.keys(cfg.exits).filter(k=>cfg.exits[k].type==='physical')
    .flatMap(k=>[k,'wifi:'+k,'lan:'+k])
    .filter(k=>!physical||base(k)===vpn)
    .map(k=>({value:k,label:physical?names[k]:parentName(cfg,k),steps:[k]}))
  if(flexible&&original.length===1)parents.unshift({value:'@system',label:'Текущий путь Linux',steps:[]})
  if(!physical&&!fixed)for(const k of Object.keys(cfg.groups)){
    const [path]=pathsOf(cfg,k)
    if(path.join('/')===original.slice(0,-1).join('/') && !parents.some(x=>x.steps.join('/')===path.join('/')))
      parents.push({value:k,label:names[k],steps:path})
  }
  const prefix=physical?steps:steps.slice(0,-1)
  const parent=parents.find(p=>p.steps.join('/')===prefix.join('/'))
  const canReserve=steps.length===2 && !steps[0].includes(':') && managedPeer(cfg,d,vpn) && (!failover||pair)
  const reserves=Object.keys(cfg.exits).filter(k=>k!==vpn&&cfg.exits[k].type==='vpn'&&(cfg.exits[k].address||cfg.exits[k].autoLink)&&!cfg.exits[k].httpProxy&&cfg.exits[k].transport===steps[0])
  const count=cfg.rules.filter(r=>r.via===id||r.fallbackGroups?.includes(id)).length
  function save(review=false){
    try{patch(connectionEdit(cfg,id,remove?null:{name,steps:editable?steps:null,reserve,notify,bind:bind&&steps.length>1?unit:null},d),review,close)}
    catch(e){warn(e.message)}
  }
  return <div className="stack">
    <small>Это название и путь увидят пользователи в правилах и в общей очереди.</small>
    <TextInput label="Название подключения"  value={name} maxLength={80} onChange={e=>setName(e.currentTarget.value)}/>
    <div className="routeReason"><small>Сейчас по данным системы</small><ObservedPath d={d} id={vpn}/></div>
    {editable && !fixed && <>
      {!canChoose&&<small>Linux выбирает путь. Для выбора транспорта нужна однозначная привязка к службе VPN.</small>}
      <Select label={physical?'Сеть':'Подключаться через'} disabled={!canChoose} value={parent?.value||(!canChoose?'@system':null)} allowDeselect={false} data={canChoose?parents.map(({value,label,disabled})=>({value,label,disabled})):[{value:'@system',label:'Автоматически · выбирает Linux'}]}
        placeholder={prefix.map(k=>names[k]).join(' → ')}
        onChange={v=>{const path=parents.find(p=>p.value===v).steps;setSteps(physical?path:[...path,vpn]);setReserve('')}}/>
      {!physical&&canChoose&&<small>{steps.length===1?'Путь выбирает Linux. MultiPassport показывает текущий маршрут, не ограничивая его.':'MultiPassport проверяет выбранный транспорт. Если путь не подтверждён, выход будет недоступен. Для изменения маршрута до шлюза используйте «Системные маршруты».'}</small>}
      {steps.length>1&&d.exits?.find(s=>s.id===vpn)?.observed?.source==='desktop'&&<small>Для проверки соединения приложения нужен системный маршрут к его TCP-шлюзу с точным портом.</small>}
      {bind&&steps.length>1&&<small>После сохранения туннель будет определяться по службе {unit} вместо имени интерфейса.</small>}
      {flexible&&<small>Для прямого подключения выберите физическую сеть. Другой VPN доступен только как резерв для поддерживаемых шлюзов.</small>}
      {canReserve && (!!reserves.length||reserve) && <>
        <Select label="Резервный транспорт" value={reserve||null} placeholder="Без резерва" clearable
          data={reserves.map(value=>({value,label:names[value]}))} onChange={v=>setReserve(v||'')}/>
        {reserve && <>
          <small>При сбое основной сети VPN переключится на резерв для всех устройств. Возврат вручную.</small>
          {!cfg.health?.[vpn]?.autoReconnect&&<Alert color="orange">Включите автовосстановление VPN перед применением.</Alert>}
          <Switch label="Уведомления о переключении" checked={notify} onChange={e=>setNotify(e.currentTarget.checked)}/>
        </>}
      </>}
    </>}
    {editable?<div className="routeReason"><small>Настроенный путь</small><b>{!physical&&steps.length===1?'Автоматически → ':''}{steps.map(k=>names[k]).join(' → ')}</b>
      {reserve&&<small>Резерв · {[steps[0],reserve,vpn].map(k=>names[k]).join(' → ')}</small>}</div>:<>
      <b>Сохранённый порядок</b>
      <small>{routeText(cfg,id)}</small>
      <small>Перенесён из прежней версии. Для нового порядка выберите нужные подключения в правилах.</small>
    </>}
    {fixed&&<small>Транспорт закреплён службой VPN.</small>}
    {count>0&&<a href={'#rules/'+id} className="link">Связанные условия · {count}</a>}
    {remove&&<Alert color="orange">Убрать подключение из списка? Интерфейс останется на сервере.</Alert>}
    {error&&<Alert color="red">{error}</Alert>}
    <div className="line wrap">
      {!remove&&!referenced(cfg,id,d)&&<Button color="red" variant="subtle" onClick={()=>ask(true)}>Убрать</Button>}
      <span className="spacer"/><Button variant="default" onClick={remove?()=>ask(false):close}>Отмена</Button>
      {remove&&<Button color="red" onClick={()=>save()}>Убрать из черновика</Button>}
    </div>
    {!remove&&<ReviewActions onChoose={save} disabled={!name.trim()}/>}
  </div>
}

export default function Routing({cfg,d,patch}){
  const key=location.hash.split('/')[1]
  const {names,chains={}}=cfg.routing
  const [selected,select]=useState(Object.hasOwn(cfg.groups,key)?key:null)
  const close=()=>{select(null);if(key)location.hash='connections'}
  const unused=Object.keys(chains).filter(k=>!Object.values(cfg.groups).some(ids=>ids.includes(k)))
  function add(path){
    const id='connection-'+crypto.randomUUID()
    let title=names[path]
    for(let i=2;Object.keys(cfg.groups).some(k=>names[k].toLowerCase()===title.toLowerCase());i++)title=names[path].slice(0,70)+' · '+i
    patch({groups:{...cfg.groups,[id]:[path]},routing:{...cfg.routing,names:{...names,[id]:title}}})
  }
  return <section className="box connectionsEditor">
    {!Object.keys(cfg.groups).length&&<p className="pad">Добавьте подключение, чтобы направлять через него запросы из правил.</p>}
    <div className="connectionLine listHead"><span>Интерфейс</span><span>Фактический маршрут</span><span>Где используется</span></div>
    {Object.keys(cfg.groups).map(id=><button key={id} className="connectionLine" onClick={()=>select(id)}>
      <span className="mpTitle"><b>{names[id]}</b>{pathsOf(cfg,id).map((steps,i)=>{
        const end=cfg.exits[base(steps.at(-1))]
        const parent=steps.at(-2)
        return <small key={i}>{i>0?(id===cfg.routing.failover?'Резерв · ':'Затем · '):'Задано · '}{end.type==='physical'?names[steps[0]]||'Авто':parent?parentName(cfg,parent):'Автоматически'}</small>})}</span>
      <span className="configuredPath">{[...new Set(pathsOf(cfg,id).map(steps=>base(steps.at(-1))))].map(k=><ObservedPath key={k} d={d} id={k}/>)}</span>
      <span>{usageText(cfg,id,d.clients)}</span><ChevronRight size={16}/>
    </button>)}
    {!!unused.length&&<details className="pad"><summary>Неиспользуемые маршруты · {unused.length}</summary>
      {unused.map(p=><div key={p} className="line wrap">{chains[p].map(k=>names[k]).join(' → ')}
        <Button size="compact-xs" variant="subtle" onClick={()=>add(p)}>Добавить в подключения</Button></div>)}
    </details>}
    <SetupDrawer reviewable opened={!!selected} onClose={close} title="Подключение">
      {selected&&cfg.groups[selected]&&<ConnectionForm key={selected} {...{cfg,d,patch,close}} id={selected}/>}
    </SetupDrawer>
  </section>
}
