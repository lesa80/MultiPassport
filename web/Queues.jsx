import React,{useState} from 'react'
import {ActionIcon,Alert,Button,Menu,SegmentedControl,Select,Switch,TextInput} from '@mantine/core'
import {Layers,Monitor,GripVertical,Ellipsis,LockKeyhole,Route,Network,Shield,MonitorSmartphone} from 'lucide-react'
import {clientLocks,customOrder,inheritedOrder,permitted,placeInterface} from './interfaceAccess.mjs'
import {devicePath} from './ruleGroups.mjs'
import {routeText} from './connections.mjs'
import './queues.css'

function Board({cfg,order,off,ids,change,locked=[]}){
  const [over,highlight]=useState('')
  const [menu,setMenu]=useState(null)
  const scope=React.useId()
  const allowed=id=>!!change&&ids.includes(id)&&!locked.includes(id)
  const place=(id,section,pos)=>{
    if(!allowed(id))return
    setMenu(null)
    const next=placeInterface(order,off,id,section,pos)
    change(next)
  }
  const drop=(section,pos,key)=>({
    onDragOver:e=>{
      if(change&&e.dataTransfer.types.includes('application/x-mp-order')){
        e.preventDefault();e.stopPropagation();highlight(key)
      }
    },
    onDragLeave:e=>{if(!e.currentTarget.contains(e.relatedTarget))highlight('')},
    onDrop:e=>{
      e.preventDefault();e.stopPropagation();highlight('')
      const data=e.dataTransfer.getData('application/x-mp-order')
      if(data.startsWith(scope+'/'))place(data.slice(scope.length+1),section,pos)
    },
  })
  const sections=[
    ['queue','Очередь','Для запросов без заданного пути. Порядок важен.',order],
    ['rules','Только для правил','Работают, когда путь указан в правиле.',ids.filter(id=>!order.includes(id)&&!Object.hasOwn(off,id))],
    ['off','Отключённые','Не участвуют в очереди. Явные правила остаются в силе.',ids.filter(id=>Object.hasOwn(off,id))],
  ]
  return <div className="qBoard">{sections.map(([section,title,hint,rows])=>{
    const queued=section==='queue', disabled=section==='off'
    return <section key={section} aria-label={title} data-section={section}
      className={'qSection'+(over===section?' qOver':'')} {...drop(section,undefined,section)}>
      <b>{title} <span>{rows.length}</span></b>
      <small>{hint}</small>
      <div className={queued?'qSequence':'qList'}>
        {!rows.length&&<div className="qEmpty">{change?'Перетащите интерфейс сюда':'Нет интерфейсов'}</div>}
        {rows.map((id,i)=>{
          const label=cfg.routing.names[id]||id
          const Icon=id==='default'?Network:Shield
          const movable=allowed(id)
          return <div key={id} className={queued?'qSlot':'qOther'}>
            {queued&&<span className="qNumber">{i+1}</span>}
            <div className={'qTile'+(over===id?' qOver':'')} draggable={movable}
              onContextMenu={movable?e=>{e.preventDefault();setMenu(id)}:undefined}
              onDragStart={e=>{setMenu(null);e.dataTransfer.effectAllowed='move';e.dataTransfer.setData('application/x-mp-order',scope+'/'+id)}}
              onDragEnd={()=>highlight('')} {...drop(section,queued?i:undefined,id)}>
              {movable&&<GripVertical size={17} className="qGrip"/>}
              <span className="qIcon"><Icon size={19}/></span>
              <div className="qName"><b>{label}</b><small>{locked.includes(id)?'Задано администратором':disabled?(off[id]?'Вернётся в очередь':'Вернётся в «Только для правил»'):routeText(cfg,id)}</small></div>
              {movable?<Menu position="bottom-end" opened={menu===id}
                onChange={open=>setMenu(current=>open?id:current===id?null:current)} returnFocus>
                <Menu.Target>
                  <ActionIcon size="lg" variant="subtle" aria-label={'Действия · '+label}><Ellipsis size={21}/></ActionIcon>
                </Menu.Target>
                <Menu.Dropdown>
                  {queued&&i>0&&<Menu.Item onClick={()=>place(id,'queue',i-1)}>Выше</Menu.Item>}
                  {queued&&i+1<rows.length&&<Menu.Item onClick={()=>place(id,'queue',i+1)}>Ниже</Menu.Item>}
                  {disabled&&<Menu.Item onClick={()=>place(id,'restore')}>Восстановить на прежнем месте</Menu.Item>}
                  {!queued&&<Menu.Item onClick={()=>place(id,'queue')}>В конец очереди</Menu.Item>}
                  {section!=='rules'&&<Menu.Item onClick={()=>place(id,'rules')}>Перенести в «Только для правил»</Menu.Item>}
                  {!disabled&&<Menu.Item onClick={()=>place(id,'off')}>Временно отключить</Menu.Item>}
                </Menu.Dropdown>
              </Menu>:locked.includes(id)&&<LockKeyhole size={17} className="qGrip" aria-hidden="true"/>}
            </div>
          </div>
        })}
      </div>
    </section>
  })}</div>
}

function ClientView({order,cfg,allowed,ids,off,locked}){
  const [draft,set]=useState({ids:order,off})
  // A client reset clears the local order, keeping temporary exclusions.
  const reset=()=>{
    let initial={ids:order,off}
    for(const id of Object.keys(draft.off)){
      if(!locked.includes(id))initial=placeInterface(initial.ids,initial.off,id,'off')
    }
    set(initial)
  }
  return <div className="qPreview">
    <b>Предпросмотр клиента</b><small>Изменения здесь не отправляются на устройство.</small>
    {!allowed?<p>Управление очередью в клиенте выключено.</p>:<>
      <Button variant="subtle" size="compact-xs" onClick={reset}>Сбросить порядок</Button>
      <Board cfg={cfg} ids={ids} order={draft.ids} off={draft.off} change={set} locked={locked}/>
      <small>{!draft.ids.length?'Вне правил выход закрыт.':'Порядок · '+draft.ids.map(i=>cfg.routing.names[i]).join(' → ')} Явные правила продолжают работать.</small>
    </>}
  </div>
}


function Preview({d,api,initial}){
  const [id,choose]=useState(initial?.id||d.clients?.[0]?.id),[address,input]=useState('example.org')
  const [app,program]=useState(''),[failed,toggle]=useState([]),[result,set]=useState(null)
  const [busy,B]=useState(false),[error,E]=useState('')
  const names=d.config.routing.names
  const routeName=k=>k.startsWith('@')?devicePath(k.slice(1)):names[k]||k
  const match=result?.order||[],pick=match.find(i=>!failed.includes(i))
  async function check(e){
    e.preventDefault()
    B(true);E('');set(null);toggle([])
    try{set(await api('queue-preview',{id,address,app:app.trim()}))}
    catch(err){E(err.message)}finally{B(false)}
  }
  return <form className="qPreview" onSubmit={check}>
    <b>Проверка пути</b>
    <small>Сохранённые настройки · TCP без обращения к сайту. По умолчанию порт 443. Приложение проверяется по имени, без цифровой подписи.</small>
    <div className="qForm">
      <Select label="Устройство" data={(d.clients||[]).map(c=>({value:c.id,label:c.label}))} value={id} disabled={busy} allowDeselect={false} onChange={v=>{set(null);choose(v)}}/>
      <TextInput required label="Домен или IP" value={address} disabled={busy} onChange={e=>{input(e.target.value);set(null)}}/>
      <TextInput label="Приложение" placeholder="Не указано" value={app} disabled={busy} onChange={e=>{program(e.target.value);set(null)}}/>
      <Button type="submit" disabled={!id} loading={busy}>Проверить</Button>
    </div>
    {error&&<Alert color="orange">{error}</Alert>}
    {result&&<div aria-live="polite">
      <strong>{result.source} · {pick?routeName(pick):'Нет выхода'}</strong>
      {match.length>0&&(!match[0].startsWith('@')||match.length>1)&&<div className="line wrap"><small>Смоделировать отказ</small>{match.map(k=>
        <Button key={k} size="xs" color={failed.includes(k)?'orange':'gray'} variant={failed.includes(k)?'filled':'light'} aria-pressed={failed.includes(k)}
         onClick={()=>toggle(failed.includes(k)?failed.filter(x=>x!==k):[...failed,k])}>{routeName(k)}</Button>)}</div>}
    </div>}
  </form>
}

export default function Queues({device,d,cfg,dirty,patch,api,refresh}){
  const devices=d.clients||[], dev=devices.find(c=>encodeURIComponent(c.id)===device)
  const [draft,set]=useState(null),[busy,B]=useState(false),[error,E]=useState(''),[note,N]=useState('')
  const [client,showClient]=useState(false),[preview,show]=useState(false)
  const selected=dev?customOrder(dev):inheritedOrder(cfg)
  const orig={ids:selected,off:(dev&&selected!==null?dev:cfg.routing).queueOff||{},allow:!!dev?.localGroups,sections:!!dev?.localSections,serial:dev?.serial,revision:d.revision}
  const value=draft||orig, shared=inheritedOrder(cfg,dev),order=value.ids??shared
  const name=id=>cfg.routing.names[id]||id
  const stale=!!draft&&(draft.serial!==dev?.serial||draft.revision!==d.revision)
  const changed=JSON.stringify(value)!==JSON.stringify(orig)
  const change=next=>{set({...value,...next});showClient(false);N('');E('')}
  const ids=Object.keys(cfg.groups).filter(id=>!dev?.interfaceAccess||dev.interfaceAccess.queue?.includes(id)||dev.interfaceAccess.rulesOnly?.includes(id))
  const locked=ids.filter(id=>!permitted(dev,id))
  const routing={...cfg.routing,defaultGroups:order,queueOff:Object.keys(value.off).length?value.off:undefined}
  const editable=!dev||value.ids!==null
  async function save(){
    if(!changed||stale||busy)return
    if(!dev){
      patch({routing},true)
      set(null)
      return
    }
    B(true);E('')
    try{
      await api('clients',{action:'queue',id:dev.id,serial:value.serial,deviceQueue:value.ids,queueOff:value.ids===null?{}:value.off,useShared:value.ids===null,localGroups:value.allow,localSections:value.allow&&value.sections,accessRevision:value.revision})
      await refresh(true);set(null);N('Очередь сохранена. Изменения действуют для новых запросов.')
    }catch(err){E(err.message)}finally{B(false)}
  }
  if(device&&!dev)return <Alert>Устройство не найдено. <a href="#queues">К общей очереди</a></Alert>
  const item=(row,i)=><a key={row?.id||'shared'} href={row?'#queues/'+encodeURIComponent(row.id):'#queues'}
    aria-current={dev===row?'page':undefined} onClick={e=>{if(busy||changed&&!window.confirm('Отменить несохранённые изменения очереди?'))e.preventDefault()}}>
    {row?<Monitor size={18}/>:<Layers size={18}/>}<span>{row?.label||'Общая'}<small>{row?(customOrder(row)?'Своя очередь':'Общая очередь'):'Для новых устройств'}</small></span></a>
  return <div className="qWorkspace">
    <div className="qLayout">
      <div className="qScopes">{item()}<small>Устройства</small>{devices.map(item)}{!devices.length&&<a href="#clients">Добавить устройство</a>}</div>
      <div className="qMain">
        <div className="qLine"><b>{dev?.label||'Общая очередь'}</b>
          {dev&&<SegmentedControl size="sm" value={editable?'own':'shared'} data={[{value:'shared',label:'Общая'},{value:'own',label:'Своя'}]} onChange={k=>change({ids:k==='own'?[...shared]:null,off:k==='own'?Object.fromEntries(Object.entries(cfg.routing.queueOff||{}).filter(([id])=>permitted(dev,id))):cfg.routing.queueOff||{}})}/>}
          {!!devices.length&&<Button size="xs" variant="default" leftSection={<Route size={15}/>} onClick={()=>show(!preview)}>{preview?'Закрыть проверку':'Проверить путь'}</Button>}
        </div>
        <small>{dev?editable?'Порядок только для этого устройства.':'Изменения общей очереди применяются автоматически.':'Действует для устройств без своей очереди.'} Явные маршруты сохраняются независимо от очереди.</small>
        {dev&&!dev.public&&<Alert color="orange">Запросы вне правил запрещены. <a href={'#clients/'+encodeURIComponent(dev.id)}>Права устройства</a></Alert>}
        {dev?.interfaceAccess&&<small>Учитываются права прежней схемы. Для общей очереди сохранены прежние исключения.</small>}
        <Board key={dev?.id||"shared"} cfg={cfg} order={order} ids={ids} locked={locked} off={value.off} change={editable&&!busy?change:null}/>
        {order.length===0&&<Alert color="orange">{dev?'Очередь закрыта. Запросы без маршрута остановятся.':'Добавьте хотя бы один интерфейс в общую очередь.'}</Alert>}
        {dev?<div className="qLine qFoot">
          <Switch checked={value.allow} disabled={busy} label="Разрешить менять очередь в клиенте" onChange={e=>change({allow:e.currentTarget.checked,sections:e.currentTarget.checked&&value.sections})}/>
          {value.allow&&<Switch checked={value.sections} disabled={busy} label="Разрешить перенос из «Только для правил»"
            description="Устройство сможет отправлять обычные запросы через эти интерфейсы. Отключённые на сервере останутся заблокированными."
            onChange={e=>change({sections:e.currentTarget.checked})}/>}
          <Button variant="subtle" size="xs" leftSection={<MonitorSmartphone size={16}/>} onClick={()=>showClient(!client)}>{client?'Скрыть клиент':'Вид в клиенте'}</Button>
        </div>:<div className="qFoot"><small>Наследуют общую очередь</small>{devices.filter(c=>!customOrder(c)).map(c=>c.label).join(', ')||'Пока нет устройств'}</div>}
        {dev&&value.allow&&<small>Последний выбор виден после запроса по очереди. Сброс в клиенте возвращает порядок сервера и оставляет отключённые интерфейсы выключенными.</small>}
        {dev?.clientQueue!=null&&<div>Последний выбор в клиенте · {dev.clientQueue.map(name).join(' → ')||'Все выключены'}</div>}
        {dirty&&dev&&<Alert>Сначала сохраните или отмените черновик сервера.</Alert>}
        {stale&&<Alert color="orange">Настройки изменились. Отмените правки и повторите.</Alert>}
        {error&&<Alert color="red">{error}</Alert>}
        {note&&<small role="status">{note}</small>}
        {changed&&<div className="line end">
          <Button variant="default" disabled={busy} onClick={()=>{set(null);E('');showClient(false)}}>Отменить</Button>
          {!dev&&<Button variant="subtle" disabled={!order.length} onClick={()=>{patch({routing});set(null)}}>В черновик</Button>}
          <Button loading={busy} disabled={stale||(dev?dirty:!order.length)} onClick={save}>{dev?'Сохранить очередь':'Проверить изменения'}</Button>
        </div>}
        {client&&<ClientView key={JSON.stringify(value)} order={order} cfg={cfg} allowed={value.allow} ids={ids} off={value.off} locked={clientLocks(dev,ids,order,value.off,value.sections)}/>}
      </div>
    </div>
    {preview&&<Preview {...{api,d}} initial={dev}/>}
  </div>
}
