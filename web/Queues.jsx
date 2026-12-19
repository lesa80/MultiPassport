import React,{useState} from 'react'
import {ActionIcon,Alert,Button,SegmentedControl,Select,Switch,TextInput} from '@mantine/core'
import {Layers,Monitor,GripVertical,ChevronUp,ChevronDown,X,Plus,Route,Network,Shield,MonitorSmartphone} from 'lucide-react'
import {customOrder,inheritedOrder,permitted,move} from './interfaceAccess.mjs'
import {routeText} from './connections.mjs'
import './queues.css'

function Sequence({cfg,order,change,client,off=[],toggle}){
  const names=cfg.routing.names
  return <div className="qSequence">{order.map((id,i)=>{
    const label=names[id]||id
    const Icon=id==='default'?Network:Shield
    const shift=from=>change(move(order,from,i))
    return <div className="qSlot" key={id}>
      <span className="qNumber">{off.includes(id)?'–':order.slice(0,i+1).filter(x=>!off.includes(x)).length}</span>
      <div className="qTile" draggable={!!change}
        onDragStart={e=>e.dataTransfer.setData('application/x-mp-order',id)}
        onDragOver={e=>{if(change)e.preventDefault()}}
        onDrop={e=>{e.preventDefault();if(change)shift(order.indexOf(e.dataTransfer.getData('application/x-mp-order')))}} >
        {change&&<GripVertical size={17} className="qGrip"/>}
        <span className="qIcon"><Icon size={19}/></span>
        <div className="qName"><b>{label}</b><small>{off.includes(id)?'Выключен':routeText(cfg,id)}</small></div>
        <div className="qButtons">{change&&<>
          <ActionIcon variant="subtle" aria-label={'Выше · '+label} disabled={!i} onClick={()=>change(move(order,i,i-1))}><ChevronUp size={17}/></ActionIcon>
          <ActionIcon variant="subtle" aria-label={'Ниже · '+label} disabled={i===order.length-1} onClick={()=>change(move(order,i,i+1))}><ChevronDown size={17}/></ActionIcon>
          {!client&&<ActionIcon variant="subtle" color="gray" aria-label={'Убрать · '+label} onClick={()=>change(order.filter(x=>x!==id))}><X size={16}/></ActionIcon>}
        </>}
        {client&&<Switch aria-label={label} disabled={!change} checked={!off.includes(id)} onChange={()=>toggle(id)}/>}</div>
      </div>
    </div>
  })}</div>
}

function ClientView({order,cfg,allowed}){
  const [ids,set]=useState(order),[off,disable]=useState([])
  return <div className="qPreview">
    <b>Предпросмотр клиента</b><small>Изменения здесь не отправляются на устройство.</small>
    {!allowed?<p>Управление очередью в клиенте выключено.</p>:<>
      <Sequence client cfg={cfg} order={ids} change={set} off={off}
        toggle={id=>disable(off.includes(id)?off.filter(x=>x!==id):[...off,id])}/>
      <small>{ids.length===off.length?'Вне правил выход закрыт.':'Порядок · '+ids.filter(i=>!off.includes(i)).map(i=>cfg.routing.names[i]).join(' → ')} Явные правила продолжают работать.</small>
    </>}
  </div>
}

function Preview({d,api,initial}){
  const [id,choose]=useState(initial?.id||d.clients?.[0]?.id),[address,input]=useState('example.org')
  const [app,program]=useState(''),[failed,toggle]=useState([]),[result,set]=useState(null)
  const [busy,B]=useState(false),[error,E]=useState('')
  const names=d.config.routing.names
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
      <strong>{result.source} · {pick?(names[pick]||({'@auto':'Авто','@wifi':'Wi-Fi','@ethernet':'Ethernet'})[pick]||pick):'Нет выхода'}</strong>
      {!pick?.startsWith('@')&&match.length>0&&<div className="line wrap"><small>Смоделировать отказ</small>{match.map(k=>
        <Button key={k} size="xs" color={failed.includes(k)?'orange':'gray'} variant={failed.includes(k)?'filled':'light'} aria-pressed={failed.includes(k)}
         onClick={()=>toggle(failed.includes(k)?failed.filter(x=>x!==k):[...failed,k])}>{names[k]}</Button>)}</div>}
    </div>}
  </form>
}

export default function Queues({device,d,cfg,dirty,patch,api,refresh}){
  const devices=d.clients||[], dev=devices.find(c=>encodeURIComponent(c.id)===device)
  const [draft,set]=useState(null),[busy,B]=useState(false),[error,E]=useState(''),[note,N]=useState('')
  const [client,showClient]=useState(false),[preview,show]=useState(false)
  const selected=dev?customOrder(dev):inheritedOrder(cfg)
  const orig={ids:selected,allow:!!dev?.localGroups,serial:dev?.serial,revision:d.revision}
  const value=draft||orig, shared=inheritedOrder(cfg,dev),order=value.ids??shared
  const name=id=>cfg.routing.names[id]||id
  const stale=!!draft&&(draft.serial!==dev?.serial||draft.revision!==d.revision)
  const changed=JSON.stringify(value)!==JSON.stringify(orig)
  const change=next=>{set({...value,...next});showClient(false);N('');E('')}
  const available=Object.keys(cfg.groups).filter(id=>!order.includes(id)&&permitted(dev,id))
  const editable=!dev||value.ids!==null
  async function save(){
    if(!changed||stale||busy)return
    if(!dev){
      patch({routing:{...cfg.routing,defaultGroups:order}},true)
      set(null)
      return
    }
    B(true);E('')
    try{
      await api('clients',{action:'queue',id:dev.id,serial:value.serial,deviceQueue:value.ids,useShared:value.ids===null,localGroups:value.allow,accessRevision:value.revision})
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
          {dev&&<SegmentedControl size="sm" value={editable?'own':'shared'} data={[{value:'shared',label:'Общая'},{value:'own',label:'Своя'}]} onChange={k=>change({ids:k==='own'?[...shared]:null})}/>}
          {!!devices.length&&<Button size="xs" variant="default" leftSection={<Route size={15}/>} onClick={()=>show(!preview)}>{preview?'Закрыть проверку':'Проверить путь'}</Button>}
        </div>
        <small>{dev?editable?'Порядок только для этого устройства.':'Изменения общей очереди применяются автоматически.':'Действует для устройств без своей очереди.'} Явные маршруты сохраняются независимо от очереди.</small>
        {dev&&!dev.public&&<Alert color="orange">Запросы вне правил запрещены. <a href={'#clients/'+encodeURIComponent(dev.id)}>Права устройства</a></Alert>}
        {dev?.interfaceAccess&&<small>Учитываются права прежней схемы. Для общей очереди сохранены прежние исключения.</small>}
        <Sequence cfg={cfg} order={order} change={editable&&!busy?ids=>change({ids}):null}/>
        {order.length===0&&<Alert color="orange">{dev?'Очередь закрыта. Запросы без маршрута остановятся.':'Добавьте хотя бы один интерфейс в общую очередь.'}</Alert>}
        {editable&&<div className="line wrap">{available.map(id=><Button disabled={busy} variant="default" size="xs" key={id} leftSection={<Plus size={15}/>} onClick={()=>change({ids:[...order,id]})}>Добавить {name(id)}</Button>)}</div>}
        {dev?<div className="qLine qFoot">
          <Switch checked={value.allow} disabled={busy} label="Разрешить менять очередь в клиенте" onChange={e=>change({allow:e.currentTarget.checked})}/>
          <Button variant="subtle" size="xs" leftSection={<MonitorSmartphone size={16}/>} onClick={()=>showClient(!client)}>{client?'Скрыть клиент':'Вид в клиенте'}</Button>
        </div>:<div className="qFoot"><small>Наследуют общую очередь</small>{devices.filter(c=>!customOrder(c)).map(c=>c.label).join(', ')||'Пока нет устройств'}</div>}
        {dev?.localGroups&&<small>Клиент может менять порядок в пределах этой очереди. Последний выбор виден после запроса по очереди.</small>}
        {dev?.clientQueue!=null&&<div>Последний выбор в клиенте · {dev.clientQueue.map(name).join(' → ')||'Все выключены'}</div>}
        {dirty&&dev&&<Alert>Сначала сохраните или отмените черновик сервера.</Alert>}
        {stale&&<Alert color="orange">Настройки изменились. Отмените правки и повторите.</Alert>}
        {error&&<Alert color="red">{error}</Alert>}
        {note&&<small role="status">{note}</small>}
        {changed&&<div className="line end">
          <Button variant="default" disabled={busy} onClick={()=>{set(null);E('');showClient(false)}}>Отменить</Button>
          {!dev&&<Button variant="subtle" disabled={!order.length} onClick={()=>{patch({routing:{...cfg.routing,defaultGroups:order}});set(null)}}>В черновик</Button>}
          <Button loading={busy} disabled={stale||(dev?dirty:!order.length)} onClick={save}>{dev?'Сохранить очередь':'Проверить изменения'}</Button>
        </div>}
        {client&&<ClientView key={JSON.stringify(value)} order={order} cfg={cfg} allowed={value.allow}/>}
      </div>
    </div>
    {preview&&<Preview {...{api,d}} initial={dev}/>}
  </div>
}
