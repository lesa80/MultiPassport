import ManagedVPN,{managedLabel,LoginRequest} from './ManagedVPN.jsx'
import {exitStatus} from './exitStatus.mjs'
import {SetupDrawer,ProfileReview,WizardSteps} from './SetupDrawer.jsx'
import {ObservedPath} from './ObservedPath.jsx'
import Queues from './Queues.jsx'
import {Help,showHelp} from './help/Guide.jsx'
import FirstRun from './FirstRun.jsx'
import notices from '../build/bin/NOTICES.txt'
import serverIcon from '../tray/multipassport-server.svg'
import SystemRoutes from './SystemRoutes.jsx'
import SSHReturn from './SSHReturn.jsx'
import { version } from './package.json'
import Clients, {roles} from './Clients'
import ServerUpdates from './ServerUpdates.jsx'
import ExitEditor from './ExitEditor.jsx'
import React, { useState, useEffect, useRef } from 'react'
import { createRoot } from 'react-dom/client'
import {
  MantineProvider,
  createTheme,
  Button,
  ActionIcon,
  TextInput,
  Select,
  NumberInput,
  SegmentedControl,

  Drawer,
  Modal,
  Alert,
  Loader,
  Tooltip,
  PasswordInput,
} from '@mantine/core'
import {

  ListOrdered, Waypoints,
  Network,
  Route,
  SlidersHorizontal,
  Monitor,
  Activity,
  Stethoscope,
  Settings,
  Server,
  RefreshCw, FilterX, Plus, Pencil,
  ChevronRight,
  ShieldCheck,
  Globe,
  ArrowRight,
  Play,
  Menu,
  Power,
  Layers,
  History,
} from 'lucide-react'
import '@mantine/core/styles.css'
import './app.css'
import {ReviewActions} from './ReviewActions.jsx'
import { probeMessage, trafficRows, findRule, changeList, reservePath } from './navigation.mjs'
import {states,missingExit} from './diagram.mjs'
import Diagram from './Diagram.jsx'
import Grid, { GridSession } from './Grid.jsx'
import { deviceMedium, eventPath, fromDevice } from './ConnectionPath.jsx'
import { ruleRows, ruleTitle } from './conditions.mjs'
import { androidIdentity, publisher, appKey, matchesIdentity, processName as appOf, signedChoice } from './appRules.mjs'
import Rules, {GroupOrderReview, ruleOrderText} from './Rules.jsx'
import Routing from './Routing.jsx'
import './workspace.css'
import './systemRoutes.css'
import {HealthSettings, HealthReview, healthLabel} from './Health.jsx'
document.querySelector('link[rel="icon"]')?.setAttribute('href', serverIcon)

const theme = createTheme({
  primaryColor: 'blue',
  primaryShade: 7,
  defaultRadius: 'md',
  fontFamily: '-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif',
  components: {
    Button: { defaultProps: { radius: 8 } },
    Select: { defaultProps: { allowDeselect: false, checkIconPosition: 'right' } },
  },
})
function Licenses() {
  const [open,setOpen] = useState(false)
  return <>
    <Button variant="subtle" color="gray" size="compact-xs" onClick={()=>setOpen(true)}>Лицензии</Button>
    <Modal opened={open} onClose={()=>setOpen(false)} title="Лицензии MultiPassport" size="lg">
      <pre style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere',fontSize:13,maxHeight:'65vh',overflowY:'auto'}} tabIndex={0}>{notices}</pre>
    </Modal>
  </>
}

const navSections = {diagram:'Сервер',queues:'Маршрутизация',log:'Мониторинг'}
const nav = [
  ['diagram', 'Схема подключений', Waypoints],
  ['connections', 'Интерфейсы', Network],
  ['clients', 'Устройства', Monitor],
  ['queues', 'Очереди', ListOrdered],
  ['rules', 'Правила', SlidersHorizontal],
  ['system-routes', 'Системные маршруты', Route],
  ['log', 'Соединения', Activity],
  ['tests', 'Диагностика', Stethoscope],
  ['settings', 'Настройки', Settings],
]
function pageFromHash() {
  const id = location.hash.slice(1).split('/')[0]
  if (id === 'overview') return 'connections'
  if (['groups','chains','routes'].includes(id)) return 'connections'
  return nav.some(([key]) => key === id) ? id : 'diagram'
}
const pageIntro={
  connections:'Здесь можно проверить сети сервера, изменить привязку VPN и порядок резервных путей.',
  clients:'Добавьте устройство по QR-коду или выберите его в списке, чтобы настроить доступ и проверить связь.',
  queues:'Если правило не задаёт путь, сервер пробует интерфейсы по очереди устройства или по общей очереди.',
  rules:'Выберите, через какое подключение открывать сайт или приложение.',
  log:'Выберите соединение, чтобы увидеть его путь, сработавшее правило и причину ошибки.',
  tests:'Проверьте, отвечает ли сайт через выбранное подключение сервера.',
  settings:'Управляйте параметрами сервера и проверьте установленную версию.',
}
const NameContext = React.createContext({})
const formatter = names => id => id==='@device' ? 'Напрямую с устройства' : Object.hasOwn(names,id) ? names[id] : id === 'auto' ? 'По правилам' : id || '—'
const useLabel = () => formatter(React.useContext(NameContext))
const icon = (id, e) =>
  e?.type === 'physical' ? Network : e?.gatewayHost ? ShieldCheck : e?.peer ? Globe : Layers
const time = (t) => new Date(t).toLocaleTimeString('ru-RU')
const ms = (n) => (n > 999 ? (n / 1000).toFixed(2) + ' с' : n + ' мс')
const size = (n) => {
  let i = 0
  while (n >= 1024 && i < 4) {
    n /= 1024
    i++
  }
  return (i ? n.toFixed(1) : n) + ' ' + ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'][i]
}
const problem = (e) => !!e.error || e.status >= (e.steps?.length ? 300 : 400)
const fragment = new URLSearchParams(location.hash.slice(1))
const deviceLogin=fragment.has('login') || !!sessionStorage.getItem('mp-session')
const token=()=>deviceLogin ? sessionStorage.getItem('mp-session') : localStorage.getItem('mp-access')
async function login(){
  if(!fragment.has('login'))return
  const ticket=fragment.get('login')
  fragment.delete('login')
  history.replaceState(null,'',location.pathname)
  sessionStorage.removeItem('mp-session')
  const res=await fetch('/api/login',{method:'POST',headers:{Authorization:'Bearer '+ticket}})
  if(res.ok)sessionStorage.setItem('mp-session',await res.text())
}
const ready=login().catch(()=>{})
if (!deviceLogin && fragment.has('key')) {
  localStorage.setItem('mp-access', fragment.get('key'))
  history.replaceState(null, '', location.pathname)
}
function ServerSettings({d, refresh, done}) {
  const [draft, edit] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, fail] = useState('')
  const [review,check] = useState(null)
  const value = draft || d.serverInfo
  const stale=review&&[d.serverInfo.name,d.serverInfo.external,d.pairAddress].join('\n')!==review
  function update(field, text) {
    edit({...value, [field]: text})
    fail('')
  }
  async function save(e) {
    e.preventDefault()
    if(!draft||stale||busy)return
    if(!review){
      check([d.serverInfo.name,d.serverInfo.external,d.pairAddress].join('\n'))
      return
    }
    setBusy(true)
    try {
      await api('config', {apply: true, serverInfo: draft})
      await refresh(true)
      edit(null)
      done?.()
    } catch (e) { fail(e.message) }
    finally { setBusy(false) }
  }
  return <form className="stack" onSubmit={save}>
      <WizardSteps step={review?2:1}/>
      {review?<><b>Проверьте адреса для устройств</b>
        <dl className="setupSummary">
          <div><dt>Название сервера</dt><dd>{value.name}</dd></div>
          <div><dt>Локальный адрес</dt><dd>{d.pairAddress}</dd></div>
          <div><dt>Внешний адрес</dt><dd>{value.external||'Не задан'}</dd></div>
        </dl>
        <p>Устройства с внешним доступом получат обновлённые параметры. Проброс порта на роутере настраивается отдельно.</p>
        {stale&&<Alert color="orange">Адреса на сервере изменились. Закройте и заново откройте настройки.</Alert>}
      </>:<>
      <p>Клиенты получают имя и адреса автоматически. Если подключаетесь только из локальной сети, оставьте внешний адрес пустым.</p>
      <TextInput label="Название сервера"  required maxLength={48} value={value.name}
        onChange={e => update('name',e.currentTarget.value)} />
      <TextInput label="Локальный адрес" value={d.pairAddress} readOnly />
      <TextInput label="Внешний IPv4 и порт" placeholder="203.0.113.10:9999"
        value={value.external} onChange={e => update('external',e.currentTarget.value)}
        description="Для подключения из интернета настройте переадресацию порта на роутере. Адрес получат устройства с внешним доступом." />
      </>}
      {error && <Alert color="red">{error}</Alert>}
      <div className="setupActions">
        <Button type="button" variant="default" disabled={busy} onClick={()=>{if(review)check(null);else done();fail('')}}>{review?'Назад':'Отмена'}</Button>
        <Button type="submit" loading={busy} disabled={!draft||!value.name.trim()||!!stale}>{review?'Сохранить и применить':'Проверить изменения'}</Button>
      </div>
    </form>
}

async function api(path, payload) {
  await ready
  const res = await fetch('/api/' + path, {
    method: payload ? 'POST' : 'GET',
    headers: {
      Authorization: 'Bearer ' + (token() || ''),
      'Content-Type': 'application/json',
    },
    body: payload ? JSON.stringify(payload) : undefined,
  })
  if (!res.ok) {
    let error = new Error(await res.text())
    error.auth = res.status === 401
    error.forbidden = res.status === 403
    throw error
  }
  return res.json()
}
function Glyph({ i: Icon, tone = 'blue' }) {
  return (
    <span className={'glyph ' + tone}>
      <Icon size={19} />
    </span>
  )
}
function Mini({ title, i: Icon, red, ...props }) {
  return (
    <Tooltip label={title}>
      <ActionIcon aria-label={title} variant="subtle" color={red ? 'red' : 'gray'} size={30} {...props}>
        <Icon size={16} />
      </ActionIcon>
    </Tooltip>
  )
}
function Box({ title, right, children, css = '' }) {
  return (
    <section className={'box ' + css}>
      {title && <div className="boxhead">
        <h2>{title}</h2>
        {right}
      </div>}
      {children}
    </section>
  )
}
function Tag({ good = true, children }) {
  return (
    <span className={'tag ' + (good ? 'green' : 'red')}>
      <i />
      {children}
    </span>
  )
}
function ProbeSteps({ event, details = false }) {
  const label = useLabel()
  if (!event.steps?.length) return null
  return (
    <ol className="probeSteps" aria-label="Этапы проверки HTTPS">
      {event.steps.map((step, i) => {
        const final = i === event.steps.length - 1 && !event.error
        return (
          <li key={i}>
            <span className={!step.status || step.status >= 400 ? 'failed' : final && step.status < 300 ? 'ok' : ''}>
              {step.status || 'Сбой'}
            </span>
            <div>
              {step.url}
              {details && step.exit && (
                <small>{[label(step.exit), step.device, step.remote, step.dns && 'DNS ' + step.dns].filter(Boolean).join(' · ')}</small>
              )}
            </div>
          </li>
        )
      })}
    </ol>
  )
}
function Result({ e }) {
  return !e.end ? (
    <span className="tag blue">
      <i />
      {e.exit ? 'Активно' : 'Подключение'}
    </span>
  ) : (
    <Tag good={!problem(e)}>{e.status ? 'HTTP ' + e.status : e.error ? 'Ошибка' : 'Завершено'}</Tag>
  )
}
function Empty({ children }) {
  return (
    <div className="empty">
      <History size={22} />
      {children}
    </div>
  )
}
function Path({ e }) {
  return (
    <span className="path">
      {(e.path || e.devices || [e.device || '—']).map((p, i) => (
        <React.Fragment key={i}>
          {i > 0 && <ArrowRight size={13} />}
          {p}
        </React.Fragment>
      ))}
    </span>
  )
}
const eventExit = (e, label) => fromDevice(e) ? deviceMedium(e) || 'Устройство' : label(e.exit)
function EventSummary({row}) {
  const label=useLabel()
  const via=fromDevice(row)?'Напрямую с устройства':row.exit?'Через сервер · '+label(row.exit):
    row.end?'Выход не определён':'Выбор подключения'
  return <div className="routeReason">
    <b>{via}</b>
    {row.group&&row.via&&row.via!=='auto'&&row.group!==row.via&&<span>Сработал резерв · {label(row.group)}</span>}
    {row.client==='Диагностика'&&row.end?<span>{probeMessage(row)}</span>:
      row.error&&<span>{/dns|lookup|no such host/i.test(row.error)?'Проверьте доменное имя и DNS сети.':
        'Соединение завершилось с ошибкой. Проверьте доступность выбранной сети.'}</span>}
  </div>
}

function Facts({ items }) {
  return (
    <dl>
      {items.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v || '—'}</dd>
        </div>
      ))}
    </dl>
  )
}
const ipOf = value => value?.replace(/^\[(.*)\]:\d+$/, '$1').replace(/^([^:]+):\d+$/, '$1')
const networkOf=e=>({tcp4:'TCP / IPv4',tcp6:'TCP / IPv6',udp4:'UDP / IPv4',udp6:'UDP / IPv6'})[e.network] || 'TCP / IPv4'
const sourceOf=e=>e.source||'Сервер'
const condition=e=>e.condition||e.rule||'Явный выбор'
const stateOf=e=>!e.end?(e.exit?'Активно':'Подключение'):e.status?'HTTP '+e.status:e.error?'Ошибка':'Завершено'
function Events({ d, pick, tests = false, focus, tools }) {
  const label=useLabel()
  const deviceName=e=>d.clients?.find(x=>x.id===e.source)?.label||sourceOf(e)
  const rows=(tests?d.history.events.filter(e=>e.client==='Диагностика'):d.history.events)
    .filter(e=>!focus||((e.source||'')===focus.device && (focus.appMatch?matchesIdentity(focus.appMatch,e.appIdentity):!focus.app||appOf(e)===focus.app)))
    .map(e=>({...e,elapsed:(e.end||d.updated)-e.start}))
  const aggregate=xs=> <small>Активно · {xs.filter(x=>!x.end).length}　Ошибок · {xs.filter(problem).length}　↓ {size(xs.reduce((n,e)=>n+e.down,0))}　↑ {size(xs.reduce((n,e)=>n+e.up,0))}</small>
  const elapsed=e=>e.elapsed
  const columns=[
    {id:'time',title:'Время',value:e=>e.start,text:e=>time(e.start),width:104,desc:true},

    {id:'host',title:'Назначение',value:e=>e.target,essential:true,width:239,min:135,
      render:e=><><b>{e.target}</b><small>{ipOf(e.remote)}</small></>},
    {id:'app',title:'Приложение',hidden:tests,width:154,value:appOf,render:e=><>{androidIdentity(e.appIdentity) && e.appIdentity.label || appOf(e)}<small>{deviceName(e)}{e.externalIP && " · извне"}</small></>},
    {id:'source',title:'Устройство',hidden:true,value:deviceName},
    {id:'network',title:'Протокол',hidden:true,width:130,value:networkOf},
    {id:'ip',title:'IP',value:e=>ipOf(e.remote)||'—',hidden:true},
    {id:'rule',title:'Условие',value:condition,hidden:true,width:192},
    {id:'via',title:'Подключение',value:e=>label(e.group||e.via),hidden:true},
    {id:'chain',title:'Маршрут',value:e=>label(e.chain),hidden:true},
    ...(!tests ? [{...eventPath(label),width:175,render:e=><span className="eventPath">{eventPath(label).render(e)}<span>{eventExit(e,label)}<small>{e.device}{e.group&&e.group!==e.via?' · Резерв':''}</small></span></span>}] : []),
    {id:'attempts',title:'Попытки',hidden:true,value:e=>e.triedGroups?.map(label).join(' → ')||'—'},
    {id:'exit',title:'Выход',hidden:!tests,width:116,value:e=>eventExit(e,label),render:e=><>{eventExit(e,label)}<small>{e.device}</small>{e.group&&e.group!==e.via&&<small className="usedReserve">Резерв · {label(e.group)}</small>}</>},
    {id:'status',title:'Результат',value:stateOf,render:e=><><Result e={e}/>{e.steps?.length>1 && <small>{e.steps.map(s=>s.status||'Сбой').join(' → ')}</small>}</>,width:142},
    {id:'duration',title:'Длительность',hidden:!tests,value:elapsed,text:e=>ms(elapsed(e)),width:159,desc:true},
    {id:'down',title:'Принято',width:119,hidden:true,value:e=>e.down,text:e=>size(e.down),desc:true},
    {id:'up',title:'Отдано',width:115,hidden:true,value:e=>e.up,text:e=>size(e.up),desc:true},
    {id:'dns',title:'DNS',hidden:true,value:e=>e.dns||'—'},
    {id:'dial',title:'Подключение',hidden:!tests,width:154,value:e=>e.dialMs||0,text:e=>ms(e.dialMs||0)},
  ]
  const groups=[
    ['source','По устройствам'],['app','По приложениям'],['host','По адресам',e=>ipOf(e.target)],
    ['network','По протоколам'],['ip','По IP'],['via','По подключениям'],['rule','По условиям'],['exit','По выходам'],['chain','По маршрутам'],['status','По результату']
  ].map(([id,title,value])=>({id,title,value:value||columns.find(c=>c.id===id).value}))
  return <Box>
    <Grid name={tests?'tests':'events'} beforeSearch={tools} noSearch={!!tools} rows={rows} cols={columns} groups={groups} getKey={r=>r.id}
      empty={tests?'Проверок пока нет. Укажите сайт и нажмите «Проверить».':tools?'Соединений нет. Проверьте фильтры или откройте сайт с подключённого устройства.':'Соединений пока нет.'}
      placeholder="Домен, IP, клиент, условие" live onRow={(e,frozen)=>pick(frozen?{...e,frozen}:e)} summary={aggregate}
      search={e=>[e.client,e.appIdentity?.label,e.appIdentity?.team,e.appIdentity?.code,e.appIdentity?.application,e.externalIP,e.rule,e.error,e.remote,e.device,e.path?.join(' '),e.via,e.groupOrder?.map(label).join(' ')].join(' ')}
      quick={tools?[]:[...(!tests ? [{id:'deviceDirect',label:'С устройства',test:fromDevice},{id:'external',label:'Внешние подключения',test:e=>!!e.externalIP}] : []),{id:'errors',label:'Ошибки',test:problem},{id:'reserve',label:'Резервное подключение',test:e=>e.group&&e.group!==e.via},{id:'active',label:'Активные',test:e=>!e.end},{id:'done',label:'Завершённые',test:e=>!!e.end&&!problem(e)}]}/>
  </Box>
}
function Applications({d,jump,tools}){
  const label=useLabel()
  const grouped=new Map()
  for(const e of d.history.events){
    if(e.client==='Диагностика')continue
    const {app,appMatch}=signedChoice(e)
    const key=JSON.stringify([sourceOf(e),appKey(appMatch)||app,e.source?'':e.client])
    const c=grouped.get(key)||{key,name:e.source?app:e.client,app,appMatch,processes:new Set(),id:e.source||'',source:d.clients?.find(x=>x.id===e.source)?.label||sourceOf(e),groups:new Set(),exits:new Set(),last:0,total:0,active:0,down:0,up:0}
    c.processes.add(appOf(e))
    if(e.group)c.groups.add(label(e.group))
    if(e.exit)c.exits.add(label(e.exit))
    c.last=Math.max(c.last,e.start)
    c.total++
    c.active+=!e.end
    c.down+=e.down
    c.up+=e.up
    grouped.set(key,c)
  }
  const cols=[
    {id:'app',title:'Приложение',width:245,value:c=>c.name,essential:true,
      render:c=><><b>{c.name}</b>{c.appMatch && <small>{[...c.processes].join(', ')} · {publisher(c.appMatch)}</small>}</>},
    {id:'source',title:'Устройство',value:c=>c.source},
    {id:'route',title:'Подключения и выходы',width:190,value:c=>[...c.groups,...c.exits].join(' '),render:c=><>{[...c.groups].join(', ')||'—'}<small>{[...c.exits].join(', ')}</small></>},
    {id:'last',title:'Последнее',hidden:true,value:c=>c.last,text:c=>time(c.last),desc:true},
    {id:'active',title:'Активные',value:c=>c.active,desc:true},
    {id:'total',title:'Всего',value:c=>c.total,desc:true,width:110},
    {id:'down',title:'Получено',hidden:true,value:c=>c.down,text:c=>size(c.down),desc:true},
    {id:'up',title:'Отправлено',hidden:true,value:c=>c.up,text:c=>size(c.up),desc:true},
    {id:'create',title:'Действия',fixed:true,width:152,render:c=>c.id&&Object.hasOwn(d.devices,c.id)?<Button size="xs" variant="light" onClick={e=>{e.stopPropagation();jump('rules',c.id,c.app,c.appMatch)}}>Создать правило</Button>:null}
  ]
  return <Box>
    <Grid name="clients" empty="Приложений пока нет. Откройте приложение на подключённом устройстве или измените фильтры." beforeSearch={tools} noSearch search={c=>[...c.processes,c.appMatch?.team,c.appMatch?.id].join(' ')} onRow={c=>jump('log',c.id,c.app,c.appMatch)} cols={cols} rows={[...grouped.values()]} getKey={c=>c.key} live
      groups={[{id:'source',title:'По устройствам',value:c=>c.source,hide:'source'},{id:'app',title:'По приложениям',value:c=>c.app}]}
      summary={xs=><small>Активно · {xs.reduce((n,x)=>n+x.active,0)}　↓ {size(xs.reduce((n,x)=>n+x.down,0))}　↑ {size(xs.reduce((n,x)=>n+x.up,0))}</small>}/>
  </Box>
}
function chain(exits, id) {
  const path = []
  while (id && exits[id] && !path.includes(id)) {
    path.unshift(id)
    id = exits[id].transport
  }
  return path
}
function routeName(exits, id, label) {
  const ids = chain(exits, id)
  const names = ids.map(label)
  if (exits[ids[1]]?.wifiOnly) names[0] = label('wifi:'+ids[0])
  return names.join(' → ')
}
function TransportReview({ paths, before, after, peer }) {
  const label = useLabel()
  const unavailable = paths.some(s => s.error && peer?.id !== s.id)
  return <>
    {paths.map(s => {
      const id = s.id, prev = routeName(before,id,label), next = routeName(after,id,label)
      return <div key={id} className="vpnReview">
        <b>{label(id)}</b>
        {prev && prev !== next && <small>Было · {prev}</small>}
        <div>{next}</div>
        {before[id] && before[id].peer !== after[id].peer && <small>Шлюз · {before[id].peer} → {after[id].peer}</small>}
        {peer?.id === id ? <>
          <small>После применения · UDP к {after[id].peer} через {peer.device}</small>
          {s.error && <small>До применения · {s.error}</small>}
        </> : <small className={s.error ? 'vpnError' : ''}>{s.error || 'Путь подтверждён · ' + (s.path||s.devices||[]).join(' → ')}</small>}
      </div>
    })}
    <Alert color={unavailable ? 'orange' : 'blue'}>
      {unavailable && 'Неподтверждённые выходы будут недоступны. '}
      Изменения затронут все устройства. Соединения, для которых путь перестанет совпадать, закроются.
       {peer ? 'Временный маршрут к шлюзу действует до остановки сервера. После применения проверьте доступность сайта через VPN.'
        : 'Настройки VPN-клиентов и системные маршруты останутся прежними.'}
    </Alert>
  </>
}

function ChangedRoutes({before,after}) {
  const changes = []
  if(before.routing.failover!==after.routing.failover||!!before.routing.notify!==!!after.routing.notify) changes.push(<div key="failover-change">
    <b>Резервный транспорт VPN</b><small>{after.routing.failover?'Подключение «'+after.routing.names[after.routing.failover]+'» · автоматическое переключение для всех устройств, возврат вручную · уведомления '+(after.routing.notify?'включены':'выключены'):'Выключен'}</small>
  </div>)
  function compare(kind,old,next) {
    for (const id of new Set([...Object.keys(old),...Object.keys(next)])) {
      const was=before.routing.names[id], name=after.routing.names[id]
      if (JSON.stringify(old[id])===JSON.stringify(next[id]) && was===name) continue
      const title=kind+' · '+(name || was)
      const steps=next[id]?.map(k=>after.routing.names[k]).join(' → ')
      changes.push(<div key={id}><b>{title}</b><small>{!name?'Удалить':steps || 'Прежнее имя · '+was}</small></div>)
    }
  }
  const faces = Object.keys(before.routing.names).filter(id=>!before.groups[id]&&!before.routing.chains[id]&&after.routing.names[id])
  const same = Object.fromEntries(faces.map(id=>[id,[]]))
  compare('Интерфейс',same,same)
  compare('Маршрут',before.routing.chains,after.routing.chains)
  compare('Подключение',before.groups,after.groups)
  return changes.length ? <div className="mp-changes">{changes}</div> : null
}

function Reader({d, error, refresh, loading}) {
  const [entry,pick]=useState(null)
  const [routing,show]=useState(false)
  const observer=d.access.role==='observer'
  const names=d.routing?.names||{}
  const label=formatter(names)
  const row=d.history.events.find(e=>e.id===entry?.id)||entry
  const chain=id=>(d.routing.chains[id]||[id]).map(step=>label(step)).join(' → ')
  return <NameContext.Provider value={names}>
    <header>
      <ShieldCheck size={19}/><b>MultiPassport</b>
      <span>{d.access.label} · {roles[d.access.role]}</span>
      <div className="spacer"/><span className="updated">{d.host} · {time(d.updated)}</span>
      <Help page={routing?"rules":"log"}/>
      <Licenses/>
      <Mini i={RefreshCw} title="Обновить" onClick={refresh} disabled={loading}/>
    </header>
    <article>
      <div className="heading">
        <h1>{routing?'Маршрутизация':observer?'Общий журнал':'Мои соединения'}</h1>
        {observer&&<Button variant="default" onClick={()=>show(!routing)}>{routing?'Журнал':'Маршрутизация'}</Button>}
      </div>
      <small>{routing?'Порядок подключений и правила сервера доступны для просмотра.':
        observer?'В журнале видны все устройства. Выберите строку для просмотра пути.':
        'Здесь видны только соединения вашего устройства. Выберите строку для просмотра пути.'}</small>
      {error&&<Alert color="orange">{error}</Alert>}
      {routing&&observer ? <>
        <Box title="Подключения">
          <div className="pad stack">
            <b>Общая очередь · {(d.routing.defaultGroups||['default']).map(label).join(' → ')}</b>
            {Object.entries(d.groups).map(([id,ids])=><div key={id}><b>{label(id)}</b>
              {ids.map((item,i)=><div key={item}>{i+1}. {chain(item)}</div>)}
            </div>)}
          </div>
        </Box>
        <Box title="Правила">
          <Grid name="observerRules" rows={ruleRows(d.rules || [])} getKey={r=>r.sources[0]}
            placeholder="Адрес, приложение, устройство" cols={[
              {id:'address',title:'Назначение',essential:true,value:ruleTitle},
              {id:'app',title:'Приложение',hidden:true,filterWhenHidden:true,value:r=>r.app||'Все'},
              {id:'scope',title:'Устройство',value:r=>r.device||'Все'},
              {id:'groups',title:'Подключения',value:r=>ruleOrderText(r,d.routing)},
              {id:'enabled',title:'Статус',value:r=>r.disabled?'Выключено':'Включено'}
            ]}/>
        </Box>
      </>:<Events d={d} pick={pick}/>}
    </article>
    <Drawer opened={!!row} onClose={()=>pick(null)} position="right" title="Детали соединения">
      {row&&<div className="stack"><h2>{row.target}</h2><Result e={row}/>
        <EventSummary row={row}/>
        {row.error&&<Alert color="red">{row.error}</Alert>}
        <Facts items={[['Время',time(row.start)],['Устройство',sourceOf(row)],['Процесс',appOf(row)],
          ...(androidIdentity(row.appIdentity) ? [['Приложение',row.appIdentity.label || row.application],['Пакет Android',row.appIdentity.application],['Сертификат SHA-256',row.appIdentity.team.slice(7)]] : row.appIdentity ? [['Приложение',row.appIdentity.label || row.appIdentity.application],['ID приложения',row.appIdentity.application],['ID процесса в подписи',row.appIdentity.code],['Team ID',row.appIdentity.team]] : []),
          ['Условие',condition(row)],['Подключение',label(row.group||row.via)],['Выход',label(row.exit)],
          ['Маршрут',<Path e={row}/>],['Адрес',row.remote],['Получено',size(row.down)],['Отправлено',size(row.up)]]}/>
      </div>}
    </Drawer>
  </NameContext.Provider>
}

function logStatus(){
  const key=location.hash.split('/')[1]
  return key==='errors'?'error':Object.hasOwn(states,key)?key:'all'
}
function App() {
  const sessions=useRef(new Map())
  const [section,setSection]=useState(location.hash)
  const [traffic,filter]=useState(()=>({status:pageFromHash()==='diagram'?'current':logStatus(),search:'',outlet:null,mode:'host'}))
  const trafficTouched=useRef(false)
  const [manual,record]=useState({})
  const [historyOpen,showHistory]=useState(false)
  const [outlet,editOutlet]=useState(null)
  const [routeDraft,setRouteDraft]=useState(null)
  const [settings,configure]=useState(null)
  const [setup,setSetup]=useState(false)
  const [focus,setFocus]=useState(null)
  function jump(page,device,app,appMatch) {
    if(page==='log' && !app) updateFilter(f=>({...f,status:'all',outlet:null,search:''}))
    go(page,{page,device,app,appMatch})
  }
  const [d, D] = useState(null),
    [page, P] = useState(pageFromHash),
    [loading, L] = useState(false),
    [error, Err] = useState(''),
    [auth, A] = useState(false),
    [key, K] = useState(''),
    [menu, M] = useState(false)
  const previewRequest=useRef(0)
  const [entry, E] = useState(null),
    [picked, S] = useState(null),
    [draft, F] = useState(null),
    [note, N] = useState(''),
    [confirm, C] = useState(null),
    [preview, setPreview] = useState(null),
    [busy, B] = useState(false)
  const [via, V] = useState('auto'),
    [url, U] = useState(''),
    [running, R] = useState(false),
    [result, Y] = useState(null),
    [batch, H] = useState(false)
  const fetching = useRef(false),
    sample = useRef(0)
  useEffect(() => {
    if (!draft && !routeDraft) return
    const warn = (e) => {
      e.preventDefault()
      e.returnValue = ''
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [draft,routeDraft])
  function go(id,context=null) {
    editOutlet(null)
    const target='#'+id
    if(location.hash!==target) {
      history.replaceState({focus:focus?.page==='log'?focus:null},'')
      history.pushState(null,'',target)
    }
    setFocus(context)
    P(pageFromHash())
    setSection(target)
    M(false)
    S(null)
    E(null)
    N('')
    window.scrollTo(0, 0)
  }
  async function refresh(manual = false) {
    if (fetching.current && !manual) return
    fetching.current = true
    const seq = ++sample.current
    if (manual) L(true)
    try {
      const data = await api('state')
      if (sample.current === seq) {
        D({ ...data, updated: Date.now() })
        Err('')
        A(false)
        return data
      }
    } catch (e) {
      if (e.auth || deviceLogin && e.forbidden) {A(true);D(null);setRouteDraft(null)}
      Err(e.message)
    } finally {
      if (sample.current === seq) {
        fetching.current = false
        L(false)
      }
    }
  }
  useEffect(() => {
    function hash() {
      previewRequest.current++
      setPreview(null)
      editOutlet(null)
      P(pageFromHash())
      const part=location.hash.split('/')[1]
      if(pageFromHash()==='log' && part && part!=='apps')filter(f=>({...f,status:logStatus()}))
      else if(!trafficTouched.current)filter(f=>({...f,status:pageFromHash()==='diagram'?'current':'all'}))
      setSection(location.hash)
      setFocus(history.state?.focus||null)
      configure(null)
      M(false)
      S(null)
      E(null)
      N('')
    }
    window.addEventListener('hashchange', hash)
    window.addEventListener('popstate', hash)
    refresh(true)
    let job
    function schedule() {
      const fast = ['connections','system-routes'].includes(pageFromHash())
      job = setTimeout(() => {
        if (!document.hidden && token()) refresh()
        schedule()
      }, fast ? 2000 : 5000)
    }
    schedule()
    return () => {
      clearTimeout(job)
      window.removeEventListener('hashchange', hash)
      window.removeEventListener('popstate', hash)
    }
  }, [])
  if (auth || !d)
    return (
      <div className="welcome">
        <h2>MultiPassport</h2>
        {error ? (
          <>
            <Alert color="orange">{error}</Alert>
            {auth && !deviceLogin && (
              <PasswordInput label="Ключ доступа" value={key} onChange={(e) => K(e.target.value)} />
            )}
            <Button
              onClick={() => {
                if (key) localStorage.setItem('mp-access', key)
                refresh(true)
              }}
            >
              Подключиться
            </Button>
          </>
        ) : (
          <Loader />
        )}
      </div>
    )

  if(d.access && d.access.role!=='admin') return <Reader key={d.access.role} d={d} error={error} refresh={()=>refresh(true)} loading={loading}/>
  if(setup && d.config.firstRun)
    return <FirstRun d={d} api={api} leave={(target,create)=>{
      setSetup(false)
      go(target,{page:target,create})
      refresh(true)
    }}/>
  const cfg = draft || { ...d.config, revision: d.revision, rules: d.config.rules || [] }
  const label = formatter(cfg.routing.names)
  const h = d.history,
    okay = d.exits.filter(s => {
      const {ready,pending,url}=exitStatus(d,s,manual[s.id])
      return ready && !pending && url
    })
  const selected = d.exits.find((s) => s.id === picked?.id && cfg.exits[s.id]),
    row = entry?.frozen ? entry : h.events.find((e) => e.id === entry?.id) || entry
  const choices = [
    ...Object.keys(d.config.groups).map((id) => ({ value: id, label: 'Подключение · ' + label(id) })),
    ...d.exits.map((e) => ({ value: e.id, label: 'Интерфейс · ' + label(e.id) })),
  ]
  const editChoices = Object.keys(cfg.groups).map(value => ({ value, label: label(value) }))
  const title = nav.find((n) => n[0] === page)?.[1] || 'Схема подключений'
  const changes = draft ? changeList(d.config, cfg, d.clients) : {count:0,details:[]}
  const reserve = reservePath(d)
  const rule = row && findRule(row,d.config.rules||[])
  const part=section.split('/')[1]
  const capable=(d.clients||[]).filter(c=>c.paired&&!c.blocked)
  const apps=part==='apps'
  const logData=page==='log'?{...d,history:{...h,events:trafficRows(d,traffic)}}:null
  const updateFilter=next=>{trafficTouched.current=true;filter(next)}
  const tools=<TrafficTools traffic={traffic} filter={updateFilter} d={d} go={go}/>
  const openLog=(next={})=>{updateFilter({...traffic,...next});go('log')}
  const openProbe=(id,address)=>{V(id);U(address||'');Y(null);go('tests')}
  const staleDraft=!!draft && draft.revision!==d.revision
  const review = preview || (confirm?.kind==='save'?confirm:null)
  const reviewed = review?.draft
  const staleReview = !!review && (reviewed.revision!==d.revision || review.base!==draft)
  function patch(fields,requestReview=false,done) {
    const next={...cfg,...fields}
    const changed=changeList(d.config,next,d.clients).count>0
    if(requestReview===true&&done){
      if(busy)return
      if(!changed||staleDraft){
        setPreview({done,draft:next,base:draft,error:staleDraft?'Настройки изменились. Откройте редактор заново.':'Нет изменений для сохранения.'})
      }else save(false,next,done)
      return
    }
    F(changed||staleDraft ? next : null)
    N(changed||staleDraft ? '' : 'Нет изменений для сохранения')
    done?.()
    if(requestReview===true&&changed&&!staleDraft&&!busy)save(false,next,undefined,next)
  }
  async function save(apply,cfg=draft,done,base=draft) {
    if(!cfg||busy||cfg.revision!==d.revision)return
    const seq=++previewRequest.current
    const stage={draft:cfg,base,done,kind:'save'}
    if(!apply&&done)setPreview({...stage,pending:true})
    B(true)
    N('')
    try {
      const response = await api('config', {
        exitEdits: cfg.exitEdits,
        routing: cfg.routing,
        health: cfg.health || {},
        reviewed: apply ? review?.rev : undefined,
        revision: cfg.revision,
        timeoutSeconds: cfg.timeoutSeconds,
        rules: cfg.rules,
        groups: cfg.groups,
        probes: Object.fromEntries(Object.entries(cfg.exits).map(([k, e]) => [k, e.probe])),
        apply,
      })
      if(!apply&&seq!==previewRequest.current)return
      if (apply) {
        F(null)
        C(null)
        setPreview(null)
        done?.()
        await refresh(true)
        N('Изменения применены')
      } else {
        const present=done?setPreview:C
        present({
          ...stage,
          text: 'Изменения вступят в силу для новых соединений.',
          rev: response.revision || response,
          paths: response.paths,
          after: Object.fromEntries(Object.entries(cfg.exits).map(([id,e])=>[id,{...e,...response.edits?.[id]}])),
          peer: response.peerRoute,
        })
      }
    } catch (e) {
      if(done&&seq===previewRequest.current){setPreview({...stage,error:e.message});return}
      C(null)
      N(e.message)
      window.scrollTo(0,0)
    } finally {
      B(false)
    }
  }
  async function vpn(s, apply = false, request = null) {
    B(true)
    N('')
    const cmd = request || { id: s.id, revision: d.revision, action: s.error && !s.attached ? 'connect' : 'disconnect' }
    try {
      const text = await api('vpn', { ...cmd, apply })
      if (apply) {
        C(null)
        N(text)
        setTimeout(() => refresh(true), 1200)
      } else
        C({
          kind: 'vpn',
          cmd,
          text: cmd.action==='return'?text:
            (cmd.action === 'connect' ? 'Подключить ' : 'Отключить ') +
            label(s.id) +
            ' на ' + d.host + '? Действие затронет весь сервер.' +
            (cmd.action==='disconnect' ? affectedExit(d,s.id) : ''),
        })
    } catch (e) {
      C(null)
      N(e.message)
      window.scrollTo(0,0)
    } finally {
      B(false)
    }
  }
  async function test(id, raw) {
    if (running) return
    R(true)
    Y(null)
    try {
      const v = await api('probe', {
        via: id,
        url: raw.trim().includes('://') ? raw.trim() : 'https://' + raw.trim(),
      })
      Y(v)
      refresh(true)
    } catch (e) {
      Y({ error: e.message })
    } finally {
      R(false)
    }
  }
  async function checkExit(s) {
    const id=s.id
    const url=s.probe || d.config.exits[id].probe
    const request={requestURL:url,generation:d.recovery?.states?.[id]?.since}
    record(prev=>({...prev,[id]:{...request,pending:true}}))
    let result
    try { result=await api('probe',{via:id,url}) }
    catch(e) { result={error:e.message} }
    record(prev=>({...prev,[id]:{...request,...result,checked:result.end||Date.now()}}))
  }
  async function checkAll() {
    H(true)
    try {
      const queue=[...okay]
      await Promise.all(Array.from({length:Math.min(4,queue.length)},async()=>{
        while(queue.length) await checkExit(queue.shift())
      }))
      await refresh(true)
    }
    finally { H(false) }
  }
  const diagnosticPath=result?.steps?.at(-1)?.exit||result?.exit
  const quick = (
    <Box css="quick">
      <form
        className="probeForm pad"
        onSubmit={(ev) => {
          ev.preventDefault()
          const address=url.trim()||d.config.exits[via]?.probe
          if(address)test(via,address)
        }}
      >
        <TextInput
          disabled={running}
          label="Адрес сайта"
          placeholder={d.config.exits[via]?.probe || 'https://example.org'}
          required={!d.config.exits[via]?.probe}
          value={url}
          onChange={(ev) => {
            U(ev.target.value)
            Y(null)
          }}
          leftSection={<Globe size={16} />}
        />
        <Select
          disabled={running}
          label="С сервера через"
          data={[{ value: 'auto', label: 'По правилам' }, ...choices]}
          value={via}
          onChange={(v) => {
            V(v)
            Y(null)
          }}
        />
        <Button disabled={!url.trim()&&!d.config.exits[via]?.probe} loading={running} type="submit" leftSection={<Play size={15} />}>
          Проверить
        </Button>
        {result && (
          <div className={'answer ' + (problem(result) ? 'bad' : '')} role="status">
            <strong className="probeVerdict">{probeMessage(result)}</strong>
            {diagnosticPath&&<div>Путь запроса · <b>{label(diagnosticPath)}</b></div>}
            <div className="answerSummary">
              <b>{result.error || 'Итог · HTTP ' + result.status + ' · ' + ms(result.end - result.start)}</b>
              {result.id && (
                <button type="button" className="link" onClick={() => E(result)}>
                  Детали <ChevronRight size={14} />
                </button>
              )}
            </div>
            {!!result.triedGroups?.length&&<small>Попытки · {result.triedGroups.map(label).join(' → ')}</small>}
            <ProbeSteps event={result} details />
            {(result.dialMs || result.tlsMs) ? <small>{[result.dialMs && 'DNS и подключение · '+ms(result.dialMs),result.tlsMs && 'TLS · '+ms(result.tlsMs)].filter(Boolean).join('　')}</small> : null}
            <small>Проверка выполняется без входа в аккаунт. Ответ сайта не подтверждает доступ к личным данным.</small>
          </div>
        )}
      </form>
    </Box>
  )
  const caption=<div className="pageCaption"><h1>{title}</h1>
              {pageIntro[page]&&<p>{page==='log'&&apps?'Выберите приложение, чтобы увидеть его соединения или создать для него правило.':pageIntro[page]}</p>}
            </div>
  function content() {
    switch (page) {
      case 'diagram':
        return <Diagram d={d} selectExit={S} pick={E} label={formatter(d.config.routing.names)}
          {...{size,time,appOf,networkOf,traffic}} filter={updateFilter} list={()=>go('log')} />
      case 'connections':
        return <>
          <Routing key={section} d={d} cfg={cfg} patch={patch}/>
          <div className="sectionCaption"><b>Интерфейсы сервера</b>
            <small>После восстановления маршрута VPN сервер повторит проверку сайта. Нажмите на имя интерфейса, чтобы открыть историю.</small></div>
          <ExitList {...{d,cfg,manual,reserve,checkExit,editOutlet}} pick={S} />
          {outlet!==null && <ExitEditor {...{api,cfg,d,patch}} id={outlet} close={()=>editOutlet(null)}/>}
        </>
      case 'queues':
        return <Queues key={section} device={part} dirty={!!draft||!!routeDraft} {...{d,cfg,api,patch,refresh}} />
      case 'rules':
        return <Rules caption={caption} key={section} focus={focus?.page==='rules'?focus:null} d={d} Box={Box} devices={d.devices || {}} cfg={cfg} patch={patch} choices={editChoices} />
      case 'log':
        return <>
          {focus?.page==='log' && <div><Button variant="light" size="xs" onClick={()=>setFocus(null)}>{[d.clients?.find(c=>c.id===focus.device)?.label||focus.device||'Сервер',focus.app].filter(Boolean).join(' · ')} ×</Button></div>}
          {apps ? <Applications tools={tools} d={logData} jump={jump}/> :
            <Events tools={tools} d={logData} pick={E} focus={focus?.page==='log'?focus:null} />}
        </>
      case 'clients':
        return <Clients autoCreate={focus?.page==='clients'&&focus.create} caption={caption} key={section} initialDevice={part} runtime={section.endsWith('/runtime')} d={d} jump={jump} api={api} refresh={refresh} size={size} Box={Box}
          configuring={settings==='server'} configure={()=>configure('server')} />
      case 'system-routes':
        return <SystemRoutes d={d} api={api} refresh={refresh} dirty={!!draft} draft={routeDraft}
          setDraft={setRouteDraft} openSSH={()=>configure('ssh')}/>
      case 'settings':
        return <>{d.config.firstRun&&<Button disabled={!!draft||!!routeDraft} onClick={()=>setSetup(true)}>Мастер настройки интерфейсов</Button>}<ServerOptions {...{d,cfg,configure}}/></>
      case 'tests':
        return <>
          {quick}
          <div className="line wrap checkSources">
            <Button variant="default" size="xs" aria-expanded={historyOpen} leftSection={<History size={16}/>} onClick={()=>showHistory(!historyOpen)}>{historyOpen?'Скрыть историю':'История проверок'}</Button>
            {capable.length>0&&<Select size="xs" placeholder="Проверка с устройства" aria-label="Проверка с устройства" value={null}
              data={capable.map(c=>({value:c.id,label:c.label+(c.online?'':' · офлайн')}))} onChange={id=>go('clients/'+id+'/runtime')}/>}
            <small>{capable.length?'Выбор устройства откроет его диагностику со списком сохранённых сайтов.':'Чтобы проверить сайт с устройства, сначала подключите его в разделе «Устройства».'}</small>
          </div>
          {historyOpen && <Events tests d={d} pick={E} />}
        </>
    }
  }
  const back=()=>preview?setPreview(null):C(null)
  const summary=review&&<div className="stack">
    {review.pending?<div role="status">Сервер проверяет настройки…</div>:
      review.error?<Alert role="alert" color="red">{review.error}</Alert>:<>
        <b>Проверка пройдена</b>
        <p>Проверьте все изменения. {draft&&'Включены изменения из черновика. '}Сервер применит их вместе.</p>
        <div className="mp-changes">{changeList(d.config,reviewed,d.clients).details.map((x,i)=><div key={i}>{x}</div>)}</div>
        <HealthReview before={d.config} after={reviewed}/>
        <GroupOrderReview before={d.config} after={reviewed}/>
        <ChangedRoutes before={d.config} after={reviewed}/>
        {review.paths?<TransportReview peer={review.peer} paths={review.paths} before={d.config.exits} after={review.after}/>:review.text}
      </>}
    {staleReview&&<Alert color="orange">Настройки изменились. Закройте редактор и проверьте актуальный профиль.</Alert>}
    <div className="setupActions">
      <Button variant="default" disabled={busy} onClick={back}>{preview?'Назад':'Отмена'}</Button>
      {!review.error&&!review.pending&&<Button loading={busy} disabled={staleReview}
        onClick={()=>save(true,reviewed,review.done)}>Сохранить и применить</Button>}
    </div>
  </div>
  return (
    <ProfileReview.Provider value={preview?{busy,back,content:summary}:null}>
    <GridSession.Provider value={sessions.current}>
    <NameContext.Provider value={cfg.routing.names}>
    <div className={'shell ' + (menu ? 'show' : '')}>
      {menu && <button className="scrim" aria-label="Скрыть меню" onClick={() => M(false)} />}
      <aside>
        <div className="brand">
          <img className="logo" src={serverIcon} alt="" />
          MultiPassport
        </div>
        {nav.map(([id, text, I]) => (
          <React.Fragment key={id}>
            {navSections[id] && <div className="group">{navSections[id]}</div>}
            {id !== 'settings' && (
              <a
                aria-current={page===id?"page":undefined}
                href={'#' + id}
                className={page === id ? 'current' : ''}
                onClick={() => {
                  M(false)
                  N('')
                }}
              >
                <I size={18} />
                {text}
                {id==='system-routes' && routeDraft && <span className="srPending" title="Настройка маршрута не завершена" aria-label="Настройка маршрута не завершена"/>}
              </a>
            )}
          </React.Fragment>
        ))}
        <div className="bottom">
          <a href="#settings" onClick={() => M(false)} className={page === 'settings' ? 'current' : ''}>
            <Settings size={18} />
            Настройки
          </a>
          <div className="version">
            <ShieldCheck size={16} />
            v{d.packageVersion||version}
            <Licenses/>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <button aria-label="Открыть меню" className="mobile plain" onClick={() => M(true)}>
            <Menu size={22} />
          </button>
          <Server size={18} />
          <b>{d.serverInfo?.name || d.host}</b>

          <Tag good={!error}>{error ? 'Нет связи' : 'На связи'}</Tag>
          <div className="spacer" />
          <span className="updated">{error ? "Последние данные в" : "Обновлено в"} {time(d.updated)}</span>
          <Help page={page}/>
          <Mini i={RefreshCw} title="Обновить" onClick={() => refresh(true)} disabled={loading} />
        </header>
        {draft && <div className="draftBar">
          <div><b>Черновик · {changes.count}</b>
            <small>{staleDraft?'Профиль на сервере изменился. Отмените черновик и повторите правки.':'Изменения ещё не действуют. После проверки потребуется подтверждение.'}</small></div>
          <Button size="xs" variant="subtle" disabled={busy} onClick={()=>{F(null);N('')}}>Отменить</Button>
          <Button size="xs" loading={busy} disabled={staleDraft||!changes.count} onClick={()=>save(false)}>Проверить и применить</Button>
        </div>}
        <article className={page==='diagram'?'diagramPage':undefined}>
          {!['clients','rules','system-routes'].includes(page) && <div className="heading">
            {caption}
            {page==='connections' && <div className="line wrap">
              <Button
                variant="default"
                loading={batch}
                disabled={!okay.length || Object.values(manual).some(x=>x.pending)}
                onClick={checkAll}
                leftSection={<Activity size={17} />}
              >
                Проверить доступные
              </Button>
              {d.config.firstRun&&<Button variant="default" disabled={!!draft||!!routeDraft} onClick={()=>setSetup(true)}>Настроить по шагам</Button>}
              <Button leftSection={<Plus size={17}/>} onClick={()=>editOutlet('')}>Добавить подключение</Button>
            </div>}
            {page==='log' && <SegmentedControl size="sm" value={apps?'apps':'list'} onChange={v=>go(v==='apps'?'log/apps':'log')}
              data={[{value:'list',label:'Список'},{value:'apps',label:'Приложения'}]}/>}
          </div>}
          {(error || note) && (
            <Alert color={error ? 'red' : note==='Изменения применены' ? 'blue' : 'orange'} withCloseButton={!error} onClose={() => N('')}>
              {error || note}
            </Alert>
          )}
          {['diagram','connections'].includes(page) && (d.managedRouteDisabled || d.managedVPN) &&
            <LoginRequest key={d.managedRouteDisabled||d.managedVPN.id} m={d.managedVPN}
              routeOff={!!d.managedRouteDisabled} name={label(d.managedRouteDisabled||d.managedVPN.id)}
              locked={!!(busy||error||draft||routeDraft||d.network?.confirmation)}
              run={async ()=>{
                await api('managed-vpn',{id:d.managedVPN.id,action:'connect',revision:d.revision})
                await refresh(true)
              }}/> }
          {content()}
        </article>
      </main>
      <SetupDrawer reviewable={settings==='timeout'} step={settings==='timeout'?1:0} zIndex={page==="clients"?310:200} opened={!!settings} onClose={()=>configure(null)} position="right" size="lg"
        title={{server:'Подключение клиентов',timeout:'Время ожидания подключения',ssh:'Обратный маршрут SSH',about:'О сервере'}[settings]}>
        {settings==='server' && <ServerSettings d={d} refresh={refresh} done={()=>configure(null)}/>}
        {settings==='ssh' && <SSHReturn status={d.sshReturn} api={api} refresh={refresh} Box={Box} Facts={Facts}/>}
        {settings==='about' && <Facts items={[
          ['Узел',d.host],['Версия','MultiPassport '+(d.packageVersion||version)],['Транспорт','TCP и UDP · IPv4 и IPv6'],
          ['Запуск',new Date(d.since).toLocaleString('ru-RU')],['Ревизия',d.revision?.slice(0,12)]
        ]}/>}
        {settings==='about' && (d.packageVersion ? <ServerUpdates api={api} dirty={!!draft||!!d.network?.confirmation}/>:
          <Alert title="Запущена локальная сборка">Проверка из панели доступна для пакетной версии. Если на сервере установлен DEB от rc.2, выполните <code>multipassport update --check</code> в его терминале. Для установки из исходников используйте инструкцию по обновлению соответствующей сборки.</Alert>)}
        {settings==='timeout' && <TimeoutEditor cfg={cfg} save={(timeoutSeconds,review)=>{patch({timeoutSeconds},review,()=>configure(null))}}/>}
      </SetupDrawer>
      <Drawer
        opened={!!entry || !!picked}
        position="right"
        title={entry ? 'Детали соединения' : label(selected?.id)}
        onClose={() => {
          E(null)
          S(null)
        }}
        size="lg"
      >
        {row && (
          <div className="stack">
            <h2>{row.target}</h2>
            <div>
              <Result e={row} />
            </div>
            <EventSummary row={row}/>
            {row.error && <Alert color="red">{row.error}</Alert>}
            <ProbeSteps event={row} details />
            <Facts
              items={[
                ['Время', time(row.start)],
                ['Устройство', d.clients?.find(c=>c.id===row.source)?.label||sourceOf(row)],
                ['Приложение', row.application||row.client],
                ['Условие', condition(row)],
                ...(row.groupOrder?.length ? [
                  ['Порядок подключений',row.groupOrder.map(label).join(' → ')],
                  ['Попытки',row.triedGroups?.map(label).join(' → ')],
                  ['Подключено через',row.group?label(row.group):'—'],
                ] : [['Запрошено', label(row.via)]]),
                ['Путь', <Path e={row} />],
              ]}
            />
            <details><summary>Технические данные соединения</summary>
              <Facts items={[
                ['Протокол',networkOf(row)],
                ['Клиент',row.client],
                ...(row.externalIP ? [['Внешний IP клиента', row.externalIP]] : []),
                ['Маршрут', label(row.chain)],
                ['Выход', label(row.exit)],
                ['Локальный адрес', row.local],
                ['Удалённый адрес', row.remote],
                ['DNS-сервер', row.dns],
                ['DNS и подключение', row.dialMs && ms(row.dialMs)],
                ['TLS', row.tlsMs && ms(row.tlsMs)],
                ['Всего', ms(row.frozen ? row.elapsed : (row.end || Date.now()) - row.start)],
                ...(row.client === 'Диагностика'
                  ? []
                  : [
                      ['Получено', size(row.down)],
                      ['Отправлено', size(row.up)],
                    ]),
              ]}
            />
            </details>
            {row.failures?.map((v, i) => (
              <Alert key={i} color="orange">
                {row.groupOrder?.includes(v.split(':')[0]) ? label(v.split(':')[0])+v.slice(v.indexOf(':')) : v}
              </Alert>
            ))}
            {rule && <div className="routeReason">
              <b>Почему выбрано это правило</b>
              <p>{rule.device?'Правило устройства':'Общее правило'} · {ruleTitle(rule)} · {rule.protocol?.toUpperCase() || 'TCP и UDP'} · {rule.port || 'Любой порт'}</p>
              <small>Совпадение с текущей конфигурацией по данным журнала. В одной области приложение с адресом имеет приоритет перед адресом, затем проверяется приложение с любым адресом.</small>
              {cfg.rules.includes(rule)&&<button className="link" onClick={()=>go('rules',{page:'rules',device:rule.device,rule})}>К правилу</button>}
            </div>}
            {row.source && d.clients?.some(c=>c.id===row.source) && <button className="link" onClick={()=>go('clients/'+row.source)}>Открыть устройство</button>}
            {fromDevice(row) ? <small>Соединение открыл клиент. Проверка с сервера использует другой маршрут.</small> : <Button
              variant="light"
              onClick={() => {
                V(!row.rule&&choices.some(choice=>choice.value===row.via)?row.via:'auto')
                U(row.url || 'https://' + row.target + '/')
                Y(null)
                go('tests')
              }}
            >
              Открыть в диагностике
            </Button>}
          </div>
        )}
        {selected && !row && <ExitDetails key={selected.id} s={selected} refresh={refresh} {...{d,cfg,manual,reserve,patch,busy}}
          check={()=>checkExit(selected)} test={()=>openProbe(selected.id,selected.probe)}
          log={()=>openLog({outlet:selected.id,search:'',status:'all'})}
          vpn={action=>{S(null);vpn(selected,false,{id:selected.id,revision:d.revision,action})}} dirty={!!draft}/>}
      </Drawer>
      <SetupDrawer opened={!!confirm} step={0} busy={busy} onClose={()=>C(null)}
        size={620} title={confirm?.kind==='save'?'Проверка изменений':'Подтвердите действие'}>
        {confirm?.kind==='save'?summary:confirm&&<div className="stack">
          {confirm.paths?<TransportReview peer={confirm.peer} paths={confirm.paths} before={d.config.exits} after={confirm.after}/>:confirm.text}
          <div className="setupActions">
            <Button variant="default" disabled={busy} onClick={()=>C(null)}>Отмена</Button>
            <Button loading={busy} onClick={()=>vpn(null,true,confirm.cmd)}>Подтвердить</Button>
          </div>
        </div>}
      </SetupDrawer>
    </div>
    </NameContext.Provider>
    </GridSession.Provider>
    </ProfileReview.Provider>
  )
}
if (location.hash.startsWith('#help/')) showHelp(document.getElementById('root'))
else createRoot(document.getElementById('root')).render(
  <MantineProvider theme={theme}>
    <App />
  </MantineProvider>,
)

function TrafficTools({traffic,filter,d,go}) {
  const label=useLabel()
  const {status,outlet,search}=traffic
  const select=status=>filter({...traffic,status})
  const shortcuts={active:'Активные',error:'Ошибки'}
  const options=states
  const exits=[...new Set([...d.exits.map(x=>x.id),...d.history.events.map(e=>e.exit||missingExit)])]
  return <>
    <TextInput type="search" aria-label="Поиск" className="gridSearch" size="xs" placeholder="Домен, IP, приложение" value={search}
      onChange={e=>filter({...traffic,search:e.currentTarget.value})}/>
    <select className="gridSelect" aria-label="Статус" value={status} onChange={e=>select(e.target.value)}>
      {Object.entries(options).map(([key,text])=><option key={key} value={key}>{text}</option>)}
    </select>
    {Object.entries(shortcuts).map(([key,text])=><button key={key} className="shortcut" aria-pressed={status===key}
      onClick={()=>select(status===key?'all':key)}>{text}</button>)}
    <select className="gridSelect exitFilter" aria-label="Выход" value={outlet||''} onChange={e=>filter({...traffic,outlet:e.target.value||null})}>
      <option value="">Все выходы</option>
      {[...new Set([...exits,...(outlet?[outlet]:[])])].map(id=><option key={id} value={id}>{id===missingExit?'Без выхода':label(id)}</option>)}
    </select>
    {(outlet||search||status!=='all') && <Mini title="Сбросить отбор соединений" i={FilterX} onClick={()=>filter({...traffic,search:'',status:'all',outlet:null})}/>}
    <Mini title="На схему" i={Waypoints} onClick={()=>go('diagram')}/>
  </>
}

function ExitList({d,cfg,manual,reserve,checkExit,pick,editOutlet}) {
  const label=useLabel()
  return <section className="box exitList">
    <div className="exitLine listHead"><span>Название</span><span>Интерфейс</span><span>Маршрут</span><span>Контрольный сайт</span><span/></div>
    {Object.entries(cfg.exits).map(([id,e])=>{
      const s=d.exits.find(row=>row.id===id)
      const edit=<Mini i={Pencil} title={'Изменить выход · '+label(id)} onClick={()=>editOutlet(id)}/>
      if(!s)return <div className="exitLine" key={id}>
        <div className="line"><Glyph i={icon(id,e)}/><b>{label(id)}</b></div>
        <span>{e.autoLink?.replace(/^unit:/,'')||e.device||e.address||'VPN'}</span><span>В черновике</span><span/>
        <div className="line end">{edit}</div>
      </div>
      const {up,device,ready,route,changed,stamp,last,monitor,pending,url}=exitStatus(d,s,manual[id])
      const paused=d.queuePaused?.[id]
      const result=!url?'Не задан':!ready?'Ожидание маршрута':pending?(last?.dnsTimeout?'Ожидание DNS…':'Проверяем…'):
        last?last.error||'HTTP '+last.status:monitor?.state?healthLabel(monitor.state):'Нет проверок'
      const failed=!pending && (last ? problem(last) : monitor && !['ok','pending'].includes(monitor.state))
      return <div className="exitLine" key={s.id}>
        <button className="plain line" onClick={()=>pick(s)}><Glyph i={icon(s.id,e)}/><b>{label(s.id)}</b></button>
        <div className={up?'checkOK':'quiet'}><small className="exitCaption">Интерфейс</small>
          {up?device||'Активен':e.type==='vpn'?'Нет туннеля':'Недоступен'}
          {d.desktopVPNs?.[s.id]&&d.desktopVPNs[s.id].phase!=='connected'&&<small>{managedLabel(d.desktopVPNs[s.id])}</small>}
          {d.managedVPN?.id===s.id&&<small>{managedLabel(d.managedVPN)}</small>}
          {reserve?.id===s.id && <small>{reserve.switching?'Смена транспорта':reserve.reserve?'Резервный путь':'Основной путь'}</small>}</div>
        <span className={ready&&!changed?'checkOK':'quiet'}><small className="exitCaption">Маршрут</small>{route}
          {paused&&<small className="vpnError">В очереди пропускается до {time(paused)}</small>}</span>
        <span className={failed?'vpnError':stamp?'checkOK':'quiet'} title={url}>
          <small className="exitCaption">Контрольный сайт</small><span>{result}</span>
          {stamp&&<small className="exitStamp">{time(stamp)}</small>}
        </span>
        <div className="line end">
          {!ready||!url?
            <Button size="xs" variant="default" onClick={()=>pick(s)}>Подробнее</Button>:
            <Button size="xs" variant="default" loading={pending} onClick={()=>checkExit(s)}>Проверить</Button>}
          {edit}
        </div>
      </div>
    })}
    {!Object.keys(cfg.exits).length&&<Empty>Нет настроенных выходов</Empty>}
  </section>
}

function affectedExit(d,id) {
  const affected=Object.entries(d.config.groups).filter(([,keys])=>keys.some(k=>d.config.routing.chains[k]?.includes(id)))
  const devices=(d.clients||[]).filter(c=>d.history.events.some(e=>!e.end&&e.source===c.id&&e.exit===id))
  return (affected.length?' Подключения · '+affected.map(([k])=>d.config.routing.names[k]).join(', ')+'.':'')+
    (devices.length?' Соединения через этот выход · '+devices.map(c=>c.label).join(', ')+'.':'')
}

function ExitDetails({s,d,cfg,refresh,manual,reserve,patch,check,test,log,vpn,dirty,busy}) {
  const id=s.id, e=d.config.exits[id], label=useLabel()
  const isVPN=e.type==='vpn' && e.transport && !e.httpProxy
  const {last,pending,ready}=exitStatus(d,s,manual[id]), h=d.health?.states?.[id]
  const events=[...(d.health?.events||[]),...(d.recovery?.events||[])]
    .filter(r=>r.id===id).sort((a,b)=>b.time-a.time)
  const groups=Object.entries(d.config.groups).filter(([,ids])=>ids.some(k=>d.config.routing.chains[k]?.includes(id)))
  const active=(d.clients||[]).filter(c=>d.history.events.some(r=>!r.end && r.source===c.id && r.exit===id))
  const managed=d.managedVPN?.id===id?d.managedVPN:d.desktopVPNs?.[id]
  const connect=s.error&&!s.attached
  return <div className="stack">
    {managed&&<ManagedVPN key={id} m={managed} monitoring={d.config.health?.[id]?.autoReconnect} ready={ready} busy={dirty||busy} run={async action=>{
      await api('managed-vpn',{id,action,revision:d.revision})
      await refresh()
    }}/>}
    {s.error && (!managed||managed.phase==='connected') && <Alert color="orange">{s.error}</Alert>}
    {d.queuePaused?.[id]&&<Alert color="orange">Нет ответа через VPN. До {time(d.queuePaused[id])} новые соединения используют следующий разрешённый интерфейс, если он есть. Порядок очереди сохранён.</Alert>}
    <Facts items={[
      ['Фактический маршрут',<ObservedPath d={d} id={id}/>],['Интерфейс',s.devices?.join(', ')],['DNS',d.dns?.[id]?.join(', ')],
      ['Служба',s.observed?.unit||e.service],['Шлюз',e.gatewayHost||e.peer],['Контрольный сайт',s.probe||e.probe],
      ['Подключения',groups.map(([k])=>label(k)).join(', ')],['Сейчас используют',active.map(c=>c.label).join(', ')],
    ]}/>
    {h?.message&&<small>{h.message}</small>}
    {reserve?.id===id&&<div className="stack"><b>{reserve.reserve?'Резервный путь':'Основной путь'} · {reserve.path}</b>
      {reserve.reserve&&<Button disabled={dirty||busy||reserve.switching} onClick={()=>vpn('return')}>Вернуть основной путь</Button>}</div>}
    <div className="line wrap">
      <Button variant="light" disabled={!ready||!(s.probe||e.probe)} loading={pending} onClick={check}>Проверить</Button>
      <Button variant="default" onClick={test}>Диагностика</Button>
      <Button variant="default" onClick={log}>Соединения</Button>
      {!managed&&(e.trayExecutable||e.gatewayClient)&&<Button leftSection={<Power size={14}/>} disabled={busy} color={connect?'blue':'red'} variant="light"
        onClick={()=>vpn(connect?'connect':'disconnect')}>{connect?'Подключить':'Отключить'}</Button>}
    </div>
    {last&&!pending&&<div className="stack"><b>{probeMessage(last)}</b><span>{last.error||'Итог · HTTP '+last.status}</span><ProbeSteps event={last} details/></div>}
    <section className="stack">
      <TextInput mt="sm" label="Адрес для проверки" value={cfg.exits[id].probe||''}
        onChange={ev=>patch({exits:{...cfg.exits,[id]:{...cfg.exits[id],probe:ev.target.value}}})}/>
      {isVPN&&<HealthSettings managed={!!managed&&!managed.desktop} id={id} cfg={cfg} patch={patch} Box={Box}/>}
      {dirty&&<small>Изменения в черновике. Для проверки и применения закройте эту панель.</small>}
    </section>
    {(isVPN||events.length>0)&&<details><summary>История восстановления · {events.length}</summary>
      {events.map((r,i)=><p className="healthEvent" key={i}>{new Date(r.time).toLocaleString('ru-RU')} · {({ready:'Маршрут',waiting:'Ожидание',probe:'Проверка сайта'})[r.state]||healthLabel(r.state)}<small>{r.message}</small></p>)}
      {!events.length&&<small>Изменений состояния пока нет</small>}
    </details>}
  </div>
}

function ServerOptions({d,cfg,configure}) {
  const items=[
    ...(d.pairEnabled && d.serverInfo ? [['server','Подключение клиентов',[d.serverInfo.name,d.pairAddress,d.serverInfo.external].filter(Boolean).join(' · ')]]:[]),
    ['timeout','Время ожидания подключения',cfg.timeoutSeconds+' с'],
    ['about',d.packageVersion?'О сервере и обновлениях':'О сервере','MultiPassport '+(d.packageVersion||version)],
  ]
  return <section className="box settingsList">
    {items.map(([id,name,value])=><button key={id} className="plain" onClick={()=>configure(id)}>
      <div><b>{name}</b><small>{id==='server'?'Имя и адреса, которые получают устройства':id==='timeout'?'Сколько ждать ответа при подключении':d.packageVersion?'Версия, сведения о системе и проверка обновлений':'Версия и сведения о системе'}</small></div>
      <span>{value}</span><ChevronRight size={16}/>
    </button>)}
  </section>
}

function TimeoutEditor({cfg,save}) {
  const [value,set]=useState(cfg.timeoutSeconds)
  return <div className="stack">
    <NumberInput label="Тайм-аут выхода, с" description="Сколько секунд ждать, пока сервер найдёт адрес сайта и установит TCP-соединение. От 1 до 30 секунд." min={1} max={30} allowDecimal={false} value={value} onChange={set}/>
    <ReviewActions disabled={!Number.isInteger(value)||value<1||value>30||value===cfg.timeoutSeconds} onChoose={review=>save(value,review)}/>
  </div>
}
