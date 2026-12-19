import {WizardSteps} from './SetupDrawer.jsx'
import React,{useEffect,useRef,useState} from 'react'
import {Alert,Button,Checkbox,Drawer,Group,NumberInput,Select,Switch,TextInput} from '@mantine/core'
import {ArrowRight,ChevronRight,CircleCheck,Globe,Plus,Reply,ShieldCheck,Trash2} from 'lucide-react'
import DNSBinding,{NetworkDetails} from './DNSBinding.jsx'
import {changeAt,describe,differences,proposals,routeName,routeRows,routeStatus,ruleKey,supportsAuto,validHost} from './systemRoutes.mjs'

const tasks={
  gateway:[ShieldCheck,'Подключение VPN','Выбрать сеть для связи со шлюзом VPN.'],
  return:[Reply,'Доступ к службе','Если после включения VPN пропадает доступ к SSH или другой службе сервера.'],
  dns:[Globe,'Исключение DNS','Если VPN блокирует DNS и сайты перестали открываться по имени.'],
}
const physical=(cfg,r)=>r?.kind==='dns'&&cfg.exits[r.exit]?.type==='physical'
const media=(d,row)=>[({wifi:'Wi-Fi',lan:'Ethernet'})[d.media?.[row?.device]],row?.device].filter(Boolean).join(' · ')
const dnsScope=pin=>pin?'Только сохранённая сеть':'Любая физическая сеть'
function Status({row,preview=false,full=false}){
  const {label,tone,hint}=routeStatus(row,preview)
  return <span className="srStatus"><span className={'srTag '+tone}>{label}</span>
    {hint&&<small>{full||row?.directDevice?hint:row?.waiting||hint}</small>}</span>
}
function Footer({children}){return <div className="srFooter">{children}</div>}
function Pair({label,children}){return <div className="srPair"><span>{label}</span><span>{children}</span></div>}
function Route({d,rule,row,preview=false,children}){
  const {title,detail,path}=describe(d.config,rule)
  const reply=rule.kind==='return', dns=rule.kind==='dns'
  return <div className="stack srSummary">
    <div><b>{title}</b><small>{detail}</small></div>
    <div className="srPath">{reply?'Служба':dns?'MultiPassport':'Сервер'}<ArrowRight size={15}/>{path}<ArrowRight size={15}/>
      {reply?'Клиент':dns?'DNS':routeName(d.config,rule.exit)}</div>
    <div className="box srParams">
      {children}
      {rule.auto&&row?.protocol&&<Pair label="Транспорт">{row.protocol.toUpperCase()} · {row.port}</Pair>}
      {row?.device&&<Pair label="Интерфейс">{media(d,row)}</Pair>}
      {!!row?.addresses?.length&&<Pair label={dns?'DNS':reply?'Роутер':'Адреса шлюза'}>{row.addresses.join(', ')}</Pair>}
      <Pair label={preview?'После применения':'Состояние'}><Status row={row} preview={preview} full/></Pair>
    </div>
  </div>
}
function Choose({d,api,onPick}){
  const [block,setBlock]=useState(null)
  const cfg=d.config, owned=d.network.legacy||{}, existing=cfg.systemRoutes||[]
  const canDNS=Object.entries(cfg.exits).some(([id,e])=>!e.httpProxy && !(owned['#dns']&&e.type==='physical') &&
    !existing.some(r=>r.kind==='dns'&&r.exit===id))
  const canVPN=Object.entries(cfg.exits).some(([id,e])=>e.type==='vpn'&&!e.httpProxy&&!owned[id]&&
    !existing.some(r=>r.kind==='gateway'&&r.exit===id&&(r.auto||e.peer)))
  useEffect(()=>{
    if(!canDNS)return
    let active=true
    api('route-options').then(data=>{if(active)setBlock(data.dnsBlock||'unknown')})
      .catch(()=>{if(active)setBlock('unknown')})
    return ()=>{active=false}
  },[canDNS,api])
  const available={gateway:canVPN,return:true,dns:canDNS&&['detected','unknown'].includes(block)}
  return <>
    <b>Что нужно настроить?</b>
    {Object.entries(tasks).filter(([key])=>available[key]).map(([key,[Icon,label,why]])=><button key={key} className="outletChoice" onClick={()=>onPick(key)}>
      <Icon size={20}/><span><b>{label}</b><small>{key==='dns'&&block==='unknown'?'Не удалось проверить блокировку. Используйте только при проблемах с DNS из-за VPN.':why}</small></span><ChevronRight size={16}/>
    </button>)}
    {canDNS&&!block&&<small role="status">Проверяем блокировку DNS…</small>}
    {canDNS&&block==='ambiguous'&&<small>DNS блокируют несколько фильтров. Для исключения нужна проверка администратора Linux.</small>}
  </>
}

function initialFields(d,kind,others,initial){
  const {exits}=d.config, owned=d.network.legacy||{}
  const eligible=Object.keys(exits).filter(k=>!exits[k].httpProxy &&
    (initial || !others.some(r=>r.kind===kind&&r.exit===k&&(kind==='dns'||r.auto||exits[k].peer))) && (kind==='gateway'
    ? exits[k].type==='vpn'&&!owned[k]
    : !(owned['#dns']&&exits[k].type==='physical')))
  const exit=initial?.exit||eligible.find(k=>!others.some(r=>r.kind===kind&&r.exit===k))||eligible[0]
  const bind=kind==='dns'&&!initial&&exits[exit]?.type==='physical'&&d.network.binding&&!d.network.binding.pin&&!d.network.binding.locked?'capture':''
  return {kind,exit,auto:initial?!!initial.auto:kind==='gateway'&&d.network.automatic&&supportsAuto(d.config,exit)&&!others.some(r=>r.kind==='gateway'&&r.exit===exit),via:initial?.via,host:initial?.host||exits[exit]?.gatewayHost||'',protocol:initial?.protocol||(kind==='gateway'&&!exits[exit]?.gatewayHost?'':'tcp'),
    port:initial?.port??(kind==='gateway'&&exits[exit]?.gatewayHost?443:''),bind,eligible}
}

function Form({d,fields:f,update,initial,others,back,check,duplicate,busy}){
  const cfg=d.config, exits=cfg.exits, e=exits[f.exit]
  const choices=keys=>keys.map(value=>({value,label:routeName(cfg,value)}))
  const gateway=f.kind==='gateway',reply=f.kind==='return', canAuto=gateway&&d.network.automatic&&supportsAuto(cfg,f.exit), auto=canAuto&&f.auto, custom=gateway&&!e?.peer&&!auto
  const parents=Object.keys(exits).filter(k=>k!==f.exit&&(exits[k].type==='physical'||initial?.via===k))
  const fixed=e?.transport||others.find(r=>r.kind==='gateway'&&r.exit===f.exit)?.via
  const via=fixed||f.via||parents.find(k=>exits[k].type==='physical')||parents[0]
  const socket=reply||custom
  const rule={kind:f.kind}
  if(initial?.disabled)rule.disabled=true
  if(!reply)rule.exit=f.exit
  if(auto)rule.auto=true
  if(socket)Object.assign(rule,{protocol:f.protocol,port:f.port})
  if(custom){
    rule.host=f.host.trim()
    if(!e?.transport)rule.via=via
  }
  const bind=physical(cfg,rule)&&!rule.disabled?f.bind:''
  const badPort=socket&&(!Number.isInteger(f.port)||f.port<1||f.port>65535)
  const badHost=custom&&!validHost(rule.host)
  const noExit=!reply&&!f.eligible.includes(f.exit)
  const invalid=badPort||(socket&&!f.protocol)||badHost||noExit||(gateway&&!via)
  const ssh=reply&&f.protocol==='tcp'&&d.sshReturn?.enabled&&f.port===d.sshReturn.port
  const dup=!invalid&&others.find(r=>ruleKey(r,cfg)===ruleKey(rule,cfg)||gateway&&r.kind==='gateway'&&r.exit===f.exit&&!rule.disabled&&!r.disabled&&(r.auto||auto))
  const disabled=busy||invalid||!!dup||ssh||(!bind&&!changeAt(initial,rule))
  function select(exit){
    const binding=d.network.binding
    update({exit,auto:supportsAuto(cfg,exit)&&!others.some(r=>r.kind==='gateway'&&r.exit===exit),via:null,host:exits[exit].gatewayHost||'',protocol:exits[exit].gatewayHost?'tcp':'',port:exits[exit].gatewayHost?443:'',bind:!physical(cfg,initial)&&exits[exit].type==='physical'&&binding&&!binding.locked&&!binding.pin?'capture':''})
  }
  return <>
    <b>{tasks[f.kind][1]}</b>
    {noExit?<Alert>Добавьте сеть в разделе «Интерфейсы».</Alert>:<>
      {!reply&&<Select label={gateway?'Какой VPN подключаем':'DNS какой сети разрешить'} data={choices(f.eligible)} value={f.exit} allowDeselect={false} onChange={select}/>}
      {gateway&&(fixed?<div className="routeReason"><b>Через {routeName(cfg,via)}</b>
        <small>{e.transport?'Путь задан в разделе «Подключения» и меняется вместе с VPN.':'Все шлюзы этого VPN используют один путь.'}</small></div>:
        parents.length?<Select label="Подключаться через" value={via} allowDeselect={false} data={choices(parents)} onChange={via=>update({via})}/>:<Alert>Добавьте сеть для доступа к VPN.</Alert>)}
      {canAuto&&<Select label="Как определить шлюз" allowDeselect={false} value={auto?'auto':'manual'}
        data={[{value:'auto',label:'Автоматически'},{value:'manual',label:'Вручную'}]}
        onChange={mode=>update({auto:mode==='auto'})}/>}
      {auto&&<small>Сервер определит адрес, протокол и порт подключённого VPN. При смене шлюза маршрут обновится, при кратком отключении сохранится до 10 минут.</small>}
      {gateway&&e.peer&&<p>Адрес из настроек VPN · {e.peer} · UDP. Только системный трафик сервера (UID 0).</p>}
      {custom&&<TextInput label="Адрес шлюза VPN" description="Домен или публичный IPv4 без https:// и порта." placeholder="vpn.example.org" maxLength={253} value={f.host}
        error={f.host&&badHost?'Проверьте адрес шлюза.':''} onChange={ev=>update({host:ev.currentTarget.value})}/>}
      {custom&&<small>Укажите протокол и порт сервера из профиля VPN. Порт сайта проверки может отличаться от порта туннеля.</small>}
      {reply&&<p>Ответы службы пойдут через физическую сеть. Укажите порт, который слушает служба на этом сервере. Проброс порта на роутере настраивается отдельно.</p>}
      {socket&&<Group grow align="start">
        <Select label="Протокол" placeholder="Выберите" data={[{value:'tcp',label:'TCP'},{value:'udp',label:'UDP'}]} value={f.protocol} allowDeselect={false} onChange={protocol=>update({protocol})}/>
        <NumberInput label={reply?'Локальный порт':'Порт VPN'} min={1} max={65535} clampBehavior="none" allowDecimal={false} allowNegative={false}
          value={f.port} placeholder="1–65535" onChange={port=>update({port})} error={badPort&&f.port!==''?'От 1 до 65535':''}/>
      </Group>}
      {f.kind==='dns'&&<small>Сервер сам определит DNS этой сети. Исключение действует только для MultiPassport.</small>}
      {physical(cfg,rule)&&!rule.disabled&&<DNSBinding binding={d.network.binding} intent={bind} choose={bind=>update({bind})}/>}
      {ssh&&<Alert color="orange">Этот порт уже обслуживает отдельная служба SSH.</Alert>}
      {dup&&<Alert color="orange">Такой маршрут уже есть. <Button size="compact-sm" variant="subtle" onClick={()=>duplicate(dup)}>Открыть маршрут</Button></Alert>}
    </>}
    {initial?.disabled&&<small>Маршрут останется выключенным.</small>}
    <small>До подтверждения на сервере ничего не изменится.</small>
    <Footer><Button variant="default" disabled={busy} onClick={back}>Назад</Button>
      <Button loading={busy} disabled={disabled} onClick={()=>check(rule,bind)}>Проверить изменения</Button></Footer>
  </>
}

function Countdown({pending,finish,busy}){
  const [left,tick]=useState(60)
  useEffect(()=>{
    const sync=()=>tick(Math.max(0,Math.ceil((pending.until-Date.now())/1000)))
    sync()
    const t=setInterval(sync,500)
    return ()=>clearInterval(t)
  },[pending.until])
  return <>
    <Alert color="orange" title="Проверьте вход с другого устройства">Откройте новое соединение со службой. Подтвердите его только после успешного входа.
      Без подтверждения сервер вернёт прежний маршрут через {left} с.</Alert>
    <Footer><Button variant="default" disabled={busy} onClick={()=>finish('rollback')}>Вернуть прежний</Button>
      <Button loading={busy} disabled={!left} onClick={()=>finish('confirm')}>Доступ работает</Button></Footer>
  </>
}

function Review({d,w,back,apply,busy}){
  const {next,checked,changes,bind}=w
  const cfg=d.config, rows=routeRows(cfg,next,checked)
  const removed=changes.some(x=>!x.rule)
  const idle=rows.some(r=>r?.waiting&&r.waiting!=='Нет блокировки DNS')
  const same=bind==='capture'&&JSON.stringify(checked.binding?.pin)===JSON.stringify(d.network.binding?.pin)&&
    changes.every(({rule,before})=>!changeAt(before,rule))
  return <>
    {changes.map(({rule,before,i},key)=>rule?<Route key={key} d={d} rule={rule} row={rows[i]} preview>
      {before&&differences(cfg,before,rule).map(([label,a,b])=>
        <Pair key={label} label={label}><del>{a}</del> → <b>{b}</b></Pair>)}
    </Route>:<div className="routeReason" key={key}><b>Удалить · {describe(cfg,before).title}</b>
      <small>{describe(cfg,before).detail}</small>
      {physical(cfg,before)&&<small>Привязка сети сохранится.</small>}</div>)}
    {bind==='capture'&&<>
      <b>Текущая сеть сервера</b><NetworkDetails pin={checked.binding.pin}/>
      {same?<Alert>Сеть уже сохранена. Менять привязку не нужно.</Alert>:
        d.network.binding.pin&&<><b>Прежняя сеть</b><NetworkDetails pin={d.network.binding.pin}/></>}
    </>}
    {bind==='clear'&&<Alert color="orange" title="Снять привязку DNS?">Исключения смогут действовать в любой физической сети сервера.</Alert>}
    {changes.some(c=>physical(cfg,c.rule))&&<small>{checked.binding?dnsScope(checked.binding.pin):'Проверьте политику Linux'}. DNS этой сети сможет видеть имена запрашиваемых сайтов.</small>}
    <div className="srPassed"><CircleCheck size={17}/>Конфликтов маршрутов не найдено</div>
    {idle&&<Alert color="orange">Есть маршруты, которые пока не смогут работать. Причины указаны в состоянии.</Alert>}
    {checked.guarded&&<Alert color="orange" title="Возможна потеря удалённого доступа">Подготовьте запасной способ входа. На подтверждение доступа будет 60 секунд, затем сервер сам вернёт прежний маршрут.</Alert>}
    {next.map((r,i)=>!changes.some(c=>c.rule===r)&&!r.disabled&&rows[i]?.waiting&&rows[i].waiting!=='Нет блокировки DNS'?
      <Pair key={i} label={describe(cfg,r).title}><Status preview row={rows[i]}/></Pair>:null)}
    <Footer><Button variant="default" disabled={busy} onClick={back}>Назад</Button>
      <Button color={removed?'red':'blue'} disabled={same} loading={busy} onClick={apply}>
        {checked.guarded?'Применить на 60 секунд':removed?'Удалить маршрут':'Сохранить и применить'}
      </Button></Footer>
  </>
}

export default function SystemRoutes({d,api,refresh,dirty,draft,setDraft,openSSH}){
  const {network:n,config:cfg,sshReturn:ssh}=d
  const original=cfg.systemRoutes||[], owned=n?.legacy||{}
  const [busy,wait]=useState(false)
  const [error,warn]=useState('')
  const page=useRef(null)
  useEffect(()=>{if(error&&page.current)page.current.scrollTop=0},[error])
  const [highlight,mark]=useState([])
  const [details,show]=useState(null)
  const w=draft||details
  const rows=routeRows(cfg,original,n)
  const suggestions=proposals(cfg,owned,original).filter(r=>!r.auto||n?.automatic)
  const pending=n?.confirmation
  const locked=!n?.available||busy||dirty||!!pending
  const stale=w&&!['done','confirm','rolled'].includes(w.view)&&(w.revision!==d.revision||w.identity!==JSON.stringify(n?.binding))
  const header={choose:'Добавить маршрут',form:w?.before?'Изменить маршрут':'Добавить маршрут',details:'Сведения о маршруте',
    batch:'Добавить несколько маршрутов',review:'Проверка изменений',done:'Результат',confirm:'Подтвердите доступ',rolled:'Прежние маршруты восстановлены',test:'Результат проверки'}
  function close(){
    if(busy)return
    setDraft(null);show(null);warn('')
  }
  function begin(view,i){
    const state={view,i,before:original[i],revision:d.revision,identity:JSON.stringify(n?.binding)}
    setDraft(null);show(state);warn('')
  }
  function edit(patch){
    setDraft({...w,...patch});show(null);warn('')
  }
  function form(kind){
    edit({view:'form',fields:initialFields(d,kind,original.filter((_,i)=>i!==w.i),w.before)})
  }
  async function check(changes,bind='',test=false){
    if(locked||stale)return
    const next=[...original]
    for(const {rule,i} of changes){if(rule)next[i]=rule;else next.splice(i,1)}
    const body={systemRoutes:next,revision:w.revision,...(bind?{bindDNS:bind}:{})}
    wait(true);warn('')
    try{
      const checked=await api('config',{...body,apply:false})
      if(!checked.reviewed||checked.rows?.length!==next.filter(r=>!r.disabled).length||
        (bind&&(!checked.binding||!!checked.binding.pin!==(bind==='capture'))))throw Error('План не подтверждён. Повторите проверку.')
      const patch={view:test?'test':'review',previous:w.view,body,checked,changes,next,bind}
      if(test)show({...w,...patch})
      else edit(patch)
    }catch(e){warn(e.message)}
    finally{wait(false)}
  }
  function single(rule,bind='',test=false){
    return check([{before:w.before,i:w.i??original.length,rule}],bind,test)
  }
  async function result(action){
    wait(true);warn('')
    try{
      const saved=action?await api('route-confirm',{id:w.confirmation.id,action}):
        await api('config',{...w.body,reviewed:w.checked.reviewed,apply:true})
      const view=saved.confirmation?'confirm':action==='rollback'?'rolled':'done'
      const fresh=await refresh(true)
      const matches=fresh&&(!w.next||view!=='done'||(
        w.next.length===(fresh.config.systemRoutes||[]).length&&
        w.next.every((r,i)=>!changeAt(r,fresh.config.systemRoutes[i]))&&
        (!w.bind||JSON.stringify(saved.binding?.pin)===JSON.stringify(fresh.network?.binding?.pin))))
      const verified=!!(matches&&fresh.network?.available&&!fresh.network.failure)
      setDraft(null)
      show({...w,view,confirmation:saved.confirmation,saved:verified?fresh.network:saved,verified})
      if(view==='done'&&verified)mark((w.changes||[]).filter(c=>c.rule).map(c=>c.i))
    }catch(e){
      warn(e.message)
      if(!action){
        if(w.previous==='details'){setDraft(null);show({...w,view:'details'})}
        else setDraft({...w,view:w.previous})
      }
      await refresh(true)
    }finally{wait(false)}
  }
  const back=()=>w.before?begin('details',w.i):begin('choose')
  const selectBatch=()=>begin('batch')
  const heading=w&&header[w.view]
  const step=w&&!w.before&&({choose:1,form:2,batch:2,review:3})[w.view]
  const rule=w?.before
  const state=w?.view==='details'||w?.view==='test'
  const changes=w?.changes||[]
  const resultRows=w?.next?routeRows(cfg,w.next,w.saved):[]
  const selected=w?.picked||suggestions.slice(0,16-original.length)
  const pin=n?.binding?.pin
  const unavailable=!n?.available
  const timedOut=w?.view==='confirm'&&!busy&&(pending?pending.id!==w.confirmation.id:w.verified)
  return <>
    <div className="heading srHeading">
      <div><h1>Системные маршруты</h1><p>Пути сервера к VPN и локальным службам. Сайты и приложения настраиваются в разделе «Правила».</p></div>
      {!unavailable&&<Button leftSection={<Plus size={16}/>} disabled={locked||original.length>=16} onClick={()=>begin('choose')}>Добавить маршрут</Button>}
    </div>
    {unavailable?<Alert color="orange" title="Нет связи с помощником маршрутов">
      Проверьте работу службы. Для первого запуска выполните от владельца профиля на сервере
      <code className="srCommand">multipassport enable-network</code>Подтвердите запрос Linux и обновите страницу.
      {n?.failure&&<small>{n.failure}</small>}
    </Alert>:n.failure&&<Alert color="orange" title="Не удалось обновить маршруты">{n.failure}</Alert>}
    {n?.available&&!n.automatic&&<Alert color="orange">Для автоматического определения шлюзов нужен новый сетевой помощник. После обновления пакета перезапустите его на сервере.</Alert>}
    {dirty&&<Alert>Сначала сохраните или отмените изменения профиля в верхней панели.</Alert>}
    {pending&&<Alert color="orange" title="Временное изменение доступа">В таблице сохранённые настройки. Без подтверждения сервер вернёт их автоматически.
      <Button variant="subtle" onClick={()=>show({view:'confirm',confirmation:pending,verified:true})}>Проверить доступ</Button></Alert>}
    {original.length?<section className="box srList" aria-label="Маршруты сервера">
      <div className="srRow listHead"><span>Назначение</span><span>Через что</span><span>Состояние маршрута</span></div>
      {original.map((r,i)=>{
        const {title,detail,path}=describe(cfg,r)
        const Icon=tasks[r.kind][0],row=rows[i]
        const secondary=[media(d,row),r.auto&&row?.protocol&&[row.addresses?.join(', '),row.protocol.toUpperCase(),row.port].join(' '),r.kind==='dns'&&row?.addresses?.join(', ')].filter(Boolean).join(' · ')
        return <button key={i} className={'srRow plain'+(highlight.includes(i)?' srFresh':'')} disabled={busy} onClick={()=>begin('details',i)}>
          <span className="line"><span className="glyph blue"><Icon size={19}/></span>
            <span><b>{title}</b><small>{physical(cfg,r)&&n?.binding?dnsScope(pin):detail}</small></span></span>
          <span className="srVia"><span>Через </span>{path}{secondary&&<small>{secondary}</small>}</span>
          <Status row={row}/><ChevronRight size={17}/>
        </button>
      })}
    </section>:!unavailable&&<section className="box srEmpty"><b>Системных маршрутов пока нет</b>
      <p>Для VPN с обнаруженной службой можно включить автоматический маршрут. Остальные подключения используют настройки Linux.</p>
      {!!suggestions.length&&<Button disabled={locked} variant="light" onClick={selectBatch}>Подобрать из подключений</Button>}
    </section>}
    {original.length>=16&&<small>Достигнут предел в 16 маршрутов. Чтобы добавить новый, удалите ненужный.</small>}
    {(!!Object.keys(owned).length||ssh?.configured)&&<section className="box srLegacy">
      <b>Отдельные службы</b><small>У этих маршрутов свои настройки. Повторно добавлять их не нужно.</small>
      {Object.entries(owned).map(([id,v])=><div key={id}>{id==='#dns'?v:routeName(cfg,id)+' · '+v}</div>)}
      {ssh?.configured&&<Button variant="default" size="xs" disabled={!!draft||busy||dirty||!!pending} onClick={openSSH}>
        Обратный маршрут SSH · {!ssh.available?'Нет связи':!ssh.configured?'Не настроен':'TCP '+ssh.port+' · '+(ssh.active?'Активен':'Ожидание')}
      </Button>}
    </section>}

    <Drawer classNames={{content:'srWizard',body:'srWizardBody'}} position="right" size={510} title={heading} opened={!!w}
      onClose={close} closeOnClickOutside={false} closeOnEscape={!busy} withCloseButton={!busy}>
      {w&&<div className="srPage" ref={page} key={w.view}>
        <WizardSteps step={step} labels={['Задача','Параметры','Проверка']}/>
        {error&&<Alert role="alert" color="red" title="Не удалось завершить действие">{error}</Alert>}
        {stale?<Alert color="orange">Профиль или привязка изменились. Закройте окно и повторите настройку с актуальными данными.</Alert>:
         w.view==='confirm'?timedOut?<Alert>Проверка завершена. Проверьте текущее состояние в списке.</Alert>:
          <Countdown pending={w.confirmation} busy={busy} finish={result}/>:
         w.view==='done'||w.view==='rolled'?<>
          <div className="srSuccess"><CircleCheck size={32}/><b>{w.view==='rolled'?'Изменения отменены':
            !changes.length?'Доступ подтверждён':changes.every(c=>!c.rule)?'Маршрут удалён':
            changes.length>1?'Маршруты сохранены':changes[0].rule.disabled?'Маршрут сохранён и выключен':
            changes[0].before?.disabled?'Маршрут включён':'Маршрут сохранён'}</b></div>
          {!w.verified&&<Alert color="orange">Сервер принял изменения, но подтвердить текущее состояние не удалось. Обновите список маршрутов.</Alert>}
          {w.verified&&w.view==='done'&&changes.map(({i,rule,before})=>rule?
            <Route d={d} rule={rule} key={i} row={resultRows[i]}/>:
            <p key={i}>{describe(cfg,before).title} · {describe(cfg,before).detail}</p>)}
          {w.verified&&w.view==='done'&&w.bind&&<small>{dnsScope(w.saved.binding?.pin)}</small>}
          <Footer><Button variant="subtle" disabled={locked||original.length>=16} onClick={()=>begin('choose')}>Добавить ещё</Button>
            <Button onClick={close}>Готово</Button></Footer>
         </>:state?<>
          <Route d={d} rule={rule} row={w.view==='test'?routeRows(cfg,original,w.checked)[w.i]:rows[w.i]} preview={w.view==='test'}/>
          {w.view==='test'?<>
            <small>Проверен текущий план без изменения сервера. Сайты и службы проверяются отдельно.</small>
            <Footer><Button variant="default" onClick={back}>Назад</Button><Button onClick={close}>Готово</Button></Footer>
          </>:<>
            <p>{describe(cfg,rule).effect}</p>
            {physical(cfg,rule)&&n?.binding&&<>
              <b>{dnsScope(pin)}</b><NetworkDetails pin={pin}/>
              {n.binding.locked&&<small>Чтобы передать управление панели, выполните на сервере <code>multipassport manage-dns</code>.</small>}
            </>}
            {!unavailable&&<>
              <Switch label="Использовать маршрут" checked={!rule.disabled} disabled={locked}
                onChange={()=>{const next={...rule};if(next.disabled)delete next.disabled;else next.disabled=true;single(next)}}/>
              <small>Выключенный маршрут сохраняется. Linux продолжит выбирать путь по собственным правилам.</small>
              <Button variant="subtle" color="red" leftSection={<Trash2 size={16}/>} disabled={locked} onClick={()=>single(null)}>Удалить маршрут</Button>
              <Footer><Button variant="default" disabled={locked||rule.disabled} loading={busy} onClick={()=>single(rule,'',true)}>Проверить ещё раз</Button>
                <Button disabled={locked} onClick={()=>form(rule.kind)}>{physical(cfg,rule)?'Настроить DNS':'Изменить маршрут'}</Button></Footer>
            </>}
          </>}
         </>:locked&&!busy?<Alert>Проверьте состояние помощника и профиля.</Alert>:
         w.view==='choose'?<>
           <Choose d={d} api={api} onPick={form}/>
           {!!suggestions.length&&<Button variant="light" onClick={selectBatch}>Добавить из подключений · {suggestions.length}</Button>}
           <Footer><Button variant="default" onClick={close}>Отмена</Button></Footer>
         </>:w.view==='batch'?<>
           <p>Шлюзы из подключений. Проверьте адреса и оставьте нужные маршруты.</p>
           {suggestions.map(r=><Checkbox key={r.exit} label={describe(cfg,r).title} description={describe(cfg,r).detail+' → '+describe(cfg,r).path}
             checked={selected.some(v=>v.exit===r.exit)} onChange={ev=>edit({picked:ev.currentTarget.checked?[...selected,r]:selected.filter(x=>x.exit!==r.exit)})}/>)}
           <Footer><Button variant="default" disabled={busy} onClick={back}>Назад</Button>
             <Button loading={busy} disabled={!selected.length||original.length+selected.length>16}
               onClick={()=>check(selected.map((rule,j)=>({rule,i:original.length+j})))}>Проверить изменения</Button></Footer>
         </>:w.view==='review'?<Review d={d} w={w} busy={busy} back={()=>w.previous==='details'?back():edit({view:w.previous})} apply={()=>result()}/>:
           <Form d={d} fields={w.fields} initial={rule} update={patch=>edit({fields:{...w.fields,...patch}})}
             others={original.filter((_,i)=>i!==w.i)} back={back} check={single} busy={busy}
             duplicate={r=>begin('details',original.indexOf(r))}/>}
      </div>}
    </Drawer>
  </>
}
