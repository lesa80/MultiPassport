import {Help} from './help/Guide.jsx'
import React,{useEffect,useState} from 'react'
import {Alert,Button,Loader,NumberInput,Select,Switch,TextInput} from '@mantine/core'
import {Shield,RefreshCw,Check} from 'lucide-react'
import {WizardSteps} from './SetupDrawer'
import {InterfaceMap} from './InterfaceMap'

const keyOf=r=>r.autoLink||'device:'+r.device
const emptyGateway={host:'',protocol:'',port:''}
const labels=['Интерфейсы','Маршруты','Проверка','Итог']
export default function FirstRun({d,api,leave}){
  const [step,setStep]=useState(1),[rows,setRows]=useState([]),[pick,select]=useState('')
  const [probe,setProbe]=useState(d.config.exits.direct?.probe||'')
  const [busy,B]=useState(false),[error,E]=useState(''),[review,show]=useState(null)
  const [skipSites,skip]=useState(false)
  const [now,tick]=useState(Date.now)
  const trial=review?.confirmation
  const seconds=trial?Math.max(0,Math.ceil((trial.until-now)/1000)):0
  const selected=rows.find(r=>keyOf(r)===pick)
  const selectedRows=rows.filter(r=>r.enabled)
  const physical=d.exits.find(r=>r.id==='direct')?.devices?.[0]
  const storage='mp-setup-'+d.revision
  const request={revision:d.revision,probe,skipSites:skipSites&&!selectedRows.some(r=>r.gateway),interfaces:selectedRows.map(r=>({
    name:r.name,device:r.device,autoLink:r.autoLink,physical:!!r.physical,probe:r.probe,
    autoGateway:!!r.gateway?.auto,gateway:r.gateway?.auto?undefined:r.gateway||undefined
  }))}
  async function run(fn){
    B(true);E('')
    try{await fn()}catch(err){E(err.message)}finally{B(false)}
  }
  function scan(){
    run(async()=>{
      const found=await api('setup',{action:'discover'})
      let draft
      try{draft=JSON.parse(sessionStorage.getItem(storage))}catch{}
      if(!rows.length&&draft?.probe)setProbe(draft.probe)
      const next=found.map(r=>{
        const before=rows.find(o=>keyOf(o)===keyOf(r))||draft?.rows?.find(o=>o.key===keyOf(r))
        return {...r,name:before?.name??r.name,enabled:before?.enabled??!!r.autoLink,
          probe:before?.probe||probe,gateway:before?before.gateway:(r.physical&&d.network?.automatic?{auto:true}:null)}
      })
      setRows(next);select(keyOf(next[0]||{device:''}))
    })
  }
  useEffect(()=>{scan()},[])
  useEffect(()=>{
    if(rows.length)try{sessionStorage.setItem(storage,JSON.stringify({probe,rows:rows.map(r=>({key:keyOf(r),name:r.name,enabled:r.enabled,probe:r.probe,gateway:r.gateway}))}))}catch{}
  },[rows,probe])
  useEffect(()=>{
    if(!trial)return
    const timer=setInterval(()=>tick(Date.now()),500)
    return ()=>clearInterval(timer)
  },[trial])
  const change=(row,patch)=>setRows(rows.map(r=>r===row?{...r,...patch}:r))
  const check=()=>run(async()=>{
    const result=await api('setup',{...request,action:'preview'})
    show(result);setStep(3)
  })
  const test=()=>run(async()=>{
    const result=await api('setup',{...request,action:'test',reviewed:review.reviewed})
    tick(Date.now());show(result)
  })
  const back=()=>run(async()=>{
    if(trial&&seconds)await api('route-confirm',{action:'rollback',id:trial.id})
    show(null);setStep(2)
  })
  const finish=()=>run(async()=>{
    await api('route-confirm',{action:'confirm',id:trial.id})
    sessionStorage.removeItem(storage);setStep(4)
  })
  const waiting=d.network?.confirmation&&!trial&&step!==4
  const routes=selectedRows.filter(r=>r.gateway)
  return <section className="ifWelcome">
    <header><h2>MultiPassport · {d.serverInfo?.name||d.host}</h2><small>{d.pairAddress}</small><Help page="start"/></header>
    <WizardSteps step={step} labels={labels}/>
    {step===1&&<>
      <h1>Какие интерфейсы использовать?</h1>
      <div className="ifBetween"><p>Подключите нужные VPN на сервере и проверьте найденные сети.</p>
        <Button variant="default" size="xs" disabled={busy} leftSection={<RefreshCw size={15}/>} onClick={scan}>Обновить список</Button></div>
      <InterfaceMap source={d.host||'Сервер'} network={<span><b>Авто</b><small>{physical||'Нет сети'}</small></span>}>
        {rows.map(r=><button className="ifNode" key={keyOf(r)} data-edge={r.enabled?'queue':'deny'}
          data-parent={r.physical?'base':'server'} aria-pressed={selected===r} onClick={()=>select(keyOf(r))}>
          <Shield size={17}/><span><b>{r.name||r.device}</b><small>{r.device} · {r.enabled?'Выбран':'Пропущен'}</small></span>{r.enabled&&<Check size={16}/>}
        </button>)}
        {!rows.length&&<div className="ifNode">{busy?<Loader size="xs"/>:'Можно продолжить без VPN'}</div>}
      </InterfaceMap>
      {selected&&<div className="ifStack">
        <div className="ifBetween"><b>{selected.device} · {selected.autoLink?'Автоматическая привязка':'Подтвердите вручную'}</b>
          <Switch checked={selected.enabled} onChange={e=>change(selected,{enabled:e.currentTarget.checked})} label="Использовать интерфейс"/></div>
        <small>{selected.autoLink?'Системная привязка · '+selected.autoLink+'. Изменение IP не сбросит правила.':'Стабильный владелец не найден. Привязка по имени может выбрать другой туннель после перезагрузки.'} {selected.warning}</small>
        {selected.enabled&&<TextInput label="Название интерфейса" maxLength={80} value={selected.name} onChange={e=>change(selected,{name:e.currentTarget.value})}/>}
      </div>}
      <small>Линия от сервера к VPN означает, что транспорт выбирает система. Линия от «Авто» означает, что для VPN требуется физическая сеть.</small>
      <small>Физическая сеть выбирается автоматически. VPN добавятся в список интерфейсов без изменения общей очереди.</small>
    </>}
    {step===2&&<>
      <h1>Маршруты и проверочные адреса</h1>
      <p>Для VPN с известной службой сервер сам найдёт шлюз и направит соединение через кабель или Wi-Fi. Проверьте план перед сохранением.</p>
      <div className="ifReport ifStack"><b>Авто · {physical||'Нет сети'}</b>
        <small>DNS · {d.dns?.direct?.join(', ')||'Не определён'} · {d.network?.available?'Помощник маршрутов готов':'Помощник недоступен'}</small>
        <TextInput label="HTTPS-адрес для проверки сети" value={probe} onChange={e=>setProbe(e.currentTarget.value)}/>
      </div>
      {selectedRows.map(r=><div className="ifStack ifReport" key={keyOf(r)}>
        <div className="ifBetween"><b>{r.name}</b><small>{r.physical?(r.directVerified?'Подтверждена физическая сеть':'Требуется физическая сеть · проверьте шлюз'):'Транспорт определяет система'}</small></div>
        <TextInput label="Проверочный сайт" description="Для закрытой сети укажите доступный через неё HTTPS-сайт." value={r.probe} onChange={e=>change(r,{probe:e.currentTarget.value})}/>
        <Select label="Маршрут к шлюзу VPN" allowDeselect={false} disabled={!d.network?.available&&!r.gateway}
          value={r.gateway?.auto?'auto':r.gateway?'manual':'off'}
          data={[...(r.physical&&d.network?.automatic?[{value:'auto',label:'Автоматически'}]:[]),{value:'manual',label:'Указать шлюз вручную'},{value:'off',label:'Не создавать маршрут'}]}
          onChange={mode=>change(r,{gateway:mode==='auto'?{auto:true}:mode==='manual'?{...(r.endpoint||emptyGateway)}:null})}/>
        {r.gateway?.auto&&<small>Оставьте VPN включённым. При смене сервера VPN маршрут обновится автоматически.</small>}
        {r.gateway&&!r.gateway.auto&&<>
          <small>{r.endpoint?'Предложен адрес активного соединения службы. Сверьте с профилем VPN.':'Скопируйте публичный адрес, протокол и порт из профиля VPN.'} Если сервер меняет IP, используйте его домен или отключите закрепление. Адрес туннеля сюда не подходит.</small>
          <div className="ifField">
            <TextInput label="Домен или IPv4 шлюза" value={r.gateway.host} onChange={e=>change(r,{gateway:{...r.gateway,host:e.currentTarget.value}})}/>
            <Select label="Протокол" value={r.gateway.protocol} data={['udp','tcp']} onChange={protocol=>change(r,{gateway:{...r.gateway,protocol}})}/>
            <NumberInput label="Порт" min={1} max={65535} allowDecimal={false} value={r.gateway.port} onChange={port=>change(r,{gateway:{...r.gateway,port}})}/>
          </div>
        </>}
      </div>)}
      {!routes.length&&<Switch checked={skipSites} label="Отложить проверку сайтов" description="Проверим только наличие интерфейсов. Проверить DNS и HTTPS можно будет в диагностике." onChange={e=>skip(e.currentTarget.checked)}/>}
      <small>Сервер сохранит настройки DNS, SSH и фильтрации. Проверка сайта выполняется только через выбранный выход.</small>
    </>}
    {step===3&&<>
      <h1>Проверка перед сохранением</h1>
      {routes.map((r,i)=>{
        const row=review.routes[i]
        return <div key={keyOf(r)} className="ifReport">{r.name} · {r.gateway.auto?'Автоматически':r.gateway.host} · {row.device} → {row.addresses.join(', ')} · {(row.protocol||r.gateway.protocol)?.toUpperCase()} {row.port||r.gateway.port}</div>
      })}
      {!routes.length&&<p>Дополнительные системные маршруты не требуются.</p>}
      {!review.checks&&<p>{request.skipSites?'Проверим только интерфейсы. ':'Проверим интерфейсы, DNS и HTTPS. '}{routes.length>0?'Маршруты будут действовать до подтверждения, максимум минуту. При потере связи сервер отменит их.':''}</p>}
      {review.checks?.map(row=><div key={row.name} className="ifReport">
        <b>{row.name} · {row.device}</b><small>DNS сети · {row.dns?.join(', ')||'Не определён'}</small>
        <span className={row.error?'ifFailure':'ifSuccess'}>{row.error||row.https}</span>
      </div>)}
      {review.checks&&!trial&&<Alert color="orange">Проверка не прошла. Изменения отменены. Проверьте адреса или пропустите недоступный VPN.</Alert>}
      {trial&&<Alert color={seconds?'blue':'orange'}>{seconds?'Панель доступна. Подтвердите настройки за '+seconds+' с.':'Время вышло. Повторите проверку.'}</Alert>}
      {request.skipSites?<small>DNS и HTTPS не проверялись.</small>:<small>HTTP-ответ подтверждает связь с сайтом. Для входа на сайт могут понадобиться дополнительные права.</small>}
    </>}
    {step===4&&<>
      <h1>Сервер готов</h1><p>Доступные интерфейсы · {['Физическая сеть',...selectedRows.map(r=>r.name)].join(', ')}</p>
      <p>Для запросов вне правил сохранена общая очередь. Выдайте устройству доступ или добавьте правило.</p>
    </>}
    {error&&<Alert role="alert" color="red">{error}</Alert>}
    {waiting&&<Alert color="orange">На сервере идёт временная проверка. Дождитесь её завершения или отмените её в разделе системных маршрутов.</Alert>}
    <footer>
      {step===1&&<><Button variant="subtle" disabled={busy} onClick={()=>leave('diagram')}>Настроить позже</Button>
        <Button loading={busy} disabled={!!waiting||selectedRows.some(r=>!r.name.trim())} onClick={()=>setStep(2)}>К маршрутам</Button></>}
      {step===2&&<><Button variant="default" disabled={busy} onClick={()=>setStep(1)}>Назад</Button>
        <Button loading={busy} disabled={!probe.trim()||routes.some(r=>!r.gateway.auto&&(!r.gateway.host.trim()||!r.gateway.protocol||!r.gateway.port))} onClick={check}>Посмотреть план</Button></>}
      {step===3&&<><Button variant="default" disabled={busy} onClick={back}>Назад</Button>
        {!trial?<Button loading={busy} onClick={test}>{review.checks?'Повторить проверку':'Проверить связь'}</Button>:
          <Button loading={busy} disabled={!seconds} onClick={finish}>Сохранить и завершить</Button>}</>}
      {step===4&&<><Button variant="subtle" onClick={()=>leave('diagram')}>Открыть схему</Button><div className="ifRow">
        <Button variant="default" onClick={()=>leave('rules',true)}>Создать правило</Button>
        <Button disabled={!d.pairEnabled} onClick={()=>leave('clients',true)}>Добавить устройство</Button></div></>}
    </footer>
  </section>
}
