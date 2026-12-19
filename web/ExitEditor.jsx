import {SetupDrawer} from './SetupDrawer.jsx'
import React, {useEffect, useState} from 'react'
import {Alert, Button, Loader, SegmentedControl, TextInput} from '@mantine/core'
import {ChevronRight, Plus, RefreshCw, Shield, Trash2} from 'lucide-react'
import {ReviewActions,wantsReview} from './ReviewActions.jsx'
import {dependencies,kindOf,outletDraft} from './outlets.mjs'

function Choices({api,cfg,d,choose}) {
  const [list,setList]=useState(null)
  const [error,setError]=useState('')
  const [attempt,retry]=useState(0)
  useEffect(()=>{
    let active=true
    setList(null)
    setError('')
    api('config',{discoverExits:true}).then(rows=>{if(active)setList(rows)})
      .catch(e=>{if(active)setError(e.message)})
    return ()=>{active=false}
  },[attempt])
  const loading=!list&&!error
  return <div className="stack">
    <p>Выберите действующий туннель. Если его нет в списке, подключите VPN на сервере и обновите список.</p>
    <div className="line"><b>На сервере</b><span className="spacer"/>
      <Button size="xs" variant="subtle" disabled={loading} leftSection={<RefreshCw size={14}/>} onClick={()=>retry(attempt+1)}>Обновить</Button>
    </div>
    {loading&&<div className="line"><Loader size="xs"/>Поиск VPN…</div>}
    {error&&<Alert color="orange">{error}</Alert>}
    {list?.length===0&&<small>Нет активных туннелей.</small>}
    {list?.map(item=>{
      const used=Object.entries(cfg.exits).some(([id,e])=>{
        return item.autoLink && item.autoLink===e.autoLink ||
          item.autoLink && item.unit && item.unit===e.service ||
          item.device && (item.device===e.device || d.exits?.find(row=>row.id===id)?.devices?.includes(item.device)) ||
          item.address && item.address===e.address
      })
      return <button key={item.device} className="outletChoice" disabled={!!used} onClick={()=>choose(item)}>
        <Shield size={20}/><span><b>{item.name}</b>
        <small>{[item.device!==item.name&&item.device,item.address,used?'Уже добавлен':item.autoLink?'Автоматически':'Вручную'].filter(Boolean).join(' · ')}</small></span>
        {!used&&<ChevronRight size={17}/>}
      </button>
    })}
    <Button variant="default" leftSection={<Plus size={16}/>} onClick={()=>choose({kind:'manual'})}>Указать вручную</Button>
  </div>
}

function Editor({id,cfg,d,patch,initial,back,close}) {
  const old=cfg.exits[id]
  const existing=initial?.kind || cfg.exitEdits?.[id]?.kind || kindOf(old)
  const [mode,selectMode]=useState(existing==='auto'?'auto':old?.address?'address':'device')
  const kind=mode==='auto'?'auto':existing==='auto'?'manual':existing
  const byAddress=mode==='address'
  const managedDevice=!!old?.verifyPeerLog&&!!old?.device
  const managedAddress=!!old?.service&&!!old?.address&&kind!=='auto'
  const owner=d.exits?.find(row=>row.id===id)?.observed?.unit
  const identity=initial?.autoLink||old?.autoLink||(owner&&existing==='manual'?'unit:'+owner:null)
  const current=d.exits?.find(row=>row.id===id)?.devices?.[0]
  const [value,set]=useState({
    name:old?cfg.routing.names[id]:initial.name||'',
    device:old?.device||initial?.device||current||'',
    address:old?.address||initial?.address||'',
    peer:old?.peer||initial?.peer||'',
    probe:old?.probe||'https://example.org/'
  })
  const [remove,ask]=useState(false)
  const [error,warn]=useState('')
  const locked=!!old?.gatewayHost || !!id&&id===d.peerRoute?.id
  const {blocked,affected}=dependencies(cfg,id)
  const field=(key,label,props={})=><TextInput required label={label} {...props} value={value[key]}
      onChange={ev=>{set({...value,[key]:ev.currentTarget.value});warn('')}}/>
  function submit(ev) {
    ev.preventDefault()
    try {
      const form=Object.fromEntries(Object.entries(value).map(([k,v])=>[k,v.trim()]))
      if(!remove){
        if(!form.name)throw Error('Укажите название')
        const url=new URL(form.probe)
        if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash)throw Error('Укажите HTTPS-адрес без параметров и логина')
        if(kind==='auto'){
          form.autoLink=identity
          form.physical=old?!!old.transport:!!initial.physical
        }
        if(kind==='manual') form[byAddress?'device':'address']=''
        if((kind==='manual'&&!byAddress||managedDevice)&&(form.device==='lo'||!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/.test(form.device)))throw Error('Проверьте имя интерфейса Linux')
        const ip=managedDevice?form.peer:managedAddress||kind==='manual'&&byAddress?form.address:null
        if(ip!==null && (ip.split('.').length!==4||ip.split('.').some(x=>!/^\d{1,3}$/.test(x)||Number(x)>255)))throw Error('Проверьте IPv4')
      }
      patch(outletDraft(cfg,d.config,id,remove?null:{...form,kind}),wantsReview(ev),close)
    } catch(e) {warn(e instanceof TypeError?'Проверьте адрес сайта':e.message)}
  }
  return <form className="stack" onSubmit={submit}>
    {remove?<Alert color="red" title={'Удалить выход «'+value.name+'»?'}>
      {affected.length>0&&<p>Удалятся также неиспользуемые маршруты · {affected.map(k=>cfg.routing.names[k]).join(', ')}</p>}
      VPN останется на сервере. Удаление вступит в силу после применения черновика.
    </Alert>:<>
      {field('name','Название',{maxLength:80,autoFocus:true})}
      {old?.nmConnection&&<small>Интерфейс определяется через NetworkManager. Сохраняется проверка прямого подключения к шлюзу.</small>}
      {old?.service&&kind!=='auto'&&<small>Служба · {old.service}</small>}
      {initial?.warning&&<Alert color="orange">{initial.warning}</Alert>}
      {(existing==='manual'||existing==='auto')&&<>
        {(existing!=='auto'||!old?.transport)&&<SegmentedControl fullWidth aria-label="Привязка туннеля"
          data={[...(identity?[{value:'auto',label:'Автоматически'}]:[]),{value:'device',label:'Интерфейс'},{value:'address',label:'IPv4'}]}
          value={mode} onChange={selectMode}/>}
        {mode==='auto'?<>
          <div><b>{identity.startsWith('unit:')?'Служба':'Профиль NetworkManager'}</b>
            <div>{identity.replace(/^(unit|nm):/,'')}</div>
            <small>{[current||initial?.device||'Нет активного туннеля', initial?.address].filter(Boolean).join(' · ')}</small>
          </div>
          {!old&&initial?.physical&&d.network?.automatic&&<small>Маршрут до шлюза создастся автоматически. Изменить его или отключить можно в разделе «Системные маршруты».</small>}
          {!old&&initial?.physical&&!d.network?.automatic&&<small>Автоматический маршрут недоступен. Проверьте сетевой помощник в разделе «Системные маршруты».</small>}
          <small>При переподключении сервер сам найдёт туннель и его DNS. Если совпадений несколько, подключение останется недоступным.</small>
        </>:<small>{byAddress?'Используйте локальный IPv4 туннеля. При смене адреса обновите привязку.':'Выбирайте постоянное имя. Номер tun может достаться другому VPN.'}</small>}
      </>}
      {(kind==='manual'&&!byAddress||managedDevice)&&field('device','Интерфейс Linux',{placeholder:'wg0',maxLength:15,disabled:locked})}
      {(kind==='manual'&&byAddress||managedAddress)&&field('address','IPv4 туннеля',{placeholder:'10.0.0.2'})}
      {managedDevice&&field('peer','IPv4 сервера VPN',{disabled:locked,description:'Сверяется с последним шлюзом в журнале службы.'})}
      {field('probe','Адрес для проверки',{type:'url',placeholder:'https://example.org/',description:'Сайт, доступный через этот выход по HTTPS'})}
      {!old&&<small>Подключение появится в списке для правил. Общая очередь останется прежней.</small>}
      {locked&&<small>Привязкой управляет системная служба.</small>}
    </>}
    {error&&<Alert color="red">{error}</Alert>}
    <div className="line wrap">
      {old?.type==='vpn'&&!locked&&!remove&&<Button variant="subtle" color="red" disabled={!!blocked} leftSection={<Trash2 size={14}/>} onClick={()=>ask(true)}>Удалить</Button>}
      <span className="spacer"/>
      <Button variant="default" onClick={remove?()=>ask(false):old?close:back}>{old&&!remove?'Отмена':'Назад'}</Button>
      {remove&&<Button type="submit" color="red">Удалить из черновика</Button>}
    </div>
    {!remove&&<ReviewActions/>}
    {old?.type==='vpn'&&!locked&&blocked&&<small>Для удаления сначала измените подключения или зависимые выходы · {blocked}</small>}
  </form>
}

export default function ExitEditor({id,close,...props}) {
  const [initial,choose]=useState(null)
  return <SetupDrawer opened reviewable onClose={close} step={id||initial?2:1} labels={['Туннель','Параметры','Проверка']} title={id?'Изменить выход':'Добавить подключение'}>
    {id||initial ? <Editor {...props} id={id} initial={initial} back={()=>choose(null)} close={close}/>
      :<Choices {...props} choose={choose}/>}
  </SetupDrawer>
}
