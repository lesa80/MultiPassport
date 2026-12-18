import React, {useEffect, useState} from 'react'
import {Alert, Button, Drawer, Loader, SegmentedControl, TextInput} from '@mantine/core'
import {ChevronRight, Plus, RefreshCw, Shield, Trash2} from 'lucide-react'
import {dependencies,kindOf,outletDraft} from './outlets.mjs'

function Choices({api,cfg,choose}) {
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
    <div className="line"><b>На сервере</b><span className="spacer"/>
      <Button size="xs" variant="subtle" disabled={loading} leftSection={<RefreshCw size={14}/>} onClick={()=>retry(attempt+1)}>Обновить</Button>
    </div>
    {loading&&<div className="line"><Loader size="xs"/>Поиск VPN…</div>}
    {error&&<Alert color="orange">{error}</Alert>}
    {list?.length===0&&<small>VPN не найдены. Подключите туннель и обновите список или укажите интерфейс вручную.</small>}
    {list?.map(item=>{
      const used=Object.entries(cfg.exits).some(([id,e])=>{
        const kind=cfg.exitEdits?.[id]?.kind || kindOf(e)
        return kind===item.kind && kind!=='manual' || item.device && item.device===e.device || item.address && item.address===e.address
      })
      return <button key={item.kind+item.name} className="outletChoice" disabled={used} onClick={()=>choose(item)}>
        <Shield size={20}/><span><b>{item.name}</b><small>{used?'Уже добавлен':item.device?'Интерфейс · '+item.device:'Установлен · туннель не обнаружен'}</small></span>
        {!used&&<ChevronRight size={17}/>}
      </button>
    })}
    <Button variant="default" leftSection={<Plus size={16}/>} onClick={()=>choose({kind:'manual'})}>Указать вручную</Button>
  </div>
}

function Editor({id,cfg,d,patch,initial,back,close}) {
  const old=cfg.exits[id]
  const kind=initial?.kind || cfg.exitEdits?.[id]?.kind || kindOf(old)
  const [value,set]=useState({
    name:old?cfg.routing.names[id]:initial.name||'',
    device:old?.device||initial?.device||(kind==='amnezia'?'amn0':''),
    address:old?.address||initial?.address||'',
    peer:old?.peer||initial?.peer||'',
    probe:old?.probe||'https://example.org/'
  })
  const [byAddress,mode]=useState(!!old?.address)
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
        if(kind==='manual') form[byAddress?'device':'address']=''
        if((kind==='manual'&&!byAddress||kind==='amnezia')&&(form.device==='lo'||!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/.test(form.device)))throw Error('Проверьте имя интерфейса Linux')
        const ip=kind==='amnezia'?form.peer:kind==='sota'||kind==='manual'&&byAddress?form.address:null
        if(ip!==null && (ip.split('.').length!==4||ip.split('.').some(x=>!/^\d{1,3}$/.test(x)||Number(x)>255)))throw Error('Проверьте IPv4')
      }
      patch(outletDraft(cfg,d.config,id,remove?null:{...form,kind}))
      close()
    } catch(e) {warn(e instanceof TypeError?'Проверьте адрес сайта':e.message)}
  }
  return <form className="stack" onSubmit={submit}>
    {remove?<Alert color="red" title={'Удалить выход «'+value.name+'»?'}>
      {affected.length>0&&<p>Удалятся также неиспользуемые цепочки · {affected.map(k=>cfg.routing.names[k]).join(', ')}</p>}
      VPN останется на сервере. Удаление вступит в силу после применения черновика.
    </Alert>:<>
      {field('name','Название',{maxLength:80,autoFocus:true})}
      {kind==='ngate'&&<small>NetworkManager определит туннель NGate даже при смене номера интерфейса. Сервер проверит прямое подключение к шлюзу.</small>}
      {kind==='manual'&&<>
        <SegmentedControl fullWidth data={[{value:'device',label:'Интерфейс'},{value:'address',label:'IPv4 туннеля'}]}
          value={byAddress?'address':'device'} onChange={v=>mode(v==='address')}/>
        <small>Для самостоятельного туннеля выберите стабильное имя или адрес. Номера tun0 и tun1 могут меняться.</small>
      </>}
      {(kind==='manual'&&!byAddress||kind==='amnezia')&&field('device','Интерфейс Linux',{placeholder:'wg0',maxLength:15,disabled:locked})}
      {(kind==='sota'||kind==='manual'&&byAddress)&&field('address','IPv4 туннеля',{placeholder:'10.0.0.2',description:kind==='sota'?'Проверьте адрес SOTA в режиме Tunnel. Номер tun может меняться.':undefined})}
      {kind==='amnezia'&&field('peer','IPv4 сервера Amnezia',{disabled:locked,description:initial&&!initial.peer?'Подключите Amnezia один раз и обновите список или укажите адрес узла.':'Сверяется с последним шлюзом в журнале службы. При смене узла обновите адрес.'})}
      {field('probe','Адрес для проверки',{type:'url',placeholder:'https://example.org/',description:'Сайт, доступный через этот выход по HTTPS'})}
      {!old&&<small>В «Цепочках» появится {kind==='manual'?'отдельная цепочка':'цепочка от физической сети до VPN'}. Чтобы направить через неё трафик, добавьте её в группу.</small>}
      {locked&&<small>Привязкой управляет системная служба.</small>}
    </>}
    {error&&<Alert color="red">{error}</Alert>}
    <div className="line wrap">
      {old?.type==='vpn'&&!locked&&!remove&&<Button variant="subtle" color="red" disabled={!!blocked} leftSection={<Trash2 size={14}/>} onClick={()=>ask(true)}>Удалить</Button>}
      <span className="spacer"/>
      <Button variant="default" onClick={remove?()=>ask(false):old?close:back}>{old&&!remove?'Отмена':'Назад'}</Button>
      <Button type="submit" color={remove?'red':undefined}>{remove?'Удалить из черновика':'В черновик'}</Button>
    </div>
    {old?.type==='vpn'&&!locked&&blocked&&<small>Для удаления сначала измените группы или зависимые выходы · {blocked}</small>}
  </form>
}

export default function ExitEditor({id,close,...props}) {
  const [initial,choose]=useState(null)
  return <Drawer opened onClose={close} position="right" size={450} title={id?'Изменить выход':'Добавить выход'}>
    {id||initial ? <Editor {...props} id={id} initial={initial} back={()=>choose(null)} close={close}/>
      :<Choices {...props} choose={choose}/>}
  </Drawer>
}
