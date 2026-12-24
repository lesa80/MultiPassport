import React from 'react'
import Grid from './Grid.jsx'
import { NumberInput, Select, TextInput } from '@mantine/core'

const states = {
  pending: 'Ожидание проверки', ok: 'DNS и HTTPS работают', partial: 'Сбой одного сайта',
  inactive: 'Нет транспорта', failed: 'Нет ответа', recovering: 'Переподключение', switching:'Смена транспорта', serviceRestart:'Перезапуск службы',
  cooldown: 'Пауза', blocked: 'Отложено', paused: 'Лимит попыток', recoveryError: 'Сбой восстановления',
}
const off = 'Выключено'
const modeName = p => p?.autoReconnect ? 'Автовосстановление' : p ? 'Только проверка' : off
const failed = s => s && !['ok','partial','pending'].includes(s)
export const unhealthy = (d,id) => failed(d.health?.states[id]?.state)
const clock = t => new Date(t).toLocaleTimeString('ru-RU')

export function HealthStatus({d,id}) {
  const p=d.config.health?.[id]
  if (!p) return null
  const h=d.health?.states[id]
  const state=h?.state||'pending'
  return <div className="healthStatus" title={h?.message}>
    <span className={'tag '+(failed(state)?'red':state==='ok'?'green':'blue')}><i/>{states[state]}</span>
    <small>{h?.checked ? clock(h.checked)+' · ':''}{h?.failures ? 'Сбоев подряд · '+h.failures : modeName(p)}</small>
    {state==='cooldown' && <small>Повтор после {clock(h.retryAt)}</small>}
  </div>
}
export const healthLabel=s=>states[s]||s
export function HealthLog({d,Box}){
  const rows=(d.health?.events||[]).slice().reverse()
  const name=r=>d.config.routing.names[r.id]||r.id
  const cols=[
    {id:'time',title:'Время',width:115,value:r=>r.time,text:r=>clock(r.time),desc:true},
    {id:'vpn',title:'VPN',value:name,essential:true},
    {id:'state',title:'Состояние',value:r=>healthLabel(r.state),width:200,render:r=><b className={failed(r.state)?'vpnError':''}>{healthLabel(r.state)}</b>},
    {id:'message',title:'Результат проверки',value:r=>r.message,width:310},
  ]
  return <Box title="Журнал восстановления VPN" right={<a href="#settings" className="link">Настроить</a>}>
    <Grid name="recovery" cols={cols} rows={rows} getKey={r=>[r.id,r.time,r.state].join('-')} live empty="Изменений состояния пока нет"
      groups={[{id:'vpn',title:'По VPN',value:name},{id:'state',title:'По состоянию',value:r=>healthLabel(r.state)}]}/>
  </Box>
}
export function HealthSettings({cfg,patch,Box,id:only,managed}) {
  const health=cfg.health || {}
  return <Box title="Проверка и восстановление VPN" css="healthSettings">
    <p className="info">Сервер проверяет DNS и HTTPS через сам VPN. Если основной сайт недоступен, проверяет второй через тот же туннель. Любой ответ HTTPS подтверждает связь.</p>
    {Object.entries(cfg.exits).filter(([id,e])=>id===only&&e.type==='vpn'&&e.transport&&!e.httpProxy).map(([id,e])=>{
      const name=cfg.routing.names[id], p=health[id]
      const canRestart=!managed && !e.gatewayClient && (!!e.trayExecutable ||
        !!e.service && e.autoLink==='unit:'+e.service && !e.peer && !e.verifyPeerLog)
      function set(fields){
        const next={...health}
        if(!fields) delete next[id]
        else next[id]={interval:30,threshold:3,cooldown:300,confirmURL:'',...p,...fields}
        patch({health:next})
      }
      const number=(key,label,min,max)=><NumberInput label={label} min={min} max={max}
        allowDecimal={false} value={p[key]} onChange={v=>set({[key]:Number(v)})}/>
      return <div className="healthRow" key={id}>
        <div className="healthName"><div><b>{name}</b><small>{e.probe}</small></div>
          <Select aria-label={'Режим · '+name} value={!p?'off':p.autoReconnect?'auto':'monitor'}
            data={[{value:'off',label:off},{value:'monitor',label:'Только проверка'},
              ...(canRestart?[{value:'auto',label:'Автовосстановление'}]:[])]}
            onChange={v=>set(v==='off'?null:{autoReconnect:v==='auto'})}/>
        </div>
        {p && <div className="healthFields">
          <TextInput label="Второй сайт" required={p.autoReconnect} placeholder="https://…" value={p.confirmURL}
            onChange={ev=>set({confirmURL:ev.currentTarget.value.trim()})}/>
          {number('interval','Интервал, с',15,3600)}
          {p.autoReconnect&&number('threshold','Сбоев подряд',2,10)}
          {p.autoReconnect&&number('cooldown','Пауза, с',60,86400)}
        </div>}
        {p?.autoReconnect&&<small>Проверки восстанавливают работающий VPN через его меню. До двух попыток за сбой с паузой между ними. Если разрешён перезапуск службы, он заменит вторую попытку. Для запуска закрытого приложения отдельно включите автозапуск. Зависимые туннели не прерываются.</small>}
      </div>
    })}
  </Box>
}

export function HealthReview({before,after}){
  return Object.keys(after.exits).map(id=>{
    const prev=before.health?.[id],p=after.health?.[id]
    if (JSON.stringify(prev)===JSON.stringify(p))return null
    return <div key={id}><b>{after.routing.names[id]} · {modeName(p)}</b>
      {p && <small>Интервал {p.interval} с{p.autoReconnect?' · переподключение после '+p.threshold+' сбоев · пауза '+p.cooldown+' с':''}</small>}
      {p?.autoReconnect&&<small>При переподключении могут прерваться сеансы через этот VPN.</small>}
    </div>
  })
}
