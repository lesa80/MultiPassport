import React from 'react'
import {ArrowRight,Wifi,Network,Shield,HelpCircle} from 'lucide-react'
import {observedPath} from './observed.mjs'
import './observed.css'

export function ObservedPath({d,id,compact=false}) {
  const row=d.exits?.find(s=>s.id===id)
  const {steps,unknown,mismatch,evidence}=observedPath(d.exits,id)
  if(!steps.length)return <span className="quiet">{!row?'В черновике':row.error&&!row.attached?'Интерфейс недоступен':'Нет данных о маршруте'}</span>
  const names=d.config.routing.names
  return <span className="mpObserved">
    <span className="mpHops">
      {unknown&&<span className="mpHop mpUnknown"><HelpCircle size={14}/>Неизвестно</span>}
      {steps.map(({device,medium,id},index)=>{
        const label=medium?(medium==='wifi'?'Wi-Fi':'LAN'):names[id]||device
        const Icon=medium?(medium==='wifi'?Wifi:Network):Shield
        return <React.Fragment key={device}>
          {(index>0||unknown)&&<ArrowRight size={14} aria-label="далее"/>}
          <span className={'mpHop'+(medium?' mpBase':'')} title={device}>
            <Icon size={14}/>{label}{!compact&&label!==device&&<small>{device}</small>}
          </span>
        </React.Fragment>
      })}
    </span>
    {mismatch&&<small className="mpWarning">Путь отличается от заданного</small>}
    {(!compact||unknown)&&<small>{evidence}</small>}
  </span>
}
