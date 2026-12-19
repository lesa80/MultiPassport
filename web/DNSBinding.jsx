import React from 'react'
import {Alert,Select} from '@mantine/core'

export function NetworkDetails({pin}){
  if(!pin)return null
  return <dl className="dnsIdentity">
    <dt>Интерфейс</dt><dd>{pin.device}</dd>
    <dt>Адрес сервера</dt><dd>{pin.source}</dd>
    <dt>Роутер</dt><dd>{pin.gateway}</dd>
    <dt>MAC роутера</dt><dd>{pin.mac}</dd>
    <dt>DNS</dt><dd>{pin.resolvers.join(', ')}</dd>
  </dl>
}

// Keep intent in the wizard. Only the helper may supply an identity.
export default function DNSBinding({binding,intent,choose}){
  if(!binding)return <Alert color="orange">Чтобы выбрать сеть, обновите системный помощник.</Alert>
  const {pin,locked}=binding
  return <>
    {locked?<Alert title="Сеть закреплена администратором Linux">
      Для передачи управления панели один раз выполните на сервере от владельца профиля
      <code className="srCommand">multipassport manage-dns</code>
    </Alert>:<Select label="Где разрешать исключение" value={intent||'keep'} allowDeselect={false} onChange={v=>choose(v==='keep'?'':v)}
      data={pin?[{value:'keep',label:'Только в сохранённой сети'},{value:'capture',label:'Заменить сеть на текущую'},{value:'clear',label:'В любой физической сети'}]:
       [{value:'capture',label:'Только в текущей сети'},{value:'keep',label:'В любой физической сети'}]}/>}
    {pin&&!intent&&<NetworkDetails pin={pin}/>}
    {intent==='capture'&&<small>На следующем шаге сервер определит свою сеть, роутер и DNS. Сохранение потребует подтверждения.</small>}
    <Alert color="orange">DNS выбранной сети сможет видеть имена запрашиваемых сайтов. Ограничение сети общее для всех исключений DNS физических подключений на сервере.</Alert>
  </>
}
