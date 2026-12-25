import React,{useState} from 'react'
import {Alert,Button,Switch} from '@mantine/core'

const labels={
  preparing:'Подключаемся',auth:'Вход · проверьте телефон',
  connected:'Туннель создан',other:'Открыт другой клиент',idle:'Остановлено',
  stopping:'Останавливаем VPN',offline:'Служба недоступна',waiting:'Ожидание сети или службы',
  blocked:'Попытки остановлены',recovering:'Восстанавливаем туннель',retry:'Пауза перед входом',
  mismatch:'Привязка изменилась',session:'Ожидание рабочего стола',closed:'Приложение закрыто',
  menu:'Ожидание меню клиента',unavailable:'Управление недоступно',
}
export function managedLabel(m){
  if(m.desktop&&m.phase==='connected')return 'Клиент подключён'
  return labels[m.phase]||'Проверяем состояние'
}

export default function ManagedVPN({m,busy,run,ready,monitoring}) {
  const [pending,setPending]=useState(false)
  const [message,setMessage]=useState('')
  const [checked,setChecked]=useState(false)
  const [ask,setAsk]=useState('')
  const paused=m.retryAt*1000>Date.now()
  const locked=pending||busy||['offline','stopping','recovering'].includes(m.phase)
  const stop=m.wanted||m.running
  const reconnect=ask==='reconnect'
  async function send(action){
    setPending(true)
    setMessage('')
    setAsk('')
    setChecked(false)
    try {await run(action);setChecked(action==='checkService')} catch(e){setMessage(e.message)}
    finally {setPending(false)}
  }
  return <section className="stack box" aria-label="Вход в VPN">
    <div className="line wrap"><b>Управление VPN</b>
      <span role="status" className={'tag '+(m.phase==='connected'&&ready?'green':'blue')}>
        {m.phase==='connected'&&ready?'Подключено':managedLabel(m)}
      </span>
    </div>
    <small>{m.desktop?'Меню приложения · нужен вход в рабочий стол Linux':'Системная служба · подтверждение на телефоне'}</small>
    {m.issue&&<Alert color="orange">{m.issue}</Alert>}
    {m.phase==='offline'?<Alert color="orange">Проверьте службу запуска на сервере. Пароль через панель не передаётся.</Alert>:<>
      <Switch checked={m.auto} disabled={locked||m.phase==='unavailable'&&!m.auto} label="Автозапуск и переподключение"
        onChange={()=>send(m.auto?'disable':'enable')}/>
      {m.phase!=='unavailable'&&<>
        <small>{m.auto?m.desktop?'Клиент запустится после входа в рабочий стол. При обрыве сервер попробует подключиться снова. Для паузы отключите VPN здесь.':'После загрузки сервера или завершения сеанса запрос может прийти в любое время.':'Текущее соединение сохраняется. Для нового входа нажмите «Подключить».'}</small>
        {m.desktop&&m.serviceAllowed&&<>
          <Switch label="Перезапуск службы при повторном сбое" checked={!!m.serviceRecovery} disabled={locked||!monitoring||!m.auto||m.paused}
            onChange={()=>send(m.serviceRecovery?'skipService':'allowService')}/>
          <small>После неудачного переподключения и паузы сервер повторит проверки. Если связь не вернулась, служба {m.unit} перезапустится один раз. Соединения через неё прервутся. Нужны автозапуск и режим «Автовосстановление».</small>
          {m.serviceRecovery&&<div className="line wrap">
            <Button variant="default" size="xs" disabled={locked} onClick={()=>send('checkService')}>Проверить разрешение</Button>
            <small role="status">{checked?'Служба доступна для перезапуска':'Без отключения VPN'}</small>
          </div>}
        </>}
        {(m.paused||m.phase==='idle'&&m.auto)&&<small>После ручной остановки нажмите «Подключить», чтобы возобновить работу.</small>}
        {m.phase==='auth'&&<Alert>Подтвердите ожидаемый запрос в мобильном приложении. При отказе или тайм-ауте повторного запроса не будет.</Alert>}
        {m.phase==='blocked'&&<Alert color="orange">{m.desktop?'Проверьте клиент на сервере и повторите подключение вручную.':'Автоматические попытки остановлены. Перед повторным входом проверьте телефон и учётные данные на сервере.'}</Alert>}
        {m.phase==='other'&&<Alert color="orange">Закройте другой клиент VPN на сервере через «Выйти».</Alert>}
        {paused&&<small>Повторный вход после {new Date(m.retryAt*1000).toLocaleTimeString('ru-RU')}</small>}
        {ask&&stop?<div className="stack">
          <small>Соединения через этот VPN прервутся. {reconnect?(m.desktop?'Клиент подключится заново.':'Для нового входа потребуется подтверждение на телефоне.'):'Автозапуск приостановится до ручного подключения.'}</small>
          <div className="line wrap"><Button color={reconnect?'blue':'red'} disabled={locked||reconnect&&(paused||m.phase!=='connected')} onClick={()=>send(ask)}>{reconnect?'Подтвердить переподключение':'Подтвердить остановку'}</Button>
          <Button variant="default" onClick={()=>setAsk('')}>Отмена</Button></div>
        </div>:<div className="line wrap">
          {m.running&&m.phase==='connected'&&<Button variant="light" disabled={locked||paused} onClick={()=>setAsk('reconnect')}>Переподключить</Button>}
          <Button variant="light" color={stop?'red':'blue'} disabled={locked||(!stop&&(paused||['menu','session'].includes(m.phase)))}
            onClick={()=>stop?setAsk('disconnect'):send('connect')}>{stop?(m.running?'Отключить':'Отменить запуск'):'Подключить'}</Button>
        </div>}
      </>}
    </>}
    {message&&<Alert color="orange">{message}</Alert>}
  </section>
}

// Only the admin snapshot contains this information. Reuse the same protected
// operation as the details drawer. Never trigger a login on page load or retry.
export function LoginRequest({m,name,routeOff,locked,run}) {
  const [pending,setPending]=useState(false)
  const [error,setError]=useState('')
  if(routeOff)return <Alert color="orange" title={name+' · вход недоступен'}>
    Выключен прямой маршрут к шлюзу VPN. Включите его в разделе <a href="#system-routes">Системные маршруты</a> и проверьте путь через физическую сеть.
  </Alert>
  if(!m||m.desktop)return null
  if(['auth','preparing','retry'].includes(m.phase))return <Alert color="blue" role="status">
    <b>{name}</b> · {m.phase==='auth'?'Подтвердите вход на телефоне.':managedLabel(m)}
  </Alert>
  if(m.phase!=='blocked'||m.running||m.wanted)return null
  const paused=m.retryAt*1000>Date.now()
  async function request(){
    setPending(true)
    setError('')
    try {await run()} catch(e){setError(e.message)} finally{setPending(false)}
  }
  return <Alert color="orange" title={name+' · нужен новый вход'}>
    <div className="line wrap">
      <span>Автоматические попытки остановлены. Подготовьте телефон для подтверждения.</span>
      <Button size="xs" loading={pending} disabled={paused||locked||pending} onClick={request}>Запросить вход</Button>
      {paused&&<small>Повторный вход после {new Date(m.retryAt*1000).toLocaleTimeString('ru-RU')}</small>}
    </div>
    {error&&<div role="alert">{error}</div>}
  </Alert>
}
