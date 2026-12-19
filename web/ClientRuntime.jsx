import React, { useState } from 'react'
import { Alert, Badge, Button, Select, Stack, Switch, Text } from '@mantine/core'
import { Activity, ArrowRight } from 'lucide-react'

const scopes = { proxy: 'Только локальный прокси', scoped: 'Домены из правил', full: 'Весь публичный TCP' }
const udpModes = {off:'Выключено',rules:'Только по правилам',all:'По правилам и общей очереди'}
const networks = {tcp4:'TCP / IPv4 · TLS',udp4:'UDP / IPv4 · QUIC',tcp6:'TCP / IPv6 · TLS',udp6:'UDP / IPv6 · QUIC'}
const changed = (p,a) => p.scope!==a.scope || (p.udp||'')!==(a.udp||'') || !!p.ipv6!==!!a.ipv6
const summary = p => p.scope==='proxy' ? scopes.proxy :
  [scopes[p.scope], 'UDP — '+udpModes[p.udp||'off'].toLowerCase(), p.ipv6?'IPv4 + IPv6':'IPv4'].join(' · ')
const yes = value => value ? 'Включено' : 'Выключено'
const recent = r => r.online && r.updated > Date.now() - 40000
const actual = r => recent(r) && r.runtime?.state === 'connected'
const labels = { connected: 'Подключено', waiting: 'Восстановление', failed: 'Сбой', off: 'Отключено' }

function defaults(r) {
  if (r.settings) return r.settings
  const info = r.runtime
  let scope = info?.scope || r.mode || 'scoped'
  if (!(r.tun || r.checks?.length)) scope = 'proxy'
  if (scope === 'full' && !r.public) scope = 'scoped'
  return { scope, proxy: info ? !!info.proxyPort : true, recover: info?.recover ?? true, resume: info?.resume ?? true }
}

export function ClientSettings({ r, api, refresh, edit }) {
  const [draft, setDraft] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState(false)
  const policy = draft?.policy || defaults(r)
  const android = !!r.runtime?.android || r.runtime?.build?.startsWith('Android ')
  const proxyOnly = policy.scope === 'proxy'
  const stale = draft && draft.serial !== r.serial
  const changing = actual(r) && changed(policy,r.runtime)
  function update(change) {
    setSaved(false)
    setError('')
    setDraft({serial: draft?.serial ?? r.serial, policy: {...policy, ...change}})
  }
  async function save() {
    setBusy(true)
    setError('')
    try {
      const settings = proxyOnly ? {scope:'proxy', recover:false, resume:false, proxy:true} : policy
      await api('clients', {action:'settings', id:r.id, serial:draft?.serial ?? r.serial, settings})
      setDraft(null)
      setSaved(true)
      await refresh(true)
    } catch (e) { setError(e.message) }
    finally { setBusy(false) }
  }
  return <Stack gap="md" mt="md">
    <Text size="sm" c="dimmed">{r.settings ? 'Сохранено для этого устройства · ' + summary(r.settings)
      : 'Политика ещё не задана. До сохранения действуют настройки клиента.'}</Text>
    <Select label="Режим подключения" allowDeselect={false} value={policy.scope} onChange={scope=>scope && update({scope,udp:scope!=="full" && policy.udp==="all"?"rules":policy.udp})}
      data={Object.entries(scopes).map(([value,label])=>({value,label,disabled:value!=='proxy' && (!(r.tun || r.checks?.length) || (value==='full' && !r.public))}))}/>
    <Text size="sm" c="dimmed">{policy.scope==='proxy'?'Укажите адрес прокси в нужных приложениях.':
      policy.scope==='full'?'Устройство направляет TCP-трафик через туннель с учётом исключений.':
      'Туннель обрабатывает выбранные домены. Остальной трафик зависит от настроек устройства.'}</Text>
    {(!r.public || !(r.tun || r.checks?.length)) && <Text size="sm">
      Для полного режима разрешите TUN и публичный TCP.{' '}
      <button className="link" onClick={edit}>Изменить права</button>
    </Text>}
    {!proxyOnly && <>
      <Select label="UDP" allowDeselect={false} value={policy.udp || 'off'}
        data={Object.entries(udpModes).map(([value,label])=>({value,label,disabled:value==='all' && policy.scope!=='full'}))}
        onChange={udp=>update({udp:udp==='off'?'':udp})}
        description="DNS клиента работает всегда. Остальной UDP вне выбранного охвата в TUN отбрасывается."/>
      <Switch label="IPv6 через TUN" disabled={android && !policy.ipv6} checked={!!policy.ipv6} onChange={e=>update({ipv6:e.currentTarget.checked})}
        description={android ? 'Клиент Android поддерживает только IPv4. Для подключения оставьте IPv6 выключенным.' : 'Добавляет ответы AAAA для имён и маршрут 2000::/3 в полном режиме. Нужна поддержка IPv6 на выходе.'}/>
      <Switch label="Восстанавливать связь при сбое" checked={policy.recover} onChange={e=>update({recover:e.currentTarget.checked})} />
      <Switch label="Возобновлять TUN при запуске клиента" description="Только если соединение было активно при выходе." checked={policy.resume} onChange={e=>update({resume:e.currentTarget.checked})}/>
      <Switch label="Локальный прокси" description="Для приложений, которым нужен адрес 127.0.0.1 и порт." checked={policy.proxy} onChange={e=>update({proxy:e.currentTarget.checked})}/>
    </>}
    <Alert color={changing?'orange':'blue'}>
      {changing && <div>Сейчас действует «{summary(r.runtime)}».</div>}
      {proxyOnly ? 'В этом режиме приложениям нужно указать адрес локального прокси. TUN не запускается. ' : ''}
      Новые протоколы включатся при переподключении. Отзыв доступа действует для новых запросов сразу. Остальные параметры применяются при синхронизации в том же режиме.
    </Alert>
    {stale && <Alert color="orange">Карточка изменилась. Сбросьте черновик и проверьте настройки.</Alert>}
    {error && <Alert color="red">{error}</Alert>}
    {saved && !draft && <Text size="sm" c="teal">Настройки сохранены на сервере</Text>}
    <div className="clientBar">
      <Button disabled={r.blocked || !!stale || (!draft && !!r.settings)} loading={busy} onClick={save}>Сохранить для устройства</Button>
      {draft && <Button variant="subtle" disabled={busy} onClick={()=>{setDraft(null); setError('')}}>Сбросить</Button>}
    </div>
  </Stack>
}

function AndroidDiagnostics({stats}) {
  const s = stats.sleep
  const count = stats.signed + stats.unsigned + stats.hidden + stats.missing + stats.shared
  const elapsed = seconds => Math.floor(seconds / 3600) + ' ч ' + Math.floor(seconds / 60) % 60 + ' мин ' + seconds % 60 + ' с'
  return <section className="runtimeChecks">
    <h2>Android · с запуска VPN</h2>
    <dl>
      <dt>Пакет и подпись</dt><dd>{stats.signed} из {count}</dd>
      <dt>Только имя пакета</dt><dd>{stats.unsigned}</dd>
      <dt>Пакет недоступен</dt><dd>{stats.hidden}</dd>
      <dt>Общий UID</dt><dd>{stats.shared}</dd>
      <dt>Владелец не определён</dt><dd>{stats.missing}</dd>
    </dl>
    <Text size="xs" c="dimmed">Учитываются попытки определить приложение до выбора маршрута. При неоднозначном результате в журнале остаётся Android.</Text>
    <h2>Фоновая работа</h2>
    {!s ? <Text size="sm">Замер начнётся, когда экран погаснет и телефон будет отключён от зарядки.</Text> : <>
      <Text size="xs" c="dimmed">{s.active?'Текущий интервал':'Самый длинный завершённый интервал'} без зарядки с погашенным экраном</Text>
      <dl>
        <dt>Длительность</dt><dd>{elapsed(s.seconds)}</dd>
        <dt>Расход заряда телефона</dt><dd>{s.drop == null ? 'Нет данных' : s.drop+' п. п.'}</dd>
        <dt>Трафик клиента</dt><dd>{s.bytes == null ? 'Нет данных' : (s.bytes/1048576).toLocaleString('ru',{maximumFractionDigits:2})+' МБ'}</dd>
        <dt>Переподключения</dt><dd>{s.reconnects}</dd>
        <dt>Макс. пауза между замерами</dt><dd>{s.gap} с</dd>
      </dl>
      <Text size="xs" c="dimmed">Заряд измеряется для всего телефона. Пауза возможна и во время сна Android.</Text>
    </>}
  </section>
}

export function ClientDiagnostics({r, api, refresh, stamp, log, edit}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const info = r.runtime
  const [selected, select] = useState('tcp4')
  const choices=Object.entries(networks).map(([value,label])=>({value,label,
    disabled:(value.endsWith('6') && !(info?.ipv6 && r.settings?.ipv6)) ||
      (value.startsWith('udp') && !(info?.udp && r.settings?.udp))}))
  const network=choices.find(x=>x.value===selected)?.disabled?'tcp4':selected
  const pending = r.pendingUntil > Date.now()
  const expired = !!r.pendingUntil && !pending
  const canCheck = actual(r) && r.paired && !r.blocked && !!r.checks?.length
  async function run() {
    setError('')
    setBusy(true)
    try {
      await api('clients', {action:'diagnose', network, id:r.id, serial:r.serial})
      await refresh(true)
    } catch (e) { setError(e.message) }
    finally { setBusy(false) }
  }
  return <>
    {info ? <>
      <div className="clientBar">
        <Badge tt="none" color={actual(r)?'teal':'gray'}>{recent(r)?labels[info.state]:'Последний отчёт'}</Badge>
        <Text size="xs" c="dimmed">{stamp(r.updated)}</Text>
      </div>
      <dl>
        <dt>Клиент</dt><dd>{r.version} · сборка {info.build}</dd>
        <dt>Режим</dt><dd>{scopes[info.scope]}</dd>
        <dt>Подключение</dt><dd>{info.remote?'Через интернет':'Локально'}</dd>
        {info.scope!=='proxy' && <>
          <dt>UDP</dt><dd>{udpModes[info.udp||'off']}</dd>
          <dt>IPv6 через TUN</dt><dd>{yes(info.ipv6)}</dd>
          <dt>Интерфейс TUN</dt><dd>{info.interface || '—'}</dd>
          <dt>Настройки DNS</dt><dd>{info.dns?'Установлены':'Нет'} · суффиксов {info.domains}</dd>
          <dt>Автовосстановление</dt><dd>{yes(info.recover)}</dd>
          <dt>Возобновление при запуске</dt><dd>{yes(info.resume)}</dd>
        </>}
        <dt>Локальный прокси</dt><dd>{info.proxyPort?'127.0.0.1:'+info.proxyPort:'Выключен'}</dd>
        {!!info.started && <><dt>Начало сеанса</dt><dd>{stamp(info.started)}</dd></>}
      </dl>
      {actual(r) && r.settings && changed(r.settings,info) && <Alert mb="sm" color="orange">После переподключения · {summary(r.settings)}</Alert>}
    </> : <Alert mb="md" color="gray">Нет отчёта. Подключите устройство с обновлённым клиентом.</Alert>}
    <button className="link" onClick={log}>Журнал устройства <ArrowRight size={15}/></button>
    {info?.android && <AndroidDiagnostics stats={info.android}/>}
    <section className="runtimeChecks">
      <div className="clientBar"><h2>Проверка сайтов</h2><button className="link" onClick={edit}>Изменить адреса</button></div>
      <Text size="sm" c="dimmed">{r.checks?.length ? 'Клиент проверит подключение через сервер по правилам устройства.' : 'Для ручной диагностики можно добавить сайты. На новых клиентах они не влияют на подключение.'}</Text>
      {!canCheck&&r.checks?.length>0&&<Text size="sm" c="dimmed">{r.blocked?'Сначала разблокируйте устройство.':'Подключите устройство к серверу и дождитесь нового отчёта.'}</Text>}
      <Select mt="sm" label="Протокол проверки"  data={choices} value={network} onChange={select} disabled={busy||pending} allowDeselect={false}/>
      {network.startsWith('udp') && <Text size="xs" c="dimmed">Проверяем ответ на запрос версии QUIC по UDP/443. Сайт может игнорировать запрос. Для проверки HTTPS выберите TCP.</Text>}
      <Button mt="sm" leftSection={<Activity size={16}/>} onClick={run} loading={busy || pending} disabled={!canCheck || r.checked > Date.now()-10000}>
        {pending?'Ждём ответ клиента':'Проверить с устройства'}
      </Button>
      {expired && <Alert mt="sm" color="orange">Клиент не ответил за минуту. Повторите проверку.</Alert>}
      {error && <Alert mt="sm" color="red">{error}</Alert>}
      {!!r.checked && <Text mt="sm" size="xs" c="dimmed">Последняя проверка · {networks[r.results?.[0]?.network || "tcp4"]} · {stamp(r.checked)}</Text>}
      {r.checks?.map((host,i)=>{
        const result = r.results?.[i]
        const udp = result?.network?.startsWith('udp')
        const unanswered = udp && result.error === 'нет ответа QUIC'
        const status = unanswered ? 'Нет ответа' : result?.error ? 'Сбой' : udp ? 'Ответ UDP' : 'TLS'
        return <div key={i} className="runtimeResult">
          <div className="clientBar"><strong>{host}</strong>
            {result?.skipped && <Badge tt="none" color="gray">Вне правил</Badge>}
            {result && !result.skipped && <Badge tt="none" color={unanswered?'orange':result.error?'red':'teal'}>{status} · {result.millis} мс</Badge>}
          </div>
          {result?.skipped && <Text size="sm" c="dimmed">{result.skipped}</Text>}
          {unanswered && <Text size="sm">Ответ на запрос версии QUIC не получен. Доступность HTTP/3 неизвестна.</Text>}
          {result?.error && !unanswered && <Text c="red" size="sm">{result.error}</Text>}
          {result && <Text size="sm" c="dimmed">{[result.exit,result.interface,result.remote,result.dns && 'DNS '+result.dns].filter(Boolean).join(' · ')}</Text>}
        </div>
      })}
    </section>
    <Alert color="gray" title="Границы маршрутизации">{info?.android ? 'На Android туннель работает по IPv4. Подключение к узлам только с IPv6 недоступно.' : info?.ipv6?'IPv6 зависит от маршрута выбранного выхода.':'IPv6 остаётся в системе и может идти в обход правил.'} {info?.udp?'Датаграммы передаются внутри защищённого TCP-соединения.':'Из UDP в TUN работает только DNS клиента.'}</Alert>
  </>
}
