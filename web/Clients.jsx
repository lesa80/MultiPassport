import {SetupDrawer} from './SetupDrawer.jsx'
import { QRCodeSVG } from 'qrcode.react'
import { ruleRows } from './conditions.mjs'
import React, { useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Drawer,
  Tabs,
  SegmentedControl,
  Select,
  Switch,
  Textarea,
  TextInput,
} from '@mantine/core'
import { Monitor, Plus, Copy, ArrowRight, KeyRound, Settings2, Ban, Trash2 } from 'lucide-react'
import Grid from './Grid'
import {customOrder} from './interfaceAccess.mjs'
import { ClientSettings, ClientDiagnostics } from './ClientRuntime'
import './clients.css'

export const roles = {client:'Клиент',observer:'Наблюдатель',admin:'Администратор'}
const permissions = {
  client:'Прокси и журнал этого устройства.',
  observer:'Прокси, журнал всех устройств и просмотр маршрутизации.',
  admin:'Полный доступ, включая управление VPN, правилами и устройствами.',
}
const stamp = (n) =>
  n ? new Date(n).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'medium' }) : '—'
const session = r=>r.online && r.runtime && Date.now()-r.updated<40000
const connection = r=>!r.online?'—':!session(r)?'Нет данных':r.runtime.remote?'Извне':'Локальная сеть'
const status = (r) =>
  r.blocked
    ? 'Заблокировано'
    : !r.paired
      ? r.expires
        ? 'Ждёт подключения'
        : 'Нет привязки'
      : r.online
        ? 'Онлайн'
        : 'Офлайн'
const mode = (r) => ({ full: 'Весь TCP', scoped: 'Домены' })[r.mode] || '—'
function State({ r }) {
  return (
    <Badge
      variant="light"
      color={r.blocked ? 'red' : r.online ? 'teal' : r.expires ? 'orange' : 'gray'}
      tt="none"
    >
      {status(r)}
    </Badge>
  )
}
const actions = {
  block: [
    'Заблокировать устройство',
    'Открытые соединения закроются. Для возврата доступа достаточно разблокировать устройство.',
  ],
  unblock: ['Разблокировать устройство', 'Устройство снова сможет подключиться с действующим сертификатом.'],
  invite: [
    'Создать новый код',
    'Предыдущий код станет недействительным. При успешной привязке старый сертификат будет отозван, а соединения закроются.',
  ],
  cancel: ['Отозвать код', 'Этот код больше нельзя будет использовать. Действующая привязка сохранится.'],
  delete: [
    'Удалить устройство',
    'Доступ и накопленные счётчики будут удалены. Для повторного подключения потребуется новая регистрация.',
  ],
}
export default function Clients({ autoCreate,caption, d, api, refresh, Box, configuring, configure, initialDevice, runtime, jump, size }) {
  const [review, reviewAccess] = useState(null)
  const [selected, S] = useState(initialDevice||''),
    [form, F] = useState(null)
  const [error, E] = useState(''),
    [busy, B] = useState(false),
    [invite, I] = useState(null),
    [copied, C] = useState(false)
  const rows = d.clients || [],
    current = rows.find((r) => r.id === selected)
  const rules = ruleRows(d.config.rules || [])
  const own = (r) => rules.filter((x) => x.device === r.id)
  const general = rules.filter((x) => !x.device && !x.disabled)
  const open = (action, r = {}) => {
    E('')
    reviewAccess(null)
    F({
      action,
      id: r.id,
      serial: r.serial,
      role: r.role || 'client',
      label: r.label || '',
      source: r.source || '',
      private: !!r.private,
      localGroups: !!r.localGroups,
      external: !!r.external,
      externalOnly: !!r.externalOnly,
      externalPanel: !!r.externalPanel,
      public: !!r.public,
      tun: r.id ? !!(r.tun || r.checks?.length) : true,
      checks: r.checks?.length ? r.checks.join('\n') : '',
    })
  }
  React.useEffect(()=>{if(autoCreate&&d.pairEnabled)open('create')},[])
  async function submit(e) {
    e.preventDefault()
    if(busy)return
    if(!actions[act]&&!review){
      E('')
      reviewAccess({local:localAddress,external:externalAddress})
      return
    }
    if(addressChanged)return
    B(true)
    E('')
    try {
      const { tun, ...values } = form
      if (['create','edit'].includes(act) && values.external && !d.serverInfo?.external && !(form.id && current?.external && (!values.externalOnly || current.externalAddress)))
        throw new Error('Сначала укажите внешний адрес в настройках сервера')
      const res = await api('clients', {
        ...values,
        source: values.externalOnly ? '' : values.source,
        tun, checks: tun ? values.checks.split(/\s+/).filter(Boolean) : [],
      })
      if (res.code) {
        I({ ...res, serial: form.serial || 0 })
        C(false)
      }
      S(form.action === 'delete' ? '' : res.id)
      F(null)
      await refresh(true)
    } catch (err) {
      E(err.message)
    } finally {
      B(false)
    }
  }
  const cols = [
    {
      id: 'name',
      title: 'Устройство',
      essential: true,
      width: 210,
      value: (r) => r.label,
      render: (r) => (
        <div className="clientTitle">
          <Monitor size={18} />
          <b>{r.label}</b>
        </div>
      ),
    },
    { id: 'state', title: 'Состояние', width: 169, value: status, render: (r) => <State r={r} /> },
    { id: 'role', title: 'Роль', value: (r) => roles[r.role], width: 168 },
    { id:'access',title:'Подключение',width:215,value:connection,
      render:r=><>{connection(r)}<small>{r.online?r.ip:''}</small></> },
    { id: 'ip', hidden:true, title: 'IP клиента', value: (r) => r.ip || r.source || '—', width: 152 },
    { id: 'mode', hidden:true, title: 'Охват TUN', value: mode, width: 145 },
    { id: 'active', hidden:true, title: 'Активные', value: (r) => r.active, desc: true, width: 119 },
    {
      id: 'last',
      title: 'На связи',
      value: (r) => r.last,
      text: (r) => stamp(r.last),
      desc: true,
      width: 176,
    },
    { id: 'version', title: 'Версия', value: (r) => r.version || '—', hidden: true },
    { id: 'total', title: 'Соединений', value: (r) => r.total, desc: true, hidden: true },
    {
      id: 'down',
      title: 'Получено',
      value: (r) => r.down,
      text: (r) => size(r.down),
      desc: true,
      hidden: true,
    },
    { id: 'up', title: 'Отправлено', value: (r) => r.up, text: (r) => size(r.up), desc: true, hidden: true },
  ]
  const act = form?.action
  const adding=act==='create'
  const saved=form?.id===current?.id?current:null
  const outside=d.serverInfo?.external||saved?.externalAddress
  const needsRules=form&&!form.public&&!general.length&&!own(form).some(x=>!x.disabled)
  const localAddress=form?.externalOnly?'':current&&current.id===form?.id?current.listen:d.pairAddress
  const externalAddress=form?.external?outside:''
  const addressChanged=!!review&&(localAddress!==review.local||externalAddress!==review.external)
  const back=()=>{E('');reviewAccess(null)}
  const invited = invite && rows.find((x) => x.id === invite.id)
  return (
    <>
      <div className="heading">{caption}
        <Button leftSection={<Plus size={16}/>} disabled={!d.pairEnabled} onClick={()=>open('create')}>Добавить устройство</Button>
      </div>
      <Box>
          {!d.pairEnabled && <Alert color="orange">Для регистрации нужен управляемый вход на сервере.</Alert>}
          <Grid
            name="registered"
            rows={rows}
            cols={cols}
            live
            getKey={(r) => r.id}
            onRow={(r) => S(r.id)}
            placeholder="Имя или IP устройства"
            empty={d.pairEnabled?'Устройств пока нет. Нажмите «Добавить устройство» и отсканируйте код в приложении MultiPassport.':'Сначала включите регистрацию устройств на сервере.'}
            quick={[
              { id: 'online', label: 'Онлайн', test: (r) => r.online },
              { id: 'external', label: 'Разрешён вход извне', test: (r) => r.external },
              { id: 'blocked', label: 'Заблокированные', test: (r) => r.blocked },
            ]}
          />
        </Box>
      <Drawer opened={!!current} onClose={() => S('')} position="right" title={current?.label} size="lg">
        {current && (
          <div className="clientDetails">
            <div className="clientBar">
              <State r={current} />
              <Button
                leftSection={<Settings2 size={15} />}
                size="xs"
                variant="default"
                onClick={() => open('edit', current)}
              >
                Права и доступ
              </Button>
            </div>
            <Tabs key={current.id} defaultValue={runtime?'runtime':'overview'} mt="sm">
              <Tabs.List mb="md">
                <Tabs.Tab value="overview">Доступ</Tabs.Tab>
                <Tabs.Tab value="settings">Подключение</Tabs.Tab>
                <Tabs.Tab value="runtime">Диагностика</Tabs.Tab>
              </Tabs.List>
              <Tabs.Panel value="settings">
                <ClientSettings r={current} api={api} refresh={refresh} edit={()=>open('edit',current)}/>
              </Tabs.Panel>
              <Tabs.Panel value="runtime">
                <ClientDiagnostics r={current} api={api} refresh={refresh} stamp={stamp} log={()=>jump('log',current.id)} edit={()=>open('edit',current)}/>
              </Tabs.Panel>
              <Tabs.Panel value="overview">
            {current.blocked?<Alert color="orange">Для подключения разблокируйте устройство внизу этой вкладки.</Alert>:
              !current.paired?<Alert>{current.expires?'Отсканируйте код в клиенте. Если вы закрыли окно с кодом, получите новый ниже.':'Получите код подключения ниже и отсканируйте его в приложении.'}</Alert>:
              !current.online?<small>Привязка сохранена. Чтобы восстановить связь, нажмите «Подключиться» в приложении на устройстве.</small>:null}
            <dl>
              <dt>Роль</dt><dd>{roles[current.role]}</dd>
              <dt>Последняя связь</dt>
              <dd>{stamp(current.last)}</dd>
              {current.id !== current.label && (
                <>
                  <dt>Код устройства</dt>
                  <dd>{current.id}</dd>
                </>
              )}
              <dt>Последний IP</dt>
              <dd>{current.ip || '—'}</dd>
              <dt>Версия клиента</dt>
              <dd>{current.version || 'Нет данных'}</dd>
              <dt>Охват TUN</dt>
              <dd>{mode(current)}</dd>
              <dt>Сертификат до</dt>
              <dd>{stamp(current.validTo)}</dd>
            </dl>
            <section>

              <dl>
                <dt>Доступ извне</dt>
                <dd>{current.external ? (current.externalPanel ? "Прокси и панель" : "Только прокси") : "Выключен"}</dd>
                <dt>Адреса в приглашении</dt>
                <dd>{[!current.externalOnly && current.listen, current.externalAddress].filter(Boolean).join(' · ')}</dd>
                {!current.externalOnly && <>
                  <dt>Локальный IP клиента</dt>
                  <dd>{current.source || 'Любой в частной сети'}</dd>
                </>}
                <dt>Доступные режимы</dt>
                <dd>
                  {!current.tun && !current.checks?.length
                    ? 'Только прокси'
                    : current.public
                      ? 'Прокси, домены и весь TCP'
                      : 'Прокси и домены'}
                </dd>
                <dt>Публичный TCP</dt>
                <dd>{current.public ? 'Включён' : 'Только по правилам'}</dd>
                <dt>Изменение очереди в клиенте</dt>
                <dd>{current.localGroups ? 'Разрешён' : 'Запрещён'}</dd>
                <dt>Очередь</dt>
                <dd><a className="link" href={'#queues/'+encodeURIComponent(current.id)}>{customOrder(current)?'Своя':'Общая'} · Настроить</a></dd>
                <dt>Частные адреса</dt>
                <dd>{current.private ? 'По общим и персональным правилам' : 'Запрещены'}</dd>
              </dl>
              <button className="link" onClick={() => jump('rules', current.id)}>
                Правила · {own(current).length} своих, {general.length} общих активных{' '}
                <ArrowRight size={15} />
              </button>
            </section>
            <section>
              <h2>Статистика</h2>
              <dl>
                <dt>Соединений</dt>
                <dd>
                  {current.total} · активных {current.active}
                </dd>
                <dt>Ошибок</dt>
                <dd>{current.errors}</dd>
                <dt>Трафик</dt>
                <dd>
                  ↓ {size(current.down)}　↑ {size(current.up)}
                </dd>
              </dl>
              <button className="link" onClick={() => jump('log', current.id)}>
                Соединения в журнале <ArrowRight size={15} />
              </button>
            </section>
            <section className="stack">
              <h2>Приглашение и сертификат</h2>
              {current.expires && (
                <small>Приглашение до {stamp(current.expires)}. Повторно посмотреть код нельзя.</small>
              )}
              {!current.blocked && (
                <Button
                  variant="light"
                  leftSection={<KeyRound size={16} />}
                  onClick={() => open('invite', current)}
                >
                  {current.paired ? 'Перевыпустить сертификат' : 'Новый код подключения'}
                </Button>
              )}
              {current.expires && (
                <Button variant="default" onClick={() => open('cancel', current)}>
                  Отозвать код
                </Button>
              )}
            </section>
            <section className="stack dangerZone">
              <h2>Управление доступом</h2>
              <small>Блокировку можно снять. После удаления для повторного подключения потребуется новый код.</small>
              <Button
                variant="default"
                leftSection={<Ban size={15} />}
                onClick={() => open(current.blocked ? 'unblock' : 'block', current)}
              >
                {current.blocked ? 'Разблокировать' : 'Заблокировать'}
              </Button>
              <Button
                variant="light"
                color="red"
                leftSection={<Trash2 size={15} />}
                onClick={() => open('delete', current)}
              >
                Удалить устройство
              </Button>
            </section>
              </Tabs.Panel>
            </Tabs>
          </div>
        )}
      </Drawer>
      <SetupDrawer size={680} opened={!!form&&!configuring} busy={busy} zIndex={250}
        step={actions[act]?0:review?2:1}
        onClose={() => review?back():F(null)}
        title={actions[act]?.[0] || (act === 'create' ? 'Добавить устройство' : 'Настройки устройства')}
      >
        {form && (
          <form className="stack deviceForm" onSubmit={submit}>
            {actions[act] ? (
              <>
                <b>{form.label}</b>
                <p>{actions[act][1]}</p>
              </>
            ) : review ? (
              <>
                <dl className="setupSummary">
                  <div><dt>Устройство</dt><dd>{form.label} · {roles[form.role]}</dd></div>
                  {form.role!=='client'&&<div><dt>Права в панели</dt><dd>{permissions[form.role]}</dd></div>}
                  {review.local&&<div><dt>В сети сервера</dt><dd>{review.local}</dd></div>}
                  {review.external&&<div><dt>Через интернет</dt><dd>{review.external}</dd></div>}
                  {review.local&&form.source&&<div><dt>Только с IP</dt><dd>{form.source}</dd></div>}
                  {form.external&&<div><dt>Веб-панель извне</dt><dd>{form.externalPanel?'Разрешена':'Закрыта'}</dd></div>}
                  <div><dt>Доступ</dt><dd>{form.public?'По правилам и очереди':'Только по правилам'}{form.private?' · включая внутренние сети':''}</dd></div>
                  {!adding&&<div><dt>Режим</dt><dd>{form.tun?'Прокси и TUN':'Только прокси'}</dd></div>}
                  {!adding&&<div><dt>Управление очередью</dt><dd>{form.localGroups?'Разрешено':'Выключено'}</dd></div>}
                  {form.tun&&form.checks.trim()&&<div><dt>Адреса проверки</dt><dd>{form.checks}</dd></div>}
                </dl>
                {addressChanged&&<Alert color="orange">Адрес сервера изменился. Вернитесь к параметрам и проверьте адреса.</Alert>}
                {needsRules&&<Alert color="orange">Для подключения потребуется активное правило. Можно вернуться и разрешить интернет вне правил.</Alert>}
                {adding&&<small>Покажите одноразовый QR-код только владельцу устройства.</small>}
              </>
            ) : (
              <>
                <div className="deviceIdentity">
                  <TextInput required maxLength={96} label="Имя устройства" placeholder="Например, рабочий ноутбук"
                    value={form.label} onChange={e=>F({...form,label:e.currentTarget.value})}/>
                  <Select label="Роль устройства" allowDeselect={false} value={form.role}
                    data={Object.entries(roles).map(([value,label])=>({value,label}))} onChange={role=>F({...form,role})}/>
                </div>
                {form.role!=='client'&&<small>{permissions[form.role]}</small>}
                <section className="deviceSection">
                  <b>Откуда можно подключаться</b>
                  {(outside||form.external)&&<SegmentedControl fullWidth aria-label="Доступ к серверу"
                    value={form.externalOnly?'outside':form.external?'both':'local'}
                    data={[{label:'В сети сервера',value:'local'},{label:'Через интернет',value:'outside'},{label:'Оба',value:'both'}]}
                    onChange={mode=>F({...form,external:mode!=='local',externalOnly:mode==='outside',externalPanel:mode!=='local'&&form.externalPanel})}/>}
                  {!outside&&!form.external&&<div className="deviceLocal"><span>Только в сети сервера</span>
                    <button type="button" className="link" onClick={configure}>Задать внешний адрес</button></div>}
                  {!adding&&!form.externalOnly&&<TextInput label="Ограничить по локальному IP клиента"
                    placeholder="Любой адрес в частной сети" value={form.source}
                    onChange={e=>F({...form,source:e.currentTarget.value})}/>}
                  {form.external&&<Switch label="Веб-панель извне"
                    description={form.role==='admin'?'Разрешает управление сервером через интернет.':'С правами выбранной роли.'}
                    checked={form.externalPanel} onChange={e=>F({...form,externalPanel:e.currentTarget.checked})}/>}
                </section>
                <section className="deviceSection">
                  <b>Что разрешить</b>
                  <Switch label="Интернет вне правил"
                    description={needsRules?'Активных правил пока нет. Без этого права устройство не сможет подключиться.':'Для остальных сайтов используется очередь устройства или общая очередь.'}
                    checked={form.public} onChange={e=>F({...form,public:e.currentTarget.checked})}/>
                  <Switch label="Доступ к внутренним сетям" description="Только по правилам, включая домены с частными IP."
                    checked={form.private} onChange={e=>F({...form,private:e.currentTarget.checked})}/>
                  {!adding&&<Switch label="Изменение очереди в клиенте"
                    description="Устройство сможет менять порядок и выключать интерфейсы. Перенос из «Только для правил» настраивается в разделе «Очереди»."
                    checked={form.localGroups} onChange={e=>F({...form,localGroups:e.currentTarget.checked})}/>}
                </section>
                {!adding&&<section className="deviceSection">
                  <b>Режим подключения</b>
                  <SegmentedControl fullWidth value={form.tun?'tun':'proxy'}
                    data={[{label:'Только прокси',value:'proxy'},{label:'Прокси и TUN',value:'tun'}]}
                    onChange={value=>F({...form,tun:value==='tun'})}/>
                  {form.tun&&<Textarea autosize minRows={2} maxRows={8} label="Сайты для ручной проверки"
                    description="Необязательно. До 8 адресов вида example.org:443, по одному в строке."
                    value={form.checks} onChange={e=>F({...form,checks:e.currentTarget.value})}/>}
                  <small>Сохранение отменит выданный код. Изменение доступа может прервать подключение.</small>
                </section>}
              </>
            )}
            {error && <Alert color="red">{error}</Alert>}
            <div className="line end deviceSubmit">
              <Button type="button" variant="default" disabled={busy} onClick={() => review?back():F(null)}>
                {review?'Назад':'Отмена'}
              </Button>
              <Button type="submit" disabled={addressChanged||(!actions[act]&&!form.label.trim())} loading={busy} color={['block', 'delete'].includes(act) ? 'red' : 'blue'}>
                {actions[act]?.[0] || (!review?'Проверить изменения':act === 'create' ? 'Получить код' : 'Сохранить и применить')}
              </Button>
            </div>
          </form>
        )}
      </SetupDrawer>
      <SetupDrawer step={0} zIndex={250} closeOnClickOutside={false} opened={!!invite} title="Код подключения" onClose={() => I(null)}>
        {invite && (
          <div className="stack">
            {invited?.paired && invited.serial > invite.serial + 1 && !invited.expires ? (
              <Alert color="teal">Устройство привязано</Alert>
            ) : (
              <>
                <p>
                  Откройте добавление сервера в приложении MultiPassport. Отсканируйте QR-код, выберите его изображение или вставьте код вручную. Код действует до{' '}
                  {stamp(invite.expires)}.
                </p>
                {invite.addresses?.map(address => <strong key={address}>{address}</strong>)}
                {invite.code && (
                  <QRCodeSVG value={invite.code} size={264} marginSize={4} level="M"
                    style={{ alignSelf: 'center' }} title="Одноразовая привязка MultiPassport" />
                )}
                <Textarea
                  readOnly
                  autosize maxRows={3}
                  value={invite.code}
                  onFocus={(e) => e.target.select()}
                  aria-label="Одноразовый код"
                />
                <small>Код действует один раз. Передайте его только владельцу устройства.</small>
                <Button
                  leftSection={<Copy size={15} />}
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(invite.code)
                      C(true)
                    } catch {
                      C(null)
                    }
                  }}
                >
                  {copied === null
                    ? 'Выделите код и скопируйте вручную'
                    : copied
                      ? 'Скопировано'
                      : 'Скопировать код'}
                </Button>
              </>
            )}
          </div>
        )}
      </SetupDrawer>
    </>
  )
}
