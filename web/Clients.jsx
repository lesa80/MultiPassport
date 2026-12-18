import { QRCodeSVG } from 'qrcode.react'
import { isDomain, ruleRows } from './conditions.mjs'
import React, { useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Drawer,
  Tabs,
  Modal,
  MultiSelect,
  SegmentedControl,
  Select,
  Switch,
  Textarea,
  TextInput,
} from '@mantine/core'
import { Monitor, Plus, Copy, ArrowRight, KeyRound, Settings2, Ban, Trash2 } from 'lucide-react'
import Grid from './Grid'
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
export default function Clients({ d, api, refresh, Box, configure, initialDevice, runtime, jump, size }) {
  const [selected, S] = useState(initialDevice||''),
    [form, F] = useState(null)
  const [error, E] = useState(''),
    [busy, B] = useState(false),
    [invite, I] = useState(null),
    [copied, C] = useState(false)
  const rows = d.clients || [],
    current = rows.find((r) => r.id === selected)
  const rules = ruleRows(d.config.rules || [])
  const groupName = id => d.config.routing?.names?.[id] || id
  const groups = Object.keys(d.config.groups || {}).map(value => ({value, label: groupName(value)}))
  const own = (r) => rules.filter((x) => x.device === r.id)
  const general = rules.filter((x) => !x.device && !x.disabled)
  const check = general.find(
    (x) => !x.app && (!x.port || x.port === 443) && isDomain(x.match) && /[a-z]/.test(x.match),
  )
  const open = (action, r = {}) => {
    E('')
    F({
      action,
      id: r.id,
      serial: r.serial,
      role: r.role || 'client',
      label: r.label || '',
      source: r.source || '',
      private: !!r.private,
      localGroups: !!r.localGroups,
      rulesOnly: (r.rulesOnly || []).filter(id => groups.some(g => g.value === id)),
      external: !!r.external,
      externalOnly: !!r.externalOnly,
      externalPanel: !!r.externalPanel,
      public: !!r.public,
      tun: r.id ? !!r.checks?.length : !!check,
      checks: r.checks?.length ? r.checks.join('\n') : check ? check.match + ':443' : '',
    })
  }
  async function submit(e) {
    e.preventDefault()
    B(true)
    E('')
    try {
      const { tun, ...values } = form
      if (tun && !values.checks.trim() && (act === 'edit' || act === 'create'))
        throw new Error('Укажите контрольный адрес TUN')
      if (['create','edit'].includes(act) && values.external && !d.serverInfo?.external && !(form.id && current?.external && (!values.externalOnly || current.externalAddress)))
        throw new Error('Сначала укажите внешний адрес в настройках сервера')
      const res = await api('clients', {
        ...values,
        source: values.externalOnly ? '' : values.source,
        checks: tun ? values.checks.split(/\s+/).filter(Boolean) : [],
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
  const invited = invite && rows.find((x) => x.id === invite.id)
  return (
    <>
      <Box>
          {!d.pairEnabled && <Alert color="orange">Для регистрации нужен управляемый вход на сервере.</Alert>}
          <Grid
            name="registered"
            extra={<Button size="xs" leftSection={<Plus size={16}/>} disabled={!d.pairEnabled} onClick={()=>open('create')}>Добавить устройство</Button>}
            rows={rows}
            cols={cols}
            live
            getKey={(r) => r.id}
            onRow={(r) => S(r.id)}
            placeholder="Имя или IP устройства"
            empty="Нет зарегистрированных устройств или совпадений"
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
                  {!current.checks?.length
                    ? 'Только прокси'
                    : current.public
                      ? 'Прокси, домены и весь TCP'
                      : 'Прокси и домены'}
                </dd>
                <dt>Публичный TCP</dt>
                <dd>{current.public ? 'Включён' : 'Только по правилам'}</dd>
                <dt>Выбор групп на устройстве</dt>
                <dd>{current.localGroups ? 'Разрешён' : 'Запрещён'}</dd>
                {!!current.rulesOnly?.length && <>
                  <dt>Только для правил</dt>
                  <dd>{current.rulesOnly.map(groupName).join(', ')}</dd>
                </>}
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
              <h2>Ограничить доступ</h2>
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
      <Modal
        centered
        opened={!!form}
        onClose={() => !busy && F(null)}
        title={actions[act]?.[0] || (act === 'create' ? 'Добавить устройство' : 'Настройки устройства')}
      >
        {form && (
          <form className="stack" onSubmit={submit}>
            {actions[act] ? (
              <>
                <b>{form.label}</b>
                <p>{actions[act][1]}</p>
              </>
            ) : (
              <>
                <TextInput
                  required
                  maxLength={96}
                  label="Имя устройства"
                  value={form.label}
                  onChange={(e) => F({ ...form, label: e.currentTarget.value })}
                />
                <Select
                  label="Роль устройства"
                  description={permissions[form.role]}
                  value={form.role}
                  data={Object.entries(roles).map(([value,label])=>({value,label}))}
                  onChange={(role)=>F({...form,role})}
                />
                <div className="server-addresses">
                  <b>Доступ к серверу</b>
                  <SegmentedControl
                    fullWidth
                    aria-label="Доступ к серверу"
                    value={form.externalOnly ? 'outside' : form.external ? 'both' : 'local'}
                    data={[
                      {label: 'Локальный', value: 'local'},
                      {label: 'Внешний', value: 'outside', disabled: !d.serverInfo?.external && !current?.externalAddress},
                      {label: 'Оба', value: 'both', disabled: !d.serverInfo?.external && !current?.externalAddress},
                    ]}
                    onChange={mode => F({
                      ...form, external: mode !== 'local', externalOnly: mode === 'outside',
                      externalPanel: mode !== 'local' && form.externalPanel,
                    })}
                  />
                  {!form.externalOnly && <small>Локальный · {current?.id === form.id && current ? current.listen : d.pairAddress}</small>}
                  {form.external && <small>Внешний · {d.serverInfo?.external || (form.id && current?.externalAddress) || 'Не задан в настройках сервера'}</small>}
                </div>
                {!d.serverInfo?.external && !current?.externalAddress && <div>
                  <small>Для внешнего доступа нужен адрес сервера.</small>
                  <button type="button" className="link" onClick={configure}>Задать внешний адрес</button>
                </div>}
                {!form.externalOnly && <TextInput
                  label="Ограничить по локальному IP клиента"
                  placeholder="Любой адрес в частной сети"
                  description="Необязательно. Укажите один частный IPv4."
                  value={form.source}
                  onChange={(e) => F({ ...form, source: e.currentTarget.value })}
                />}
                {form.external && <Switch
                  label="Веб-панель извне"
                  description={form.role === 'admin' ? "Разрешает управление сервером из интернета с сертификатом этого администратора." : "Доступ по текущей роли устройства."}
                  checked={form.externalPanel}
                  onChange={(e) => F({ ...form, externalPanel: e.currentTarget.checked })}
                />}
                <details open={act==='edit'}>
                  <summary>Права трафика и режим TUN</summary>
                  <div className="stack">
                <Switch
                  label="Публичный TCP вне правил"
                  description="Разрешает полный режим и общую очередь групп. UDP и IPv6 включаются отдельно."
                  checked={form.public}
                  onChange={(e) => F({ ...form, public: e.currentTarget.checked })}
                />
                <Switch
                  label="Выбор групп на устройстве"
                  description="Пользователь может добавлять в общую очередь группы из своих правил. При отключении основной группы правила устройство выполняет DNS-запрос и подключается напрямую."
                  checked={form.localGroups}
                  onChange={(e) => F({ ...form, localGroups: e.currentTarget.checked })}
                />
                <MultiSelect
                  label="Только для правил"
                  description="Эти группы исключены из общей очереди устройства даже после сброса. В явных правилах они остаются доступны."
                  placeholder={form.rulesOnly.length ? undefined : 'Нет ограничений'}
                  data={groups}
                  value={form.rulesOnly}
                  onChange={rulesOnly => F({ ...form, rulesOnly })}
                  searchable
                  clearable
                  nothingFoundMessage="Группы не найдены"
                />
                <Switch
                  label="Доступ к внутренним сетям"
                  description="Разрешает частные IP по общим и персональным правилам, включая адреса из DNS. Вне правил доступ закрыт."
                  checked={form.private}
                  onChange={(e) => F({ ...form, private: e.currentTarget.checked })}
                />
                <SegmentedControl
                  fullWidth
                  value={form.tun ? 'tun' : 'proxy'}
                  data={[
                    { label: 'Только прокси', value: 'proxy' },
                    { label: 'Прокси и TUN', value: 'tun' },
                  ]}
                  onChange={(value) => F({ ...form, tun: value === 'tun' })}
                />
                {form.tun && (
                  <Textarea
                    autosize
                    minRows={2}
                    maxRows={8}
                    label="Контрольные адреса TUN"
                    description="До 8 адресов вида example.org:443, по одному в строке. Для первого нужно действующее правило."
                    value={form.checks}
                    required
                    onChange={(e) => F({ ...form, checks: e.currentTarget.value })}
                  />
                )}
                {act === 'edit' && (
                  <small>
                    Смена IP или отзыв прав прервёт соединения. После отключения TUN переподключите прокси.
                    Действующий код будет отменён.
                  </small>
                )}
                  </div>
                </details>
              </>
            )}
            {error && <Alert color="red">{error}</Alert>}
            <div className="line end">
              <Button variant="default" disabled={busy} onClick={() => F(null)}>
                Отмена
              </Button>
              <Button type="submit" loading={busy} color={['block', 'delete'].includes(act) ? 'red' : 'blue'}>
                {actions[act]?.[0] || (act === 'create' ? 'Получить код' : 'Сохранить')}
              </Button>
            </div>
          </form>
        )}
      </Modal>
      <Modal centered opened={!!invite} title="Код подключения" onClose={() => I(null)}>
        {invite && (
          <div className="stack">
            {invited?.paired && invited.serial > invite.serial + 1 && !invited.expires ? (
              <Alert color="teal">Устройство привязано</Alert>
            ) : (
              <>
                <p>
                  Отсканируйте QR-код, выберите его изображение или вставьте код вручную. Код действует до{' '}
                  {stamp(invite.expires)}.
                </p>
                {invite.addresses?.map(address => <strong key={address}>{address}</strong>)}
                {invite.code && (
                  <QRCodeSVG value={invite.code} size={264} marginSize={4} level="M"
                    style={{ alignSelf: 'center' }} title="Одноразовая привязка MultiPassport" />
                )}
                <Textarea
                  readOnly
                  autosize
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
      </Modal>
    </>
  )
}
