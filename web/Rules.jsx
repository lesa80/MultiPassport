import React, { useState, useMemo } from 'react'
import {
  Button,
  Select,
  Modal,
  TextInput,
  NumberInput,
  Switch,
  Checkbox,
  SegmentedControl,
  Alert,
  Drawer,
  ActionIcon,
  Tooltip,
} from '@mantine/core'
import { ArrowUp, ArrowDown, X, Pencil, Trash2, Plus, ChevronRight, Settings2 } from 'lucide-react'
import { pathColumn } from './ConnectionPath.jsx'
import Grid from './Grid.jsx'
import { AppSelector } from './AppSelector.jsx'
import { appKinds } from './appRules.mjs'
import { describeRows, displayMatch, isDomain, privateDestination, ruleDestination, ruleRows, ruleTitle as title, saveRule } from './conditions.mjs'
import { unhealthy } from './Health.jsx'

function RouteSummary({ id, d, cfg }) {
  const { chains, names, failover } = cfg.routing
  const paths = cfg.groups[id] || []
  const name = (k) => names[k] || k
  const path = (key) => chains[key].map(name).join(' → ')
  const matches = (key) => {
    const steps = chains[key]
    const exit = steps.at(-1).replace(/^(wifi|lan):/, '')
    const live = d.exits.find((x) => x.id === exit)
    if (!live || live.error || unhealthy(d, exit)) return false
    if (steps.length > 1 && d.config.exits[exit].transport !== steps.at(-2).replace(/^(wifi|lan):/, ''))
      return false
    if (steps[0].includes(':')) {
      const devs =
        steps.length > 1 ? d.exits.find((x) => x.id === steps[0].split(':')[1])?.devices : live.devices
      return devs?.some(
        (dev) =>
          steps[0].startsWith(d.media?.[dev] + ':') &&
          (steps.length === 1 || live.path?.[0]?.endsWith('(' + dev + ')')),
      )
    }
    return true
  }
  const first = paths.find(matches)
  const others = paths.filter((k) => k !== first)
  return (
    <small className="routeHint">
      {first ? (
        <strong>Доступно · {path(first)}</strong>
      ) : (
        <span className="vpnError">Нет подтверждённого пути</span>
      )}
      {first &&
        others.length > 0 &&
        '　/　' +
          others
            .map((k) => path(k) + (failover === id && k === paths[0] ? ' (возврат вручную)' : ''))
            .join('　/　')}
    </small>
  )
}
const deviceMedia = {auto:'Авто', wifi:'Wi-Fi', ethernet:'Ethernet'}
const routeKey = r => r.localInterface ? '@'+r.localInterface : r.via
const devicePath = kind => 'Устройство → '+deviceMedia[kind]
const shared = (rule) => rule.via === 'auto'
const groupOrder = (rule) => [rule.via, ...(rule.fallbackGroups || [])]
export const sharedOrder = (routing) => routing.defaultGroups || ['default']
export function ruleOrderText(rule, routing) {
  if (rule.localInterface) return devicePath(rule.localInterface)
  const ids = shared(rule) ? sharedOrder(routing) : groupOrder(rule)
  const path = ids.map((id) => routing.names[id] || id).join(' → ')
  return shared(rule) ? 'Общая очередь · ' + path : path
}
const sameOrder = (a, b) => a.localInterface===b.localInterface && groupOrder(a).join('/') === groupOrder(b).join('/')

function PrivateAccessHint({ rule, clients }) {
  const client = clients?.find((c) => c.id === rule.device)
  if (client && !client.private)
    return (
      <Alert color="orange">
        Устройство «{client.label || client.id}» не сможет подключиться к этому адресу.
        В разделе «Устройства» выберите устройство, откройте «Права и доступ» и включите «Доступ к внутренним сетям».
      </Alert>
    )
  return (
    <small>
      Доступ к частным адресам зависит от прав в разделе «Устройства».
      {(shared(rule) || rule.fallbackGroups?.length > 0) && ' Проверьте, что все группы очереди подходят для этой сети.'}
    </small>
  )
}

function RouteChoice({rule,choices,onChange,routing,clients}) {
  const [kind,setKind] = useState(rule.localInterface || 'auto')
  const [server,setServer] = useState(rule.localInterface ? {via:'default'} : {via:rule.via,fallbackGroups:rule.fallbackGroups})
  const direct = !!rule.localInterface
  const client=clients?.find(c=>c.id===rule.device)
  const udpDisabled = rule.protocol==='udp' && client?.settings && !client.settings.udp
  return <div className="stack">
    <b>Маршрутизация</b>
    <SegmentedControl fullWidth aria-label="Маршрутизация" value={direct?'device':'server'}
      data={[{value:'server',label:'Через прокси-сервер'},{value:'device',label:'Напрямую с устройства'}]}
      onChange={value=>{
        if(value==='device'){
          setServer({via:rule.via,fallbackGroups:rule.fallbackGroups})
          onChange({...rule,via:'',fallbackGroups:undefined,localInterface:kind})
        }else{
          onChange({...rule,...server,localInterface:undefined})
        }
      }}/>
    {direct ? <>
      <Select label="Интерфейс устройства" allowDeselect={false} value={rule.localInterface}
        data={Object.entries(deviceMedia).map(([value,label])=>({value,label:value==='auto'?'Авто · Wi-Fi или Ethernet':label}))}
        onChange={value=>{ setKind(value); onChange({...rule,localInterface:value}) }}/>
      <small>Устройство само выполняет DNS-запрос и открывает соединение. В журнал передаются только сведения о соединении. При ошибке перехода на сервер нет.</small>
      {(!client?.runtime?.build || Number(client.runtime.build)<26) && <Alert color="orange">Для прямого маршрута нужен клиент macOS сборки 26 или новее.</Alert>}
    </> : <RuleQueue rule={rule} choices={choices} onChange={onChange} routing={routing}/>}
    {udpDisabled && <Alert color="orange">На устройстве отключён UDP. Откройте «Устройства», выберите устройство и на вкладке «Подключение» включите UDP по правилам.</Alert>}
  </div>
}

function RuleQueue({ rule, choices, onChange, routing }) {
  const [manual, setManual] = useState(null)
  const inherited = shared(rule)
  function toggle(enabled) {
    if (enabled) {
      setManual({ via: rule.via, fallbackGroups: rule.fallbackGroups })
      onChange({ ...rule, via: 'auto', fallbackGroups: undefined })
    } else {
      const [via, ...rest] = sharedOrder(routing)
      onChange({ ...rule, ...(manual || { via, fallbackGroups: rest.length ? rest : undefined }) })
    }
  }
  return (
    <div className="ruleOrder">
      <Switch
        label="Использовать общую очередь"
        checked={inherited}
        onChange={(event) => toggle(event.currentTarget.checked)}
      />
      {inherited ? (
        <>
          <strong>{sharedOrder(routing).map((id) => routing.names[id]).join(' → ')}</strong>
          <small>Если изменить общую очередь, правило автоматически подхватит новый порядок групп.</small>
        </>
      ) : (
        <GroupOrder rule={rule} choices={choices} onChange={onChange} />
      )}
    </div>
  )
}

function GroupOrder({ rule, choices, onChange, defaults }) {
  const order = groupOrder(rule)
  const available = choices.filter((o) => !order.includes(o.value))
  function update([via, ...rest]) {
    onChange({ ...rule, via, fallbackGroups: rest.length ? rest : undefined })
  }
  function move(i, j) {
    const next = order.slice()
    next.splice(j, 0, ...next.splice(i, 1))
    update(next)
  }
  return (
    <div className={defaults ? 'ruleOrder' : 'stack'}>
      <b>Порядок групп</b>
      <small>
        {defaults
          ? 'Сервер начинает с первой группы и переходит к следующей, если доступные цепочки не дали ответа.'
          : 'Если ни одна активная цепочка группы не подключилась, сервер пробует следующую группу.'}
      </small>
      {order.map((id, i) => {
        const name = choices.find((o) => o.value === id)?.label || id
        return (
          <div key={id} className="ruleGroupRow">
            <span>{i + 1}</span>
            <Select
              aria-label={i ? 'Группа ' + (i + 1) : 'Группа'}
              description={defaults?.(id)}
              inputWrapperOrder={['label', 'input', 'description', 'error']}
              data={choices.filter((o) => o.value === id || !order.includes(o.value))}
              allowDeselect={false}
              value={id}
              onChange={(v) => {
                if (v) update(order.map((k) => (k === id ? v : k)))
              }}
            />
            {order.length > 1 && (
              <>
                <ActionIcon
                  type="button"
                  variant="default"
                  aria-label={'Выше · ' + name}
                  disabled={!i}
                  onClick={() => move(i, i - 1)}
                >
                  <ArrowUp size={15} />
                </ActionIcon>
                <ActionIcon
                  type="button"
                  variant="default"
                  aria-label={'Ниже · ' + name}
                  disabled={i === order.length - 1}
                  onClick={() => move(i, i + 1)}
                >
                  <ArrowDown size={15} />
                </ActionIcon>
                <ActionIcon
                  type="button"
                  variant="subtle"
                  color="red"
                  aria-label={'Убрать из очереди · ' + name}
                  onClick={() => update(order.filter((k) => k !== id))}
                >
                  <X size={16} />
                </ActionIcon>
              </>
            )}
          </div>
        )
      })}
      {!!available.length && (
        <Select
          key={order.length}
          aria-label="Добавить резервную группу"
          placeholder="Добавить резервную группу"
          leftSection={<Plus size={15} />}
          data={available}
          value={null}
          onChange={(v) => {
            if (v && !order.includes(v)) update([...order, v])
          }}
        />
      )}
    </div>
  )
}
export function GroupOrderReview({ before, after }) {
  const key = (r) => JSON.stringify([r.device || '', r.match, r.app || '', r.appMatch || null, r.port || 0, r.protocol || ''])
  const saved = new Map((before.rules || []).map((r) => [key(r), r]))
  const inherited = ruleRows(after.rules).filter(shared)
  const privateRules = inherited.filter((r) => !r.disabled && privateDestination(r.match))
  const changes = ruleRows(after.rules.filter((r) => {
    const prev = saved.get(key(r))
    return prev ? !sameOrder(prev, r) : r.localInterface || shared(r) || r.fallbackGroups?.length
  }))
  const changedDefaults =
    JSON.stringify(before.routing.defaultGroups) !== JSON.stringify(after.routing.defaultGroups)
  if (!changes.length && !changedDefaults) return null
  return (
    <div className="mp-changes">
      <b>{changes.some(r=>r.localInterface)?'Изменения маршрутов':'Новый порядок групп'}</b>
      {changedDefaults && (
        <div>
          Общая очередь · все устройства
          <small>
            {sharedOrder(after.routing).map((id) => after.routing.names[id]).join(' → ')}
          </small>
          {inherited.length > 0 && <small>Связанных правил · {inherited.length}</small>}
          {privateRules.length > 0 && (
            <Alert color="orange">
              Проверьте доступ к частным IP через все группы очереди. Назначения ·{' '}
              {privateRules.map(title).join(', ')}
            </Alert>
          )}
        </div>
      )}
      {changes.map((r, i) => (
        <div key={i}>
          {r.device || 'Общие'} · {title(r)}
          <small>
            {ruleOrderText(r, after.routing)}
          </small>
        </div>
      ))}
    </div>
  )
}

function relationship(r, all) {
  if (r.conflict) return 'Конфликт условий'
  const parents = r.links.filter((x) => x.kind === 'parent')
  const children = r.links.length - parents.length
  const lead = parents.length === 1 && sameOrder(all[parents[0].index], r) ? 'Уточняет ' : 'Исключение из '
  return [
    parents.length === 1
      ? lead + title(all[parents[0].index])
      : parents.length
        ? 'Базовых условий · ' + parents.length
        : '',
    children ? 'Уточнений · ' + children : '',
  ]
    .filter(Boolean)
    .join('　')
}
export default function Rules({ cfg, d, patch, choices, devices, Box, focus }) {
  const route=location.hash.split('/')[1]
  const selectedGroup=Object.hasOwn(cfg.groups,route)?route:null
  const [scope, choose] = useState(focus?.device || (selectedGroup?'*':''))
  const newRule = focus?.rule
  const [editing, E] = useState(() =>
    focus?.app
      ? {
          sources: [],
          anyAddress: true,
          includeSubdomains: true,
          name: '',
          match: '',
          port: 0,
          via: 'default',
          device: focus.device,
          app: focus.app,
          appMatch: focus.appMatch,
        }
      : null,
  )

  const rules = cfg.rules
  const all = useMemo(() => describeRows(rules), [rules])
  const [related, S] = useState(()=>newRule ? all.find(r=>r.sources.includes(rules.indexOf(newRule)))?.index : null)
  const names = cfg.routing.names
  const options = [
    { value: '/', label: 'Общие правила' },
    ...(selectedGroup ? [{value:'*',label:'Все области'}] : []),
    ...Object.keys(devices).map((value) => ({
      value,
      label: d.clients?.find((x) => x.id === value)?.label || value,
    })),
  ]
  const items = all.filter(r=>(scope==='*'||!r.device||r.device===scope) &&
    (!selectedGroup || (!r.localInterface && (shared(r)?sharedOrder(cfg.routing):groupOrder(r)).includes(selectedGroup))))
  const [defaultDraft, setDefaultDraft] = useState(null)
  const allowed = scope==='*'|| !scope || !!devices[scope]
  const order = cfg.routing.defaultGroups || [devices[scope] || 'default']
  const label = (id) => id?.startsWith('@') ? devicePath(id.slice(1)) : id === 'auto' ? 'Общая очередь' : names[id] || id
  const paths = (id) => (cfg.groups[id]||[]).map(label).join(' / ')
  const orderText = (r) => ruleOrderText(r, cfg.routing)
  function edit(i, via = 'default') {
    S(null)
    if (i == null) {
      E({ sources: [], includeSubdomains: true, name: '', match: '', port: 0, ...(via.startsWith('@') ? {localInterface:via.slice(1),via:''} : {via}), device: scope==='*'?'':scope })
    } else {
      const { sources, match, includeSubdomains } = all[i]
      E({ ...rules[sources[0]], sources, match, includeSubdomains, anyAddress: !match })
    }
  }
  function updateRow(row, remove = false) {
    patch({ rules: rules.flatMap((r, i) => {
      if (!row.sources.includes(i)) return [r]
      return remove ? [] : [{ ...r, disabled: !r.disabled }]
    }) })
  }
  const field = (key, value) => E({ ...editing, [key]: value })
  const canSave = editing && (editing.anyAddress ? !!editing.app?.trim() : !!editing.match.trim()) &&
    (!editing.appKind || editing.appKind==='name' || !!editing.appMatch)
  const groups = [
    { id: 'via', title: 'По группам', value: routeKey, label, hide: 'via' },
    { id: 'family', title: 'По доменам и IP', value: (r) => r.family },
    { id: 'app', title: 'По приложениям', value: (r) => r.app || 'Все приложения', hide: 'app' },
    { id: 'type', title: 'По типу назначения', value: (r) => r.type },
  ]
  const cols = [
    {
      id: 'on',
      title: 'Вкл.',
      width: 85,
      min: 81,
      essential: true,
      value: (r) => Number(!r.disabled),
      text: (r) => (r.disabled ? 'Выключено' : 'Включено'),
      render: (r) =>
        scope && !r.device ? (
          <small style={{ color: r.disabled ? '#b52a34' : '#216949' }}>{r.disabled ? 'Выкл.' : 'Вкл.'}</small>
        ) : (
          <Switch
            size="xs"
            aria-label={'Включено · ' + title(r)}
            checked={!r.disabled}
            onChange={() => updateRow(r)}
          />
        ),
    },
    {
      id: 'match',
      title: 'Назначение',
      width: 272,
      min: 156,
      essential: true,
      value: ruleDestination,
      render: (r) => (
        <>
          <b>{ruleDestination(r)}</b>
          {r.app && <span className="ruleNote" title={r.appMatch ? [r.appMatch.team,r.appMatch.id].filter(Boolean).join(' · ') : 'Без проверки подписи'}>{appKinds[r.appMatch?.kind || 'name']}</span>}
          {r.includeSubdomains && <span className="ruleNote">+ поддомены</span>}
          {scope && !r.device && <span className="ruleNote">Общее</span>}
          {r.links.length > 0 && (
            <button
              className={'plain ruleRelation' + (r.conflict ? ' conflict' : '')}
              onClick={() => S(r.index)}
            >
              {relationship(r, all)}
            </button>
          )}
        </>
      ),
    },
    {
      id: 'port',
      title: 'Порт',
      width: 96,
      min: 86,
      value: (r) => r.port || 0,
      text: (r) => r.port || 'Любой',
    },
    { id: 'protocol', title: 'Протокол', width: 116, value: r=>r.protocol?.toUpperCase() || 'TCP и UDP' },
    { id: 'app', title: 'Приложение', width: 165, hidden: true, filterWhenHidden: true, value: (r) => r.app || 'Все' },
    {...pathColumn(r=>!!r.localInterface,r=>r.localInterface?deviceMedia[r.localInterface]:orderText(r)),width:228,render:r=><div className="eventPath">
      {pathColumn(r=>!!r.localInterface,r=>r.localInterface?deviceMedia[r.localInterface]:orderText(r)).render(r)}
      <span>{r.localInterface ? orderText(r) : shared(r) ?
        <button className="link" onClick={()=>setDefaultDraft({via:order[0],fallbackGroups:order.slice(1)})}>Общая очередь</button> :
        groupOrder(r).map((id,i)=><React.Fragment key={id}>{i>0?' → ':''}<a className="link" href={'#groups/'+id}>{label(id)}</a></React.Fragment>)}</span>
    </div>},
    { id: 'via', title: 'Группа', width: 155, hidden:true, filterWhenHidden:true, value: (r) => label(routeKey(r)) },
    { id: 'type', title: 'Тип', hidden: true, value: (r) => r.type },
    { id: 'scope', title: 'Область', hidden: true, value: (r) => r.device || 'Общие' },
    {
      id: 'links',
      title: 'Связи',
      hidden: true,
      value: (r) => (r.conflict ? 'Конфликт' : r.links.length ? 'Пересечение' : 'Нет'),
    },
    {
      id: 'ops',
      title: '',
      fixed: true,
      width: 84,
      render: (r) =>
        scope && !r.device ? (
          <button
            className="link"
            onClick={() => {
              choose('')
              edit(r.index)
            }}
          >
            К общим
          </button>
        ) : (
          <div className="ruleIcons">
            <Tooltip label="Изменить">
              <ActionIcon
                variant="subtle"
                color="gray"
                aria-label={'Изменить · ' + title(r)}
                onClick={() => edit(r.index)}
              >
                <Pencil size={15} />
              </ActionIcon>
            </Tooltip>
            <Tooltip label="Удалить">
              <ActionIcon
                variant="subtle"
                color="red"
                aria-label={'Удалить · ' + title(r)}
                onClick={() => updateRow(r, true)}
              >
                <Trash2 size={15} />
              </ActionIcon>
            </Tooltip>
          </div>
        ),
    },
  ]
  const current = all[related]
  const conflicts = items.filter((r) => r.conflict)
  return (
    <Box>
      {selectedGroup && <div className="gridTags">
        <a className="link" href="#rules">Группа · {label(selectedGroup)} ×</a>
      </div>}
      <div className="fallback defaultQueue">
        <div>
          <b>Если нет подходящего правила</b>
          {scope&&scope!=='*'&&<small>Порядок сервера{d.clients?.find(c=>c.id===scope)?.localGroups?' · устройство может изменить его':''}</small>}
        </div>
        <div className="defaultSteps">
          {order.map((id, i) => (
            <React.Fragment key={id}>
              {i > 0 && <ChevronRight size={15} />}
              <span title={paths(id)}>
                <b>{i + 1}</b>
                {label(id)}
              </span>
            </React.Fragment>
          ))}
        </div>
        <Button
          size="xs"
          variant="default"
          leftSection={<Settings2 size={15} />}
          onClick={() => setDefaultDraft({ via: order[0], fallbackGroups: order.slice(1) })}
        >
          Настроить порядок
        </Button>
      </div>
      {!allowed && <Alert color="orange">Для этого устройства разрешены только назначения из правил.</Alert>}
      <Modal
        title="Общая очередь"
        opened={!!defaultDraft}
        centered
        onClose={() => setDefaultDraft(null)}
        size="md"
      >
        {defaultDraft && (
          <div className="stack">
            <div>
              Порядок действует для публичного трафика вне правил и для правил с опцией «Использовать общую очередь».
              {' '}Таких правил в профиле — {all.filter(shared).length}.
            </div>
            <GroupOrder defaults={paths} rule={defaultDraft} choices={choices} onChange={setDefaultDraft} />
            <small>
              Для HTTPS проверяем начало TLS и, если есть резерв, доступность сайта отдельным HEAD / без
              данных клиента. Для HTTP повторяем только GET и HEAD без тела до первого ответа. Для прочих
              протоколов проверяем подключение TCP.
            </small>
            <small>Для UDP вне правил выберите «По правилам и общей очереди» в настройках устройства. Повторная отправка датаграмм не выполняется.</small>
            <div className="line end">
              <Button variant="default" onClick={() => setDefaultDraft(null)}>
                Отмена
              </Button>
              <Button
                onClick={() => {
                  patch({ routing: { ...cfg.routing, defaultGroups: groupOrder(defaultDraft) } })
                  setDefaultDraft(null)
                }}
              >
                В черновик
              </Button>
            </div>
          </div>
        )}
      </Modal>
      {!!conflicts.length && (
        <Alert color="red">
          Повторяющихся активных условий — {conflicts.length}.{' '}
          <button className="link" onClick={() => S(conflicts[0].index)}>
            Показать конфликт
          </button>
        </Alert>
      )}
      <Grid
        key={scope}
        name="rules"
        rows={items}
        cols={cols}
        groups={groups}
        cacheKey={'rules/'+scope+'/'+(selectedGroup||'')}
        beforeSearch={<select className="gridSelect scopePicker" aria-label="Область правил" value={scope||'/'}
          onChange={e=>choose(e.target.value==='/'?'':e.target.value)}>
          {options.map(o=><option key={o.value} value={o.value}>{o.label} · {all.filter(r=>o.value==='*'||(r.device||'/')===o.value).length}</option>)}
        </select>}
        extra={<Button size="xs" leftSection={<Plus size={15}/>} onClick={()=>{if(scope==='*')choose('');edit(null,selectedGroup||'default')}}>Добавить правило</Button>}
        getKey={(r) => r.index}
        placeholder="Поиск правил"
        search={(r) => [title(r), r.appMatch?.team, r.appMatch?.id, ...r.sources.flatMap(i => [rules[i].name, rules[i].match]), orderText(r)].join(' ')}
        rowClass={(r) => (r.disabled ? 'disabled' : '')}
        empty="Нет правил в этой области"
        summary={(xs, kind, id) => (
          <>
            {xs.some((x) => x.disabled) && (
              <small>
                {xs.filter((x) => !x.disabled).length} вкл. · {xs.filter((x) => x.disabled).length} выкл.
              </small>
            )}
            {kind === 'via' ? (
              id.startsWith('@') ? <small>DNS и соединение с устройства</small> : id === 'auto'
                ? <small>{sharedOrder(cfg.routing).map(label).join(' → ')}</small>
                : <RouteSummary id={id} d={d} cfg={cfg} />
            ) : (
              <small>{[...new Set(xs.map((x) => label(routeKey(x))))].join(' · ')}</small>
            )}
          </>
        )}
        groupTools={(_, kind, id) =>
          kind === 'via' && (
            <>
              {id.startsWith('@') ? null : id === 'auto' ? (
                <Tooltip label="Настроить общую очередь">
                  <ActionIcon aria-label="Настроить общую очередь" variant="subtle" color="gray"
                    onClick={() => setDefaultDraft({ via: order[0], fallbackGroups: order.slice(1) })}>
                    <Settings2 size={16} />
                  </ActionIcon>
                </Tooltip>
              ) : <Tooltip label="Настроить группу">
                <ActionIcon
                  component="a"
                  href={'#groups/' + id}
                  aria-label={'Настроить группу · ' + label(id)}
                  variant="subtle"
                  color="gray"
                >
                  <Settings2 size={16} />
                </ActionIcon>
              </Tooltip>}
              <Button
                size="compact-xs"
                variant="subtle"
                leftSection={<Plus size={14} />}
                aria-label={'Добавить в группу · ' + label(id)}
                onClick={() => edit(null, id)}
              >
                Добавить
              </Button>
            </>
          )
        }
      />
      <Drawer position="right" title="Связанные условия" opened={!!current} onClose={() => S(null)}>
        {current && (
          <div className="stack">
            <h2>{title(current)}</h2>
            <small>Сначала проверяются адресные условия устройства. В каждой области приоритет выше у приложения с адресом, затем у адреса и ниже у приложения с любым адресом. Для доменов и сетей выигрывает более точное совпадение.</small>
            <small>
              {current.device || 'Общие'} · {orderText(current)}
            </small>
            <Button
              variant="light"
              onClick={() => {
                choose(current.device || '')
                edit(current.index)
              }}
            >
              Изменить условие
            </Button>
            {current.links.map(({ kind, index }) => {
              const other = all[index]
              return (
                <button
                  key={index}
                  className="plain mpRelated"
                  onClick={() => {
                    choose(other.device || '')
                    edit(index)
                  }}
                >
                  <span>
                    <small>
                      {
                        {
                          parent: 'Базовое условие',
                          child: sameOrder(other, current) ? 'Уточнение' : 'Исключение',
                          conflict: 'Конфликт',
                        }[kind]
                      }
                    </small>
                    <b>{title(other)}</b>
                    <small>
                      {other.device || 'Общие'} · {orderText(other)}
                      {other.disabled ? ' · выключено' : ''}
                    </small>
                  </span>
                  <ChevronRight size={16} />
                </button>
              )
            })}
          </div>
        )}
      </Drawer>
      <Modal
        size="lg"
        title={!editing?.sources.length ? 'Новое правило' : 'Изменить правило'}
        opened={!!editing}
        onClose={() => E(null)}
        centered
      >
        {editing && (
          <form
            className="stack"
            onSubmit={(ev) => {
              ev.preventDefault()
              if (!canSave) return
              const { sources, ...r } = editing
              patch({ rules: saveRule(rules, sources, r) })
              choose(r.device || '')
              E(null)
            }}
          >
            <div className="ruleFields">
              <Select
                label="Где применять"
                allowDeselect={false}
                data={options}
                value={editing.device || '/'}
                onChange={(value) =>
                  E({
                    ...editing,
                    device: value === '/' ? '' : value,
                  })
                }
              />
              <AppSelector key={editing.sources.join()} events={d.history?.events || []} rule={editing} onChange={E} />
              <Select
                label="Назначение"
                allowDeselect={false}
                data={[{value:'address', label:'Адрес или маска'}, {value:'any', label:'Любой адрес'}]}
                value={editing.anyAddress ? 'any' : 'address'}
                onChange={(value) => field('anyAddress', value === 'any')}
              />
              {editing.anyAddress ? (
                <small style={{alignSelf:'center'}}>
                  Для публичных адресов вне адресных правил. Устройство должно иметь доступ к трафику вне правил.
                </small>
              ) : <div className="ruleDestination">
                <TextInput
                  label="Домен, маска, IPv4, IPv6 или подсеть"
                  required
                  placeholder="example.org, .ru или 10.0.0.0/8"
                  description={editing.match.trim().startsWith('.') ? 'Только поддомены, без самого домена.' : undefined}
                  inputWrapperOrder={['label', 'input', 'description', 'error']}
                  value={editing.match}
                  onChange={(ev) => field('match', displayMatch(ev.currentTarget.value.trim()))}
                />
                {isDomain(editing.match) && (
                  <Checkbox
                    label="Включить поддомены"
                    checked={editing.includeSubdomains}
                    onChange={(ev) => field('includeSubdomains', ev.currentTarget.checked)}
                  />
                )}
              </div>}
              <Select label="Протокол" allowDeselect={false} value={editing.protocol||'both'}
                data={[{value:'both',label:'TCP и UDP'},{value:'tcp',label:'TCP'},{value:'udp',label:'UDP'}]}
                onChange={value=>E({...editing,protocol:value==='both'?'':value})}/>
              <NumberInput
                label="Порт"
                placeholder="Любой"
                min={1}
                max={65535}
                allowDecimal={false}
                value={editing.port || ''}
                onChange={(v) => field('port', v)}
              />
            </div>
            {!editing.anyAddress && privateDestination(editing.match) && (
              <PrivateAccessHint rule={editing} clients={d.clients} />
            )}
            <RouteChoice key={editing.sources.join(',')} clients={d.clients} rule={editing} choices={choices} onChange={E} routing={cfg.routing} />
            <Button type="submit" disabled={!canSave}>
              В черновик
            </Button>
          </form>
        )}
      </Modal>
    </Box>
  )
}
