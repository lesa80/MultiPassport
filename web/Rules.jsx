import {SetupDrawer} from './SetupDrawer.jsx'
import React, { useState, useMemo, useEffect } from 'react'
import {
  Button,
  Select,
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
import {ReviewActions,wantsReview} from './ReviewActions.jsx'
import { AppSelector } from './AppSelector.jsx'
import { appKinds } from './appRules.mjs'
import { describeRows, displayMatch, isDomain, privateDestination, ruleDestination, ruleRows, ruleTitle as title, saveRule } from './conditions.mjs'
import {assignRule, changeRules, saveGroup} from './ruleGroups.mjs'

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
      {(shared(rule) || rule.fallbackGroups?.length > 0) && ' Проверьте, что все подключения очереди подходят для этой сети.'}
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
          <small>Если изменить общую очередь, правило автоматически подхватит новый порядок подключений.</small>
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
      <b>Порядок подключений</b>
      <small>
        {defaults
          ? 'Первое подключение используется для запросов вне правил.'
          : 'Перетащите строки в порядке попыток. Резерв используется при ошибке подключения.'}
      </small>
      {order.map((id, i) => {
        const name = choices.find((o) => o.value === id)?.label || id
        return (
          <div key={id} className="ruleGroupRow" draggable
            onDragStart={e=>e.dataTransfer.setData('application/x-mp-connection',id)}
            onDragOver={e=>e.preventDefault()} onDrop={e=>{
              e.preventDefault()
              const from=order.indexOf(e.dataTransfer.getData('application/x-mp-connection'))
              if(from>=0 && from!==i)move(from,i)
            }}>
            <span>{i + 1}</span>
            <Select
              aria-label={i ? 'Подключение ' + (i + 1) : 'Подключение'}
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
          aria-label="Добавить подключение"
          placeholder="Добавить подключение"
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
      <b>{changes.some(r=>r.localInterface)?'Изменения маршрутов':'Новый порядок подключений'}</b>
      {changedDefaults && (
        <div>
          Общая очередь · все устройства
          <small>
            {sharedOrder(after.routing).map((id) => after.routing.names[id]).join(' → ')}
          </small>
          {inherited.length > 0 && <small>Связанных правил · {inherited.length}</small>}
          {privateRules.length > 0 && (
            <Alert color="orange">
              Проверьте доступ к частным IP через все подключения очереди. Назначения ·{' '}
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
export default function Rules({ caption, cfg, d, patch, choices, devices, Box, focus }) {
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
  const collections=cfg.routing.ruleGroups||{}
  const [selection,select]=useState(new Set())
  const selectionKey=JSON.stringify([scope,rules,collections])
  useEffect(()=>{select(new Set());open(null)},[selectionKey])
  const [dialog,open]=useState(null)
  const [warning,warn]=useState('')
  const groupList=device=>Object.entries(collections).filter(([,g])=>(g.device||'')===(device||''))
    .map(([value,g])=>({value,label:g.name}))
  const localGroups=groupList(scope)
  const selected=()=>new Set([...selection].filter(i=>rules[i]&&(rules[i].device||'')===scope))
  function finish(fields,review=false,done){
    patch(fields,review,()=>{
      select(new Set())
      open(null)
      S(null)
      warn('')
      done?.()
    })
  }
  function groupForm(id,indices=new Set()){
    const g=collections[id]
    const first=rules[[...indices][0]]
    const form=g||{name:'',device:scope,via:first?.via??'auto',fallbackGroups:first?.fallbackGroups,localInterface:first?.localInterface}
    warn('')
    open({type:'group',id:id||'rg-'+crypto.randomUUID(),form,indices})
  }
  function toggleSelection(ix){
    const next=selected()
    const remove=ix.every(i=>next.has(i))
    for(const i of ix)remove?next.delete(i):next.add(i)
    select(next)
  }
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
  function edit(i, via = 'default', groupID='') {
    S(null)
    if (i == null) {
      E(assignRule({ sources: [], includeSubdomains: true, name: '', match: '', port: 0, ...(via.startsWith('@') ? {localInterface:via.slice(1),via:''} : {via}), device: scope==='*'?'':scope },groupID,collections))
    } else {
      const { sources, match, includeSubdomains } = all[i]
      E({ ...rules[sources[0]], sources, match, includeSubdomains, anyAddress: !match })
    }
  }
  function updateRow(row, remove = false) {
    finish({ rules: rules.flatMap((r, i) => {
      if (!row.sources.includes(i)) return [r]
      return remove ? [] : [{ ...r, disabled: !r.disabled }]
    }) })
  }
  const field = (key, value) => E({ ...editing, [key]: value })
  const canSave = editing && (editing.anyAddress ? !!editing.app?.trim() : !!editing.match.trim()) &&
    (!editing.appKind || editing.appKind==='name' || !!editing.appMatch)
  const groups = [
    { id: 'collection', title: 'По группам правил', value:r=>r.ruleGroup||'/', label:id=>collections[id]?.name||'Без группы',hide:'collection' },
    { id: 'via', title: 'По подключениям', value: routeKey, label, hide: 'via' },
    { id: 'family', title: 'По доменам и IP', value: (r) => r.family },
    { id: 'app', title: 'По приложениям', value: (r) => r.app || 'Все приложения', hide: 'app' },
    { id: 'type', title: 'По типу назначения', value: (r) => r.type },
  ]
  const count=all.filter(r=>r.sources.some(i=>selection.has(i))).length
  const cols = [
    {id:'select',title:'',essential:true,fixed:true,width:44,min:40,
      render:r=>(r.device||'')===scope && <Checkbox aria-label={'Выбрать · '+title(r)} checked={r.sources.every(i=>selection.has(i))}
        onChange={()=>toggleSelection(r.sources)}/>},
    {id:'collection',title:'Группа правил',width:155,value:r=>collections[r.ruleGroup]?.name||'Без группы'},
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
        groupOrder(r).map((id,i)=><React.Fragment key={id}>{i>0?' → ':''}<a className="link" href={'#connections/'+id}>{label(id)}</a></React.Fragment>)}</span>
    </div>},
    { id: 'via', title: 'Подключение', width: 155, hidden:true, filterWhenHidden:true, value: (r) => label(routeKey(r)) },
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
  return <>
    <div className="heading">{caption}
      <Button leftSection={<Plus size={16}/>} onClick={()=>{if(scope==='*')choose('');edit(null,selectedGroup||'default')}}>Добавить правило</Button>
    </div>
    <Box>
      {selectedGroup && <div className="gridTags">
        <a className="link" href="#rules">Подключение · {label(selectedGroup)} ×</a>
      </div>}
      <div className="fallback defaultQueue">
        <div>
          <b>Если нет подходящего правила</b>
          {!scope&&<small>Сервер пробует подключения по порядку.</small>}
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
      <SetupDrawer reviewable
        title="Общая очередь"
        opened={!!defaultDraft}
        onClose={() => setDefaultDraft(null)}
        size={560}
      >
        {defaultDraft && (
          <div className="stack">
            <div>
              Порядок действует для публичного трафика вне правил и для правил с опцией «Использовать общую очередь».
              {' '}Таких правил в профиле — {all.filter(shared).length}.
            </div>
            <GroupOrder defaults={paths} rule={defaultDraft} choices={choices} onChange={setDefaultDraft} />
            <details><summary>Когда сервер пробует следующее подключение?</summary>
            <small>
              Для HTTPS проверяем начало TLS и, если есть резерв, доступность сайта отдельным HEAD / без
              данных клиента. Для HTTP повторяем только GET и HEAD без тела до первого ответа. Для прочих
              протоколов проверяем подключение TCP.
            </small>
            <small>Для UDP вне правил выберите «По правилам и общей очереди» в настройках устройства. Повторная отправка датаграмм не выполняется.</small></details>
            <div className="line end">
              <Button variant="default" onClick={() => setDefaultDraft(null)}>
                Отмена
              </Button>
            </div>
            <ReviewActions onChoose={review=>{
              patch({routing:{...cfg.routing,defaultGroups:groupOrder(defaultDraft)}},review,()=>setDefaultDraft(null))
            }}/>
          </div>
        )}
      </SetupDrawer>
      {!!conflicts.length && (
        <Alert color="red">
          Повторяющихся активных условий — {conflicts.length}.{' '}
          <button className="link" onClick={() => S(conflicts[0].index)}>
            Показать конфликт
          </button>
        </Alert>
      )}
      {scope!=='*' && <div className="line wrap ruleActions">
        {count ? <>
          <b>Выбрано · {count}</b>
          <Button size="xs" variant="default" onClick={()=>open({type:'move',indices:selected()})}>Переместить</Button>
          <Button size="xs" variant="default" onClick={()=>groupForm('',selected())}>Создать группу из выбранных</Button>
          <Button size="xs" variant="default" onClick={()=>finish(changeRules(cfg,selected(),'enable'))}>Включить</Button>
          <Button size="xs" variant="default" onClick={()=>finish(changeRules(cfg,selected(),'disable'))}>Выключить</Button>
          <Button size="xs" variant="subtle" color="red" onClick={()=>open({type:'remove',indices:selected()})}>Удалить</Button>
          <Button size="xs" variant="subtle" onClick={()=>select(new Set())}>Снять выделение</Button>
        </>:<>
          <Button size="xs" variant="default" leftSection={<Plus size={14}/>} onClick={()=>groupForm('')}>Создать группу</Button>
          {!!localGroups.length&&<Select size="xs" aria-label="Управление группами" placeholder="Изменить группу" searchable data={localGroups} value={null} onChange={id=>id&&groupForm(id)}/>}
          <small>Измените путь группы, чтобы обновить сразу все её правила.</small>
        </>}
      </div>}
      <SetupDrawer reviewable step={dialog?.type==='group'?1:0} opened={!!dialog} onClose={()=>open(null)} size={620}
        title={dialog?.type==='group'?(collections[dialog.id]?'Изменить группу':'Создать группу правил'):dialog?.type==='move'?'Переместить правила':'Удалить выбранные правила?'}>
        {dialog?.type==='group' ? <form className="stack" onSubmit={e=>{
          e.preventDefault()
          try{finish(saveGroup(cfg,dialog.id,dialog.form,dialog.indices),wantsReview(e))}catch(error){warn(error.message)}
        }}>
          <TextInput autoFocus required label="Название группы" maxLength={80} value={dialog.form.name}
            onChange={e=>open({...dialog,form:{...dialog.form,name:e.currentTarget.value}})}/>
          <small>Маршрут изменится у всех правил этой группы. Порядок и приоритет условий сохранятся.</small>
          <RouteChoice key={dialog.id} rule={dialog.form} clients={d.clients} choices={choices} routing={cfg.routing} onChange={form=>open({...dialog,form})}/>
          {warning&&<Alert color="red">{warning}</Alert>}
          <div className="line wrap">
            {collections[dialog.id]&&<Button type="button" variant="subtle" color="red" onClick={()=>finish(saveGroup(cfg,dialog.id,null))}>Расформировать с сохранением маршрутов</Button>}
            <ReviewActions/>
          </div>
        </form>:dialog?.type==='move'?<div className="stack">
          <Select label="Группа правил" data={[{value:'/',label:'Без группы'},...localGroups]} value={dialog.target||null} onChange={target=>open({...dialog,target})}/>
          <small>{dialog.target && dialog.target!=='/'?'Новый маршрут · '+orderText(collections[dialog.target]):'При выходе из группы правила сохраняют её маршрут.'}</small>
          <Button disabled={!dialog.target} onClick={()=>finish(changeRules(cfg,dialog.indices,'move',dialog.target==='/'?'':dialog.target))}>В черновик</Button>
        </div>:dialog?.type==='remove'&&<Button color="red" onClick={()=>finish(changeRules(cfg,dialog.indices,'remove'))}>Удалить из черновика</Button>}
      </SetupDrawer>
      <Grid
        initial={['collection']}
        key={scope}
        name="rules"
        rows={items}
        cols={cols}
        groups={groups}
        cacheKey={'rules/'+scope+'/'+(selectedGroup||'')}
        beforeSearch={<select className="gridSelect scopePicker" aria-label="Область правил" value={scope||'/'}
          onChange={e=>{select(new Set());choose(e.target.value==='/'?'':e.target.value)}}>
          {options.map(o=><option key={o.value} value={o.value}>{o.label} · {all.filter(r=>o.value==='*'||(r.device||'/')===o.value).length}</option>)}
        </select>}
        getKey={(r) => r.index}
        placeholder="Поиск правил"
        search={(r) => [title(r), r.appMatch?.team, r.appMatch?.id, ...r.sources.flatMap(i => [rules[i].name, rules[i].match]), orderText(r),collections[r.ruleGroup]?.name].join(' ')}
        rowClass={(r) => (r.disabled ? 'disabled' : '')}
        empty="Правил пока нет. Добавьте сайт или приложение, для которого нужен особый путь."
        summary={(xs,kind,id)=><small>{kind==='collection' && collections[id] ? orderText(collections[id]) : [...new Set(xs.map(orderText))].slice(0,2).join(' · ')}</small>}
        groupTools={(xs,kind,id)=>{
          const group=kind==='collection' && collections[id]
          if(!group || (group.device||'')!==scope)return null
          const members=rules.flatMap((r,i)=>r.ruleGroup===id?[i]:[])
          const active=members.some(i=>!rules[i].disabled)
          return <>
            <Switch size="xs" checked={active} aria-label={'Включить группу · '+group.name}
              onChange={()=>finish(changeRules(cfg,new Set(members),active?'disable':'enable'))}/>
            <ActionIcon variant="subtle" aria-label={'Настроить группу · '+group.name} onClick={()=>groupForm(id)}><Settings2 size={16}/></ActionIcon>
            <Button size="compact-xs" variant="subtle" aria-label={'Добавить в группу · '+group.name} onClick={()=>edit(null,'default',id)}>Добавить правило</Button>
          </>
        }}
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
      <SetupDrawer reviewable
        size={710}
        closeOnClickOutside={false}
        title={!editing?.sources.length ? 'Новое правило' : 'Изменить правило'}
        opened={!!editing}
        onClose={() => E(null)}
      >
        {editing && (
          <form
            className="stack ruleEditor"
            onSubmit={(ev) => {
              ev.preventDefault()
              if (!canSave) return
              const { sources, ...r } = editing
              finish({ rules: saveRule(rules, sources, r) },wantsReview(ev),()=>{
                choose(r.device || '')
                E(null)
              })
            }}
          >
            <b>1. Для кого и для каких адресов</b>
            <div className="ruleFields ruleBasics">
              <Select
                label="Где применять"
                allowDeselect={false}
                data={options.filter(o=>o.value!=='*')}
                value={editing.device || '/'}
                onChange={(value) =>
                  E({
                    ...editing,
                    device: value === '/' ? '' : value, ruleGroup:undefined,
                  })
                }
              />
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
            </div>
            <details className="ruleLimits" key={editing.anyAddress?'any':'address'} open={!!(editing.anyAddress||editing.app||editing.appMatch||editing.appKind||editing.port||editing.protocol)}>
              <summary>{editing.anyAddress?'Выберите приложение':'Приложение, протокол и порт'}</summary>
              <div className="ruleFields">
              <AppSelector key={editing.sources.join()} events={d.history?.events||[]} rule={editing} onChange={E}/>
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
            </details>
            {!editing.anyAddress && privateDestination(editing.match) && (
              <PrivateAccessHint rule={editing} clients={d.clients} />
            )}
            <b>2. Как направлять запросы</b>
            {groupList(editing.device).length>0&&<Select label="Группа правил" allowDeselect={false} value={editing.ruleGroup||'/'}
              data={[{value:'/',label:'Без группы'},...groupList(editing.device)]}
              onChange={id=>E(assignRule(editing,id==='/'?'':id,collections))}/>}
            {editing.ruleGroup?<small>Маршрут группы · {orderText(editing)}</small>:<RouteChoice key={editing.sources.join(',')} clients={d.clients} rule={editing} choices={choices} onChange={E} routing={cfg.routing} />}
            <ReviewActions disabled={!canSave} hint={canSave?
              [editing.device?options.find(o=>o.value===editing.device)?.label||editing.device:'Все устройства',editing.app,
              editing.anyAddress?'Любой адрес':editing.match,!editing.anyAddress&&isDomain(editing.match)&&editing.includeSubdomains&&'поддомены',
              editing.protocol?.toUpperCase(),editing.port&&'порт '+editing.port].filter(Boolean).join(' · ')+' → '+orderText(editing):
              editing.anyAddress||editing.appKind&&editing.appKind!=='name'&&!editing.appMatch?'Выберите приложение.':'Укажите адрес сайта или сети.'}/>
          </form>
        )}
      </SetupDrawer>
    </Box>
  </>
}
