import React, { useState, useEffect } from 'react'
import { useReactTable, getCoreRowModel, getSortedRowModel } from '@tanstack/react-table'
import { ActionIcon, Button, Checkbox, Popover, TextInput, Tooltip } from '@mantine/core'
import {
  Search,
  Settings2,
  ChevronDown,
  ChevronRight,
  ChevronsUpDown,
  ArrowUp,
  ArrowDown,
  Filter,
  Pause,
  Play,
  X,
  ChevronsDownUp,
  ListTree,
} from 'lucide-react'
import './grid.css'

const collator = new Intl.Collator('ru', { numeric: true, sensitivity: 'base' })
const compare = (a, b) =>
  typeof a === 'number' && typeof b === 'number' ? a - b : collator.compare(String(a ?? ''), String(b ?? ''))
const label = (c, r) => String(c.text ? c.text(r) : (c.value(r) ?? '—'))
const lower = (s) => String(s).toLowerCase()
const distinct = (xs) => [...new Set(xs)]
function Tool({ name, icon: Icon, active, ...props }) {
  return (
    <Tooltip label={name}>
      <ActionIcon
        variant={active ? 'light' : 'subtle'}
        color={active ? 'blue' : 'gray'}
        aria-label={name}
        {...props}
      >
        <Icon size={16} />
      </ActionIcon>
    </Tooltip>
  )
}
export function FilterMenu({ col, rows, selected, set, showTitle = false }) {
  const [query, Q] = useState('')
  const values = col.filterValues ?? distinct([...selected, ...rows.map((r) => label(col, r))]).sort(compare)
  const matches = values.filter((v) => lower(v).includes(lower(query)))
  return (
    <Popover position="bottom-end" shadow="md" width={250} withArrow>
      <Popover.Target>
        {showTitle ? (
          <Button
            size="xs"
            variant={selected.length ? 'light' : 'default'}
            aria-label={'Фильтр · ' + col.title}
            leftSection={<Filter size={13} />}
          >
            {col.title}
          </Button>
        ) : (
          <ActionIcon
            size={23}
            aria-label={'Фильтр · ' + col.title}
            color={selected.length ? 'blue' : 'gray'}
            variant={selected.length ? 'light' : 'subtle'}
          >
            <Filter size={13} />
          </ActionIcon>
        )}
      </Popover.Target>
      <Popover.Dropdown className="gridMenu">
        <b>{col.title}</b>
        {values.length > 7 && (
          <TextInput
            size="xs"
            aria-label="Найти значение"
            placeholder="Найти значение"
            value={query}
            onChange={(e) => Q(e.currentTarget.value)}
          />
        )}
        <div className="gridList">
          {matches.map((v) => (
            <Checkbox
              size="xs"
              key={v}
              label={v || '—'}
              checked={selected.includes(v)}
              onChange={() => set(selected.includes(v) ? selected.filter((x) => x !== v) : [...selected, v])}
            />
          ))}
          {!matches.length && <small>Нет значений</small>}
        </div>
        <button className="link" onClick={() => set([])}>
          Снять фильтр
        </button>
      </Popover.Dropdown>
    </Popover>
  )
}
function read(key, defaults, cols, groups) {
  try {
    const v = JSON.parse(localStorage.getItem(key))
    const ids = cols.map((c) => c.id)
    if (
      v &&
      Array.isArray(v.by) &&
      v.by.every((id) => groups.some((g) => g.id === id)) &&
      Array.isArray(v.sort) &&
      v.sort.every((s) => ids.includes(s.id)) &&
      v.widths &&
      v.visible
    )
      return { ...v, visible: { ...defaults.visible, ...v.visible } }
  } catch {}
  return defaults
}

// Keep transient filters inside one authenticated panel, never in localStorage.
export const GridSession = React.createContext(null)

// Group a sorted, filtered projection. Mutations always target the original item.
export default function Grid({
  name,
  rows,
  cols,
  groups = [],
  initial = [],
  sort = [],
  getKey,
  summary,
  groupTools,
  onRow,
  rowClass,
  live = false,
  placeholder = 'Поиск',
  extra,
  search,
  empty = 'Нет записей',
  quick = [],
  beforeSearch, noSearch=false, cacheKey=name,
}) {
  const key = 'mp.grid.v2.' + name
  const defaults = {
    by: initial,
    sort,
    widths: {},
    visible: Object.fromEntries(cols.filter((c) => c.hidden).map((c) => [c.id, false])),
  }
  const [view, V] = useState(() => read(key, defaults, cols, groups))
  const cache=React.useContext(GridSession)
  const previous=cache?.get(cacheKey)
  const [query, Q] = useState(previous?.query||''),
    [filters, F] = useState(previous?.filters||{}),
    [frozen, P] = useState(null)
  const [folded, C] = useState(previous?.folded||new Set())
  const [mode, M] = useState(() => quick.find((x) => x.id === location.hash.split('/')[1])?.id || previous?.mode || '')
  useEffect(()=>{
    cache?.set(cacheKey,{query,filters,folded,mode})
  },[cache,cacheKey,query,filters,folded,mode])
  const raw = frozen || rows
  useEffect(() => {
    try {
      localStorage.setItem(key, JSON.stringify(view))
    } catch {}
  }, [key, view])
  const change = (field, update) =>
    V((v) => ({ ...v, [field]: typeof update === 'function' ? update(v[field]) : update }))
  const by = view.by.map((id) => groups.find((g) => g.id === id)).filter(Boolean)
  const grouping = (ids) => {
    change('by', ids)
    C(new Set())
  }
  const hide = (c) => by.some((g) => g.hide === c.id)
  const active = cols.filter((c) => filters[c.id]?.length)
  const needle = lower(query.trim())
  const test = quick.find((x) => x.id === mode)?.test
  const data = raw.filter(
    (r) =>
      (!test || test(r)) &&
      active.every((c) => filters[c.id].includes(label(c, r))) &&
      (!needle ||
        lower([...cols.filter((c) => c.value).map((c) => label(c, r)), search?.(r)].join(' ')).includes(
          needle,
        )),
  )
  const table = useReactTable({
    data,
    columns: cols.map((c) => ({
      id: c.id,
      accessorFn: c.value,
      enableSorting: !!c.value,
      enableResizing: !c.fixed,
      size: c.width || 144,
      minSize: c.min || 76,
      maxSize: 700,
      sortDescFirst: !!c.desc,
      sortingFn: (a, b) => compare(c.value(a.original), c.value(b.original)),
    })),
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    autoResetAll: false,
    state: { sorting: view.sort, columnSizing: view.widths },
    onSortingChange: (u) => change('sort', u),
    onColumnSizingChange: (u) => change('widths', u),
    columnResizeMode: 'onChange',
  })
  const visible = cols.filter((c) => !hide(c) && (c.fixed || c.essential || view.visible[c.id] !== false))
  const width = visible.reduce((n, c) => n + table.getColumn(c.id).getSize(), 0)
  const setFilter = (id, v) => F((f) => ({ ...f, [id]: v }))
  const paths = []
  function body(items, level = 0, path = []) {
    if (level === by.length)
      return items.map((r) => (
        <tr
          key={'r' + getKey(r)}
          className={(onRow ? 'click ' : '') + (rowClass?.(r) || '')}
          tabIndex={onRow ? 0 : undefined}
          onClick={onRow ? () => onRow(r, !!frozen) : undefined}
          onKeyDown={(ev) => {
            if (onRow && ev.target === ev.currentTarget && ev.key === 'Enter') onRow(r, !!frozen)
          }}
        >
          {visible.map((c) => (
            <td key={c.id}>{c.render ? c.render(r) : label(c, r)}</td>
          ))}
        </tr>
      ))
    const g = by[level],
      buckets = new Map()
    for (const item of items) {
      const id = g.value(item)
      if (!buckets.has(id)) buckets.set(id, [])
      buckets.get(id).push(item)
    }
    const nodes = [...buckets].sort(([a], [b]) => compare(g.label?.(a) ?? a, g.label?.(b) ?? b))
    return nodes.map(([id, children]) => {
      const p = [...path, id],
        k = JSON.stringify(p),
        open = !folded.has(k)
      paths.push(k)
      const title = g.label?.(id) ?? id
      return (
        <React.Fragment key={k}>
          <tr className={'gridGroup level' + level}>
            <td colSpan={visible.length}>
              <div className="gridBranch" style={{ paddingLeft: level * 16 }}>
                <button
                  className="plain"
                  aria-expanded={open}
                  aria-label={'Раздел · ' + title}
                  onClick={() =>
                    C((old) => {
                      const s = new Set(old)
                      if (open) s.add(k)
                      else s.delete(k)
                      return s
                    })
                  }
                >
                  {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
                  <b>{title}</b>
                  <span className="gridCount">{children.length}</span>
                  {summary?.(children, g.id, id)}
                </button>
                {groupTools?.(children, g.id, id)}
              </div>
            </td>
          </tr>
          {open && body(children, level + 1, p)}
        </React.Fragment>
      )
    })
  }
  const sorted = table.getRowModel().rows.map((x) => x.original)
  const content = body(sorted)
  const collapsed = paths.length > 0 && paths.every((x) => folded.has(x))
  function levelPicker(i) {
    return (
      <select
        className="gridSelect"
        aria-label={i ? 'Уровень ' + (i + 1) : 'Группировка'}
        value={view.by[i] || ''}
        onChange={(e) => grouping([...view.by.slice(0, i), ...(e.target.value ? [e.target.value] : [])])}
      >
        <option value="">{i ? 'Без уровня' : 'Без группировки'}</option>
        {groups
          .filter((g) => !view.by.slice(0, i).includes(g.id))
          .map((g) => (
            <option key={g.id} value={g.id}>
              {g.title}
            </option>
          ))}
      </select>
    )
  }
  return (
    <div className="mpGrid" data-grid={name}>
      <div className="gridBar">
        {beforeSearch}
        {!noSearch && <TextInput
          className="gridSearch"
          aria-label="Поиск"
          size="xs"
          value={query}
          placeholder={placeholder}
          onChange={(e) => {
            Q(e.target.value)
            C(new Set())
          }}
          leftSection={<Search size={15} />}
          rightSection={query ? <Tool icon={X} name="Очистить поиск" onClick={() => Q('')} /> : null}
        />}
        {quick.length > 0 && (
          <select aria-label="Статус" className="gridSelect" value={mode} onChange={(e) => M(e.target.value)}>
            <option value="">Все состояния</option>
            {quick.map((x) => (
              <option key={x.id} value={x.id}>
                {x.label}
              </option>
            ))}
          </select>
        )}
        {groups.length > 0 && levelPicker(0)}
        {by.length > 0 && (
          <Tool
            name={collapsed ? 'Развернуть все' : 'Свернуть все'}
            icon={collapsed ? ListTree : ChevronsDownUp}
            onClick={() => C(new Set(collapsed ? [] : paths))}
          />
        )}
        {cols.filter(c => hide(c) || (c.filterWhenHidden && !visible.includes(c))).map((c) => (
          <FilterMenu
            key={c.id}
            showTitle
            col={c}
            rows={raw}
            selected={filters[c.id] || []}
            set={(v) => setFilter(c.id, v)}
          />
        ))}
        {extra}
        <small>{data.length === raw.length ? raw.length : data.length + ' из ' + raw.length}</small>
        {live && (
          <Tool
            name={frozen ? 'Продолжить обновление' : 'Приостановить обновление'}
            icon={frozen ? Play : Pause}
            active={!!frozen}
            onClick={() => P(frozen ? null : rows)}
          />
        )}
        <Popover width={265} position="bottom-end" shadow="md">
          <Popover.Target>
            <ActionIcon variant="default" aria-label="Настроить таблицу">
              <Settings2 size={16} />
            </ActionIcon>
          </Popover.Target>
          <Popover.Dropdown className="gridMenu">
            {groups.length > 0 && (
              <>
                <b>Уровни группировки</b>
                {Array.from({ length: Math.min(3, by.length + 1, groups.length) }, (_, i) => (
                  <React.Fragment key={i}>{levelPicker(i)}</React.Fragment>
                ))}
              </>
            )}
            <b>Столбцы</b>
            <div className="gridList">
              {cols
                .filter((c) => !c.fixed && !c.essential && !hide(c))
                .map((c) => (
                  <Checkbox
                    key={c.id}
                    size="xs"
                    label={c.title}
                    checked={view.visible[c.id] !== false}
                    onChange={() =>
                      change('visible', { ...view.visible, [c.id]: view.visible[c.id] === false })
                    }
                  />
                ))}
            </div>
            <small>Shift + клик добавляет сортировку. Тяните границу столбца для изменения ширины.</small>
            <Button
              size="xs"
              variant="light"
              onClick={() => {
                V(defaults)
                C(new Set())
                F({})
                Q('')
                M('')
              }}
            >
              Сбросить представление
            </Button>
          </Popover.Dropdown>
        </Popover>
      </div>
      {(active.length > 0 || frozen || by.length > 1) && (
        <div className="gridTags">
          {frozen && <span>Обновление приостановлено</span>}
          {by.length > 1 && <span>{by.map((g) => g.title).join(' → ')}</span>}
          {active.map((c) => (
            <button className="plain" key={c.id} onClick={() => setFilter(c.id, [])}>
              {c.title} · {filters[c.id].join(', ')} <X size={13} />
            </button>
          ))}
          {!!active.length && (
            <button className="link" onClick={() => F({})}>
              Сбросить фильтры
            </button>
          )}
        </div>
      )}
      <div className="scroll">
        <table style={{ minWidth: width }}>
          <colgroup>
            {visible.map((c) => (
              <col key={c.id} style={{ width: table.getColumn(c.id).getSize() }} />
            ))}
          </colgroup>
          <thead>
            <tr>
              {visible.map((c) => {
                const col = table.getColumn(c.id),
                  dir = col.getIsSorted()
                const Icon = dir === 'asc' ? ArrowUp : dir === 'desc' ? ArrowDown : ChevronsUpDown
                const head = table.getFlatHeaders().find((h) => h.id === c.id)
                const resize = head.getResizeHandler()
                return (
                  <th key={c.id} aria-sort={dir ? (dir === 'asc' ? 'ascending' : 'descending') : undefined}>
                    <div className="gridHeader">
                      {c.value ? (
                        <button
                          className="plain"
                          aria-label={'Сортировать · ' + c.title}
                          onClick={col.getToggleSortingHandler()}
                          title={c.title + ' · Shift для нескольких столбцов'}
                        >
                          <span>{c.title}</span>
                          <Icon size={13} />
                          {dir && view.sort.length > 1 && <sup>{col.getSortIndex() + 1}</sup>}
                        </button>
                      ) : (
                        c.title
                      )}
                      {c.value && (
                        <FilterMenu
                          col={c}
                          rows={raw}
                          selected={filters[c.id] || []}
                          set={(v) => setFilter(c.id, v)}
                        />
                      )}
                      {!c.fixed && (
                        <div
                          className="gridGrip"
                          onMouseDown={resize}
                          onTouchStart={resize}
                          onDoubleClick={() => col.resetSize()}
                        />
                      )}
                    </div>
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>{content}</tbody>
        </table>
        {!data.length && <div className="gridEmpty">{raw.length ? <>
          Нет совпадений
          <button type="button" className="link" onClick={()=>{Q('');M('');F({});C(new Set())}}>Очистить поиск и фильтры таблицы</button>
        </> : empty}</div>}
      </div>
    </div>
  )
}
