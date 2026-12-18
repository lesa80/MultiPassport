// Separate addresses from ports without treating the last hextet as a port.
export function address(value = '') {
  const raw = value.trim()
  const host = raw.match(/^\[([^\]]+)\](?::\d+)?$/)?.[1] ?? raw.replace(/^([^:]+):\d+$/, '$1')
  return host.toLowerCase().replace(/\.$/, '')
}

export function connectionState(e) {
  if (e.error || e.status >= 400) return 'error'
  if (e.end) return 'done'
  return e.exit ? 'active' : 'pending'
}

export const missingExit = '::missing'
export const states = {
  current: 'Текущие', active: 'Активные', pending: 'Подключаются',
  done: 'Завершённые', error: 'Ошибки', all: 'Все',
  deviceDirect:'С устройства',external:'Извне',reserve:'Резервная группа',
}

function destination(e, mode) {
  const host = address(e.target)
  const ip = address(e.remote)
  if (mode === 'ip') return ip || (host.includes(':') || /^\d+(\.\d+){3}$/.test(host) ? host : '')
  return host || ip
}

const compare = new Intl.Collator('ru', { numeric: true }).compare

export function matchesTraffic(e,{outlet,search},names,devices) {
  if (outlet && outlet !== (e.exit || missingExit)) return false
  const query=search.trim().toLowerCase()
  return !query || [e.target,e.remote,e.client,e.source,devices.get(e.source),e.application,e.device,
    e.rule,e.condition,e.network,e.exit,names[e.exit],names[e.group || e.via],e.error,e.appIdentity?.label,
    e.appIdentity?.team,e.appIdentity?.id,e.externalIP,...e.path||[]]
    .some(value => typeof value === 'string' && value.toLowerCase().includes(query))
}

export function trafficStatus(e,status) {
  switch(status) {
    case 'current': return !e.end
    case 'all': return true
    case 'external': return !!e.externalIP
    case 'deviceDirect': return e.exit==='@device'
    case 'reserve': return !!e.group && e.group!==e.via
    default: return connectionState(e)===status
  }
}

export function diagram(d, { mode = 'host', status = 'current', search = '', outlet = '' } = {}) {
  const names = d.config.routing.names
  const devices = new Map(d.clients?.map(c => [c.id, c.label]))
  const query = search.trim().toLowerCase()
  const exits = new Map(d.exits.map(s => [s.id, s]))
  const branches = new Map()
  const counts = Object.fromEntries(Object.keys(states).map(k => [k,0]))
  const addresses = new Set()
  const total = { count:0, down:0, up:0 }
  function branch(id, device, path) {
    const key = JSON.stringify([id,device,path])
    if (!branches.has(key)) branches.set(key, {
      key, id, device, path, exit:exits.get(id), count:0, targets:new Map(),
    })
    return branches.get(key)
  }
  for (const e of d.history.events) {
    if (!matchesTraffic(e,{outlet,search:query},names,devices)) continue
    const state = connectionState(e)
    counts.all++
    counts[state]++
    if (!e.end) counts.current++
    for(const key of ['external','deviceDirect','reserve']) if(trafficStatus(e,key)) counts[key]++
    if(!trafficStatus(e,status)) continue

    // Use the recorded path, even if the VPN has since been reconnected.
    // A requested group is never evidence of an actual exit.
    const route = branch(e.exit || '', e.device || '', e.path || [])
    const host = destination(e,mode)
    const key = host || ('?' + address(e.target))
    if (host) addresses.add(host)
    if (!route.targets.has(key)) route.targets.set(key, {
      key, host:host || address(e.target) || 'Нет адреса', unresolved:!host,
      rows:[], down:0, up:0, states:new Set(), ports:new Set(), protocols:new Set(), ips:new Set(), hosts:new Set(),
    })
    const group = route.targets.get(key)
    group.rows.push(e)
    group.states.add(state)
    const port=e.target?.match(/^(?:[^:]+|\[.+\]):(\d+)$/)?.[1]
    if (port) group.ports.add(port)
    group.protocols.add(e.network?.startsWith('udp') ? 'UDP' : 'TCP')
    if (e.remote) group.ips.add(address(e.remote))
    if (e.target) group.hosts.add(address(e.target))
    group.up += e.up || 0
    group.down += e.down || 0
    route.count++
    total.count++
    total.down += e.down || 0
    total.up += e.up || 0
  }
  if (!query && (status === 'current' || status === 'all')) {
    const used = new Set([...branches.values()].map(b => b.id))
    for (const s of d.exits) {
      if (!used.has(s.id) && (!outlet || outlet === s.id)) branch(s.id, s.devices?.join(', ') || '', s.path || [])
    }
  }
  const routes = [...branches.values()]
  for (const route of routes) {
    route.targets = [...route.targets.values()].sort((a,b) => compare(a.host,b.host))
  }
  // Keep the layout stable as traffic volumes fluctuate.
  routes.sort((a,b) => Number(!a.id)-Number(!b.id) ||
    Number(d.config.exits[a.id]?.type !== 'physical')-Number(d.config.exits[b.id]?.type !== 'physical') ||
    compare(names[a.id] || a.id,names[b.id] || b.id) || compare(a.key,b.key))
  return { routes, counts, total, destinations:addresses.size }
}
