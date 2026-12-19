// A discovered identity is checked against the server inventory on review and save.
export function kindOf(e) {
  if (!e || e.type !== 'vpn' || e.httpProxy) return ''
  if (e.autoLink) return 'auto'
  // Compatibility with the original wire format for managed profiles.
  if (e.gatewayClient && e.nmConnection) return 'ngate'
  if (e.service && e.verifyPeerLog && e.device) return 'amnezia'
  if (e.service && e.address) return 'sota'
  return !e.service && !e.transport ? 'manual' : ''
}

export function binding(kind, input) {
  if (kind === 'auto') return {kind,autoLink:input.autoLink,physical:!!(input.physical??input.transport)}
  if (kind === 'amnezia') return { kind, device: input.device, peer: input.peer }
  if (kind === 'sota') return { kind, address: input.address }
  if (kind === 'manual') return input.address ? {kind,address:input.address} : {kind,device:input.device}
  return {kind}
}

export function dependencies(cfg, id) {
  const {names,chains} = cfg.routing
  const affected = Object.keys(chains).filter(key => chains[key].includes(id))
  const groups = Object.keys(cfg.groups).filter(g => cfg.groups[g].some(key => affected.includes(key)))
  const children = Object.keys(cfg.exits).filter(k=>cfg.exits[k].transport===id)
  const blocked = [...groups,...children,...affected.filter(k=>chains[k].at(-1)!==id)]
  return {affected, blocked:blocked.map(k=>names[k]).join(', ')}
}

export function outletDraft(cfg, original, id, input) {
  const groups={...cfg.groups}
  const exits = {...cfg.exits}, exitEdits = {...cfg.exitEdits}, health = {...cfg.health}
  const names = {...cfg.routing.names}, chains = {...cfg.routing.chains}
  const routing = {...cfg.routing, names, chains}
  if (!input) {
    const {affected, blocked} = dependencies(cfg,id)
    if (blocked) throw Error('Сначала измените зависимости · '+blocked)
    for (const key of affected) { delete chains[key]; delete names[key] }
    if (original.exits[id]) exitEdits[id] = {action:'remove'}
    else delete exitEdits[id]
    delete exits[id]
    delete names[id]
    delete health[id]
    return {exits,exitEdits,health,routing,groups}
  }
  const {name,probe,kind} = input
  const old = exits[id]
  if (!old) {
    id = kind==='manual' || kind==='auto' || Object.hasOwn(names,kind) || Object.hasOwn(original.exits,kind)
      ? 'vpn-'+crypto.randomUUID() : kind
  }
  if (Object.keys(exits).some(k=>k!==id && names[k].toLowerCase()===name.toLowerCase()))
    throw Error('Выход с таким названием уже есть')
  const fields = binding(kind,input)
  const previous = original.exits[id]
  if (!previous) exitEdits[id] = {action:'add',...fields}
  else if (kind && JSON.stringify(binding(kind,previous))!==JSON.stringify(fields))
    exitEdits[id] = {action:'update',...fields}
  else delete exitEdits[id]
  const e = {...old,type:old?.type||'vpn',probe}
  if (kind==='manual'||kind==='auto') {delete e.device; delete e.address; delete e.autoLink}
  for (const field of ['device','address','peer','autoLink']) if(fields[field]) e[field]=fields[field]
  if (!old) {
    const parent=Object.keys(exits).sort().find(k=>exits[k].type==='physical')
    if (kind!=='manual' && (kind!=='auto'||fields.physical)) {
      if (!parent) throw Error('Нет физического выхода')
      e.transport=parent
    }
    const path='path-'+crypto.randomUUID()
    chains[path]=e.transport?[parent,id]:[id]
    const used=Object.values(names).map(n=>n.toLowerCase())
    let title=name
    for(let n=2;used.includes(title.toLowerCase());n++) title=name.slice(0,74)+' · '+n
    names[path]=title
    if (cfg.routing.connections) {
      if(Object.keys(groups).some(k=>names[k].toLowerCase()===name.toLowerCase()))throw Error('Подключение с таким названием уже есть')
      const key='connection-'+crypto.randomUUID()
      groups[key]=[path]
      names[key]=name
    }
  }
  names[id]=name
  exits[id]=e
  return {exits,exitEdits,health,routing,groups}
}
