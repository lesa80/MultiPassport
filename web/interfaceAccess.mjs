// Existing access maps remain permission ceilings even after returning to inheritance.
export function customOrder(device) {
  if (device?.deviceQueue != null) return device.deviceQueue
  if (device?.interfaceAccess && !device.useShared) return device.interfaceAccess.queue || []
  return null
}
export function permitted(device,id) {
  const acl=device?.interfaceAccess
  return !device?.rulesOnly?.includes(id) && (!acl || acl.queue?.includes(id) || acl.rulesOnly?.includes(id))
}
export function inheritedOrder(cfg,device) {
  const ids=cfg.routing.defaultGroups || [device?.public || 'default']
  return ids.filter(id=>permitted(device,id) && (!device?.interfaceAccess || device.interfaceAccess.queue?.includes(id)))
}
export function move(order,from,to) {
  if(from<0||from===to||to<0||to>=order.length)return order
  const next=[...order]
  next.splice(to,0,...next.splice(from,1))
  return next
}

// Keep disabled queue entries in their original slots even when several
// switches are restored in a different order. Zero denotes a rules-only row.
export function placeInterface(order, disabled, id, section, pos) {
  const off = {...disabled}
  const full = [...order]
  for (const [key,slot] of Object.entries(off).sort((a,b)=>a[1]-b[1])) {
    if (slot > 0) full.splice(slot-1,0,key)
  }
  if (section === 'off') {
    off[id] = full.indexOf(id)+1
  } else {
    delete off[id]
    if (section !== 'restore') {
      const from = full.indexOf(id)
      if (from >= 0) full.splice(from,1)
      if (section === 'queue') {
        const visible = full.filter(key=>!Object.hasOwn(off,key))
        if (pos === undefined || pos >= visible.length) full.push(id)
        else full.splice(full.indexOf(visible[pos]),0,id)
      }
    }
  }
  full.forEach((key,index)=>{ if (Object.hasOwn(off,key)) off[key]=index+1 })
  return {ids:full.filter(key=>!Object.hasOwn(off,key)),off}
}

// Match gateway.session. Compute locks from the server policy, never from
// the local draft, so moving a row out of the queue does not lock it there.
export function clientLocks(device, ids, order, off, sections) {
  return ids.filter(id => !order.includes(id) && (
    !sections || !order.length || Object.hasOwn(off,id) || !permitted(device,id) ||
    (device?.interfaceAccess && !device.interfaceAccess.queue?.includes(id))
  ))
}
