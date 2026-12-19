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
