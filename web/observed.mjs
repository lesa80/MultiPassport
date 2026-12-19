// Follow kernel device names only. Saved paths are never substitutes for missing hops.
export function observedPath(states, id) {
  const steps = [], seen = new Set()
  let row = states?.find(s => s.id === id)
  let mismatch = false, unknown = false, kernel = false, socket = false, desktop = false
  const network = (device,medium) => ({device, medium})
  while (row?.observed) {
    const {device,source,medium,parent} = row.observed
    if (!device || seen.has(device)) {unknown = true; break}
    seen.add(device)
    mismatch ||= !!row.observed.mismatch
    if (source === 'system') {
      steps.unshift(network(device,medium))
      break
    }
    steps.unshift({device,id:row.id})
    kernel ||= source === 'kernel'
    socket ||= source === 'socket'
    desktop ||= source === 'desktop'
    if (!parent) {unknown = true; break}
    if (medium) {
      steps.unshift(network(parent,medium))
      break
    }
    const found = states.filter(s => s.observed?.device === parent)
    if (found.length !== 1) {
      steps.unshift({device:parent})
      unknown = true
      break
    }
    row = found[0]
  }
  const evidence = unknown ? 'Транспорт не подтверждён' :
    desktop ? 'TCP приложения и маршрут Linux' :
    kernel ? (socket ? 'Сокет и маршрут Linux' : 'Маршрут Linux к шлюзу') :
    socket ? 'Сокет службы' : 'Маршрут Linux'
  return {steps,unknown,mismatch,evidence}
}
