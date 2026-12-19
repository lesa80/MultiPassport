import {routeRows} from './systemRoutes.mjs'

// The tunnel, the verified underlay and the HTTPS response are independent.
// Compare server timestamps only. A stale HTTP success is not a route check.
export function exitStatus(d, s, manual) {
  const id = s.id
  const cfg = d.config
  const e = cfg.exits[id]
  const vpn = e.type === 'vpn'
  const device = s.observed?.device || s.devices?.join(', ')
  const up = !!(s.attached || device || !s.error)
  const rules = cfg.systemRoutes || []
  const rows = routeRows(cfg, rules, d.network)
  let reason = s.error, prepared = false, direct = false
  for (const [i,r] of rules.entries()) {
    if (r.disabled || r.kind !== 'gateway' || r.exit !== id) continue
    const row = rows[i]
    prepared ||= !!row?.prepared && !row.waiting && !row.error
    if (r.auto && row?.directDevice && row.directDevice === s.observed?.parent && !row.error && !prepared && up && !s.observed?.mismatch) {
      direct = true
      continue
    }
    const why = !row ? 'Ожидание данных помощника' : row.error || row.waiting
    if (why) {reason = why; break}
  }
  const route = prepared ? 'Подготовлен' : !up ? (vpn?'Ожидание туннеля':'Ожидание сети') :
    reason || (s.observed?.mismatch ? 'Путь отличается от заданного' : direct ? 'Напрямую' : 'Готов')
  const recovery = d.recovery?.states?.[id]
  const url = s.probe || e.probe
  const since = recovery?.since || 0
  const current = manual && (!manual.requestURL || manual.requestURL === url) &&
    (!manual.start || manual.start >= since) && (!manual.generation || manual.generation >= since)
  const auto = recovery?.result
  const pending = current && manual.pending || recovery?.pending
  const latest = current && (manual.pending || !auto || manual.checked >= auto.end)
    ? manual : auto && {...auto,checked:auto.end}
  const health = d.health?.states?.[id]
  const monitor = health?.checked >= since ? health : null
  const last = latest && (!monitor || latest.pending || latest.checked >= monitor.checked) ? latest : null
  const ready = up && !reason && !prepared && !s.observed?.mismatch
  return {up,device,route,ready,changed:!!s.observed?.mismatch,
    pending:ready && !!pending, last:ready ? last : null, monitor:ready ? monitor : null,
    url, stamp:ready && !pending && (last?.checked || monitor?.checked)}
}
