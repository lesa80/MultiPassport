export const appKinds = {
  android: 'Android · пакет и подпись',
  application: 'Приложение',
  process: 'Процесс',
  developer: 'Разработчик',
  name: 'Имя процесса',
}

export const processName = e => e.application || e.client?.split(' · ')[0] || '—'
export const appKey = m => m ? [m.kind, m.team, m.id || ''].join('/') : ''
export const appRank = r => !r.app ? 0 : ({android:4, process:4, name:3, application:2, developer:1})[r.appMatch?.kind || 'name']
export const androidIdentity = id => /^sha256:[0-9a-f]{64}$/.test(id?.team)
export const publisher = id => androidIdentity(id) ? 'SHA-256 · '+id.team.slice(7,19)+'…' : id?.team

export function signedChoice(event, kind = androidIdentity(event.appIdentity) ? 'android' : 'application') {
  const identity = event.appIdentity
  if (!identity || kind === 'name') return { app:processName(event) }
  const { team, code, application, label } = identity
  if (kind === 'android' || androidIdentity(identity)) {
    if (kind !== 'android' || !androidIdentity(identity)) return {app:processName(event)}
    return {app:label || application,appMatch:{kind,team,id:application}}
  }
  if (kind === 'developer') return { app:team, appMatch:{kind, team} }
  const process = kind === 'process'
  return {
    app:process ? processName(event) : label || (application.length <= 96 ? application : processName(event)),
    appMatch:{kind, team, id:process ? code : application},
  }
}

export function matchesIdentity(m, identity) {
  if (!identity || m.team !== identity.team) return false
  if (m.kind === 'android' || androidIdentity(identity))
    return m.kind === 'android' && androidIdentity(identity) && m.id === identity.application && identity.code === m.id
  if (m.kind === 'developer') return true
  if (m.kind === 'process') return m.id === identity.code
  return !m.exclude?.includes(identity.code) &&
    (identity.application === m.id || !!m.include?.includes(identity.code))
}

export function overlaps(a,b) {
  if (!a.app || !b.app) return true
  const x=a.appMatch, y=b.appMatch
  if (!x && !y) return a.app===b.app
  // Legacy names can refer to any signer. They have their own priority.
  if (!x || !y) return true
  if (x.team !== y.team) return false
  if (x.kind==='android' || y.kind==='android') return x.kind===y.kind && x.id===y.id
  if (x.kind === 'developer' || y.kind === 'developer') return true
  if (x.kind === 'process' && y.kind === 'process') return x.id===y.id
  if (x.kind === 'process') return !y.exclude?.includes(x.id)
  if (y.kind === 'process') return !x.exclude?.includes(y.id)
  const claims=(m,code)=>m.include?.includes(code) || (m.id===code && !m.exclude?.includes(code))
  return x.id===y.id || !!x.include?.some(code=>claims(y,code)) || !!y.include?.some(code=>claims(x,code))
}

// Keep saved choices editable even after the live journal rolls over.
export function components(events, match) {
  const byCode = new Map()
  for (const e of events) {
    const id=e.appIdentity
    if (!id || id.team!==match.team) continue
    const native=id.application===match.id || byCode.get(id.code)?.native
    byCode.set(id.code, {code:id.code, name:processName(e), native:!!native})
  }
  for (const code of match.exclude || []) byCode.set(code, { ...byCode.get(code), code, native:true })
  for (const code of match.include || []) byCode.set(code, { ...byCode.get(code), code, native:false })
  return [...byCode.values()].sort((a,b)=>Number(b.native)-Number(a.native) || a.code.localeCompare(b.code))
}

export function toggleComponent(match, part, checked) {
  const updated={...match}
  for (const key of ['include','exclude']) {
    const list=(match[key] || []).filter(code=>code!==part.code)
    if (key==='include' ? checked && !part.native : !checked && part.native) list.push(part.code)
    if (list.length) updated[key]=list.sort()
    else delete updated[key]
  }
  return updated
}
