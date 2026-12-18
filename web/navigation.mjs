import { matchesIdentity } from './appRules.mjs'
import { ruleTitle } from './conditions.mjs'
import { trafficStatus, matchesTraffic } from './diagram.mjs'

export function trafficRows(d, filter) {
  const devices = new Map(d.clients?.map(c=>[c.id,c.label]))
  return d.history.events.filter(e => matchesTraffic(e,filter,d.config.routing.names,devices) &&
    trafficStatus(e,filter.status))
}

// A journal row may predate a configuration edit. Never guess from the domain alone.
export function findRule(event, rules) {
  if (!event.condition) return
  const candidates = rules.filter(r=>{
    if (r.disabled || (r.device && r.device!==event.source)) return false
    if (r.protocol && !event.network?.startsWith(r.protocol)) return false
    if (r.appMatch && !matchesIdentity(r.appMatch,event.appIdentity)) return false
    if (r.name && event.rule && r.name!==event.rule) return false
    const host = r.match.includes(':') ? '['+r.match+']' : r.match || 'Любой адрес'
    const app=r.app ? ' · '+r.app : ''
    if(!r.match&&event.exit==='@device') return event.condition===host+app && (!r.port || event.target.endsWith(':'+r.port))
    return event.condition === host + (r.port ? ':'+r.port : '') + app
  })
  if (candidates.length===1) return candidates[0]
}

export function reservePath(d) {
  const {groups,routing,exits} = d.config
  const pair = groups?.[routing.failover]
  if(!pair) return
  const [primary,backup] = pair.map(k=>routing.chains[k])
  const id = primary?.at(-1)
  if (!id || !backup) return
  const reserve = exits[id]?.transport===backup[1]
  return { id, reserve, switching:d.health?.states[id]?.state==='switching',
    path:(reserve?backup:primary).map(k=>routing.names[k]).join(' → ') }
}

export function changeList(before,after) {
  const changed=(a,b)=>JSON.stringify(a)!==JSON.stringify(b)
  const changes=[]
  const details=[]
  for (const [label,a,b] of [
    ['Интерфейс',before.routing.names,after.routing.names],
    ['Группа',before.groups,after.groups],
    ['Цепочка',before.routing.chains,after.routing.chains],
    ['Проверка VPN',before.health,after.health],
  ]) {
    for(const id of new Set([...Object.keys(a||{}),...Object.keys(b||{})])) {
      if(!changed(a?.[id],b?.[id]))continue
      if(label==='Интерфейс'&&(before.groups[id]||after.groups[id]||before.routing.chains[id]||after.routing.chains[id])) {
        if(!a[id]||!b[id])continue
        changes.push('Название · '+a[id]+' → '+b[id])
      } else changes.push(label+' · '+(after.routing.names[id]||before.routing.names[id]||id)+(b?.[id]?'':' · удалить'))
    }
  }
  for(const id of new Set([...Object.keys(before.exits),...Object.keys(after.exits)])) {
    const prev=before.exits[id],next=after.exits[id]
    const name=after.routing.names[id]||before.routing.names[id]
    const binding=e=>[e.device,e.address,e.peer].filter(Boolean).join(' · ')
    if(!next)details.push('Удалить выход · '+name)
    else if(!prev)details.push(['Добавить выход',name,binding(next),next.probe].filter(Boolean).join(' · '))
    else {
      if(binding(prev)!==binding(next))details.push('Привязка · '+name+' · '+binding(prev)+' → '+binding(next))
      if(prev.probe!==next.probe)details.push('Контрольный сайт · '+name+' → '+next.probe)
    }
  }
  for(const [k,name] of [['defaultGroups','Общая очередь'],['failover','Резервный транспорт'],['notify','Уведомления']])
    if(changed(before.routing[k],after.routing[k]))changes.push(name)
  if(before.timeoutSeconds!==after.timeoutSeconds)details.push('Тайм-аут · '+after.timeoutSeconds+' с')
  const key=r=>JSON.stringify([r.device,r.match,r.app,r.appMatch,r.port,r.protocol])
  const old=new Map((before.rules||[]).map(r=>[key(r),r]))
  const describe=r=>ruleTitle(r)+' · '+(r.device||'Все устройства')
  for(const r of after.rules){
    const prev=old.get(key(r))
    if(changed(prev,r))details.push((!prev?'Добавить':r.disabled?'Выключить':prev.disabled?'Включить':'Изменить')+' · '+describe(r))
    old.delete(key(r))
  }
  for(const r of old.values())details.push('Удалить · '+describe(r))
  if(!details.length&&changed(before.rules||[],after.rules))details.push('Порядок правил')
  // Routing, health and group order already have specialised review sections.
  return {count:changes.length+details.length, details}
}
