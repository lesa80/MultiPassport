import { matchesIdentity } from './appRules.mjs'
import { ruleRows, ruleTitle } from './conditions.mjs'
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

export function changeList(before,after,clients=[]) {
  const changed=(a,b)=>JSON.stringify(a)!==JSON.stringify(b)
  const changes=[]
  const details=[]
  for (const [label,a,b] of [
    ['Интерфейс',before.routing.names,after.routing.names],
    ['Подключение',before.groups,after.groups],
    ['Маршрут',before.routing.chains,after.routing.chains],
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
    const binding=e=>[e.autoLink?.replace(/^unit:/,''),e.device,e.address,e.peer].filter(Boolean).join(' · ')
    if(!next)details.push('Удалить выход · '+name)
    else if(!prev)details.push(['Добавить выход',name,binding(next),next.probe].filter(Boolean).join(' · '))
    else {
      if(binding(prev)!==binding(next))details.push('Привязка · '+name+' · '+binding(prev)+' → '+binding(next))
      if(prev.probe!==next.probe)details.push('Контрольный сайт · '+name+' → '+next.probe)
    }
  }
  for(const [k,name] of [['defaultGroups','Общая очередь'],['queueOff','Отключённые интерфейсы'],['failover','Резервный транспорт'],['notify','Уведомления']])
    if(changed(before.routing[k],after.routing[k]))changes.push(name)
  if(before.timeoutSeconds!==after.timeoutSeconds)details.push('Тайм-аут · '+after.timeoutSeconds+' с')
  const previous=before.routing.ruleGroups||{},next=after.routing.ruleGroups||{}
  for(const id of new Set([...Object.keys(previous),...Object.keys(next)])){
    if(changed(previous[id],next[id]))details.push((!next[id]?'Расформировать':!previous[id]?'Создать':'Изменить')+' группу правил · '+(next[id]||previous[id]).name)
  }
  const key=r=>JSON.stringify([r.device,r.match,r.app,r.appMatch,r.port,r.protocol])
  const old=new Map((before.rules||[]).map(r=>[key(r),r]))
  const describe=(r,cfg=after)=>{
    const scope=r.device?clients?.find(c=>c.id===r.device)?.label||r.device:'Все устройства'
    const path=r.localInterface?'Напрямую с устройства · '+({wifi:'Wi-Fi',ethernet:'Ethernet',auto:'Авто'})[r.localInterface]:
      r.via==='auto'?'Общая очередь':[r.via,...(r.fallbackGroups||[])].filter(Boolean).map(k=>cfg.routing.names[k]||k).join(' → ')
    return [ruleTitle(r),scope,path].filter(Boolean).join(' · ')
  }
  // The editor represents a domain and its wildcard as one row. Only combine
  // matching conditions that are undergoing the same operation.
  const operations=new Map()
  function collect(action,r){
    if(!operations.has(action))operations.set(action,[])
    operations.get(action).push(r)
  }
  for(const r of after.rules){
    const prev=old.get(key(r))
    if(changed(prev,r))collect(!prev?'Добавить':r.disabled&&!prev.disabled?'Выключить':!r.disabled&&prev.disabled?'Включить':'Изменить',r)
    old.delete(key(r))
  }
  for(const r of old.values())collect('Удалить',r)
  for(const [action,rows] of operations){
    for(const r of ruleRows(rows))details.push(action+' · '+describe(r,action==='Удалить'?before:after))
  }
  if(!operations.size&&changed(before.rules||[],after.rules))details.push('Порядок правил')
  // Routing, health and group order already have specialised review sections.
  return {count:changes.length+details.length, details}
}

// A successful response may still be the site's sign-in page.
export function probeMessage({error,status,steps}) {
  if(error){
    if(/certificate|сертификат|x509/i.test(error))return 'Не удалось подтвердить сертификат сайта. Проверьте адрес и время на сервере.'
    if(/dns|lookup|разрешить имя|no such host/i.test(error))return 'Не удалось найти адрес сайта. Проверьте написание домена и DNS выбранной сети.'
    if(/timeout|timed out|тайм-аут|истекло/i.test(error))return 'Ответ не пришёл вовремя. Повторите проверку через другое подключение.'
    return 'Проверка прервалась. Проверьте выбранное подключение и повторите попытку.'
  }
  if(status===401)return 'Сайт требует входа. Откройте его в браузере на устройстве.'
  if(status===403)return 'Сайт ответил, но отказал в доступе. Проверьте вход в браузере или выберите другое подключение.'
  if(status===404)return 'Сайт ответил, но страница не найдена. Проверьте адрес.'
  if(status===429)return 'Сайт ограничил частоту запросов. Повторите проверку позже.'
  if(status>=500)return 'На стороне сайта или его шлюза произошла ошибка. Повторите проверку позже.'
  if(status>=400)return 'Сайт отклонил запрос. Проверьте адрес страницы.'
  if(status>=300)return 'Сайт перенаправил запрос. Получение конечной страницы не подтверждено.'
  if(status>=200)return steps?.length>1?'После перенаправления получен ответ сайта.':'Сайт ответил на запрос сервера.'
  return 'Не удалось получить итоговый ответ сайта.'
}

export function usageText(cfg,id,clients=[]){
  const position=(cfg.routing.defaultGroups||['default']).indexOf(id)
  const count=ruleRows((cfg.rules||[]).filter(r=>!r.disabled&&(r.via===id||r.fallbackGroups?.includes(id)))).length
  const custom=(clients||[]).filter(c=>(c.deviceQueue??(c.useShared?[]:c.interfaceAccess?.queue)??[]).includes(id)).length
  const uses=[custom>0&&('Очередей устройств · '+custom),position>=0&&('Общая очередь · № '+(position+1)),count>0&&('Правил · '+count)]
  return uses.filter(Boolean).join(' · ')||'Вне очереди и активных правил'
}
