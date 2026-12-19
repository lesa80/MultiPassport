// The client protocol keeps the original IDs. A connection may have several
// transports to one VPN or a legacy sequence that must stay atomic.
export const base=id=>id?.replace(/^(wifi|lan):/,'')
export const pathsOf=(cfg,id)=>cfg.groups[id].map(k=>cfg.routing.chains[k])
export const routeText=(cfg,id)=>pathsOf(cfg,id).map(row=>row.map(k=>cfg.routing.names[k]).join(' → ')).join(' / ')
const uses=(rule,id)=>rule.via===id || rule.fallbackGroups?.includes(id)
export function referenced(cfg,id,d) {
  return id==='default'||cfg.routing.defaultGroups?.includes(id)||Object.values(d.devices||{}).includes(id)||
    d.clients?.some(c=>Object.hasOwn(c.queueOff||{},id)||c.deviceQueue?.includes(id)||c.rulesOnly?.includes(id)||c.interfaceAccess?.queue?.includes(id)||c.interfaceAccess?.rulesOnly?.includes(id))||cfg.rules.some(r=>uses(r,id))||
    Object.values(cfg.routing.ruleGroups||{}).some(g=>uses(g,id))
}

export function connectionEdit(cfg,id,form,d){
  const groups={...cfg.groups},names={...cfg.routing.names},chains={...cfg.routing.chains}
  const routing={...cfg.routing,names,chains}
  const keys=groups[id]
  if(!form){
    if(referenced(cfg,id,d)) throw Error('Подключение используется. Сначала измените зависимости.')
    delete names[id]
    delete groups[id]
    if(routing.queueOff){routing.queueOff={...routing.queueOff};delete routing.queueOff[id]}
    if(routing.failover===id){delete routing.failover;delete routing.notify}
    return {routing,groups}
  }
  const title=form.name.trim()
  if(!title||Object.keys(groups).some(k=>k!==id&&names[k].toLowerCase()===title.toLowerCase()))throw Error('Укажите уникальное название подключения')
  names[id]=title
  if(!form.steps)return {routing,groups}
  const steps=form.steps
  if(!steps.length || new Set(steps.map(base)).size!==steps.length)throw Error('Получается цикл подключений')
  const primary=keys[0],old=chains[primary]
  if(form.reserve){
    if(routing.failover && routing.failover!==id)throw Error('Резервный транспорт уже используется другим VPN')
    if(steps.length!==2||!(cfg.exits[form.reserve]?.address||cfg.exits[form.reserve]?.autoLink)||form.reserve===steps[1]||!managedPeer(cfg,d,steps[1]))throw Error('Проверьте основной и резервный транспорты')
    const backup=routing.failover===id?keys[1]:'path-'+crypto.randomUUID()
    groups[id]=[primary,backup]
    chains[backup]=[steps[0],form.reserve,steps[1]]
    if(!names[backup]){
      let title='Резерв · '+names[steps[1]].slice(0,60)
      for(let i=1;Object.values(names).includes(title);i++)title='Резерв VPN '+i
      names[backup]=title
    }
    routing.failover=id
    routing.notify=!!form.notify
  }else if(routing.failover===id){
    if(Object.entries(groups).some(([other,ids])=>other!==id&&ids.includes(keys[1])))throw Error('Этот резерв используется другим подключением')
    groups[id]=[primary]
    delete chains[keys[1]]
    delete names[keys[1]]
    delete routing.failover
    delete routing.notify
  }
  // Dependent VPNs must use the same parent throughout their effective paths.
  if(JSON.stringify(old)!==JSON.stringify(steps)){
    const exit=old.at(-1)
    for(const [key,path] of Object.entries(chains)){
      const index=path.indexOf(exit)
      if(key===primary)chains[key]=steps
      else if(index>0 && path.slice(0,index+1).join('/')===old.join('/')){
        const next=[...steps,...path.slice(index+1)]
        if(new Set(next.map(base)).size!==next.length)throw Error('Получается цикл подключений')
        chains[key]=next
      }
    }
  }
  if(form.bind && steps.length>1){
    const target=steps.at(-1)
    const autoLink='unit:'+form.bind
    const entry={...cfg.exits[target],autoLink}
    delete entry.device
    delete entry.address
    const action=cfg.exitEdits?.[target]?.action==='add'?'add':'update'
    return {routing,groups,exits:{...cfg.exits,[target]:entry},
      exitEdits:{...cfg.exitEdits,[target]:{kind:'auto',autoLink,action,physical:false}}}
  }
  return {routing,groups}
}

export function managedPeer(cfg,d,id){
  return d.peerRoute?.id===id || !!(d.network?.available && cfg.exits[id]?.peer &&
    cfg.systemRoutes?.some(r=>r.kind==='gateway'&&r.exit===id))
}
