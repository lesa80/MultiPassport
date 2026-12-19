// A rule keeps its effective route for older engines and preview comparison.
export function assignRule(rule, id, groups) {
  const next = {...rule}
  if (!id) {
    delete next.ruleGroup
    return next
  }
  const group = groups[id]
  if (!Object.hasOwn(groups,id) || (group.device||'') !== (rule.device||''))
    throw Error('Выберите группу из той же области')
  next.ruleGroup=id
  next.via=group.via
  delete next.localInterface
  delete next.fallbackGroups
  if(group.localInterface) next.localInterface=group.localInterface
  else if(group.fallbackGroups?.length) next.fallbackGroups=[...group.fallbackGroups]
  return next
}

export function changeRules(cfg, indices, action, id) {
  const groups=cfg.routing.ruleGroups||{}
  const rules=cfg.rules.flatMap((rule,i)=>{
    if(!indices.has(i))return [rule]
    if(action==='remove')return []
    if(action==='move')return [assignRule(rule,id,groups)]
    if(action==='enable'||action==='disable')return [{...rule,disabled:action==='disable'}]
    throw Error('Неизвестная операция')
  })
  return {rules}
}

export function saveGroup(cfg,id,form,indices=new Set()){
  const groups={...cfg.routing.ruleGroups}
  if(form) {
    const name=form.name.trim(),device=form.device||''
    if(!name || Object.entries(groups).some(([k,g])=>k!==id && (g.device||'')===device && g.name.toLowerCase()===name.toLowerCase()))
      throw Error('Укажите уникальное название группы')
    const group={name,via:form.localInterface?'':form.via}
    if(device)group.device=device
    if(form.localInterface)group.localInterface=form.localInterface
    else if(form.via!=='auto' && form.fallbackGroups?.length)group.fallbackGroups=[...form.fallbackGroups]
    groups[id]=group
  } else delete groups[id]
  const rules=cfg.rules.map((rule,i)=>rule.ruleGroup===id || indices.has(i) ?
    assignRule(rule,form?id:'',groups) : rule)
  return {rules,routing:{...cfg.routing,connections:true,ruleGroups:groups}}
}
