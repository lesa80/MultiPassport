export function changeAt(before, after) {
  if (!before) return after ? 'Добавление' : ''
  if (!after) return 'Удаление'
  if (!!before.disabled!==!!after.disabled) return after.disabled?'Выключение':'Включение'
  return ['kind','exit','auto','host','via','protocol','port'].some(k=>before[k]!==after[k]) ? 'Изменение' : ''
}

export function routeName(cfg,id) {
  const label=cfg.routing?.names?.[id] || id
  if (cfg.exits[id]?.type==='physical' && /^(direct)$/i.test(label)) return 'Физическая сеть'
  return label || 'Не задано'
}

export function describe(cfg,r) {
  const socket=r.protocol && r.protocol.toUpperCase()+' '+r.port
  if (r.kind==='return') return {
    title:'Доступ к службе',
    detail:socket+' · порт на сервере', path:'Физическая сеть',
    effect:'Сервер отвечает на входящие подключения через обычную сеть, даже когда включён VPN. Порт и настройки роутера остаются прежними.',
  }
  const name=routeName(cfg,r.exit)
  const e=cfg.exits[r.exit]
  const via=r.kind==='dns'?r.exit:e?.transport||r.via
  const path=routeName(cfg,via)
  const medium=cfg.exits[via]?.type==='physical' ? (path==='Физическая сеть'?'':'Физическая сеть') : 'VPN'
  if (r.kind==='dns') return {
    title:'Исключение DNS', detail:'Только MultiPassport · TCP и UDP 53', path,medium,
    effect:'Если VPN блокирует DNS, MultiPassport сможет запрашивать адреса сайтов у DNS выбранной сети. Исключение действует только для службы MultiPassport.',
  }
  return {
    title:'Подключение '+name, detail:r.auto?'Автоматически':e?.peer ? e.peer+' · UDP' : r.host+' · '+socket, path,medium,
    effect:'Для связи с сервером VPN используется путь «'+path+'». Сайты и приложения по-прежнему используют свои правила.'+
      (e?.peer?' Маршрут действует только для системного трафика UDP (UID 0).':''),
  }
}

export function supportsAuto(cfg,id) {
  const e=cfg.exits[id]
  return !!(e?.type==='vpn' && e.service && e.autoLink==='unit:'+e.service &&
    cfg.exits[e.transport]?.type==='physical' && !e.gatewayClient && !e.peer &&
    !e.httpProxy && !e.trayExecutable && !e.verifyPeerLog)
}

const tips={
  'Шлюз VPN не определён':'Подключите VPN и дождитесь обмена данными. Если есть несколько адресов или они недоступны, выберите «Изменить маршрут» и укажите шлюз вручную.',
  'Ожидание интерфейса':'Включите нужную сеть или VPN и проверьте его в разделе «Подключения».',
  'Ожидание физического шлюза':'Проверьте подключение сервера к роутеру по кабелю или Wi-Fi.',
  'Ожидание шлюза':'Проверьте связь выбранной сети с роутером.',
  'Ожидание подтверждённого адреса DNS':'Проверьте адрес сервера VPN и доступность DNS в выбранной сети.',
  'DNS не подтверждён для интерфейса':'Убедитесь, что выбранная сеть выдала серверу адрес DNS.',
  'Домашний шлюз не подтверждён':'Подключите сервер к сохранённой сети. В другой сети исключение не действует.',
  'Нет iptables':'Попросите администратора проверить установку iptables на сервере.',
  'Не найдена однозначная цепочка блокировки DNS':'Помощник не смог определить правило блокировки. Попросите администратора проверить фильтр DNS.',
}

export function routeStatus(row, preview=false) {
  if (row?.disabled) return {label:'Выключен',tone:'neutral'}
  if (row?.error) return {label:'Ошибка',tone:'remove',hint:row.error}
  if (!row) return {label:'Нет данных',tone:'neutral',hint:'Обновите страницу через несколько секунд.'}
  if (!preview && row.directDevice && !row.prepared) return {label:'Напрямую',tone:'good',hint:'VPN использует '+row.directDevice+'. Когда останется один шлюз, сервер закрепит маршрут к нему.'}
  const why=row.waiting
  if (!why && row.prepared) return {label:'Подготовлен',tone:'draft',hint:'Путь к последнему шлюзу сохранён на время переподключения. Ожидаем подтверждения от VPN.'}
  if (!why) return {label:preview?'Готов к применению':'Активен',tone:'good'}
  if (row.kind==='dns' && why==='Нет блокировки DNS')
    return {label:'В резерве',tone:'draft',hint:'Блокировки DNS нет. При блокировке сервер проверит сеть автоматически.'}
  if (why==='Нет iptables'||why.startsWith('Не найдена'))return {label:'Ошибка',tone:'remove',hint:tips[why]||why}
  return {label:'Ожидание',tone:'warn',hint:why+'. '+(tips[why]||'Проверьте подключение сервера.')}
}

export function ruleKey(r,cfg) {
  if (r.kind==='dns') return 'dns:'+r.exit
  if (r.auto) return 'auto:'+r.exit
  const peer=cfg.exits[r.exit]?.peer
  if (peer) return 'peer:'+peer
  return [r.kind,r.host?.toLowerCase(),r.protocol,r.port].join(':')
}

export function proposals(cfg,owned,rows) {
  const seen=new Set(rows.map(r=>ruleKey(r,cfg)))
  const result=[]
  for (const [exit,e] of Object.entries(cfg.exits)) {
    if (e.type!=='vpn' || e.httpProxy || owned[exit] || !e.transport || !(e.peer || e.gatewayHost || supportsAuto(cfg,exit))) continue
    if (rows.some(r=>r.kind==='gateway' && r.exit===exit)) continue
    const rule=supportsAuto(cfg,exit)?{kind:'gateway',exit,auto:true}:e.peer ? {kind:'gateway',exit} : {kind:'gateway',exit,host:e.gatewayHost,protocol:'tcp',port:443}
    const key=ruleKey(rule,cfg)
    if (!seen.has(key)) result.push(rule)
    seen.add(key)
  }
  return result
}

export function validHost(host) {
  if (/^[\d.]+$/.test(host)) {
    const octets=host.split('.')
    if (octets.length!==4 || octets.some(x=>!x || +x>255 || String(+x)!==x)) return false
    const [a,b]=octets.map(Number)
    return a>0 && a<224 && a!==10 && a!==127 && !(a===100 && b>=64 && b<128)
      && !(a===169 && b===254) && !(a===172 && b>=16 && b<32) && !(a===192 && b===168)
  }
  return host.length<=253 && host.includes('.') && host.split('.').every(s=>/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(s))
}

// Disabled rules stay in the profile. Only enabled ones occupy helper slots.
export function routeRows(cfg,rules,network) {
  const live=rules.filter(r=>!r.disabled)
  let slot=0
  return rules.map(rule=>{
    if(rule.disabled)return {disabled:true}
    if(!network?.available||network.confirmation)return null
    if(network.failure)return {error:network.failure}
    const row=network.rows?.[slot++]
    const kind=rule.kind==='gateway'&&cfg.exits[rule.exit]?.peer?'peer':rule.kind
    return network.rows?.length===live.length&&row?.kind===kind?row:null
  })
}

export function differences(cfg,old,rule){
  const fields={auto:'Определение шлюза',exit:'Подключение',via:'Путь',host:'Шлюз',protocol:'Протокол',port:'Порт',disabled:'Состояние'}
  const label=(r,k)=>k==='auto'?(r.auto?'Автоматически':'Вручную'):k==='disabled'?(r.disabled?'Выключен':'Включён'):
    !r[k]?'—':k==='exit'||k==='via'?routeName(cfg,r[k]):k==='protocol'?r[k].toUpperCase():String(r[k])
  return Object.keys(fields).filter(k=>old[k]!==rule[k]).map(k=>[fields[k],label(old,k),label(rule,k)])
}
