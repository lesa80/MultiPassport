import React from 'react'
import { Alert, Autocomplete, Checkbox, Select } from '@mantine/core'
import {androidIdentity, appKinds, appKey, components, processName, publisher, signedChoice, toggleComponent} from './appRules.mjs'

export function AppSelector({events, rule, onChange}) {
  const rows = events.filter(e=>e.source && (!rule.device || rule.device===e.source) && processName(e)!=='—')
  const signed = rows.filter(e=>e.appIdentity)
  const match=rule.appMatch
  const kind=rule.appKind || match?.kind || (rule.app || !signed.length ? 'name' : signed.every(e=>androidIdentity(e.appIdentity)) ? 'android' : 'application')
  const choices=new Map()
  for (const event of signed) {
    if (kind==='name') break
    const item=signedChoice(event,kind)
    if(!item.appMatch)continue
    choices.set(appKey(item.appMatch),item)
  }
  if (match) choices.set(appKey(match), {app:rule.app, appMatch:match})
  const options=[...choices].map(([value,{app,appMatch:m}])=>({
    value, label:kind==='developer' ? app : [app,m?.id!==app && m?.id,publisher(m)].filter(Boolean).join(' · '),
  })).sort((a,b)=>a.label.localeCompare(b.label,'ru'))
  const parts=match?.kind==='application' ? components(rows,match) : []
  const names=[...new Set(rows.map(processName))].sort((a,b)=>a.localeCompare(b,'ru'))
  function changeKind(value) {
    if (value===kind) return
    const byName=signed.filter(e=>processName(e)===rule.app)
    const candidates=byName.map(e=>signedChoice(e,value)).filter(c=>c.appMatch)
    // An explicit choice is required before expanding to a whole developer.
    const item=kind==='name' && value!=='developer' && new Set(candidates.map(x=>appKey(x.appMatch))).size===1
      ? candidates[0] : {app:'',appMatch:undefined}
    onChange({...rule,...item,appKind:value})
  }
  return <>
    <Select label="Определять по" allowDeselect={false} value={kind}
      data={Object.entries(appKinds).map(([value,label])=>({value,label}))}
      onChange={changeKind}/>
    <div className="ruleIdentity">
      {kind==='name' ? <Autocomplete label="Приложение" placeholder={rule.anyAddress?'Выберите или введите имя':'Все приложения'}
        required={!!rule.anyAddress} data={names} limit={12} maxLength={96} clearable
        inputWrapperOrder={['label','input','description','error']}
        description="Точное имя процесса из журнала. Регистр важен. Подпись не проверяется."
        value={rule.app || ''} onChange={app=>onChange({...rule,app})}/>
      : <Select searchable clearable label={appKinds[kind]} required={!!rule.anyAddress || !!rule.appKind}
        placeholder={rule.anyAddress || rule.appKind?'Выберите из журнала':'Все приложения'}
        nothingFoundMessage="В журнале нет подходящих подписанных процессов"
        data={options} value={appKey(match) || null}
        onChange={value=>onChange({...rule,...(choices.get(value)||{app:'',appMatch:undefined}),appKind:value ? kind : undefined})}/>}
      {rule.appKind && !rule.anyAddress && !match && kind!=='name' && <button type="button" className="link" onClick={()=>onChange({...rule,appKind:undefined,app:'',appMatch:undefined})}>Для всех приложений</button>}
      {kind!=='name' && !options.length && <small>Откройте приложение на {kind==='android'?'Android со сборкой 3 или новее':'обновлённом Mac'} и дождитесь нового соединения.</small>}
      {match?.kind==='android' && <small style={{overflowWrap:'anywhere'}}>Пакет {match.id} · SHA-256 сертификата {match.team.slice(7)}. При смене сертификата потребуется заново выбрать приложение.</small>}
      {match?.kind==='developer' && <Alert color="orange">Правило охватывает все приложения команды {match.team}, включая новые.</Alert>}
      {match?.kind==='application' && <details className="ruleComponents">
        <summary>Компоненты приложения · {parts.filter(p=>p.native?!match.exclude?.includes(p.code):match.include?.includes(p.code)).length} выбрано</summary>
        <small>Подписанные компоненты пакета включаются автоматически. Отдельные процессы той же команды можно добавить вручную.</small>
        {parts.map(p=><Checkbox key={p.code} size="sm" label={p.name||p.code}
          description={[p.name && p.name!==p.code && p.code,!p.native && 'Отдельный процесс'].filter(Boolean).join(' · ')}
          checked={p.native ? !match.exclude?.includes(p.code) : !!match.include?.includes(p.code)}
          onChange={e=>onChange({...rule,appMatch:toggleComponent(match,p,e.currentTarget.checked)})}/>)}
      </details>}
    </div>
  </>
}
