import React,{useEffect,useState} from 'react'
import {Alert,Button} from '@mantine/core'

export default function ServerUpdates({api,dirty}){
  const [state,set]=useState(null)
  const [busy,loading]=useState(false)
  const [target,confirm]=useState('')
  const [error,warn]=useState('')
  async function run(action,tag){
    loading(true)
    warn('')
    try{
      set(await api('config',{release:{action,tag},apply:action==='start'}))
    } catch(e){warn(e.message)}
    finally{loading(false);confirm('')}
  }
  const running=state?.job?.running
  useEffect(()=>{run('status')},[])
  useEffect(()=>{
    if(!running||busy||error)return
    const timer=setTimeout(()=>run('status'),4000)
    return ()=>clearTimeout(timer)
  },[state,busy,error])
  const available=!state?.error && state?.available
  return <section className="stack">
    <b>Обновления сервера</b>
    {state&&<small>GitHub Releases · {state.current.includes('-')?'Предварительные и стабильные':'Стабильные'}<br/>
      {state.checked?'Последняя проверка · '+new Date(state.checked*1000).toLocaleString('ru-RU'):'Проверяем каждые 12 часов'}</small>}
    {(error||state?.error)&&<Alert color="orange">{error||state.error}</Alert>}
    {state?.job?.message&&<Alert color={running?'blue':'gray'}>{state.job.message}</Alert>}
    {running?<small>При перезапуске соединения прервутся. Откройте панель заново из приложения.</small>:<>
      {available?<div className="line wrap">
        <b>Доступна {available}</b>
        <a className="link" target="_blank" rel="noopener noreferrer" href={'https://github.com/lesa80/MultiPassport/releases/tag/'+encodeURIComponent(available)}>Что нового ↗</a>
      </div>:state?.checked&&!state.error&&<span>Установлена актуальная версия</span>}
      {state&&!state.enabled&&<small>Для установки из панели выполните на сервере один раз <code>multipassport enable-updates</code> и обновите сведения.</small>}
      {dirty&&available&&<small>Сначала примените или отмените черновик.</small>}
      {target?<Alert color="orange" title={'Установить '+target+'?'}>
        Сервер сохранит копию профиля и перезапустится. Текущие соединения закроются. После запуска откройте панель заново.
        <div className="line wrap" style={{marginTop:12}}>
          <Button variant="default" disabled={busy} onClick={()=>confirm('')}>Отмена</Button>
          <Button loading={busy} disabled={dirty} onClick={()=>run('start',target)}>Установить и перезапустить</Button>
        </div>
      </Alert>:<div className="line wrap">
        <Button variant="default" loading={busy} onClick={()=>run('check')}>Проверить обновления</Button>
        {available&&<Button disabled={!state.enabled||busy||dirty} onClick={()=>confirm(available)}>Обновить</Button>}
      </div>}
    </>}
  </section>
}
