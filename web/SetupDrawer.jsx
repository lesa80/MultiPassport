import React, {createContext, useContext, useLayoutEffect, useRef} from 'react'
import {Drawer} from '@mantine/core'
import {ChevronRight} from 'lucide-react'

export const ProfileReview = createContext(null)

export function WizardSteps({step, labels=['Параметры','Проверка']}) {
  if (!step) return null
  return <div className="srSteps" role="list" aria-label="Этапы настройки">
    {labels.map((label,i)=><span key={label} role="listitem" aria-current={step===i+1?'step':undefined}>
      {i>0&&<ChevronRight size={14} aria-hidden/>}{i+1} {label}
    </span>)}
  </div>
}

// Keep the original controls mounted while reviewing. Back must preserve every field.
export function SetupDrawer({children, title, opened, onClose, size=560, step=1, labels,
    reviewable=false, busy=false, zIndex, ...props}) {
  const review=useContext(ProfileReview)
  const active=opened&&reviewable&&review
  const locked=busy||!!active?.busy
  const page=useRef(null)
  const current=active?(labels?.length||2):step
  useLayoutEffect(()=>{
    if(opened&&page.current)page.current.scrollTop=0
  },[opened,current])
  return <Drawer {...props} opened={opened} title={title} position="right" size={size} zIndex={zIndex}
    classNames={{content:'srWizard',body:'srWizardBody'}} closeOnClickOutside={false}
    closeOnEscape={!locked} withCloseButton={!locked}
    onClose={()=>{if(!locked)(active?active.back:onClose)()}}>
    {opened&&<div className="srPage setupPage" ref={page}>
      <WizardSteps step={current} labels={labels}/>
      <div className="setupFields" hidden={!!active}>{children}</div>
      {active&&active.content}
    </div>}
  </Drawer>
}
