import React,{useLayoutEffect,useRef} from 'react'
import {Server,Network} from 'lucide-react'
import './interfaces.css'

export function InterfaceMap({source,network,children}){
  const box=useRef(null)
  useLayoutEffect(()=>{
    const host=box.current,svg=host.querySelector('svg.ifWires')
    const draw=()=>{
      const bounds=host.getBoundingClientRect()
      const compact=host.clientWidth<=480
      const curves=[]
      for(const node of host.querySelectorAll('[data-edge]')){
        const mode=node.dataset.edge
        if(mode==='deny')continue
        const from=host.querySelector(network&&node.dataset.parent==='base'?'.ifBase':'.ifSource')
        const a=from.getBoundingClientRect(),b=node.getBoundingClientRect()
        let x=a.right-bounds.left-1,y=a.top+a.height/2-bounds.top-1
        const u=b.left-bounds.left-1,v=b.top+b.height/2-bounds.top-1,m=(x+u)/2
        let d='M'+x+' '+y+' C'+m+' '+y+' '+m+' '+v+' '+u+' '+v
        if(compact){
          x=a.left+a.width/2-bounds.left-1;y=a.bottom-bounds.top-1
          d='M'+x+' '+y+' v10 H9 V'+v+' H'+u
        }
        const path=document.createElementNS('http://www.w3.org/2000/svg','path')
        path.setAttribute('d',d)
        if(mode==='rulesOnly')path.setAttribute('stroke-dasharray','4 4')
        curves.push(path)
      }
      svg.replaceChildren(...curves)
    }
    const watch=new ResizeObserver(draw)
    host.querySelectorAll('.ifNode,.ifSource,.ifBase,.ifItems').forEach(el=>watch.observe(el))
    watch.observe(host);draw()
    return ()=>watch.disconnect()
  })
  return <div className="ifShell"><div className={'ifMap'+(network?' ifNetwork':'')} ref={box}>
    <svg className="ifWires" aria-hidden="true"/>
    <div className="ifSource">{network?<Server size={20}/>:<Smartphone size={20}/>}<b>{source}</b></div>
    {network&&<div className="ifBase" data-edge="queue"><Network size={18}/>{network}</div>}
    <div className="ifItems">{children}</div>
  </div></div>
}
