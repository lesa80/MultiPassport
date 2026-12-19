import React from 'react'
import { Button } from '@mantine/core'

// The primary action only requests a preview. Applying requires a second action.
export function ReviewActions({disabled=false,onChoose,hint}) {
  const button=(review,label)=><Button type={onChoose?'button':'submit'} value={review?'review':'draft'}
    variant={review?'filled':'subtle'} disabled={disabled}
    onClick={onChoose?()=>onChoose(review):undefined}>{label}</Button>
  return <div className="reviewActions">
    <small aria-live="polite">{hint||'Изменения вступят в силу после проверки и подтверждения.'}</small>
    <div className="line wrap">{button(true,'Проверить изменения')}{button(false,'В черновик')}</div>
  </div>
}
export const wantsReview=event=>event.nativeEvent.submitter?.value!=='draft'
