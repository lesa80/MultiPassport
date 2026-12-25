import React from 'react'
import { Tooltip } from '@mantine/core'
import { ArrowUpRight, Server, ListOrdered } from 'lucide-react'

const direct = 'Напрямую с устройства'
const proxy = 'Через прокси-сервер'

export function pathColumn(isDirect, detail, mixed) {
  const ordered = "Сервер и устройство"
  const value = row => mixed?.(row) ? ordered : isDirect(row) ? direct : proxy
  return {
    id: 'connection',
    title: 'Путь',
    width: 96,
    min: 92,
    essential: true,
    filterValues: mixed ? [direct, proxy, ordered] : [direct, proxy],
    value,
    render(row) {
      const local = isDirect(row)
      const Icon = mixed?.(row) ? ListOrdered : local ? ArrowUpRight : Server
      const hint = [value(row), detail(row)].filter(Boolean).join(' · ')
      return (
        <Tooltip label={hint} multiline maw={320} withArrow>
          <span role="img" aria-label={hint} className={local ? 'connectionPath direct' : 'connectionPath'}>
            <Icon size={17} aria-hidden="true" />
          </span>
        </Tooltip>
      )
    },
  }
}

// The server's physical exit "direct" still carries a proxied connection.
export const fromDevice = e => e.exit === '@device'
export const deviceMedium = e => e.path?.[1]
export const eventPath = label => pathColumn(fromDevice, e => {
  const route = fromDevice(e) ? deviceMedium(e) : e.exit && label(e.exit)
  return [route, e.device].filter(Boolean).join(' · ')
})
