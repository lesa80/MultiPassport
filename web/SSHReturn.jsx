import React, { useState } from 'react'
import { Alert, Badge, Button, Group, Modal, NumberInput, Text } from '@mantine/core'
import { Trash2 } from 'lucide-react'

export default function SSHReturn({ status, api, refresh, Box, Facts }) {
  const [dialog, setDialog] = useState(null)
  const [port, setPort] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const { available, configured, enabled, active, revision } = status || {}
  const [label, color] = !available ? ['Нет связи', 'orange']
    : !configured ? ['Не настроен', 'gray']
    : !enabled ? ['Выключен', 'gray']
    : active ? ['Активен', 'green'] : ['Ожидание', 'orange']
  const action = dialog?.action
  const changing = action === 'enable' && enabled
  const valid = Number.isInteger(port) && port >= 1 && port <= 65535
  const stale = dialog && (!available || revision !== dialog.revision)
  const button = action === 'remove' ? 'Удалить настройку' : action === 'disable' ? 'Выключить маршрут'
    : changing ? 'Применить порт' : 'Включить маршрут'

  function edit(action) {
    setDialog({ action, revision })
    setPort(status.port || '')
    setError('')
    setNotice('')
  }
  async function apply() {
    setBusy(true)
    setError('')
    try {
      const sshReturn = { ...dialog, port: action === 'enable' ? port : undefined }
      const result = await api('config', { apply: true, sshReturn })
      setDialog(null)
      setNotice(result.error || (action === 'remove' ? 'Настройка удалена' :
        action === 'disable' ? 'Маршрут выключен. Порт сохранён.' : 'Настройка SSH сохранена'))
    } catch (e) {
      setError(e.message)
    } finally {
      await refresh(true)
      setBusy(false)
    }
  }
  return <Box title="Обратный маршрут SSH" right={<Badge variant="light" color={color}>{label}</Badge>}>
    <div className="stack pad">
      <Text size="sm">Ответы SSH идут через физическую сеть, даже когда на сервере включён VPN.</Text>
      {!available ? <Alert color="orange">
        {status?.error || 'Помощник SSH недоступен'}. В новой установке DEB выполните на сервере <code>multipassport routes --ssh --apply</code> от владельца профиля. Если помощник уже установлен, проверьте службу multipassport-ssh-return.
      </Alert> : <>
        {configured && <Facts items={[
          ['Локальный порт SSH', 'TCP / ' + status.port],
          ['Интерфейс', active ? status.interface + ' · ' + status.address : 'Автоматически'],
          ['Шлюз IPv4', status.gateway || 'Автоматически'],
        ]}/>}
        {status.error && <Alert color="orange">{status.error}</Alert>}
        <Group gap="xs">
          <Button size="xs" disabled={busy} onClick={() => edit('enable')}>
            {enabled ? 'Изменить порт' : configured ? 'Включить' : 'Настроить'}
          </Button>
          {enabled && <Button variant="default" size="xs" disabled={busy} onClick={() => edit('disable')}>Выключить</Button>}
          {configured && <Button variant="light" size="xs" color="red" disabled={busy}
            leftSection={<Trash2 size={14}/>} onClick={() => edit('remove')}>Удалить</Button>}
        </Group>
        <Text size="xs" c="dimmed">Настройка применяется отдельно и сохраняется после перезагрузки.</Text>
        {notice && !status.error && <Text size="sm" role="status">{notice}</Text>}
      </>}
    </div>
    <Modal opened={!!dialog} onClose={() => !busy && setDialog(null)} centered
      title={action === 'remove' ? 'Удалить обратный маршрут SSH?' : action === 'disable'
        ? 'Выключить обратный маршрут SSH?' : 'Обратный маршрут SSH'}>
      <div className="stack">
        {action === 'enable' ? <>
          <NumberInput label="Локальный TCP-порт SSH" description="Укажите порт, на котором SSH принимает подключения на сервере."
            value={port} onChange={setPort} min={1} max={65535} clampBehavior="none" allowDecimal={false}
            allowNegative={false} placeholder="1–65535" error={port!=='' && !valid && 'Введите целое число от 1 до 65535'} disabled={busy}/>
          <Text size="sm">Изменится только маршрут ответов. Порт в sshd и проброс на роутере останутся прежними.</Text>
        </> : <Text size="sm">Правило и его маршруты будут сняты. {action === 'remove'
          ? 'Сохранённый порт будет удалён. Помощник останется доступен для повторной настройки.'
          : 'Локальный порт сохранится для следующего включения.'}</Text>}
        {enabled && <Alert color="orange">При работающем VPN прямой доступ по SSH может прерваться.
          Убедитесь, что у вас есть резервный вход через MultiPassport или локальную консоль.</Alert>}
        {stale && <Alert color="orange">Настройка изменилась. Закройте окно и проверьте текущее состояние.</Alert>}
        {error && <Alert color="red">{error}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" disabled={busy} onClick={() => setDialog(null)}>Отмена</Button>
          <Button loading={busy} color={action === 'remove' ? 'red' : 'blue'}
            disabled={!!stale || (action === 'enable' && (!valid || (changing && port === status?.port)))}
            onClick={apply}>{button}</Button>
        </Group>
      </div>
    </Modal>
  </Box>
}
