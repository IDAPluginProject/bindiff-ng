import { useEffect, useRef, useState } from 'react'
import { Link2 } from 'lucide-react'
import type { Match } from './main'
import './ida-sync.css'

interface Props {
  primary: string
  secondary: string
  config_id?: string
  match?: Match
  matches: Match[]
  select: (id: number) => void
}

export default function IdaSync(props: Props) {
  const [enabled, enable] = useState(false)
  const [status, setStatus] = useState('')
  const latest = useRef(props)
  latest.current = props
  useEffect(() => {
    if (!enabled) return
    const {primary, secondary, config_id} = latest.current
    const session = crypto.randomUUID().replaceAll('-', '')
    const controller = new AbortController()
    const send = (extra: object, stop = false) => fetch('/api/sync', {
      method: 'POST', headers: {'Content-Type':'application/json'},
      body: JSON.stringify({client:'browser', session, primary, secondary, config_id, ...extra}),
      signal: stop ? undefined : controller.signal, keepalive: stop
    })
    let timer: number
    let previous: number | undefined
    async function poll() {
      const id = latest.current.match?.id
      try {
        const publish = id !== undefined && id !== previous
        const response = await send(publish ? {match:id} : {})
        const data = await response.json()
        if (controller.signal.aborted) return
        if (!response.ok) throw new Error(data.error)
        setStatus(data.connected ? 'IDA linked' : 'Waiting for IDA')
        const changed = !publish && data.match !== previous
        previous = data.match ?? undefined
        const current = latest.current
        if (changed && previous && previous !== id && id === current.match?.id &&
            current.matches.some(m => m.id === data.match)) current.select(previous)
      } catch (error) {
        if (controller.signal.aborted) return
        setStatus(error instanceof Error ? error.message : 'Sync failed')
      }
      timer = window.setTimeout(poll, 400)
    }
    poll()
    return () => {
      controller.abort()
      clearTimeout(timer)
      send({stop:true}, true).catch(() => {})
    }
  }, [enabled])

  const help = 'In IDA, choose Edit → Plugins → BinDiff → Toggle browser sync on port ' + location.port
  return <button type="button" className="ida-sync" aria-pressed={enabled}
    title={enabled ? status + '. ' + help : help} disabled={!enabled && !props.match}
    onClick={() => {setStatus('Waiting for IDA'); enable(!enabled)}}>
    <Link2 size={14}/>{enabled ? status : 'Sync IDA'}
  </button>
}
