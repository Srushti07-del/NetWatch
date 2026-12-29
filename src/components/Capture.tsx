import { useCallback, useState } from 'react'
import { API_BASE_URL } from '../services/api'
import { useApi } from '../hooks/useApi'
import type { TrafficDataPoint } from '../types'
import { TrafficChart } from './dashboard/TrafficChart'

export interface CaptureStatus {
  running: boolean
  interfaces: string[]
  error: string | null
  alerts: number
  source: string
}

export async function readApi<T>(path: string, signal: AbortSignal): Promise<T> {
  const response = await fetch(API_BASE_URL + '/api/' + path, { signal })
  if (!response.ok) throw new Error('Unable to load ' + path)
  return response.json()
}

export function CaptureControls() {
  const load = useCallback((signal: AbortSignal) => readApi<CaptureStatus>('capture', signal), [])
  const {data, error, refetch} = useApi(load)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  async function submit(form: HTMLFormElement) {
    setBusy(true)
    setMessage('')
    const fields = new FormData(form)
    try {
      const response = await fetch(API_BASE_URL + '/api/capture/' + (data?.running ? 'stop' : 'start'), {
        method: 'POST',
        headers: {'Content-Type':'application/json', 'X-NetWatch':'control'},
        body: JSON.stringify(Object.fromEntries(fields)),
      })
      if (!response.ok) throw new Error(JSON.stringify((await response.json()).detail))
      refetch()
      window.dispatchEvent(new Event('capture-change'))
    } catch (err) {
      setMessage(String(err))
    } finally {
      setBusy(false)
    }
  }
  return <form className="capture-panel" onSubmit={e => {e.preventDefault(); void submit(e.currentTarget)}}>
    <div className="capture-heading">
      <h3>Network capture</h3>
      <button className={data?.running ? 'stop' : 'primary'} disabled={busy || !data}>
        {busy ? 'Please wait…' : data?.running ? 'Stop capture' : 'Start capture'}
      </button>
    </div>
    <p>{data?.running ? 'Stop capture to change the adapter, filter or thresholds.' : 'Choose an adapter to start monitoring. Leave the filter blank to capture all traffic.'}</p>
    <fieldset hidden={data?.running} disabled={busy || !data || data.running}>
      <label>Network adapter<select required name="interface">
        <option value="">Select adapter</option>
        {data?.interfaces.map(name => <option key={name}>{name}</option>)}
      </select></label>
      <label>Capture filter (optional BPF)<input name="filter" maxLength={256} placeholder="tcp port 443"/></label>
      <label>Port scan threshold (distinct ports)<input name="ports" type="number" min={2} max={65535} required defaultValue={5}/></label>
      <label>Packet size alert (bytes)<input name="size" type="number" min={64} max={65535} required defaultValue={1500}/></label>
    </fieldset>
    <span role="alert">{message || error || data?.error}</span>

  </form>
}

interface Report {
  session: string
  start_time: string
  end_time: string
  total_bytes: number
  total_packets: number
  traffic_data: TrafficDataPoint[]
  devices: unknown[]
  connections: unknown[]
  security_events: unknown[]
}

export function History() {
  const load = useCallback((signal: AbortSignal) => readApi<Report[]>('history', signal), [])
  const {data, error} = useApi(load)
  const [from,setFrom] = useState('')
  const [to,setTo] = useState('')
  const rows = (data ?? []).filter(row => (!from || row.end_time.slice(0,10) >= from)
    && (!to || row.start_time.slice(0,10) <= to))
  const download = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(rows,null,2)], {type:'application/json'}))
    const link = document.createElement('a')
    link.href = url
    link.download = 'netwatch-history.json'
    link.click()
    setTimeout(() => URL.revokeObjectURL(url),1000)
  }
  return <section className="capture-panel">
    <h3>Capture history · latest 200 windows</h3>
    <fieldset>
      <label>From (UTC)<input type="date" value={from} onChange={e=>setFrom(e.target.value)}/></label>
      <label>Through (UTC)<input type="date" value={to} onChange={e=>setTo(e.target.value)}/></label>
      <button disabled={!rows.length} onClick={download}>Download JSON</button>
    </fieldset>
    {error || (rows.length ? <>
      <p>Bytes per window · oldest first</p>
      <div style={{display:'flex',alignItems:'end',height:90,gap:3}}>
        {rows.slice().reverse().map(row => <div key={row.session} title={row.start_time + ' · ' + row.total_bytes + ' bytes'}
          style={{flex:1,background:'#42D6C5',height:100*row.total_bytes/Math.max(1,...rows.map(r=>r.total_bytes))+'%'}}/>)}
      </div>
      {rows.map(row => <details key={row.session}>
        <summary>{row.start_time} · {row.total_packets} packets · {row.total_bytes} bytes · {row.devices.length} devices · {row.connections.length} connections · {row.security_events.length} alerts</summary>
        <TrafficChart data={row.traffic_data}/>
        <pre style={{maxHeight:260,overflow:'auto'}}>{JSON.stringify({devices:row.devices,connections:row.connections,alerts:row.security_events},null,2)}</pre>
      </details>)}
    </> : 'No saved windows in this range.')}
  </section>
}
