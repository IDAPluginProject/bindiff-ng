import {useRef, useState} from 'react'
import {Download, ListChecks, Redo2, Undo2, X} from 'lucide-react'
import {request, type Match, type Result} from './main'
import Graph, {type GraphData} from './Graph'
import './review.css'

type Candidate = {address:string; name:string}
type Side = 'primary'|'secondary'
type ReviewState = Record<Side,Candidate[]> & {revision:number; undo:boolean; redo:boolean; match?:number}
type Preview = Record<Side,string>
type Props = {result:Result; match?:Match; refresh:(id?:number)=>Promise<void>}

async function download({primary,secondary,config_id}:Result) {
  const response = await fetch('/api/download', {
    method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({primary,secondary,config_id})
  })
  if (!response.ok) {
    const body = await response.json().catch(()=>null)
    throw new Error(body?.error || 'Could not download the comparison.')
  }
  const link = document.createElement('a')
  link.href = URL.createObjectURL(await response.blob())
  link.download = 'comparison.BinDiff'
  link.click()
  setTimeout(()=>URL.revokeObjectURL(link.href), 1000)
}

function Candidates({side, rows, address, choose, code}:{
  side:Side; rows:Candidate[]; address:string; choose:(address:string)=>void; code?:string
}) {
  const [query, search] = useState('')
  const label = side === 'primary' ? 'Primary' : 'Secondary'
  const term = query.trim().toLowerCase()
  const found = term ? rows.filter(f=>f.address.includes(term) || f.name.toLowerCase().includes(term)) : rows
  return <section>
    <strong className={side}>{label} · {found.length.toLocaleString()} unmatched</strong>
    <input type="search" aria-label={'Search unmatched '+side} placeholder="Name or address"
      value={query} onChange={e=>{search(e.target.value); choose('')}}/>
    <select size={6} aria-label={label+' candidates'} value={address}
      onChange={e=>choose(e.target.value)}>
      {!address && <option value="" disabled>{found.length ? 'Choose a function' : 'No candidates'}</option>}
      {found.slice(0,500).map(f=><option key={f.address} value={f.address}>{f.address}  {f.name}</option>)}
    </select>
    {found.length>500 && <small>Showing the first 500. Search to narrow the list.</small>}
    {code !== undefined && <pre tabIndex={0} aria-label={label+' disassembly'}>{code || 'No instructions'}</pre>}
  </section>
}

export default function Review({result,match,refresh}:Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [state,setState] = useState<ReviewState>()
  const [addresses,setAddresses] = useState<Preview>({primary:'',secondary:''})
  const [preview,setPreview] = useState<Preview>()
  const [flow,setFlow] = useState<{side:Side; data:GraphData}>()
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const {primary,secondary,config_id} = result
  const selected = addresses.primary && addresses.secondary
  const confirmed = match?.confidence === 1 && match.algorithm.includes('manual')

  async function run(action:string, graph_side?:Side) {
    setBusy(true)
    setError('')
    try {
      if (action==='download') {
        await download(result)
        return
      }
      const options = {
        method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({primary,secondary,config_id,action,graph_side,revision:state?.revision,
          options:action==='add' ? result.options : undefined,
          match:match?.id,address_primary:addresses.primary,address_secondary:addresses.secondary})
      }
      setFlow(undefined)
      setPreview(undefined)
      if (graph_side) {
        const primary = await request<GraphData['primary']>('/api/review',options)
        setFlow({side:graph_side, data:{primary, secondary:{blocks:[],edges:[]}, pairs:[]}})
        return
      }
      if(action==='preview') {
        setPreview(await request<Preview>('/api/review',options))
        return
      }
      const next = await request<ReviewState>('/api/review',options)
      setState(next)
      setPreview(undefined)
      setAddresses({primary:'',secondary:''})
      if(action!=='list') await refresh(next.match ?? undefined)
    } catch(e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally { setBusy(false) }
  }

  return <>
    <button disabled={busy} onClick={()=>{setState(undefined); dialog.current?.showModal(); run('list')}}>
      <ListChecks size={16}/>Review &amp; unmatched
    </button>
    <dialog ref={dialog} className="review" aria-label="Review matches">
      <div className="review-actions">
        <h2>Review matches</h2>
        <button disabled={busy || !state?.undo} onClick={()=>run('undo')}><Undo2 size={15}/>Undo</button>
        <button disabled={busy || !state?.redo} onClick={()=>run('redo')}><Redo2 size={15}/>Redo</button>
        <button aria-label="Close review" onClick={()=>dialog.current?.close()}><X size={16}/></button>
      </div>
      <div className="review-actions review-download">
        <small>Edits stay in a local copy. Downloads include current matches without undo history.</small>
        <button disabled={busy} onClick={()=>run('download')}><Download size={15}/>Download .BinDiff</button>
      </div>
      {error && <p role="alert">{error}</p>}
      {state && <fieldset disabled={busy}>
        {match && <div className="review-actions">
          <div><strong>{match.name_primary || match.address_primary} → {match.name_secondary || match.address_secondary}</strong>
            <small>{match.address_primary} → {match.address_secondary} · {match.algorithm}</small>
          </div>
          <button disabled={confirmed} onClick={()=>run('confirm')}>{confirmed?'Confirmed':'Confirm match'}</button>
          <button onClick={()=>run('remove')}>Remove match</button>
        </div>}
        <div className="review-sides">
          {(['primary','secondary'] as const).map(side=><Candidates key={side} side={side}
            rows={state[side]} address={addresses[side]} code={preview?.[side]}
            choose={value=>{setFlow(undefined); setAddresses({...addresses,[side]:value}); setPreview(undefined)}}/>)}
        </div>
        <div className="review-actions">
          <small>BinDiff matches blocks and instructions within the pair you choose.</small>
          <button disabled={!addresses.primary} onClick={()=>run('preview','primary')}>Primary flow graph</button>
          <button disabled={!addresses.secondary} onClick={()=>run('preview','secondary')}>Secondary flow graph</button>
          <button disabled={!selected} onClick={()=>run('preview')}>Compare code</button>
          <button disabled={!selected} className="primary" onClick={()=>run('add')}>Add match</button>
        </div>
        {flow && <div style={{height:'48vh'}}><Graph data={flow.data} single={flow.side}/></div>}
      </fieldset>}
      {busy && <small role="status">Updating review…</small>}
    </dialog>
  </>
}
