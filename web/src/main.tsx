import Calls from './Calls'
import Lineage from './Lineage'
import Runtime from './Runtime'
import Review from './Review'
import Settings, {type Options} from "./Settings"
import Workspaces from "./Workspaces"
import IdaSync from "./IdaSync"
import { useCallback, useLayoutEffect, useEffect, useRef, useState, useMemo } from 'react'
import { createRoot } from 'react-dom/client'
import { ArrowLeftRight, ArrowRight, Blocks, Check, ChevronsRight, FileCode2, FilePlus2, History, LoaderCircle, Network, Plus, Search, SlidersHorizontal, X } from 'lucide-react'
import Graph, {type GraphData} from './Graph'
import './style.css'

export interface Match {
  id: number
  address_primary: string
  address_secondary: string
  name_primary: string
  name_secondary: string
  similarity: number
  confidence: number
  flags: number
  algorithm: string
  ambiguity?: {via: string; eligible_other_left: number; eligible_other_right: number}
  basic_blocks: number
  instructions: number
}
function contested({ambiguity: a}: Match) {
  return a && (a.eligible_other_left > 0 || a.eligible_other_right > 0)
}

export interface Pair { options?: Options|null; primary: string; secondary: string; names: [string, string] }
export interface Result extends Pair {
  reviewed?: boolean
  config_id?: string
  matches: Match[]
  unmatched_primary: number
  unmatched_secondary: number
  elapsed_ms: number
  cached: boolean
  similarity: number
  confidence: number
}

type Progress = {pair?:string; step_name:string; matches:number}

function watchProgress(pair: Pair, signal: AbortSignal, update: (progress?:Progress)=>void) {
  const key = pair.primary.slice(0,12) + '_vs_' + pair.secondary.slice(0,12)
  async function poll() {
    try {
      const {progress} = await request<{progress:Progress}>('/health',{signal})
      if (!signal.aborted) update(progress?.pair === key ? progress : undefined)
    } catch { /* Progress is optional. The comparison reports errors itself. */ }
    if (!signal.aborted) timer = window.setTimeout(poll, 500)
  }
  let timer = window.setTimeout(poll, 500)
  signal.addEventListener('abort',()=>clearTimeout(timer), {once:true})
}

const storageKey = 'bindiff.lastPair'
function previous(): Pair | null {
  try {
    const p = JSON.parse(localStorage.getItem(storageKey) || 'null')
    const valid = (s: unknown) => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s)
    if (valid(p.primary) && valid(p.secondary) && Array.isArray(p.names) &&
        p.names.length === 2 && p.names.every((s: unknown) => typeof s === 'string')) return p
  } catch { /* Private browsing may disable storage. */ }
  return null
}

export async function request<T>(url: string, options: RequestInit): Promise<T> {
  const res = await fetch(url, options)
  const body = await res.json().catch(() => null)
  if (!res.ok || !body || body.error) throw new Error(body?.error || 'Unexpected response from the BinDiff service (' + res.status + ')')
  return body
}

const percent = (n: number) => (100 * n).toFixed(1) + '%'
const message = (e: unknown) => e instanceof Error ? e.message : String(e)

function Picker({side, file, pick}: {side: 'primary'|'secondary'; file?: File; pick: (file: File) => void}) {
  const [over, setOver] = useState(false)
  const label = side === 'primary' ? 'Primary' : 'Secondary'
  return <label className={'picker ' + side + (over ? ' over' : '')}
    onDragOver={e => {e.preventDefault(); setOver(true)}} onDragLeave={()=>setOver(false)}
    onDrop={e => {e.preventDefault(); setOver(false); if (e.dataTransfer.files[0]) pick(e.dataTransfer.files[0])}}>
    <input id={side} type="file" aria-label={label + ' export'} accept=".BinExport"
      onChange={e => {if(e.target.files?.[0]) pick(e.target.files[0]); e.target.value = ''}}/>
    <span className="tag">{side === 'primary' ? 'A' : 'B'} · {label}</span>
    {file ? <FileCode2/> : <FilePlus2/>}
    <strong>{file?.name || 'Choose export'}</strong>
    <small>{file ? (file.size / 1024).toFixed(1) + ' KB · Replace' : 'or drop a .BinExport file'}</small>
  </label>
}

function Start({open, back}: {open: (data: Result)=>void; back?: ()=>void}) {
  const [files, setFiles] = useState<[File?, File?]>([])
  const [a,b] = files
  const [progress,update] = useState<Progress>()
  const [last] = useState(previous)
  const [options, setOptions] = useState<Options|null>(()=>last?.options ?? null)
  const modified = JSON.stringify(options) !== JSON.stringify(last?.options ?? null)
  const [stage, setStage] = useState('')
  const [error, setError] = useState('')
  const running = useRef<AbortController | null>(null)
  useEffect(()=>()=>running.current?.abort(),[])
  function pick(index: number, file: File) {
    if (running.current) return
    setError('')
    if(!file.size || !/\.binexport$/i.test(file.name)) {
      setError('Choose a non-empty .BinExport file.')
      setFiles(index ? [a,undefined] : [undefined,b])
    } else setFiles(index ? [a,file] : [file,b])
  }
  async function run(pair?: Pair) {
    if(running.current) return
    const controller = new AbortController()
    running.current = controller
    const {signal} = controller
    setError('')
    try {
      if(!pair) {
        if(!a || !b) return
        setStage('Loading exports')
        const upload = (body: File)=>request<{id:string}>('/upload',{method:'POST',body,signal})
        const [first, second] = await Promise.all([upload(a),upload(b)])
        pair = {primary:first.id, secondary:second.id, names:[a.name,b.name]}
      }
      pair = {...pair, options}
      setStage('Comparing functions')
      watchProgress(pair,signal,update)
      const result = await request<Result>('/api/compare',{method:'POST',signal,
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({primary:pair.primary,secondary:pair.secondary,options})})
      if(signal.aborted) return
      try { localStorage.setItem(storageKey,JSON.stringify(pair)) } catch { /* optional */ }
      open({...result,...pair})
    } catch(e) {
      if(!signal.aborted) setError(message(e))
    } finally {
      controller.abort()
      update(undefined)
      running.current = null
      setStage('')
    }
  }
  return <main className="start">
    <section>
      <div className="tag"><Network size={16}/> New comparison</div>
      <h1>Compare two builds</h1>
      <p>Choose the primary export, then the version you want to compare it with.</p>
      <fieldset disabled={!!stage}>
        <Picker side="primary" file={a} pick={file=>pick(0,file)}/>
        <button className="swap" title="Swap exports" aria-label="Swap exports" onClick={()=>setFiles([b,a])}><ArrowLeftRight size={17}/></button>
        <Picker side="secondary" file={b} pick={file=>pick(1,file)}/>
      </fieldset>
      <div className="setup">
        <Workspaces run={run} disabled={!!stage}/>
        <Settings value={options} onChange={setOptions} disabled={!!stage}/>
      </div>
      {error && <p role="alert">{error}</p>}
      {progress && <p className="progress" role="status">{progress.step_name} · {progress.matches.toLocaleString()} matches</p>}
      <div className="actions">
        {back && <button disabled={!!stage} onClick={back}>Back to results</button>}
        <button className="cta" disabled={!!stage || !a || !b} onClick={()=>run()}>
          {stage ? <><LoaderCircle className="spin" size={16}/>{stage}</> : <>Compare <ArrowRight size={16}/></>}
        </button>
      </div>
      {last && <button className="recent" disabled={!!stage} onClick={()=>run(last)}>
        <History size={18}/><span>{modified?'Run last pair with current settings':'Reopen last comparison'}<small>{last.names.join(' → ')}</small></span><ChevronsRight size={18}/>
      </button>}
    </section>
  </main>
}

type Evidence = {
  blocks: [string, number][]
  review: string[]
  facts?: [string,string][]
  candidates?: [string,string,string,number,string][]
  metadata?: [number,string,string,string][]
  history?: [string,string|null][]
  provenance?: Record<string,string>
}
type DetailGraph = GraphData & {evidence?: Evidence}

function EvidenceRows({title,rows}:{title:string;rows:string[]}) {
  const [expanded,setExpanded] = useState(false)
  if (!rows.length) return null
  return <section className="evidence-rows">
    <strong>{title}</strong>
    {rows.slice(0,expanded ? rows.length : 4).map((text,i)=>
      <div key={i}>{expanded || text.length <= 160 ? text : text.slice(0,160)+'…'}</div>)}
    {(rows.length > 4 || rows.some(text=>text.length > 160)) &&
      <button type="button" onClick={()=>setExpanded(!expanded)}>{expanded ? 'Show less' : 'Expand preview'}</button>}
  </section>
}

function showScore(step:string,score:number|string) {
  if (step==='function: call graph neighbour assignment' && Number.isFinite(Number(score)))
    return `${Math.floor(Number(score))} agreeing neighbours · assignment score ${score}`
  if (step==='function: code similarity') return `Dice score ${score}`
  return `Score ${score}`
}

function Decisions({evidence:e}:{evidence:Evidence}) {
  const facts = e.facts ?? []
  const decisive = (key:string)=>key==='algorithm' || key==='assignment' || key.startsWith('score:')
  const run = e.provenance ?? {}
  return <>
    <EvidenceRows title="Matching decision" rows={facts.filter(([k])=>decisive(k)).map(([k,v])=>
      k.startsWith('score:') ? showScore(k.slice(6),v) : k+' · '+v)}/>
    <EvidenceRows title="Observations · may not have influenced the match"
      rows={facts.filter(([k])=>!decisive(k)).map(([k,v])=>k+' · '+v)}/>
    {run.candidates_truncated==='true' && <p>Candidate trace limit reached. Later attempts may be missing.</p>}
    <EvidenceRows title="Rejected attempts · scores use each algorithm’s own scale"
      rows={(e.candidates ?? []).map(([a,b,step,score,reason])=>
        `${a} → ${b} · ${step} · ${showScore(step,score)} · ${reason}`)}/>
    <EvidenceRows title="Function metadata" rows={(e.metadata ?? []).map(([side,name,kind,value])=>
      `${side===1?'Primary':'Secondary'} · ${name} (${kind}) · ${value}`)}/>
    <EvidenceRows title="Review history" rows={(e.history ?? []).map(([action,date])=>date ? action+' · '+date : action)}/>
    <EvidenceRows title="Run details" rows={Object.entries(run).filter(([k])=>k!=='candidates_truncated').map(([k,v])=>k+' · '+v)}/>
  </>
}

function LuminaLookup({result, match}: {result:Result; match:number}) {
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState('')
  async function lookup() {
    setBusy(true)
    setStatus('')
    try {
      const {primary, secondary, config_id} = result
      const hit = await request<{key:string; name:string|null}>('/api/lumina', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({primary, secondary, config_id, match})
      })
      setStatus((hit.name || 'No local name') + ' · ' + hit.key + ' · Metadata only')
    } catch(e) { setStatus(message(e)) }
    finally { setBusy(false) }
  }
  return <p>
    <button type="button" disabled={busy} onClick={lookup}>
      {busy ? 'Looking up…' : 'Look up primary in Dazhbog'}
    </button> <span role="status">{status || 'Local · read only'}</span>
  </p>
}

function Detail({result, match:m}: {result:Result; match:Match}) {
  const [graph, setGraph] = useState<DetailGraph>()
  const [error, setError] = useState('')
  useEffect(()=>{
    setGraph(undefined)
    setError('')
    const ctrl = new AbortController()
    const params = new URLSearchParams({primary:result.primary,secondary:result.secondary,match:String(m.id)})
    if(result.config_id) params.set('config_id',result.config_id)
    request<DetailGraph>('/api/graph?' + params, {signal:ctrl.signal})
      .then(data=>setGraph(data)).catch(e=>{if(!ctrl.signal.aborted)setError(message(e))})
    return ()=>ctrl.abort()
  },[result,m.id])
  return <section className="detail">
    <div className="details">
      <h2>{m.name_primary || m.address_primary} <ArrowRight size={15}/> {m.name_secondary || m.address_secondary}</h2>
      <div className="metrics"><span>Similarity <b>{percent(m.similarity)}</b></span><span>Confidence <b>{percent(m.confidence)}</b></span>
        <span><b>{m.basic_blocks}</b> {m.basic_blocks === 1 ? 'block' : 'blocks'}</span><span><b>{m.instructions}</b> {m.instructions === 1 ? 'instruction' : 'instructions'}</span><span>{m.algorithm}</span></div>
      {m.ambiguity && <div className="metrics ambiguity">
        <span>{m.ambiguity.via === 'direct' ? 'Direct assignment' : 'Positional tie · ' + m.ambiguity.via}</span>
        <span title="Other functions eligible for the opposite endpoint before assignment">
          Eligible alternatives <b>{m.ambiguity.eligible_other_left} primary · {m.ambiguity.eligible_other_right} secondary</b>
        </span>
      </div>}
      {graph?.evidence && <details className="inspector">
        <summary>Match inspector · {graph.evidence.blocks.length} block algorithms</summary>
        <LuminaLookup key={JSON.stringify([result.primary,result.secondary,result.config_id,m.id])} result={result} match={m.id}/>
        {!m.ambiguity && <p>No assignment ambiguity recorded.</p>}
        {graph.evidence.review.map(reason => <p key={reason}><b>Review</b> · {reason}</p>)}
        <Decisions key={m.id} evidence={graph.evidence}/>
        <table><thead><tr><th>Block algorithm</th><th>Matched blocks</th></tr></thead>
          <tbody>{graph.evidence.blocks.map(([name,count]) =>
            <tr key={name}><td>{name}</td><td>{count}</td></tr>)}</tbody></table>
        <p>Counts show which steps matched blocks. Confidence is a weighted score, not a probability.</p>
      </details>}
    </div>
    <div className="drawing">{graph ? <Graph data={graph}/> : error ? <p role="alert">{error}</p> : <div className="center"><LoaderCircle className="spin"/>Loading graph</div>}</div>
  </section>
}

const height = 58
function Results({result:r,update}: {result:Result;update:(result:Result)=>void}) {
  const [query,setQuery] = useState('')
  const [filter,setFilter] = useState('all')
  // Start on a meaningful change without reordering the engine's results.
  const [initial] = useState(()=>Math.max(0, r.matches.findIndex(m=>
    m.flags !== 0 && m.basic_blocks >= 3 && m.instructions >= 8)))
  const [selection,setSelection] = useState(initial)
  const [view,setView] = useState({top:0,height:1000})
  const list = useRef<HTMLDivElement>(null)
  const rows = useMemo(()=>{
    const terms = query.trim().toLowerCase().split(/\s+/)
    return r.matches.filter(m=>{
      if(filter==='changed' && !m.flags || filter==='perfect' && m.similarity!==1 ||
         filter==='contested' && !contested(m) ||
         filter==='tie' && (!m.ambiguity || m.ambiguity.via==='direct') ||
         filter==='operands' && !(m.flags & 4)) return false
      if(!terms[0]) return true
      const line = [m.name_primary,m.name_secondary,m.address_primary,m.address_secondary,m.algorithm].join(' ').toLowerCase()
      return terms.every(t=>line.includes(t))
    })
  },[query,filter,r])
  useLayoutEffect(()=>{
    const el = list.current!
    el.scrollTop = Math.max(0,initial * height - 2 * height)
    setView({top: el.scrollTop,height:el.clientHeight})
    const obs = new ResizeObserver(()=>setView({top:el.scrollTop,height:el.clientHeight}))
    obs.observe(el)
    return ()=>obs.disconnect()
  },[initial])
  const selectFromIda = useCallback((id:number)=>{
    let index = rows.findIndex(m=>m.id===id)
    if(index<0) {
      index = r.matches.findIndex(m=>m.id===id)
      if(index<0) return
      setQuery('')
      setFilter('all')
    }
    setSelection(index)
    // The target may be outside the currently filtered virtual list.
    requestAnimationFrame(()=>{
      const el = list.current
      if(el) el.scrollTop = Math.max(0,index*height - 2*height)
    })
  },[rows,r])
  function reset() {
    setSelection(0)
    list.current!.scrollTop=0
    setView(v=>({...v,top:0}))
  }
  const first = Math.max(0,Math.floor(view.top/height)-4)
  const end = Math.ceil((view.top+view.height)/height)+4
  const match=rows[selection]
  async function refresh(id?:number) {
    const {primary,secondary,options,names} = r
    const data = await request<Result>('/api/compare', {
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({primary,secondary,options})
    })
    const wanted = data.matches.findIndex(m=>m.id === (id ?? match?.id))
    const index = wanted < 0 ? Math.max(0, Math.min(selection, data.matches.length-1)) : wanted
    update({...data,names,options})
    setQuery('')
    setFilter('all')
    setSelection(index)
    requestAnimationFrame(()=>{
      if(list.current) list.current.scrollTop = Math.max(0,index*height - 2*height)
    })
  }
  return <main className="results">
    <div className="summary">
      <div><span className="primary">A</span><strong title={r.names[0]}>{r.names[0]}</strong><ArrowRight size={15}/><span className="secondary">B</span><strong title={r.names[1]}>{r.names[1]}</strong></div>
      <IdaSync key={[r.primary,r.secondary,r.config_id].join(":")} config_id={r.config_id} primary={r.primary} secondary={r.secondary} matches={r.matches} match={match} select={selectFromIda}/>
      <div><b>{percent(r.similarity)}</b> similarity <b>{percent(r.confidence)}</b> confidence <span>{r.cached?'Cached':r.elapsed_ms+' ms'}</span></div>
    </div>
    <nav className="explore" aria-label="Explore comparison">
      <Calls result={r} match={match} select={selectFromIda}/>
      <Lineage result={r} match={match} select={selectFromIda}/>
      <Runtime result={r}/>
      <Review result={r} match={match} refresh={refresh}/>
      {r.reviewed && <small>Reviewed copy · scores reflect the original run</small>}
    </nav>
    <div className="workspace">
      <aside className="matches">
        <div className="tools">
          <h2><Blocks size={17}/> Matches <span>{rows.length.toLocaleString()} / {r.matches.length.toLocaleString()}</span></h2>
          <div className="search"><Search size={16}/><input value={query} aria-label="Search matches" placeholder="Name, address or algorithm" onChange={e=>{reset();setQuery(e.target.value)}}/>
            {query && <button aria-label="Clear search" onClick={()=>{reset();setQuery('')}}><X size={14}/></button>}
          </div>
          <label className="filter"><SlidersHorizontal size={14}/><select value={filter} aria-label="Filter matches" onChange={e=>{reset();setFilter(e.target.value)}}>
            <option value="all">All matches</option><option value="changed">Changed functions</option><option value="operands">Operand changes</option><option value="perfect">100% similarity</option>
            <option value="contested">Eligible alternatives</option><option value="tie">Positional ties</option>
          </select><small>Similarity</small></label>
        </div>
        <div role="listbox" aria-label="Function matches" ref={list} tabIndex={0} className="rows"
          aria-activedescendant={match && selection>=first && selection<end?'match-'+match.id:undefined}
          onScroll={e=>setView({top:e.currentTarget.scrollTop,height:e.currentTarget.clientHeight})}
          onKeyDown={e=>{
            const el=e.currentTarget
            const page=Math.floor(el.clientHeight/height)
            const i=({ArrowDown:selection+1,ArrowUp:selection-1,PageDown:selection+page,PageUp:selection-page,Home:0,End:rows.length-1} as Record<string,number>)[e.key]
            if(typeof i!=='number' || !rows.length)return
            e.preventDefault()
            const next=Math.min(rows.length-1,Math.max(0,i))
            setSelection(next)
            el.scrollTop=Math.max((next+1)*height-el.clientHeight,Math.min(el.scrollTop,next*height))
          }}>
          <div style={{height:rows.length*height,paddingTop:first*height}}>
            {rows.slice(first,end).map((m,i)=><div role="option" id={'match-'+m.id} key={m.id} aria-setsize={rows.length} aria-posinset={first+i+1}
              aria-selected={match===m} onClick={()=>{list.current?.focus({preventScroll:true});setSelection(first+i)}} style={{height}}>
              <div>{(['primary','secondary'] as const).map(side=><div key={side} title={m[`name_${side}`]}><span className={side}>{m[`address_${side}`]}</span> {m[`name_${side}`] || '—'}</div>)}</div>
              <b>{percent(m.similarity)}</b>
            </div>)}
          </div>
        </div>
        <footer>{r.unmatched_primary} primary · {r.unmatched_secondary} secondary unmatched</footer>
      </aside>
      {match ? <Detail key={match.id} result={r} match={match}/> : <div className="center">{r.matches.length?'No matching rows. Try a different filter.':'No functions matched.'}</div>}
    </div>
  </main>
}

function App() {
  const [result,open] = useState<Result>()
  const [creating,setCreating] = useState(false)
  return <>
    <header className="topbar">
      <svg width="28" height="28" viewBox="0 0 28 28" fill="none" strokeWidth="3" aria-hidden="true">
        <path stroke="#52d9e7" d="M13 4H4v8h7l6 5h7v7h-9"/><path stroke="#ae9afd" d="M15 4h9v8h-7l-6 5H4v7h9"/>
      </svg>
      <strong>BinDiff<span>-NG</span></strong><small>Workbench</small>
      <div className="local"><Check size={14}/> Local service</div>
      {result && !creating && <button onClick={()=>setCreating(true)}><Plus size={16}/>New comparison</button>}
    </header>
    {result && !creating ? <Results result={result} update={open}/> : <Start back={result?()=>setCreating(false):undefined} open={r=>{open(r);setCreating(false)}}/>}
  </>
}
createRoot(document.getElementById('root')!).render(<App/>)
