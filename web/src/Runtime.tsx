import {useRef, useState} from 'react'
import {Timer, X, ArrowDown, ArrowUp} from 'lucide-react'
import {request, type Result} from './main'
import './runtime.css'

const columns = {matches:'Direct', share:'Share', downstream:'Downstream', calls:'Calls', time:'Time (ms)'}
type Metric = keyof typeof columns
type Step = {name:string; level:'function'|'block'} & Record<Metric,number|null>
const keys = Object.keys(columns) as Metric[]

function format(key:Metric, value:number|null) {
  if(value == null) return '—'
  if(key === 'time') return value > 0 && value < .001 ? '<0.001' : value.toFixed(3)
  if(key === 'share') return value.toFixed(2)+'%'
  return value.toLocaleString()
}

export default function Runtime({result}: {result:Result}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [steps, setSteps] = useState<Step[]>()
  const [level, setLevel] = useState<Step['level']>('function')
  const [query,setQuery] = useState('')
  const [error,setError] = useState('')
  const [sort,setSort] = useState<Metric>('time')
  const [desc,setDesc] = useState(true)
  const pending = useRef<AbortController|null>(null)
  async function open() {
    dialog.current!.showModal()
    setError('')
    setSteps(undefined)
    const ctrl = new AbortController()
    pending.current = ctrl
    const {primary,secondary,config_id} = result
    try {
      const data = await request<{steps:Step[]}>('/api/stats', {
        method:'POST',signal:ctrl.signal,headers:{'Content-Type':'application/json'},
        body:JSON.stringify({primary,secondary,config_id})
      })
      if(!ctrl.signal.aborted) setSteps(data.steps)
    } catch(e) {
      if(!ctrl.signal.aborted) setError(e instanceof Error ? e.message : String(e))
    }
  }
  const group = steps?.filter(s=>s.level===level) ?? []
  const rows = group.filter(s=>s.name.toLowerCase().includes(query.trim().toLowerCase())).sort((a,b)=>{
    const x=a[sort], y=b[sort]
    if(x===y) return a.name.localeCompare(b.name)
    if(x==null) return 1
    if(y==null) return -1
    return desc ? y-x : x-y
  })
  const peak = Math.max(0,...rows.map(row=>row[sort] ?? 0))
  return <>
    <button onClick={open}><Timer size={16}/>Runtime stats</button>
    <dialog className="runtime" aria-label="Runtime statistics" ref={dialog} onClose={()=>pending.current?.abort()}>
      <div className="runtime-title">
        <h2>Runtime statistics</h2>
        <button aria-label="Close runtime statistics" onClick={()=>dialog.current?.close()}><X size={16}/></button>
      </div>
      <div className="runtime-controls">
        <button aria-pressed={level==='function'} onClick={()=>setLevel('function')}>Functions</button>
        <button aria-pressed={level==='block'} onClick={()=>setLevel('block')}>Basic blocks</button>
        <input aria-label="Search algorithms" type="search" placeholder="Search algorithms" value={query}
          onChange={e=>setQuery(e.target.value)}/>
      </div>
      {error ? <p role="alert">{error}</p> : !steps ? <p>Loading measurements…</p> :
        <div className="runtime-table">
          <table>
            <thead><tr><th>Algorithm</th>{keys.map(key=>
              <th key={key} aria-sort={key!==sort?'none':desc?'descending':'ascending'}>
                <button onClick={()=>{setSort(key); setDesc(key!==sort || !desc)}}>
                  {key===sort && (desc?<ArrowDown size={13}/>:<ArrowUp size={13}/>)}{columns[key]}
                </button>
              </th>)}</tr></thead>
            <tbody>{rows.map(row=><tr key={row.name}>
              <td>{row.name.replace(/^(function|basicBlock): /,'')}</td>
              {keys.map(key=><td key={key} style={key===sort && peak ? {
                backgroundSize:100*(row[key]??0)/peak+'% 100%'}:undefined}>{format(key,row[key])}</td>)}
            </tr>)}</tbody>
          </table>
          {!rows.length && <p>No matching algorithms.</p>}
        </div>}
      <small>Original run · Share is the percentage of direct matches at this level.
        Downstream counts pairs found by nested steps and can overlap. Time excludes nested work.
        A dash means the engine recorded no measurement.</small>
    </dialog>
  </>
}
