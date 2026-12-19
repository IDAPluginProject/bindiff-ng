import {useRef, useState} from 'react'
import {GitCommitHorizontal, X} from 'lucide-react'
import {request, type Match, type Result} from './main'
import './lineage.css'

type Workspace = {name:string; versions:{id:string}[]}
type Version = {id:string; label:string; status:'anchor'|'matched'|'gap'|'unknown'
  name?:string; address?:string; similarity?:number; confidence?:number; algorithm?:string}
type Props = {result:Result; match?:Match; select:(id:number)=>void}
const percent = (value:number) => (value * 100).toFixed(1) + '%'

export default function Lineage({result, match, select}:Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [groups, setGroups] = useState<string[]>([])
  const [workspace, choose] = useState('')
  const [rows, setRows] = useState<Version[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [anchor, setAnchor] = useState<Match>()
  const start = rows.findIndex(v=>v.status==="anchor")
  const {primary, secondary, options, config_id} = result

  async function load(trace:boolean) {
    setBusy(true)
    setError('')
    setRows([])
    try {
      if (!trace) {
        setAnchor(match)
        setGroups([])
        dialog.current?.showModal()
        const {workspaces} = await request<{workspaces:Workspace[]}>('/api/workspaces', {})
        const names = workspaces.filter(w=>w.versions.length>1 && w.versions.some(v=>v.id===primary)).map(w=>w.name)
        setGroups(names)
        choose(names.includes(workspace) ? workspace : names[0] ?? '')
      } else {
        const {versions} = await request<{versions:Version[]}>('/api/lineage', {
          method:'POST', headers:{'Content-Type':'application/json'},
          body:JSON.stringify({primary, secondary, options, config_id, workspace, match:anchor?.id})
        })
        setRows(versions)
      }
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  return <>
    <button disabled={!match || busy} onClick={()=>load(false)}><GitCommitHorizontal size={16}/> Lineage</button>
    <dialog ref={dialog} className="lineage" aria-label="Function lineage">
      <header><h2>Function lineage</h2>
        <button aria-label="Close lineage" onClick={()=>dialog.current?.close()}><X size={16}/></button>
      </header>
      <p>From primary <code>{anchor?.name_primary} {anchor?.address_primary}</code></p>
      {!!groups.length && <>
        <p>Trace adjacent versions in saved order. Missing comparisons run with the current matching profile.</p>
        <div>
          <select aria-label="Lineage workspace" disabled={busy} value={workspace}
            onChange={e=>{choose(e.target.value);setRows([]);setError('')}}>
            {groups.map(name=><option key={name}>{name}</option>)}
          </select>
          <button className="cta" disabled={busy} onClick={()=>load(true)}>Trace function</button>
        </div>
      </>}
      {!groups.length && !busy && !error &&
        <p>Open Workspaces and add the primary export and at least one other version to the same workspace.</p>}
      {busy && <p role="status">{groups.length?'Tracing matches…':'Loading workspaces…'}</p>}
      {error && <p role="alert">{error}</p>}
      {!!rows.length && <ol>
        {rows.map((r,i)=><li key={r.id} className={r.status}>
          <b>{r.label}</b>
          <section>
            {r.address && <code>{r.name} {r.address}</code>}
            {r.status==='anchor' && anchor && <button onClick={()=>{dialog.current?.close();select(anchor.id)}}>View selected match</button>}
            {r.status==='gap' && 'No adjacent match'}
            {r.status==='unknown' && 'Unknown beyond gap'}
            {r.similarity!==undefined && r.confidence!==undefined && <small>
              {i>start?'From previous':'From next'} · {percent(r.similarity)} similarity · {percent(r.confidence)} confidence · {r.algorithm}
            </small>}
          </section>
        </li>)}
      </ol>}
    </dialog>
  </>
}
