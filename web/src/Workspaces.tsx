import {useRef, useState} from 'react'
import {Folders, Trash2, X} from 'lucide-react'
import {request, type Pair} from './main'
import './workspaces.css'

type Version = {label:string; id:string}
type Workspace = {name:string; versions:Version[]}

export default function Workspaces({run, disabled}:{run:(pair:Pair)=>void; disabled:boolean}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [groups,setGroups] = useState<Workspace[]>([])
  const [name,select] = useState('')
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const [primary,setPrimary] = useState('')
  const [secondary,setSecondary] = useState('')
  const group = groups.find(g=>g.name===name)
  const versions = group?.versions ?? []
  const a = versions.find(v=>v.id===primary) ?? versions[0]
  const b = versions.find(v=>v.id===secondary) ?? versions[1]

  function choose(value:string) {
    select(value)
    setPrimary('')
    setSecondary('')
    setError('')
  }

  async function update(action?:string, target=name, version?:Version, file?:File) {
    setBusy(true)
    setError('')
    try {
      if (file && version) {
        const {id} = await request<{id:string}>('/upload',{method:'POST',body:file})
        version = {...version,id}
      }
      const {workspaces} = await request<{workspaces:Workspace[]}>('/api/workspaces',action ? {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({action,name:target,...version})
      } : {})
      setGroups(workspaces)
      const next = workspaces.find(g=>g.name===target) ?? workspaces[0]
      if (next?.name !== name || action === 'remove') choose(next?.name ?? '')
      return true
    } catch(e) {
      setError(e instanceof Error ? e.message : String(e))
      return false
    } finally { setBusy(false) }
  }

  return <>
    <button disabled={disabled} onClick={()=>{dialog.current?.showModal(); update()}}>
      <Folders size={16}/> Workspaces
    </button>
    <dialog className="workspaces" ref={dialog} aria-label="Workspaces"
      onCancel={e=>{if(busy) e.preventDefault()}}>
      <div><h2>Workspaces</h2>
        <button aria-label="Close workspaces" disabled={busy} onClick={()=>dialog.current?.close()}><X size={16}/></button>
      </div>
      <p>Versions stay in the local BinDiff cache.</p>
      <fieldset disabled={busy}>
        <form onSubmit={async e=>{
          e.preventDefault()
          const form = e.currentTarget
          if(await update('create', String(new FormData(form).get('name')).trim())) form.reset()
        }}>
          <input required maxLength={120} name="name" placeholder="New workspace name" aria-label="New workspace name"/>
          <button>Create</button>
        </form>
        {group && <>
          <div>
            <select aria-label="Saved workspace" value={name} onChange={e=>choose(e.target.value)}>
              {groups.map(g=><option key={g.name} value={g.name}>{g.name}</option>)}
            </select>
            {!versions.length && <button onClick={()=>update('delete')}>Delete empty workspace</button>}
          </div>
          <form key={name} onSubmit={async e=>{
            e.preventDefault()
            const form = e.currentTarget
            const data = new FormData(form)
            const file = data.get('file') as File
            const label = String(data.get('label')).trim() || file.name
            if(await update('add',name,{label,id:''},file)) form.reset()
          }}>
            <input required type="file" accept=".BinExport" name="file" aria-label="Version export"/>
            <input name="label" maxLength={120} aria-label="Version label" placeholder="Label or filename"/>
            <button>Add version</button>
          </form>
          {versions.length > 0 && <table>
            <thead><tr><th>Version</th><th className="primary">Primary</th><th className="secondary">Secondary</th><th/></tr></thead>
            <tbody>{versions.map(v=><tr key={v.id}>
              <td>{v.label}<small title={v.id}>{v.id.slice(0,12)}</small></td>
              <td><input type="radio" name="left" aria-label={'Primary '+v.label} checked={v===a} onChange={()=>setPrimary(v.id)}/></td>
              <td><input type="radio" name="right" aria-label={'Secondary '+v.label} checked={v===b} onChange={()=>setSecondary(v.id)}/></td>
              <td><button aria-label={'Remove '+v.label} onClick={()=>update('remove',name,v)}><Trash2 size={14}/></button></td>
            </tr>)}</tbody>
          </table>}
          {versions.length < 2 ? <p>Add at least two versions to compare.</p> :
            <button className="cta" disabled={a===b} onClick={()=>{
              dialog.current?.close()
              run({primary:a.id,secondary:b.id,names:[a.label,b.label]})
            }}>Compare versions</button>}
        </>}
      </fieldset>
      {busy && <p role="status">Updating workspaces…</p>}
      {error && <p role="alert">{error}</p>}
    </dialog>
  </>
}
