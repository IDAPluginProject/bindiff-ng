import {useState} from 'react'
import {request, type Result, type Match} from './main'

const fields = ['name','type','comment'] as const
type Field = typeof fields[number]
type Metadata = Partial<Record<Field,string>>
type Candidate = {
  id:number; source:string; binary:string; address:string; fields:Metadata
  confidence:number|null; evidence:string[]; lineage:string[]; review:string
}
type BulkPreview = {
  candidates:{address:string; candidate:number; fields:Metadata; before:Metadata}[]
  token:string; batch:number|null; conflicts:number
}
const pageSize = 50

type Response = {
  key?:string; warning?:string; ambiguous:boolean; candidates:Candidate[]
  overlay:Metadata; revision:number; can_undo:boolean
}

export default function LuminaLookup({result, match}: {result:Result; match:Match}) {
  const [data, setData] = useState<Response>()
  const [draft, setDraft] = useState({name:match.name_primary || '', type:'', comment:''})
  const [index, setIndex] = useState(0)
  const [selected, setSelected] = useState<Field[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [bulkFields, setBulkFields] = useState<Field[]>(['name'])
  const [preview, setPreview] = useState<BulkPreview>()
  const [notice, setNotice] = useState('')
  const [offset, setOffset] = useState(0)
  const candidate = data?.candidates[index]
  async function send(action:string, extra:object={}) {
    setBusy(true)
    setError('')
    setPreview(undefined)
    setNotice('')
    setOffset(0)
    try {
      const {primary,secondary,config_id} = result
      const post = <T,>(payload:object)=>request<T>('/api/lumina', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({primary,secondary,config_id,match:match.id,address:match.address_primary,
          ...payload})
      })
      if (action.startsWith('bulk_')) {
        if (action !== 'bulk_preview') {
          const {changed} = await post<{changed:number}>({action,selected:bulkFields,...extra})
          setData(undefined)
          setSelected([])
          setNotice((action === 'bulk_apply' ? 'Imported' : 'Restored') + ' · ' + changed)
        }
        setPreview(await post<BulkPreview>({action:'bulk_preview',selected:bulkFields}))
        return
      }
      const next = await post<Response>({action,revision:data?.revision,candidate:candidate?.id,...extra})
      setData(next)
      setIndex(Math.max(0,next.candidates.findIndex(c=>c.id===candidate?.id)))
      setSelected([])
    } catch(e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy(false) }
  }
  const current:Metadata = {name:match.name_primary,...data?.overlay}
  return <fieldset className="lumina" disabled={busy}>
    <legend>Local Lumina · primary</legend>
    <button onClick={()=>send('lookup')}>{busy?'Working…':data?'Refresh metadata':'Find local metadata'}</button>
    {error && <p role="alert">{error}</p>}
    {data && <>
      <p>{data.key || 'Structural lookup only'} · {data.candidates.length} candidates
        {data.ambiguous && <strong> · Ambiguous</strong>}</p>
      {data.warning && <p>{data.warning}</p>}
      <p>Browser overlay only · IDA and exports stay unchanged</p>
      {fields.map(f=>data.overlay[f] && <div key={f}><b>{f}</b> · {data.overlay[f]}</div>)}
      {data.can_undo && <button onClick={()=>send('undo')}>Undo import</button>}
      {candidate && <>
        <select aria-label="Metadata candidate" value={index} onChange={e=>{
          setIndex(Number(e.target.value)); setSelected([])
        }}>
          {data.candidates.map((c,i)=><option key={c.id} value={i}>
            {i+1} · {c.fields.name || c.address} · {c.source}
          </option>)}
        </select>
        <p>{candidate.source} · {candidate.binary} · {candidate.address}</p>
        <p>Source match confidence {candidate.confidence===null?'unavailable':Math.round(candidate.confidence*100)+'%'} · {candidate.evidence.join(' · ')} · {candidate.review}</p>
        {candidate.lineage.length>0 && <p>Lineage · {candidate.lineage.join(' · ')}</p>}
        {fields.map(f=>candidate.fields[f] && <label key={f}>
          <input type="checkbox" aria-label={'Import '+f} checked={selected.includes(f)}
            onChange={e=>setSelected(e.target.checked?[...selected,f]:selected.filter(v=>v!==f))}/>
          {f} · {current[f] || '—'} → {candidate.fields[f]}
        </label>)}
        <div>
          <button onClick={()=>send('review',{decision:'accepted'})}>Accept</button>
          <button onClick={()=>send('review',{decision:'rejected'})}>Reject</button>
          <button onClick={()=>send('review',{decision:'pending'})}>Reset review</button>
          <button disabled={candidate.review!=='accepted'||!selected.length}
            onClick={()=>send('import',{selected})}>Import selected</button>
        </div>
      </>}
      <details><summary>Publish local metadata</summary>
        {fields.map(f=><label key={f}>{f}
          <textarea aria-label={'Publish '+f} rows={f==='comment'?3:1} value={draft[f]}
            onChange={e=>setDraft({...draft,[f]:e.target.value})}/>
        </label>)}
        <button onClick={()=>send('publish',{fields:draft})}>Publish to local store</button>
      </details>
    </>}
    <section className="bulk-metadata" aria-label="Bulk metadata">
      <strong>All accepted primary matches</strong>
      <p>Browser overlay only · Includes matches hidden by filters</p>
      {fields.map(f=><label key={f}>
        <input type="checkbox" aria-label={'Bulk '+f} checked={bulkFields.includes(f)}
          onChange={e=>{
            setBulkFields(e.target.checked?[...bulkFields,f]:bulkFields.filter(v=>v!==f))
            setPreview(undefined)
            setNotice('')
          }}/>
        {f}
      </label>)}
      <button disabled={!bulkFields.length} onClick={()=>send('bulk_preview')}>Preview bulk import</button>
      {notice && <p role="status">{notice}</p>}
      {preview && <>
        <p>{preview.candidates.length} proposed updates · {preview.conflicts} conflicts</p>
        {preview.candidates.slice(offset,offset+pageSize).map(row=><div key={row.address}>
          <b>{row.address}</b> · Candidate {row.candidate}
          {bulkFields.map(f=>row.fields[f]!==undefined && row.fields[f]!==row.before[f] &&
            <div key={f}>{f} · {row.before[f] || '—'} → {row.fields[f]}</div>)}
        </div>)}
        {preview.candidates.length>pageSize && <div>
          <button disabled={!offset} onClick={()=>setOffset(offset-pageSize)}>Previous</button>
          {offset+1}–{Math.min(offset+pageSize,preview.candidates.length)}
          <button disabled={offset+pageSize>=preview.candidates.length}
            onClick={()=>setOffset(offset+pageSize)}>Next</button>
        </div>}
        <button disabled={!preview.candidates.length}
          onClick={()=>send('bulk_apply',{token:preview.token})}>Apply all {preview.candidates.length} updates</button>
        {preview.batch!=null && <button onClick={()=>send('bulk_undo',{batch:preview.batch})}>
          Undo bulk import #{preview.batch}
        </button>}
      </>}
    </section>
  </fieldset>
}
