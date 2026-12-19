import { useEffect, useRef, useState } from 'react'
import { ChevronDown, ChevronUp, SlidersHorizontal, X } from 'lucide-react'
import './settings.css'

type Step = { name: string; confidence: number; forward_subgroups?: boolean }
export type Options = { function_matching: Step[]; basic_block_matching: Step[] }
type SettingsData = { presets: Record<string, Options>; catalog: Options }
type Props = { value: Options | null; onChange: (value: Options | null) => void; disabled: boolean }

function Steps({ steps, catalog, update }: {
  steps: Step[]; catalog: Step[]; update: (steps: Step[]) => void
}) {
  const available = catalog.filter(s => !steps.some(step => step.name === s.name))
  function move(i: number, j: number) {
    const next = [...steps]
    next.splice(j, 0, ...next.splice(i, 1))
    update(next)
  }
  function change(i: number, patch: Partial<Step>) {
    update(steps.map((s, index) => index === i ? {...s, ...patch} : s))
  }
  return <>
    <div className="step-head">
      <select aria-label="Add matching step" value="" disabled={!available.length}
        onChange={e => update([...steps, available[Number(e.target.value)]])}>
        <option value="" disabled>{available.length ? '+ Add step' : 'All steps enabled'}</option>
        {available.map((s, i) => <option key={s.name} value={i}>{s.name}</option>)}
      </select>
      <span>Confidence</span>
    </div>
    <ol>
      {steps.map((step, i) => <li key={step.name}>
        <span>{step.name.replace(/^(function|basicBlock): /, '')}
          {step.name === 'function: code similarity' && <label>
            <input type="checkbox" checked={step.forward_subgroups ?? true}
              onChange={e => change(i, {forward_subgroups: e.target.checked})} /> Forward subgroups
          </label>}
        </span>
        <input aria-label={'Confidence for ' + step.name} type="number" min="0" max="1" required
          step="any" value={Number.isNaN(step.confidence) ? '' : step.confidence}
          onChange={e => change(i, {confidence: e.target.valueAsNumber})} />
        <button type="button" aria-label={'Move up ' + step.name} disabled={!i}
          onClick={() => move(i, i - 1)}><ChevronUp size={16}/></button>
        <button type="button" aria-label={'Move down ' + step.name} disabled={i === steps.length - 1}
          onClick={() => move(i, i + 1)}><ChevronDown size={16}/></button>
        <button type="button" aria-label={'Remove ' + step.name} disabled={steps.length === 1}
          onClick={() => update(steps.filter(s => s !== step))}><X size={16}/></button>
      </li>)}
    </ol>
  </>
}

export default function Settings({value, onChange, disabled}: Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [data, setData] = useState<SettingsData>()
  const [error, setError] = useState(false)
  const [draft, setDraft] = useState<Options>()
  const [group, setGroup] = useState<keyof Options>('function_matching')
  async function load() {
    const response = await fetch('/api/settings')
    if (!response.ok) throw new Error()
    return await response.json() as SettingsData
  }
  useEffect(() => {
    if (value && !data) load().then(setData).catch(() => { /* Retry on open. */ })
  }, [value, data])
  async function open() {
    setError(false)
    setGroup('function_matching')
    dialog.current!.showModal()
    try {
      let settings = data
      if (!settings) {
        settings = await load()
        setData(settings)
      }
      setDraft(value ?? settings.presets.Default)
    } catch { setError(true) }
  }
  function preset(options?: Options | null) {
    if (!options) return 'Default'
    const serialized = JSON.stringify(options)
    return Object.keys(data!.presets).find(name =>
      JSON.stringify(data!.presets[name]) === serialized) ?? 'Custom'
  }
  const valid = draft && Object.values(draft).every(steps =>
    steps.every((step: Step) => step.confidence >= 0 && step.confidence <= 1))
  return <>
    <button type="button" disabled={disabled} aria-label="Matching settings" onClick={open}>
      <SlidersHorizontal size={15}/>Matching · {data ? preset(value) : value ? 'Custom' : 'Default'}
    </button>
    <dialog className="matching-settings" ref={dialog} aria-label="Configure matching algorithms">
      <div className="step-bar">
        <h2>Matching settings</h2>
        {data && draft && <select aria-label="Matching preset" value={preset(draft)}
          onChange={e => setDraft(data.presets[e.target.value])}>
          {Object.keys(data.presets).map(name => <option key={name}>{name}</option>)}
          <option disabled>Custom</option>
        </select>}
      </div>
      {error ? <p role="alert">Could not load matching settings.</p> : data && draft ? <>
        <div className="step-tabs">
          {(['function_matching', 'basic_block_matching'] as const).map(key =>
            <button type="button" key={key} aria-pressed={group === key} onClick={() => setGroup(key)}>
              {key === 'function_matching' ? 'Functions' : 'Basic blocks'} ({draft[key].length})
            </button>)}
        </div>
        <Steps key={group} steps={draft[group]} catalog={data.catalog[group]}
          update={steps => setDraft({...draft, [group]: steps})}/>
      </> : <p>Loading settings…</p>}
      <div className="step-bar">
        <small>{draft && !valid ? 'Enter confidence values from 0 to 1.' : 'Applies to the next comparison.'}</small>
        <button type="button" onClick={() => dialog.current!.close()}>Cancel</button>
        <button type="button" disabled={!valid || disabled} onClick={() => {
          onChange(preset(draft) === 'Default' ? null : draft!)
          dialog.current!.close()
        }}>Apply</button>
      </div>
    </dialog>
  </>
}
