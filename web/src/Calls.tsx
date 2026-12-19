import {useEffect, useRef, useState} from 'react'
import {ChevronDown, ChevronRight, Network, X} from 'lucide-react'
import {request, type Result, type Match} from './main'
import './calls.css'

type Vertex = {name:string, address:string}
type Node = {id:number|null, primary:Vertex|null, secondary:Vertex|null}
type Direction = 'callers'|'callees'
type Graph = {center:Node, callers:Node[], callees:Node[]}
type Context = {result:Result, select:(id:number)=>void}

function useGraph({primary, secondary, config_id}:Result, node:Node) {
  const [graph, setGraph] = useState<Graph>()
  const [error, setError] = useState('')
  const side = node.primary ? 'primary' : 'secondary'
  const target = node.id ? {match:node.id} : {side, address:node[side]?.address}
  const body = JSON.stringify({primary, secondary, config_id, ...target})
  useEffect(()=>{
    const controller = new AbortController()
    const signal = controller.signal
    request<Graph>('/api/calls', {method:'POST', headers:{'Content-Type':'application/json'}, body, signal})
      .then(data=>{if (!signal.aborted) setGraph(data)})
      .catch(e=>{if (!signal.aborted) setError(e.message)})
    return ()=>controller.abort()
  },[body])
  return {graph, error}
}

function Cells({node}:{node:Node}) {
  return <>{(['primary','secondary'] as const).map(side=>{
    const v = node[side]
    return <span className={side} key={side} title={v?.name}>
      {v ? <><small>{v.address}</small> {v.name || 'Unnamed'}</> : '—'}
    </span>
  })}</>
}

type BranchProps = Context & {node:Node, direction:Direction, ancestors:string[]}
const keyOf = (node:Node)=>String(node.id ?? (node.primary ? 'A'+node.primary.address : 'B'+node.secondary?.address))

function Branch(props:BranchProps) {
  const {node, direction, select, ancestors} = props
  const [expanded, expand] = useState(false)
  const cycle = ancestors.includes(keyOf(node))
  return <li>
    <div className="call-row">
      <button aria-label={(expanded?'Collapse ':'Expand ')+direction} disabled={cycle}
        title={cycle?'Recursive call':undefined} aria-expanded={expanded} onClick={()=>expand(!expanded)}>
        {cycle?'↻':expanded?<ChevronDown size={15}/>:<ChevronRight size={15}/>}
      </button>
      <button className="call-pair" disabled={!node.id} title={node.id?'Select match':'Unmatched function'}
        onClick={()=>node.id && select(node.id)}><Cells node={node}/></button>
    </div>
    {expanded && <Children {...props}/>}
  </li>
}

function Children(props:BranchProps) {
  const {result,node,direction} = props
  const {graph,error} = useGraph(result,node)
  if (!graph) return <p role="status">{error || 'Loading…'}</p>
  // Keep a path confined to the sides that reached this node.
  const children = graph[direction].map(child=>({...child,
    primary:node.primary && child.primary, secondary:node.secondary && child.secondary
  })).filter(child=>child.primary || child.secondary)
  return <Branches {...props} nodes={children}/>
}

function Branches({nodes,...props}:BranchProps & {nodes:Node[]}) {
  const ancestors = [...props.ancestors,keyOf(props.node)]
  return nodes.length ? <ul>{nodes.map(node=>
    <Branch {...props} node={node} ancestors={ancestors} key={keyOf(node)}/>
  )}</ul> : <p>No {props.direction}</p>
}

function Neighborhood({match,...context}:Context & {match:Match}) {
  const {graph,error} = useGraph(context.result, {id:match.id, primary:null, secondary:null})
  if (!graph) return <p role="status">{error || 'Loading…'}</p>
  return <>
    <div className="call-pair call-center" aria-live="polite"><Cells node={graph.center}/></div>
    <div className="call-tree">
      {(['callers','callees'] as const).map(direction=>
        <details key={direction} open>
          <summary>{direction==='callers'?'↑ Callers':'↓ Callees'} · {graph[direction].length}</summary>
          <Branches {...context} nodes={graph[direction]} node={graph.center} direction={direction} ancestors={[]}/>
        </details>)}
    </div>
  </>
}

export default function Calls({match,...context}:Context & {match?:Match}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [open,setOpen] = useState(false)
  return <>
    <button disabled={!match} onClick={()=>{dialog.current?.showModal();setOpen(true)}}>
      <Network size={15}/> Call graph
    </button>
    <dialog className="calls" ref={dialog} aria-label="Call graph" onClose={()=>setOpen(false)}>
      <header><h2>Call graph</h2>
        <button aria-label="Close call graph" onClick={()=>dialog.current?.close()}><X size={16}/></button>
      </header>
      <p>Expand a branch or select a match to center it. A dash marks a missing edge. ↻ marks recursion.</p>
      <div className="call-pair"><span className="primary">A · Primary</span><span className="secondary">B · Secondary</span></div>
      {open && (match ? <Neighborhood key={match.id} {...context} match={match}/> : <p>Select a match first.</p>)}
    </dialog>
  </>
}
