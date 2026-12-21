import { useId, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Maximize, Minus, Plus, RotateCcw } from 'lucide-react'
import './graph.css'

type Block = { address: string; lines: { address: string; text: string; changed: boolean }[] }
type Pair = [string, string]
type Side = { blocks: Block[]; edges: Pair[] }
export type GraphData = { primary: Side; secondary: Side; pairs: Pair[] }

const gutter = 48, gap = 40, lineHeight = 18
function layout(data: GraphData, single:boolean, hideNops:boolean) {
  const {primary,secondary,pairs} = data
  const right = new Map(secondary.blocks.map(b => [b.address, b]))
  const links = new Map(pairs)
  const rows: [Block | undefined, Block | undefined][] = []
  // Use primary order as the spine. Keep insertions near their next paired block.
  const before = new Map<string, Block[]>()
  const paired = new Set(primary.blocks.map(b => links.get(b.address)))
  let extras: Block[] = []
  for (const block of secondary.blocks) {
    if (paired.has(block.address)) {
      before.set(block.address, extras)
      extras = []
    } else extras.push(block)
  }
  for (const left of primary.blocks) {
    const match = right.get(links.get(left.address) ?? '')
    if (match) for (const b of before.get(match.address) ?? []) rows.push([undefined, b])
    rows.push([left, match])
  }
  for (const b of extras) rows.push([undefined, b])

  if (hideNops) {
    const strip = (block:Block) => {
      const lines = block.lines.filter(line=>!/^nop[lwq]?(?:\s|$)/i.test(line.text))
      return lines.length === block.lines.length ? block : {...block, lines}
    }
    const clear = (block:Block) => ({...block, lines:block.lines.map(line=>({...line, changed:false}))})
    for (const row of rows) {
      const [a,b] = row
      if (!a || !b) continue
      const left = strip(a), right = strip(b)
      if (left === a && right === b) continue
      // A padding insertion can shift the engine's instruction correspondence.
      // Only drop its highlights if the complete remaining sequences agree.
      const equal = left.lines.length === right.lines.length &&
        left.lines.every((line,i)=>line.text === right.lines[i].text)
      row[0] = equal ? clear(left) : left
      row[1] = equal ? clear(right) : right
    }
  }

  let width = 272
  for (const row of rows) for (const b of row) if (b)
    for (const line of b.lines) width = Math.max(width, 32 + line.text.length * 7.5)
  const coords = [new Map<string, number>(), new Map<string, number>()]
  let y = 20
  const blocks = rows.map(([a,b]) => {
    const top = y
    if (a) coords[0].set(a.address, top + 14)
    if (b) coords[1].set(b.address, top + 14)
    y += Math.max(a?.lines.length ?? 0, b?.lines.length ?? 0) * lineHeight + 70
    return {a, b, top, bottom:y}
  })
  const edges = [primary, secondary].flatMap((side, i) => side.edges.flatMap(([from,to], j) => {
    const start = coords[i].get(from), end = coords[i].get(to)
    if (start === undefined || end === undefined) return []
    const x = i ? gutter + width * 2 + gap : gutter
    const lane = x + (i ? 1 : -1) * (14 + 6 * (j % 5))
    return [{i, from, to, top: Math.min(start,end)-6, bottom: Math.max(start,end)+6,
      d: `M${x} ${start-6} H${lane} V${end+6} H${x}`}]
  }))
  return {blocks, edges, width, w: single ? width + 2*gutter : 2 * (width + gutter) + gap, h:y}
}

function Node({block, x, paired, width}: {block:Block; x:number; paired:boolean; width:number}) {
  const status = !paired ? 'missing' : block.lines.some(l=>l.changed) ? 'changed' : ''
  return <g transform={`translate(${x} 0)`} className={'cfg-node '+status}>
    <rect width={width} height={40+lineHeight*block.lines.length} rx="5"/>
    <path d={`M1 28H${width-1}`} stroke="#334050"/>
    <text x={12} y={18} fill="currentColor" fontWeight="bold">{block.address}</text>
    <text x={width-12} y={18} textAnchor="end" fontSize="10" fill="currentColor">
      {paired ? block.lines.length+' INS' : 'UNPAIRED'}
    </text>
    {block.lines.map((l,i) => <g key={i} transform={`translate(0 ${34+i*lineHeight})`}>
      {l.changed && <rect x="1" width={width-2} height={lineHeight} fill="#f6b4531b"/>}
      <text x="12" y="13" xmlSpace="preserve" fill={l.changed ? '#ffc56a' : '#d1dbe7'}>
        <title>{l.address}</title>{l.text}
      </text>
    </g>)}
  </g>
}

export default function Graph({data,single}: {data: GraphData; single?:'primary'|'secondary'}) {
  // A new function starts at its entry row, regardless of the previous zoom.
  const [hideNops,setHideNops] = useState(()=>!single && localStorage.getItem('cfg-hide-nops')==='true')
  const [font,setFont] = useState(()=>localStorage.getItem('cfg-font') || '')
  const scene = useMemo(()=>layout(data,!!single,hideNops), [data,single,hideNops])
  const label = single === 'secondary' ? 'Secondary' : 'Primary'
  const ref = useRef<HTMLDivElement>(null)
  const overview = useRef<HTMLCanvasElement>(null)
  const drag = useRef<{x:number;y:number}> (null)
  const marker = useId()
  const [box,setBox] = useState({w:1,h:1})
  const [view,setView] = useState({x:0,y:0,z:0})
  useLayoutEffect(()=>{
    const el = ref.current!
    const resize = () => setBox({w:el.clientWidth, h:el.clientHeight})
    const observer = new ResizeObserver(resize)
    observer.observe(el)
    resize()
    setView({x:0,y:0,z:0})
    return ()=>observer.disconnect()
  },[scene])
  const z = view.z || Math.min(1.15,Math.max(.7,box.w/scene.w))
  const vw = box.w/z, vh = box.h/z
  const bound = (pos:number,total:number,size:number) =>
    total <= size ? (total-size)/2 : Math.max(0,Math.min(pos,total-size))
  const x = bound(view.z ? view.x : (scene.w-vw)/2,scene.w,vw)
  const y = bound(view.z ? view.y : 0,scene.h,vh)
  const long = scene.h > 2 * vh
  useLayoutEffect(() => {
    const ctx = overview.current?.getContext('2d')
    if (!ctx) return
    ctx.clearRect(0, 0, 68, 320)
    for (const {a,b,top} of scene.blocks) {
      for (const [i,node] of [a,b].entries()) {
        if (!node) continue
        ctx.fillStyle = !single && (!a || !b) ? '#d57580' : node.lines.some(l => l.changed) ? '#ffc56a' : '#527687'
        ctx.fillRect(i * 36, 320 * top / scene.h, single ? 68 : 32, Math.max(1, 320 * (node.lines.length * lineHeight + 40) / scene.h))
      }
    }
  }, [scene,long,single])
  function seek(el: HTMLElement, clientY: number) {
    const rect = el.getBoundingClientRect()
    setView({x, z, y: (clientY - rect.top) / rect.height * scene.h - vh / 2})
  }
  const fit = Math.min(Math.max(1,box.w)/scene.w, Math.max(1,box.h)/scene.h, 1.5)
  function zoom(next:number) {
    next = Math.min(3,Math.max(Math.min(.025,fit),next))
    setView({z:next,x:x+(vw-box.w/next)/2,y:y+(vh-box.h/next)/2})
  }
  const pan = (dx:number,dy:number) => setView({x:x+dx/z,y:y+dy/z,z})
  return <section className="cfg" aria-label={(single ? label : 'Paired')+' control flow'}>
    <div className="cfg-sides">{(single ? [data.primary] : [data.primary,data.secondary]).map((s,i)=>
      <span key={i}>{i ? 'Secondary' : label} <small>{s.blocks.length} {s.blocks.length === 1 ? 'block' : 'blocks'}</small></span>)}</div>
    <div ref={ref} className="cfg-viewport" tabIndex={0} aria-label="Drag or use arrow keys to pan"
      onKeyDown={e=>{
        const delta:Record<string,number[]> = {ArrowDown:[0,60],ArrowUp:[0,-60],ArrowLeft:[-60,0],ArrowRight:[60,0]}
        if (delta[e.key]) {
          e.preventDefault()
          e.stopPropagation()
          pan(delta[e.key][0],delta[e.key][1])
        }
      }}
      onWheel={e=>pan(e.deltaX,e.deltaY)}
      onPointerDown={e=>{
        if(e.button!==0)return
        e.currentTarget.setPointerCapture(e.pointerId)
        drag.current={x:e.clientX+x*z,y:e.clientY+y*z}
      }}
      onPointerMove={e=>{
        const d=drag.current
        if(d && e.currentTarget.hasPointerCapture(e.pointerId))
          setView({x:(d.x-e.clientX)/z,y:(d.y-e.clientY)/z,z})
      }}
      onLostPointerCapture={()=>{drag.current=null}}>
      <svg style={{fontFamily:font ? font+', monospace' : undefined}} width="100%" height="100%" viewBox={`${x} ${y} ${vw} ${vh}`}>
        <defs><marker id={marker} markerWidth="5" markerHeight="6" refX="5" refY="3" orient="auto">
          <path d="M0 0L5 3L0 6Z" fill="#8295ad"/></marker></defs>
        {scene.edges.map((edge,i)=>edge.bottom>=y && edge.top<=y+vh &&
          <path key={i} stroke="#788ba1" strokeWidth="1.4" fill="none" d={edge.d} markerEnd={`url(#${marker})`}>
            <title>{edge.from} → {edge.to}</title>
          </path>)}
        {scene.blocks.map(({a,b,top,bottom},i)=> bottom>=y && top<=y+vh &&
          <g key={i} onMouseDown={e=>{
            if(e.button!==0 || e.detail!==2) return
            const side = (e.clientX-ref.current!.getBoundingClientRect().left)/z+x > scene.w/2 && !single
            const next = Math.min(2.5, Math.max(1, box.w/(scene.width+32)))
            const center = gutter + scene.width/2 + (side ? scene.width+gap : 0)
            setView({z:next,x:center-box.w/(2*next),y:top-12})
          }} transform={`translate(0 ${top})`}>
            {a && b && <path strokeDasharray="3 4" stroke="#527687" d={`M${gutter+scene.width} 14h${gap}`}/>}
            {a && <Node x={gutter} block={a} width={scene.width} paired={!!single || !!b}/>}
            {b && <Node x={gutter+gap+scene.width} block={b} width={scene.width} paired={!!a}/>}
          </g>)}
      </svg>
      {long && <div className="cfg-overview" title="Drag to navigate" aria-hidden="true"
        onPointerDown={e=>{
          e.stopPropagation()
          e.currentTarget.setPointerCapture(e.pointerId)
          seek(e.currentTarget,e.clientY)
        }}
        onPointerMove={e=>{
          if(e.currentTarget.hasPointerCapture(e.pointerId)) seek(e.currentTarget,e.clientY)
        }}>
        <canvas ref={overview} width={68} height={320}/>
        <div style={{top:100*y/scene.h+'%', height:100*vh/scene.h+'%'}}/>
      </div>}
      {!scene.blocks.length && <span>No basic blocks in this pair</span>}
    </div>
    <div className="cfg-bar">
      {!single && <><span>Changed operand</span><span>Unpaired</span></>}
      <select aria-label="Graph font" value={font} onChange={e=>{
        setFont(e.target.value)
        localStorage.setItem('cfg-font',e.target.value)
      }}>
        <option value="">Font</option>
        {['Menlo','Consolas','Courier New','DejaVu Sans Mono'].map(f=><option key={f}>{f}</option>)}
      </select>
      {!single && <label><input type="checkbox" checked={hideNops}
        onChange={e=>{
          setHideNops(e.target.checked)
          localStorage.setItem('cfg-hide-nops',String(e.target.checked))
        }}/> Hide NOPs</label>}
      <small>Double-click a block to zoom</small>
      <button aria-label="Zoom out" onClick={()=>zoom(z/1.25)}><Minus size={15}/></button>
      <output>{z < .01 ? '<1' : Math.round(z*100)}%</output>
      <button aria-label="Zoom in" onClick={()=>zoom(z*1.25)}><Plus size={15}/></button>
      <button aria-label="Fit graph" title="Fit graph" onClick={()=>zoom(fit)}><Maximize size={15}/></button>
      <button aria-label="Reset view" title="Reset view" onClick={()=>setView({x:0,y:0,z:0})}><RotateCcw size={15}/></button>
    </div>
  </section>
}
