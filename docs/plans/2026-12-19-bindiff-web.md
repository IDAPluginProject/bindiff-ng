# BinDiff-NG browser workbench

**Goal:** Compare a pair of local BinExport files and explore actual matched instructions from the browser without IDA or Node at runtime.
**Architecture:** Loopback-only optional workbench mode on the existing Python service, preserving the existing API and independent library. Serve bundled assets from the wheel. No arbitrary filesystem access, no remote dependencies in the page, no changes to IDBs. Keep the existing IDA workbench available. Follow up with live IDA navigation, persistent multi-version workspaces, graph layout experiments and per-job matching presets.
**Tech stack:** Python, SQLite, React, TypeScript, Vite and SVG.
**Spec path:** docs/plans/2026-12-19-bindiff-web.md
**Detail:** contracts
**Full suite:** yes
**Target-min:** 11

```mermaid
flowchart LR
 Browser --> Service --> Engine --> SQLite
 Service --> Exports
 Browser --> Graph
```

## Files and boundaries

Python owns the HTTP adapter and cached data. The React client owns the comparison and selection state. Graph rendering is independent of the HTTP adapter. Build static assets into python/bindiff/web/ for setuptools.

## Contracts

Use the same origin. POST /upload raw bytes returns {id:string}. POST /api/compare JSON {primary,secondary} with the two export IDs returns {primary,secondary,similarity,confidence,elapsed_ms,cached,matches:Match[],unmatched_primary:number,unmatched_secondary:number}. Match is {id:number,address_primary:string,address_secondary:string,name_primary:string,name_secondary:string,similarity:number,confidence:number,flags:number,algorithm:string,basic_blocks:number,instructions:number}. Addresses are hexadecimal strings with 0x. Scores are fractions. Errors have {error:string} with non-2xx status. GET /api/graph?primary=ID&secondary=ID&match=NUMBER returns GraphData {primary:Side,secondary:Side,pairs:[string,string][]}. Side is {blocks:{address:string,lines:{address:string,text:string,changed:boolean}[]}[],edges:[string,string][]}. Graph component web/src/Graph.tsx default export Graph({data}: {data:GraphData}), exports type GraphData. GET /health for optional progress. The browser remembers the last successful pair of IDs and names locally and can reopen it via compare. Never accept filesystem paths as IDs.

## Task graph
```mermaid
flowchart LR
 T1[Service]
 T2[Client]
 T3[Graph]
 %% taskgraph
 T1 --> T4
 T2 --> T4
 T3 --> T4
 T4[Verification]
```

## Delivery
**Probe entry:** run=python -m bindiff.server --workbench --port 0

### T1 Local service · Complexity 4 (O-1) · Est. context 38k
**Owns:** python/bindiff/server.py, python/bindiff/web_api.py, python/pyproject.toml, python/tests/test_web_api.py
**Components:** 1
**LOC owned:** 270
**Tests:** fast
**Model:** sonnet
**Est. time:** 4 min
**Consumes:** See Contracts above
**Produces:** workbench HTTP contract
**Review Focus:** test_compare opens insider exports and returns 105 real pairs. test_graph returns paired block addresses. test_origin rejects cross-origin requests.
**Steps:** 1 check missing behavior, 2 implement, 3 verify against the contract.

### T2 Browser client · Complexity 4 (O-1) · Est. context 38k
**Owns:** web/src/main.tsx, web/src/style.css, web/index.html, web/package.json, web/package-lock.json, web/tsconfig.json, web/vite.config.ts
**Components:** 1
**LOC owned:** 330
**Tests:** fast
**Model:** sonnet
**Est. time:** 4 min
**Consumes:** See Contracts above
**Produces:** browser entry and wheel assets
**Review Focus:** test_browser renders upload, search, selection, errors and cached reopen.
**Steps:** 1 check missing behavior, 2 implement, 3 verify against the contract.

### T3 Paired graph · Complexity 4 (O-1) · Est. context 38k
**Owns:** web/src/Graph.tsx, web/src/graph.css
**Components:** 1
**LOC owned:** 270
**Tests:** fast
**Model:** sonnet
**Est. time:** 4 min
**Consumes:** See Contracts above
**Produces:** Graph component
**Review Focus:** test_graph renders paired and isolated nodes, edges, zoom and matched rows.
**Steps:** 1 check missing behavior, 2 implement, 3 verify against the contract.

### T4 Verification · Complexity 4 (O-1) · Est. context 38k
**Owns:** README.md
**Components:** 1
**LOC owned:** 50
**Tests:** fast
**Model:** sonnet
**Est. time:** 4 min
**Consumes:** See Contracts above
**Produces:** documented startup and smoke test
**Review Focus:** test_browser verifies real uploads, filtered selection and paired rendering.
**Steps:** 1 check missing behavior, 2 implement, 3 verify against the contract.

## Review Focus
Verify file boundaries, read-only browsing, rendered address precision, stale responses, wheel contents and the existing service tests.

## Self-review
Build from the working checkout so the existing uncommitted operand and graph improvements remain available.
