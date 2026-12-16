import React, { useMemo, useState } from 'react'
import { GitBranch, Loader2 } from 'lucide-react'
import { CLOUD_META, CLOUD_ORDER, CloudBadge, ConfidenceBar, EvidenceList, SectionCard, useApi } from '../shared/ui'
import InteractiveFlowchart from './InteractiveFlowchart'

const COLUMN = { org: 0, cloud: 0, workload: 1, agent: 2, identity: 3, model: 3, tool: 3, data: 3, egress: 3, control: 3, observability: 3 }
const KIND_ORDER = ['org', 'cloud', 'workload', 'agent', 'identity', 'model', 'tool', 'data', 'egress', 'control', 'observability']
const KIND_COLOR = { org: '#9B9A97', cloud: '#9B9A97', workload: '#529CCA', agent: '#9A6DD7', identity: '#F2C94C', model: '#4DAB9A', tool: '#FFA344', data: '#529CCA', egress: '#FF7369', control: '#4DAB9A', observability: '#6E6D6A' }
const EDGE_COLOR = { contains: '#4A4A48', assumes_identity: '#F2C94C', invokes_model: '#4DAB9A', calls_tool: '#FFA344', reads_data: '#529CCA', egresses_to: '#FF7369', governed_by: '#4DAB9A', observed_by: '#6E6D6A', delegates_to: '#9A6DD7' }
const NODE_W = 176
const NODE_H = 40
const PITCH = 54
const COL_X = [10, 250, 490, 740]

function layout(nodes) {
  const cols = [[], [], [], []]
  nodes.forEach((n) => cols[COLUMN[n.kind] ?? 3].push(n))
  const pos = {}
  let height = 0
  cols.forEach((list, c) => {
    list.sort((a, b) => KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) || a.label.localeCompare(b.label))
    list.forEach((n, i) => { pos[n.id] = { x: COL_X[c], y: 12 + i * PITCH } })
    height = Math.max(height, 12 + list.length * PITCH)
  })
  return { pos, height: Math.max(height + 12, 240) }
}

function Causal({ posture, onSelectWorkload }) {
  const [cloud, setCloud] = useState('all')
  const [uncertainOnly, setUncertainOnly] = useState(false)
  const [hiddenKinds, setHiddenKinds] = useState(['observability'])
  const [sel, setSel] = useState(null)
  const q = cloud === 'all' ? '' : `?cloud=${cloud}`
  const { data, error, loading } = useApi(`/api/causal-graph${q}`, [posture?.scanned_at])

  const view = useMemo(() => {
    if (!data) return null
    const keep = new Set(data.nodes.filter((n) => !hiddenKinds.includes(n.kind)).map((n) => n.id))
    const edges = data.edges.filter((e) => keep.has(e.source) && keep.has(e.target) && (!uncertainOnly || e.uncertain))
    const used = new Set(edges.flatMap((e) => [e.source, e.target]))
    const nodes = data.nodes.filter((n) => keep.has(n.id) && (!uncertainOnly || used.has(n.id)))
    return { nodes, edges, ...layout(nodes) }
  }, [data, hiddenKinds, uncertainOnly])

  if (loading && !data) return <div className="flex items-center gap-2 p-6 text-sm text-[#9B9A97]"><Loader2 className="h-4 w-4 animate-spin" />Building causal graph...</div>
  if (error) return <div className="studio-well rounded-xl p-6 text-sm text-[#FF7369]">Causal graph unavailable ({error}).</div>
  if (!view) return null

  const nodeById = Object.fromEntries(data.nodes.map((n) => [n.id, n]))
  const selEdge = sel?.type === 'edge' ? data.edges.find((e) => e.id === sel.id) : null
  const selNode = sel?.type === 'node' ? nodeById[sel.id] : null
  const kinds = KIND_ORDER.filter((k) => data.nodes.some((n) => n.kind === k) && k !== 'org')

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex gap-1">
          {['all', ...CLOUD_ORDER].map((c) => (
            <button key={c} type="button" onClick={() => { setCloud(c); setSel(null) }} className={`rounded-md border px-2 py-0.5 text-[10.5px] font-semibold ${cloud === c ? 'border-[#529CCA]/40 bg-[#1E3244] text-[#529CCA]' : 'border-white/[0.08] text-[#9B9A97]'}`}>{c === 'all' ? 'All clouds' : CLOUD_META[c].label}</button>
          ))}
        </div>
        <span className="h-4 w-px bg-white/10" />
        {kinds.map((k) => {
          const off = hiddenKinds.includes(k)
          return <button key={k} type="button" onClick={() => setHiddenKinds(off ? hiddenKinds.filter((x) => x !== k) : [...hiddenKinds, k])} className={`rounded-md border px-2 py-0.5 text-[10.5px] ${off ? 'border-white/[0.06] text-[#6E6D6A] line-through' : 'border-white/[0.12] text-[#E6E6E5]'}`} style={off ? undefined : { borderColor: `${KIND_COLOR[k]}66` }}>{k}</button>
        })}
        <label className="ml-auto flex items-center gap-1.5 text-[11px] text-[#9B9A97]"><input type="checkbox" checked={uncertainOnly} onChange={(e) => setUncertainOnly(e.target.checked)} />uncertain links only</label>
      </div>

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-[1fr_340px]">
        <div className="studio-well overflow-auto rounded-xl p-2" style={{ maxHeight: 640 }}>
          {view.nodes.length <= 1 ? <p className="p-6 text-sm text-[#9B9A97]">Nothing to show for these filters.</p> : (
            <svg width={940} height={view.height} role="img" aria-label="Cross-cloud causal graph">
              {view.edges.map((e) => {
                const a = view.pos[e.source]; const b = view.pos[e.target]
                if (!a || !b) return null
                const x1 = a.x + NODE_W; const y1 = a.y + NODE_H / 2; const x2 = b.x; const y2 = b.y + NODE_H / 2
                const mx = (x1 + x2) / 2
                const active = sel?.id === e.id
                return (
                  <g key={e.id} onClick={() => setSel({ type: 'edge', id: e.id })} className="cursor-pointer">
                    <path d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} fill="none" stroke="transparent" strokeWidth={10} />
                    <path d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} fill="none" stroke={EDGE_COLOR[e.type] || '#4A4A48'} strokeWidth={active ? 2.6 : e.risky ? 1.8 : 1.2} strokeDasharray={e.uncertain ? '5 4' : undefined} opacity={active ? 1 : 0.75} />
                  </g>
                )
              })}
              {view.nodes.map((n) => {
                const p = view.pos[n.id]
                const active = sel?.id === n.id
                return (
                  <g key={n.id} transform={`translate(${p.x},${p.y})`} onClick={() => { setSel({ type: 'node', id: n.id }); if (n.workload_id && n.kind === 'workload') onSelectWorkload?.(n.workload_id) }} className="cursor-pointer">
                    <rect width={NODE_W} height={NODE_H} rx={8} fill="#202020" stroke={active ? '#F0F0EF' : KIND_COLOR[n.kind]} strokeOpacity={active ? 1 : 0.55} strokeWidth={active ? 1.8 : 1} />
                    <rect width={4} height={NODE_H} rx={2} fill={KIND_COLOR[n.kind]} />
                    <text x={12} y={17} fontSize={11} fontWeight={600} fill="#E6E6E5">{n.label.length > 24 ? `${n.label.slice(0, 23)}…` : n.label}</text>
                    <text x={12} y={31} fontSize={9.5} fill="#9B9A97">{n.kind}{n.clouds?.length > 1 ? ' · multi-cloud' : n.cloud ? ` · ${n.cloud}` : ''}</text>
                    {n.risk_level && ['CRITICAL', 'HIGH'].includes(n.risk_level) && <circle cx={NODE_W - 10} cy={10} r={4} fill={n.risk_level === 'CRITICAL' ? '#FF7369' : '#FFA344'} />}
                  </g>
                )
              })}
            </svg>
          )}
        </div>

        <SectionCard title={selEdge ? `${selEdge.type.replace(/_/g, ' ')}` : selNode ? selNode.label : 'Evidence'} icon={GitBranch} right={selNode && selNode.clouds?.map((c) => <CloudBadge key={c} cloud={c} />)}>
          {selEdge ? (
            <div className="space-y-3 text-xs">
              <p className="text-[#E6E6E5]"><b>{nodeById[selEdge.source]?.label}</b> → <b>{nodeById[selEdge.target]?.label}</b></p>
              <div className="flex items-center gap-2"><span className="text-[#9B9A97]">Confidence</span><ConfidenceBar value={selEdge.confidence} uncertain={selEdge.uncertain} /></div>
              <p className="text-[#9B9A97]">Source: <b className="text-[#E6E6E5]">{selEdge.evidence_source}</b></p>
              <EvidenceList items={selEdge.evidence} />
              {selEdge.uncertain && <p className="rounded-lg border border-[#F2C94C]/25 bg-[#3B2E1D] p-2 text-[11px] text-[#F2C94C]">This link is a best guess (shared network attribution or no trace behind it). It is not presented as proven.</p>}
            </div>
          ) : selNode ? (
            <div className="space-y-2 text-xs text-[#E6E6E5]">
              <p className="text-[#9B9A97]">{selNode.kind}{selNode.subtitle ? ` · ${selNode.subtitle}` : ''}</p>
              {selNode.attrs?.iac_status && <p>IaC: <b>{selNode.attrs.iac_status}</b></p>}
              <p className="text-[#9B9A97]">{data.edges.filter((e) => e.source === selNode.id || e.target === selNode.id).length} link(s). Click a link for its evidence.</p>
            </div>
          ) : (
            <div className="space-y-2 text-xs text-[#9B9A97]">
              <p>{data.stats.nodes} nodes, {data.stats.edges} links, <b className={data.stats.uncertain_edges ? 'text-[#F2C94C]' : 'text-[#4DAB9A]'}>{data.stats.uncertain_edges} uncertain</b>.</p>
              {data.stats.cross_cloud_nodes.length > 0 && <p>Shared across clouds: {data.stats.cross_cloud_nodes.map((id) => nodeById[id]?.label).join(', ')}</p>}
              <p>Click any node or link. Dashed links are uncertain; every link lists how we know it.</p>
            </div>
          )}
        </SectionCard>
      </div>
    </div>
  )
}

export default function CausalGraphView({ posture, selectedWorkload, onSelectWorkload, onOpenXray, onOpenBenchmarks }) {
  const [mode, setMode] = useState('causal')
  return (
    <div className="space-y-3" data-tour="causal-graph-view">
      <div className="flex gap-1">
        {[['causal', 'Cross-cloud causal graph'], ['classic', 'Blast radius (classic)']].map(([id, label]) => (
          <button key={id} type="button" onClick={() => setMode(id)} className={`rounded-lg border px-3 py-1 text-xs font-semibold ${mode === id ? 'border-[#529CCA]/40 bg-[#1E3244] text-[#529CCA]' : 'border-white/[0.08] text-[#9B9A97]'}`}>{label}</button>
        ))}
      </div>
      {mode === 'causal' ? <Causal posture={posture} onSelectWorkload={onSelectWorkload} /> : (
        <InteractiveFlowchart
          nodes={posture.graph_nodes || []}
          edges={posture.graph_edges || []}
          workloads={posture.workloads || []}
          selectedWorkloadId={selectedWorkload?.id}
          onSelectWorkload={onSelectWorkload}
          onOpenXray={onOpenXray}
          onOpenBenchmarks={onOpenBenchmarks}
        />
      )}
    </div>
  )
}
