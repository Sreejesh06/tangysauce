import React, { useMemo, useState } from 'react'
import { GitBranch, Loader2 } from 'lucide-react'
import { CLOUD_META, CLOUD_ORDER, CloudBadge, ConfidenceBar, EvidenceList, SectionCard, useApi } from '../shared/ui'
import { formatEnumLabel } from '../../utils/postureAdapter'
import InteractiveFlowchart from './InteractiveFlowchart'

/* Distinct horizontal column per causal layer — only populated columns are rendered. */
const COLUMN_SLOTS = [
  { key: 'scope', label: 'Org / Cloud', kinds: ['org', 'cloud'] },
  { key: 'workload', label: 'Workloads', kinds: ['workload'] },
  { key: 'agent', label: 'Agents', kinds: ['agent'] },
  { key: 'identity', label: 'Identities', kinds: ['identity'] },
  { key: 'model', label: 'Models', kinds: ['model'] },
  { key: 'tool', label: 'Tools', kinds: ['tool'] },
  { key: 'data', label: 'Data', kinds: ['data'] },
  { key: 'egress', label: 'Egress', kinds: ['egress'] },
  { key: 'control', label: 'Controls', kinds: ['control'] },
  { key: 'observability', label: 'Observability', kinds: ['observability'] },
]

const KIND_TO_SLOT = Object.fromEntries(
  COLUMN_SLOTS.flatMap((slot) => slot.kinds.map((k) => [k, slot.key]))
)

const KIND_ORDER = [
  'org',
  'cloud',
  'workload',
  'agent',
  'identity',
  'model',
  'tool',
  'data',
  'egress',
  'control',
  'observability',
]

const KIND_COLOR = {
  org: '#9B9A97',
  cloud: '#9B9A97',
  workload: '#529CCA',
  agent: '#9A6DD7',
  identity: '#F2C94C',
  model: '#4DAB9A',
  tool: '#FFA344',
  data: '#529CCA',
  egress: '#FF7369',
  control: '#4DAB9A',
  observability: '#6E6D6A',
}

const EDGE_COLOR = {
  contains: '#4A4A48',
  assumes_identity: '#F2C94C',
  invokes_model: '#4DAB9A',
  calls_tool: '#FFA344',
  reads_data: '#529CCA',
  egresses_to: '#FF7369',
  governed_by: '#4DAB9A',
  observed_by: '#6E6D6A',
  delegates_to: '#9A6DD7',
}

const ZOOM_OPTIONS = [
  { id: 'fit', label: 'Fit' },
  { id: 0.75, label: '75%' },
  { id: 1, label: '100%' },
  { id: 1.25, label: '125%' },
]

const NODE_W = 196
const NODE_H = 44
const PITCH = 58
const COL_GAP = 64
const COL_STRIDE = NODE_W + COL_GAP
const PAD_X = 16
const HEADER_H = 38

function truncateLabel(text, maxChars) {
  const str = String(text || '')
  if (str.length <= maxChars) return str
  return `${str.slice(0, Math.max(1, maxChars - 1))}…`
}

function layout(nodes) {
  const bySlot = new Map(COLUMN_SLOTS.map((s) => [s.key, []]))
  for (const n of nodes) {
    const slotKey = KIND_TO_SLOT[n?.kind] || 'observability'
    if (!bySlot.has(slotKey)) bySlot.set(slotKey, [])
    bySlot.get(slotKey).push(n)
  }

  const activeColumns = []
  for (const slot of COLUMN_SLOTS) {
    const list = bySlot.get(slot.key) || []
    if (list.length === 0) continue
    list.sort(
      (a, b) =>
        KIND_ORDER.indexOf(a?.kind) - KIND_ORDER.indexOf(b?.kind) ||
        String(a?.label || '').localeCompare(String(b?.label || ''))
    )
    activeColumns.push({ ...slot, nodes: list })
  }

  const pos = {}
  let maxRows = 0
  activeColumns.forEach((col, colIdx) => {
    const x = PAD_X + colIdx * COL_STRIDE
    col.x = x
    col.nodes.forEach((n, rowIdx) => {
      pos[n.id] = { x, y: HEADER_H + rowIdx * PITCH }
    })
    maxRows = Math.max(maxRows, col.nodes.length)
  })

  const width = Math.max(
    720,
    activeColumns.length > 0
      ? PAD_X * 2 + activeColumns.length * NODE_W + Math.max(0, activeColumns.length - 1) * COL_GAP
      : 720
  )
  const height = Math.max(260, HEADER_H + maxRows * PITCH + 16)
  return { pos, columns: activeColumns, width, height }
}

function buildEdgePath(a, b) {
  // Same-column vertical/arc route (e.g. org -> cloud inside col 0)
  if (Math.abs(a.x - b.x) < 4) {
    const goingDown = b.y >= a.y
    const dist = Math.abs(b.y - a.y)
    if (goingDown && dist <= PITCH + 6) {
      const x = a.x + NODE_W / 2
      const y1 = a.y + NODE_H
      const y2 = b.y
      const my = (y1 + y2) / 2
      return `M${x},${y1} C${x},${my} ${x},${my} ${x},${y2}`
    }
    const x1 = a.x + NODE_W
    const y1 = a.y + NODE_H / 2
    const x2 = b.x + NODE_W
    const y2 = b.y + NODE_H / 2
    const cx = x1 + 26
    return `M${x1},${y1} C${cx},${y1} ${cx},${y2} ${x2},${y2}`
  }

  // Forward or backward horizontal Bezier between columns
  const forward = b.x > a.x
  const x1 = forward ? a.x + NODE_W : a.x
  const y1 = a.y + NODE_H / 2
  const x2 = forward ? b.x : b.x + NODE_W
  const y2 = b.y + NODE_H / 2
  const dx = Math.max(28, Math.abs(x2 - x1) * 0.45)
  const cx1 = forward ? x1 + dx : x1 - dx
  const cx2 = forward ? x2 - dx : x2 + dx
  return `M${x1},${y1} C${cx1},${y1} ${cx2},${y2} ${x2},${y2}`
}

function Causal({ posture, onSelectWorkload }) {
  const [cloud, setCloud] = useState('all')
  const [uncertainOnly, setUncertainOnly] = useState(false)
  const [hiddenKinds, setHiddenKinds] = useState(['observability'])
  const [zoomMode, setZoomMode] = useState('fit')
  const [sel, setSel] = useState(null)

  const q = cloud === 'all' ? '' : `?cloud=${encodeURIComponent(cloud)}`
  const { data, error, loading } = useApi(`/api/causal-graph${q}`, [posture?.scanned_at])

  const rawNodes = useMemo(() => (Array.isArray(data?.nodes) ? data.nodes : []), [data])
  const rawEdges = useMemo(() => (Array.isArray(data?.edges) ? data.edges : []), [data])

  const view = useMemo(() => {
    if (!data) return null
    const keep = new Set(
      rawNodes.filter((n) => n && !hiddenKinds.includes(n.kind)).map((n) => n.id)
    )
    const edges = rawEdges.filter(
      (e) => e && keep.has(e.source) && keep.has(e.target) && (!uncertainOnly || e.uncertain)
    )
    const used = new Set(edges.flatMap((e) => [e.source, e.target]))
    const nodes = rawNodes.filter((n) => n && keep.has(n.id) && (!uncertainOnly || used.has(n.id)))
    return { nodes, edges, ...layout(nodes) }
  }, [data, rawNodes, rawEdges, hiddenKinds, uncertainOnly])

  const nodeById = useMemo(
    () => Object.fromEntries(rawNodes.map((n) => [n.id, n])),
    [rawNodes]
  )

  if (loading && !data) {
    return (
      <div className="flex items-center gap-2 p-6 text-sm text-[#9B9A97]">
        <Loader2 className="h-4 w-4 animate-spin" />
        Building causal graph...
      </div>
    )
  }
  if (error) {
    return (
      <div className="studio-well rounded-xl p-6 text-sm text-[#FF7369]">
        Causal graph unavailable ({error}).
      </div>
    )
  }
  if (!view) return null

  const selEdge = sel?.type === 'edge' ? rawEdges.find((e) => e.id === sel.id) || null : null
  const selNode = sel?.type === 'node' ? nodeById[sel.id] || null : null
  const kinds = KIND_ORDER.filter((k) => k !== 'org' && rawNodes.some((n) => n.kind === k))
  const stats = data?.stats || {}
  const crossCloudNodes = Array.isArray(stats.cross_cloud_nodes) ? stats.cross_cloud_nodes : []

  const isFit = zoomMode === 'fit'
  const scale = isFit ? 1 : Number(zoomMode) || 1
  const svgWidthAttr = isFit ? undefined : Math.round(view.width * scale)
  const svgHeightAttr = isFit ? undefined : Math.round(view.height * scale)

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex gap-1">
          {['all', ...CLOUD_ORDER].map((c) => (
            <button
              key={c}
              type="button"
              onClick={() => {
                setCloud(c)
                setSel(null)
              }}
              className={`rounded-md border px-2 py-0.5 text-[10.5px] font-semibold transition ${
                cloud === c
                  ? 'border-[#529CCA]/40 bg-[#1E3244] text-[#529CCA]'
                  : 'border-white/[0.08] text-[#9B9A97] hover:text-[#E6E6E5]'
              }`}
            >
              {c === 'all' ? 'All clouds' : CLOUD_META[c]?.label || c.toUpperCase()}
            </button>
          ))}
        </div>

        <span className="h-4 w-px bg-white/10" />

        <div className="flex flex-wrap items-center gap-1">
          {kinds.map((k) => {
            const off = hiddenKinds.includes(k)
            const count = rawNodes.filter((n) => n.kind === k).length
            return (
              <button
                key={k}
                type="button"
                onClick={() =>
                  setHiddenKinds(off ? hiddenKinds.filter((x) => x !== k) : [...hiddenKinds, k])
                }
                className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10.5px] transition ${
                  off
                    ? 'border-white/[0.06] bg-[#1B1B1B] text-[#9B9A97] opacity-45 hover:opacity-75'
                    : 'border-white/[0.12] bg-[#222222] text-[#E6E6E5]'
                }`}
                style={off ? undefined : { borderColor: `${KIND_COLOR[k]}66` }}
              >
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{ background: KIND_COLOR[k] || '#9B9A97' }}
                />
                <span>{k}</span>
                <span className="font-mono text-[9.5px] text-[#6E6D6A] tabular-nums">{count}</span>
              </button>
            )
          })}
        </div>

        <div className="ml-auto flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-0.5 rounded-lg border border-white/[0.08] bg-[#191919] p-0.5">
            {ZOOM_OPTIONS.map((z) => {
              const active = zoomMode === z.id
              return (
                <button
                  key={String(z.id)}
                  type="button"
                  onClick={() => setZoomMode(z.id)}
                  className={`rounded-md px-2 py-0.5 text-[10.5px] font-semibold transition ${
                    active
                      ? 'bg-[#343433] text-[#F0F0EF]'
                      : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                  }`}
                >
                  {z.label}
                </button>
              )
            })}
          </div>

          <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-[#9B9A97]">
            <input
              type="checkbox"
              checked={uncertainOnly}
              onChange={(e) => setUncertainOnly(e.target.checked)}
            />
            uncertain links only
          </label>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-[1fr_340px]">
        <div className="studio-well overflow-auto rounded-xl p-3" style={{ maxHeight: 680 }}>
          {view.nodes.length <= 1 ? (
            <p className="p-6 text-sm text-[#9B9A97]">Nothing to show for these filters.</p>
          ) : (
            <svg
              viewBox={`0 0 ${view.width} ${view.height}`}
              width={svgWidthAttr}
              height={svgHeightAttr}
              preserveAspectRatio="xMidYMin meet"
              className={isFit ? 'block h-auto w-full' : 'block'}
              role="img"
              aria-label="Cross-cloud causal graph"
            >
              {/* Active column headers */}
              {view.columns.map((col) => (
                <g key={col.key} transform={`translate(${col.x}, 6)`}>
                  <rect
                    width={NODE_W}
                    height={22}
                    rx={6}
                    fill="#242424"
                    stroke="rgba(255,255,255,0.07)"
                    strokeWidth={1}
                  />
                  <text
                    x={10}
                    y={14.5}
                    fontSize={9.5}
                    fontWeight={600}
                    letterSpacing="0.04em"
                    fill="#9B9A97"
                  >
                    {col.label.toUpperCase()} ({col.nodes.length})
                  </text>
                </g>
              ))}

              {/* Causal edges */}
              {view.edges.map((e) => {
                const a = view.pos[e.source]
                const b = view.pos[e.target]
                if (!a || !b) return null
                const pathD = buildEdgePath(a, b)
                const active = sel?.id === e.id
                const isConnectedToSelected =
                  sel?.type === 'node' && (e.source === sel.id || e.target === sel.id)
                const dimmed = sel && !active && !isConnectedToSelected
                return (
                  <g
                    key={e.id}
                    onClick={() => setSel({ type: 'edge', id: e.id })}
                    className="cursor-pointer"
                  >
                    <path d={pathD} fill="none" stroke="transparent" strokeWidth={12} />
                    <path
                      d={pathD}
                      fill="none"
                      stroke={EDGE_COLOR[e.type] || '#4A4A48'}
                      strokeWidth={active || isConnectedToSelected ? 2.4 : e.risky ? 1.8 : 1.25}
                      strokeDasharray={e.uncertain ? '5 4' : undefined}
                      opacity={active || isConnectedToSelected ? 1 : dimmed ? 0.22 : 0.72}
                    />
                  </g>
                )
              })}

              {/* Causal nodes with strict text clipping & risk-dot clearance */}
              {view.nodes.map((n, idx) => {
                const p = view.pos[n.id]
                if (!p) return null
                const active = sel?.id === n.id
                const hasRiskDot = Boolean(n.risk_level && ['CRITICAL', 'HIGH'].includes(n.risk_level))
                const labelText = String(n.label || n.id || 'Node')
                const shortLabel = truncateLabel(labelText, hasRiskDot ? 20 : 24)
                const clipId = `cg-clip-${idx}-${String(n.id).replace(/[^a-zA-Z0-9_-]/g, '_')}`
                const textClipW = NODE_W - (hasRiskDot ? 34 : 18)
                const metaText = `${n.kind || 'node'}${
                  Array.isArray(n.clouds) && n.clouds.length > 1
                    ? ' · multi-cloud'
                    : n.cloud
                      ? ` · ${n.cloud}`
                      : ''
                }`

                return (
                  <g
                    key={n.id}
                    transform={`translate(${p.x},${p.y})`}
                    onClick={() => {
                      setSel({ type: 'node', id: n.id })
                      if (n.workload_id && n.kind === 'workload') onSelectWorkload?.(n.workload_id)
                    }}
                    className="cursor-pointer"
                  >
                    <title>{labelText}</title>
                    <defs>
                      <clipPath id={clipId}>
                        <rect x={10} y={2} width={textClipW} height={NODE_H - 4} />
                      </clipPath>
                    </defs>
                    <rect
                      width={NODE_W}
                      height={NODE_H}
                      rx={8}
                      fill="#202020"
                      stroke={active ? '#F0F0EF' : KIND_COLOR[n.kind] || '#6E6D6A'}
                      strokeOpacity={active ? 1 : 0.55}
                      strokeWidth={active ? 1.8 : 1}
                    />
                    <rect
                      width={4}
                      height={NODE_H}
                      rx={2}
                      fill={KIND_COLOR[n.kind] || '#6E6D6A'}
                    />
                    <g clipPath={`url(#${clipId})`}>
                      <text x={12} y={18} fontSize={11} fontWeight={600} fill="#E6E6E5">
                        {shortLabel}
                      </text>
                      <text x={12} y={33} fontSize={9.5} fill="#9B9A97">
                        {truncateLabel(metaText, hasRiskDot ? 24 : 28)}
                      </text>
                    </g>
                    {hasRiskDot && (
                      <circle
                        cx={NODE_W - 12}
                        cy={14}
                        r={4.2}
                        fill={n.risk_level === 'CRITICAL' ? '#FF7369' : '#FFA344'}
                      />
                    )}
                  </g>
                )
              })}
            </svg>
          )}
        </div>

        <SectionCard
          title={
            selEdge
              ? formatEnumLabel(selEdge.type)
              : selNode
                ? selNode.label || 'Node'
                : 'Evidence'
          }
          icon={GitBranch}
          right={
            selNode && Array.isArray(selNode.clouds) && selNode.clouds.length > 0 ? (
              <div className="flex flex-wrap gap-1">
                {selNode.clouds.map((c) => (
                  <CloudBadge key={c} cloud={c} />
                ))}
              </div>
            ) : null
          }
        >
          {selEdge ? (
            <div className="space-y-3 text-xs">
              <p className="text-[#E6E6E5]">
                <b>{nodeById[selEdge.source]?.label || selEdge.source}</b> →{' '}
                <b>{nodeById[selEdge.target]?.label || selEdge.target}</b>
              </p>
              <div className="flex items-center gap-2">
                <span className="text-[#9B9A97]">Confidence</span>
                <ConfidenceBar value={selEdge.confidence} uncertain={selEdge.uncertain} />
              </div>
              <p className="text-[#9B9A97]">
                Source:{' '}
                <b className="text-[#E6E6E5]">
                  {formatEnumLabel(selEdge.evidence_source || 'inferred')}
                </b>
              </p>
              <EvidenceList items={selEdge.evidence} />
              {selEdge.uncertain && (
                <p className="rounded-lg border border-[#F2C94C]/25 bg-[#3B2E1D] p-2 text-[11px] text-[#F2C94C]">
                  This link is a best guess (shared network attribution or no trace behind it). It is not presented as proven.
                </p>
              )}
            </div>
          ) : selNode ? (
            <div className="space-y-2 text-xs text-[#E6E6E5]">
              <p className="text-[#9B9A97]">
                {formatEnumLabel(selNode.kind)}
                {selNode.subtitle ? ` · ${selNode.subtitle}` : ''}
              </p>
              {selNode.attrs?.iac_status && (
                <p>
                  IaC: <b>{formatEnumLabel(selNode.attrs.iac_status)}</b>
                </p>
              )}
              <p className="text-[#9B9A97]">
                {rawEdges.filter((e) => e.source === selNode.id || e.target === selNode.id).length}{' '}
                link(s). Click a link for its evidence.
              </p>
            </div>
          ) : (
            <div className="space-y-2 text-xs text-[#9B9A97]">
              <p>
                {Number(stats.nodes ?? rawNodes.length)} nodes,{' '}
                {Number(stats.edges ?? rawEdges.length)} links,{' '}
                <b className={stats.uncertain_edges ? 'text-[#F2C94C]' : 'text-[#4DAB9A]'}>
                  {Number(stats.uncertain_edges ?? 0)} uncertain
                </b>
                .
              </p>
              {crossCloudNodes.length > 0 && (
                <p>
                  Shared across clouds:{' '}
                  {crossCloudNodes
                    .map((id) => nodeById[id]?.label || id)
                    .filter(Boolean)
                    .join(', ')}
                </p>
              )}
              <p>
                Click any node or link. Dashed links are uncertain; every link lists how we know it.
              </p>
            </div>
          )}
        </SectionCard>
      </div>
    </div>
  )
}

export default function CausalGraphView({
  posture,
  selectedWorkload,
  onSelectWorkload,
  onOpenXray,
  onOpenBenchmarks,
}) {
  const [mode, setMode] = useState('causal')
  const graphNodes = Array.isArray(posture?.graph_nodes) ? posture.graph_nodes : []
  const graphEdges = Array.isArray(posture?.graph_edges) ? posture.graph_edges : []
  const workloads = Array.isArray(posture?.workloads) ? posture.workloads : []

  return (
    <div className="space-y-3" data-tour="causal-graph-view">
      <div className="flex gap-1">
        {[
          ['causal', 'Cross-cloud causal graph'],
          ['classic', 'Blast radius (classic)'],
        ].map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setMode(id)}
            className={`rounded-lg border px-3 py-1 text-xs font-semibold transition ${
              mode === id
                ? 'border-[#529CCA]/40 bg-[#1E3244] text-[#529CCA]'
                : 'border-white/[0.08] text-[#9B9A97] hover:text-[#E6E6E5]'
            }`}
          >
            {label}
          </button>
        ))}
      </div>
      {mode === 'causal' ? (
        <Causal posture={posture} onSelectWorkload={onSelectWorkload} />
      ) : (
        <InteractiveFlowchart
          nodes={graphNodes}
          edges={graphEdges}
          workloads={workloads}
          selectedWorkloadId={selectedWorkload?.id}
          onSelectWorkload={onSelectWorkload}
          onOpenXray={onOpenXray}
          onOpenBenchmarks={onOpenBenchmarks}
        />
      )}
    </div>
  )
}
