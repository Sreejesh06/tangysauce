import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Bot,
  Cloud,
  Cpu,
  Globe,
  Minus,
  Plus,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react'
import FlowNodeInspector from './FlowNodeInspector'

const NODE_W = 210
const NODE_H = 78
const COL_X = [14, 244, 474, 704]
const TOP_OFFSET = 64
const ROW_PITCH = 92
const BOTTOM_CLEARANCE = 90

const COLUMNS = [
  { index: 0, title: '01 · Azure scope' },
  { index: 1, title: '02 · Compute & model services' },
  { index: 2, title: '03 · Autonomous agents' },
  { index: 3, title: '04 · Tools, external egress & RBAC' },
]

const CATEGORY_TO_COLUMN = {
  subscription: 0,
  native_ai: 1,
  compute: 1,
  agent: 2,
  tool: 3,
  external_ai: 3,
  storage: 3,
}

const NODE_TONES = {
  SAFE: {
    label: 'Safe',
    washClass: 'wash-mint',
    headerStyle: undefined,
    border: 'border-white/[0.09]',
    selectedRing: 'ring-2 ring-[#4DAB9A]/40 border-[#4DAB9A]/60',
    badgeBg: 'bg-[#1F352E] text-[#4DAB9A] border border-[#4DAB9A]/25',
    dot: 'bg-[#4DAB9A]',
    portBorder: 'border-[#4DAB9A]',
  },
  GUARDED: {
    label: 'Guarded',
    washClass: 'wash-sky',
    headerStyle: undefined,
    border: 'border-white/[0.09]',
    selectedRing: 'ring-2 ring-[#529CCA]/40 border-[#529CCA]/60',
    badgeBg: 'bg-[#1E3244] text-[#529CCA] border border-[#529CCA]/25',
    dot: 'bg-[#529CCA]',
    portBorder: 'border-[#529CCA]',
  },
  HIGH: {
    label: 'High',
    washClass: '',
    headerStyle: {
      background: 'linear-gradient(135deg, #33231A 0%, #231E1B 100%)',
      borderBottomColor: 'rgba(255, 163, 68, 0.22)',
    },
    border: 'border-white/[0.09]',
    selectedRing: 'ring-2 ring-[#FFA344]/40 border-[#FFA344]/60',
    badgeBg: 'bg-[#3F2A1D] text-[#FFA344] border border-[#FFA344]/25',
    dot: 'bg-[#FFA344]',
    portBorder: 'border-[#FFA344]',
  },
  CRITICAL: {
    label: 'Critical',
    washClass: 'wash-rose',
    headerStyle: undefined,
    border: 'border-white/[0.09]',
    selectedRing: 'ring-2 ring-[#FF7369]/40 border-[#FF7369]/60',
    badgeBg: 'bg-[#3D2222] text-[#FF7369] border border-[#FF7369]/25',
    dot: 'bg-[#FF7369]',
    portBorder: 'border-[#FF7369]',
  },
}

const CATEGORY_ICONS = {
  subscription: Cloud,
  native_ai: Sparkles,
  compute: Cpu,
  agent: Bot,
  tool: Wrench,
  external_ai: Globe,
  storage: ShieldAlert,
}

const SUBTITLE_OVERRIDES = {
  'MULTI AGENT SYSTEM': 'Multi-agent system',
  'STEALTH SHADOW LLM': 'Stealth shadow LLM',
  'SINGLE AGENT': 'Single agent',
  'NON AGENT LLM APP': 'Non-agent LLM app',
  'NATIVE MODEL SERVICE': 'Native model service',
  'Shadow AI Egress': 'Shadow AI egress',
  'Over-Privileged MI': 'Over-privileged MI',
}

function formatSubtitle(raw) {
  if (!raw) return ''
  return SUBTITLE_OVERRIDES[raw] || raw
}

const FILTER_OPTIONS = [
  { id: 'all', label: 'All paths' },
  { id: 'risky', label: 'Shadow & risky paths' },
  { id: 'agents', label: 'Agent tool chains' },
]

function computeCanonicalLayout(nodes) {
  const buckets = [[], [], [], []]
  nodes.forEach((node) => {
    const col = CATEGORY_TO_COLUMN[node.category] ?? 1
    buckets[col].push(node)
  })

  const bandHeight = Math.max(
    NODE_H,
    ...buckets.map((list, colIdx) => {
      if (list.length === 0) return 0
      const colPitch = colIdx === 2 ? 112 : ROW_PITCH
      return list.length * colPitch - (colPitch - NODE_H)
    })
  )
  const canvasHeight = Math.max(580, TOP_OFFSET + bandHeight + BOTTOM_CLEARANCE)
  const canvasWidth = COL_X[3] + NODE_W + 16

  const positions = {}
  buckets.forEach((list, colIdx) => {
    if (list.length === 0) return
    const colPitch = colIdx === 2 ? 112 : ROW_PITCH
    const colHeight = list.length * colPitch - (colPitch - NODE_H)
    const startY = TOP_OFFSET + Math.max(0, (bandHeight - colHeight) / 2)
    list.forEach((node, rowIdx) => {
      positions[node.id] = {
        x: COL_X[colIdx],
        y: Math.round(startY + rowIdx * colPitch),
      }
    })
  })

  return { positions, canvasWidth, canvasHeight }
}

function dedupeGraphEdges(edges) {
  const seen = new Map()
  edges.forEach((edge) => {
    const key = `${edge.source}::${edge.target}::${edge.label || ''}`
    if (!seen.has(key)) {
      seen.set(key, { ...edge, key, count: 1 })
    } else {
      const existing = seen.get(key)
      existing.count += 1
      if (edge.risky) existing.risky = true
    }
  })
  return Array.from(seen.values())
}

function computeEdgeGeometry(p1, p2) {
  // Same-column vertical or upward arc routing
  if (Math.abs(p1.x - p2.x) < 36) {
    if (p2.y > p1.y) {
      const x1 = p1.x + NODE_W / 2
      const y1 = p1.y + NODE_H
      const x2 = p2.x + NODE_W / 2
      const y2 = p2.y
      const cy = (y1 + y2) / 2
      return {
        pathD: `M ${x1} ${y1} C ${x1} ${cy}, ${x2} ${cy}, ${x2} ${y2}`,
        mx: (x1 + x2) / 2,
        my: cy,
      }
    }
    const x1 = p1.x + NODE_W
    const y1 = p1.y + NODE_H / 2
    const x2 = p2.x + NODE_W
    const y2 = p2.y + NODE_H / 2
    const cx = Math.max(x1, x2) + 42
    return {
      pathD: `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`,
      mx: 0.125 * x1 + 0.375 * cx + 0.375 * cx + 0.125 * x2,
      my: 0.125 * y1 + 0.375 * y1 + 0.375 * y2 + 0.125 * y2,
    }
  }

  // Horizontal left-to-right / wrap-around cubic Bezier
  const x1 = p1.x + NODE_W
  const y1 = p1.y + NODE_H / 2
  const x2 = p2.x
  const y2 = p2.y + NODE_H / 2
  const dx =
    x2 >= x1
      ? Math.max(14, (x2 - x1) * 0.5)
      : Math.max(48, Math.abs(x2 - x1) * 0.48)
  const cx1 = x1 + dx
  const cx2 = x2 - dx
  return {
    pathD: `M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`,
    mx: 0.125 * x1 + 0.375 * cx1 + 0.375 * cx2 + 0.125 * x2,
    my: 0.125 * y1 + 0.375 * y1 + 0.375 * y2 + 0.125 * y2,
  }
}

function getConnectedChain(focusNodeId, visibleEdges) {
  if (!focusNodeId) return null
  const visited = new Set([focusNodeId])

  // Upstream BFS (target -> source)
  const upQueue = [focusNodeId]
  while (upQueue.length > 0) {
    const cur = upQueue.shift()
    visibleEdges.forEach((edge) => {
      if (edge.target === cur && !visited.has(edge.source)) {
        visited.add(edge.source)
        upQueue.push(edge.source)
      }
    })
  }

  // Downstream BFS (source -> target)
  const downQueue = [focusNodeId]
  const downVisited = new Set([focusNodeId])
  while (downQueue.length > 0) {
    const cur = downQueue.shift()
    visibleEdges.forEach((edge) => {
      if (edge.source === cur && !downVisited.has(edge.target)) {
        downVisited.add(edge.target)
        visited.add(edge.target)
        downQueue.push(edge.target)
      }
    })
  }

  return visited
}

export default function InteractiveFlowchart({
  nodes = [],
  edges = [],
  workloads = [],
  selectedWorkloadId,
  onSelectWorkload,
  onOpenXray,
  onOpenBenchmarks,
}) {
  const [filterMode, setFilterMode] = useState('all')
  const [zoom, setZoom] = useState(1)
  const [hoveredNodeId, setHoveredNodeId] = useState(null)
  const [hoveredEdgeKey, setHoveredEdgeKey] = useState(null)
  const [selectedNodeId, setSelectedNodeId] = useState(() => {
    if (selectedWorkloadId) {
      const matched = nodes.find(
        (n) => n.id === selectedWorkloadId || n.workload_id === selectedWorkloadId
      )
      if (matched) return matched.id
    }
    return (
      nodes.find((n) => n.risk_level === 'CRITICAL')?.id ||
      nodes.find((n) => n.workload_id)?.id ||
      nodes[0]?.id ||
      null
    )
  })
  const [activeChainNodeId, setActiveChainNodeId] = useState(null)
  const [draggingNodeId, setDraggingNodeId] = useState(null)
  const [isResettingLayout, setIsResettingLayout] = useState(false)

  const dragRef = useRef(null)
  const resetTimerRef = useRef(null)

  const canonical = useMemo(() => computeCanonicalLayout(nodes), [nodes])
  const [positions, setPositions] = useState(() => canonical.positions)

  // Keep user-dragged coordinates for existing nodes when posture refreshes, add new nodes canonically
  useEffect(() => {
    setPositions((prev) => {
      const next = {}
      nodes.forEach((node) => {
        next[node.id] = prev[node.id] || canonical.positions[node.id] || { x: 32, y: 80 }
      })
      return next
    })
  }, [nodes, canonical.positions])

  // Sync external selectedWorkloadId changes (e.g. jump from Triage overview)
  useEffect(() => {
    if (!selectedWorkloadId) return
    const matched = nodes.find(
      (n) => n.id === selectedWorkloadId || n.workload_id === selectedWorkloadId
    )
    if (matched) {
      setSelectedNodeId((cur) => {
        const curNode = nodes.find((n) => n.id === cur)
        if (curNode?.workload_id === selectedWorkloadId) return cur
        return matched.id
      })
    }
  }, [selectedWorkloadId, nodes])

  useEffect(() => {
    return () => {
      if (resetTimerRef.current) clearTimeout(resetTimerRef.current)
    }
  }, [])

  const dedupedEdges = useMemo(() => dedupeGraphEdges(edges), [edges])

  // Filter visible nodes & edges
  const { visibleNodes, visibleEdges } = useMemo(() => {
    if (filterMode === 'all') {
      return { visibleNodes: nodes, visibleEdges: dedupedEdges }
    }

    if (filterMode === 'risky') {
      const riskyEdges = dedupedEdges.filter((e) => e.risky)
      const directRiskNodes = new Set()
      riskyEdges.forEach((e) => {
        directRiskNodes.add(e.source)
        directRiskNodes.add(e.target)
      })
      nodes.forEach((n) => {
        if (n.risk_level === 'CRITICAL' || n.risk_level === 'HIGH') {
          directRiskNodes.add(n.id)
        }
      })
      // Also include upstream root edges to keep causal path intact
      const includedEdges = dedupedEdges.filter(
        (e) => e.risky || (directRiskNodes.has(e.source) && directRiskNodes.has(e.target))
      )
      includedEdges.forEach((e) => {
        directRiskNodes.add(e.source)
        directRiskNodes.add(e.target)
      })
      return {
        visibleNodes: nodes.filter((n) => directRiskNodes.has(n.id)),
        visibleEdges: includedEdges,
      }
    }

    // 'agents': agent + tool nodes, their parent compute workloads, and connected scope edges
    const agentAndToolIds = new Set(
      nodes.filter((n) => n.category === 'agent' || n.category === 'tool').map((n) => n.id)
    )
    const connectedIds = new Set(agentAndToolIds)
    // Walk upstream 2 hops (agent -> compute -> subscription) & downstream 1 hop
    for (let pass = 0; pass < 2; pass += 1) {
      dedupedEdges.forEach((e) => {
        if (connectedIds.has(e.target)) connectedIds.add(e.source)
        if (agentAndToolIds.has(e.source)) connectedIds.add(e.target)
      })
    }
    const filteredNodes = nodes.filter((n) => connectedIds.has(n.id))
    const filteredEdges = dedupedEdges.filter(
      (e) => connectedIds.has(e.source) && connectedIds.has(e.target)
    )
    return { visibleNodes: filteredNodes, visibleEdges: filteredEdges }
  }, [dedupedEdges, filterMode, nodes])

  const visibleNodeIdSet = useMemo(
    () => new Set(visibleNodes.map((n) => n.id)),
    [visibleNodes]
  )

  const focusNodeId = useMemo(() => {
    if (hoveredNodeId && visibleNodeIdSet.has(hoveredNodeId)) return hoveredNodeId
    if (activeChainNodeId && visibleNodeIdSet.has(activeChainNodeId)) return activeChainNodeId
    return null
  }, [activeChainNodeId, hoveredNodeId, visibleNodeIdSet])

  const highlightedChain = useMemo(
    () => getConnectedChain(focusNodeId, visibleEdges),
    [focusNodeId, visibleEdges]
  )

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) || visibleNodes[0] || nodes[0] || null,
    [nodes, selectedNodeId, visibleNodes]
  )

  const selectedWorkload = useMemo(() => {
    if (!selectedNode?.workload_id) return null
    return workloads.find((w) => w.id === selectedNode.workload_id) || null
  }, [selectedNode, workloads])

  const drilldownWorkloadId = useMemo(() => {
    if (!selectedNode) return null
    if (selectedNode.workload_id) return selectedNode.workload_id
    const nodeById = new Map(nodes.map((n) => [n.id, n]))
    const incoming = edges.filter((e) => e.target === selectedNode.id)
    for (const edge of incoming) {
      const src = nodeById.get(edge.source)
      if (src?.workload_id) return src.workload_id
    }
    return null
  }, [edges, nodes, selectedNode])

  const handleSelectNodeFromInspector = useCallback(
    (targetNode) => {
      if (!targetNode) return
      setSelectedNodeId(targetNode.id)
      setActiveChainNodeId(targetNode.id)
      if (targetNode.workload_id) {
        onSelectWorkload?.(targetNode.workload_id)
      }
    },
    [onSelectWorkload]
  )

  const handleNodePointerDown = useCallback(
    (e, node) => {
      if (e.button !== 0) return
      e.stopPropagation()
      const currentPos = positions[node.id] || canonical.positions[node.id] || { x: 32, y: 80 }
      try {
        e.currentTarget.setPointerCapture(e.pointerId)
      } catch {
        // Ignore if pointer capture is unsupported in synthetic test events
      }
      dragRef.current = {
        nodeId: node.id,
        pointerId: e.pointerId,
        startClientX: e.clientX,
        startClientY: e.clientY,
        startNodeX: currentPos.x,
        startNodeY: currentPos.y,
        moved: false,
      }
    },
    [canonical.positions, positions]
  )

  const handleNodePointerMove = useCallback(
    (e, node) => {
      const drag = dragRef.current
      if (!drag || drag.nodeId !== node.id) return

      const dxClient = e.clientX - drag.startClientX
      const dyClient = e.clientY - drag.startClientY
      const dist = Math.hypot(dxClient, dyClient)

      if (!drag.moved && dist >= 5) {
        drag.moved = true
        setDraggingNodeId(node.id)
      }

      if (drag.moved) {
        const nextX = Math.max(12, Math.round(drag.startNodeX + dxClient / zoom))
        const nextY = Math.max(48, Math.round(drag.startNodeY + dyClient / zoom))
        setPositions((prev) => ({
          ...prev,
          [node.id]: { x: nextX, y: nextY },
        }))
      }
    },
    [zoom]
  )

  const finishPointerInteraction = useCallback(
    (e, node, allowClickSelect) => {
      const drag = dragRef.current
      if (!drag || drag.nodeId !== node.id) return

      try {
        if (e.currentTarget.hasPointerCapture?.(drag.pointerId)) {
          e.currentTarget.releasePointerCapture(drag.pointerId)
        }
      } catch {
        // Ignore release errors
      }

      const wasDrag = drag.moved
      dragRef.current = null
      setDraggingNodeId(null)

      if (!wasDrag && allowClickSelect) {
        setSelectedNodeId(node.id)
        setActiveChainNodeId(node.id)
        if (node.workload_id) {
          onSelectWorkload?.(node.workload_id)
        }
      }
    },
    [onSelectWorkload]
  )

  const handleResetLayout = useCallback(() => {
    setIsResettingLayout(true)
    setPositions(canonical.positions)
    setZoom(1)
    setActiveChainNodeId(null)
    if (resetTimerRef.current) clearTimeout(resetTimerRef.current)
    resetTimerRef.current = setTimeout(() => {
      setIsResettingLayout(false)
    }, 340)
  }, [canonical.positions])

  // Compute dynamic canvas bounds so dragged nodes never get clipped
  const stageBounds = useMemo(() => {
    let maxX = canonical.canvasWidth
    let maxY = canonical.canvasHeight
    visibleNodes.forEach((n) => {
      const p = positions[n.id]
      if (!p) return
      maxX = Math.max(maxX, p.x + NODE_W + 16)
      maxY = Math.max(maxY, p.y + NODE_H + 90)
    })
    return { width: maxX, height: maxY }
  }, [canonical.canvasHeight, canonical.canvasWidth, positions, visibleNodes])

  const adjustZoom = (delta) => {
    setZoom((prev) => Math.min(1.5, Math.max(0.6, Number((prev + delta).toFixed(2)))))
  }

  return (
    <div className="flex flex-col gap-4 lg:h-[calc(100vh-152px)] lg:min-h-[600px] lg:max-h-[820px] lg:flex-row lg:items-stretch">
      {/* Left / Main Interactive Dotted Canvas */}
      <section
        aria-label="Interactive AI topology canvas"
        className="studio-card relative flex min-h-[560px] flex-1 flex-col overflow-hidden rounded-2xl lg:h-full lg:min-h-0"
      >
        {/* Top-Right Severity Legend Pill */}
        <div className="pointer-events-none absolute top-3.5 right-4 left-4 z-20 flex items-center justify-end">
          <div className="pointer-events-auto hidden items-center gap-3 rounded-full border border-white/[0.09] bg-[#252525]/92 px-3.5 py-1.5 text-[11px] font-medium text-[#9B9A97] shadow-sm backdrop-blur-md sm:flex">
            <span className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#4DAB9A]" />
              Safe
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#529CCA]" />
              Guarded
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#FFA344]" />
              High
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#FF7369]" />
              Critical
            </span>
          </div>
        </div>

        {/* Scrollable Dotted Canvas Stage */}
        <div
          className="canvas-dots relative flex-1 overflow-auto pt-12 pb-16"
          onClick={() => setActiveChainNodeId(null)}
        >
          <div
            style={{
              width: stageBounds.width * zoom,
              height: stageBounds.height * zoom,
              position: 'relative',
            }}
          >
            <div
              style={{
                width: stageBounds.width,
                height: stageBounds.height,
                transform: `scale(${zoom})`,
                transformOrigin: 'top left',
                position: 'relative',
              }}
            >
              {/* Canonical 4-Column Headers */}
              <div className="pointer-events-none absolute top-4 right-0 left-0 select-none">
                {COLUMNS.map((col) => (
                  <div
                    key={col.index}
                    style={{ left: COL_X[col.index], width: NODE_W }}
                    className="absolute top-0 flex items-center rounded-lg border border-white/[0.08] bg-[#252525]/90 px-2 py-1 text-[10px] font-semibold leading-tight text-[#9B9A97] backdrop-blur-xs"
                  >
                    {col.title}
                  </div>
                ))}
              </div>

              {/* SVG Cubic-Bezier Edges Layer */}
              <svg
                width={stageBounds.width}
                height={stageBounds.height}
                className="pointer-events-none absolute inset-0 overflow-visible"
              >
                {visibleEdges.map((edge) => {
                  const p1 = positions[edge.source]
                  const p2 = positions[edge.target]
                  if (!p1 || !p2) return null

                  const { pathD } = computeEdgeGeometry(p1, p2)

                  const inChain =
                    !highlightedChain ||
                    (highlightedChain.has(edge.source) && highlightedChain.has(edge.target))
                  const isEdgeHovered = hoveredEdgeKey === edge.key
                  const isEndpointFocused =
                    focusNodeId === edge.source || focusNodeId === edge.target

                  const isDimmedEdge = Boolean(highlightedChain && !inChain && !isEdgeHovered)
                  const strokeColor = isDimmedEdge
                    ? 'rgba(255,255,255,0.08)'
                    : edge.risky
                    ? '#FF7369'
                    : inChain && highlightedChain
                    ? '#529CCA'
                    : '#474744'

                  return (
                    <g key={edge.key}>
                      {/* Invisible wide hit-target for easy edge hover */}
                      <path
                        d={pathD}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={14}
                        className="pointer-events-stroke cursor-pointer"
                        onMouseEnter={() => setHoveredEdgeKey(edge.key)}
                        onMouseLeave={() =>
                          setHoveredEdgeKey((cur) => (cur === edge.key ? null : cur))
                        }
                      />
                      <path
                        d={pathD}
                        fill="none"
                        stroke={strokeColor}
                        strokeWidth={isEdgeHovered || isEndpointFocused ? 2.4 : edge.risky ? 1.8 : 1.4}
                        strokeDasharray={edge.risky ? '6 6' : undefined}
                        strokeLinecap="round"
                        className={edge.risky ? 'edge-flow-animated' : undefined}
                      />
                    </g>
                  )
                })}
              </svg>

              {/* HTML Edge Midpoint Pill Labels (shown on hover or when connected to focused node) */}
              {visibleEdges.map((edge) => {
                const p1 = positions[edge.source]
                const p2 = positions[edge.target]
                if (!p1 || !p2 || !edge.label) return null

                const isEdgeHovered = hoveredEdgeKey === edge.key
                const isConnectedToFocus =
                  focusNodeId && (focusNodeId === edge.source || focusNodeId === edge.target)
                if (!isEdgeHovered && !isConnectedToFocus) return null

                const { mx, my } = computeEdgeGeometry(p1, p2)

                return (
                  <div
                    key={`label-${edge.key}`}
                    style={{
                      transform: `translate3d(${mx}px, ${my}px, 0) translate(-50%, -50%)`,
                    }}
                    className={`pointer-events-none absolute top-0 left-0 z-10 rounded-full border px-2 py-0.5 text-[10px] font-semibold whitespace-nowrap shadow-xs ${
                      edge.risky
                        ? 'border-[#FF7369]/30 bg-[#3D2222]/95 text-[#FF7369]'
                        : 'border-white/[0.10] bg-[#252525]/95 text-[#9B9A97]'
                    }`}
                  >
                    {edge.label}
                    {edge.count > 1 ? ` ×${edge.count}` : ''}
                  </div>
                )
              })}

              {/* Draggable SaaS Node Cards */}
              {visibleNodes.map((node) => {
                const pos = positions[node.id] || canonical.positions[node.id] || { x: 32, y: 80 }
                const tone = NODE_TONES[node.risk_level] || NODE_TONES.SAFE
                const Icon = CATEGORY_ICONS[node.category] || Cpu
                const isSelected = selectedNode?.id === node.id
                const isDragging = draggingNodeId === node.id
                const isDimmed = highlightedChain ? !highlightedChain.has(node.id) : false

                return (
                  <div
                    key={node.id}
                    role="button"
                    tabIndex={0}
                    data-node-id={node.id}
                    data-cursor-label="Drag to move"
                    onPointerDown={(e) => handleNodePointerDown(e, node)}
                    onPointerMove={(e) => handleNodePointerMove(e, node)}
                    onPointerUp={(e) => finishPointerInteraction(e, node, true)}
                    onPointerCancel={(e) => finishPointerInteraction(e, node, false)}
                    onClick={(e) => e.stopPropagation()}
                    onMouseEnter={() => setHoveredNodeId(node.id)}
                    onMouseLeave={() =>
                      setHoveredNodeId((cur) => (cur === node.id ? null : cur))
                    }
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        setSelectedNodeId(node.id)
                        setActiveChainNodeId(node.id)
                        if (node.workload_id) onSelectWorkload?.(node.workload_id)
                      }
                    }}
                    style={{
                      width: NODE_W,
                      height: NODE_H,
                      transform: `translate3d(${pos.x}px, ${pos.y}px, 0)`,
                      transition: isDragging
                        ? 'opacity 180ms ease, box-shadow 180ms ease'
                        : isResettingLayout
                        ? 'transform 300ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease'
                        : 'opacity 180ms ease, box-shadow 180ms ease',
                      touchAction: 'none',
                    }}
                    className={`group absolute top-0 left-0 flex flex-col justify-between rounded-2xl border bg-[#202020]/96 select-none focus:outline-none focus-visible:ring-2 focus-visible:ring-[#FFA344] ${
                      isSelected ? tone.selectedRing : tone.border
                    } ${
                      isDragging
                        ? 'z-30 cursor-grabbing shadow-[0_18px_40px_-10px_rgba(0,0,0,0.6)]'
                        : 'z-10 cursor-grab shadow-[0_2px_6px_rgba(0,0,0,0.28),0_8px_18px_-8px_rgba(0,0,0,0.42)] hover:border-white/[0.16]'
                    } ${isDimmed ? 'opacity-35' : 'opacity-100'}`}
                  >
                    {/* Input Connector Port Dot */}
                    <span
                      aria-hidden="true"
                      className={`pointer-events-none absolute top-1/2 -left-[5px] h-2.5 w-2.5 -translate-y-1/2 rounded-full border-2 bg-[#252525] transition-transform group-hover:scale-110 ${tone.portBorder}`}
                    />
                    {/* Output Connector Port Dot */}
                    <span
                      aria-hidden="true"
                      className={`pointer-events-none absolute top-1/2 -right-[5px] h-2.5 w-2.5 -translate-y-1/2 rounded-full border-2 bg-[#252525] transition-transform group-hover:scale-110 ${tone.portBorder}`}
                    />

                    {/* Dark Semantic Header Wash */}
                    <div
                      className={`${tone.washClass} flex items-center justify-between gap-1.5 rounded-t-[15px] border-b border-white/[0.07] px-2.5 py-1.5`}
                      style={tone.headerStyle}
                    >
                      <span className="flex min-w-0 flex-1 items-center gap-1">
                        <Icon className="h-3.5 w-3.5 shrink-0 text-[#9B9A97]" />
                        <span className="truncate text-[10px] font-medium text-[#9B9A97]">
                          {formatSubtitle(node.subtitle) || node.category}
                        </span>
                      </span>
                      <span
                        className={`inline-flex shrink-0 items-center gap-1 rounded-full px-1.5 py-0.5 text-[9.5px] leading-none font-semibold whitespace-nowrap ${tone.badgeBg}`}
                      >
                        <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} />
                        {tone.label}
                      </span>
                    </div>

                    {/* Node Title */}
                    <div className="flex flex-1 items-center px-3 py-1.5">
                      <span
                        className="truncate font-sans text-[12.5px] font-semibold tracking-[-0.015em] text-[#E6E6E5]"
                        title={node.label}
                      >
                        {node.label}
                      </span>
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        </div>

        {/* Floating Bottom Pill Toolbar */}
        <div className="pointer-events-none absolute right-4 bottom-4 left-4 z-20 flex justify-center">
          <div
            onClick={(e) => e.stopPropagation()}
            className="pointer-events-auto flex flex-wrap items-center justify-center gap-1.5 rounded-full border border-white/[0.09] bg-[#252525]/92 px-2 py-1.5 shadow-[0_12px_32px_-8px_rgba(0,0,0,0.55)] backdrop-blur-md"
          >
            {/* Path Filter Pills */}
            <div className="flex items-center gap-1">
              {FILTER_OPTIONS.map((option) => {
                const active = filterMode === option.id
                return (
                  <button
                    key={option.id}
                    type="button"
                    onClick={() => setFilterMode(option.id)}
                    className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                      active
                        ? 'bg-[#373736] text-[#F0F0EF] shadow-xs'
                        : 'text-[#9B9A97] hover:bg-[#2F2F2F] hover:text-[#E6E6E5]'
                    }`}
                  >
                    {option.label}
                  </button>
                )
              })}
            </div>

            <div className="hidden h-4 w-px bg-white/[0.09] sm:block" />

            {/* Zoom Controls */}
            <div className="flex items-center gap-0.5">
              <button
                type="button"
                aria-label="Zoom out"
                onClick={() => adjustZoom(-0.15)}
                className="flex h-7 w-7 items-center justify-center rounded-full text-[#9B9A97] transition-colors hover:bg-[#2F2F2F] hover:text-[#E6E6E5]"
              >
                <Minus className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                aria-label="Reset zoom to 100%"
                onClick={() => setZoom(1)}
                className="min-w-[46px] rounded-full px-2 py-1 text-center text-xs font-semibold text-[#E6E6E5] tabular-nums transition-colors hover:bg-[#2F2F2F]"
              >
                {Math.round(zoom * 100)}%
              </button>
              <button
                type="button"
                aria-label="Zoom in"
                onClick={() => adjustZoom(0.15)}
                className="flex h-7 w-7 items-center justify-center rounded-full text-[#9B9A97] transition-colors hover:bg-[#2F2F2F] hover:text-[#E6E6E5]"
              >
                <Plus className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="h-4 w-px bg-white/[0.09]" />

            {/* Reset Layout */}
            <button
              type="button"
              onClick={handleResetLayout}
              className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.10] bg-[#2F2F2F] px-3 py-1 text-xs font-medium text-[#E6E6E5] transition-colors hover:bg-[#3A3A39]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reset layout</span>
            </button>
          </div>
        </div>
      </section>

      {/* Right-hand SaaS Configuration & Causal Proof Panel */}
      <div className="w-full min-h-0 shrink-0 lg:h-full lg:w-[328px] xl:w-[336px]">
        <FlowNodeInspector
          node={selectedNode}
          workload={selectedWorkload}
          drilldownWorkloadId={drilldownWorkloadId}
          nodes={nodes}
          edges={edges}
          workloads={workloads}
          onSelectNode={handleSelectNodeFromInspector}
          onOpenXray={onOpenXray}
          onOpenBenchmarks={onOpenBenchmarks}
        />
      </div>
    </div>
  )
}
