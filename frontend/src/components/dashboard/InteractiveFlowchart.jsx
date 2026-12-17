import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Bot,
  Cloud,
  Cpu,
  Globe,
  Maximize2,
  Minus,
  Move,
  Plus,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react'
import FlowNodeInspector from './FlowNodeInspector'

const NODE_W = 196
const NODE_H = 66
const COL_X = [24, 296, 568, 840]
const HEADER_Y = 8
const TOP_OFFSET = 46
const ROW_PITCH = 80
const AGENT_ROW_PITCH = 94
const BOTTOM_CLEARANCE = 72

const COLUMNS = [
  { index: 0, title: '01 · Cloud scope' },
  { index: 1, title: '02 · Compute & model services' },
  { index: 2, title: '03 · Autonomous agents' },
  { index: 3, title: '04 · Tools, egress & IAM / RBAC' },
]

const CATEGORY_TO_COLUMN = {
  subscription: 0,
  project: 0,
  gcp_project: 0,
  account: 0,
  aws_account: 0,
  native_ai: 1,
  compute: 1,
  vertex: 1,
  cloud_run: 1,
  cloud_function: 1,
  bedrock: 1,
  sagemaker: 1,
  lambda: 1,
  ecs: 1,
  eks: 1,
  ec2: 1,
  aws_bedrock: 1,
  aws_sagemaker: 1,
  aws_compute: 1,
  agent: 2,
  bedrock_agent: 2,
  aws_agent: 2,
  tool: 3,
  external_ai: 3,
  storage: 3,
  iam_role: 3,
  aws_iam_role: 3,
  s3: 3,
  knowledge_base: 3,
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
  project: Cloud,
  gcp_project: Cloud,
  account: Cloud,
  aws_account: Cloud,
  native_ai: Sparkles,
  vertex: Sparkles,
  bedrock: Sparkles,
  sagemaker: Sparkles,
  aws_bedrock: Sparkles,
  aws_sagemaker: Sparkles,
  compute: Cpu,
  cloud_run: Cpu,
  cloud_function: Cpu,
  lambda: Cpu,
  ecs: Cpu,
  eks: Cpu,
  ec2: Cpu,
  aws_compute: Cpu,
  agent: Bot,
  bedrock_agent: Bot,
  aws_agent: Bot,
  tool: Wrench,
  external_ai: Globe,
  storage: ShieldAlert,
  iam_role: ShieldAlert,
  aws_iam_role: ShieldAlert,
  s3: ShieldAlert,
  knowledge_base: ShieldAlert,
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
      const colPitch = colIdx === 2 ? AGENT_ROW_PITCH : ROW_PITCH
      return list.length * colPitch - (colPitch - NODE_H)
    })
  )
  const canvasHeight = Math.max(540, TOP_OFFSET + bandHeight + BOTTOM_CLEARANCE)
  const canvasWidth = COL_X[3] + NODE_W + 24

  const positions = {}
  buckets.forEach((list, colIdx) => {
    if (list.length === 0) return
    const colPitch = colIdx === 2 ? AGENT_ROW_PITCH : ROW_PITCH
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
  nodes: rawNodes = [],
  edges: rawEdges = [],
  workloads: rawWorkloads = [],
  selectedWorkloadId,
  onSelectWorkload,
  onOpenXray,
  onOpenBenchmarks,
}) {
  const nodes = useMemo(() => (Array.isArray(rawNodes) ? rawNodes : []), [rawNodes])
  const edges = useMemo(() => (Array.isArray(rawEdges) ? rawEdges : []), [rawEdges])
  const workloads = useMemo(() => (Array.isArray(rawWorkloads) ? rawWorkloads : []), [rawWorkloads])
  const [filterMode, setFilterMode] = useState('all')
  const [zoom, setZoom] = useState(0.9)
  const [pan, setPan] = useState({ x: 24, y: 44 })
  const [isPanning, setIsPanning] = useState(false)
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

  const viewportRef = useRef(null)
  const dragRef = useRef(null)
  const panRef = useRef(null)
  const userMovedViewportRef = useRef(false)
  const initialFittedRef = useRef(false)
  const stateRef = useRef({ pan: { x: 24, y: 44 }, zoom: 0.9 })
  stateRef.current = { pan, zoom }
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
      nodes
        .filter((n) =>
          ['agent', 'bedrock_agent', 'aws_agent', 'tool'].includes(n.category)
        )
        .map((n) => n.id)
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
        const nextX = Math.round(drag.startNodeX + dxClient / zoom)
        const nextY = Math.round(drag.startNodeY + dyClient / zoom)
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

  const fitToView = useCallback(
    (targetNodes = visibleNodes, posMap = positions) => {
      const rect = viewportRef.current?.getBoundingClientRect()
      if (!rect || rect.width < 80 || rect.height < 80) return

      let minX = Infinity
      let minY = HEADER_Y
      let maxX = -Infinity
      let maxY = -Infinity

      const activeList = targetNodes && targetNodes.length > 0 ? targetNodes : nodes
      activeList.forEach((n) => {
        const p = posMap[n.id] || canonical.positions[n.id]
        if (!p) return
        const colIdx = CATEGORY_TO_COLUMN[n.category] ?? 1
        minX = Math.min(minX, p.x, COL_X[colIdx])
        minY = Math.min(minY, p.y)
        maxX = Math.max(maxX, p.x + NODE_W, COL_X[colIdx] + NODE_W)
        maxY = Math.max(maxY, p.y + NODE_H)
      })

      if (!Number.isFinite(minX) || !Number.isFinite(maxX)) {
        minX = 0
        minY = 0
        maxX = canonical.canvasWidth
        maxY = canonical.canvasHeight
      }

      const padX = 24
      const padTop = 50
      const padBottom = 72
      const availW = Math.max(240, rect.width - padX * 2)
      const availH = Math.max(220, rect.height - padTop - padBottom)
      const graphW = Math.max(200, maxX - minX)
      const graphH = Math.max(160, maxY - minY)

      const nextZoom = Number(
        Math.min(1.05, Math.max(0.42, Math.min(availW / graphW, availH / graphH))).toFixed(3)
      )
      const nextPanX = Math.round(padX + (availW - graphW * nextZoom) / 2 - minX * nextZoom)
      const nextPanY = Math.round(padTop + (availH - graphH * nextZoom) / 2 - minY * nextZoom)

      setZoom(nextZoom)
      setPan({ x: nextPanX, y: nextPanY })
      userMovedViewportRef.current = false
    },
    [canonical.canvasHeight, canonical.canvasWidth, canonical.positions, nodes, positions, visibleNodes]
  )

  // Fit graph automatically on first viewport measurement and resizes (until user pans/zooms manually)
  useEffect(() => {
    const el = viewportRef.current
    if (!el) return undefined

    const runFit = () => {
      if (!initialFittedRef.current || !userMovedViewportRef.current) {
        fitToView()
        initialFittedRef.current = true
      }
    }

    runFit()
    if (typeof ResizeObserver === 'undefined') return undefined
    const ro = new ResizeObserver(() => runFit())
    ro.observe(el)
    return () => ro.disconnect()
  }, [fitToView])

  // Re-fit smoothly whenever path filter or node count changes
  useEffect(() => {
    if (nodes.length === 0) return
    fitToView(visibleNodes, positions)
  }, [filterMode, nodes.length]) // eslint-disable-line react-hooks/exhaustive-deps

  // Trackpad/wheel pan + Ctrl/Cmd/pinch cursor-centered zoom
  useEffect(() => {
    const el = viewportRef.current
    if (!el) return undefined

    const onWheel = (e) => {
      e.preventDefault()
      userMovedViewportRef.current = true

      if (e.ctrlKey || e.metaKey) {
        const rect = el.getBoundingClientRect()
        const mouseX = e.clientX - rect.left
        const mouseY = e.clientY - rect.top
        const { pan: curPan, zoom: curZoom } = stateRef.current
        const factor = Math.exp(-e.deltaY * 0.0045)
        const nextZoom = Number(Math.min(1.75, Math.max(0.4, curZoom * factor)).toFixed(3))
        const worldX = (mouseX - curPan.x) / curZoom
        const worldY = (mouseY - curPan.y) / curZoom
        setZoom(nextZoom)
        setPan({
          x: Math.round(mouseX - worldX * nextZoom),
          y: Math.round(mouseY - worldY * nextZoom),
        })
        return
      }

      setPan((prev) => ({
        x: Math.round(prev.x - e.deltaX),
        y: Math.round(prev.y - e.deltaY),
      }))
    }

    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [])

  const handleCanvasPointerDown = useCallback((e) => {
    if (e.button !== 0) return
    if (e.target.closest?.('[data-no-pan="true"]')) return
    try {
      e.currentTarget.setPointerCapture(e.pointerId)
    } catch {
      // Ignore synthetic events
    }
    const { pan: curPan } = stateRef.current
    panRef.current = {
      pointerId: e.pointerId,
      startClientX: e.clientX,
      startClientY: e.clientY,
      startPanX: curPan.x,
      startPanY: curPan.y,
      moved: false,
    }
  }, [])

  const handleCanvasPointerMove = useCallback((e) => {
    const active = panRef.current
    if (!active) return
    const dx = e.clientX - active.startClientX
    const dy = e.clientY - active.startClientY
    if (!active.moved && Math.hypot(dx, dy) >= 3) {
      active.moved = true
      setIsPanning(true)
      userMovedViewportRef.current = true
    }
    if (active.moved) {
      setPan({
        x: Math.round(active.startPanX + dx),
        y: Math.round(active.startPanY + dy),
      })
    }
  }, [])

  const finishCanvasPan = useCallback((e, allowClear) => {
    const active = panRef.current
    if (!active) return
    try {
      if (e.currentTarget.hasPointerCapture?.(active.pointerId)) {
        e.currentTarget.releasePointerCapture(active.pointerId)
      }
    } catch {
      // Ignore release errors
    }
    const wasPan = active.moved
    panRef.current = null
    setIsPanning(false)
    if (!wasPan && allowClear) {
      setActiveChainNodeId(null)
    }
  }, [])

  const handleResetLayout = useCallback(() => {
    setIsResettingLayout(true)
    setPositions(canonical.positions)
    setActiveChainNodeId(null)
    fitToView(visibleNodes, canonical.positions)
    if (resetTimerRef.current) clearTimeout(resetTimerRef.current)
    resetTimerRef.current = setTimeout(() => {
      setIsResettingLayout(false)
    }, 340)
  }, [canonical.positions, fitToView, visibleNodes])

  const zoomAroundViewportCenter = useCallback((targetZoom) => {
    const rect = viewportRef.current?.getBoundingClientRect()
    const { pan: curPan, zoom: curZoom } = stateRef.current
    const nextZoom = Number(Math.min(1.75, Math.max(0.4, targetZoom)).toFixed(3))
    userMovedViewportRef.current = true
    if (!rect || rect.width <= 0 || rect.height <= 0) {
      setZoom(nextZoom)
      return
    }
    const cx = rect.width / 2
    const cy = rect.height / 2
    const worldX = (cx - curPan.x) / curZoom
    const worldY = (cy - curPan.y) / curZoom
    setZoom(nextZoom)
    setPan({
      x: Math.round(cx - worldX * nextZoom),
      y: Math.round(cy - worldY * nextZoom),
    })
  }, [])

  const adjustZoom = useCallback(
    (delta) => {
      zoomAroundViewportCenter(stateRef.current.zoom + delta)
    },
    [zoomAroundViewportCenter]
  )

  return (
    <div data-tour="topology-canvas" className="flex flex-col gap-4 lg:h-[calc(100vh-128px)] lg:min-h-[640px] lg:flex-row lg:items-stretch">
      {/* Left / Main Interactive Dotted Canvas */}
      <section
        data-tour="topology-graph-stage"
        aria-label="Interactive AI topology canvas"
        className="studio-card relative flex min-h-[600px] flex-1 flex-col overflow-hidden rounded-2xl lg:h-full lg:min-h-0"
      >
        {/* Top Interaction Hint + Severity Legend Pills */}
        <div
          data-no-pan="true"
          className="pointer-events-none absolute top-3.5 right-4 left-4 z-20 flex items-center justify-between gap-2"
        >
          <div className="pointer-events-auto hidden items-center gap-1.5 rounded-full border border-white/[0.08] bg-[#252525]/88 px-3 py-1 text-[10.5px] font-medium text-[#9B9A97] shadow-sm backdrop-blur-md md:inline-flex">
            <Move className="h-3 w-3 text-[#6E6D6A]" />
            <span>Drag canvas to pan · Scroll or pinch to zoom · Drag nodes</span>
          </div>
          <div className="pointer-events-auto ml-auto hidden items-center gap-3 rounded-full border border-white/[0.09] bg-[#252525]/92 px-3.5 py-1.5 text-[11px] font-medium text-[#9B9A97] shadow-sm backdrop-blur-md sm:flex">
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

        {/* Pan & Zoom Dotted Canvas Stage */}
        <div
          ref={viewportRef}
          data-lenis-prevent="true"
          onPointerDown={handleCanvasPointerDown}
          onPointerMove={handleCanvasPointerMove}
          onPointerUp={(e) => finishCanvasPan(e, true)}
          onPointerCancel={(e) => finishCanvasPan(e, false)}
          style={{
            backgroundPosition: `${Math.round(pan.x)}px ${Math.round(pan.y)}px`,
            backgroundSize: `${Math.max(10, Math.round(20 * zoom))}px ${Math.max(10, Math.round(20 * zoom))}px`,
            touchAction: 'none',
          }}
          className={`canvas-dots relative flex-1 overflow-hidden select-none ${
            isPanning ? 'cursor-grabbing' : 'cursor-grab'
          }`}
        >
          <div
            style={{
              width: canonical.canvasWidth,
              height: canonical.canvasHeight,
              transform: `translate3d(${pan.x}px, ${pan.y}px, 0) scale(${zoom})`,
              transformOrigin: '0 0',
              transition: isResettingLayout
                ? 'transform 300ms cubic-bezier(0.22, 1, 0.36, 1)'
                : undefined,
              position: 'relative',
            }}
          >
            {/* Canonical 4-Column Headers */}
            <div className="pointer-events-none absolute right-0 left-0 select-none" style={{ top: HEADER_Y }}>
              {COLUMNS.map((col) => (
                <div
                  key={col.index}
                  style={{ left: COL_X[col.index], width: NODE_W }}
                  className="absolute top-0 flex items-center rounded-lg border border-white/[0.08] bg-[#252525]/92 px-2.5 py-1 text-[10px] font-semibold leading-tight text-[#9B9A97] backdrop-blur-xs"
                >
                  {col.title}
                </div>
              ))}
            </div>

            {/* SVG Cubic-Bezier Edges Layer */}
            <svg
              width={canonical.canvasWidth}
              height={canonical.canvasHeight}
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

          {visibleNodes.length === 0 && (
            <div
              data-no-pan="true"
              className="pointer-events-auto absolute inset-0 z-10 flex items-center justify-center p-6"
            >
              <div className="studio-well max-w-sm rounded-2xl border border-white/[0.10] bg-[#1F1F1F]/95 px-5 py-4 text-center shadow-lg backdrop-blur-md">
                <p className="text-sm font-semibold text-[#F0F0EF]">
                  {nodes.length === 0
                    ? 'No topology nodes in current scope'
                    : `No paths match "${FILTER_OPTIONS.find((o) => o.id === filterMode)?.label || filterMode}"`}
                </p>
                <p className="mt-1 text-xs text-[#9B9A97]">
                  {nodes.length === 0
                    ? 'Switch the cloud filter above or run a scan to populate blast-radius topology.'
                    : 'No workloads or agents in this scope satisfy the selected path filter.'}
                </p>
                {nodes.length > 0 && filterMode !== 'all' && (
                  <button
                    type="button"
                    onClick={() => setFilterMode('all')}
                    className="mt-3 rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-3 py-1.5 text-xs font-semibold text-[#529CCA] transition hover:bg-[#253D52]"
                  >
                    Show all paths
                  </button>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Floating Bottom Pill Toolbar */}
        <div
          data-no-pan="true"
          className="pointer-events-none absolute right-4 bottom-4 left-4 z-20 flex justify-center"
        >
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
                aria-label="Toggle 100% zoom or fit to view"
                onClick={() =>
                  Math.abs(zoom - 1) < 0.05 ? fitToView() : zoomAroundViewportCenter(1)
                }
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

            {/* Fit to View & Reset Layout */}
            <button
              type="button"
              onClick={() => fitToView()}
              className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.08] bg-[#2A2A29] px-3 py-1 text-xs font-medium text-[#E6E6E5] transition-colors hover:bg-[#353534]"
            >
              <Maximize2 className="h-3 w-3" />
              <span>Fit view</span>
            </button>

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
