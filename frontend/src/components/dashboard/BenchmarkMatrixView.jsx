import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowLeftRight,
  ChevronLeft,
  ChevronRight,
  EyeOff,
  Info,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import {
  evaluateWorkloadControlCell,
  formatKindLabel,
  getWorkloadCloud,
  isRiskyWorkload,
  splitRiskyAndSafe,
} from '../../utils/postureAdapter'
import { CloudBadge } from '../shared/ui'
import AssistedRemediationPanel, { FindingTypeBadge } from './AssistedRemediationPanel'

const FRAMEWORK_CARDS = [
  {
    key: 'OWASP_ASI',
    shortLabel: 'ASI',
    title: 'OWASP Agentic Top 10 · 2026',
    subtitle: 'Tool misuse, handoffs & privilege',
    pillTone: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
    kpiAccent: 'studio-kpi-apricot',
  },
  {
    key: 'OWASP_LLM',
    shortLabel: 'LLM',
    title: 'OWASP LLM Top 10 · 2026',
    subtitle: 'Excessive agency, hidden context & shadow supply',
    pillTone: 'border-[#529CCA]/25 bg-[#1E3244] text-[#529CCA]',
    kpiAccent: 'studio-kpi-sky',
  },
  {
    key: 'MITRE_ATLAS',
    shortLabel: 'ATLAS',
    title: 'MITRE ATLAS',
    subtitle: 'Adversarial ML & agent tactics',
    pillTone: 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]',
    kpiAccent: 'studio-kpi-lavender',
  },
]

const FRAMEWORK_ORDER = {
  OWASP_ASI: 0,
  OWASP_LLM: 1,
  MITRE_ATLAS: 2,
}

const FRAMEWORK_GROUP_LABELS = {
  OWASP_ASI: 'OWASP Agentic Top 10 · 2026 (ASI01–ASI10)',
  OWASP_LLM: 'OWASP LLM Top 10 · 2026 (LLM01–LLM10)',
  MITRE_ATLAS: 'MITRE ATLAS · AI & Agent Matrix (AML.T0012–AML.T0080)',
}

const CELL_STYLES = {
  FAIL: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369] hover:border-[#FF7369]/55',
  WARN: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344] hover:border-[#FFA344]/55',
  'NO LOGS': 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C] hover:border-[#F2C94C]/55',
  PASS: 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A] hover:border-[#4DAB9A]/50',
  'N/A': 'border-white/[0.06] bg-[#252525] text-[#6E6D6A] hover:border-white/[0.14]',
}

const LEGEND_ITEMS = [
  { status: 'FAIL', desc: 'Indicator / breach flagged' },
  { status: 'WARN', desc: 'Config warning' },
  { status: 'NO LOGS', desc: 'App logs off (blindspot)' },
  { status: 'PASS', desc: 'No mapped rule triggered' },
  { status: 'N/A', desc: 'Agent-only rule (non-agent / infra)' },
]

function getShortArchLabel(w) {
  if (w?.workload_kind === 'NATIVE_MODEL_SERVICE') return 'Infra'
  if (w?.is_agent) return 'Agent'
  return 'Non-Agent'
}

function getCompactSlug(name) {
  return String(name || '')
    .replace(/^(ca|app)-/, '')
    .replace(/-\d{5,}$/, '')
}

function getRiskBadgeTone(level) {
  switch (String(level || '').toUpperCase()) {
    case 'CRITICAL':
      return 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
    case 'HIGH':
      return 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]'
    case 'GUARDED':
      return 'border-[#F2C94C]/25 bg-[#3B2E1D] text-[#F2C94C]'
    default:
      return 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
  }
}

function getInspectorTitle(status, workloadName) {
  if (status === 'NO LOGS') return 'Telemetry Blindspot — Why No Logs?'
  if (status === 'N/A') return 'Why Not Applicable?'
  if (status === 'PASS') return 'Why It Passed'
  if (status === 'WARN') return `What Broke on ${workloadName || 'Workload'} (Warning)`
  return `What Broke on ${workloadName || 'Workload'}`
}

export default function BenchmarkMatrixView({
  posture,
  selectedId,
  initialFramework = 'ALL',
  focusCellRequest = null,
  onSelectWorkload,
  onOpenXray,
}) {
  const [frameworkFilter, setFrameworkFilter] = useState(initialFramework || 'ALL')
  const [focusedCell, setFocusedCell] = useState(null)
  const [hoveredCell, setHoveredCell] = useState(null)
  const [scrollHints, setScrollHints] = useState({
    hasOverflow: false,
    canScrollLeft: false,
    canScrollRight: false,
  })
  const tableScrollRef = useRef(null)

  useEffect(() => {
    setFrameworkFilter(initialFramework || 'ALL')
  }, [initialFramework])

  const workloads = posture?.workloads || []
  const matrix = posture?.framework_matrix || []

  const { risky, safeAndNative } = useMemo(() => splitRiskyAndSafe(workloads), [workloads])

  const orderedSafeAndNative = useMemo(() => {
    return [...safeAndNative].sort((a, b) => {
      const aSafe = a.risk_level === 'SAFE' ? 0 : 1
      const bSafe = b.risk_level === 'SAFE' ? 0 : 1
      if (aSafe !== bSafe) return aSafe - bSafe
      return (a.risk_score ?? 0) - (b.risk_score ?? 0)
    })
  }, [safeAndNative])

  const orderedWorkloads = useMemo(
    () => [...risky, ...orderedSafeAndNative],
    [risky, orderedSafeAndNative]
  )

  const visibleMatrix = useMemo(() => {
    const filtered =
      frameworkFilter === 'ALL'
        ? matrix
        : matrix.filter((m) => m.framework === frameworkFilter)

    return [...filtered].sort((a, b) => {
      const fwDiff = (FRAMEWORK_ORDER[a.framework] ?? 9) - (FRAMEWORK_ORDER[b.framework] ?? 9)
      if (fwDiff !== 0) return fwDiff
      return String(a.control_id || '').localeCompare(String(b.control_id || ''), undefined, {
        numeric: true,
      })
    })
  }, [matrix, frameworkFilter])

  const frameworkCounts = useMemo(
    () => ({
      ALL: matrix.length,
      MITRE_ATLAS: matrix.filter((m) => m.framework === 'MITRE_ATLAS').length,
      OWASP_ASI: matrix.filter((m) => m.framework === 'OWASP_ASI').length,
      OWASP_LLM: matrix.filter((m) => m.framework === 'OWASP_LLM').length,
    }),
    [matrix]
  )

  const cardMetrics = useMemo(() => {
    const safeBaselines = orderedSafeAndNative.filter(
      (w) => w.workload_kind !== 'NATIVE_MODEL_SERVICE' && w.risk_level === 'SAFE'
    )

    return FRAMEWORK_CARDS.map((card) => {
      const controls = matrix.filter((m) => m.framework === card.key)
      let breachedControlCount = 0
      let totalViolations = 0

      for (const ctrl of controls) {
        let ctrlFails = 0
        for (const w of orderedWorkloads) {
          const ev = evaluateWorkloadControlCell(w, ctrl)
          if (ev.status === 'FAIL' || ev.status === 'WARN') {
            ctrlFails += 1
          }
        }
        if (ctrlFails > 0) breachedControlCount += 1
        totalViolations += ctrlFails
      }

      const safeAllPass =
        safeBaselines.length > 0 &&
        safeBaselines.every((w) =>
          controls.every((ctrl) =>
            ['PASS', 'N/A'].includes(evaluateWorkloadControlCell(w, ctrl).status)
          )
        )

      const safeLabel = safeAllPass
        ? 'Baseline: 0 mapped breaches'
        : safeBaselines.length === 0
          ? 'No safe baseline scanned'
          : 'Baseline checks active'

      return {
        ...card,
        totalControls: controls.length,
        breachedControlCount,
        totalViolations,
        safeLabel,
      }
    })
  }, [matrix, orderedWorkloads, orderedSafeAndNative])

  // Initialize or re-sync focused cell when selectedId or visibleMatrix changes
  useEffect(() => {
    if (visibleMatrix.length === 0 || orderedWorkloads.length === 0) return

    const preferredWorkload =
      orderedWorkloads.find((w) => w.id === selectedId) || risky[0] || orderedWorkloads[0]

    if (
      focusCellRequest?.workloadId === preferredWorkload.id &&
      focusCellRequest?.controlId &&
      matrix.some((c) => c.control_id === focusCellRequest.controlId)
    ) {
      return
    }

    const currentValid =
      focusedCell &&
      visibleMatrix.some(
        (c) => c.control_id === focusedCell.controlId && c.framework === focusedCell.framework
      ) &&
      orderedWorkloads.some((w) => w.id === focusedCell.workloadId)

    if (currentValid && (!selectedId || focusedCell.workloadId === selectedId)) {
      return
    }

    const firstFailCtrl =
      visibleMatrix.find((ctrl) => {
        const res = evaluateWorkloadControlCell(preferredWorkload, ctrl)
        return res.status === 'FAIL' || res.status === 'WARN'
      }) ||
      visibleMatrix.find((ctrl) => ctrl.status === 'FAIL') ||
      visibleMatrix[0]

    setFocusedCell({
      framework: firstFailCtrl.framework,
      controlId: firstFailCtrl.control_id,
      workloadId: preferredWorkload.id,
    })
  }, [selectedId, visibleMatrix, orderedWorkloads, risky, focusCellRequest, matrix]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!focusCellRequest?.workloadId || !focusCellRequest?.controlId || matrix.length === 0) {
      return
    }
    const match = matrix.find((c) => c.control_id === focusCellRequest.controlId)
    if (!match) return
    setFrameworkFilter('ALL')
    setFocusedCell({
      framework: match.framework,
      controlId: match.control_id,
      workloadId: focusCellRequest.workloadId,
    })
    onSelectWorkload?.(focusCellRequest.workloadId)
  }, [focusCellRequest, matrix, onSelectWorkload])

  const workloadFailTotals = useMemo(() => {
    const map = {}
    for (const w of orderedWorkloads) {
      let failed = 0
      for (const ctrl of visibleMatrix) {
        const cell = evaluateWorkloadControlCell(w, ctrl)
        if (cell.status === 'FAIL' || cell.status === 'WARN') failed += 1
      }
      map[w.id] = failed
    }
    return map
  }, [orderedWorkloads, visibleMatrix])

  const focusedControl =
    visibleMatrix.find(
      (c) => c.control_id === focusedCell?.controlId && c.framework === focusedCell?.framework
    ) ||
    visibleMatrix[0] ||
    null

  const focusedWorkload =
    orderedWorkloads.find((w) => w.id === focusedCell?.workloadId) ||
    risky[0] ||
    orderedWorkloads[0] ||
    null

  const focusedEvaluation =
    focusedControl && focusedWorkload
      ? evaluateWorkloadControlCell(focusedWorkload, focusedControl)
      : { status: 'PASS', shortWhy: '', reason: '', finding: null }

  const updateScrollHints = useCallback(() => {
    const el = tableScrollRef.current
    if (!el) {
      setScrollHints((prev) =>
        prev.hasOverflow || prev.canScrollLeft || prev.canScrollRight
          ? { hasOverflow: false, canScrollLeft: false, canScrollRight: false }
          : prev
      )
      return
    }
    const maxScroll = Math.max(0, el.scrollWidth - el.clientWidth)
    const hasOverflow = maxScroll > 4
    const canScrollLeft = el.scrollLeft > 4
    const canScrollRight = el.scrollLeft < maxScroll - 4
    setScrollHints((prev) =>
      prev.hasOverflow === hasOverflow &&
      prev.canScrollLeft === canScrollLeft &&
      prev.canScrollRight === canScrollRight
        ? prev
        : { hasOverflow, canScrollLeft, canScrollRight }
    )
  }, [])

  useEffect(() => {
    updateScrollHints()
    const el = tableScrollRef.current
    if (!el || typeof window === 'undefined') return undefined
    const onResize = () => updateScrollHints()
    window.addEventListener('resize', onResize, { passive: true })
    let ro = null
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(updateScrollHints)
      ro.observe(el)
    }
    return () => {
      window.removeEventListener('resize', onResize)
      if (ro) ro.disconnect()
    }
  }, [orderedWorkloads.length, visibleMatrix.length, updateScrollHints])

  // Clear floating getBoundingClientRect() hover tooltip on any scroll or resize so it never detaches
  useEffect(() => {
    if (!hoveredCell || typeof window === 'undefined') return undefined
    const clearHover = () => setHoveredCell(null)
    window.addEventListener('scroll', clearHover, { capture: true, passive: true })
    window.addEventListener('resize', clearHover, { passive: true })
    return () => {
      window.removeEventListener('scroll', clearHover, { capture: true })
      window.removeEventListener('resize', clearHover)
    }
  }, [hoveredCell])

  const nudgeMatrixScroll = (delta) => {
    const el = tableScrollRef.current
    if (!el) return
    setHoveredCell(null)
    el.scrollBy({ left: delta, behavior: 'smooth' })
  }

  const handleCellHover = (event, ctrl, workload, cell) => {
    const rect = event.currentTarget.getBoundingClientRect()
    setHoveredCell({
      controlId: ctrl.control_id,
      workloadName: workload.name,
      status: cell.status,
      shortWhy: cell.shortWhy,
      rect,
    })
  }

  const tooltipStyle = useMemo(() => {
    if (!hoveredCell?.rect || typeof window === 'undefined') return null
    const { rect } = hoveredCell
    const width = 260
    const left = Math.min(
      window.innerWidth - width - 12,
      Math.max(12, rect.left + rect.width / 2 - width / 2)
    )
    const showAbove = rect.top > 110
    const top = showAbove ? rect.top - 8 : rect.bottom + 8
    return {
      left: `${left}px`,
      top: `${top}px`,
      width: `${width}px`,
      transform: showAbove ? 'translateY(-100%)' : 'none',
    }
  }, [hoveredCell])

  return (
    <div className="space-y-4">
      {/* Top 3 Framework Posture Cards (Clickable Filters) */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {cardMetrics.map((card) => {
          const active = frameworkFilter === card.key
          return (
            <button
              key={card.key}
              type="button"
              onClick={() => setFrameworkFilter(active ? 'ALL' : card.key)}
              className={`studio-kpi ${card.kpiAccent} rounded-2xl p-5 text-left transition ${
                active ? 'ring-1 ring-white/25' : 'hover:border-white/[0.16]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span
                  className={`rounded-md border px-2 py-0.5 font-mono text-[10.5px] font-semibold ${card.pillTone}`}
                >
                  {card.shortLabel}
                </span>
                <span className="font-sans text-xs font-medium text-[#9B9A97] tabular-nums">
                  {card.totalControls} controls
                </span>
              </div>
              <h2 className="mt-2 text-sm font-semibold text-[#F0F0EF]">{card.title}</h2>
              <p className="mt-0.5 text-xs text-[#6E6D6A]">{card.subtitle}</p>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <span className="rounded-md border border-[#4DAB9A]/25 bg-[#1F352E] px-2 py-0.5 font-medium text-[#4DAB9A]">
                  {card.safeLabel}
                </span>
                <span className="font-medium text-[#FF7369] tabular-nums">
                  {card.breachedControlCount}/{card.totalControls} controls breached ·{' '}
                  {card.totalViolations} violations
                </span>
              </div>
            </button>
          )
        })}
      </div>

      {/* Above-the-Fold Side-by-Side Split: Matrix Left + Sticky Cell Inspector Right */}
      <div data-tour="benchmark-matrix-split" className="flex flex-col gap-4 lg:flex-row lg:items-start">
        {/* Left: Controls × Risky vs. Safe Workloads Matrix */}
        <div data-tour="benchmark-matrix-card" className="studio-card min-w-0 flex-1 overflow-hidden rounded-2xl">
          {/* Matrix Header + Always-Visible 5-Badge Status Legend */}
          <div className="space-y-2.5 border-b border-white/[0.08] px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="text-sm font-semibold text-[#F0F0EF]">
                  Controls × Risky vs. Safe Workloads
                </h2>
                {frameworkFilter !== 'ALL' && (
                  <button
                    type="button"
                    onClick={() => setFrameworkFilter('ALL')}
                    className="rounded-full border border-white/[0.12] bg-[#2F2F2F] px-2.5 py-0.5 text-[11px] font-medium text-[#E6E6E5] transition hover:bg-[#3A3A39] tabular-nums"
                  >
                    Show all ({frameworkCounts.ALL})
                  </button>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {scrollHints.hasOverflow && (
                  <div className="inline-flex items-center gap-1 rounded-full border border-[#529CCA]/30 bg-[#1E3244]/85 px-2 py-0.5 text-[10.5px] font-medium text-[#529CCA]">
                    <button
                      type="button"
                      onClick={() => nudgeMatrixScroll(-240)}
                      disabled={!scrollHints.canScrollLeft}
                      aria-label="Scroll matrix left"
                      className="rounded p-0.5 transition hover:bg-white/10 disabled:opacity-30"
                    >
                      <ChevronLeft className="h-3 w-3" />
                    </button>
                    <ArrowLeftRight className="h-3 w-3 shrink-0" />
                    <span>
                      {scrollHints.canScrollRight && scrollHints.canScrollLeft
                        ? 'Scroll workloads'
                        : scrollHints.canScrollRight
                          ? 'More workloads →'
                          : '← Earlier workloads'}
                    </span>
                    <button
                      type="button"
                      onClick={() => nudgeMatrixScroll(240)}
                      disabled={!scrollHints.canScrollRight}
                      aria-label="Scroll matrix right"
                      className="rounded p-0.5 transition hover:bg-white/10 disabled:opacity-30"
                    >
                      <ChevronRight className="h-3 w-3" />
                    </button>
                  </div>
                )}
                <span className="text-[11px] text-[#9B9A97]">
                  Hover or click any cell for plain-English proof
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 text-[10.5px] text-[#9B9A97]">
              {LEGEND_ITEMS.map((item) => (
                <span key={item.status} className="inline-flex items-center gap-1.5">
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                      CELL_STYLES[item.status]
                    }`}
                  >
                    {item.status}
                  </span>
                  <span>{item.desc}</span>
                </span>
              ))}
            </div>
            <p className="text-[10.5px] text-[#6E6D6A]">
              PASS indicates zero mapped rule triggers in observed telemetry (not formal out-of-band certification); suggested fixes are advisory only and never auto-executed.
            </p>
          </div>

          {orderedWorkloads.length === 0 ? (
            <div className="px-6 py-12 text-center">
              <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-xl border border-white/[0.08] bg-[#252525] text-[#9B9A97]">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <h3 className="mt-3 text-sm font-semibold text-[#F0F0EF]">
                No workloads match the current cloud filter
              </h3>
              <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-[#9B9A97]">
                Switch the cloud scope filter in the top strip to <span className="font-semibold text-[#E6E6E5]">All</span> or connect another cloud provider to compare workloads across OWASP Agentic, OWASP LLM, and MITRE ATLAS controls.
              </p>
            </div>
          ) : (
            <div
              ref={tableScrollRef}
              onScroll={() => {
                setHoveredCell(null)
                updateScrollHints()
              }}
              className="overflow-x-auto scroll-smooth"
            >
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  {/* Group Header Row */}
                  <tr className="border-b border-white/[0.08] bg-[#151515]">
                    <th className="sticky left-0 z-20 w-[192px] min-w-[184px] border-r border-white/[0.08] bg-zinc-950/95 px-2.5 py-2 text-[10.5px] font-semibold uppercase tracking-wide text-[#9B9A97] backdrop-blur-sm">
                      Framework Control
                    </th>
                    {risky.length > 0 && (
                      <th
                        colSpan={risky.length}
                        className="border-r border-white/[0.08] bg-[#251C1D] px-1 py-2 text-center text-[10.5px] font-semibold uppercase tracking-wide text-[#FF7369]"
                      >
                        RISKY ({risky.length})
                      </th>
                    )}
                    {orderedSafeAndNative.length > 0 && (
                      <th
                        colSpan={orderedSafeAndNative.length}
                        className="bg-[#1B2522] px-1 py-2 text-center text-[10.5px] font-semibold uppercase tracking-wide text-[#4DAB9A]"
                      >
                        SAFE & INFRA ({orderedSafeAndNative.length})
                      </th>
                    )}
                  </tr>

                  {/* Workload Column Headers */}
                  <tr className="border-b border-white/[0.08] bg-[#151515]">
                    <th className="sticky left-0 z-20 w-[192px] min-w-[184px] border-r border-white/[0.08] bg-zinc-950/95 px-2.5 py-2 text-[10.5px] font-medium text-[#6E6D6A] backdrop-blur-sm">
                      Control ID & Requirement
                    </th>
                    {orderedWorkloads.map((w, idx) => {
                      const isLastRisky =
                        idx === risky.length - 1 && orderedSafeAndNative.length > 0
                      return (
                        <th
                          key={w.id}
                          className={`min-w-[86px] px-1 py-2 text-center align-top ${
                            isLastRisky ? 'border-r border-white/[0.08]' : ''
                          }`}
                        >
                          <button
                            type="button"
                            onClick={() => onSelectWorkload?.(w.id)}
                            title={w.name}
                            className="mx-auto flex max-w-[88px] flex-col items-center gap-1 rounded-lg px-0.5 py-0.5 hover:bg-[#252525]"
                          >
                            <CloudBadge
                              cloud={getWorkloadCloud(w)}
                              className="!px-1 !py-0 !text-[8.5px]"
                            />
                            <span className="w-full truncate font-sans text-[11px] font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                              {getCompactSlug(w.name)}
                            </span>
                            <div className="flex items-center gap-1">
                              <span className="text-[9.5px] font-medium text-[#9B9A97]">
                                {getShortArchLabel(w)}
                              </span>
                              <span
                                className={`rounded-full border px-1.5 py-0.5 text-[9px] font-semibold tabular-nums ${getRiskBadgeTone(
                                  w.risk_level
                                )}`}
                              >
                                {w.risk_score}
                              </span>
                            </div>
                          </button>
                        </th>
                      )
                    })}
                  </tr>
                </thead>

                <tbody className="divide-y divide-white/[0.06]">
                  {visibleMatrix.map((ctrl, rowIdx) => {
                    const fwMeta = FRAMEWORK_CARDS.find((c) => c.key === ctrl.framework)
                    const prevCtrl = rowIdx > 0 ? visibleMatrix[rowIdx - 1] : null
                    const showFrameworkHeader =
                      frameworkFilter === 'ALL' && (!prevCtrl || prevCtrl.framework !== ctrl.framework)

                    return (
                      <React.Fragment key={`${ctrl.framework}-${ctrl.control_id}`}>
                        {showFrameworkHeader && (
                          <tr className="border-y border-white/[0.08] bg-[#151515]">
                            <td
                              colSpan={1 + orderedWorkloads.length}
                              className="px-2.5 py-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-[#9B9A97]"
                            >
                              <span className="sticky left-2.5 inline-block">
                                {FRAMEWORK_GROUP_LABELS[ctrl.framework] || ctrl.framework}
                              </span>
                            </td>
                          </tr>
                        )}
                        <tr className="transition hover:bg-[#252525]/60">
                          <td className="sticky left-0 z-10 w-[192px] min-w-[184px] border-r border-white/[0.08] bg-zinc-950/95 px-2.5 py-2 backdrop-blur-sm">
                            <div className="flex items-center gap-1.5">
                              <span
                                className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                  fwMeta?.pillTone ||
                                  'border-white/[0.08] bg-[#252525] text-[#9B9A97]'
                                }`}
                              >
                                {fwMeta?.shortLabel || ctrl.framework}
                              </span>
                              <span className="font-mono text-[11px] font-bold text-[#F0F0EF]">
                                {ctrl.control_id}
                              </span>
                            </div>
                            <div className="mt-0.5 text-[11px] font-medium leading-snug text-[#E6E6E5]">
                              {ctrl.name}
                            </div>
                          </td>

                          {orderedWorkloads.map((w, idx) => {
                            const cell = evaluateWorkloadControlCell(w, ctrl)
                            const isFocused =
                              focusedControl?.control_id === ctrl.control_id &&
                              focusedControl?.framework === ctrl.framework &&
                              focusedWorkload?.id === w.id
                            const isLastRisky =
                              idx === risky.length - 1 && orderedSafeAndNative.length > 0

                            return (
                              <td
                                key={`${ctrl.control_id}-${w.id}`}
                                className={`px-1 py-2 text-center ${
                                  isLastRisky ? 'border-r border-white/[0.08]' : ''
                                }`}
                              >
                                <button
                                  type="button"
                                  onMouseEnter={(e) => handleCellHover(e, ctrl, w, cell)}
                                  onFocus={(e) => handleCellHover(e, ctrl, w, cell)}
                                  onMouseLeave={() => setHoveredCell(null)}
                                  onBlur={() => setHoveredCell(null)}
                                  onClick={() => {
                                    setFocusedCell({
                                      framework: ctrl.framework,
                                      controlId: ctrl.control_id,
                                      workloadId: w.id,
                                    })
                                    onSelectWorkload?.(w.id)
                                  }}
                                  className={`inline-flex min-w-[50px] items-center justify-center rounded-lg border px-1 py-1 font-mono text-[10px] font-semibold whitespace-nowrap transition ${
                                    CELL_STYLES[cell.status] || CELL_STYLES.PASS
                                  } ${
                                    isFocused
                                      ? 'ring-2 ring-[#E6E6E5]/80 ring-offset-1 ring-offset-[#202020]'
                                      : ''
                                  }`}
                                >
                                  {cell.status}
                                </button>
                              </td>
                            )
                          })}
                        </tr>
                      </React.Fragment>
                    )
                  })}
                </tbody>

                <tfoot className="border-t border-white/[0.08] bg-[#151515]">
                  <tr>
                    <td className="sticky left-0 z-10 border-r border-white/[0.08] bg-zinc-950/95 px-2.5 py-2.5 text-[11px] font-semibold text-[#F0F0EF] backdrop-blur-sm">
                      Summary ({visibleMatrix.length})
                    </td>
                    {orderedWorkloads.map((w, idx) => {
                      const failed = workloadFailTotals[w.id] ?? 0
                      const isLastRisky =
                        idx === risky.length - 1 && orderedSafeAndNative.length > 0
                      return (
                        <td
                          key={`sum-${w.id}`}
                          className={`px-1 py-2.5 text-center ${
                            isLastRisky ? 'border-r border-white/[0.08]' : ''
                          }`}
                        >
                          <div className="flex flex-col items-center gap-1">
                            <span
                              className={`font-sans text-[10.5px] font-semibold tabular-nums ${
                                failed > 0 ? 'text-[#FF7369]' : 'text-[#4DAB9A]'
                              }`}
                            >
                              {failed > 0 ? `${failed} failed` : '0 failed'}
                            </span>
                            <button
                              type="button"
                              onClick={() => onOpenXray?.(w.id)}
                              className="rounded-md border border-white/[0.10] bg-[#2F2F2F] px-2 py-0.5 text-[10px] font-semibold text-[#E6E6E5] hover:bg-[#3A3A39]"
                            >
                              X-Ray →
                            </button>
                          </div>
                        </td>
                      )
                    })}
                  </tr>
                </tfoot>
              </table>
            </div>
          )}
        </div>

        {/* Right: Always-Visible Sticky Selected Cell Proof Inspector */}
        {focusedControl && focusedWorkload && (
          <aside data-tour="benchmark-proof-card" className="studio-card w-full shrink-0 rounded-2xl p-4 lg:sticky lg:top-[104px] lg:w-[316px] xl:w-[324px]">
            <div className="flex items-center justify-between gap-2 border-b border-white/[0.07] pb-3">
              <span className="text-[11px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                Selected Cell Proof
              </span>
              <div className="flex items-center gap-1.5">
                {focusedEvaluation.status !== 'N/A' && focusedEvaluation.status !== 'PASS' && (
                  <FindingTypeBadge findingType={focusedEvaluation.findingType} />
                )}
                <span
                  className={`rounded-md border px-2 py-0.5 font-mono text-[10.5px] font-semibold ${
                    CELL_STYLES[focusedEvaluation.status] || CELL_STYLES.PASS
                  }`}
                >
                  {focusedEvaluation.status}
                </span>
              </div>
            </div>

            <div className="mt-3 space-y-1.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-mono text-xs font-bold text-[#F0F0EF]">
                  {focusedControl.control_id}
                </span>
                <span className="text-xs font-semibold text-[#E6E6E5]">
                  {focusedControl.name}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <CloudBadge cloud={getWorkloadCloud(focusedWorkload)} />
                <span className="font-sans text-xs font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                  {focusedWorkload.name}
                </span>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                    isRiskyWorkload(focusedWorkload)
                      ? 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                      : 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
                  }`}
                >
                  {isRiskyWorkload(focusedWorkload) ? 'RISKY' : 'SAFE / INFRA'}
                </span>
              </div>
              <p className="text-[11px] text-[#6E6D6A]">
                {formatKindLabel(focusedWorkload)} · Risk score {focusedWorkload.risk_score}/100
              </p>
            </div>

            <div className="mt-3.5 space-y-3">
              {/* 1. What this rule checks */}
              {focusedEvaluation.whatItChecks && (
                <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3 text-xs">
                  <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                    What {focusedControl.control_id} checks
                  </div>
                  <p className="mt-1 leading-relaxed text-[#E6E6E5]">
                    {focusedEvaluation.whatItChecks}
                  </p>
                </div>
              )}

              {/* 2. What broke / Verdict & Triggered Rules */}
              <div
                className={`rounded-xl border p-3 text-xs ${
                  focusedEvaluation.status === 'NO LOGS'
                    ? 'border-[#F2C94C]/25 bg-[#29231A]'
                    : focusedEvaluation.status === 'N/A'
                      ? 'border-white/[0.08] bg-[#252525]'
                      : focusedEvaluation.status === 'PASS'
                        ? 'border-[#4DAB9A]/22 bg-[#1B2825]'
                        : 'border-[#FF7369]/22 bg-[#2A1D1E]'
                }`}
              >
                <div className="flex items-center gap-1.5 font-semibold text-[#F0F0EF]">
                  {focusedEvaluation.status === 'NO LOGS' ? (
                    <EyeOff className="h-3.5 w-3.5 shrink-0 text-[#F2C94C]" />
                  ) : focusedEvaluation.status === 'N/A' ? (
                    <Info className="h-3.5 w-3.5 shrink-0 text-[#9B9A97]" />
                  ) : focusedEvaluation.status === 'PASS' ? (
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#4DAB9A]" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#FF7369]" />
                  )}
                  <span>{getInspectorTitle(focusedEvaluation.status, focusedWorkload.name)}</span>
                </div>
                <p className="mt-1.5 leading-relaxed text-[#E6E6E5]">
                  {focusedEvaluation.reason || focusedEvaluation.shortWhy}
                </p>

                {Array.isArray(focusedEvaluation.matchingFindings) &&
                  focusedEvaluation.matchingFindings.length > 0 && (
                    <div className="mt-2.5 flex flex-wrap items-center gap-1.5 border-t border-white/[0.08] pt-2">
                      <span className="text-[10px] font-medium text-[#9B9A97]">
                        Triggered rule(s):
                      </span>
                      {focusedEvaluation.matchingFindings.map((f) => (
                        <span
                          key={f.rule_id}
                          title={f.title}
                          className="rounded border border-white/[0.10] bg-[#191919] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#F0F0EF]"
                        >
                          {f.rule_id}
                        </span>
                      ))}
                    </div>
                  )}
              </div>

              {/* 3. How to fix it + Two-Tier Advisory Remediation */}
              {(focusedEvaluation.remedyExplain || focusedEvaluation.remediationCli) && (
                <div className="space-y-2.5 rounded-xl border border-white/[0.08] bg-[#161616] p-3">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[#529CCA]">
                    <Terminal className="h-3.5 w-3.5 shrink-0" />
                    <span>How to fix it</span>
                  </div>

                  {focusedEvaluation.remedyExplain && (
                    <p className="text-xs leading-relaxed text-[#E6E6E5]">
                      {focusedEvaluation.remedyExplain}
                    </p>
                  )}

                  <AssistedRemediationPanel
                    workloadId={focusedWorkload.id}
                    workload={focusedWorkload}
                    cloud={getWorkloadCloud(focusedWorkload)}
                    ruleId={focusedEvaluation.finding?.rule_id || ''}
                    controlId={focusedControl.control_id || ''}
                    remediationCli={focusedEvaluation.remediationCli}
                    remediationKind={focusedEvaluation.remediationKind}
                    passed={focusedEvaluation.status === 'PASS' || focusedEvaluation.status === 'N/A'}
                  />
                </div>
              )}

              <button
                type="button"
                onClick={() => onOpenXray?.(focusedWorkload.id)}
                className="flex w-full items-center justify-center rounded-xl bg-[#E6E6E5] px-3.5 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0]"
              >
                Inspect Spans & Logs in Step 3 →
              </button>
            </div>
          </aside>
        )}
      </div>

      {/* Floating Fixed Hover Explanation Tooltip */}
      {hoveredCell && tooltipStyle && (
        <div
          role="tooltip"
          style={tooltipStyle}
          className="pointer-events-none fixed z-50 rounded-xl border border-white/[0.14] bg-[#161616] px-3 py-2 text-left text-[11px] shadow-xl"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="truncate font-mono text-[10.5px] font-semibold text-[#F0F0EF]">
              {hoveredCell.controlId} × {getCompactSlug(hoveredCell.workloadName)}
            </span>
            <span
              className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                CELL_STYLES[hoveredCell.status] || CELL_STYLES.PASS
              }`}
            >
              {hoveredCell.status}
            </span>
          </div>
          <p className="mt-1 leading-snug text-[#E6E6E5]">{hoveredCell.shortWhy}</p>
        </div>
      )}
    </div>
  )
}
