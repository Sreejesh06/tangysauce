import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import gsap from 'gsap'
import { Flip } from 'gsap/Flip'
import {
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  GripVertical,
  RotateCcw,
  Terminal,
} from 'lucide-react'
import { useMotion } from '../../motion/MotionProvider'
import { LottieSignal } from '../shared/CardArtworks'

gsap.registerPlugin(Flip)

const STORAGE_KEY = 'tangysauce_remediation_kanban_v1'

const COLUMNS = [
  {
    id: 'triage',
    title: 'Needs triage',
    subtitle: 'Flagged by live telemetry',
    headerClass: 'wash-rose border-rose-200/80',
    dotClass: 'bg-rose-500',
  },
  {
    id: 'in_progress',
    title: 'In remediation',
    subtitle: 'CLI or RBAC fix underway',
    headerClass: 'wash-sky border-sky-200/80',
    dotClass: 'bg-sky-600',
  },
  {
    id: 'resolved',
    title: 'Verified resolved',
    subtitle: 'Mitigation confirmed',
    headerClass: 'wash-mint border-emerald-200/80',
    dotClass: 'bg-emerald-600',
  },
]

const SEVERITY_PILL = {
  CRITICAL: 'bg-rose-50 text-rose-700 border-rose-200',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
  MEDIUM: 'bg-amber-50 text-amber-800 border-amber-200',
  SAFE: 'bg-emerald-50 text-emerald-700 border-emerald-200',
}

const FRAMEWORKS = [
  { key: 'ALL', label: 'All frameworks' },
  { key: 'OWASP_ASI', label: 'OWASP Agentic 2026' },
  { key: 'OWASP_LLM', label: 'OWASP LLM 2025' },
  { key: 'MITRE_ATLAS', label: 'MITRE ATLAS' },
]

function loadSavedStatus() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
  } catch {
    return {}
  }
}

export default function RemediationBoard({
  posture,
  workloadFilter = 'ALL',
  onChangeWorkloadFilter,
  onSelectWorkload,
  onCardMoved,
  resetSignal = 0,
}) {
  const { prefersReducedMotion } = useMotion()
  const [statusMap, setStatusMap] = useState(loadSavedStatus)
  const [draggedKey, setDraggedKey] = useState('')
  const [dragOverCol, setDragOverCol] = useState('')
  const [copiedKey, setCopiedKey] = useState('')
  const [matrixFilter, setMatrixFilter] = useState('ALL')

  const matrixGridRef = useRef(null)
  const matrixFlipRef = useRef(null)

  useEffect(() => {
    if (resetSignal > 0) {
      setStatusMap({})
    }
  }, [resetSignal])

  const workloads = posture?.workloads || []
  const matrix = posture?.framework_matrix || []

  const allCards = useMemo(() => {
    const cards = []
    for (const w of workloads) {
      for (const f of w.findings || []) {
        if (f.passed) continue
        const key = `${w.id}::${f.rule_id}`
        cards.push({
          key,
          workloadId: w.id,
          workloadName: w.name,
          riskLevel: w.risk_level,
          finding: f,
          status: statusMap[key] || 'triage',
        })
      }
    }
    return cards
  }, [workloads, statusMap])

  const visibleCards = useMemo(() => {
    if (!workloadFilter || workloadFilter === 'ALL') return allCards
    return allCards.filter((c) => c.workloadId === workloadFilter)
  }, [allCards, workloadFilter])

  const resolvedCount = visibleCards.filter((c) => c.status === 'resolved').length
  const totalCount = visibleCards.length
  const progressPct = totalCount > 0 ? Math.round((resolvedCount / totalCount) * 100) : 0

  const moveCard = (cardKey, targetStatus) => {
    setStatusMap((prev) => {
      const next = { ...prev, [cardKey]: targetStatus }
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(next))
      } catch {
        // Ignore storage errors
      }
      return next
    })
    onCardMoved?.(cardKey, targetStatus)
  }

  const resetKanban = () => {
    setStatusMap({})
    try {
      localStorage.removeItem(STORAGE_KEY)
    } catch {
      // Ignore storage errors
    }
  }

  const copyCli = (key, cmd) => {
    navigator.clipboard?.writeText(cmd)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(''), 1500)
  }

  const visibleMatrix = useMemo(() => {
    if (matrixFilter === 'ALL') return matrix
    return matrix.filter((m) => m.framework === matrixFilter)
  }, [matrix, matrixFilter])

  const handleMatrixFilter = (nextKey) => {
    if (nextKey === matrixFilter) return
    if (!prefersReducedMotion && matrixGridRef.current) {
      const tiles = matrixGridRef.current.querySelectorAll('[data-matrix-id]')
      if (tiles.length > 0) {
        matrixFlipRef.current = Flip.getState(tiles)
      }
    }
    setMatrixFilter(nextKey)
  }

  useLayoutEffect(() => {
    if (!matrixFlipRef.current) return
    const state = matrixFlipRef.current
    matrixFlipRef.current = null
    if (prefersReducedMotion || !matrixGridRef.current) return

    const targets = matrixGridRef.current.querySelectorAll('[data-matrix-id]')
    if (targets.length === 0) return

    Flip.from(state, {
      targets,
      duration: 0.35,
      ease: 'power2.out',
      stagger: 0.02,
      simple: true,
      clearProps: 'transform',
    })
  }, [matrixFilter, prefersReducedMotion])

  return (
    <div className="space-y-6">
      {/* Step Header + Progress Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#E7E1D8] bg-white/90 px-4 py-3 shadow-xs">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="rounded-full bg-[#E8F4EE] px-2.5 py-0.5 text-xs font-medium text-[#22624C]">
            Step 3 of 3 · Remediate
          </span>
          <span className="text-xs text-[#5C564F]">
            Drag finding cards across columns or use quick-move buttons, then copy Azure CLI fixes.
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {resolvedCount > 0 && (
            <div className="flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-xs font-medium text-emerald-700">
              <LottieSignal src="/lottie/shield-verified.json" loop={false} size={18} />
              <span className="tabular-nums">{resolvedCount} verified</span>
            </div>
          )}
          <div className="flex items-center gap-2">
            <div className="h-2 w-28 overflow-hidden rounded-full bg-[#ECE6DC]">
              <div
                className="h-full rounded-full bg-[#2E8B6E] transition-all duration-300"
                style={{ width: `${progressPct}%` }}
              />
            </div>
            <span className="font-mono text-xs font-semibold text-[#1A1816] tabular-nums">
              {resolvedCount}/{totalCount}
            </span>
          </div>
          <button
            type="button"
            onClick={resetKanban}
            className="inline-flex items-center gap-1 rounded-lg border border-[#E4DDD3] bg-[#FAF8F5] px-2.5 py-1 text-xs font-medium text-[#534D46] hover:bg-[#F1ECE3]"
          >
            <RotateCcw className="h-3 w-3" /> Reset board
          </button>
        </div>
      </div>

      {/* Workload Filter Pills */}
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="mr-1 text-xs font-medium text-[#6B645C]">Filter by workload:</span>
        <button
          type="button"
          onClick={() => onChangeWorkloadFilter('ALL')}
          className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
            workloadFilter === 'ALL'
              ? 'border-[#1A1816] bg-[#1A1816] text-white'
              : 'border-[#E5DFD5] bg-white text-[#534D46] hover:bg-[#FAF8F5]'
          }`}
        >
          All workloads ({allCards.length})
        </button>
        {workloads
          .filter((w) => (w.findings || []).some((f) => !f.passed))
          .map((w) => {
            const count = allCards.filter((c) => c.workloadId === w.id).length
            const active = workloadFilter === w.id
            return (
              <button
                key={w.id}
                type="button"
                onClick={() => onChangeWorkloadFilter(w.id)}
                className={`rounded-full border px-3 py-1 font-mono text-[11px] font-medium transition tabular-nums ${
                  active
                    ? 'border-[#C65B2B] bg-[#FDF4EC] text-[#9A421E]'
                    : 'border-[#E5DFD5] bg-white text-[#534D46] hover:bg-[#FAF8F5]'
                }`}
              >
                {w.name} ({count})
              </button>
            )
          })}
      </div>

      {/* 3-Column Draggable Pastel Kanban Playbook */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {COLUMNS.map((col) => {
          const colCards = visibleCards.filter((c) => c.status === col.id)
          const isDropTarget = dragOverCol === col.id

          return (
            <section
              key={col.id}
              onDragOver={(e) => {
                e.preventDefault()
                if (dragOverCol !== col.id) setDragOverCol(col.id)
              }}
              onDragLeave={() => {
                if (dragOverCol === col.id) setDragOverCol('')
              }}
              onDrop={(e) => {
                e.preventDefault()
                const key = e.dataTransfer.getData('text/plain') || draggedKey
                if (key) moveCard(key, col.id)
                setDraggedKey('')
                setDragOverCol('')
              }}
              className={`flex min-h-[340px] flex-col rounded-2xl border bg-[#FAF8F5] p-3 transition ${
                isDropTarget
                  ? 'border-[#C65B2B] ring-2 ring-[#C65B2B]/20'
                  : 'border-[#E7E1D8]'
              }`}
            >
              <div className={`${col.headerClass} rounded-xl border px-3.5 py-2.5`}>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className={`h-2 w-2 rounded-full ${col.dotClass}`} />
                    <h3 className="text-xs font-semibold text-[#1A1816]">{col.title}</h3>
                  </div>
                  <span className="rounded-full bg-white/80 px-2 py-0.5 font-mono text-[11px] font-semibold text-[#1A1816] tabular-nums">
                    {colCards.length}
                  </span>
                </div>
                <p className="mt-0.5 text-[11px] text-[#5C564F]">{col.subtitle}</p>
              </div>

              <div className="mt-3 flex-1 space-y-2.5">
                {colCards.length === 0 ? (
                  <div className="flex h-32 items-center justify-center rounded-xl border border-dashed border-[#DDD5C9] px-4 text-center text-xs text-[#8A8279]">
                    Drop a finding card here or use quick-move actions.
                  </div>
                ) : (
                  colCards.map((card) => {
                    const f = card.finding
                    const isResolved = col.id === 'resolved'

                    return (
                      <article
                        key={card.key}
                        draggable
                        data-cursor-label="Drag card"
                        data-cursor-tone={isResolved ? 'mint' : 'apricot'}
                        onDragStart={(e) => {
                          setDraggedKey(card.key)
                          e.dataTransfer.effectAllowed = 'move'
                          e.dataTransfer.setData('text/plain', card.key)
                        }}
                        onDragEnd={() => {
                          setDraggedKey('')
                          setDragOverCol('')
                        }}
                        className={`cursor-grab rounded-xl border bg-white p-3.5 shadow-xs transition active:cursor-grabbing ${
                          isResolved
                            ? 'border-emerald-200 bg-emerald-50/35'
                            : 'border-[#E5DFD5] hover:border-[#CFC6BA]'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-1.5">
                            <GripVertical className="h-3.5 w-3.5 shrink-0 text-[#A79E94]" />
                            <button
                              type="button"
                              onClick={() => onSelectWorkload(card.workloadId)}
                              className="font-mono text-[11px] font-semibold text-[#9A421E] hover:underline"
                            >
                              {card.workloadName}
                            </button>
                          </div>

                          <div className="flex items-center gap-1.5">
                            {isResolved && (
                              <LottieSignal src="/lottie/shield-verified.json" loop={false} size={18} />
                            )}
                            <span
                              className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                                SEVERITY_PILL[isResolved ? 'SAFE' : f.severity] || SEVERITY_PILL.HIGH
                              }`}
                            >
                              {isResolved ? 'Verified' : f.severity}
                            </span>
                          </div>
                        </div>

                        <h4 className="mt-2 text-xs font-semibold leading-snug text-[#1A1816]">
                          {f.title}
                        </h4>
                        <p className="mt-1 text-[11px] leading-relaxed text-[#5C564F]">
                          {f.evidence}
                        </p>

                        {/* OWASP & MITRE Badges */}
                        <div className="mt-2.5 flex flex-wrap gap-1">
                          {(f.owasp_agentic || []).map((id) => (
                            <span
                              key={id}
                              className="rounded-md border border-orange-200 bg-orange-50 px-1.5 py-0.5 font-mono text-[10px] text-orange-800"
                            >
                              OWASP {id}
                            </span>
                          ))}
                          {(f.owasp_llm || []).map((id) => (
                            <span
                              key={id}
                              className="rounded-md border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] text-sky-800"
                            >
                              OWASP {id}
                            </span>
                          ))}
                          {(f.mitre_atlas || []).map((id) => (
                            <span
                              key={id}
                              className="rounded-md border border-violet-200 bg-violet-50 px-1.5 py-0.5 font-mono text-[10px] text-violet-800"
                            >
                              ATLAS {id}
                            </span>
                          ))}
                        </div>

                        {/* Copyable Azure CLI Remediation */}
                        {f.remediation_cli && (
                          <div className="mt-2.5 flex items-center justify-between gap-2 rounded-lg border border-[#EAE4DB] bg-[#FAF8F5] px-2.5 py-1.5">
                            <div className="flex min-w-0 items-center gap-1.5 font-mono text-[10.5px] text-[#3C3732]">
                              <Terminal className="h-3.5 w-3.5 shrink-0 text-[#2C6C94]" />
                              <span className="truncate">{f.remediation_cli}</span>
                            </div>
                            <button
                              type="button"
                              onClick={() => copyCli(card.key, f.remediation_cli)}
                              className="inline-flex shrink-0 items-center gap-1 rounded-md border border-[#E0D8CE] bg-white px-2 py-0.5 text-[10px] font-medium text-[#3C3732] hover:bg-[#F3EFE8]"
                              title="Copy Azure CLI command"
                            >
                              {copiedKey === card.key ? (
                                <>
                                  <Check className="h-3 w-3 text-[#2E8B6E]" /> Copied
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3" /> Copy
                                </>
                              )}
                            </button>
                          </div>
                        )}

                        {/* Accessible Quick-Move Controls */}
                        <div className="mt-3 flex flex-wrap items-center justify-end gap-1.5 border-t border-[#F1ECE4] pt-2.5">
                          {col.id === 'triage' && (
                            <>
                              <button
                                type="button"
                                onClick={() => moveCard(card.key, 'in_progress')}
                                className="rounded-lg border border-[#CFE0EC] bg-[#EEF6FB] px-2.5 py-1 text-[11px] font-semibold text-[#245A7A] hover:bg-[#DFEFF9]"
                              >
                                Start fix
                              </button>
                              <button
                                type="button"
                                onClick={() => moveCard(card.key, 'resolved')}
                                className="rounded-lg border border-[#CBE0D6] bg-[#EDF7F2] px-2.5 py-1 text-[11px] font-semibold text-[#236A52] hover:bg-[#DCF0E6]"
                              >
                                Mark verified
                              </button>
                            </>
                          )}
                          {col.id === 'in_progress' && (
                            <>
                              <button
                                type="button"
                                onClick={() => moveCard(card.key, 'triage')}
                                className="rounded-lg border border-[#E4DDD3] bg-[#FAF8F5] px-2.5 py-1 text-[11px] font-medium text-[#5C564F] hover:bg-[#EFEAE1]"
                              >
                                Back to triage
                              </button>
                              <button
                                type="button"
                                onClick={() => moveCard(card.key, 'resolved')}
                                className="rounded-lg border border-[#CBE0D6] bg-[#EDF7F2] px-2.5 py-1 text-[11px] font-semibold text-[#236A52] hover:bg-[#DCF0E6]"
                              >
                                Mark verified
                              </button>
                            </>
                          )}
                          {col.id === 'resolved' && (
                            <button
                              type="button"
                              onClick={() => moveCard(card.key, 'in_progress')}
                              className="rounded-lg border border-[#E4DDD3] bg-white px-2.5 py-1 text-[11px] font-medium text-[#5C564F] hover:bg-[#FAF8F5]"
                            >
                              Reopen
                            </button>
                          )}
                        </div>
                      </article>
                    )
                  })
                )}
              </div>
            </section>
          )
        })}
      </div>

      {/* Filterable MITRE ATLAS & OWASP Compliance Matrix */}
      <section className="rounded-2xl border border-[#E7E1D8] bg-white/95 p-5 shadow-sm">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-[#1A1816]">
              MITRE ATLAS & OWASP compliance matrix
            </h2>
            <p className="text-xs text-[#6B645C]">
              Click any failing control tile to inspect the offending workload in Behavior X-Ray.
            </p>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {FRAMEWORKS.map((fw) => {
              const active = matrixFilter === fw.key
              return (
                <button
                  key={fw.key}
                  type="button"
                  onClick={() => handleMatrixFilter(fw.key)}
                  className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
                    active
                      ? 'border-[#1A1816] bg-[#1A1816] text-white'
                      : 'border-[#E5DFD5] bg-[#FAF8F5] text-[#534D46] hover:bg-[#EFEAE1]'
                  }`}
                >
                  {fw.label}
                </button>
              )
            })}
          </div>
        </div>

        <div ref={matrixGridRef} className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {visibleMatrix.map((ctrl) => {
            const isFail = ctrl.status === 'FAIL'
            const tileId = `${ctrl.framework}-${ctrl.control_id}`
            return (
              <button
                key={tileId}
                type="button"
                data-matrix-id={tileId}
                onClick={() => {
                  if (ctrl.failing_workloads?.length > 0) {
                    onSelectWorkload(ctrl.failing_workloads[0])
                  }
                }}
                className={`rounded-xl border p-3.5 text-left transition ${
                  isFail
                    ? 'wash-rose border-rose-200 hover:border-rose-300'
                    : 'wash-mint border-emerald-200/80'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-[#1A1816]">
                    {ctrl.control_id}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold tabular-nums ${
                      isFail
                        ? 'border-rose-200 bg-white/85 text-rose-700'
                        : 'border-emerald-200 bg-white/85 text-emerald-700'
                    }`}
                  >
                    {isFail ? (
                      `${ctrl.failing_workloads.length} fail`
                    ) : (
                      <>
                        <CheckCircle2 className="h-3 w-3" /> Pass
                      </>
                    )}
                  </span>
                </div>

                <div className="mt-1.5 text-xs font-semibold text-[#1A1816]">{ctrl.name}</div>

                <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] text-[#5C564F]">
                  <span className="truncate">
                    {isFail
                      ? `Flagged: ${ctrl.failing_workloads.join(', ')}`
                      : 'All active workloads compliant'}
                  </span>
                  {isFail && <ArrowRight className="h-3 w-3 shrink-0 text-rose-700" />}
                </div>
              </button>
            )
          })}
        </div>
      </section>
    </div>
  )
}
