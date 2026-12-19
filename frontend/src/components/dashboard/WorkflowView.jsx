import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  ChevronDown,
  ChevronUp,
  ClipboardList,
  Clock,
  Eye,
  EyeOff,
  Loader2,
  Play,
  RotateCcw,
  Wrench,
} from 'lucide-react'
import {
  CLOUD_META,
  CLOUD_ORDER,
  CloudBadge,
  EvidenceList,
  SectionCard,
  Stepper,
  StatusPill,
  useApi,
} from '../shared/ui'
import {
  formatEnumLabel,
  formatGovernanceReason,
  formatGovernanceState,
  formatGraceTimeRemaining,
  getGovernanceBadgeStyle,
  getWorkloadCloud,
  normalizeGovernanceState,
  resolveRawGovernanceStatus,
  resolveSlaHours,
} from '../../utils/postureAdapter'

function isManuallyFlaggedShadow(item) {
  const gov = String(item?.governance_state || '').trim().toUpperCase()
  const reason = String(item?.shadow_reason || '').trim().toUpperCase()
  return gov === 'SHADOW' && reason === 'MANUALLY_FLAGGED'
}

const STATE_TONE = {
  DISCOVERED: 'text-[#9B9A97]',
  CLASSIFIED: 'text-[#529CCA]',
  OWNER_ASSIGNED: 'text-[#9A6DD7]',
  APPROVED: 'text-[#4DAB9A]',
  SHADOW: 'text-[#FF7369]',
  REJECTED: 'text-[#FF7369]',
  REMEDIATING: 'text-[#FFA344]',
  VERIFIED: 'text-[#4DAB9A]',
  RETIRED: 'text-[#6E6D6A]',
}

const SUBTABS = [
  ['board', 'Lifecycle'],
  ['remediation', 'Remediation'],
  ['pipeline', 'Scan pipeline'],
]

const STEP_LABELS = {
  advice: 'Advice',
  plan: 'Control plan',
  dry_run: 'Dry run',
  confirm: 'Confirm',
  verify: 'Verify',
}

function normalizeCloud(value) {
  const key = String(value || 'all').toLowerCase()
  return CLOUD_ORDER.includes(key) ? key : 'all'
}

function formatDateTime(iso) {
  if (!iso) return '—'
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return String(iso)
  return dt.toLocaleString()
}

async function parseResponseSafe(res) {
  const contentType = String(res.headers?.get?.('content-type') || '').toLowerCase()
  if (contentType.includes('application/json')) {
    try {
      const json = await res.json()
      return { ok: res.ok, status: res.status, json, text: '' }
    } catch {
      return { ok: res.ok, status: res.status, json: null, text: `HTTP ${res.status}` }
    }
  }
  try {
    const raw = await res.text()
    const trimmed = String(raw || '').trim()
    if (trimmed) {
      try {
        return { ok: res.ok, status: res.status, json: JSON.parse(trimmed), text: '' }
      } catch {
        const cleaned = trimmed
          .replace(/<style[\s\S]*?<\/style>/gi, ' ')
          .replace(/<script[\s\S]*?<\/script>/gi, ' ')
          .replace(/<[^>]+>/g, ' ')
          .replace(/\s+/g, ' ')
          .trim()
        return { ok: res.ok, status: res.status, json: null, text: cleaned.slice(0, 180) }
      }
    }
  } catch {
    // Keep HTTP status fallback
  }
  return { ok: res.ok, status: res.status, json: null, text: `HTTP ${res.status}` }
}

function extractApiError(parsed) {
  const raw = parsed?.json?.detail ?? parsed?.json?.error ?? parsed?.json?.message
  if (raw) return typeof raw === 'string' ? raw : JSON.stringify(raw)
  if (parsed?.text) return `HTTP ${parsed.status}: ${parsed.text}`
  return `HTTP ${parsed?.status || 'error'}`
}

function computeStepperCurrent(steps, hasLiveDryRun) {
  const list = Array.isArray(steps) ? steps : []
  const byStep = Object.fromEntries(list.map((s) => [s?.step, s]))
  if (byStep.advice?.status !== 'ready') return 0
  if (byStep.plan?.status !== 'ready') return 1
  if (hasLiveDryRun) return 3
  if (byStep.confirm?.status === 'available' && byStep.dry_run?.status !== 'available') return 3
  return 2
}

function OwnerUnassignedPill() {
  return (
    <span className="inline-flex shrink-0 items-center rounded-md border border-[#F2C94C]/25 bg-[#2B251B] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#D8B96A]">
      owner unassigned
    </span>
  )
}

function Board({ posture, activeCloud, onChangeCloudFilter, selected, onSelect }) {
  const isFiltered = activeCloud !== 'all'
  const summaryUrl = isFiltered
    ? `/api/workflow/summary?cloud=${encodeURIComponent(activeCloud)}`
    : '/api/workflow/summary'
  const { data, error, loading, reload } = useApi(summaryUrl, [posture?.scanned_at])

  const [detail, setDetail] = useState(null)
  const [detailError, setDetailError] = useState('')
  const [form, setForm] = useState({ owner: '', note: '' })
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')
  const [hideEmpty, setHideEmpty] = useState(true)
  const detailAbortRef = useRef(null)
  const columnRefs = useRef({})

  const loadDetail = useCallback(async (id) => {
    if (detailAbortRef.current) {
      detailAbortRef.current.abort()
      detailAbortRef.current = null
    }
    if (!id) {
      setDetail(null)
      setDetailError('')
      return
    }
    const controller = new AbortController()
    detailAbortRef.current = controller
    setDetailError('')
    try {
      const res = await fetch(`/api/workflow/${encodeURIComponent(id)}`, {
        signal: controller.signal,
      })
      const parsed = await parseResponseSafe(res)
      if (controller.signal.aborted) return
      if (!parsed.ok) {
        setDetail(null)
        setDetailError(extractApiError(parsed))
      } else {
        setDetail(parsed.json || null)
      }
    } catch (e) {
      if (e?.name === 'AbortError' || controller.signal.aborted) return
      setDetail(null)
      setDetailError(String(e?.message || e))
    }
  }, [])

  const states = useMemo(
    () => (Array.isArray(data?.states) ? data.states : []),
    [data]
  )

  const cardsByState = useMemo(() => {
    const raw = data?.cards && typeof data.cards === 'object' ? data.cards : {}
    const out = {}
    for (const st of states) {
      const list = Array.isArray(raw[st]) ? raw[st] : []
      out[st] = isFiltered
        ? list.filter((c) => String(c?.cloud || 'azure').toLowerCase() === activeCloud)
        : list
    }
    return out
  }, [data, states, isFiltered, activeCloud])

  const allVisibleCardIds = useMemo(() => {
    const ids = new Set()
    for (const st of states) {
      for (const c of cardsByState[st] || []) {
        if (c?.workload_id) ids.add(c.workload_id)
      }
    }
    return ids
  }, [states, cardsByState])

  const effectiveSelected =
    selected && (!isFiltered || allVisibleCardIds.size === 0 || allVisibleCardIds.has(selected))
      ? selected
      : ''

  const selectedCard = useMemo(() => {
    if (!effectiveSelected) return null
    for (const st of states) {
      const hit = (cardsByState[st] || []).find((c) => c?.workload_id === effectiveSelected)
      if (hit) return hit
    }
    return null
  }, [effectiveSelected, states, cardsByState])

  useEffect(() => {
    loadDetail(effectiveSelected)
    return () => {
      if (detailAbortRef.current) {
        detailAbortRef.current.abort()
        detailAbortRef.current = null
      }
    }
  }, [effectiveSelected, loadDetail])

  const move = async (to) => {
    if (!effectiveSelected) return
    setBusy(true)
    setMsg('')
    try {
      const res = await fetch(`/api/workflow/${encodeURIComponent(effectiveSelected)}/transition`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to_state: to, owner: form.owner, note: form.note, actor: 'studio-user' }),
      })
      const parsed = await parseResponseSafe(res)
      if (!parsed.ok) {
        setMsg(extractApiError(parsed))
      } else {
        setDetail(parsed.json || null)
        setMsg(`Moved to ${to.replace(/_/g, ' ')}.`)
        setForm({ owner: '', note: '' })
        reload()
      }
    } catch (e) {
      setMsg(String(e?.message || e))
    } finally {
      setBusy(false)
    }
  }

  const totalCards = useMemo(
    () => states.reduce((acc, st) => acc + (cardsByState[st]?.length || 0), 0),
    [states, cardsByState]
  )

  const emptyCount = useMemo(
    () => states.filter((st) => (cardsByState[st]?.length || 0) === 0).length,
    [states, cardsByState]
  )

  const visibleStates = useMemo(() => {
    if (!hideEmpty || emptyCount === 0 || emptyCount === states.length) return states
    return states.filter((st) => (cardsByState[st]?.length || 0) > 0)
  }, [states, cardsByState, hideEmpty, emptyCount])

  const jumpToStage = (st) => {
    const isEmpty = (cardsByState[st]?.length || 0) === 0
    if (isEmpty && hideEmpty) {
      setHideEmpty(false)
      requestAnimationFrame(() => {
        columnRefs.current[st]?.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' })
      })
      return
    }
    columnRefs.current[st]?.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' })
  }

  if (loading && !data) {
    return (
      <div className="flex items-center gap-2 p-4 text-sm text-[#9B9A97]">
        <Loader2 className="h-4 w-4 animate-spin" />
        Loading lifecycle...
      </div>
    )
  }
  if (error) {
    return (
      <div className="studio-well rounded-xl p-4 text-sm text-[#FF7369]">
        Workflow unavailable ({error}).
      </div>
    )
  }
  if (!data || states.length === 0) {
    return (
      <div className="studio-well rounded-xl p-4 text-xs text-[#9B9A97]">
        No workflow states available yet. Run a scan to populate governance cards.
      </div>
    )
  }

  const detailState = String(detail?.state || '')
  const detailSla = detail?.sla || null
  const detailAllowed = Array.isArray(detail?.allowed_transitions) ? detail.allowed_transitions : []
  const detailEvents = Array.isArray(detail?.events) ? detail.events : []
  const detailShowOverdue = Boolean(detailSla?.is_overdue ?? detail?.is_sla_overdue)
  const detailGovSource = detail
    ? {
        governance_state: detail.governance_state || selectedCard?.governance_state || '',
        validation_status: detail.validation_status || selectedCard?.validation_status || '',
        shadow_reason: detail.shadow_reason || selectedCard?.shadow_reason || '',
        grace_reason: detail.grace_reason || selectedCard?.grace_reason || '',
        grace_ends_at: detail.grace_ends_at || selectedCard?.grace_ends_at || '',
        created_by_hint: detail.created_by_hint || selectedCard?.created_by_hint || '',
      }
    : null
  const detailSlaHours = resolveSlaHours(
    detailSla?.sla_hours ?? detail?.sla_hours ?? selectedCard?.sla_hours
  )
  const detailHasGovernance = Boolean(
    detailGovSource?.governance_state || detailGovSource?.validation_status
  )
  const detailRawGovernance = detailHasGovernance
    ? resolveRawGovernanceStatus(detailGovSource)
    : ''
  const detailCanonicalGovernance = detailRawGovernance
    ? normalizeGovernanceState(detailRawGovernance)
    : ''
  const detailFlaggedShadow = isManuallyFlaggedShadow(detailGovSource)
  const detailReasonLabel = formatGovernanceReason(
    detailGovSource?.shadow_reason,
    detailGovSource?.grace_reason,
    detailSlaHours
  )
  const detailGraceLeft =
    detailCanonicalGovernance === 'UNREGISTERED_IN_GRACE'
      ? formatGraceTimeRemaining(detailGovSource?.grace_ends_at)
      : ''

  return (
    <div className="space-y-3">
      {/* Stage-count jump rail + Hide Empty toggle (prevents Kanban silent clipping) */}
      <div className="studio-well flex flex-wrap items-center justify-between gap-2 rounded-xl px-3 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {states.map((st) => {
            const count = cardsByState[st]?.length || 0
            const hidden = hideEmpty && count === 0 && emptyCount < states.length
            return (
              <button
                key={st}
                type="button"
                onClick={() => jumpToStage(st)}
                title={
                  hidden
                    ? `Show and scroll to ${st.replace(/_/g, ' ')} stage`
                    : `Jump to ${st.replace(/_/g, ' ')} column`
                }
                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10.5px] font-medium transition ${
                  count > 0
                    ? 'border-white/[0.12] bg-[#252525] text-[#E6E6E5] hover:border-[#529CCA]/40'
                    : 'border-white/[0.06] bg-[#1B1B1B] text-[#6E6D6A] opacity-65 hover:opacity-100'
                }`}
              >
                <span className={count > 0 ? STATE_TONE[st] || 'text-[#E6E6E5]' : 'text-[#6E6D6A]'}>
                  {st.replace(/_/g, ' ')}
                </span>
                <span className="font-mono text-[10px] tabular-nums">{count}</span>
              </button>
            )
          })}
        </div>

        {emptyCount > 0 && emptyCount < states.length && (
          <button
            type="button"
            onClick={() => setHideEmpty((v) => !v)}
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
              hideEmpty
                ? 'border-[#529CCA]/35 bg-[#1E3244] text-[#529CCA] hover:bg-[#253D52]'
                : 'border-white/[0.10] bg-[#252525] text-[#9B9A97] hover:text-[#E6E6E5]'
            }`}
          >
            {hideEmpty ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
            <span>
              {hideEmpty ? `Hide empty (${emptyCount} hidden)` : `Showing all ${states.length} stages`}
            </span>
          </button>
        )}
      </div>

      {totalCards === 0 ? (
        <div className="studio-well flex flex-wrap items-center justify-between gap-3 rounded-xl px-4 py-6 text-xs text-[#9B9A97]">
          <span>
            No governance cards for{' '}
            <strong className="text-[#E6E6E5]">
              {isFiltered ? CLOUD_META[activeCloud]?.label || activeCloud.toUpperCase() : 'the latest scan'}
            </strong>
            .
          </span>
          {isFiltered && onChangeCloudFilter && (
            <button
              type="button"
              onClick={() => onChangeCloudFilter('all')}
              className="rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#529CCA] hover:bg-[#253D52]"
            >
              Show all clouds
            </button>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_360px]">
          <div className="min-w-0">
            <div className="overflow-x-auto pb-2">
              <div className="flex min-w-max gap-3">
                {visibleStates.map((st) => {
                  const cards = cardsByState[st] || []
                  return (
                    <div
                      key={st}
                      ref={(el) => {
                        columnRefs.current[st] = el
                      }}
                      className="w-[216px] shrink-0"
                    >
                      <div className="mb-2 flex items-center justify-between px-1">
                        <span
                          className={`text-[11px] font-semibold uppercase tracking-wide ${
                            STATE_TONE[st] || 'text-[#9B9A97]'
                          }`}
                        >
                          {st.replace(/_/g, ' ')}
                        </span>
                        <span className="font-mono text-[10.5px] text-[#6E6D6A] tabular-nums">
                          {cards.length}
                        </span>
                      </div>
                      <div className="space-y-2">
                        {cards.map((c) => {
                          const showOverdue = Boolean(c?.is_sla_overdue)
                          const showApprovedUnassigned = st === 'APPROVED' && !c?.owner
                          const cardFlaggedShadow = isManuallyFlaggedShadow(c)
                          const cardSlaHours = resolveSlaHours(c?.sla_hours)
                          const cardRawGov =
                            c?.governance_state || c?.validation_status
                              ? resolveRawGovernanceStatus(c)
                              : ''
                          const cardCanonicalGov = cardRawGov
                            ? normalizeGovernanceState(cardRawGov)
                            : ''
                          const cardGraceLeft =
                            cardCanonicalGov === 'UNREGISTERED_IN_GRACE'
                              ? formatGraceTimeRemaining(c?.grace_ends_at)
                              : ''
                          const cardReason = formatGovernanceReason(
                            c?.shadow_reason,
                            c?.grace_reason,
                            cardSlaHours
                          )
                          return (
                            <button
                              key={c.workload_id}
                              type="button"
                              onClick={() => {
                                onSelect?.(c.workload_id)
                                setMsg('')
                              }}
                              className={`studio-well w-full rounded-lg p-2.5 text-left transition hover:border-white/[0.14] ${
                                effectiveSelected === c.workload_id ? 'ring-1 ring-[#529CCA]/60' : ''
                              }`}
                            >
                              <div className="mb-1 flex flex-wrap items-center justify-between gap-1">
                                <CloudBadge cloud={c.cloud} />
                                {cardFlaggedShadow ? (
                                  <StatusPill state="high" label="Flagged as shadow" />
                                ) : showOverdue ? (
                                  <StatusPill state="off" label="SLA overdue" />
                                ) : st === 'REJECTED' ? (
                                  <StatusPill state="warn" label="rejected" />
                                ) : showApprovedUnassigned ? (
                                  <OwnerUnassignedPill />
                                ) : cardGraceLeft ? (
                                  <StatusPill state="built" label={cardGraceLeft} />
                                ) : null}
                              </div>
                              <div className="truncate text-xs font-medium text-[#E6E6E5]" title={c.name}>
                                {c.name}
                              </div>
                              {cardReason && (
                                <div className="mt-0.5 truncate text-[10px] text-[#9B9A97]">
                                  {cardReason}
                                </div>
                              )}
                              <div className="mt-0.5 truncate text-[10.5px] text-[#6E6D6A]">
                                {c.owner || 'no owner'}
                                {c.is_agent ? ' · agent' : ''}
                              </div>
                              {c?.created_by_hint && (
                                <div className="mt-0.5 truncate text-[10px] text-[#6E6D6A]">
                                  Created by (hint): {c.created_by_hint}
                                </div>
                              )}
                            </button>
                          )
                        })}
                        {cards.length === 0 && (
                          <div className="rounded-lg border border-dashed border-white/[0.08] p-3 text-center text-[10.5px] text-[#6E6D6A]">
                            empty
                          </div>
                        )}
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
            {visibleStates.length > 4 && (
              <p className="mt-1 text-[10.5px] text-[#6E6D6A]">
                Tip: scroll horizontally or click any stage pill above to jump directly to a column.
              </p>
            )}
          </div>

          <SectionCard
            title={detail ? detail.name : 'Select a workload'}
            icon={ClipboardList}
            right={detail && <CloudBadge cloud={detail.cloud} />}
          >
            {detailError ? (
              <p className="text-xs text-[#FF7369]">Unable to load workload lifecycle ({detailError}).</p>
            ) : !detail ? (
              <p className="text-xs text-[#6E6D6A]">
                Pick a card to see its history and the transitions allowed from its current state.
              </p>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span
                    className={`font-semibold ${
                      detailFlaggedShadow
                        ? 'text-[#FFA344]'
                        : STATE_TONE[detailState] || 'text-[#E6E6E5]'
                    }`}
                  >
                    {detailFlaggedShadow
                      ? 'FLAGGED AS SHADOW'
                      : detailState.replace(/_/g, ' ') || 'UNKNOWN'}
                  </span>
                  {detailHasGovernance && (
                    <span
                      className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${getGovernanceBadgeStyle(
                        detailRawGovernance
                      )}`}
                    >
                      {formatGovernanceState(detailRawGovernance, detailSlaHours)}
                    </span>
                  )}
                  {detailFlaggedShadow ? (
                    <StatusPill state="high" label="Flagged as shadow" />
                  ) : detailShowOverdue ? (
                    <StatusPill
                      state="off"
                      label={`SLA overdue ${Math.round(Number(detailSla?.hours_unassigned || 0))}h`}
                    />
                  ) : detailState === 'REJECTED' ? (
                    <StatusPill
                      state="warn"
                      label={detail.owner ? `rejected · ${detail.owner}` : 'rejected'}
                    />
                  ) : detailState === 'RETIRED' ? (
                    <StatusPill state="disabled" label="retired" />
                  ) : detailState === 'APPROVED' && !detail.owner ? (
                    <OwnerUnassignedPill />
                  ) : detail.owner ? (
                    <StatusPill state="on" label={`owned · ${detail.owner}`} />
                  ) : detailGraceLeft ? (
                    <StatusPill state="built" label={`${detailGraceLeft} in grace`} />
                  ) : detailSla ? (
                    <StatusPill
                      state="built"
                      label={`${Math.round(Number(detailSla.hours_unassigned || 0))}h of ${detailSlaHours}h`}
                    />
                  ) : (
                    <StatusPill state="pending" label="unassigned" />
                  )}
                </div>

                {detailReasonLabel && (
                  <p className="text-[11px] text-[#9B9A97]">{detailReasonLabel}</p>
                )}

                {detailGovSource?.created_by_hint && (
                  <p className="text-[11px] text-[#9B9A97]">
                    <span className="font-medium text-[#E6E6E5]">Created by (hint):</span>{' '}
                    <span className="font-mono">{detailGovSource.created_by_hint}</span>
                  </p>
                )}

                <div className="grid grid-cols-1 gap-2">
                  <input
                    value={form.owner}
                    onChange={(e) => setForm({ ...form, owner: e.target.value })}
                    placeholder="Owner (needed to assign or approve)"
                    aria-label="Owner"
                    className="rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A]"
                  />
                  <input
                    value={form.note}
                    onChange={(e) => setForm({ ...form, note: e.target.value })}
                    placeholder="Note (required to verify: what proves it is fixed)"
                    aria-label="Note"
                    className="rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A]"
                  />
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {detailAllowed.map((to) => (
                    <button
                      key={to}
                      type="button"
                      disabled={busy}
                      onClick={() => move(to)}
                      className="rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#529CCA] transition hover:bg-[#253D52] disabled:opacity-50"
                    >
                      {String(to).replace(/_/g, ' ').toLowerCase()}
                    </button>
                  ))}
                </div>

                {msg && <p className="text-[11px] font-medium text-[#F2C94C]">{msg}</p>}

                <div>
                  <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-[#6E6D6A]">
                    History
                  </h4>
                  {detailEvents.length === 0 ? (
                    <p className="text-xs text-[#6E6D6A]">No transitions recorded yet.</p>
                  ) : (
                    <ul className="space-y-1.5">
                      {[...detailEvents].reverse().map((e, idx) => (
                        <li key={e?.event_id || idx} className="text-xs text-[#E6E6E5]">
                          <span className="font-mono text-[10.5px] text-[#6E6D6A]">
                            {formatDateTime(e?.at)}
                          </span>
                          <br />
                          {String(e?.from_state || '').toLowerCase()} →{' '}
                          <b>{String(e?.to_state || '').toLowerCase()}</b> by {e?.actor || 'reviewer'}
                          {e?.note ? ` — ${e.note}` : ''}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </SectionCard>
        </div>
      )}
    </div>
  )
}

function ControlPlanItemRow({ item }) {
  const [open, setOpen] = useState(false)
  const hasGenerated = item?.generated != null
  const generatedText = useMemo(() => {
    if (!hasGenerated) return ''
    if (typeof item.generated === 'string') return item.generated
    if (typeof item.generated?.xml === 'string') return item.generated.xml
    try {
      return JSON.stringify(item.generated, null, 2)
    } catch {
      return String(item.generated)
    }
  }, [hasGenerated, item?.generated])

  return (
    <li className="rounded-lg border border-white/[0.07] bg-[#1C1C1C] p-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {item?.rule_id && (
            <span className="rounded border border-[#529CCA]/30 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#529CCA]">
              {item.rule_id}
            </span>
          )}
          <span className="font-semibold text-[#F0F0EF]">
            {formatEnumLabel(item?.control || 'control')}
          </span>
        </div>
        {hasGenerated && (
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            className="inline-flex items-center gap-1 text-[10.5px] font-semibold text-[#529CCA] hover:underline"
          >
            <span>{open ? 'Hide document' : 'Inspect control'}</span>
            {open ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
          </button>
        )}
      </div>
      {item?.advice && <p className="mt-1 text-[11px] leading-relaxed text-[#9B9A97]">{item.advice}</p>}
      {item?.needs && (
        <p className="mt-1 text-[10.5px] text-[#F2C94C]">Needs: {item.needs}</p>
      )}
      {open && generatedText && (
        <pre className="mt-2 max-h-52 overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[10.5px] leading-relaxed text-[#C9C8C5]">
          {generatedText}
        </pre>
      )}
    </li>
  )
}

function buildDryRunPayload(cloud, workload, preview) {
  if (cloud === 'azure' && preview) {
    return {
      kind: preview.kind,
      subscription_id: preview.subscription_id,
      resource_group: preview.resource_group,
      name: preview.name,
      workspace_name: preview.workspace_name || '',
      allow_destructive: false,
      dry_run: true,
      confirm_token: '',
    }
  }
  if (!workload) return null
  const raw = workload.raw_evidence || {}
  if (cloud === 'aws') {
    const awsRes = raw.aws_resource || {}
    const rt = String(workload.resource_type || '').toLowerCase()
    const kind = rt.includes('lambda')
      ? 'lambda_function'
      : rt.includes('sagemaker')
        ? 'sagemaker_endpoint'
        : rt.includes('bedrock')
          ? 'bedrock_agent'
          : ''
    if (!kind) return null
    return {
      kind,
      name: awsRes.name || workload.name,
      region: awsRes.region || workload.location || '',
      account_id: String(raw.account_id || awsRes.account_id || ''),
      role_name: awsRes.role_name || '',
      allow_destructive: false,
      dry_run: true,
      confirm_token: '',
    }
  }
  if (cloud === 'gcp') {
    const gcpRes = raw.gcp_resource || {}
    const rt = String(workload.resource_type || '').toLowerCase()
    const kind = rt.includes('run.googleapis.com')
      ? 'cloud_run_service'
      : rt.includes('aiplatform')
        ? 'vertex_endpoint'
        : ''
    if (!kind) return null
    return {
      kind,
      project: String(raw.project_id || gcpRes.project_id || ''),
      name: gcpRes.name || workload.name,
      location: gcpRes.location || workload.location || '',
      allow_destructive: false,
      dry_run: true,
      confirm_token: '',
    }
  }
  return null
}

function Remediation({ posture, activeCloud, selected, workloads, onSelect }) {
  const isFiltered = activeCloud !== 'all'
  const scopedWorkloads = useMemo(() => {
    const list = Array.isArray(workloads) ? workloads : []
    return isFiltered ? list.filter((w) => getWorkloadCloud(w) === activeCloud) : list
  }, [workloads, isFiltered, activeCloud])

  const effectiveId = useMemo(() => {
    if (!scopedWorkloads.length) return ''
    if (selected && scopedWorkloads.some((w) => w.id === selected)) return selected
    return isFiltered ? scopedWorkloads[0].id : selected || ''
  }, [scopedWorkloads, selected, isFiltered])

  const activeWorkload = useMemo(
    () => scopedWorkloads.find((w) => w.id === effectiveId) || null,
    [scopedWorkloads, effectiveId]
  )

  const { data, error, loading } = useApi(
    effectiveId ? `/api/workflow/${encodeURIComponent(effectiveId)}/remediation` : null,
    [effectiveId, posture?.scanned_at]
  )

  const [showPolicy, setShowPolicy] = useState(false)
  const [dryRunBusy, setDryRunBusy] = useState(false)
  const [dryRunResult, setDryRunResult] = useState(null)
  const [dryRunError, setDryRunError] = useState('')
  const [controlToken, setControlToken] = useState('')

  useEffect(() => {
    setShowPolicy(false)
    setDryRunResult(null)
    setDryRunError('')
  }, [effectiveId])

  const steps = useMemo(() => (Array.isArray(data?.steps) ? data.steps : []), [data])
  const stepperCurrent = useMemo(
    () => computeStepperCurrent(steps, Boolean(dryRunResult)),
    [steps, dryRunResult]
  )

  const runLiveDryRun = async (step) => {
    if (!step?.endpoint) return
    const payload = buildDryRunPayload(data?.cloud, activeWorkload, step.preview)
    if (!payload) {
      setDryRunError('Unable to derive resource identifiers for dry-run preview on this workload type.')
      return
    }
    setDryRunBusy(true)
    setDryRunError('')
    setDryRunResult(null)
    try {
      const headers = { 'Content-Type': 'application/json' }
      if (controlToken.trim()) {
        headers['X-AISPM-Token'] = controlToken.trim()
      }
      const res = await fetch(step.endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ...payload, dry_run: true }),
      })
      const parsed = await parseResponseSafe(res)
      if (!parsed.ok) {
        setDryRunError(extractApiError(parsed))
      } else {
        setDryRunResult(parsed.json || null)
      }
    } catch (e) {
      setDryRunError(String(e?.message || e))
    } finally {
      setDryRunBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <label htmlFor="wf-wl" className="text-xs text-[#9B9A97]">
          Workload
        </label>
        <select
          id="wf-wl"
          value={effectiveId}
          onChange={(e) => onSelect?.(e.target.value)}
          className="rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1.5 text-xs text-[#E6E6E5]"
        >
          <option value="">Select...</option>
          {scopedWorkloads.map((w) => (
            <option key={w.id} value={w.id}>
              {getWorkloadCloud(w).toUpperCase()} · {w.name}
            </option>
          ))}
        </select>
        {isFiltered && (
          <span className="text-[11px] text-[#6E6D6A]">
            Showing {scopedWorkloads.length} {CLOUD_META[activeCloud]?.label || activeCloud.toUpperCase()} workload
            {scopedWorkloads.length === 1 ? '' : 's'}
          </span>
        )}
      </div>

      {!scopedWorkloads.length ? (
        <p className="text-xs text-[#6E6D6A]">
          No workloads available in the current cloud scope.
        </p>
      ) : !effectiveId ? (
        <p className="text-xs text-[#6E6D6A]">Select a workload to see its remediation path.</p>
      ) : loading && !data ? (
        <div className="flex items-center gap-2 text-xs text-[#9B9A97]">
          <Loader2 className="h-4 w-4 animate-spin" />
          Loading remediation workflow...
        </div>
      ) : error ? (
        <div className="studio-well rounded-xl p-4 text-sm text-[#FF7369]">
          Remediation workflow unavailable ({error}).
        </div>
      ) : (
        steps.length > 0 && (
          <>
            <div className="flex flex-wrap items-center gap-2 text-xs text-[#9B9A97]">
              <CloudBadge cloud={data?.cloud} />
              <span>
                {data?.execution_path === 'opt_in_quarantine'
                  ? data?.execution_enabled
                    ? 'Opt-in quarantine execution is enabled on this server (dry-run fingerprint required first).'
                    : 'Control plans & dry-run quarantine previews supported (live write execution is off by default).'
                  : 'Advisory only on this cloud — review the generated guidance below.'}
              </span>
            </div>

            <Stepper
              current={stepperCurrent}
              steps={steps.map((s) => ({
                key: s?.step,
                label: STEP_LABELS[s?.step] || formatEnumLabel(s?.step),
                hint: String(s?.status || 'unknown').replace(/_/g, ' '),
              }))}
            />

            <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
              {steps.map((s) => {
                const stepKey = s?.step
                const stepStatus = String(s?.status || 'unknown')
                const planItems = Array.isArray(s?.items) ? s.items : []
                const needsConfig = Array.isArray(s?.needs_configuration) ? s.needs_configuration : []
                const preview = s?.preview && typeof s.preview === 'object' ? s.preview : null
                const previewSteps = Array.isArray(preview?.steps) ? preview.steps : []
                const canTriggerDryRun =
                  stepKey === 'dry_run' &&
                  stepStatus === 'available' &&
                  Boolean(s?.endpoint) &&
                  Boolean(buildDryRunPayload(data?.cloud, activeWorkload, preview))

                const pillState = ['ready', 'available'].includes(stepStatus)
                  ? 'on'
                  : stepStatus === 'manual'
                    ? 'silent'
                    : stepStatus === 'disabled'
                      ? 'disabled'
                      : 'not_applicable'

                return (
                  <SectionCard
                    key={stepKey}
                    title={STEP_LABELS[stepKey] || formatEnumLabel(stepKey)}
                    icon={Wrench}
                    right={<StatusPill state={pillState} label={stepStatus.replace(/_/g, ' ')} />}
                  >
                    {stepKey === 'advice' && (
                      <div className="space-y-2">
                        {s?.rule_id && (
                          <span className="inline-flex rounded border border-[#529CCA]/30 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#529CCA]">
                            {s.rule_id}
                          </span>
                        )}
                        {s?.rationale && (
                          <p className="text-xs leading-relaxed text-[#E6E6E5]">{s.rationale}</p>
                        )}
                        {s?.cli && (
                          <pre className="max-h-48 overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-white/[0.06] bg-[#151515] p-2.5 font-mono text-[10.5px] leading-relaxed text-[#C9C8C5]">
                            {s.cli}
                          </pre>
                        )}
                        {s?.policy && (
                          <div>
                            <button
                              type="button"
                              onClick={() => setShowPolicy((v) => !v)}
                              className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#529CCA] hover:underline"
                            >
                              <span>{showPolicy ? 'Hide policy / IaC snippet' : 'Show policy / IaC snippet'}</span>
                              {showPolicy ? (
                                <ChevronUp className="h-3 w-3" />
                              ) : (
                                <ChevronDown className="h-3 w-3" />
                              )}
                            </button>
                            {showPolicy && (
                              <pre className="mt-1.5 max-h-52 overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-white/[0.06] bg-[#151515] p-2.5 font-mono text-[10.5px] leading-relaxed text-[#9B9A97]">
                                {typeof s.policy === 'string'
                                  ? s.policy
                                  : JSON.stringify(s.policy, null, 2)}
                              </pre>
                            )}
                          </div>
                        )}
                        {s?.verification && (
                          <p className="text-[11px] text-[#9B9A97]">
                            <b className="text-[#E6E6E5]">Verify:</b> {s.verification}
                          </p>
                        )}
                      </div>
                    )}

                    {stepKey === 'plan' && (
                      <div className="space-y-2">
                        {s?.endpoint && (
                          <div className="font-mono text-[10.5px] text-[#529CCA]">
                            GET {s.endpoint}
                          </div>
                        )}
                        {planItems.length > 0 ? (
                          <ul className="space-y-2">
                            {planItems.map((item, idx) => (
                              <ControlPlanItemRow
                                key={`${item?.rule_id || 'rule'}-${item?.control || idx}-${idx}`}
                                item={item}
                              />
                            ))}
                          </ul>
                        ) : (
                          <p className="text-xs text-[#6E6D6A]">
                            {stepStatus === 'not_applicable'
                              ? 'No generated control plan for this cloud.'
                              : 'No failing control-plan items for this workload.'}
                          </p>
                        )}
                        {needsConfig.length > 0 && (
                          <p className="text-[11px] text-[#F2C94C]">
                            Needs configuration: {needsConfig.join('; ')}
                          </p>
                        )}
                      </div>
                    )}

                    {stepKey === 'dry_run' && (
                      <div className="space-y-2.5">
                        <p className="text-xs leading-relaxed text-[#E6E6E5]">
                          {s?.note}
                          {s?.endpoint && (
                            <>
                              <br />
                              <code className="font-mono text-[10.5px] text-[#529CCA]">
                                {s.method || 'POST'} {s.endpoint}
                              </code>{' '}
                              {s.default && <span className="text-[#9B9A97]">({s.default})</span>}
                            </>
                          )}
                        </p>

                        {preview && (
                          <div className="space-y-2 rounded-lg border border-[#529CCA]/25 bg-[#18222C] p-2.5 text-xs">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-semibold text-[#F0F0EF]">
                                Offline quarantine plan · {formatEnumLabel(preview.kind)}
                              </span>
                              {preview.fingerprint && (
                                <span className="rounded border border-[#529CCA]/30 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] text-[#529CCA]">
                                  sha256: {preview.fingerprint}
                                </span>
                              )}
                            </div>
                            {preview.scope && (
                              <div className="break-all font-mono text-[10px] text-[#9B9A97]">
                                {preview.scope}
                              </div>
                            )}
                            {previewSteps.length > 0 && (
                              <ul className="space-y-1.5">
                                {previewSteps.map((ps, idx) => (
                                  <li
                                    key={`${ps?.op || idx}-${idx}`}
                                    className="rounded border border-white/[0.06] bg-[#141A21] p-2"
                                  >
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      <span className="rounded bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#E6E6E5]">
                                        {ps?.method || 'PATCH'}
                                      </span>
                                      <span className="font-mono text-[10.5px] font-medium text-[#F0F0EF]">
                                        {ps?.op}
                                      </span>
                                      {ps?.reversible && <StatusPill state="on" label="reversible" />}
                                      {ps?.destructive && <StatusPill state="off" label="destructive" />}
                                    </div>
                                    {ps?.note && (
                                      <p className="mt-1 text-[10.5px] text-[#9B9A97]">{ps.note}</p>
                                    )}
                                  </li>
                                ))}
                              </ul>
                            )}
                          </div>
                        )}

                        {canTriggerDryRun && (
                          <div className="space-y-2 border-t border-white/[0.06] pt-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <input
                                type="password"
                                value={controlToken}
                                onChange={(e) => setControlToken(e.target.value)}
                                placeholder="X-AISPM-Token (optional for dry-run check)"
                                aria-label="Control token"
                                className="min-w-[180px] flex-1 rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1 text-[11px] text-[#E6E6E5] placeholder-[#6E6D6A]"
                              />
                              <button
                                type="button"
                                disabled={dryRunBusy}
                                onClick={() => runLiveDryRun(s)}
                                className="inline-flex items-center gap-1.5 rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#529CCA] transition hover:bg-[#253D52] disabled:opacity-50"
                              >
                                {dryRunBusy ? (
                                  <Loader2 className="h-3 w-3 animate-spin" />
                                ) : (
                                  <Play className="h-3 w-3" />
                                )}
                                <span>Preview dry-run</span>
                              </button>
                            </div>
                            {dryRunError && (
                              <p className="text-[11px] text-[#FFA344]">{dryRunError}</p>
                            )}
                            {dryRunResult && (
                              <pre className="max-h-44 overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-[#4DAB9A]/25 bg-[#15201C] p-2 font-mono text-[10.5px] text-[#4DAB9A]">
                                {JSON.stringify(dryRunResult, null, 2)}
                              </pre>
                            )}
                          </div>
                        )}
                      </div>
                    )}

                    {stepKey === 'confirm' && (
                      <div className="space-y-2">
                        <p className="text-xs text-[#E6E6E5]">{s?.note}</p>
                        {Array.isArray(s?.requires) && s.requires.length > 0 && (
                          <EvidenceList items={s.requires} />
                        )}
                        <p className="text-[10.5px] text-[#6E6D6A]">
                          The studio never holds control tokens: run the confirmed call from your own tooling.
                        </p>
                      </div>
                    )}

                    {stepKey === 'verify' && (
                      <p className="text-xs leading-relaxed text-[#E6E6E5]">{s?.note}</p>
                    )}
                  </SectionCard>
                )
              })}
            </div>
          </>
        )
      )}
    </div>
  )
}

function Pipeline({ posture, activeCloud }) {
  const isFiltered = activeCloud !== 'all'
  const { data, error, loading } = useApi('/api/pipeline', [posture?.scanned_at])
  const schedule = useApi('/api/rescan/schedule', [posture?.scanned_at])

  const scheduleData = schedule.data || null
  const cloudEntries = useMemo(() => {
    const raw = data?.clouds && typeof data.clouds === 'object' ? Object.entries(data.clouds) : []
    return isFiltered
      ? raw.filter(([c]) => String(c).toLowerCase() === activeCloud)
      : raw
  }, [data, isFiltered, activeCloud])

  if (loading && !data) {
    return (
      <div className="flex items-center gap-2 p-4 text-xs text-[#9B9A97]">
        <Loader2 className="h-4 w-4 animate-spin" />
        Loading pipeline telemetry...
      </div>
    )
  }
  if (error) {
    return (
      <div className="studio-well rounded-xl p-4 text-sm text-[#FF7369]">
        Pipeline status unavailable ({error}).
      </div>
    )
  }

  return (
    <div className="space-y-3">
      {/* PR #2 Scheduled Rescan Status Card */}
      <SectionCard
        title="Scheduled rescan"
        icon={Clock}
        right={
          scheduleData ? (
            <StatusPill
              state={
                scheduleData.last_error
                  ? 'error'
                  : scheduleData.enabled
                    ? 'active'
                    : 'disabled'
              }
              label={
                scheduleData.enabled
                  ? `every ${scheduleData.interval_minutes}m`
                  : 'manual only'
              }
            />
          ) : schedule.error ? (
            <StatusPill state="unknown" label="unavailable" />
          ) : (
            <StatusPill state="pending" label="checking" />
          )
        }
      >
        {scheduleData ? (
          <div className="space-y-2">
            <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
              <div className="rounded-lg border border-white/[0.08] bg-[#202020] p-2.5">
                <div className="text-[10.5px] text-[#6E6D6A]">Interval</div>
                <div className="mt-0.5 font-mono text-xs font-semibold text-[#F0F0EF] tabular-nums">
                  {scheduleData.enabled
                    ? `${scheduleData.interval_minutes} min`
                    : 'Disabled (0)'}
                </div>
              </div>
              <div className="rounded-lg border border-white/[0.08] bg-[#202020] p-2.5">
                <div className="text-[10.5px] text-[#6E6D6A]">Next run</div>
                <div className="mt-0.5 font-mono text-[11px] text-[#E6E6E5] tabular-nums">
                  {scheduleData.enabled ? formatDateTime(scheduleData.next_run_at) : '—'}
                </div>
              </div>
              <div className="rounded-lg border border-white/[0.08] bg-[#202020] p-2.5">
                <div className="text-[10.5px] text-[#6E6D6A]">Last run</div>
                <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-[#E6E6E5] tabular-nums">
                  <span>{formatDateTime(scheduleData.last_run_at)}</span>
                  {scheduleData.last_status && <StatusPill state={scheduleData.last_status} />}
                </div>
              </div>
              <div className="rounded-lg border border-white/[0.08] bg-[#202020] p-2.5">
                <div className="text-[10.5px] text-[#6E6D6A]">Completed / Skipped</div>
                <div className="mt-0.5 font-mono text-xs font-semibold text-[#F0F0EF] tabular-nums">
                  {Number(scheduleData.runs ?? 0)} / {Number(scheduleData.skipped ?? 0)}
                </div>
              </div>
            </div>
            {scheduleData.last_error ? (
              <p className="rounded-lg border border-[#FF7369]/25 bg-[#2A1D1E] px-2.5 py-1.5 font-mono text-[11px] text-[#FF7369]">
                Last error: {scheduleData.last_error}
              </p>
            ) : !scheduleData.enabled ? (
              <p className="text-[11px] text-[#6E6D6A]">
                Periodic background rescans are off. Set{' '}
                <code className="font-mono text-[#9B9A97]">AISPM_RESCAN_INTERVAL_MINUTES</code>{' '}
                on the connector service to schedule automatic posture refreshes.
              </p>
            ) : null}
          </div>
        ) : (
          <p className="text-xs text-[#6E6D6A]">
            {schedule.error
              ? `Unable to read rescan schedule (${schedule.error}).`
              : 'Loading schedule...'}
          </p>
        )}
      </SectionCard>

      {data && (
        <div className="flex flex-wrap items-center gap-2 text-xs text-[#9B9A97]">
          <Activity className="h-3.5 w-3.5" />
          <span>Run ({data.mode || 'unknown'})</span>
          <StatusPill state={data.state} />
          {data.error && <span className="text-[#FF7369]">{data.error}</span>}
        </div>
      )}

      {cloudEntries.length === 0 ? (
        <div className="studio-well rounded-xl p-4 text-xs text-[#9B9A97]">
          No pipeline stage telemetry recorded for{' '}
          {isFiltered ? CLOUD_META[activeCloud]?.label || activeCloud.toUpperCase() : 'the latest scan'}.
        </div>
      ) : (
        cloudEntries.map(([cloud, info]) => {
          const stages = info?.stages && typeof info.stages === 'object' ? Object.entries(info.stages) : []
          return (
            <SectionCard
              key={cloud}
              title={`${String(cloud).toUpperCase()} pipeline`}
              icon={Activity}
              right={
                <span className="text-[10.5px] text-[#6E6D6A] tabular-nums">
                  {Number(info?.workloads ?? 0)} workload(s) · {Number(info?.collector_errors ?? 0)} collector error(s)
                </span>
              }
            >
              {stages.length === 0 ? (
                <p className="text-xs text-[#6E6D6A]">No stage timings reported.</p>
              ) : (
                <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
                  {stages.map(([name, st]) => (
                    <div
                      key={name}
                      className="rounded-lg border border-white/[0.08] bg-[#202020] p-2.5"
                    >
                      <div className="mb-1 flex items-center justify-between gap-1">
                        <span className="text-xs font-semibold capitalize text-[#F0F0EF]">
                          {String(name).replace(/_/g, ' ')}
                        </span>
                        <StatusPill state={st?.status} />
                      </div>
                      <div className="font-mono text-[10.5px] text-[#6E6D6A] tabular-nums">
                        {st?.duration_ms == null ? '—' : `${st.duration_ms} ms`}
                      </div>
                      {st?.note && (
                        <div className="mt-0.5 text-[10.5px] text-[#9B9A97]">{st.note}</div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </SectionCard>
          )
        })
      )}
    </div>
  )
}

export default function WorkflowView({
  posture,
  cloudFilter = 'all',
  onChangeCloudFilter,
  selectedId,
  selectedWorkloadId,
  onSelectWorkload,
}) {
  const [tab, setTab] = useState('board')
  const activeCloud = normalizeCloud(cloudFilter)
  const isFiltered = activeCloud !== 'all'
  const effectiveSelectedId = selectedId ?? selectedWorkloadId ?? ''

  return (
    <div className="space-y-4" data-tour="workflow-view">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08]">
        <div className="flex gap-1">
          {SUBTABS.map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`-mb-px border-b-2 px-3 py-2 text-xs font-semibold transition ${
                tab === id
                  ? 'border-[#529CCA] text-[#529CCA]'
                  : 'border-transparent text-[#9B9A97] hover:text-[#E6E6E5]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {isFiltered && (
          <div className="mb-1 flex items-center gap-2 text-xs">
            <span className="text-[11px] text-[#9B9A97]">Cloud scope:</span>
            <CloudBadge cloud={activeCloud} />
            {onChangeCloudFilter && (
              <button
                type="button"
                onClick={() => onChangeCloudFilter('all')}
                className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#529CCA] hover:underline"
              >
                <RotateCcw className="h-3 w-3" />
                <span>Reset</span>
              </button>
            )}
          </div>
        )}
      </div>

      {tab === 'board' && (
        <Board
          posture={posture}
          activeCloud={activeCloud}
          onChangeCloudFilter={onChangeCloudFilter}
          selected={effectiveSelectedId}
          onSelect={onSelectWorkload}
        />
      )}
      {tab === 'remediation' && (
        <Remediation
          posture={posture}
          activeCloud={activeCloud}
          selected={effectiveSelectedId}
          workloads={posture?.workloads || []}
          onSelect={onSelectWorkload}
        />
      )}
      {tab === 'pipeline' && <Pipeline posture={posture} activeCloud={activeCloud} />}
    </div>
  )
}
