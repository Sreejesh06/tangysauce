import React, { useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Eye,
  EyeOff,
  GitCompareArrows,
  KeyRound,
  Link2,
  Loader2,
  RefreshCw,
  Search,
  Unlink,
  X,
} from 'lucide-react'
import { CloudBadge } from '../shared/ui'
import {
  RECONCILIATION_STATUS_ORDER,
  formatDeclaredStatus,
  formatEnumLabel,
  formatGovernanceState,
  formatMatchTier,
  formatReconciliationStatus,
  getGovernanceBadgeStyle,
  getReconciliationBadgeStyle,
  getReconciliationStatusDescription,
} from '../../utils/postureAdapter'

const ITEMS_PAGE_SIZE = 80

async function extractErrorDetail(res) {
  let raw = ''
  try {
    raw = await res.text()
  } catch {
    return `HTTP ${res.status}`
  }
  const trimmed = String(raw || '').trim()
  if (trimmed) {
    try {
      const parsed = JSON.parse(trimmed)
      if (typeof parsed?.detail === 'string' && parsed.detail.trim()) return parsed.detail.trim()
      if (Array.isArray(parsed?.detail) && parsed.detail.length > 0) {
        const joined = parsed.detail
          .map((item) => (typeof item === 'string' ? item : item?.msg || JSON.stringify(item)))
          .filter(Boolean)
          .join('; ')
        if (joined) return joined
      }
      if (typeof parsed?.error === 'string' && parsed.error.trim()) return parsed.error.trim()
      if (typeof parsed?.message === 'string' && parsed.message.trim()) return parsed.message.trim()
    } catch {
      return trimmed.slice(0, 260)
    }
  }
  return `HTTP ${res.status}`
}

function buildAdminHeaders(adminToken) {
  const headers = { 'Content-Type': 'application/json' }
  const token = String(adminToken || '').trim()
  if (token) {
    headers['X-Registry-Admin-Token'] = token
  }
  return headers
}

function formatConflictValue(value) {
  if (value === null || value === undefined || value === '') return '-'
  if (Array.isArray(value)) return value.length ? value.join(', ') : '-'
  return String(value)
}

function formatShortDate(iso) {
  if (!iso) return ''
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return String(iso)
  try {
    return new Date(ms).toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    })
  } catch {
    return String(iso)
  }
}

export default function RegistryReconcilePanel({
  reconciliation,
  loading = false,
  error = '',
  adminToken = '',
  onAdminTokenChange,
  onMutated,
  onSelectAsset,
  onOpenImport,
  cloudFilter = 'all',
  defaultExpanded = false,
}) {
  const [expanded, setExpanded] = useState(Boolean(defaultExpanded))
  const [statusFilter, setStatusFilter] = useState('ALL')
  const [searchQuery, setSearchQuery] = useState('')
  const [visibleLimit, setVisibleLimit] = useState(ITEMS_PAGE_SIZE)
  const [actor, setActor] = useState('studio-reviewer')
  const [showTokenBar, setShowTokenBar] = useState(false)
  const [showToken, setShowToken] = useState(false)
  const [decisionBusyKey, setDecisionBusyKey] = useState('')
  const [actionError, setActionError] = useState('')
  const [actionSuccess, setActionSuccess] = useState('')
  const tokenInputRef = useRef(null)

  const rawItems = useMemo(
    () => (Array.isArray(reconciliation?.items) ? reconciliation.items : []),
    [reconciliation]
  )

  const cloudScopedItems = useMemo(() => {
    if (!cloudFilter || cloudFilter === 'all') return rawItems
    const target = String(cloudFilter).toLowerCase()
    return rawItems.filter((item) => {
      const c = String(item?.cloud || '').toLowerCase()
      return !c || c === target
    })
  }, [rawItems, cloudFilter])

  const statusCounts = useMemo(() => {
    const isFiltered = Boolean(cloudFilter && cloudFilter !== 'all')
    const summaryObj =
      !isFiltered && reconciliation?.summary && typeof reconciliation.summary === 'object'
        ? reconciliation.summary
        : null

    const counts = { ALL: cloudScopedItems.length }
    for (const st of RECONCILIATION_STATUS_ORDER) {
      counts[st] = summaryObj && summaryObj[st] != null
        ? Number(summaryObj[st]) || 0
        : cloudScopedItems.filter((item) => item.reconciliation_status === st).length
    }
    return counts
  }, [cloudScopedItems, cloudFilter, reconciliation])

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return cloudScopedItems.filter((item) => {
      if (statusFilter !== 'ALL' && item.reconciliation_status !== statusFilter) {
        return false
      }
      if (q) {
        const conflictText = Array.isArray(item.attribute_conflicts)
          ? item.attribute_conflicts
              .map((c) => `${c.field || ''} ${c.declared || ''} ${c.observed || ''}`)
              .join(' ')
          : ''
        const candidateText = Array.isArray(item.candidates)
          ? item.candidates.map((c) => `${c.name || ''} ${c.asset_id || ''}`).join(' ')
          : ''
        const haystack = [
          item.name,
          item.cloud,
          item.account_ref,
          item.asset_id,
          item.entry_id,
          item.declared_status,
          item.governance_state,
          item.reconciliation_status,
          formatReconciliationStatus(item.reconciliation_status),
          conflictText,
          candidateText,
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase()
        if (!haystack.includes(q)) return false
      }
      return true
    })
  }, [cloudScopedItems, statusFilter, searchQuery])

  if (!reconciliation?.has_imports) {
    return null
  }

  const handleCandidateDecision = async (entryId, assetId, decision, candidateName) => {
    if (!entryId || !assetId) return
    const key = `${entryId}:${assetId}:${decision}`
    setDecisionBusyKey(key)
    setActionError('')
    setActionSuccess('')
    const endpoint =
      decision === 'link'
        ? `/api/registry/reconciliation/${encodeURIComponent(entryId)}/link`
        : `/api/registry/reconciliation/${encodeURIComponent(entryId)}/not-same`
    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: buildAdminHeaders(adminToken),
        body: JSON.stringify({
          asset_id: assetId,
          actor: actor.trim() || 'studio-reviewer',
        }),
      })
      if (!res.ok) {
        const msg = await extractErrorDetail(res)
        setActionError(msg)
        if (res.status === 403) {
          setShowTokenBar(true)
          setTimeout(() => tokenInputRef.current?.focus(), 0)
        }
        return
      }
      setActionSuccess(
        decision === 'link'
          ? `Linked entry to ${candidateName || assetId}.`
          : `Marked ${candidateName || assetId} as not the same asset.`
      )
      await onMutated?.({ type: decision, entry_id: entryId, asset_id: assetId })
    } catch (err) {
      setActionError(err?.message || 'Could not save candidate decision.')
    } finally {
      setDecisionBusyKey('')
    }
  }

  const activeStatusDescription =
    statusFilter !== 'ALL' ? getReconciliationStatusDescription(statusFilter) : ''
  const needsReviewCount = statusCounts.MATCH_CANDIDATE || 0
  const driftCount = statusCounts.MATCHED_WITH_DRIFT || 0

  return (
    <section
      className="studio-card rounded-2xl p-4"
      aria-label="Register reconciliation"
      data-testid="registry-reconcile-panel"
    >
      {/* Panel Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
          className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
        >
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]">
            <GitCompareArrows className="h-3.5 w-3.5" />
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-[#F0F0EF]">
                CSV / Register Import Reconciliation
              </h3>
              <span className="rounded-md border border-white/[0.10] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#E6E6E5] tabular-nums">
                {cloudScopedItems.length} items
              </span>
              {needsReviewCount > 0 && (
                <span className="rounded-md border border-[#FFA344]/40 bg-[#3B2E1D] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#F2C94C] tabular-nums">
                  {needsReviewCount} needs review
                </span>
              )}
              {driftCount > 0 && (
                <span className="rounded-md border border-[#FFA344]/35 bg-[#3F2A1D] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FFA344] tabular-nums">
                  {driftCount} drift
                </span>
              )}
              {expanded ? (
                <ChevronDown className="h-3.5 w-3.5 text-[#9B9A97]" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-[#9B9A97]" />
              )}
            </div>
            <p className="mt-0.5 text-[11px] text-[#9B9A97]">
              Compare your imported AI register against discovered cloud workloads, inspect field drift, and confirm fuzzy match candidates.
            </p>
          </div>
        </button>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowTokenBar((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
              adminToken
                ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                : 'border-white/[0.10] bg-[#252525] text-[#9B9A97] hover:text-[#E6E6E5]'
            }`}
            title="Set session admin token for link / not-same decisions"
          >
            <KeyRound className="h-3 w-3" />
            <span>{adminToken ? 'Admin token set' : 'Admin token'}</span>
          </button>

          {onOpenImport && (
            <button
              type="button"
              onClick={() => onOpenImport('batches')}
              className="rounded-lg border border-white/[0.10] bg-[#252525] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              Past imports
            </button>
          )}

          <button
            type="button"
            onClick={() => onMutated?.({ type: 'refresh' })}
            disabled={loading}
            className="inline-flex items-center gap-1 rounded-lg border border-white/[0.10] bg-[#252525] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-50"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {expanded && (
        <div className="mt-3.5 space-y-3">
          {/* Optional inline Session Token Bar */}
          {showTokenBar && (
            <div className="studio-well flex flex-wrap items-center gap-2.5 rounded-xl px-3.5 py-2.5">
              <div className="flex min-w-[220px] flex-1 items-center gap-2">
                <KeyRound className="h-3.5 w-3.5 shrink-0 text-[#529CCA]" />
                <div className="relative flex-1">
                  <input
                    ref={tokenInputRef}
                    type={showToken ? 'text' : 'password'}
                    value={adminToken}
                    onChange={(e) => onAdminTokenChange?.(e.target.value)}
                    placeholder="Enter X-Registry-Admin-Token (stored in session only)"
                    aria-label="Reconciliation admin token"
                    autoComplete="off"
                    className="w-full rounded-lg border border-white/[0.10] bg-[#141414] py-1 pr-14 pl-2.5 font-mono text-[11px] text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
                  />
                  <div className="absolute top-1/2 right-1.5 flex -translate-y-1/2 items-center gap-1">
                    {adminToken && (
                      <button
                        type="button"
                        onClick={() => onAdminTokenChange?.('')}
                        className="rounded p-0.5 text-[#9B9A97] hover:text-[#E6E6E5]"
                        aria-label="Clear admin token"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setShowToken((v) => !v)}
                      className="rounded p-0.5 text-[#9B9A97] hover:text-[#E6E6E5]"
                      aria-label={showToken ? 'Hide admin token' : 'Show admin token'}
                    >
                      {showToken ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                    </button>
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-1.5">
                <label htmlFor="reconcile-actor-input" className="text-[11px] text-[#9B9A97]">
                  Actor
                </label>
                <input
                  id="reconcile-actor-input"
                  type="text"
                  value={actor}
                  onChange={(e) => setActor(e.target.value)}
                  className="w-36 rounded-lg border border-white/[0.10] bg-[#141414] px-2.5 py-1 text-[11px] text-[#E6E6E5] focus:border-[#529CCA]/60 focus:outline-none"
                />
              </div>
            </div>
          )}

          {/* Error / Feedback Banners */}
          {(error || actionError) && (
            <div
              role="alert"
              className="flex items-start justify-between gap-2 rounded-xl border border-[#FF7369]/35 bg-[#2A1D1E] px-3.5 py-2.5 text-xs text-[#FF7369]"
            >
              <span className="inline-flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span className="break-words">{actionError || error}</span>
              </span>
              {actionError && (
                <button
                  type="button"
                  onClick={() => setActionError('')}
                  aria-label="Dismiss error"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          )}

          {actionSuccess && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[#4DAB9A]/35 bg-[#1F352E] px-3.5 py-2 text-xs text-[#4DAB9A]">
              <span className="inline-flex items-center gap-2">
                <Check className="h-3.5 w-3.5 shrink-0" />
                <span>{actionSuccess}</span>
              </span>
              <button
                type="button"
                onClick={() => setActionSuccess('')}
                aria-label="Dismiss message"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* Status Filter Pills */}
          <div className="studio-well flex flex-wrap items-center gap-1.5 rounded-xl p-2">
            <button
              type="button"
              onClick={() => {
                setStatusFilter('ALL')
                setVisibleLimit(ITEMS_PAGE_SIZE)
              }}
              className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition tabular-nums ${
                statusFilter === 'ALL'
                  ? 'border-white/[0.18] bg-[#343433] text-[#F0F0EF]'
                  : 'border-transparent bg-transparent text-[#9B9A97] hover:bg-[#252525] hover:text-[#E6E6E5]'
              }`}
            >
              All ({statusCounts.ALL})
            </button>

            {RECONCILIATION_STATUS_ORDER.map((st) => {
              const active = statusFilter === st
              const count = statusCounts[st] ?? 0
              const desc = getReconciliationStatusDescription(st)
              return (
                <button
                  key={st}
                  type="button"
                  title={desc}
                  onClick={() => {
                    setStatusFilter(st)
                    setVisibleLimit(ITEMS_PAGE_SIZE)
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition tabular-nums ${
                    active
                      ? getReconciliationBadgeStyle(st)
                      : count > 0
                        ? 'border-white/[0.08] bg-[#191919] text-[#E6E6E5] hover:border-white/[0.18]'
                        : 'border-transparent bg-transparent text-[#6E6D6A] hover:bg-[#252525] hover:text-[#9B9A97]'
                  }`}
                >
                  <span>{formatReconciliationStatus(st)}</span>
                  <span className="font-mono text-[10.5px] opacity-90">{count}</span>
                </button>
              )
            })}
          </div>

          {/* Active Status Plain-Language Explanation + Search */}
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="min-w-[200px] flex-1 text-[11.5px] text-[#9B9A97]">
              {activeStatusDescription ? (
                <span className="inline-flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${getReconciliationBadgeStyle(statusFilter)}`}
                  >
                    {formatReconciliationStatus(statusFilter)}
                  </span>
                  <span className="text-[#E6E6E5]">{activeStatusDescription}</span>
                </span>
              ) : (
                <span>
                  Showing {filteredItems.length} of {cloudScopedItems.length} reconciled records and imported entries.
                </span>
              )}
            </div>

            <div className="relative w-full sm:w-72">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#6E6D6A]" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value)
                  setVisibleLimit(ITEMS_PAGE_SIZE)
                }}
                placeholder="Filter by name, account, drift…"
                aria-label="Filter reconciliation items"
                className="w-full rounded-xl border border-white/[0.10] bg-[#191919] py-1.5 pr-7 pl-8 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear reconciliation filter"
                  className="absolute top-1/2 right-2 -translate-y-1/2 text-[#9B9A97] hover:text-[#F0F0EF]"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>

          {/* Filterable Item List */}
          {filteredItems.length === 0 ? (
            <div className="studio-well rounded-xl p-6 text-center text-xs text-[#9B9A97]">
              No reconciliation items match the selected filter.
            </div>
          ) : (
            <div className="max-h-[460px] space-y-2.5 overflow-y-auto pr-1">
              {filteredItems.slice(0, visibleLimit).map((item, idx) => {
                const status = item.reconciliation_status
                const conflicts = Array.isArray(item.attribute_conflicts)
                  ? item.attribute_conflicts
                  : []
                const candidates = Array.isArray(item.candidates) ? item.candidates : []
                const explanation = getReconciliationStatusDescription(status)
                const itemKey = `${item.kind || 'item'}-${item.entry_id || ''}-${item.asset_id || ''}-${idx}`

                return (
                  <div
                    key={itemKey}
                    className="rounded-xl border border-white/[0.08] bg-[#191919]/90 p-3.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-[13px] font-semibold text-[#F0F0EF]">
                            {item.name || item.entry_id || item.asset_id || 'Unnamed item'}
                          </span>
                          <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] uppercase text-[#9B9A97]">
                            {item.kind === 'record' ? 'Discovered' : 'Imported'}
                          </span>
                          {item.cloud ? (
                            <CloudBadge cloud={item.cloud} />
                          ) : (
                            <span className="rounded border border-[#529CCA]/30 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold uppercase text-[#529CCA]">
                              Off-cloud
                            </span>
                          )}
                          <span
                            className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${getReconciliationBadgeStyle(status)}`}
                          >
                            {formatReconciliationStatus(status)}
                          </span>
                          {item.match_tier != null && (
                            <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] text-[#9B9A97]">
                              {formatMatchTier(item.match_tier)}
                            </span>
                          )}
                        </div>

                        {explanation && statusFilter === 'ALL' && (
                          <p className="mt-1 text-[11px] text-[#9B9A97]">{explanation}</p>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        {item.declared_status && (
                          <span className="rounded-md border border-white/[0.10] bg-[#252525] px-2 py-0.5 font-mono text-[10px] text-[#E6E6E5]">
                            Declared: {formatDeclaredStatus(item.declared_status)}
                          </span>
                        )}
                        {item.governance_state && (
                          <span
                            className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${getGovernanceBadgeStyle(item.governance_state)}`}
                          >
                            {formatGovernanceState(item.governance_state)}
                          </span>
                        )}
                      </div>
                    </div>

                    {/* Metadata line */}
                    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-[#9B9A97]">
                      {item.account_ref && <span>Account: {item.account_ref}</span>}
                      {item.asset_id && (
                        onSelectAsset ? (
                          <button
                            type="button"
                            onClick={() => onSelectAsset(item.asset_id)}
                            className="text-[#529CCA] underline-offset-2 hover:underline"
                          >
                            Asset: {item.asset_id}
                          </button>
                        ) : (
                          <span>Asset: {item.asset_id}</span>
                        )
                      )}
                      {item.entry_id && <span>Entry: {item.entry_id}</span>}
                      {Number(item.missed_scans) > 0 && (
                        <span className="text-[#F2C94C]">
                          Missed {item.missed_scans} {item.missed_scans === 1 ? 'scan' : 'scans'}
                          {item.first_missed_at ? ` since ${formatShortDate(item.first_missed_at)}` : ''}
                        </span>
                      )}
                    </div>

                    {/* Drift Conflicts: declared X / observed Y */}
                    {conflicts.length > 0 && (
                      <div className="mt-2.5 space-y-1.5 rounded-lg border border-[#FFA344]/30 bg-[#2B211B]/70 p-2.5">
                        <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[#FFA344]">
                          Field drift ({conflicts.length})
                        </div>
                        <ul className="space-y-1">
                          {conflicts.map((conflict, cIdx) => (
                            <li
                              key={`${conflict.field || cIdx}-${cIdx}`}
                              className="flex flex-wrap items-baseline gap-1.5 text-[11.5px]"
                            >
                              <span className="font-semibold text-[#F0F0EF]">
                                {formatEnumLabel(conflict.field)}:
                              </span>
                              <span className="font-mono text-[#FFA344]">
                                declared {formatConflictValue(conflict.declared)} / observed{' '}
                                {formatConflictValue(conflict.observed)}
                              </span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* Match Candidates (MATCH_CANDIDATE) */}
                    {status === 'MATCH_CANDIDATE' && candidates.length > 0 && (
                      <div className="mt-2.5 space-y-2 rounded-lg border border-[#F2C94C]/30 bg-[#262117] p-2.5">
                        <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[#F2C94C]">
                          Match candidates ({candidates.length}): human confirmation required
                        </div>
                        <div className="space-y-1.5">
                          {candidates.map((cand) => {
                            const linkKey = `${item.entry_id}:${cand.asset_id}:link`
                            const rejectKey = `${item.entry_id}:${cand.asset_id}:not-same`
                            const scoreNum = Number(cand.score)
                            const scoreLabel = Number.isFinite(scoreNum)
                              ? `${Math.round(scoreNum * 100)}% match`
                              : ''

                            return (
                              <div
                                key={cand.asset_id}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.08] bg-[#191919] px-3 py-2"
                              >
                                <div className="min-w-0 flex-1">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="truncate text-xs font-semibold text-[#F0F0EF]">
                                      {cand.name || cand.asset_id}
                                    </span>
                                    {scoreLabel && (
                                      <span className="rounded border border-[#F2C94C]/30 bg-[#3B2E1D] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#F2C94C] tabular-nums">
                                        {scoreLabel}
                                      </span>
                                    )}
                                  </div>
                                  <div className="truncate font-mono text-[10.5px] text-[#9B9A97]">
                                    {cand.asset_id}
                                  </div>
                                </div>

                                <div className="flex shrink-0 items-center gap-1.5">
                                  <button
                                    type="button"
                                    disabled={Boolean(decisionBusyKey) || !item.entry_id}
                                    onClick={() =>
                                      handleCandidateDecision(
                                        item.entry_id,
                                        cand.asset_id,
                                        'link',
                                        cand.name
                                      )
                                    }
                                    className="inline-flex items-center gap-1 rounded-lg border border-[#4DAB9A]/35 bg-[#1F352E] px-2.5 py-1 text-[11px] font-semibold text-[#4DAB9A] transition hover:bg-[#254038] disabled:opacity-50"
                                  >
                                    {decisionBusyKey === linkKey ? (
                                      <Loader2 className="h-3 w-3 animate-spin" />
                                    ) : (
                                      <Link2 className="h-3 w-3" />
                                    )}
                                    <span>Same asset</span>
                                  </button>

                                  <button
                                    type="button"
                                    disabled={Boolean(decisionBusyKey) || !item.entry_id}
                                    onClick={() =>
                                      handleCandidateDecision(
                                        item.entry_id,
                                        cand.asset_id,
                                        'not-same',
                                        cand.name
                                      )
                                    }
                                    className="inline-flex items-center gap-1 rounded-lg border border-white/[0.12] bg-[#252525] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:border-[#FF7369]/40 hover:text-[#FF7369] disabled:opacity-50"
                                  >
                                    {decisionBusyKey === rejectKey ? (
                                      <Loader2 className="h-3 w-3 animate-spin" />
                                    ) : (
                                      <Unlink className="h-3 w-3" />
                                    )}
                                    <span>Not the same</span>
                                  </button>
                                </div>
                              </div>
                            )
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                )
              })}

              {filteredItems.length > visibleLimit && (
                <button
                  type="button"
                  onClick={() => setVisibleLimit((n) => n + ITEMS_PAGE_SIZE)}
                  className="w-full rounded-xl border border-white/[0.10] bg-[#252525] py-2 text-xs font-semibold text-[#E6E6E5] hover:bg-[#2F2F2F]"
                >
                  Show more ({filteredItems.length - visibleLimit} remaining)
                </button>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  )
}
