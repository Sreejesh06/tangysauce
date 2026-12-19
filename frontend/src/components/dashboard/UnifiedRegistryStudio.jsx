import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileCode2,
  GitBranch,
  Info,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  UserCheck,
  X,
  XCircle,
} from 'lucide-react'

const COVERAGE_META = {
  COMPLETE: {
    label: 'SCM coverage: Complete',
    cls: 'border-[#4DAB9A]/35 bg-[#1F352E] text-[#4DAB9A]',
    detail: 'All configured repositories scanned cleanly. Unmatched cloud assets are eligible for shadow triage.',
  },
  PARTIAL: {
    label: 'SCM coverage: Partial',
    cls: 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFA344]',
    detail: 'Some repositories errored or used stale snapshots. Unmatched assets without positive shadow signals are held as coverage gaps.',
  },
  TRUNCATED: {
    label: 'SCM coverage: Truncated',
    cls: 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFA344]',
    detail: 'One or more repositories hit file or byte limits. Unmatched assets without positive shadow signals are held as coverage gaps.',
  },
  NONE: {
    label: 'SCM coverage: Not connected',
    cls: 'border-[#529CCA]/35 bg-[#1E3244] text-[#529CCA]',
    detail: 'Connect GitHub, GitLab, Bitbucket, or Azure DevOps to match cloud AI against Terraform, repos, and CI/CD without false shadows.',
  },
}

const STUDIO_TABS = [
  { id: 'proposed', label: 'Needs approval' },
  { id: 'shadow', label: 'Shadow AI' },
  { id: 'gaps', label: 'Coverage gaps' },
  { id: 'drift', label: 'Drift & re-review' },
  { id: 'planned', label: 'Not deployed' },
  { id: 'external', label: 'External code-only' },
  { id: 'all', label: 'All assets' },
]

// Local humanizers keep this module self-contained without importing from postureAdapter.js.
const STATE_LABELS = {
  PROPOSED_APPROVED: 'Ready to approve',
  APPROVED: 'Approved',
  REGISTERED: 'Approved',
  AUTO_APPROVED: 'Approved automatically',
  SHADOW: 'Shadow AI',
  CONFIRMED_SHADOW: 'Shadow AI',
  ACCEPTED_SHADOW: 'Shadow (waived)',
  UNREGISTERED_IN_GRACE: 'In grace period',
  UNATTRIBUTED_COVERAGE_GAP: 'Unmatched (scan incomplete)',
  COVERAGE_GAP: 'Unmatched (scan incomplete)',
  REJECTED: 'Rejected',
  RETIRED: 'Retired',
  MATCHED: 'Matched to code',
  MATCHED_WITH_DRIFT: 'Matched (with drift)',
  MATCH_CANDIDATE: 'Possible match',
  DECLARED_NOT_DEPLOYED: 'Declared, not deployed',
  PLANNED_IN_IAC: 'Planned in IaC',
  STATE_GHOST: 'State file ghost',
  UNMATCHED: 'Unmatched',
  PENDING: 'Pending review',
  NEEDS_REVIEW: 'Needs review',
}

const DRIFT_LABELS = {
  NONE: 'No drift',
  NO_DRIFT: 'No drift',
  DRIFTED: 'Drifted',
  IAC_DRIFT: 'IaC drift',
  SECURITY_DRIFT: 'Security drift',
  CONFIG_DRIFT: 'Config drift',
  BASELINE_DRIFT: 'Baseline drift',
  APPROVAL_INVALIDATED: 'Re-approval needed',
  MODIFIED: 'Modified since approval',
  CHANGE_PENDING: 'Change pending review',
}

const AUDIT_EVENT_LABELS = {
  APPROVE: 'Approved',
  BULK_APPROVE: 'Bulk approved',
  REJECT: 'Rejected',
  RETIRE: 'Retired',
  ACCEPT_SHADOW: 'Waived for 30 days',
  ASSIGN_OWNER: 'Owner assigned',
  REVALIDATE_DRIFT: 'Drift re-approved',
  AUTO_PROMOTE: 'Promoted automatically',
  AUTO_APPROVE: 'Approved automatically',
  STATE_CHANGE: 'Status changed',
  DRIFT_DETECTED: 'Drift detected',
  WAIVER_EXPIRED: 'Waiver expired',
}

const CONTROL_LABELS = {
  local_auth_disabled: 'Local authentication disabled',
  public_network_access_disabled: 'Public network access disabled',
  guardrail_attached: 'Guardrail policy attached',
  network_isolated: 'Network isolation configured',
  cmk_encrypted: 'Customer-managed key encryption',
}

const DEMO_READONLY_REASON = 'Read-only in Demo Mode: switch to Live to approve or save changes.'

function humanizeToken(raw) {
  const s = String(raw || '').trim()
  if (!s) return ''
  return s
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .toLowerCase()
    .replace(/^\w/, (c) => c.toUpperCase())
}

function formatStateLabel(raw) {
  const key = String(raw || '').trim().toUpperCase()
  if (!key) return 'Unknown'
  return STATE_LABELS[key] || humanizeToken(key)
}

function formatDriftLabel(raw) {
  const key = String(raw || '').trim().toUpperCase()
  if (!key || key === 'NONE' || key === 'NO_DRIFT') return 'No drift detected'
  return DRIFT_LABELS[key] || CONTROL_LABELS[String(raw || '').trim().toLowerCase()] || humanizeToken(key)
}

function formatAuditEventLabel(raw) {
  const key = String(raw || '').trim().toUpperCase()
  if (!key) return 'Updated'
  return AUDIT_EVENT_LABELS[key] || humanizeToken(key)
}

function formatSignalLabel(raw) {
  const s = String(raw || '').trim()
  if (!s) return ''
  return CONTROL_LABELS[s.toLowerCase()] || humanizeToken(s)
}

function formatStateBadgeClass(raw) {
  const key = String(raw || '').trim().toUpperCase()
  if (key === 'APPROVED' || key === 'REGISTERED' || key === 'AUTO_APPROVED' || key === 'MATCHED') {
    return 'border-[#4DAB9A]/35 bg-[#1F352E] text-[#4DAB9A]'
  }
  if (key === 'PROPOSED_APPROVED' || key === 'MATCH_CANDIDATE' || key === 'UNREGISTERED_IN_GRACE') {
    return 'border-[#529CCA]/35 bg-[#1E3244] text-[#8AC4E8]'
  }
  if (key === 'SHADOW' || key === 'CONFIRMED_SHADOW' || key === 'ACCEPTED_SHADOW' || key === 'UNATTRIBUTED_COVERAGE_GAP' || key === 'COVERAGE_GAP' || key === 'MATCHED_WITH_DRIFT') {
    return 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFB86C]'
  }
  if (key === 'REJECTED') {
    return 'border-[#FF7369]/35 bg-[#3A2322] text-[#FF9B93]'
  }
  return 'border-white/[0.12] bg-[#252525] text-[#C8C7C3]'
}

function extractRepoFromSource(iacSource, explObj = null) {
  const refs = explObj?.source_refs
  if (Array.isArray(refs)) {
    const withRepo = refs.find((r) => r && String(r.repo || '').trim())
    if (withRepo) return String(withRepo.repo).trim()
  }
  if (explObj?.repo && String(explObj.repo).trim()) return String(explObj.repo).trim()
  if (explObj?.matched_repo && String(explObj.matched_repo).trim()) return String(explObj.matched_repo).trim()
  if (iacSource && typeof iacSource === 'object' && iacSource.repo) {
    return String(iacSource.repo).trim()
  }
  const str = typeof iacSource === 'string' ? iacSource.trim() : ''
  if (!str) return ''
  // Format from _format_decl_source: https://github.com/org/repo@sha:path/file.tf:line
  const urlMatch = str.match(/^https?:\/\/[^/]+\/([^@:\s]+?)(?:\.git)?(?:@[^:]+)?(?::|$)/i)
  if (urlMatch?.[1]) return urlMatch[1].replace(/\/$/, '')
  // Format: org/repo:path/file.tf
  const colonIdx = str.indexOf(':')
  if (colonIdx > 0 && str.slice(0, colonIdx).includes('/')) {
    const candidate = str.slice(0, colonIdx).split('@')[0].trim()
    if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(candidate)) return candidate
  }
  return ''
}

function inferCloudFromType(rawType) {
  const t = String(rawType || '').toLowerCase()
  if (!t) return ''
  if (t.includes('azure') || t.includes('azurerm') || t.includes('microsoft.')) return 'azure'
  if (t.includes('aws') || t.includes('amazon') || t.includes('bedrock') || t.includes('sagemaker')) return 'aws'
  if (t.includes('gcp') || t.includes('google') || t.includes('vertex')) return 'gcp'
  return ''
}

function matchesCloudFilter(entryCloud, fallbackType, cloudFilter) {
  if (!cloudFilter || cloudFilter === 'all') return true
  const target = String(cloudFilter).toLowerCase()
  const resolved = String(entryCloud || '').toLowerCase() || inferCloudFromType(fallbackType)
  if (!resolved) return false
  return resolved === target
}

function coverageWorstLevel(scmCoverage) {
  const vals = Object.values(scmCoverage || {}).map((c) => String(c?.coverage_level || 'NONE').toUpperCase())
  if (!vals.length) return 'NONE'
  if (vals.includes('NONE')) return 'NONE'
  if (vals.includes('PARTIAL')) return 'PARTIAL'
  if (vals.includes('TRUNCATED')) return 'TRUNCATED'
  return 'COMPLETE'
}

export default function UnifiedRegistryStudio({
  adminToken = '',
  runtimeMode = 'live',
  cloudFilter = 'all',
  initialAssetId = '',
  onClearInitialAssetId,
  onSelectAsset,
  onOpenCodeRepo,
  onMutated,
}) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [tab, setTab] = useState('proposed')
  const [busyId, setBusyId] = useState('')
  const [bulkBusy, setBulkBusy] = useState(false)
  const [feedback, setFeedback] = useState('')
  const [explItem, setExplItem] = useState(null)
  const [explLoading, setExplLoading] = useState(false)
  const [waiverDraft, setWaiverDraft] = useState(null)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [enforcementMode, setEnforcementMode] = useState('advisory')
  const [stakeholders, setStakeholders] = useState([])
  const [settingsBusy, setSettingsBusy] = useState(false)
  const explRef = useRef(null)
  const handledInitialRef = useRef('')

  const isDemo = runtimeMode === 'demo'

  const authHeaders = useMemo(() => {
    const h = { 'Content-Type': 'application/json' }
    if (adminToken) h['X-Registry-Admin-Token'] = adminToken
    return h
  }, [adminToken])

  const loadUnified = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const res = await fetch('/api/registry/unified')
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const json = await res.json()
      setData(json)
      setEnforcementMode(json.enforcement_mode || 'advisory')
    } catch (err) {
      setError(`Unable to load unified registry (${err.message}).`)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadUnified()
  }, [loadUnified, runtimeMode])

  const openExplanation = useCallback(
    async (assetId, { scroll = false } = {}) => {
      if (!assetId) return
      setExplLoading(true)
      try {
        const res = await fetch(`/api/registry/${encodeURIComponent(assetId)}/explanation`)
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        const json = await res.json()
        setExplItem(json)
        onSelectAsset?.(assetId)
        if (scroll) {
          setTimeout(() => {
            explRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
          }, 80)
        }
      } catch (err) {
        setFeedback(`Failed to load explanation: ${err.message}`)
      } finally {
        setExplLoading(false)
      }
    },
    [onSelectAsset]
  )

  useEffect(() => {
    if (!initialAssetId) {
      handledInitialRef.current = ''
      return
    }
    if (data?.items?.length && handledInitialRef.current !== initialAssetId) {
      handledInitialRef.current = initialAssetId
      openExplanation(initialAssetId, { scroll: true })
      onClearInitialAssetId?.()
    }
  }, [initialAssetId, data, openExplanation, onClearInitialAssetId])

  const openSettings = async () => {
    setSettingsOpen(true)
    try {
      const res = await fetch('/api/registry/stakeholders')
      if (res.ok) {
        const json = await res.json()
        setEnforcementMode(json.enforcement_mode || 'advisory')
        setStakeholders(Array.isArray(json.stakeholders) ? json.stakeholders : [])
      }
    } catch {
      // Keep current values
    }
  }

  const saveStakeholders = async () => {
    if (isDemo) {
      setFeedback(DEMO_READONLY_REASON)
      return
    }
    setSettingsBusy(true)
    setFeedback('')
    try {
      const res = await fetch('/api/registry/stakeholders', {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({ enforcement_mode: enforcementMode, stakeholders }),
      })
      const json = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(json.detail || `HTTP ${res.status}`)
      setFeedback(`Saved authority mode: ${json.enforcement_mode === 'enforced' ? 'Enforced' : 'Advisory'}.`)
      setSettingsOpen(false)
      await loadUnified()
    } catch (err) {
      setFeedback(`Authority save failed: ${err.message}`)
    } finally {
      setSettingsBusy(false)
    }
  }

  const runTriage = async (item, action, extra = {}) => {
    if (isDemo) {
      setFeedback(DEMO_READONLY_REASON)
      return
    }
    setBusyId(item.asset_id)
    setFeedback('')
    try {
      const res = await fetch(`/api/registry/${encodeURIComponent(item.asset_id)}/triage`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          action,
          owner: extra.owner ?? item.owner ?? '',
          team: item.team ?? '',
          notes: extra.notes ?? '',
          ticket_ref: extra.ticket_ref ?? '',
          waiver_days: extra.waiver_days ?? 30,
          actor: extra.actor ?? 'security-reviewer',
        }),
      })
      const json = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(json.detail || `HTTP ${res.status}`)
      setFeedback(`${item.name}: ${formatAuditEventLabel(action)} (${formatStateLabel(json.governance_state)}).`)
      setWaiverDraft(null)
      await loadUnified()
      onMutated?.()
    } catch (err) {
      setFeedback(`Action failed: ${err.message}`)
    } finally {
      setBusyId('')
    }
  }

  const runBulkApprove = async () => {
    if (isDemo) {
      setFeedback(DEMO_READONLY_REASON)
      return
    }
    const eligibleIds = filteredItems
      .filter((r) => r.governance_state === 'PROPOSED_APPROVED' && r.match_tier === 1 && r.match_confidence >= 0.9 && r.owner)
      .map((r) => r.asset_id)
    if (!eligibleIds.length) {
      setFeedback('No eligible Tier-1 (90%+ match) assets with an owner in this view.')
      return
    }
    setBulkBusy(true)
    setFeedback('')
    try {
      const res = await fetch('/api/registry/bulk-approve', {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          asset_ids: eligibleIds,
          actor: 'security-reviewer',
          notes: 'Bulk approved Tier-1 engineered matches',
        }),
      })
      const json = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(json.detail || `HTTP ${res.status}`)
      setFeedback(`Bulk approved ${(json.approved || []).length} asset(s); skipped ${(json.skipped || []).length}.`)
      await loadUnified()
      onMutated?.()
    } catch (err) {
      setFeedback(`Bulk approve failed: ${err.message}`)
    } finally {
      setBulkBusy(false)
    }
  }

  const items = useMemo(() => {
    const raw = Array.isArray(data?.items) ? data.items : []
    if (!cloudFilter || cloudFilter === 'all') return raw
    return raw.filter((r) => String(r.asset_id || '').toLowerCase().startsWith(`${cloudFilter.toLowerCase()}:`))
  }, [data, cloudFilter])

  const plannedItems = useMemo(() => {
    const raw = Array.isArray(data?.declared_not_deployed) ? data.declared_not_deployed : []
    return raw.filter((d) => matchesCloudFilter(d?.cloud, d?.canonical_resource_type, cloudFilter))
  }, [data, cloudFilter])

  const externalItems = useMemo(() => {
    const raw = Array.isArray(data?.external_saas_code_only) ? data.external_saas_code_only : []
    if (!cloudFilter || cloudFilter === 'all') return raw
    return raw.filter((e) => matchesCloudFilter(e?.cloud, '', cloudFilter))
  }, [data, cloudFilter])

  const filteredItems = useMemo(() => {
    if (tab === 'proposed') return items.filter((r) => r.governance_state === 'PROPOSED_APPROVED')
    if (tab === 'shadow') return items.filter((r) => r.governance_state === 'SHADOW' || r.governance_state === 'ACCEPTED_SHADOW')
    if (tab === 'gaps') return items.filter((r) => r.reconciliation_state === 'UNATTRIBUTED_COVERAGE_GAP')
    if (tab === 'drift') return items.filter((r) => Boolean(r.change_pending_flag))
    if (tab === 'all') return items
    return []
  }, [items, tab])

  const counts = useMemo(
    () => ({
      proposed: items.filter((r) => r.governance_state === 'PROPOSED_APPROVED').length,
      shadow: items.filter((r) => r.governance_state === 'SHADOW' || r.governance_state === 'ACCEPTED_SHADOW').length,
      gaps: items.filter((r) => r.reconciliation_state === 'UNATTRIBUTED_COVERAGE_GAP').length,
      drift: items.filter((r) => Boolean(r.change_pending_flag)).length,
      planned: plannedItems.length,
      external: externalItems.length,
      all: items.length,
    }),
    [items, plannedItems, externalItems]
  )

  const selectedListItem = useMemo(
    () => (explItem ? items.find((r) => r.asset_id === explItem.asset_id) || null : null),
    [explItem, items]
  )

  const worstCov = coverageWorstLevel(data?.scm_coverage)
  const covMeta = COVERAGE_META[worstCov] || COVERAGE_META.NONE

  if (loading && !data) {
    return (
      <div className="flex items-center gap-2 rounded-2xl border border-white/[0.08] bg-[#202020] p-4 text-xs text-[#9B9A97]">
        <Loader2 className="h-3.5 w-3.5 animate-spin text-[#529CCA]" /> Loading unified AI registry reconciliation...
      </div>
    )
  }

  return (
    <div className="min-w-0 space-y-3 rounded-2xl border border-white/[0.08] bg-[#202020] p-3.5 sm:p-5">
      {/* Coverage Banner + Controls */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${covMeta.cls}`}>
            <GitBranch className="h-3 w-3 shrink-0" /> {covMeta.label}
          </span>
          <span className="text-[11.5px] leading-snug text-[#9B9A97]">{covMeta.detail}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            className="rounded-full border border-white/[0.1] bg-[#252525] px-2.5 py-0.5 text-[10.5px] font-medium text-[#C8C7C3]"
            title="Prevents self-approval and automated bot approval of AI assets when set to Enforced."
          >
            Separation of duties: {enforcementMode === 'enforced' ? 'Enforced' : 'Advisory'}
          </span>
          <button
            type="button"
            onClick={openSettings}
            className="inline-flex min-h-[32px] items-center gap-1 rounded-lg border border-white/[0.12] bg-[#252525] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#2E2E2E]"
          >
            <Sliders className="h-3 w-3" /> Authority settings
          </button>
          {tab === 'proposed' && counts.proposed > 0 && (
            <button
              type="button"
              onClick={runBulkApprove}
              disabled={bulkBusy || isDemo}
              title={isDemo ? DEMO_READONLY_REASON : 'Approve all Tier-1 matches with 90%+ confidence and an assigned owner'}
              className="inline-flex min-h-[32px] items-center gap-1 rounded-lg border border-[#4DAB9A]/40 bg-[#1F352E] px-2.5 py-1 text-[11px] font-semibold text-[#4DAB9A] transition hover:bg-[#264239] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {bulkBusy ? <Loader2 className="h-3 w-3 animate-spin" /> : <ShieldCheck className="h-3 w-3" />}
              Bulk approve Tier-1
            </button>
          )}
        </div>
      </div>

      {isDemo && (
        <div
          role="status"
          className="flex items-start gap-2 rounded-xl border border-[#529CCA]/30 bg-[#192836] px-3 py-2 text-[11.5px] text-[#BFE0F5]"
        >
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#529CCA]" />
          <span>{DEMO_READONLY_REASON}</span>
        </div>
      )}

      {error && (
        <div role="alert" className="rounded-lg border border-[#FF7369]/35 bg-[#3A2322] px-3 py-2 text-xs text-[#FF9B93]">
          {error}
        </div>
      )}
      {feedback && (
        <div className="rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-3 py-1.5 text-xs text-[#BFE0F5]">
          {feedback}
        </div>
      )}

      {/* Sub-tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-white/[0.08] pb-2.5" role="tablist" aria-label="Registry reconciliation queues">
        {STUDIO_TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`min-h-[32px] rounded-lg px-2.5 py-1 text-[11.5px] font-semibold transition ${
              tab === t.id
                ? 'bg-[#2F2F2F] text-[#F1F1F0] ring-1 ring-white/[0.15]'
                : 'text-[#9B9A97] hover:bg-[#262626] hover:text-[#E6E6E5]'
            }`}
          >
            {t.label} <span className="ml-1 font-mono text-[10px] opacity-85 tabular-nums">{counts[t.id]}</span>
          </button>
        ))}
      </div>

      {/* Declared Not Deployed bucket */}
      {tab === 'planned' && (
        <div className="space-y-1.5">
          {plannedItems.length === 0 ? (
            <p className="py-4 text-center text-xs text-[#9B9A97]">
              {cloudFilter && cloudFilter !== 'all'
                ? `No declared IaC resources pending deployment for ${cloudFilter.toUpperCase()}.`
                : 'No declared IaC resources pending deployment.'}
            </p>
          ) : (
            plannedItems.map((d, i) => (
              <div
                key={`${d.repo}-${d.file_path}-${d.name}-${i}`}
                className="flex min-w-0 flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.06] bg-[#191919] px-3 py-2.5 text-xs"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-[#E6E6E5]">{d.name}</span>
                    <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 text-[10px] text-[#C8C7C3]">
                      {formatStateLabel(d.kind)}
                    </span>
                    {d.cloud && (
                      <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] uppercase text-[#9B9A97]">
                        {d.cloud}
                      </span>
                    )}
                  </div>
                  <div className="mt-0.5 break-all font-mono text-[11px] text-[#9B9A97]">
                    {d.canonical_resource_type} · {d.repo} · {d.file_path}
                    {d.line ? `:${d.line}` : ''}
                  </div>
                </div>
                {d.repo && onOpenCodeRepo && (
                  <button
                    type="button"
                    onClick={() => onOpenCodeRepo(d.repo)}
                    className="inline-flex min-h-[30px] shrink-0 items-center gap-1 rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#8AC4E8] transition hover:bg-[#253D52]"
                  >
                    <span>Jump to Code &amp; IaC</span>
                    <ArrowUpRight className="h-3 w-3" />
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {/* Inverse Shadow: External SaaS AI / Remote MCP in Code */}
      {tab === 'external' && (
        <div className="space-y-1.5">
          {externalItems.length === 0 ? (
            <p className="py-4 text-center text-xs text-[#9B9A97]">
              {cloudFilter && cloudFilter !== 'all'
                ? `No cloud-scoped external AI references for ${cloudFilter.toUpperCase()}. Switch to All clouds to inspect SaaS code-only repos.`
                : 'No code-only external AI or remote MCP references detected.'}
            </p>
          ) : (
            externalItems.map((e, i) => (
              <div key={`${e.repo}-${i}`} className="min-w-0 rounded-xl border border-[#FFA344]/25 bg-[#2A2018] px-3 py-2.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <span className="break-all font-semibold text-[#FFD5A8]">{e.repo}</span>
                    <span className="font-mono text-[10.5px] text-[#FFA344]">{e.default_branch}</span>
                  </div>
                  {e.repo && onOpenCodeRepo && (
                    <button
                      type="button"
                      onClick={() => onOpenCodeRepo(e.repo)}
                      className="inline-flex min-h-[30px] shrink-0 items-center gap-1 rounded-lg border border-[#FFA344]/35 bg-[#3F2A1D] px-2.5 py-1 text-[11px] font-semibold text-[#FFD5A8] transition hover:bg-[#4D3424]"
                    >
                      <span>Jump to Code &amp; IaC</span>
                      <ArrowUpRight className="h-3 w-3" />
                    </button>
                  )}
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {(e.external_ai_refs || []).map((r, j) => (
                    <span key={j} className="break-all rounded bg-black/30 px-1.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5]">
                      {humanizeToken(r.kind)}: {r.identifier}
                    </span>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* Cloud Registry Items List */}
      {tab !== 'planned' && tab !== 'external' && (
        <div className="space-y-1.5">
          {filteredItems.length === 0 ? (
            <p className="py-4 text-center text-xs text-[#9B9A97]">No assets in this queue.</p>
          ) : (
            filteredItems.slice(0, 50).map((item) => {
              const isExplOpen = explItem?.asset_id === item.asset_id
              const stateKey = item.reconciliation_state || item.governance_state
              const repoName = extractRepoFromSource(item.iac_source)
              return (
                <div
                  key={item.asset_id}
                  className={`flex min-w-0 flex-wrap items-center justify-between gap-2.5 rounded-xl border px-3 py-2.5 text-xs transition ${
                    isExplOpen
                      ? 'border-[#529CCA]/45 bg-[#1A2632]'
                      : 'border-white/[0.06] bg-[#191919]'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => openExplanation(item.asset_id, { scroll: true })}
                        className="inline-flex min-w-0 items-center gap-1 break-words text-left font-semibold text-[#F1F1F0] hover:text-[#8AC4E8]"
                      >
                        <span className="truncate">{item.name}</span>
                        <ChevronRight className="h-3 w-3 shrink-0 opacity-60" />
                      </button>
                      <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${formatStateBadgeClass(stateKey)}`}>
                        {formatStateLabel(stateKey)}
                      </span>
                      {item.match_tier && (
                        <span className="rounded bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] text-[#8AC4E8] tabular-nums">
                          Tier {item.match_tier} · {Math.round((item.match_confidence || 0) * 100)}%
                        </span>
                      )}
                      {item.change_pending_flag && (
                        <span className="inline-flex items-center gap-1 rounded border border-[#FF7369]/30 bg-[#3A2322] px-1.5 py-0.5 text-[10px] font-semibold text-[#FF9B93]">
                          <AlertTriangle className="h-2.5 w-2.5 shrink-0" />
                          <span>{formatDriftLabel(item.integrity_drift_state)}</span>
                        </span>
                      )}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-[#9B9A97]">
                      <span>Owner: {item.owner || 'Unassigned'}</span>
                      {item.iac_source && (
                        <span className="truncate font-mono text-[10.5px]">· {item.iac_source}</span>
                      )}
                      {item.ticket_ref && <span>· Ticket: {item.ticket_ref}</span>}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => (isExplOpen ? setExplItem(null) : openExplanation(item.asset_id, { scroll: true }))}
                      aria-expanded={isExplOpen}
                      aria-controls="registry-provenance-panel"
                      className="inline-flex min-h-[30px] items-center gap-1 rounded-lg border border-white/[0.1] bg-[#252525] px-2 py-1 text-[10.5px] font-semibold text-[#C8C7C3] transition hover:bg-[#2F2F2F] hover:text-[#F1F1F0]"
                    >
                      <Info className="h-3 w-3 shrink-0" />
                      <span>Why is it in this queue?</span>
                      {isExplOpen ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                    </button>

                    {repoName && onOpenCodeRepo && (
                      <button
                        type="button"
                        onClick={() => onOpenCodeRepo(repoName)}
                        className="inline-flex min-h-[30px] items-center gap-1 rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2 py-1 text-[10.5px] font-semibold text-[#8AC4E8] transition hover:bg-[#253D52]"
                      >
                        <span>Jump to Code &amp; IaC</span>
                        <ArrowUpRight className="h-3 w-3" />
                      </button>
                    )}

                    {tab === 'drift' ? (
                      <button
                        type="button"
                        disabled={isDemo || busyId === item.asset_id}
                        title={isDemo ? DEMO_READONLY_REASON : 'Confirm drift review and re-approve asset'}
                        onClick={() => runTriage(item, 'REVALIDATE_DRIFT', { notes: 'Re-reviewed drift' })}
                        className="inline-flex min-h-[30px] items-center gap-1 rounded-lg border border-[#4DAB9A]/40 bg-[#1F352E] px-2 py-1 text-[10.5px] font-semibold text-[#4DAB9A] transition hover:bg-[#264239] disabled:cursor-not-allowed disabled:opacity-45"
                      >
                        <CheckCircle2 className="h-3 w-3" /> Re-approve
                      </button>
                    ) : (
                      <>
                        <button
                          type="button"
                          disabled={isDemo || busyId === item.asset_id || !item.owner}
                          title={
                            isDemo
                              ? DEMO_READONLY_REASON
                              : item.owner
                                ? 'Approve this asset into the registry'
                                : 'Assign an owner before approving'
                          }
                          onClick={() => runTriage(item, 'APPROVE', { notes: 'Approved in registry review' })}
                          className="inline-flex min-h-[30px] items-center gap-1 rounded-lg border border-[#4DAB9A]/40 bg-[#1F352E] px-2 py-1 text-[10.5px] font-semibold text-[#4DAB9A] transition hover:bg-[#264239] disabled:cursor-not-allowed disabled:opacity-45"
                        >
                          <CheckCircle2 className="h-3 w-3" /> Approve asset
                        </button>
                        {tab === 'shadow' && (
                          <button
                            type="button"
                            disabled={isDemo || busyId === item.asset_id}
                            title={isDemo ? DEMO_READONLY_REASON : 'Record a 30-day shadow waiver with justification'}
                            onClick={() => setWaiverDraft({ item, ticket_ref: '', notes: '', waiver_days: 30 })}
                            className="inline-flex min-h-[30px] items-center gap-1 rounded-lg border border-[#FFA344]/40 bg-[#3F2A1D] px-2 py-1 text-[10.5px] font-semibold text-[#FFB86C] transition hover:bg-[#4D3424] disabled:cursor-not-allowed disabled:opacity-45"
                          >
                            <ShieldAlert className="h-3 w-3" /> Waive for 30 days
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={isDemo || busyId === item.asset_id}
                          title={isDemo ? DEMO_READONLY_REASON : 'Reject this asset from the approved registry'}
                          onClick={() => runTriage(item, 'REJECT', { notes: 'Rejected in registry review' })}
                          className="inline-flex min-h-[30px] items-center gap-1 rounded-lg border border-[#FF7369]/40 bg-[#3A2322] px-2 py-1 text-[10.5px] font-semibold text-[#FF9B93] transition hover:bg-[#482C2A] disabled:cursor-not-allowed disabled:opacity-45"
                        >
                          <XCircle className="h-3 w-3" /> Reject
                        </button>
                      </>
                    )}
                  </div>
                </div>
              )
            })
          )}
        </div>
      )}

      {/* Shadow Waiver Panel */}
      {waiverDraft && (
        <div className="rounded-xl border border-[#FFA344]/35 bg-[#2A2018] p-3 text-xs">
          <div className="mb-2 flex items-center justify-between gap-2 font-semibold text-[#FFD5A8]">
            <span>Waive shadow asset for 30 days: {waiverDraft.item.name}</span>
            <button
              type="button"
              onClick={() => setWaiverDraft(null)}
              aria-label="Close waiver form"
              className="rounded p-1 text-[#FFD5A8] hover:bg-black/20"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="grid gap-2 sm:grid-cols-3">
            <input
              placeholder="Ticket ref (e.g. SEC-104)"
              value={waiverDraft.ticket_ref}
              onChange={(e) => setWaiverDraft({ ...waiverDraft, ticket_ref: e.target.value })}
              className="min-h-[34px] rounded border border-white/[0.15] bg-[#191919] px-2 py-1 text-[#E6E6E5] placeholder-[#7B7A76]"
            />
            <input
              placeholder="Justification"
              value={waiverDraft.notes}
              onChange={(e) => setWaiverDraft({ ...waiverDraft, notes: e.target.value })}
              className="min-h-[34px] rounded border border-white/[0.15] bg-[#191919] px-2 py-1 text-[#E6E6E5] placeholder-[#7B7A76]"
            />
            <button
              type="button"
              disabled={isDemo}
              title={isDemo ? DEMO_READONLY_REASON : 'Confirm 30-day shadow waiver'}
              onClick={() => runTriage(waiverDraft.item, 'ACCEPT_SHADOW', waiverDraft)}
              className="min-h-[34px] rounded bg-[#FFA344] px-2 py-1 font-semibold text-[#1A140E] disabled:cursor-not-allowed disabled:opacity-50"
            >
              Confirm 30-day waiver
            </button>
          </div>
        </div>
      )}

      {/* Authority / Separation of Duties Modal */}
      {settingsOpen && (
        <div className="rounded-xl border border-white/[0.12] bg-[#191919] p-3.5 text-xs">
          <div className="mb-1.5 flex items-center justify-between gap-2 font-semibold text-[#F1F1F0]">
            <span>Stakeholder authority &amp; separation of duties</span>
            <button
              type="button"
              onClick={() => setSettingsOpen(false)}
              aria-label="Close authority settings"
              className="rounded p-1 text-[#9B9A97] hover:text-[#F1F1F0]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <p className="mb-2.5 text-[11px] text-[#9B9A97]">
            Separation of duties ensures the person or pipeline deploying an AI asset cannot approve it alone.
          </p>
          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={enforcementMode}
              onChange={(e) => setEnforcementMode(e.target.value)}
              aria-label="Separation of duties enforcement mode"
              className="min-h-[34px] rounded border border-white/[0.15] bg-[#252525] px-2 py-1 text-[#E6E6E5]"
            >
              <option value="advisory">Advisory (warn on self-approval)</option>
              <option value="enforced">Enforced (block self and bot approval)</option>
            </select>
            <button
              type="button"
              disabled={settingsBusy || isDemo}
              title={isDemo ? DEMO_READONLY_REASON : 'Save separation of duties enforcement mode'}
              onClick={saveStakeholders}
              className="min-h-[34px] rounded bg-[#529CCA] px-3 py-1 font-semibold text-[#0F1B24] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {settingsBusy ? 'Saving...' : 'Save mode'}
            </button>
          </div>
        </div>
      )}

      {/* Provenance & Evidence Explanation Panel */}
      {(explLoading || explItem) && (
        <div
          id="registry-provenance-panel"
          ref={explRef}
          className="min-w-0 rounded-xl border border-[#529CCA]/35 bg-[#15202A] p-3.5 text-xs"
        >
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] pb-2">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="font-semibold text-[#BFE0F5]">
                {explLoading ? 'Loading provenance...' : `Why is it in this queue? · ${explItem?.name}`}
              </span>
              {explItem && (
                <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${formatStateBadgeClass(explItem.reconciliation_state || explItem.governance_state)}`}>
                  {formatStateLabel(explItem.reconciliation_state || explItem.governance_state)}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              {explItem && (() => {
                const repo = extractRepoFromSource(selectedListItem?.iac_source, explItem.explanation)
                if (!repo || !onOpenCodeRepo) return null
                return (
                  <button
                    type="button"
                    onClick={() => onOpenCodeRepo(repo)}
                    className="inline-flex min-h-[28px] items-center gap-1 rounded-lg border border-[#529CCA]/40 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#BFE0F5] transition hover:bg-[#253D52]"
                  >
                    <span>Jump to Code &amp; IaC</span>
                    <ArrowUpRight className="h-3 w-3" />
                  </button>
                )
              })()}
              <button
                type="button"
                onClick={() => setExplItem(null)}
                aria-label="Close provenance breakdown"
                className="rounded p-1 text-[#9B9A97] hover:text-[#F1F1F0]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {explItem && (() => {
            const matchedSignals = explItem.explanation?.matched_signals || []
            const missingSignals = explItem.explanation?.missing_signals || []
            const disqualifiers = explItem.explanation?.disqualifiers || []
            const iacSourceStr = selectedListItem?.iac_source || explItem.explanation?.iac_source || ''
            const repo = extractRepoFromSource(iacSourceStr, explItem.explanation)
            const sourceRefs = Array.isArray(explItem.explanation?.source_refs) ? explItem.explanation.source_refs : []
            const ownerVal = selectedListItem?.owner || explItem.approver || 'Not assigned'
            const ownerBasis = explItem.approval_basis ? humanizeToken(explItem.approval_basis) : (repo ? 'Repository / IaC ownership' : 'No verified source yet')
            const pendingReasons = Array.isArray(explItem.change_pending_reasons) ? explItem.change_pending_reasons : []
            const hasDrift = Boolean(explItem.change_pending_flag || (explItem.integrity_drift_state && explItem.integrity_drift_state !== 'NONE' && explItem.integrity_drift_state !== 'NO_DRIFT'))

            return (
              <div className="space-y-3">
                {/* 3-card summary: Declared in IaC / Owner source / Live drift */}
                <div className="grid gap-2.5 md:grid-cols-3">
                  <div className="rounded-lg border border-white/[0.08] bg-[#191919]/90 p-2.5">
                    <div className="mb-1 flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                      <FileCode2 className="h-3.5 w-3.5 text-[#529CCA]" />
                      <span>Declared in IaC</span>
                    </div>
                    {sourceRefs.length > 0 ? (
                      <div className="space-y-1 text-[11px] text-[#E6E6E5]">
                        <div className="break-all font-medium">{sourceRefs[0].repo || repo || 'Linked repository'}</div>
                        <div className="break-all font-mono text-[10.5px] text-[#9B9A97]">
                          {sourceRefs[0].file_path || 'File not specified'}
                          {sourceRefs[0].line ? `:${sourceRefs[0].line}` : ''}
                        </div>
                      </div>
                    ) : iacSourceStr ? (
                      <div className="break-all font-mono text-[10.5px] text-[#E6E6E5]">{iacSourceStr}</div>
                    ) : (
                      <div className="text-[11px] text-[#9B9A97]">No IaC declaration matched yet.</div>
                    )}
                  </div>

                  <div className="rounded-lg border border-white/[0.08] bg-[#191919]/90 p-2.5">
                    <div className="mb-1 flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                      <UserCheck className="h-3.5 w-3.5 text-[#4DAB9A]" />
                      <span>Owner source</span>
                    </div>
                    <div className="text-[11.5px] font-medium text-[#E6E6E5]">{ownerVal}</div>
                    <div className="mt-0.5 text-[10.5px] text-[#9B9A97]">Basis: {ownerBasis}</div>
                    {explItem.ticket_ref && (
                      <div className="mt-0.5 text-[10.5px] text-[#9B9A97]">Ticket: {explItem.ticket_ref}</div>
                    )}
                  </div>

                  <div className="rounded-lg border border-white/[0.08] bg-[#191919]/90 p-2.5">
                    <div className="mb-1 flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                      {hasDrift ? (
                        <AlertTriangle className="h-3.5 w-3.5 text-[#FFB86C]" />
                      ) : (
                        <ShieldCheck className="h-3.5 w-3.5 text-[#4DAB9A]" />
                      )}
                      <span>Live drift</span>
                    </div>
                    <div className={`text-[11.5px] font-medium ${hasDrift ? 'text-[#FFB86C]' : 'text-[#4DAB9A]'}`}>
                      {formatDriftLabel(explItem.integrity_drift_state)}
                    </div>
                    {pendingReasons.length > 0 && (
                      <div className="mt-0.5 text-[10.5px] text-[#C8C7C3]">
                        {pendingReasons.map(formatDriftLabel).join(', ')}
                      </div>
                    )}
                  </div>
                </div>

                {/* Signals + Plain-language Audit Trail */}
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="space-y-1.5 rounded-lg border border-white/[0.06] bg-[#191919]/60 p-2.5">
                    <div className="text-[10.5px] font-semibold uppercase tracking-wider text-[#9B9A97]">
                      Signals &amp; disqualifiers
                    </div>
                    <div className="text-[11px] text-[#4DAB9A]">
                      <span className="font-semibold">Matched:</span>{' '}
                      {matchedSignals.length ? matchedSignals.map(formatSignalLabel).join(', ') : 'None'}
                    </div>
                    <div className="text-[11px] text-[#FFB86C]">
                      <span className="font-semibold">Missing:</span>{' '}
                      {missingSignals.length ? missingSignals.map(formatSignalLabel).join(', ') : 'None'}
                    </div>
                    <div className="text-[11px] text-[#FF9B93]">
                      <span className="font-semibold">Disqualifiers:</span>{' '}
                      {disqualifiers.length ? disqualifiers.map(formatSignalLabel).join(', ') : 'None'}
                    </div>
                  </div>

                  <div className="space-y-1.5 rounded-lg border border-white/[0.06] bg-[#191919]/60 p-2.5">
                    <div className="text-[10.5px] font-semibold uppercase tracking-wider text-[#9B9A97]">
                      Recent audit trail
                    </div>
                    {(explItem.recent_audit || []).length === 0 ? (
                      <div className="text-[11px] text-[#9B9A97]">No manual decisions recorded yet.</div>
                    ) : (
                      <ul className="space-y-1">
                        {(explItem.recent_audit || []).slice(0, 5).map((ev) => (
                          <li key={ev.event_id} className="text-[11px] leading-snug text-[#C8C7C3]">
                            <span className="font-semibold text-[#F1F1F0]">{formatAuditEventLabel(ev.event_type)}</span>
                            {' by '}
                            <span className="text-[#E6E6E5]">{ev.actor || 'system'}</span>
                            {ev.from_state || ev.to_state ? (
                              <span className="text-[#9B9A97]">
                                : from {formatStateLabel(ev.from_state)} to {formatStateLabel(ev.to_state)}
                              </span>
                            ) : null}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              </div>
            )
          })()}
        </div>
      )}
    </div>
  )
}
