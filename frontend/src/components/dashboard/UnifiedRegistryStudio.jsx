import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  GitBranch,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  X,
  XCircle,
} from 'lucide-react'

const COVERAGE_META = {
  COMPLETE: {
    label: 'SCM Coverage: Complete',
    cls: 'border-[#4DAB9A]/35 bg-[#1F352E] text-[#4DAB9A]',
    detail: 'All configured repositories scanned cleanly. Unmatched cloud assets are eligible for shadow triage.',
  },
  PARTIAL: {
    label: 'SCM Coverage: Partial',
    cls: 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFA344]',
    detail: 'Some repositories errored or used stale snapshots. Unmatched assets without positive shadow signals are held as coverage gaps.',
  },
  TRUNCATED: {
    label: 'SCM Coverage: Truncated',
    cls: 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFA344]',
    detail: 'One or more repositories hit file/byte limits. Unmatched assets without positive shadow signals are held as coverage gaps.',
  },
  NONE: {
    label: 'SCM Coverage: Not Connected',
    cls: 'border-[#529CCA]/35 bg-[#1E3244] text-[#529CCA]',
    detail: 'Connect GitHub, GitLab, Bitbucket, or Azure DevOps to match cloud AI against Terraform, repos, and CI/CD without false shadows.',
  },
}

const STUDIO_TABS = [
  { id: 'proposed', label: 'Proposed for Approval' },
  { id: 'shadow', label: 'Confirmed Shadow' },
  { id: 'gaps', label: 'Coverage Gaps' },
  { id: 'drift', label: 'Drift & Re-Review' },
  { id: 'planned', label: 'Declared Not Deployed' },
  { id: 'external', label: 'Code-Only External AI' },
  { id: 'all', label: 'All Assets' },
]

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
  onSelectAsset,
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
    async (assetId) => {
      if (!assetId) return
      setExplLoading(true)
      try {
        const res = await fetch(`/api/registry/${encodeURIComponent(assetId)}/explanation`)
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        setExplItem(await res.json())
        onSelectAsset?.(assetId)
      } catch (err) {
        setFeedback(`Failed to load explanation: ${err.message}`)
      } finally {
        setExplLoading(false)
      }
    },
    [onSelectAsset]
  )

  useEffect(() => {
    if (initialAssetId && data?.items?.length) {
      openExplanation(initialAssetId)
    }
  }, [initialAssetId, data, openExplanation])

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
      setFeedback(`Saved authority mode: ${json.enforcement_mode}.`)
      setSettingsOpen(false)
      await loadUnified()
    } catch (err) {
      setFeedback(`Authority save failed: ${err.message}`)
    } finally {
      setSettingsBusy(false)
    }
  }

  const runTriage = async (item, action, extra = {}) => {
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
      setFeedback(`${item.name}: ${action} -> ${json.governance_state}.`)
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
    const eligibleIds = filteredItems
      .filter((r) => r.governance_state === 'PROPOSED_APPROVED' && r.match_tier === 1 && r.match_confidence >= 0.9 && r.owner)
      .map((r) => r.asset_id)
    if (!eligibleIds.length) {
      setFeedback('No eligible Tier-1 (>=90%) assets with an owner in view.')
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
      planned: (data?.declared_not_deployed || []).length,
      external: (data?.external_saas_code_only || []).length,
      all: items.length,
    }),
    [items, data]
  )

  const worstCov = coverageWorstLevel(data?.scm_coverage)
  const covMeta = COVERAGE_META[worstCov] || COVERAGE_META.NONE

  if (loading && !data) {
    return (
      <div className="flex items-center gap-2 rounded-2xl border border-white/[0.08] bg-[#202020] p-4 text-xs text-[#A3A29E]">
        <Loader2 className="h-3.5 w-3.5 animate-spin text-[#529CCA]" /> Loading unified AI registry reconciliation…
      </div>
    )
  }

  return (
    <div className="space-y-3 rounded-2xl border border-white/[0.08] bg-[#202020] p-4 sm:p-5">
      {/* Coverage Banner + Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${covMeta.cls}`}>
            <GitBranch className="h-3 w-3" /> {covMeta.label}
          </span>
          <span className="text-[11.5px] text-[#A3A29E]">{covMeta.detail}</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="rounded-full border border-white/[0.1] bg-[#252525] px-2.5 py-0.5 text-[10.5px] font-medium text-[#C8C7C3]">
            SoD: {enforcementMode === 'enforced' ? 'Enforced' : 'Advisory'}
          </span>
          <button
            type="button"
            onClick={openSettings}
            className="inline-flex items-center gap-1 rounded-lg border border-white/[0.12] bg-[#252525] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] hover:bg-[#2E2E2E]"
          >
            <Sliders className="h-3 w-3" /> Authority
          </button>
          {tab === 'proposed' && counts.proposed > 0 && (
            <button
              type="button"
              onClick={runBulkApprove}
              disabled={bulkBusy || runtimeMode === 'demo'}
              className="inline-flex items-center gap-1 rounded-lg border border-[#4DAB9A]/40 bg-[#1F352E] px-2.5 py-1 text-[11px] font-semibold text-[#4DAB9A] hover:bg-[#264239] disabled:opacity-50"
            >
              {bulkBusy ? <Loader2 className="h-3 w-3 animate-spin" /> : <ShieldCheck className="h-3 w-3" />}
              Bulk Approve Tier-1
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-[#FF7369]/35 bg-[#3A2322] px-3 py-2 text-xs text-[#FF9B93]">{error}</div>
      )}
      {feedback && (
        <div className="rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-3 py-1.5 text-xs text-[#BFE0F5]">{feedback}</div>
      )}

      {/* Sub-tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-white/[0.08] pb-2.5">
        {STUDIO_TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`rounded-lg px-2.5 py-1 text-[11.5px] font-semibold transition ${
              tab === t.id
                ? 'bg-[#2F2F2F] text-[#F1F1F0] ring-1 ring-white/[0.15]'
                : 'text-[#A3A29E] hover:bg-[#262626] hover:text-[#E6E6E5]'
            }`}
          >
            {t.label} <span className="ml-1 font-mono text-[10px] opacity-80">{counts[t.id]}</span>
          </button>
        ))}
      </div>

      {/* Declared Not Deployed bucket */}
      {tab === 'planned' && (
        <div className="space-y-1.5">
          {(data?.declared_not_deployed || []).length === 0 ? (
            <p className="py-4 text-center text-xs text-[#8D8C87]">No declared IaC resources pending deployment.</p>
          ) : (
            (data.declared_not_deployed || []).map((d, i) => (
              <div key={`${d.repo}-${d.file_path}-${d.name}-${i}`} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.06] bg-[#191919] px-3 py-2 text-xs">
                <div>
                  <span className="font-semibold text-[#E6E6E5]">{d.name}</span>
                  <span className="ml-2 text-[#8D8C87]">{d.canonical_resource_type}</span>
                </div>
                <div className="font-mono text-[11px] text-[#A3A29E]">
                  {d.repo} · {d.file_path}{d.line ? `:${d.line}` : ''} · {d.kind}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* Inverse Shadow: External SaaS AI / Remote MCP in Code */}
      {tab === 'external' && (
        <div className="space-y-1.5">
          {(data?.external_saas_code_only || []).length === 0 ? (
            <p className="py-4 text-center text-xs text-[#8D8C87]">No code-only external AI or remote MCP references detected.</p>
          ) : (
            (data.external_saas_code_only || []).map((e, i) => (
              <div key={`${e.repo}-${i}`} className="rounded-xl border border-[#FFA344]/25 bg-[#2A2018] px-3 py-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-[#FFD5A8]">{e.repo}</span>
                  <span className="font-mono text-[10.5px] text-[#FFA344]">{e.default_branch}</span>
                </div>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {(e.external_ai_refs || []).map((r, j) => (
                    <span key={j} className="rounded bg-black/30 px-1.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5]">
                      {r.kind}: {r.identifier}
                    </span>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* Cloud Registry Items Table */}
      {tab !== 'planned' && tab !== 'external' && (
        <div className="space-y-1.5">
          {filteredItems.length === 0 ? (
            <p className="py-4 text-center text-xs text-[#8D8C87]">No assets in this queue.</p>
          ) : (
            filteredItems.slice(0, 50).map((item) => (
              <div
                key={item.asset_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.06] bg-[#191919] px-3 py-2 text-xs"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => openExplanation(item.asset_id)}
                      className="inline-flex items-center gap-1 font-semibold text-[#F1F1F0] hover:text-[#529CCA]"
                    >
                      {item.name}
                      <ChevronRight className="h-3 w-3 opacity-60" />
                    </button>
                    <span className="rounded border border-white/[0.1] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#C8C7C3]">
                      {item.reconciliation_state || item.governance_state}
                    </span>
                    {item.match_tier && (
                      <span className="rounded bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] text-[#529CCA]">
                        T{item.match_tier} · {Math.round((item.match_confidence || 0) * 100)}%
                      </span>
                    )}
                    {item.change_pending_flag && (
                      <span className="inline-flex items-center gap-1 rounded bg-[#3A2322] px-1.5 py-0.5 text-[10px] font-semibold text-[#FF7369]">
                        <AlertTriangle className="h-2.5 w-2.5" /> {item.integrity_drift_state}
                      </span>
                    )}
                  </div>
                  <div className="mt-0.5 truncate text-[11px] text-[#8D8C87]">
                    Owner: {item.owner || 'unassigned'}
                    {item.iac_source ? ` · ${item.iac_source}` : ''}
                    {item.ticket_ref ? ` · Ticket: ${item.ticket_ref}` : ''}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  {tab === 'drift' ? (
                    <button
                      type="button"
                      disabled={busyId === item.asset_id}
                      onClick={() => runTriage(item, 'REVALIDATE_DRIFT', { notes: 'Re-reviewed drift' })}
                      className="rounded-lg border border-[#4DAB9A]/40 bg-[#1F352E] px-2 py-1 text-[10.5px] font-semibold text-[#4DAB9A]"
                    >
                      Re-Approve
                    </button>
                  ) : (
                    <>
                      <button
                        type="button"
                        disabled={busyId === item.asset_id || !item.owner}
                        title={item.owner ? 'Approve asset' : 'Assign an owner first'}
                        onClick={() => runTriage(item, 'APPROVE', { notes: 'Approved in registry review' })}
                        className="inline-flex items-center gap-1 rounded-lg border border-[#4DAB9A]/40 bg-[#1F352E] px-2 py-1 text-[10.5px] font-semibold text-[#4DAB9A] disabled:opacity-40"
                      >
                        <CheckCircle2 className="h-3 w-3" /> Approve
                      </button>
                      {tab === 'shadow' && (
                        <button
                          type="button"
                          onClick={() => setWaiverDraft({ item, ticket_ref: '', notes: '', waiver_days: 30 })}
                          className="inline-flex items-center gap-1 rounded-lg border border-[#FFA344]/40 bg-[#3F2A1D] px-2 py-1 text-[10.5px] font-semibold text-[#FFA344]"
                        >
                          <ShieldAlert className="h-3 w-3" /> Waive
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={busyId === item.asset_id}
                        onClick={() => runTriage(item, 'REJECT', { notes: 'Rejected in registry review' })}
                        className="inline-flex items-center gap-1 rounded-lg border border-[#FF7369]/40 bg-[#3A2322] px-2 py-1 text-[10.5px] font-semibold text-[#FF7369]"
                      >
                        <XCircle className="h-3 w-3" /> Reject
                      </button>
                    </>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* Shadow Waiver Modal */}
      {waiverDraft && (
        <div className="rounded-xl border border-[#FFA344]/35 bg-[#2A2018] p-3 text-xs">
          <div className="mb-2 flex items-center justify-between font-semibold text-[#FFD5A8]">
            <span>Accept Shadow Waiver: {waiverDraft.item.name}</span>
            <button type="button" onClick={() => setWaiverDraft(null)}><X className="h-3.5 w-3.5" /></button>
          </div>
          <div className="grid gap-2 sm:grid-cols-3">
            <input
              placeholder="Ticket ref (e.g. SEC-104)"
              value={waiverDraft.ticket_ref}
              onChange={(e) => setWaiverDraft({ ...waiverDraft, ticket_ref: e.target.value })}
              className="rounded border border-white/[0.15] bg-[#191919] px-2 py-1 text-[#E6E6E5]"
            />
            <input
              placeholder="Justification"
              value={waiverDraft.notes}
              onChange={(e) => setWaiverDraft({ ...waiverDraft, notes: e.target.value })}
              className="rounded border border-white/[0.15] bg-[#191919] px-2 py-1 text-[#E6E6E5]"
            />
            <button
              type="button"
              onClick={() => runTriage(waiverDraft.item, 'ACCEPT_SHADOW', waiverDraft)}
              className="rounded bg-[#FFA344] px-2 py-1 font-semibold text-[#1A140E]"
            >
              Confirm 30d Waiver
            </button>
          </div>
        </div>
      )}

      {/* Authority / SoD Modal */}
      {settingsOpen && (
        <div className="rounded-xl border border-white/[0.12] bg-[#191919] p-3 text-xs">
          <div className="mb-2 flex items-center justify-between font-semibold text-[#F1F1F0]">
            <span>Stakeholder Authority &amp; Separation of Duties</span>
            <button type="button" onClick={() => setSettingsOpen(false)}><X className="h-3.5 w-3.5" /></button>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <select
              value={enforcementMode}
              onChange={(e) => setEnforcementMode(e.target.value)}
              className="rounded border border-white/[0.15] bg-[#252525] px-2 py-1 text-[#E6E6E5]"
            >
              <option value="advisory">Advisory (warn on self-approval)</option>
              <option value="enforced">Enforced (block self &amp; bot approval)</option>
            </select>
            <button
              type="button"
              disabled={settingsBusy || runtimeMode === 'demo'}
              onClick={saveStakeholders}
              className="rounded bg-[#529CCA] px-3 py-1 font-semibold text-[#0F1B24] disabled:opacity-50"
            >
              {settingsBusy ? 'Saving…' : 'Save Mode'}
            </button>
          </div>
        </div>
      )}

      {/* Provenance & Evidence Drawer */}
      {(explLoading || explItem) && (
        <div className="rounded-xl border border-[#529CCA]/35 bg-[#15202A] p-3 text-xs">
          <div className="mb-2 flex items-center justify-between">
            <span className="font-semibold text-[#BFE0F5]">
              {explLoading ? 'Loading provenance…' : `Provenance & Evidence · ${explItem?.name}`}
            </span>
            <button type="button" onClick={() => setExplItem(null)}><X className="h-3.5 w-3.5 text-[#A3A29E]" /></button>
          </div>
          {explItem && (
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <div className="text-[10.5px] uppercase tracking-wider text-[#8D8C87]">Signals &amp; Disqualifiers</div>
                <div className="font-mono text-[11px] text-[#4DAB9A]">
                  Matched: {(explItem.explanation?.matched_signals || []).join(', ') || 'none'}
                </div>
                <div className="font-mono text-[11px] text-[#FFA344]">
                  Missing: {(explItem.explanation?.missing_signals || []).join(', ') || 'none'}
                </div>
                <div className="font-mono text-[11px] text-[#FF7369]">
                  Disqualifiers: {(explItem.explanation?.disqualifiers || []).join(', ') || 'none'}
                </div>
              </div>
              <div className="space-y-1">
                <div className="text-[10.5px] uppercase tracking-wider text-[#8D8C87]">Recent Audit Trail</div>
                {(explItem.recent_audit || []).length === 0 ? (
                  <div className="text-[11px] text-[#8D8C87]">No manual decisions recorded yet.</div>
                ) : (
                  (explItem.recent_audit || []).slice(0, 5).map((ev) => (
                    <div key={ev.event_id} className="font-mono text-[10.5px] text-[#C8C7C3]">
                      {ev.event_type} · {ev.actor} · {ev.from_state} -&gt; {ev.to_state}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
