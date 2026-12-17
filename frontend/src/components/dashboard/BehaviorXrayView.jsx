import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import gsap from 'gsap'
import { Flip } from 'gsap/Flip'
import {
  ArrowRight,
  Bot,
  CheckCircle2,
  Code2,
  Cpu,
  EyeOff,
  FileText,
  Fingerprint,
  Lock,
  Network,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react'
import { useMotion } from '../../motion/MotionProvider'
import {
  cloudLabels,
  describeWorkloadPlainly,
  formatCloudIdentityLabel,
  formatEnumLabel,
  formatKindLabel,
  formatResourceKind,
  getWorkloadCloud,
  splitRiskyAndSafe,
} from '../../utils/postureAdapter'
import { CloudBadge, ConfidenceBar, EvidenceList, StatusPill } from '../shared/ui'
import AgentExecutionChain from './AgentExecutionChain'
import AssistedRemediationPanel, { FindingTypeBadge } from './AssistedRemediationPanel'

gsap.registerPlugin(Flip)

const QUEUE_FILTERS = [
  { key: 'ALL', label: 'All' },
  { key: 'AGENTS', label: 'Agents' },
  { key: 'NON_AGENTS', label: 'Non-Agents' },
  { key: 'SHADOW', label: 'Logs / Shadow' },
  { key: 'SAFE', label: 'Safe' },
]

const RISK_PILL = {
  CRITICAL: 'bg-[#3D2222] text-[#FF7369] border-[#FF7369]/25',
  HIGH: 'bg-[#3F2A1D] text-[#FFA344] border-[#FFA344]/25',
  GUARDED: 'bg-[#3B2E1D] text-[#F2C94C] border-[#F2C94C]/25',
  SAFE: 'bg-[#1F352E] text-[#4DAB9A] border-[#4DAB9A]/25',
}

const VERDICT_CALLOUT = {
  rose: 'border-[#FF7369]/22 bg-[#2A1D1E]',
  apricot: 'border-[#FFA344]/22 bg-[#2B211B]',
  lavender: 'border-[#9A6DD7]/22 bg-[#251E2E]',
  sky: 'border-[#529CCA]/22 bg-[#1B252E]',
  mint: 'border-[#4DAB9A]/22 bg-[#1B2825]',
}

function getBlindspotBadgeText(cloudKey) {
  if (cloudKey === 'aws') return 'CloudWatch / Traces OFF → VPC Flow Caught'
  if (cloudKey === 'gcp') return 'Cloud Trace OFF → VPC Egress Caught'
  return 'App Insights OFF → Caught via VNet Flow'
}

function getNetworkFlowsTitle(cloudKey) {
  if (cloudKey === 'aws') return 'Application log & VPC port-443 TLS SNI / DNS flows'
  if (cloudKey === 'gcp') return 'Application log & VPC port-443 TLS SNI egress flows'
  return 'Application log & VNet port-443 TLS SNI flows'
}

function getRawEvidenceSubtitle(cloudKey) {
  if (cloudKey === 'aws') return 'Unmodified AWS API, CloudTrail & VPC Flow payload'
  if (cloudKey === 'gcp') return 'Unmodified Cloud Asset Inventory, Audit & VPC payload'
  return 'Unmodified ARM & Log Analytics payload'
}

function extractClassificationEvidence(workload) {
  if (!workload) return null
  const ce =
    workload.classification_evidence && typeof workload.classification_evidence === 'object'
      ? workload.classification_evidence
      : null
  const rawCls =
    workload.raw_evidence?.classification &&
    typeof workload.raw_evidence.classification === 'object'
      ? workload.raw_evidence.classification
      : null
  const rawEvList = Array.isArray(workload.raw_evidence?.evidence)
    ? workload.raw_evidence.evidence
    : []
  const ceSignals = Array.isArray(ce?.signals) ? ce.signals : []
  const sourceSignals = ceSignals.length > 0 ? ceSignals : rawEvList

  const signals = sourceSignals
    .map((item) => {
      if (item == null) return null
      if (typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean') {
        return String(item)
      }
      if (typeof item === 'object') {
        return {
          signal: item.signal || item.signal_type || '',
          strength: item.strength || '',
          source: item.source || '',
          summary: item.summary || item.detail || item.message || '',
        }
      }
      return null
    })
    .filter(Boolean)

  const classification = String(
    ce?.classification || rawCls?.classification || rawCls?.label || ''
  ).trim()
  const rawConf = ce?.confidence ?? rawCls?.confidence
  const confidence =
    rawConf != null && rawConf !== '' && Number.isFinite(Number(rawConf))
      ? Number(rawConf)
      : null
  const strength = String(ce?.strength || rawCls?.strength || '').trim()
  const telemetryIncomplete = Boolean(
    ce?.telemetry_incomplete ||
      rawCls?.telemetry_incomplete ||
      rawCls?.telemetry_complete === false
  )
  const behaviours = Array.isArray(rawCls?.behaviours) ? rawCls.behaviours.filter(Boolean) : []
  const rationale = Array.isArray(rawCls?.rationale) ? rawCls.rationale.filter(Boolean) : []
  const evidenceSources = Array.isArray(rawCls?.evidence_sources)
    ? rawCls.evidence_sources.filter(Boolean)
    : []

  if (
    !classification &&
    confidence === null &&
    signals.length === 0 &&
    behaviours.length === 0 &&
    rationale.length === 0
  ) {
    return null
  }

  return {
    classification,
    confidence,
    strength,
    telemetryIncomplete,
    behaviours,
    rationale,
    evidenceSources,
    signals,
  }
}

function getClassificationState(label) {
  const key = String(label || '').toLowerCase()
  if (key.includes('confirmed')) return 'on'
  if (key.includes('suspected')) return 'partial'
  if (key.includes('non_ai') || key.includes('not_applicable')) return 'not_applicable'
  return 'unknown'
}

export default function BehaviorXrayView({
  posture,
  selectedId,
  onSelect,
  initialSubTab = 'proof',
  onSubTabChange,
  onOpenBenchmarks,
  onOpenTopology,
}) {
  const { prefersReducedMotion } = useMotion()
  const [filter, setFilter] = useState('ALL')
  const [searchQuery, setSearchQuery] = useState('')
  const [detailTab, setDetailTab] = useState(initialSubTab || 'proof')
  const [activeAgentFilter, setActiveAgentFilter] = useState(null)

  const queueRef = useRef(null)
  const flipStateRef = useRef(null)

  useEffect(() => {
    setDetailTab(initialSubTab || 'proof')
  }, [initialSubTab])

  const workloads = posture?.workloads || []

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return workloads.filter((w) => {
      if (filter === 'AGENTS' && !w.is_agent) return false
      if (filter === 'NON_AGENTS' && (w.is_agent || w.workload_kind === 'NATIVE_MODEL_SERVICE')) {
        return false
      }
      if (filter === 'SHADOW' && !w.is_shadow_ai) return false
      if (filter === 'SAFE' && w.risk_level !== 'SAFE') return false
      if (q) {
        const haystack = [
          w.name,
          w.id,
          w.resource_type,
          getWorkloadCloud(w),
          formatKindLabel(w),
          ...(Array.isArray(w.models) ? w.models : []),
          ...(Array.isArray(w.network_egress_hosts) ? w.network_egress_hosts : []),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase()
        if (!haystack.includes(q)) return false
      }
      return true
    })
  }, [workloads, filter, searchQuery])

  const { risky: riskyGroup, safeAndNative: safeGroup } = useMemo(
    () => splitRiskyAndSafe(filtered),
    [filtered]
  )

  const handleFilterChange = (nextKey) => {
    if (nextKey === filter) return
    if (!prefersReducedMotion && queueRef.current) {
      const items = queueRef.current.querySelectorAll('[data-flip-id]')
      if (items.length > 0) {
        flipStateRef.current = Flip.getState(items)
      }
    }
    setFilter(nextKey)
  }

  useLayoutEffect(() => {
    if (!flipStateRef.current) return
    const state = flipStateRef.current
    flipStateRef.current = null
    if (prefersReducedMotion || !queueRef.current) return
    const targets = queueRef.current.querySelectorAll('[data-flip-id]')
    if (targets.length === 0) return

    Flip.from(state, {
      targets,
      duration: 0.35,
      ease: 'power2.out',
      stagger: 0.025,
      simple: true,
      clearProps: 'transform',
    })
  }, [filter, prefersReducedMotion])

  const selected = workloads.find((w) => w.id === selectedId) || filtered[0] || workloads[0]

  useEffect(() => {
    setActiveAgentFilter(null)
  }, [selected?.id])
  const selectedCloud = selected ? getWorkloadCloud(selected) : 'azure'
  const L = selected ? cloudLabels(selected) : cloudLabels('azure')
  const identityLabel = selected ? formatCloudIdentityLabel(selected) : 'Managed Identity RBAC'
  const classificationEv = useMemo(() => extractClassificationEvidence(selected), [selected])
  const plain = selected ? describeWorkloadPlainly(selected) : null
  const blindspotCaught =
    selected && !selected.app_insights_enabled && selected.workload_kind !== 'NATIVE_MODEL_SERVICE'

  const renderQueueButton = (w) => {
    const active = selected?.id === w.id
    const wCloud = getWorkloadCloud(w)
    return (
      <button
        key={w.id}
        type="button"
        data-flip-id={w.id}
        onClick={() => onSelect(w.id)}
        className={`w-full rounded-xl border p-2.5 text-left transition ${
          active
            ? 'border-white/20 bg-[#252525] ring-1 ring-white/20'
            : 'border-white/[0.08] bg-[#202020] hover:border-white/[0.14] hover:bg-[#252525]'
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <span className="truncate font-sans text-xs font-semibold tracking-[-0.015em] text-[#F0F0EF]">
            {w.name}
          </span>
          <span
            className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold tabular-nums ${
              RISK_PILL[w.risk_level] || RISK_PILL.SAFE
            }`}
          >
            {w.risk_level} {w.risk_score}
          </span>
        </div>
        <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] text-[#9B9A97]">
          <span className="flex min-w-0 items-center gap-1.5">
            {w.is_agent ? (
              <Bot className="h-3 w-3 shrink-0 text-[#FFA344]" />
            ) : (
              <Cpu className="h-3 w-3 shrink-0 text-[#529CCA]" />
            )}
            <span className="truncate">{formatKindLabel(w)}</span>
          </span>
          <CloudBadge cloud={wCloud} />
        </div>
      </button>
    )
  }

  const isAgentWorkload = Boolean(
    selected?.is_agent ||
      (selected?.sub_agents || []).length > 0 ||
      (selected?.tools_observed || []).length > 0
  )
  const hasDirectLlmPath =
    !isAgentWorkload &&
    selected &&
    ((selected.models || []).length > 0 || (selected.network_egress_hosts || []).length > 0)

  const consoleHits = selected?.raw_evidence?.console_ai_hits || []
  const shadowHttpHits = selected?.raw_evidence?.shadow_http_hits || []
  const azureDiagnostics = selected?.raw_evidence?.azure_diagnostics || []
  const hasAppLogHits =
    consoleHits.length > 0 || shadowHttpHits.length > 0 || azureDiagnostics.length > 0

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
      {/* Left Selector: Risky workloads vs Safe & native baseline */}
      <aside className="studio-card min-w-0 rounded-2xl p-3.5 lg:col-span-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-[#F0F0EF]">Workloads</h2>
          <span className="font-sans text-xs font-medium text-[#9B9A97] tabular-nums">
            {filtered.length} shown
          </span>
        </div>

        <div className="relative mt-2.5">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#6E6D6A]" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by name, cloud, model, or host…"
            aria-label="Filter workloads in X-Ray sidebar"
            className="w-full rounded-xl border border-white/[0.08] bg-[#191919] py-1.5 pr-7 pl-8 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-white/20 focus:outline-none"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              aria-label="Clear workload search"
              className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-0.5 text-[#9B9A97] hover:text-[#E6E6E5]"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>

        <div className="studio-well mt-2 flex flex-wrap gap-1 rounded-xl p-1">
          {QUEUE_FILTERS.map((f) => {
            const active = filter === f.key
            return (
              <button
                key={f.key}
                type="button"
                onClick={() => handleFilterChange(f.key)}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                  active
                    ? 'bg-[#343433] text-[#F0F0EF] shadow-xs'
                    : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                }`}
              >
                {f.label}
              </button>
            )
          })}
        </div>

        <div ref={queueRef} className="mt-3.5 max-h-[760px] space-y-4 overflow-y-auto pr-0.5">
          {filtered.length === 0 ? (
            <div className="rounded-xl border border-white/[0.08] bg-[#1C1C1B] px-4 py-8 text-center">
              <p className="text-xs font-semibold text-[#E6E6E5]">No matching workloads</p>
              <p className="mt-1 text-[11px] leading-relaxed text-[#9B9A97]">
                {workloads.length === 0
                  ? 'No workloads were discovered for the active cloud filter.'
                  : 'Try clearing the sidebar search or switching the category filter above.'}
              </p>
              {(filter !== 'ALL' || searchQuery.trim() !== '') && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery('')
                    setFilter('ALL')
                  }}
                  className="mt-3 inline-flex items-center gap-1 rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39]"
                >
                  Reset sidebar filters
                </button>
              )}
            </div>
          ) : (
            <>
              {riskyGroup.length > 0 && (
                <div>
                  <div className="mb-1.5 flex items-center justify-between px-1 text-[11px] font-semibold uppercase tracking-wide text-[#FF7369]">
                    <span>Risky workloads</span>
                    <span className="tabular-nums">{riskyGroup.length}</span>
                  </div>
                  <div className="space-y-2">{riskyGroup.map(renderQueueButton)}</div>
                </div>
              )}

              {safeGroup.length > 0 && (
                <div>
                  <div className="mb-1.5 flex items-center justify-between px-1 text-[11px] font-semibold uppercase tracking-wide text-[#4DAB9A]">
                    <span>Safe & native baseline</span>
                    <span className="tabular-nums">{safeGroup.length}</span>
                  </div>
                  <div className="space-y-2">{safeGroup.map(renderQueueButton)}</div>
                </div>
              )}
            </>
          )}
        </div>
      </aside>

      {/* Right Pane */}
      <section data-tour="xray-right-pane" className="min-w-0 space-y-4 lg:col-span-8">
        {!selected ? (
          <div className="studio-card rounded-2xl p-12 text-center text-sm text-[#9B9A97]">
            Select a workload to inspect its behavior proof, logs, and benchmark rules.
          </div>
        ) : (
          <>
            {/* Block 1: Verdict & Telemetry Strip */}
            <div data-tour="xray-verdict" className="studio-card rounded-2xl p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <CloudBadge cloud={selectedCloud} />
                    <h2 className="font-sans text-base font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                      {selected.name}
                    </h2>
                    <span className="rounded-full border border-white/[0.08] bg-[#2A2A29] px-2.5 py-0.5 text-xs font-medium text-[#9B9A97]">
                      {formatResourceKind(selected.resource_type, selected.service_kind)}
                    </span>
                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold tabular-nums ${
                        RISK_PILL[selected.risk_level] || RISK_PILL.SAFE
                      }`}
                    >
                      {selected.risk_level} ({selected.risk_score}/100)
                    </span>
                    <span className="rounded-full border border-white/[0.08] bg-[#252525] px-2.5 py-0.5 text-xs font-medium text-[#E6E6E5]">
                      {formatKindLabel(selected)}
                    </span>
                  </div>
                  <p className="mt-1 break-all font-mono text-[11px] text-[#6E6D6A]">
                    {selected.resource_id}
                  </p>
                </div>

                {/* Top Quick Links */}
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onOpenBenchmarks?.(selected.id)}
                    className="rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2.5 py-1.5 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39]"
                  >
                    Compare in MITRE & OWASP Matrix →
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenTopology?.(selected.id)}
                    className="rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2.5 py-1.5 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39]"
                  >
                    View in Topology →
                  </button>
                </div>
              </div>

              <div
                className={`${
                  VERDICT_CALLOUT[plain.surfaceTone] || 'border-white/[0.08] bg-[#252525]'
                } mt-4 rounded-xl border p-3.5`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-sm font-semibold text-[#F0F0EF]">{plain.headline}</p>
                  {blindspotCaught && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2.5 py-0.5 text-[11px] font-semibold text-[#FF7369]">
                      <EyeOff className="h-3 w-3" /> {getBlindspotBadgeText(selectedCloud)}
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-[#9B9A97]">{plain.whyFlagged}</p>
              </div>

              {/* Telemetry Metrics + Managed Identity RBAC */}
              <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <div className="studio-well rounded-xl px-3 py-2">
                  <div className="text-[11px] text-[#9B9A97]">Models</div>
                  <div className="mt-0.5 truncate font-mono text-xs font-semibold text-[#E6E6E5]">
                    {(selected.models || []).join(', ') || '—'}
                  </div>
                </div>
                <div className="studio-well rounded-xl px-3 py-2">
                  <div className="text-[11px] text-[#9B9A97]">24h calls</div>
                  <div className="mt-0.5 text-sm font-bold text-[#F0F0EF] tabular-nums">
                    {(selected.call_count_24h ?? 0).toLocaleString()}
                  </div>
                </div>
                <div className="studio-well rounded-xl px-3 py-2">
                  <div className="text-[11px] text-[#9B9A97]">Tokens (in / out)</div>
                  <div className="mt-0.5 font-sans text-xs font-semibold text-[#F0F0EF] tabular-nums">
                    {(selected.tokens_in_24h ?? 0).toLocaleString()} /{' '}
                    {(selected.tokens_out_24h ?? 0).toLocaleString()}
                  </div>
                </div>
                <div className="studio-well rounded-xl px-3 py-2">
                  <div className="text-[11px] text-[#9B9A97]">External hosts</div>
                  <div className="mt-0.5 truncate font-mono text-xs font-semibold text-[#9A6DD7]">
                    {(selected.network_egress_hosts || []).join(', ') || 'None'}
                  </div>
                </div>
              </div>

              <div className="mt-3 flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#9B9A97]">
                  <Lock className="h-3 w-3 text-[#4DAB9A]" /> {identityLabel}:
                </span>
                {(selected.managed_identity_roles || []).length === 0 ? (
                  <span className="text-xs text-[#6E6D6A]">
                    {selected.local_auth_enabled
                      ? selectedCloud === 'aws'
                        ? 'Broad or unscoped credential / resource policy detected'
                        : selectedCloud === 'gcp'
                          ? 'Unrestricted API key enabled'
                          : 'Local API key enabled (disableLocalAuth: false)'
                      : selectedCloud === 'aws'
                        ? 'No scoped IAM execution role recorded'
                        : selectedCloud === 'gcp'
                          ? 'No scoped GCP service account recorded'
                          : 'None assigned (uses external/static API key)'}
                  </span>
                ) : (
                  selected.managed_identity_roles.map((r, idx) => (
                    <span
                      key={idx}
                      className={`inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 text-[11px] font-medium ${
                        r.is_privileged
                          ? 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                          : 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
                      }`}
                    >
                      {r.is_privileged ? (
                        <ShieldAlert className="h-3 w-3" />
                      ) : (
                        <CheckCircle2 className="h-3 w-3" />
                      )}
                      {r.role_name}
                    </span>
                  ))
                )}
              </div>
            </div>

            {/* Clean 3-Way Top Detail Switcher */}
            <div data-tour="xray-subtabs" className="studio-card flex flex-wrap items-center rounded-2xl px-4 py-2.5">
              <div className="studio-well inline-flex flex-wrap gap-1 rounded-xl p-1">
                <button
                  type="button"
                  onClick={() => {
                    setDetailTab('proof')
                    onSubTabChange?.('proof')
                  }}
                  className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    detailTab === 'proof'
                      ? 'bg-[#343433] text-[#F0F0EF] shadow-sm'
                      : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                  }`}
                >
                  Behaviour, App Logs & Network Flows
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setDetailTab('findings')
                    onSubTabChange?.('findings')
                  }}
                  className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    detailTab === 'findings'
                      ? 'bg-[#343433] text-[#F0F0EF] shadow-sm'
                      : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                  }`}
                >
                  Workload MITRE & OWASP Rules ({(selected.findings || []).length})
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setDetailTab('raw')
                    onSubTabChange?.('raw')
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    detailTab === 'raw'
                      ? 'bg-[#343433] text-[#F0F0EF] shadow-sm'
                      : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                  }`}
                >
                  <Code2 className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>Raw {L.name} Evidence JSON</span>
                </button>
              </div>
            </div>

            {/* Detail Tab Content */}
            {detailTab === 'proof' && (
              <div className="studio-card min-w-0 space-y-4 rounded-2xl p-5">
                {/* 1. Causal Execution Swimlane OR Direct LLM Request & Egress Path */}
                <div data-tour="xray-chain">
                  <AgentExecutionChain
                    workload={selected}
                    graphEdges={posture?.graph_edges || []}
                    activeAgentFilter={activeAgentFilter}
                    onSelectAgentFilter={setActiveAgentFilter}
                    onOpenTopology={onOpenTopology}
                  />
                </div>

                {/* 1b. Classification Evidence (multi-cloud confidence & provenance signals) */}
                {classificationEv && (
                  <div
                    data-tour="xray-classification"
                    className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5"
                  >
                    <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Fingerprint className="h-4 w-4 text-[#529CCA]" />
                        <span className="text-xs font-semibold text-[#F0F0EF]">
                          Classification Evidence
                        </span>
                        {classificationEv.classification && (
                          <StatusPill
                            state={getClassificationState(classificationEv.classification)}
                            label={formatEnumLabel(classificationEv.classification)}
                          />
                        )}
                        {classificationEv.strength && (
                          <StatusPill
                            state={classificationEv.strength}
                            label={`${classificationEv.strength} evidence`}
                          />
                        )}
                        {classificationEv.telemetryIncomplete && (
                          <StatusPill state="unknown" label="Telemetry incomplete" />
                        )}
                      </div>
                      {classificationEv.confidence !== null && (
                        <ConfidenceBar
                          value={classificationEv.confidence}
                          uncertain={
                            classificationEv.telemetryIncomplete ||
                            classificationEv.confidence < 0.5
                          }
                        />
                      )}
                    </div>

                    {classificationEv.behaviours.length > 0 && (
                      <div className="mb-2.5 flex flex-wrap items-center gap-1.5">
                        <span className="text-[10.5px] font-medium text-[#9B9A97]">
                          Observed behaviours:
                        </span>
                        {classificationEv.behaviours.map((b) => (
                          <span
                            key={b}
                            className="rounded-md border border-[#529CCA]/25 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] text-[#529CCA]"
                          >
                            {formatEnumLabel(b)}
                          </span>
                        ))}
                      </div>
                    )}

                    {classificationEv.rationale.length > 0 && (
                      <div className="mb-2.5 space-y-1 rounded-lg border border-white/[0.06] bg-[#1B1B1A] px-3 py-2 text-[11.5px] leading-relaxed text-[#E6E6E5]">
                        {classificationEv.rationale.map((line, i) => (
                          <p key={i}>{line}</p>
                        ))}
                      </div>
                    )}

                    {classificationEv.signals.length > 0 && (
                      <div className="rounded-lg border border-white/[0.06] bg-[#1C1C1B] p-2.5">
                        <div className="mb-1.5 flex items-center justify-between text-[10.5px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                          <span>Supporting Signals</span>
                          <span className="font-mono tabular-nums">
                            {classificationEv.signals.length}
                          </span>
                        </div>
                        <EvidenceList
                          items={classificationEv.signals}
                          emptyText="No individual classification signals recorded."
                        />
                      </div>
                    )}
                  </div>
                )}

                {/* 2. OpenTelemetry GenAI Span Timeline */}
                {(selected.traces || []).length > 0 && (
                  <div data-tour="xray-otel-spans" className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
                    <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-[#F0F0EF]">
                          OpenTelemetry GenAI span timeline
                        </span>
                        {activeAgentFilter && (
                          <button
                            type="button"
                            onClick={() => setActiveAgentFilter(null)}
                            className="rounded-md border border-[#FFA344]/30 bg-[#3F2A1D] px-2 py-0.5 text-[10.5px] font-semibold text-[#FFA344] transition hover:brightness-110"
                          >
                            Filtered: {activeAgentFilter} · Show all
                          </button>
                        )}
                      </div>
                      <span className="font-sans text-[11px] font-medium text-[#9B9A97] tabular-nums">
                        Showing {Math.min(selected.traces.length, 3)} of {selected.traces.length} runs
                      </span>
                    </div>

                    <div className="max-h-[340px] space-y-2.5 overflow-y-auto pr-1">
                      {selected.traces.slice(0, 3).map((tr, trIdx) => {
                        const visibleSpans = activeAgentFilter
                          ? (tr?.spans || []).filter(
                              (sp) =>
                                sp.agent_name === activeAgentFilter ||
                                sp.handoff_to === activeAgentFilter
                            )
                          : tr?.spans || []
                        const maxDur = Math.max(
                          1,
                          ...visibleSpans.map((s) => Number(s.duration_ms) || 0)
                        )
                        const opIdShort = String(tr?.operation_id || 'trace').slice(0, 14)
                        return (
                          <div
                            key={tr?.operation_id || `trace-${trIdx}`}
                            className="rounded-xl border border-white/[0.08] bg-[#202020] p-3"
                          >
                            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] pb-1.5 text-[11px]">
                              <span className="font-mono text-[#529CCA]">
                                {tr?.conversation_id || 'run'} · {opIdShort}…
                              </span>
                              <div className="flex items-center gap-2">
                                <span className="font-sans text-[#9B9A97] tabular-nums">
                                  {visibleSpans.length}
                                  {activeAgentFilter ? `/${tr.span_count}` : ''} spans
                                </span>
                                {tr.is_runaway_loop && (
                                  <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 text-[10px] font-semibold text-[#FF7369]">
                                    Runaway loop
                                  </span>
                                )}
                              </div>
                            </div>

                            <div className="space-y-1.5 border-l-2 border-white/[0.10] pl-3">
                              {visibleSpans.map((sp, idx) => {
                                const dur = Number(sp.duration_ms) || 0
                                const barPct =
                                  dur > 0 ? Math.max(8, Math.round((dur / maxDur) * 100)) : 4
                                const opClass =
                                  sp.operation === 'execute_tool'
                                    ? 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                                    : sp.operation === 'invoke_agent'
                                      ? 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]'
                                      : 'border-[#529CCA]/25 bg-[#1E3244] text-[#529CCA]'

                                return (
                                  <div key={idx} className="space-y-1 text-[11px]">
                                    <div className="flex flex-wrap items-center justify-between gap-2">
                                      <div className="flex flex-wrap items-center gap-1.5">
                                        <span
                                          className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] ${opClass}`}
                                        >
                                          {sp.operation}
                                        </span>
                                        {sp.agent_name && (
                                          <span className="font-semibold text-[#E6E6E5]">
                                            {sp.agent_name}
                                          </span>
                                        )}
                                        {sp.handoff_to && (
                                          <span className="inline-flex items-center gap-1 text-[#FFA344]">
                                            <ArrowRight className="h-3 w-3" /> {sp.handoff_to}
                                          </span>
                                        )}
                                        {sp.model && (
                                          <span className="font-mono text-[10px] text-[#9B9A97]">
                                            [{sp.model}]
                                          </span>
                                        )}
                                      </div>
                                      <span className="font-mono text-[10px] text-[#6E6D6A] tabular-nums">
                                        {dur.toFixed(0)} ms
                                      </span>
                                    </div>

                                    {sp.tool_name && (
                                      <div className="rounded-lg border border-white/[0.06] bg-[#161616] px-2 py-1 font-mono text-[10.5px] text-[#FF7369]">
                                        {sp.tool_name}(
                                        {(typeof sp.tool_args === 'string'
                                          ? sp.tool_args
                                          : sp.tool_args
                                            ? JSON.stringify(sp.tool_args)
                                            : ''
                                        ).slice(0, 110)}
                                        )
                                      </div>
                                    )}

                                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#191919]">
                                      <div
                                        className={`h-full rounded-full ${
                                          sp.operation === 'execute_tool'
                                            ? 'bg-[#FF7369]'
                                            : sp.operation === 'invoke_agent'
                                              ? 'bg-[#FFA344]'
                                              : 'bg-[#529CCA]'
                                        }`}
                                        style={{ width: `${barPct}%` }}
                                      />
                                    </div>
                                  </div>
                                )
                              })}
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  </div>
                )}

                {/* 3. Application & Console Log Captures */}
                {hasAppLogHits && (
                  <div data-tour="xray-app-logs" className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
                    <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <FileText className="h-4 w-4 text-[#FFA344]" />
                        <span className="text-xs font-semibold text-[#F0F0EF]">
                          Application & Console Log Captures
                        </span>
                      </div>
                      <span className="font-sans text-[11px] font-medium text-[#9B9A97] tabular-nums">
                        {consoleHits.length + shadowHttpHits.length + azureDiagnostics.length} live log records
                      </span>
                    </div>

                    <div className="space-y-2.5">
                      {consoleHits.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] font-semibold text-[#FFA344]">
                            Console AI Log Hits ({consoleHits.length})
                          </div>
                          {consoleHits.slice(0, 5).map((hit, idx) => (
                            <div
                              key={idx}
                              className="rounded-lg border border-white/[0.06] bg-[#161616] px-3 py-2 font-mono text-[11px] text-[#E6E6E5]"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-[#9B9A97]">
                                <span>{hit.timestamp || hit.TimeGenerated || 'Live log'}</span>
                                <span>{hit.source || hit.source_table || 'ConsoleLogs'}</span>
                              </div>
                              <div className="mt-1 break-words text-[11px] text-[#FFA344]">
                                {hit.log || hit.Log || JSON.stringify(hit)}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}

                      {shadowHttpHits.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] font-semibold text-[#9A6DD7]">
                            App Dependency & Shadow HTTP Hits ({shadowHttpHits.length})
                          </div>
                          {shadowHttpHits.slice(0, 5).map((hit, idx) => (
                            <div
                              key={idx}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#161616] px-3 py-2 font-mono text-[11px]"
                            >
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="text-[#9A6DD7]">
                                  {hit.target || hit.domain || 'external'}
                                </span>
                                {hit.model && (
                                  <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 text-[10px] text-[#E6E6E5]">
                                    {hit.model}
                                  </span>
                                )}
                                <span className="text-[10px] text-[#6E6D6A]">
                                  {hit.source || 'AppDependencies'}
                                </span>
                              </div>
                              <span className="text-[10px] text-[#9B9A97] tabular-nums">
                                {hit.timestamp || '—'}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}

                      {azureDiagnostics.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] font-semibold text-[#529CCA]">
                            {selectedCloud === 'azure'
                              ? 'AzureDiagnostics'
                              : `${L.name} Diagnostic`}{' '}
                            Model Requests ({azureDiagnostics.length})
                          </div>
                          {azureDiagnostics.slice(0, 5).map((diag, idx) => (
                            <div
                              key={idx}
                              className="rounded-lg border border-white/[0.06] bg-[#161616] px-3 py-2 font-mono text-[11px] text-[#E6E6E5]"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="text-[#529CCA]">
                                  {diag.OperationName || diag.Category || 'AzureDiagnostics'}
                                </span>
                                <span className="text-[10px] text-[#9B9A97]">
                                  {diag.Category || 'RequestResponse'}
                                </span>
                              </div>
                              {diag._ResourceId && (
                                <div className="mt-1 truncate text-[10px] text-[#6E6D6A]">
                                  {diag._ResourceId}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* 4. VNet Port-443 TLS SNI Network Flow Table */}
                {(selected.network_flows || []).length > 0 && (
                  <div data-tour="xray-vnet-flows" className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
                    <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Network className="h-4 w-4 text-[#9A6DD7]" />
                        <span className="text-xs font-semibold text-[#F0F0EF]">
                          {getNetworkFlowsTitle(selectedCloud)}
                        </span>
                      </div>
                      {blindspotCaught && (
                        <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 text-[10.5px] font-semibold text-[#FF7369]">
                          {getBlindspotBadgeText(selectedCloud)}
                        </span>
                      )}
                    </div>

                    <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#202020]">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-white/[0.08] bg-[#161616] text-[11px] text-[#9B9A97]">
                          <tr>
                            <th className="px-3 py-2 font-medium">Source IP</th>
                            <th className="px-3 py-2 font-medium">Dest IP : Port</th>
                            <th className="px-3 py-2 font-medium">TLS SNI host</th>
                            <th className="px-3 py-2 font-medium">Bytes tx / rx</th>
                            <th className="px-3 py-2 font-medium">Log source</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                          {selected.network_flows.slice(0, 8).map((fl, idx) => (
                            <tr key={idx}>
                              <td className="px-3 py-2 font-mono text-[11px] tabular-nums">
                                {fl.src_ip}
                              </td>
                              <td className="px-3 py-2 font-mono text-[11px] text-[#FF7369] tabular-nums">
                                {fl.dst_ip}:{fl.dst_port}
                              </td>
                              <td className="px-3 py-2 font-mono text-[11px] font-semibold text-[#9A6DD7]">
                                {fl.tls_sni}
                              </td>
                              <td className="px-3 py-2 font-sans text-[11px] tabular-nums">
                                {(fl.bytes_tx ?? 0).toLocaleString()} /{' '}
                                {(fl.bytes_rx ?? 0).toLocaleString()} B
                              </td>
                              <td className="px-3 py-2 text-[11px] text-[#9B9A97]">
                                {fl.source_table}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {!isAgentWorkload &&
                  !hasDirectLlmPath &&
                  !classificationEv &&
                  (selected.traces || []).length === 0 &&
                  !hasAppLogHits &&
                  (selected.network_flows || []).length === 0 && (
                    <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-4 text-xs text-[#9B9A97]">
                      No live OpenTelemetry spans, console log captures, or external port-443 flows recorded for this asset.
                    </div>
                  )}
              </div>
            )}

            {detailTab === 'findings' && (
              <div data-tour="xray-findings" className="studio-card space-y-4 rounded-2xl p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-[#F0F0EF]">
                      Workload MITRE ATLAS & OWASP Rules
                    </h3>
                    <p className="text-xs text-[#9B9A97]">
                      Advisory findings separated into verified configs, observed telemetry events, and risk indicators — never auto-executed.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onOpenBenchmarks?.(selected.id)}
                    className="rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-3 py-1.5 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39]"
                  >
                    Compare Across All Workloads in MITRE & OWASP Matrix →
                  </button>
                </div>

                <div className="space-y-2.5">
                  {(selected.findings || []).map((f) => (
                    <article
                      key={f.rule_id}
                      className={`rounded-xl border p-3.5 ${
                        f.passed
                          ? 'border-[#4DAB9A]/22 bg-[#1B2825]'
                          : 'border-white/[0.08] bg-[#252525]'
                      }`}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <h4 className="text-xs font-semibold text-[#F0F0EF]">{f.title}</h4>
                          <p className="mt-1 text-xs leading-relaxed text-[#9B9A97]">{f.evidence}</p>
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5">
                          {!f.passed && <FindingTypeBadge findingType={f.finding_type} />}
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                              RISK_PILL[f.passed ? 'SAFE' : f.severity] || RISK_PILL.HIGH
                            }`}
                          >
                            {f.passed ? 'PASS' : f.severity}
                          </span>
                        </div>
                      </div>

                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {(f.owasp_agentic || []).map((id) => (
                          <span
                            key={id}
                            className="rounded-md border border-[#FFA344]/25 bg-[#3F2A1D] px-1.5 py-0.5 font-mono text-[10px] text-[#FFA344]"
                          >
                            OWASP {id}
                          </span>
                        ))}
                        {(f.owasp_llm || []).map((id) => (
                          <span
                            key={id}
                            className="rounded-md border border-[#529CCA]/25 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] text-[#529CCA]"
                          >
                            OWASP {id}
                          </span>
                        ))}
                        {(f.mitre_atlas || []).map((id) => (
                          <span
                            key={id}
                            className="rounded-md border border-[#9A6DD7]/25 bg-[#312442] px-1.5 py-0.5 font-mono text-[10px] text-[#9A6DD7]"
                          >
                            ATLAS {id}
                          </span>
                        ))}
                      </div>

                      {(f.remediation_cli || !f.passed) && (
                        <div className="mt-2.5">
                          <AssistedRemediationPanel
                            workloadId={selected.id}
                            workload={selected}
                            cloud={selectedCloud}
                            ruleId={f.rule_id}
                            remediationCli={f.remediation_cli}
                            remediationKind={
                              f.remediation_kind ||
                              (selectedCloud === 'aws'
                                ? 'AWS_CLI'
                                : selectedCloud === 'gcp'
                                  ? 'GCLOUD_CLI'
                                  : 'AZURE_CLI')
                            }
                            passed={Boolean(f.passed)}
                            compact
                          />
                        </div>
                      )}
                    </article>
                  ))}
                </div>
              </div>
            )}

            {detailTab === 'raw' && (
              <div data-tour="xray-raw-json" className="studio-card rounded-2xl p-5">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <CloudBadge cloud={selectedCloud} />
                    <h3 className="text-sm font-semibold text-[#F0F0EF]">
                      Raw {L.name} Evidence JSON — {selected.name}
                    </h3>
                  </div>
                  <span className="text-xs text-[#9B9A97]">
                    {getRawEvidenceSubtitle(selectedCloud)}
                  </span>
                </div>
                <pre className="max-h-[520px] overflow-auto rounded-xl border border-white/[0.08] bg-[#161616] p-4 font-mono text-[11px] leading-relaxed text-[#9B9A97]">
                  {JSON.stringify(selected.raw_evidence ?? {}, null, 2)}
                </pre>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  )
}
