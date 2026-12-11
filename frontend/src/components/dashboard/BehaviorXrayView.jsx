import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import gsap from 'gsap'
import { Flip } from 'gsap/Flip'
import {
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Cpu,
  EyeOff,
  FileText,
  Lock,
  Network,
  ShieldAlert,
  Terminal,
  Wrench,
} from 'lucide-react'
import { useMotion } from '../../motion/MotionProvider'
import {
  describeWorkloadPlainly,
  formatKindLabel,
  formatResourceKind,
  splitRiskyAndSafe,
} from '../../utils/postureAdapter'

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

export default function BehaviorXrayView({
  posture,
  selectedId,
  onSelect,
  initialSubTab = 'proof',
  onOpenBenchmarks,
  onOpenTopology,
}) {
  const { prefersReducedMotion } = useMotion()
  const [filter, setFilter] = useState('ALL')
  const [detailTab, setDetailTab] = useState(initialSubTab || 'proof')
  const [copiedRule, setCopiedRule] = useState('')

  const queueRef = useRef(null)
  const flipStateRef = useRef(null)

  useEffect(() => {
    setDetailTab(initialSubTab || 'proof')
  }, [initialSubTab])

  const workloads = posture?.workloads || []

  const filtered = useMemo(() => {
    return workloads.filter((w) => {
      if (filter === 'AGENTS') return w.is_agent
      if (filter === 'NON_AGENTS') {
        return !w.is_agent && w.workload_kind !== 'NATIVE_MODEL_SERVICE'
      }
      if (filter === 'SHADOW') return w.is_shadow_ai
      if (filter === 'SAFE') return w.risk_level === 'SAFE'
      return true
    })
  }, [workloads, filter])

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
  const plain = selected ? describeWorkloadPlainly(selected) : null
  const blindspotCaught =
    selected && !selected.app_insights_enabled && selected.workload_kind !== 'NATIVE_MODEL_SERVICE'

  const copyCli = (ruleId, cmd) => {
    navigator.clipboard?.writeText(cmd)
    setCopiedRule(ruleId)
    setTimeout(() => setCopiedRule(''), 1500)
  }

  const renderQueueButton = (w) => {
    const active = selected?.id === w.id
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
        <div className="mt-1 flex items-center gap-1.5 text-[11px] text-[#9B9A97]">
          {w.is_agent ? (
            <Bot className="h-3 w-3 text-[#FFA344]" />
          ) : (
            <Cpu className="h-3 w-3 text-[#529CCA]" />
          )}
          <span>{formatKindLabel(w)}</span>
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
      <aside className="studio-card rounded-2xl p-3.5 lg:col-span-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-[#F0F0EF]">Workloads</h2>
          <span className="font-sans text-xs font-medium text-[#9B9A97] tabular-nums">
            {filtered.length} shown
          </span>
        </div>

        <div className="studio-well mt-2.5 flex flex-wrap gap-1 rounded-xl p-1">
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
        </div>
      </aside>

      {/* Right Pane */}
      <section className="space-y-4 lg:col-span-8">
        {!selected ? (
          <div className="studio-card rounded-2xl p-12 text-center text-sm text-[#9B9A97]">
            Select a workload to inspect its behavior proof, logs, and benchmark rules.
          </div>
        ) : (
          <>
            {/* Block 1: Verdict & Telemetry Strip */}
            <div className="studio-card rounded-2xl p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-sans text-base font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                      {selected.name}
                    </h2>
                    <span className="rounded-full border border-white/[0.08] bg-[#2A2A29] px-2.5 py-0.5 text-xs font-medium text-[#9B9A97]">
                      {formatResourceKind(selected.resource_type)}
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
                      <EyeOff className="h-3 w-3" /> App Insights OFF → Caught via VNet Flow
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
                  <Lock className="h-3 w-3 text-[#4DAB9A]" /> Managed Identity RBAC:
                </span>
                {(selected.managed_identity_roles || []).length === 0 ? (
                  <span className="text-xs text-[#6E6D6A]">
                    {selected.local_auth_enabled
                      ? 'Local API key enabled (disableLocalAuth: false)'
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
            <div className="studio-card flex flex-wrap items-center rounded-2xl px-4 py-2.5">
              <div className="studio-well inline-flex flex-wrap gap-1 rounded-xl p-1">
                <button
                  type="button"
                  onClick={() => setDetailTab('proof')}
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
                  onClick={() => setDetailTab('findings')}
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
                  onClick={() => setDetailTab('raw')}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    detailTab === 'raw'
                      ? 'bg-[#343433] text-[#F0F0EF] shadow-sm'
                      : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                  }`}
                >
                  <Code2 className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>Raw Azure Evidence JSON</span>
                </button>
              </div>
            </div>

            {/* Detail Tab Content */}
            {detailTab === 'proof' && (
              <div className="studio-card space-y-4 rounded-2xl p-5">
                {/* 1. Agent Handoff & Tool Chain OR Direct LLM Request & Egress Path */}
                {isAgentWorkload ? (
                  <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
                    <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                      Agent handoff & tool chain
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2.5 py-1 font-sans font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                        {selected.name}
                      </span>

                      {(selected.sub_agents || []).map((ag) => (
                        <React.Fragment key={ag}>
                          <ArrowRight className="h-3.5 w-3.5 text-[#FFA344]" />
                          <span className="inline-flex items-center gap-1 rounded-lg border border-[#FFA344]/25 bg-[#3F2A1D] px-2.5 py-1 font-medium text-[#FFA344]">
                            <Bot className="h-3.5 w-3.5" /> {ag}
                          </span>
                        </React.Fragment>
                      ))}

                      {(selected.tools_observed || []).map((tool) => (
                        <React.Fragment key={tool}>
                          <ArrowRight className="h-3.5 w-3.5 text-[#FF7369]" />
                          <span className="inline-flex items-center gap-1 rounded-lg border border-[#FF7369]/25 bg-[#3D2222] px-2.5 py-1 font-mono text-[11px] text-[#FF7369]">
                            <Wrench className="h-3 w-3" /> {tool}
                          </span>
                        </React.Fragment>
                      ))}

                      {(selected.network_egress_hosts || []).map((host) => (
                        <React.Fragment key={host}>
                          <ArrowRight className="h-3.5 w-3.5 text-[#9A6DD7]" />
                          <span className="inline-flex items-center gap-1 rounded-lg border border-[#9A6DD7]/25 bg-[#312442] px-2.5 py-1 font-mono text-[11px] text-[#9A6DD7]">
                            <Network className="h-3 w-3" /> {host}:443
                          </span>
                        </React.Fragment>
                      ))}
                    </div>
                  </div>
                ) : hasDirectLlmPath ? (
                  <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                        Direct LLM request & egress path
                      </span>
                      <span className="rounded-md border border-white/[0.08] bg-[#202020] px-2 py-0.5 text-[10.5px] font-medium text-[#9B9A97]">
                        Non-agent HTTP inference · 0 tools
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2.5 py-1 font-sans font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                        {selected.name}
                      </span>

                      {(selected.models || []).map((m) => (
                        <React.Fragment key={m}>
                          <ArrowRight className="h-3.5 w-3.5 text-[#529CCA]" />
                          <span className="inline-flex items-center gap-1 rounded-lg border border-[#529CCA]/25 bg-[#1E3244] px-2.5 py-1 font-mono text-[11px] text-[#529CCA]">
                            <Cpu className="h-3.5 w-3.5" /> {m}
                          </span>
                        </React.Fragment>
                      ))}

                      {(selected.network_egress_hosts || []).map((host) => (
                        <React.Fragment key={host}>
                          <ArrowRight className="h-3.5 w-3.5 text-[#9A6DD7]" />
                          <span className="inline-flex items-center gap-1 rounded-lg border border-[#9A6DD7]/25 bg-[#312442] px-2.5 py-1 font-mono text-[11px] text-[#9A6DD7]">
                            <Network className="h-3 w-3" /> {host}:443
                          </span>
                        </React.Fragment>
                      ))}
                    </div>
                  </div>
                ) : null}

                {/* 2. OpenTelemetry GenAI Span Timeline */}
                {(selected.traces || []).length > 0 && (
                  <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
                    <div className="mb-2.5 flex items-center justify-between text-xs">
                      <span className="font-semibold text-[#F0F0EF]">
                        OpenTelemetry GenAI span timeline
                      </span>
                      <span className="font-sans text-[11px] font-medium text-[#9B9A97] tabular-nums">
                        Showing {Math.min(selected.traces.length, 3)} of {selected.traces.length} runs
                      </span>
                    </div>

                    <div className="max-h-[340px] space-y-2.5 overflow-y-auto pr-1">
                      {selected.traces.slice(0, 3).map((tr) => {
                        const maxDur = Math.max(
                          1,
                          ...tr.spans.map((s) => Number(s.duration_ms) || 0)
                        )
                        return (
                          <div
                            key={tr.operation_id}
                            className="rounded-xl border border-white/[0.08] bg-[#202020] p-3"
                          >
                            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] pb-1.5 text-[11px]">
                              <span className="font-mono text-[#529CCA]">
                                {tr.conversation_id} · {tr.operation_id.slice(0, 14)}…
                              </span>
                              <div className="flex items-center gap-2">
                                <span className="font-sans text-[#9B9A97] tabular-nums">
                                  {tr.span_count} spans
                                </span>
                                {tr.is_runaway_loop && (
                                  <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 text-[10px] font-semibold text-[#FF7369]">
                                    Runaway loop
                                  </span>
                                )}
                              </div>
                            </div>

                            <div className="space-y-1.5 border-l-2 border-white/[0.10] pl-3">
                              {tr.spans.map((sp, idx) => {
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
                                        {sp.tool_name}({(sp.tool_args || '').slice(0, 110)})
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
                  <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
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
                            AzureDiagnostics Model Requests ({azureDiagnostics.length})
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
                  <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
                    <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Network className="h-4 w-4 text-[#9A6DD7]" />
                        <span className="text-xs font-semibold text-[#F0F0EF]">
                          Application log & VNet port-443 TLS SNI flows
                        </span>
                      </div>
                      {blindspotCaught && (
                        <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 text-[10.5px] font-semibold text-[#FF7369]">
                          App Insights OFF → Caught via VNet Flow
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
              <div className="studio-card space-y-4 rounded-2xl p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-[#F0F0EF]">
                      Workload MITRE ATLAS & OWASP Rules
                    </h3>
                    <p className="text-xs text-[#9B9A97]">
                      Live findings mapped to Azure CLI remediation commands.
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
                        <span
                          className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                            RISK_PILL[f.passed ? 'SAFE' : f.severity] || RISK_PILL.HIGH
                          }`}
                        >
                          {f.passed ? 'PASS' : f.severity}
                        </span>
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

                      {f.remediation_cli && (
                        <div className="mt-2.5 flex items-center justify-between gap-2 rounded-lg border border-white/[0.08] bg-[#161616] px-2.5 py-1.5">
                          <div className="flex min-w-0 items-center gap-1.5 font-mono text-[11px] text-[#E6E6E5]">
                            <Terminal className="h-3.5 w-3.5 shrink-0 text-[#529CCA]" />
                            <span className="truncate">{f.remediation_cli}</span>
                          </div>
                          <button
                            type="button"
                            onClick={() => copyCli(f.rule_id, f.remediation_cli)}
                            className="inline-flex shrink-0 items-center gap-1 rounded-md border border-white/[0.08] bg-[#2F2F2F] px-2 py-0.5 text-[10.5px] font-medium text-[#E6E6E5] hover:bg-[#3A3A39]"
                          >
                            {copiedRule === f.rule_id ? (
                              <>
                                <Check className="h-3 w-3 text-[#4DAB9A]" /> Copied
                              </>
                            ) : (
                              <>
                                <Copy className="h-3 w-3" /> Copy
                              </>
                            )}
                          </button>
                        </div>
                      )}
                    </article>
                  ))}
                </div>
              </div>
            )}

            {detailTab === 'raw' && (
              <div className="studio-card rounded-2xl p-5">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-[#F0F0EF]">
                    Raw Azure Evidence JSON — {selected.name}
                  </h3>
                  <span className="text-xs text-[#9B9A97]">
                    Unmodified ARM & Log Analytics payload
                  </span>
                </div>
                <pre className="max-h-[520px] overflow-auto rounded-xl border border-white/[0.08] bg-[#161616] p-4 font-mono text-[11px] leading-relaxed text-[#9B9A97]">
                  {JSON.stringify(selected.raw_evidence, null, 2)}
                </pre>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  )
}
