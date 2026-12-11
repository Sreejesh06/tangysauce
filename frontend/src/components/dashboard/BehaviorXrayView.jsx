import React, { useLayoutEffect, useMemo, useRef, useState } from 'react'
import gsap from 'gsap'
import { Flip } from 'gsap/Flip'
import {
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Code2,
  Cpu,
  EyeOff,
  Lock,
  Network,
  ShieldAlert,
  Wrench,
} from 'lucide-react'
import { useMotion } from '../../motion/MotionProvider'
import { describeWorkloadPlainly, formatKindLabel } from '../../data/fallbackPosture'

gsap.registerPlugin(Flip)

const FILTERS = [
  { key: 'ALL', label: 'All' },
  { key: 'AGENTS', label: 'Agents' },
  { key: 'SHADOW', label: 'Shadow AI' },
  { key: 'SAFE', label: 'Safe' },
]

const RISK_PILL = {
  CRITICAL: 'bg-rose-50 text-rose-700 border-rose-200',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
  GUARDED: 'bg-amber-50 text-amber-800 border-amber-200',
  SAFE: 'bg-emerald-50 text-emerald-700 border-emerald-200',
}

const VERDICT_WASH = {
  rose: 'wash-rose border-rose-200',
  apricot: 'wash-apricot border-orange-200',
  lavender: 'wash-lavender border-violet-200',
  sky: 'wash-sky border-sky-200',
  mint: 'wash-mint border-emerald-200',
}

export default function BehaviorXrayView({
  workloads = [],
  selectedId,
  onSelect,
  onSendToRemediation,
}) {
  const { prefersReducedMotion } = useMotion()
  const [filter, setFilter] = useState('ALL')
  const [showRawJson, setShowRawJson] = useState(false)
  const queueListRef = useRef(null)
  const flipStateRef = useRef(null)

  const counts = useMemo(
    () => ({
      ALL: workloads.length,
      AGENTS: workloads.filter((w) => w.is_agent).length,
      SHADOW: workloads.filter((w) => w.is_shadow_ai).length,
      SAFE: workloads.filter((w) => w.risk_level === 'SAFE').length,
    }),
    [workloads]
  )

  const filtered = useMemo(() => {
    return workloads.filter((w) => {
      if (filter === 'AGENTS') return w.is_agent
      if (filter === 'SHADOW') return w.is_shadow_ai
      if (filter === 'SAFE') return w.risk_level === 'SAFE'
      return true
    })
  }, [workloads, filter])

  const handleFilterChange = (nextFilter) => {
    if (nextFilter === filter) return
    if (!prefersReducedMotion && queueListRef.current) {
      const items = queueListRef.current.querySelectorAll('[data-flip-id]')
      if (items.length > 0) {
        flipStateRef.current = Flip.getState(items)
      }
    }
    setFilter(nextFilter)
  }

  useLayoutEffect(() => {
    if (!flipStateRef.current) return
    const state = flipStateRef.current
    flipStateRef.current = null
    if (prefersReducedMotion || !queueListRef.current) return

    const targets = queueListRef.current.querySelectorAll('[data-flip-id]')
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
  const failingCount = selected ? (selected.findings || []).filter((f) => !f.passed).length : 0
  const blindspotCaught =
    selected && !selected.app_insights_enabled && selected.workload_kind !== 'NATIVE_MODEL_SERVICE'

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#E7E1D8] bg-white/80 px-4 py-2.5 text-xs text-[#5C564F]">
        <div className="flex items-center gap-2">
          <span className="rounded-full bg-[#EFEAF9] px-2.5 py-0.5 font-medium text-[#5B3D99]">
            Step 2 of 3 · Causal X-Ray
          </span>
          <span>Inspect OpenTelemetry agent span trees, port-443 shadow egress, and RBAC blast radius.</span>
        </div>
        <span className="font-mono text-[11px] tabular-nums text-[#746D65]">
          {filtered.length} of {workloads.length} workloads shown
        </span>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left Workload Queue (4 cols) */}
        <aside className="rounded-2xl border border-[#E7E1D8] bg-white/95 p-3.5 shadow-sm lg:col-span-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#1A1816]">Discovered AI queue</h2>
            <span className="font-mono text-xs text-[#6B645C] tabular-nums">
              {filtered.length} shown
            </span>
          </div>

          <div className="mt-3 flex flex-wrap gap-1.5">
            {FILTERS.map((f) => {
              const active = filter === f.key
              return (
                <button
                  key={f.key}
                  type="button"
                  onClick={() => handleFilterChange(f.key)}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition ${
                    active
                      ? 'border-[#1A1816] bg-[#1A1816] text-white'
                      : 'border-[#E5DFD5] bg-[#FAF8F5] text-[#534D46] hover:bg-[#F1ECE3]'
                  }`}
                >
                  <span>{f.label}</span>
                  <span
                    className={`font-mono text-[10px] tabular-nums ${
                      active ? 'text-[#DED8D0]' : 'text-[#877F76]'
                    }`}
                  >
                    {counts[f.key]}
                  </span>
                </button>
              )
            })}
          </div>

          <div ref={queueListRef} className="mt-3 max-h-[680px] space-y-2 overflow-y-auto pr-0.5">
            {filtered.map((w) => {
              const active = selected?.id === w.id
              return (
                <button
                  key={w.id}
                  type="button"
                  data-flip-id={w.id}
                  onClick={() => onSelect(w.id)}
                  className={`w-full rounded-xl border p-3 text-left transition ${
                    active
                      ? 'border-[#C65B2B]/55 bg-[#FDF7F2] shadow-xs'
                      : 'border-[#EAE4DB] bg-[#FAF8F5] hover:border-[#D4CBC0] hover:bg-white'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-semibold text-[#1A1816]">
                      {w.name}
                    </span>
                    <span
                      className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold tabular-nums ${
                        RISK_PILL[w.risk_level] || RISK_PILL.SAFE
                      }`}
                    >
                      {w.risk_level} · {w.risk_score}
                    </span>
                  </div>

                  <div className="mt-1.5 flex items-center gap-1.5 text-[11px] text-[#5C564F]">
                    {w.is_agent ? (
                      <Bot className="h-3.5 w-3.5 text-[#C65B2B]" />
                    ) : (
                      <Cpu className="h-3.5 w-3.5 text-[#2C6C94]" />
                    )}
                    <span>{formatKindLabel(w.workload_kind)}</span>
                  </div>

                  <div className="mt-2 flex flex-wrap gap-1">
                    {(w.discovery_sources || []).map((src) => (
                      <span
                        key={src}
                        className="rounded-md border border-[#E5DFD5] bg-white px-1.5 py-0.5 text-[10px] text-[#5A534B]"
                      >
                        {src}
                      </span>
                    ))}
                  </div>
                </button>
              )
            })}
          </div>
        </aside>

        {/* Right Causal Detail Workspace (8 cols) */}
        <section className="rounded-2xl border border-[#E7E1D8] bg-white/95 p-5 shadow-sm lg:col-span-8">
          {!selected ? (
            <div className="py-16 text-center text-sm text-[#6B645C]">No workload selected.</div>
          ) : (
            <div className="space-y-5">
              {/* Top Header + CTA */}
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#EDE7DE] pb-4">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-mono text-base font-bold text-[#1A1816]">{selected.name}</h2>
                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold tabular-nums ${
                        RISK_PILL[selected.risk_level] || RISK_PILL.SAFE
                      }`}
                    >
                      {selected.risk_level} ({selected.risk_score}/100)
                    </span>
                    <span className="rounded-full border border-[#E4DDD3] bg-[#FAF8F5] px-2.5 py-0.5 text-xs font-medium text-[#4A453F]">
                      {formatKindLabel(selected.workload_kind)}
                    </span>
                    {selected.is_shadow_ai && (
                      <span className="rounded-full border border-violet-200 bg-violet-50 px-2.5 py-0.5 text-xs font-medium text-violet-700">
                        Shadow AI
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 break-all font-mono text-[11px] text-[#746D65]">
                    {selected.resource_id}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => onSendToRemediation(selected.id)}
                  data-cursor-label="Remediate"
                  data-cursor-tone="apricot"
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-[#1A1816] px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-[#332E2A]"
                >
                  Send to remediation board →
                </button>
              </div>

              {/* Plain-English Verdict Banner */}
              <div
                className={`${
                  VERDICT_WASH[plain.surfaceTone] || 'bg-[#FAF8F5] border-[#E7E1D8]'
                } rounded-2xl border p-4`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wide text-[#5A534B]">
                    Plain-English verdict
                  </span>
                  {blindspotCaught && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-rose-300 bg-white/90 px-2.5 py-0.5 text-[11px] font-semibold text-rose-700">
                      <EyeOff className="h-3.5 w-3.5" /> App Insights disabled · Caught via port-443 egress
                    </span>
                  )}
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-[#1A1816]">{plain.headline}</h3>
                <p className="mt-1 text-xs leading-relaxed text-[#433E39]">{plain.whyFlagged}</p>
                <div className="mt-3 grid grid-cols-1 gap-2.5 border-t border-black/5 pt-3 text-xs md:grid-cols-2">
                  <div className="rounded-xl bg-white/75 px-3 py-2">
                    <span className="font-semibold text-[#1A1816]">How it was caught: </span>
                    <span className="text-[#4E4842]">{plain.howCaught}</span>
                  </div>
                  <div className="rounded-xl bg-white/75 px-3 py-2">
                    <span className="font-semibold text-[#1A1816]">Recommended next step: </span>
                    <span className="text-[#4E4842]">{plain.recommendedAction}</span>
                  </div>
                </div>
              </div>

              {/* Tabular-nums Metric Chips */}
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <div className="rounded-xl border border-[#EAE4DB] bg-[#FAF8F5] px-3 py-2.5">
                  <div className="text-[11px] text-[#6B645C]">Models observed</div>
                  <div className="mt-0.5 truncate font-mono text-xs font-semibold text-[#1A1816]">
                    {(selected.models || []).join(', ') || '—'}
                  </div>
                </div>
                <div className="rounded-xl border border-[#EAE4DB] bg-[#FAF8F5] px-3 py-2.5">
                  <div className="text-[11px] text-[#6B645C]">24h invocations</div>
                  <div className="mt-0.5 text-sm font-bold text-[#1A1816] tabular-nums">
                    {(selected.call_count_24h ?? 0).toLocaleString()}
                  </div>
                </div>
                <div className="rounded-xl border border-[#EAE4DB] bg-[#FAF8F5] px-3 py-2.5">
                  <div className="text-[11px] text-[#6B645C]">Tokens (in / out)</div>
                  <div className="mt-0.5 font-mono text-xs font-semibold text-[#1A1816] tabular-nums">
                    {(selected.tokens_in_24h ?? 0).toLocaleString()} / {(selected.tokens_out_24h ?? 0).toLocaleString()}
                  </div>
                </div>
                <div className="rounded-xl border border-[#EAE4DB] bg-[#FAF8F5] px-3 py-2.5">
                  <div className="text-[11px] text-[#6B645C]">Failing checks</div>
                  <div className="mt-0.5 text-sm font-bold text-[#1A1816] tabular-nums">
                    <span className={failingCount > 0 ? 'text-rose-700' : 'text-emerald-700'}>
                      {failingCount}
                    </span>{' '}
                    / {(selected.findings || []).length}
                  </div>
                </div>
              </div>

              {/* Managed Identity RBAC + Tools / Sub-agents / External Hosts */}
              <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2">
                <div className="rounded-2xl border border-[#EAE4DB] bg-[#FAF8F5] p-3.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-[#1A1816]">
                    <Lock className="h-3.5 w-3.5 text-[#2E8B6E]" />
                    <span>Managed Identity RBAC blast radius</span>
                  </div>
                  {(selected.managed_identity_roles || []).length === 0 ? (
                    <p className="mt-2 text-xs leading-relaxed text-[#5C564F]">
                      {selected.local_auth_enabled
                        ? 'Local API key authentication is enabled (disableLocalAuth: false).'
                        : 'No Managed Identity RBAC role assigned; workload relies on external or static API keys.'}
                    </p>
                  ) : (
                    <div className="mt-2.5 flex flex-wrap gap-1.5">
                      {selected.managed_identity_roles.map((r, idx) => (
                        <span
                          key={idx}
                          className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium ${
                            r.is_privileged
                              ? 'border-rose-200 bg-rose-50 text-rose-700'
                              : 'border-emerald-200 bg-emerald-50 text-emerald-700'
                          }`}
                        >
                          {r.is_privileged ? (
                            <ShieldAlert className="h-3 w-3" />
                          ) : (
                            <CheckCircle2 className="h-3 w-3" />
                          )}
                          <span>{r.role_name}</span>
                          <span className="opacity-75">
                            ({r.is_privileged ? 'Over-privileged' : 'Least privilege'})
                          </span>
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="rounded-2xl border border-[#EAE4DB] bg-[#FAF8F5] p-3.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-[#1A1816]">
                    <Wrench className="h-3.5 w-3.5 text-[#C65B2B]" />
                    <span>Observed tools, sub-agents & external hosts</span>
                  </div>
                  <div className="mt-2.5 flex flex-wrap gap-1.5 text-[11px]">
                    {(selected.sub_agents || []).map((ag) => (
                      <span
                        key={ag}
                        className="inline-flex items-center gap-1 rounded-lg border border-orange-200 bg-orange-50 px-2 py-1 font-medium text-orange-800"
                      >
                        <Bot className="h-3 w-3" /> {ag}
                      </span>
                    ))}
                    {(selected.tools_observed || []).map((tool) => (
                      <span
                        key={tool}
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2 py-1 font-mono text-rose-800"
                      >
                        <Wrench className="h-3 w-3" /> {tool}
                      </span>
                    ))}
                    {(selected.network_egress_hosts || []).map((host) => (
                      <span
                        key={host}
                        className="inline-flex items-center gap-1 rounded-lg border border-violet-200 bg-violet-50 px-2 py-1 font-mono text-violet-800"
                      >
                        <Network className="h-3 w-3" /> {host}:443
                      </span>
                    ))}
                    {!(selected.sub_agents || []).length &&
                      !(selected.tools_observed || []).length &&
                      !(selected.network_egress_hosts || []).length && (
                        <span className="text-xs text-[#6B645C]">
                          No autonomous tools or external shadow hosts observed.
                        </span>
                      )}
                  </div>
                </div>
              </div>

              {/* Visual OpenTelemetry Execution Span Timeline */}
              {(selected.traces || []).length > 0 && (
                <div className="rounded-2xl border border-[#EAE4DB] bg-[#FAF8F5] p-4">
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-xs font-semibold text-[#1A1816]">
                        OpenTelemetry execution span timeline
                      </h3>
                      <p className="text-[11px] text-[#6B645C]">
                        Reconstructed agent-to-agent handoffs, LLM calls, and tool executions.
                      </p>
                    </div>
                    <span className="font-mono text-[11px] text-[#6B645C] tabular-nums">
                      Showing {Math.min(selected.traces.length, 3)} of {selected.traces.length} captured runs
                    </span>
                  </div>

                  <div className="max-h-[380px] space-y-3 overflow-y-auto pr-1">
                    {selected.traces.slice(0, 3).map((tr) => {
                      const maxDur = Math.max(
                        1,
                        ...tr.spans.map((s) => Number(s.duration_ms) || 0)
                      )
                      return (
                        <div
                          key={tr.operation_id}
                          className="rounded-xl border border-[#E5DFD5] bg-white p-3"
                        >
                          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 border-b border-[#F1ECE4] pb-2 text-[11px]">
                            <span className="font-mono text-[#2C6C94]">
                              Conversation {tr.conversation_id} · Op {tr.operation_id.slice(0, 14)}…
                            </span>
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-[#6B645C] tabular-nums">
                                {tr.span_count} spans
                              </span>
                              {tr.is_runaway_loop && (
                                <span className="rounded-full border border-rose-200 bg-rose-50 px-2 py-0.5 text-[10px] font-semibold text-rose-700">
                                  Runaway cascade loop
                                </span>
                              )}
                            </div>
                          </div>

                          <div className="space-y-2 border-l-2 border-[#E2DBD0] pl-3">
                            {tr.spans.map((sp, idx) => {
                              const dur = Number(sp.duration_ms) || 0
                              const barPct = dur > 0 ? Math.max(8, Math.round((dur / maxDur) * 100)) : 4
                              const opStyle =
                                sp.operation === 'execute_tool'
                                  ? 'border-rose-200 bg-rose-50 text-rose-700'
                                  : sp.operation === 'invoke_agent'
                                    ? 'border-orange-200 bg-orange-50 text-orange-800'
                                    : 'border-sky-200 bg-sky-50 text-sky-800'

                              return (
                                <div key={idx} className="space-y-1 text-[11px]">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      <span
                                        className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-medium ${opStyle}`}
                                      >
                                        {sp.operation}
                                      </span>
                                      {sp.agent_name && (
                                        <span className="font-semibold text-[#1A1816]">
                                          {sp.agent_name}
                                        </span>
                                      )}
                                      {sp.handoff_to && (
                                        <span className="inline-flex items-center gap-1 text-[#9A421E]">
                                          <ArrowRight className="h-3 w-3" /> handoff to {sp.handoff_to}
                                        </span>
                                      )}
                                      {sp.model && (
                                        <span className="font-mono text-[10px] text-[#6B645C]">
                                          [{sp.model}]
                                        </span>
                                      )}
                                      {sp.target_host && !sp.target_host.startsWith('invoke_') && !sp.target_host.startsWith('execute_') && (
                                        <span className="font-mono text-[10px] text-[#5B3D99]">
                                          → {sp.target_host}
                                        </span>
                                      )}
                                    </div>
                                    <div className="flex items-center gap-2 font-mono text-[10px] text-[#746D65] tabular-nums">
                                      {(sp.tokens_in > 0 || sp.tokens_out > 0) && (
                                        <span>
                                          {sp.tokens_in}/{sp.tokens_out} tok
                                        </span>
                                      )}
                                      <span>{dur.toFixed(0)} ms</span>
                                    </div>
                                  </div>

                                  {sp.tool_name && (
                                    <div className="rounded-lg bg-[#FAF8F5] px-2.5 py-1 font-mono text-[10.5px] text-rose-800">
                                      {sp.tool_name}({(sp.tool_args || '').slice(0, 110)})
                                    </div>
                                  )}

                                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#F1ECE4]">
                                    <div
                                      className={`h-full rounded-full ${
                                        sp.operation === 'execute_tool'
                                          ? 'bg-rose-400'
                                          : sp.operation === 'invoke_agent'
                                            ? 'bg-orange-400'
                                            : 'bg-sky-500'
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

              {/* Port-443 Network Flow & TLS SNI Table */}
              <div className="rounded-2xl border border-[#EAE4DB] bg-[#FAF8F5] p-4">
                <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Network className="h-4 w-4 text-[#6B4CA8]" />
                    <h3 className="text-xs font-semibold text-[#1A1816]">
                      Port-443 network flow & TLS SNI telemetry
                    </h3>
                  </div>
                  <span className="font-mono text-[11px] text-[#6B645C] tabular-nums">
                    {(selected.network_flows || []).length} flow record(s)
                  </span>
                </div>

                {(selected.network_flows || []).length === 0 ? (
                  <p className="text-xs text-[#6B645C]">
                    Discovered via ARM control plane and native diagnostics without external egress shadows.
                  </p>
                ) : (
                  <div className="overflow-x-auto rounded-xl border border-[#E5DFD5] bg-white">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-[#EDE7DE] bg-[#FAF8F5] text-[11px] text-[#6B645C]">
                        <tr>
                          <th className="px-3 py-2 font-medium">Source IP</th>
                          <th className="px-3 py-2 font-medium">Dest IP : Port</th>
                          <th className="px-3 py-2 font-medium">TLS SNI host</th>
                          <th className="px-3 py-2 font-medium">Bytes tx / rx</th>
                          <th className="px-3 py-2 font-medium">Log source</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#F2EDE4] text-[#2F2B27]">
                        {selected.network_flows.slice(0, 8).map((fl, idx) => (
                          <tr key={idx}>
                            <td className="px-3 py-2 font-mono text-[11px] tabular-nums">{fl.src_ip}</td>
                            <td className="px-3 py-2 font-mono text-[11px] text-rose-700 tabular-nums">
                              {fl.dst_ip}:{fl.dst_port}
                            </td>
                            <td className="px-3 py-2">
                              <div className="flex items-center gap-1.5">
                                <span className="font-mono text-[11px] font-semibold text-[#5B3D99]">
                                  {fl.tls_sni}
                                </span>
                                {fl.is_uninstrumented_shadow && (
                                  <span className="rounded-full border border-rose-200 bg-rose-50 px-1.5 py-0.5 text-[9.5px] font-semibold text-rose-700">
                                    Unlogged
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="px-3 py-2 font-mono text-[11px] tabular-nums">
                              {(fl.bytes_tx ?? 0).toLocaleString()} / {(fl.bytes_rx ?? 0).toLocaleString()} B
                            </td>
                            <td className="px-3 py-2 text-[11px] text-[#6B645C]">{fl.source_table}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Collapsible Raw Azure JSON Evidence Drawer */}
              <div className="rounded-2xl border border-[#EAE4DB] bg-[#FAF8F5]">
                <button
                  type="button"
                  onClick={() => setShowRawJson((v) => !v)}
                  className="flex w-full items-center justify-between px-4 py-3 text-left text-xs font-semibold text-[#1A1816] hover:bg-[#F3EFE8]"
                >
                  <span className="inline-flex items-center gap-2">
                    <Code2 className="h-4 w-4 text-[#2C6C94]" />
                    Inspect raw Azure JSON evidence
                  </span>
                  {showRawJson ? (
                    <ChevronUp className="h-4 w-4 text-[#6B645C]" />
                  ) : (
                    <ChevronDown className="h-4 w-4 text-[#6B645C]" />
                  )}
                </button>
                {showRawJson && (
                  <pre className="max-h-72 overflow-auto border-t border-[#E5DFD5] bg-white p-4 font-mono text-[11px] leading-relaxed text-[#2F2B27]">
                    {JSON.stringify(selected.raw_evidence, null, 2)}
                  </pre>
                )}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
