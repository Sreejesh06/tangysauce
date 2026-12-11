import React, { useMemo, useState } from 'react'
import {
  Activity,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Circle,
  EyeOff,
  Lock,
  Network,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { describeWorkloadPlainly, formatKindLabel } from '../../data/fallbackPosture'

const RISK_ORDER = { CRITICAL: 0, HIGH: 1, GUARDED: 2, SAFE: 3 }

const RISK_PILL = {
  CRITICAL: 'bg-rose-50 text-rose-700 border-rose-200',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
  GUARDED: 'bg-amber-50 text-amber-800 border-amber-200',
  SAFE: 'bg-emerald-50 text-emerald-700 border-emerald-200',
}

const CARD_WASH = {
  rose: 'wash-rose border-rose-200/80',
  apricot: 'wash-apricot border-orange-200/80',
  lavender: 'wash-lavender border-violet-200/80',
  sky: 'wash-sky border-sky-200/80',
  mint: 'wash-mint border-emerald-200/80',
}

const FRAMEWORK_SUMMARY = [
  { key: 'OWASP_ASI', label: 'OWASP Agentic (2026)', tone: 'bg-orange-500' },
  { key: 'OWASP_LLM', label: 'OWASP LLM (2025)', tone: 'bg-sky-600' },
  { key: 'MITRE_ATLAS', label: 'MITRE ATLAS', tone: 'bg-violet-600' },
]

export default function TriageOverview({
  posture,
  checklist = {},
  onOpenXray,
  onOpenTopology,
  onOpenRemediation,
  onOpenRbacProof,
}) {
  const [checklistOpen, setChecklistOpen] = useState(true)
  const [showAllAssets, setShowAllAssets] = useState(false)

  const workloads = posture?.workloads || []
  const matrix = posture?.framework_matrix || []

  const sortedWorkloads = useMemo(() => {
    return [...workloads].sort((a, b) => {
      const rankDiff = (RISK_ORDER[a.risk_level] ?? 9) - (RISK_ORDER[b.risk_level] ?? 9)
      if (rankDiff !== 0) return rankDiff
      return (b.risk_score ?? 0) - (a.risk_score ?? 0)
    })
  }, [workloads])

  const priorityWorkloads = useMemo(
    () => sortedWorkloads.filter((w) => w.risk_level === 'CRITICAL' || w.risk_level === 'HIGH'),
    [sortedWorkloads]
  )
  const secondaryWorkloads = useMemo(
    () => sortedWorkloads.filter((w) => w.risk_level !== 'CRITICAL' && w.risk_level !== 'HIGH'),
    [sortedWorkloads]
  )

  const frameworkStats = useMemo(() => {
    return FRAMEWORK_SUMMARY.map((fw) => {
      const items = matrix.filter((m) => m.framework === fw.key)
      const passCount = items.filter((m) => m.status === 'PASS').length
      const failCount = items.filter((m) => m.status === 'FAIL').length
      const total = items.length
      const passPct = total > 0 ? Math.round((passCount / total) * 100) : 0
      return { ...fw, passCount, failCount, total, passPct }
    })
  }, [matrix])

  const checklistSteps = [
    {
      key: 'inspectedXray',
      title: 'Inspect a flagged workload in Behavior X-Ray',
      detail: 'Trace multi-agent tool calls or port-443 shadow egress.',
      actionLabel: 'Inspect X-Ray',
      onClick: () => onOpenXray(priorityWorkloads[0]?.id || workloads[0]?.id),
    },
    {
      key: 'openedTopology',
      title: 'Explore blast radius in Interactive topology',
      detail: 'Follow Azure scope to autonomous agents, hosts, and RBAC.',
      actionLabel: 'Open topology',
      onClick: () => onOpenTopology(priorityWorkloads[0]?.id || workloads[0]?.id),
    },
    {
      key: 'movedRemediation',
      title: 'Triage a finding on Remediation board',
      detail: 'Move an open finding into remediation or verified resolved.',
      actionLabel: 'Open board',
      onClick: () => onOpenRemediation(),
    },
    {
      key: 'verifiedRbac',
      title: 'Verify Reader-only Service Principal proof',
      detail: 'Confirm Control-Plane */read with DataActions: [].',
      actionLabel: 'Inspect proof',
      onClick: () => onOpenRbacProof(),
    },
  ]

  const completedSteps = checklistSteps.filter((s) => Boolean(checklist[s.key])).length
  const checklistPct = Math.round((completedSteps / checklistSteps.length) * 100)
  const egressKb = ((posture?.external_egress_bytes_24h ?? 0) / 1024).toFixed(1)
  const visibleSecondary = showAllAssets ? secondaryWorkloads : secondaryWorkloads.slice(0, 3)

  return (
    <div className="space-y-5">
      {/* Step indicator */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#E7E1D8] bg-white/80 px-4 py-2.5 text-xs text-[#5C564F]">
        <div className="flex items-center gap-2">
          <span className="rounded-full bg-[#F5ECE5] px-2.5 py-0.5 font-medium text-[#9A421E]">
            Step 1 of 3 · Triage
          </span>
          <span>Review critical AI exposure, verify read-only access, and launch deep inspection.</span>
        </div>
        <span className="font-mono text-[11px] tabular-nums text-[#746D65]">
          {posture?.total_workloads ?? 0} discovered assets · {(posture?.total_tokens_24h ?? 0).toLocaleString()} tokens (24h)
        </span>
      </div>

      {/* 4 Soft-Colorful OKLCH KPI Payoff Cards */}
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
        <div className="wash-apricot rounded-2xl border border-[#E9D7CA] p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs font-medium text-[#6C4938]">
            <span>Posture score</span>
            <ShieldAlert className="h-4 w-4 text-[#C65B2B]" />
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span className="font-editorial text-3xl tracking-tight text-[#1A1816] tabular-nums">
              {posture?.org_risk_score ?? 0}
            </span>
            <span className="text-xs font-medium text-[#6C5F55] tabular-nums">/ 100 risk index</span>
          </div>
          <p className="mt-1.5 text-xs text-[#5E544C] tabular-nums">
            {posture?.risky_count ?? 0} high-risk · {posture?.safe_count ?? 0} compliant baseline
          </p>
        </div>

        <div className="wash-lavender rounded-2xl border border-[#DCD4EA] p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs font-medium text-[#4F416D]">
            <span>Shadow AI caught</span>
            <Network className="h-4 w-4 text-[#6B4CA8]" />
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span className="font-editorial text-3xl tracking-tight text-[#1A1816] tabular-nums">
              {posture?.shadow_count ?? 0}
            </span>
            <span className="text-xs font-medium text-[#5D5668]">unlogged or external</span>
          </div>
          <p className="mt-1.5 text-xs text-[#564F62] tabular-nums">
            {egressKb} KB external egress via TLS SNI & flow logs
          </p>
        </div>

        <div className="wash-sky rounded-2xl border border-[#CFE0EC] p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs font-medium text-[#2F536C]">
            <span>Autonomous agents</span>
            <Bot className="h-4 w-4 text-[#2C6C94]" />
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span className="font-editorial text-3xl tracking-tight text-[#1A1816] tabular-nums">
              {posture?.agent_count ?? 0}
            </span>
            <span className="text-xs font-medium text-[#52606B] tabular-nums">
              active ({posture?.multi_agent_count ?? 0} multi-agent crew)
            </span>
          </div>
          <p className="mt-1.5 text-xs text-[#4D5A64]">
            Tracked via OpenTelemetry GenAI spans & tool calls
          </p>
        </div>

        <button
          type="button"
          onClick={onOpenRbacProof}
          data-cursor-label="Verify RBAC"
          data-cursor-tone="mint"
          className="wash-mint group rounded-2xl border border-[#CBE0D6] p-4 text-left shadow-sm transition hover:-translate-y-0.5 hover:border-[#9EC9B5]"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#275A47]">
            <span>Reader-only credential</span>
            <Lock className="h-4 w-4 text-[#2E8B6E]" />
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span className="font-editorial text-3xl tracking-tight text-[#1A1816] tabular-nums">
              0
            </span>
            <span className="text-xs font-medium text-[#3F5E52]">write permissions</span>
          </div>
          <p className="mt-1.5 flex items-center justify-between text-xs text-[#385B4D]">
            <span>Control-plane */read verified</span>
            <span className="font-medium text-[#236A52] group-hover:underline">Inspect proof →</span>
          </p>
        </button>
      </div>

      {/* Collapsible Quick-Start Guided Checklist */}
      <section className="rounded-2xl border border-[#E7E1D8] bg-white/90 p-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="rounded-full bg-[#F3EFE8] px-2.5 py-1 font-mono text-xs font-semibold text-[#1A1816] tabular-nums">
              {completedSteps}/4
            </span>
            <div>
              <h2 className="text-sm font-semibold text-[#1A1816]">Quick-start guided checklist</h2>
              <p className="text-xs text-[#6B645C]">
                Completing real triage actions updates this workspace progress automatically.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div className="hidden h-2 w-28 overflow-hidden rounded-full bg-[#EFEAE1] sm:block">
              <div
                className="h-full rounded-full bg-[#2E8B6E] transition-all duration-300"
                style={{ width: `${checklistPct}%` }}
              />
            </div>
            <button
              type="button"
              onClick={() => setChecklistOpen((v) => !v)}
              className="inline-flex items-center gap-1 rounded-lg border border-[#E4DDD3] bg-[#FAF8F5] px-2.5 py-1 text-xs font-medium text-[#4A453F] hover:bg-[#F2EDE4]"
            >
              {checklistOpen ? (
                <>
                  Hide <ChevronUp className="h-3.5 w-3.5" />
                </>
              ) : (
                <>
                  Show <ChevronDown className="h-3.5 w-3.5" />
                </>
              )}
            </button>
          </div>
        </div>

        {checklistOpen && (
          <div className="mt-3.5 grid grid-cols-1 gap-2.5 md:grid-cols-2 xl:grid-cols-4">
            {checklistSteps.map((step) => {
              const done = Boolean(checklist[step.key])
              return (
                <button
                  key={step.key}
                  type="button"
                  onClick={step.onClick}
                  className={`flex flex-col justify-between rounded-xl border p-3 text-left transition ${
                    done
                      ? 'border-emerald-200 bg-emerald-50/50'
                      : 'border-[#E9E3DA] bg-[#FAF8F5] hover:border-[#D4CBC0] hover:bg-white'
                  }`}
                >
                  <div className="flex items-start gap-2">
                    {done ? (
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#2E8B6E]" />
                    ) : (
                      <Circle className="mt-0.5 h-4 w-4 shrink-0 text-[#9B938A]" />
                    )}
                    <div>
                      <div className="text-xs font-semibold text-[#1A1816]">{step.title}</div>
                      <p className="mt-1 text-[11px] leading-relaxed text-[#665F58]">{step.detail}</p>
                    </div>
                  </div>
                  <div className="mt-2.5 flex items-center justify-end text-[11px] font-medium text-[#9A421E]">
                    {done ? 'Completed · Revisit →' : `${step.actionLabel} →`}
                  </div>
                </button>
              )
            })}
          </div>
        )}
      </section>

      {/* Main Content Split: Needs Attention + Side Compliance Summary */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left 8 cols: Prioritized Needs Attention Escalation Cards */}
        <section className="space-y-3.5 lg:col-span-8">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-[#1A1816]">Needs attention first</h2>
              <p className="text-xs text-[#6B645C]">
                Workloads ranked by live risk score, autonomous blast radius, and shadow egress.
              </p>
            </div>
            <span className="rounded-full border border-rose-200 bg-rose-50 px-2.5 py-0.5 text-xs font-medium text-rose-700 tabular-nums">
              {priorityWorkloads.length} critical & high escalations
            </span>
          </div>

          <div className="space-y-3">
            {priorityWorkloads.map((w) => {
              const plain = describeWorkloadPlainly(w)
              const failingCount = (w.findings || []).filter((f) => !f.passed).length
              const totalTokens = (w.tokens_in_24h || 0) + (w.tokens_out_24h || 0)
              const washClass = CARD_WASH[plain.surfaceTone] || 'bg-white border-[#E7E1D8]'

              return (
                <article
                  key={w.id}
                  className={`${washClass} rounded-2xl border p-4 shadow-sm transition hover:shadow-md`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="font-mono text-sm font-semibold text-[#1A1816]">{w.name}</h3>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold tabular-nums ${
                            RISK_PILL[w.risk_level] || RISK_PILL.GUARDED
                          }`}
                        >
                          {w.risk_level} · {w.risk_score}
                        </span>
                        <span className="rounded-full border border-[#E5DFD5] bg-white/80 px-2 py-0.5 text-[11px] font-medium text-[#4D4740]">
                          {formatKindLabel(w.workload_kind)}
                        </span>
                        {!w.app_insights_enabled && w.workload_kind !== 'NATIVE_MODEL_SERVICE' && (
                          <span className="inline-flex items-center gap-1 rounded-full border border-rose-200 bg-white/85 px-2 py-0.5 text-[11px] font-medium text-rose-700">
                            <EyeOff className="h-3 w-3" /> App Insights disabled
                          </span>
                        )}
                      </div>
                      <p className="text-sm font-semibold text-[#1A1816]">{plain.headline}</p>
                      <p className="text-xs leading-relaxed text-[#4E4842]">{plain.whyFlagged}</p>
                    </div>

                    <div className="flex shrink-0 items-center gap-2 rounded-xl border border-[#E5DFD5] bg-white/85 px-3 py-2 text-xs tabular-nums">
                      <div>
                        <div className="text-[10px] text-[#787068]">24h calls</div>
                        <div className="font-semibold text-[#1A1816]">{w.call_count_24h ?? 0}</div>
                      </div>
                      <div className="h-6 w-px bg-[#E5DFD5]" />
                      <div>
                        <div className="text-[10px] text-[#787068]">Tokens</div>
                        <div className="font-semibold text-[#1A1816]">{totalTokens.toLocaleString()}</div>
                      </div>
                      <div className="h-6 w-px bg-[#E5DFD5]" />
                      <div>
                        <div className="text-[10px] text-[#787068]">Failing</div>
                        <div className="font-semibold text-rose-700">{failingCount}</div>
                      </div>
                    </div>
                  </div>

                  <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t border-black/5 pt-3">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {(w.discovery_sources || []).map((src) => (
                        <span
                          key={src}
                          className="rounded-md border border-[#E2DBD0] bg-white/80 px-2 py-0.5 text-[11px] text-[#4E4842]"
                        >
                          {src}
                        </span>
                      ))}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => onOpenTopology(w.id)}
                        className="inline-flex items-center gap-1 rounded-xl border border-[#DDD5C9] bg-white px-3 py-1.5 text-xs font-medium text-[#2F2B27] hover:bg-[#F5F1EA]"
                      >
                        View in topology →
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenXray(w.id)}
                        data-cursor-label="Inspect X-Ray"
                        data-cursor-tone="apricot"
                        className="inline-flex items-center gap-1 rounded-xl bg-[#1A1816] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#332E2A]"
                      >
                        Inspect X-Ray →
                      </button>
                    </div>
                  </div>
                </article>
              )
            })}
          </div>

          {/* Remaining guarded / safe workloads */}
          {secondaryWorkloads.length > 0 && (
            <div className="rounded-2xl border border-[#E7E1D8] bg-white/90 p-4 shadow-sm">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-xs font-semibold text-[#3C3732]">
                  Guarded & compliant workloads ({secondaryWorkloads.length})
                </h3>
                {secondaryWorkloads.length > 3 && (
                  <button
                    type="button"
                    onClick={() => setShowAllAssets((v) => !v)}
                    className="text-xs font-medium text-[#9A421E] hover:underline"
                  >
                    {showAllAssets ? 'Show fewer' : 'Show all'}
                  </button>
                )}
              </div>
              <div className="divide-y divide-[#EFEAE1]">
                {visibleSecondary.map((w) => {
                  const plain = describeWorkloadPlainly(w)
                  return (
                    <div
                      key={w.id}
                      className="flex flex-wrap items-center justify-between gap-2 py-2.5 first:pt-0 last:pb-0"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-[#1A1816]">{w.name}</span>
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold tabular-nums ${
                              RISK_PILL[w.risk_level] || RISK_PILL.SAFE
                            }`}
                          >
                            {w.risk_level} · {w.risk_score}
                          </span>
                          <span className="text-[11px] text-[#6B645C]">
                            {formatKindLabel(w.workload_kind)}
                          </span>
                        </div>
                        <p className="mt-0.5 truncate text-xs text-[#5C564F]">{plain.headline}</p>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onOpenTopology(w.id)}
                          className="rounded-lg border border-[#E4DDD3] bg-[#FAF8F5] px-2.5 py-1 text-[11px] font-medium text-[#3D3833] hover:bg-[#F0EBE2]"
                        >
                          Topology
                        </button>
                        <button
                          type="button"
                          onClick={() => onOpenXray(w.id)}
                          className="rounded-lg border border-[#E4DDD3] bg-white px-2.5 py-1 text-[11px] font-medium text-[#1A1816] hover:bg-[#F5F1EA]"
                        >
                          Inspect X-Ray →
                        </button>
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </section>

        {/* Right 4 cols: Framework Pass/Fail Summary + Least-Privilege Snapshot */}
        <aside className="space-y-4 lg:col-span-4">
          <div className="rounded-2xl border border-[#E7E1D8] bg-white/95 p-4 shadow-sm">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-[#1A1816]">Compliance benchmarks</h2>
              <ShieldCheck className="h-4 w-4 text-[#2E8B6E]" />
            </div>
            <p className="mt-1 text-xs text-[#6B645C]">
              Live pass/fail ratios mapped from Azure telemetry to AI security standards.
            </p>

            <div className="mt-4 space-y-3.5">
              {frameworkStats.map((fw) => (
                <div key={fw.key} className="rounded-xl border border-[#EDE7DE] bg-[#FAF8F5] p-3">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-[#1A1816]">{fw.label}</span>
                    <span className="font-mono text-[11px] text-[#4D4740] tabular-nums">
                      {fw.passCount}/{fw.total} pass · {fw.failCount} fail
                    </span>
                  </div>
                  <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-[#E8E2D8]">
                    <div
                      className={`h-full rounded-full ${fw.tone} transition-all duration-300`}
                      style={{ width: `${fw.passPct}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>

            <button
              type="button"
              onClick={onOpenRemediation}
              className="mt-4 inline-flex w-full items-center justify-center gap-1.5 rounded-xl bg-[#F4ECE3] px-3.5 py-2 text-xs font-semibold text-[#8A3B1B] transition hover:bg-[#ECDCCF]"
            >
              Open remediation board <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="rounded-2xl border border-[#E7E1D8] bg-[#FAF8F5] p-4 shadow-sm">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#1A1816]">
              <Activity className="h-4 w-4 text-[#C65B2B]" />
              <span>How the 3-stage crawl works</span>
            </div>
            <ol className="mt-2.5 space-y-2 text-xs text-[#57514B]">
              <li className="flex gap-2">
                <span className="font-mono text-[11px] font-semibold text-[#9A421E] tabular-nums">01</span>
                <span>ARM Resource Graph inventories Container Apps, App Services, OpenAI accounts, and RBAC roles.</span>
              </li>
              <li className="flex gap-2">
                <span className="font-mono text-[11px] font-semibold text-[#6B4CA8] tabular-nums">02</span>
                <span>OpenTelemetry GenAI spans reconstruct multi-agent handoffs, tool calls, and token usage.</span>
              </li>
              <li className="flex gap-2">
                <span className="font-mono text-[11px] font-semibold text-[#2E8B6E] tabular-nums">03</span>
                <span>VNet Flow & TLS SNI logs catch unlogged port-443 shadow endpoints even with telemetry off.</span>
              </li>
            </ol>
          </div>
        </aside>
      </div>
    </div>
  )
}
