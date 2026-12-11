import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  EyeOff,
  GitBranch,
  Lock,
  Network,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import {
  describeWorkloadPlainly,
  formatKindLabel,
  formatResourceKind,
  splitRiskyAndSafe,
  summarizeLogScopes,
  summarizeWorkloadControls,
} from '../../utils/postureAdapter'

function ShimmerBlock({ className = 'h-4 w-32' }) {
  return <div className={`shimmer-skeleton animate-pulse rounded-md bg-[#2A2A29] ${className}`} />
}

function riskPillClasses(riskLevel) {
  const level = String(riskLevel || '').toUpperCase()
  if (level === 'CRITICAL') {
    return 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
  }
  if (level === 'HIGH') {
    return 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]'
  }
  if (level === 'GUARDED' || level === 'MEDIUM') {
    return 'border-[#F2C94C]/25 bg-[#3B2E1D] text-[#F2C94C]'
  }
  return 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
}

function formatCompactNumber(value) {
  const num = Number(value || 0)
  if (num >= 1000000) return `${(num / 1000000).toFixed(1)}M`
  if (num >= 1000) return `${(num / 1000).toFixed(1)}k`
  return String(num)
}

function formatBytes(bytes) {
  const num = Number(bytes || 0)
  if (num >= 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(1)} MB`
  if (num >= 1024) return `${(num / 1024).toFixed(1)} KB`
  return `${num} B`
}

export default function LandingBentoAndSticky({ posture, onEnterStudio }) {
  const [carouselIdx, setCarouselIdx] = useState(0)
  const [telemetryMode, setTelemetryMode] = useState('otel')
  const [activeBeat, setActiveBeat] = useState(0)
  const beatRefs = useRef([])

  const derived = useMemo(() => {
    const workloads = posture?.workloads ?? []
    const { risky, safeAndNative, agents, shadowApps } = splitRiskyAndSafe(workloads)
    const orderedWorkloads = [...risky, ...safeAndNative]

    // Live OTel span events across workloads
    const otelEvents = []
    for (const w of orderedWorkloads) {
      for (const tr of w.traces || []) {
        for (const sp of tr.spans || []) {
          if (sp.operation === 'execute_tool' || sp.operation === 'invoke_agent') {
            otelEvents.push({
              workloadId: w.id,
              workloadName: w.name,
              operation: sp.operation,
              label: sp.tool_name
                ? `${sp.tool_name}()`
                : sp.agent_name || sp.target_host || sp.operation,
              agent: sp.agent_name,
              model: sp.model || w.models?.[0] || '',
              durationMs: sp.duration_ms,
            })
          }
          if (otelEvents.length >= 6) break
        }
        if (otelEvents.length >= 6) break
      }
      if (otelEvents.length >= 6) break
    }

    // Live Port-443 VNet flow entries across workloads
    const port443Flows = []
    for (const w of orderedWorkloads) {
      for (const fl of w.network_flows || []) {
        port443Flows.push({
          workloadId: w.id,
          workloadName: w.name,
          tlsSni: fl.tls_sni || w.network_egress_hosts?.[0] || 'External host',
          dstPort: fl.dst_port ?? 443,
          bytesTx: fl.bytes_tx ?? 0,
          bytesRx: fl.bytes_rx ?? 0,
          appInsightsEnabled: Boolean(w.app_insights_enabled),
          sourceTable: fl.source_table || 'NTANetAnalytics',
        })
        if (port443Flows.length >= 5) break
      }
      if (port443Flows.length >= 5) break
    }

    // Framework Matrix grouped summary
    const matrix = posture?.framework_matrix ?? []
    const groupDefs = [
      { key: 'MITRE_ATLAS', label: 'MITRE ATLAS', accent: 'text-[#529CCA]' },
      { key: 'OWASP_ASI', label: 'OWASP Agentic 2026', accent: 'text-[#FFA344]' },
      { key: 'OWASP_LLM', label: 'OWASP LLM 2025', accent: 'text-[#9A6DD7]' },
    ]
    const frameworkStats = groupDefs.map((def) => {
      const items = matrix.filter((m) => m.framework === def.key)
      const failing = items.filter(
        (m) => m.status === 'FAIL' || (m.failing_workloads || []).length > 0
      ).length
      const passing = Math.max(0, items.length - failing)
      return {
        ...def,
        total: items.length,
        failing,
        passing,
      }
    })

    // Scope counts for 5-node crawler roadmap
    const otelWorkloadCount = workloads.filter(
      (w) => summarizeLogScopes(w).badges.includes('OTel Spans')
    ).length
    const flowWorkloadCount = workloads.filter(
      (w) => summarizeLogScopes(w).badges.includes('VNet :443 Flow')
    ).length

    // Sticky Showcase Beats
    const rbacWorkloads = workloads.filter((w) =>
      (w.managed_identity_roles || []).some((r) => r.is_privileged)
    )
    const keyAuthWorkloads = workloads.filter((w) => w.local_auth_enabled === true)
    const topAgent = agents.find((w) => (w.traces || []).length > 0) || agents[0] || risky[0] || null
    const blindspotWorkload =
      workloads.find((w) => summarizeLogScopes(w).telemetryBlindspot) ||
      shadowApps[0] ||
      risky[0] ||
      null

    return {
      workloads,
      orderedWorkloads,
      risky,
      safeAndNative,
      agents,
      shadowApps,
      otelEvents,
      port443Flows,
      frameworkStats,
      matrixTotal: matrix.length,
      otelWorkloadCount,
      flowWorkloadCount,
      rbacWorkloads,
      keyAuthWorkloads,
      topAgent,
      blindspotWorkload,
    }
  }, [posture])

  const safeCarouselIdx =
    derived.orderedWorkloads.length > 0
      ? carouselIdx % derived.orderedWorkloads.length
      : 0
  const activeCardWorkload = derived.orderedWorkloads[safeCarouselIdx] || null
  const activeCardControls = activeCardWorkload
    ? summarizeWorkloadControls(activeCardWorkload)
    : null

  useEffect(() => {
    const nodes = beatRefs.current.filter(Boolean)
    if (!nodes.length || typeof IntersectionObserver === 'undefined') return undefined

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            const idx = Number(entry.target.getAttribute('data-beat-index'))
            if (!Number.isNaN(idx)) {
              setActiveBeat(idx)
            }
          }
        }
      },
      {
        rootMargin: '-28% 0px -42% 0px',
        threshold: 0.25,
      }
    )

    nodes.forEach((el) => observer.observe(el))
    return () => observer.disconnect()
  }, [derived.orderedWorkloads.length])

  const scrollToBeat = (index) => {
    setActiveBeat(index)
    beatRefs.current[index]?.scrollIntoView({ behavior: 'smooth', block: 'center' })
  }

  const beats = [
    {
      num: '01',
      title: 'ARM & RBAC Auto-Discovery',
      eyebrow: 'Control plane · Reader role',
      description:
        'Resource Graph inventories every Container App, App Service, and Azure OpenAI deployment, then inspects Managed Identity role assignments and local key auth flags.',
      targetTab: 'overview',
      workloadId: derived.rbacWorkloads[0]?.id || null,
      ctaLabel: 'Open Risky vs Safe Table',
    },
    {
      num: '02',
      title: 'Agent Trace & Tool X-Ray',
      eyebrow: 'Runtime · OpenTelemetry GenAI',
      description:
        'Reconstructs multi-agent handoffs, tool calls, token volumes, and retry cascades from Application Insights dependencies without deploying sidecars.',
      targetTab: 'xray',
      workloadId: derived.topAgent?.id || null,
      ctaLabel: 'Inspect Agent Spans',
    },
    {
      num: '03',
      title: 'Unmonitored Shadow & :443 Egress',
      eyebrow: 'Network · VNet flow & TLS SNI',
      description:
        'Correlates outbound TCP port-443 TLS SNI handshakes against container source IPs to expose external AI endpoints even when application logging is off.',
      targetTab: 'xray',
      workloadId: derived.blindspotWorkload?.id || null,
      ctaLabel: 'Inspect Port-443 Flows',
    },
  ]

  const currentBeat = beats[activeBeat] || beats[0]

  return (
    <>
      {/* Section 3: Asymmetric 2x2 + Full-Width Bento Grid */}
      <section
        id="capabilities"
        aria-labelledby="bento-heading"
        className="mx-auto w-full max-w-[1200px] px-5 py-16 sm:px-8 lg:py-20"
      >
        <div className="mb-8 flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
          <div className="max-w-2xl">
            <p className="font-sans text-xs font-medium tracking-[-0.01em] text-[#9B9A97]">
              Discovery engine · Live Azure telemetry
            </p>
            <h2
              id="bento-heading"
              className="font-display mt-1.5 text-3xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-4xl"
            >
              Five surfaces built from{' '}
              <span className="text-[#FFA344]">one read-only scan</span>
            </h2>
          </div>
          <p className="max-w-sm text-sm leading-relaxed text-[#9B9A97]">
            Every card below reads live posture data from your tenant and links straight into the
            studio view.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Card 1: Interactive Live Agent & App Carousel */}
          <div className="flex flex-col justify-between rounded-2xl border border-white/[0.08] bg-[#202020] p-6">
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  01 · Workload inspector carousel
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    aria-label="Previous workload"
                    disabled={!derived.orderedWorkloads.length}
                    onClick={() =>
                      setCarouselIdx((prev) =>
                        derived.orderedWorkloads.length
                          ? (prev - 1 + derived.orderedWorkloads.length) %
                            derived.orderedWorkloads.length
                          : 0
                      )
                    }
                    className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-white/[0.09] bg-[#252525] text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-40"
                  >
                    <ChevronLeft className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    aria-label="Next workload"
                    disabled={!derived.orderedWorkloads.length}
                    onClick={() =>
                      setCarouselIdx((prev) =>
                        derived.orderedWorkloads.length
                          ? (prev + 1) % derived.orderedWorkloads.length
                          : 0
                      )
                    }
                    className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-white/[0.09] bg-[#252525] text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-40"
                  >
                    <ChevronRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {activeCardWorkload ? (
                <div className="mt-4 rounded-xl border border-white/[0.08] bg-[#252525] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate font-sans text-base font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                        {activeCardWorkload.name}
                      </div>
                      <div className="mt-0.5 text-xs text-[#9B9A97]">
                        {formatKindLabel(activeCardWorkload)} ·{' '}
                        {formatResourceKind(activeCardWorkload.resource_type)}
                      </div>
                    </div>
                    <span
                      className={`shrink-0 rounded-full border px-2.5 py-0.5 font-sans text-[11px] font-semibold tabular-nums ${riskPillClasses(
                        activeCardWorkload.risk_level
                      )}`}
                    >
                      {activeCardWorkload.risk_level} · {activeCardWorkload.risk_score}
                    </span>
                  </div>

                  <p className="mt-3 text-xs leading-relaxed text-[#9B9A97]">
                    {describeWorkloadPlainly(activeCardWorkload).headline}
                  </p>

                  <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div className="rounded-lg border border-white/[0.07] bg-[#1C1C1C] p-2.5">
                      <div className="text-[11px] font-medium text-[#9B9A97]">Sub-agents</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {(activeCardWorkload.sub_agents || []).length > 0 ? (
                          activeCardWorkload.sub_agents.slice(0, 3).map((ag) => (
                            <span
                              key={ag}
                              className="rounded border border-[#9A6DD7]/25 bg-[#312442] px-1.5 py-0.5 font-mono text-[10px] text-[#9A6DD7]"
                            >
                              {ag}
                            </span>
                          ))
                        ) : (
                          <span className="text-[11px] text-[#6E6D6A]">0 sub-agents</span>
                        )}
                      </div>
                    </div>

                    <div className="rounded-lg border border-white/[0.07] bg-[#1C1C1C] p-2.5">
                      <div className="text-[11px] font-medium text-[#9B9A97]">Observed tools</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {(activeCardWorkload.tools_observed || []).length > 0 ? (
                          activeCardWorkload.tools_observed.slice(0, 3).map((tool) => (
                            <span
                              key={tool}
                              className="rounded border border-[#FF7369]/25 bg-[#3D2222] px-1.5 py-0.5 font-mono text-[10px] text-[#FF7369]"
                            >
                              {tool}
                            </span>
                          ))
                        ) : (
                          <span className="text-[11px] text-[#6E6D6A]">0 autonomous tools</span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] pt-3 text-xs">
                    <span
                      className={`inline-flex items-center gap-1.5 font-medium ${
                        activeCardWorkload.app_insights_enabled
                          ? 'text-[#4DAB9A]'
                          : 'text-[#F2C94C]'
                      }`}
                    >
                      {activeCardWorkload.app_insights_enabled ? (
                        <Activity className="h-3.5 w-3.5" />
                      ) : (
                        <EyeOff className="h-3.5 w-3.5" />
                      )}
                      {activeCardWorkload.app_insights_enabled
                        ? 'App Insights OTel active'
                        : 'App Insights disabled'}
                    </span>

                    <span className="font-sans text-[11px] text-[#9B9A97] tabular-nums">
                      {safeCarouselIdx + 1} / {derived.orderedWorkloads.length} ·{' '}
                      {activeCardControls?.failRulesCount ?? 0} failed rules
                    </span>
                  </div>
                </div>
              ) : (
                <div className="mt-4 space-y-3 rounded-xl border border-white/[0.08] bg-[#252525] p-4">
                  <ShimmerBlock className="h-5 w-44" />
                  <ShimmerBlock className="h-3 w-full" />
                  <ShimmerBlock className="h-16 w-full" />
                </div>
              )}
            </div>

            <div className="mt-4 flex items-center justify-between gap-3">
              <span className="text-xs text-[#6E6D6A]">
                Cycle through every discovered workload
              </span>
              <button
                type="button"
                disabled={!activeCardWorkload}
                onClick={() => onEnterStudio('xray', activeCardWorkload?.id || null)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-3 py-1.5 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39] disabled:opacity-40"
              >
                <span>Inspect Behavior →</span>
              </button>
            </div>
          </div>

          {/* Card 2: Dual Telemetry Switcher (App Insights OTel | VNet :443 Flows) */}
          <div className="relative flex flex-col justify-between overflow-hidden rounded-2xl border border-white/[0.08] bg-[#202020] p-6">
            <img
              src="/media/bento-horizon-aura.jpg"
              alt=""
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 bottom-0 h-36 w-full object-cover opacity-35 mix-blend-lighten select-none"
            />
            <div className="relative z-10">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  02 · Dual telemetry correlation
                </span>

                <div
                  role="tablist"
                  aria-label="Telemetry signal switcher"
                  className="inline-flex rounded-lg border border-white/[0.08] bg-[#161616] p-0.5 text-xs"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={telemetryMode === 'otel'}
                    onClick={() => setTelemetryMode('otel')}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      telemetryMode === 'otel'
                        ? 'bg-[#2F2F2F] text-[#F0F0EF]'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    App Insights OTel
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={telemetryMode === 'vnet'}
                    onClick={() => setTelemetryMode('vnet')}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      telemetryMode === 'vnet'
                        ? 'bg-[#2F2F2F] text-[#F0F0EF]'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    VNet :443 Flows
                  </button>
                </div>
              </div>

              <h3 className="mt-3 text-base font-semibold text-[#F0F0EF]">
                {telemetryMode === 'otel'
                  ? 'Live OpenTelemetry GenAI spans'
                  : 'Encrypted port-443 TLS SNI egress'}
              </h3>

              {!posture ? (
                <div className="mt-4 space-y-2.5">
                  <ShimmerBlock className="h-10 w-full" />
                  <ShimmerBlock className="h-10 w-full" />
                  <ShimmerBlock className="h-10 w-full" />
                </div>
              ) : telemetryMode === 'otel' ? (
                <div className="mt-3 space-y-2">
                  {derived.otelEvents.length > 0 ? (
                    derived.otelEvents.slice(0, 4).map((ev, idx) => (
                      <button
                        key={`${ev.workloadId}-${ev.label}-${idx}`}
                        type="button"
                        onClick={() => onEnterStudio('xray', ev.workloadId)}
                        className="flex w-full items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#252525]/90 px-3 py-2 text-left transition hover:border-white/[0.15] hover:bg-[#2A2A29]"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span
                              className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                                ev.operation === 'execute_tool'
                                  ? 'bg-[#3D2222] text-[#FF7369]'
                                  : 'bg-[#312442] text-[#9A6DD7]'
                              }`}
                            >
                              {ev.operation}
                            </span>
                            <span className="truncate font-mono text-xs font-medium text-[#F0F0EF]">
                              {ev.label}
                            </span>
                          </div>
                          <div className="mt-0.5 truncate text-[11px] text-[#9B9A97]">
                            {ev.workloadName}
                            {ev.agent ? ` · ${ev.agent}` : ''}
                          </div>
                        </div>
                        <span className="shrink-0 font-mono text-[11px] text-[#6E6D6A] tabular-nums">
                          {ev.durationMs != null ? `${Math.round(ev.durationMs)}ms` : ev.model}
                        </span>
                      </button>
                    ))
                  ) : (
                    <p className="rounded-xl border border-white/[0.08] bg-[#252525] p-3 text-xs text-[#9B9A97]">
                      No OpenTelemetry agent spans recorded in this scan.
                    </p>
                  )}
                </div>
              ) : (
                <div className="mt-3 space-y-2">
                  {derived.port443Flows.length > 0 ? (
                    derived.port443Flows.slice(0, 4).map((fl, idx) => (
                      <button
                        key={`${fl.workloadId}-${fl.tlsSni}-${idx}`}
                        type="button"
                        onClick={() => onEnterStudio('xray', fl.workloadId)}
                        className="flex w-full items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#252525]/90 px-3 py-2 text-left transition hover:border-white/[0.15] hover:bg-[#2A2A29]"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-semibold text-[#FF7369]">
                              {fl.tlsSni}:{fl.dstPort}
                            </span>
                            {!fl.appInsightsEnabled && (
                              <span className="rounded border border-[#F2C94C]/30 bg-[#3B2E1D] px-1.5 py-0.5 font-sans text-[10px] font-medium text-[#F2C94C]">
                                App Insights off
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 truncate text-[11px] text-[#9B9A97]">
                            {fl.workloadName} · {fl.sourceTable}
                          </div>
                        </div>
                        <span className="shrink-0 font-mono text-[11px] text-[#E6E6E5] tabular-nums">
                          {formatBytes(fl.bytesTx + fl.bytesRx)}
                        </span>
                      </button>
                    ))
                  ) : (
                    <p className="rounded-xl border border-white/[0.08] bg-[#252525] p-3 text-xs text-[#9B9A97]">
                      Zero external port-443 AI flows detected.
                    </p>
                  )}
                </div>
              )}
            </div>

            <div className="relative z-10 mt-4 flex items-center justify-between text-xs text-[#9B9A97]">
              <span>Click any event to open workload X-Ray</span>
              <span className="font-mono text-[11px] text-[#E6E6E5] tabular-nums">
                {telemetryMode === 'otel'
                  ? `${derived.otelEvents.length} spans`
                  : `${derived.port443Flows.length} flows`}
              </span>
            </div>
          </div>

          {/* Card 3: Zero-Config Crawler 5-Node SVG Roadmap */}
          <div className="flex flex-col justify-between rounded-2xl border border-white/[0.08] bg-[#202020] p-6">
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  03 · Zero-config crawler pipeline
                </span>
                <span className="rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2.5 py-0.5 font-mono text-[10.5px] font-medium text-[#4DAB9A]">
                  */read · 0 sidecars
                </span>
              </div>
              <h3 className="mt-3 text-base font-semibold text-[#F0F0EF]">
                Five read-only correlation hops per scan
              </h3>

              <div className="mt-4 rounded-xl border border-white/[0.08] bg-[#161616] p-3">
                <svg
                  viewBox="0 0 320 200"
                  className="h-auto w-full"
                  role="img"
                  aria-label="Five-node discovery pipeline from RBAC Reader to Compliance Matrix"
                >
                  <line
                    x1="40"
                    y1="96"
                    x2="280"
                    y2="96"
                    stroke="rgba(255,255,255,0.14)"
                    strokeWidth="2"
                  />
                  <line
                    x1="40"
                    y1="96"
                    x2="160"
                    y2="96"
                    stroke="#FFA344"
                    strokeWidth="2.4"
                    strokeLinecap="round"
                  />
                  <line
                    x1="160"
                    y1="96"
                    x2="280"
                    y2="96"
                    stroke="#4DAB9A"
                    strokeWidth="2.4"
                    strokeLinecap="round"
                  />

                  {[
                    {
                      x: 40,
                      top: 'RBAC',
                      bottom: 'Reader',
                      metric: posture ? '*/read' : '—',
                      ring: '#4DAB9A',
                    },
                    {
                      x: 100,
                      top: 'ARM',
                      bottom: 'Graph',
                      metric: posture ? `${posture.total_workloads} apps` : '—',
                      ring: '#FFA344',
                    },
                    {
                      x: 160,
                      top: 'OTel',
                      bottom: 'Spans',
                      metric: posture ? `${derived.otelWorkloadCount} traced` : '—',
                      ring: '#9A6DD7',
                    },
                    {
                      x: 220,
                      top: ':443',
                      bottom: 'Flows',
                      metric: posture ? `${derived.flowWorkloadCount} VNet` : '—',
                      ring: '#FF7369',
                    },
                    {
                      x: 280,
                      top: 'Matrix',
                      bottom: 'Rules',
                      metric: posture ? `${derived.matrixTotal} ctrls` : '—',
                      ring: '#4DAB9A',
                    },
                  ].map((node, idx) => (
                    <g key={node.top}>
                      <circle
                        cx={node.x}
                        cy="96"
                        r={idx === 2 ? '16' : '12'}
                        fill="#202020"
                        stroke={node.ring}
                        strokeWidth="2"
                      />
                      <circle cx={node.x} cy="96" r="4" fill="#F0F0EF" />
                      <text
                        x={node.x}
                        y="56"
                        textAnchor="middle"
                        fill="#E6E6E5"
                        fontSize="10.5"
                        fontWeight="600"
                      >
                        {node.top}
                      </text>
                      <text
                        x={node.x}
                        y="70"
                        textAnchor="middle"
                        fill="#9B9A97"
                        fontSize="9.5"
                      >
                        {node.bottom}
                      </text>
                      <text
                        x={node.x}
                        y="136"
                        textAnchor="middle"
                        fill="#9B9A97"
                        fontSize="9.5"
                        fontFamily="monospace"
                      >
                        {node.metric}
                      </text>
                    </g>
                  ))}
                </svg>
              </div>
            </div>

            <div className="mt-4 flex items-center justify-between text-xs text-[#9B9A97]">
              <span>RBAC Reader → ARM Graph → OTel → :443 Flows → Matrix</span>
              <button
                type="button"
                onClick={() => onEnterStudio('topology')}
                className="font-semibold text-[#E6E6E5] transition hover:text-[#FFA344]"
              >
                Topology →
              </button>
            </div>
          </div>

          {/* Card 4: Live MITRE & OWASP Control Matrix Summary */}
          <div className="flex flex-col justify-between rounded-2xl border border-white/[0.08] bg-[#202020] p-6">
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  04 · Framework compliance summary
                </span>
                <span className="font-mono text-[11px] text-[#9B9A97] tabular-nums">
                  {posture ? `${derived.matrixTotal} controls` : 'Loading…'}
                </span>
              </div>
              <h3 className="mt-3 text-base font-semibold text-[#F0F0EF]">
                MITRE ATLAS &amp; OWASP pass vs fail breakdown
              </h3>

              <div className="mt-4 space-y-2.5">
                {!posture ? (
                  <>
                    <ShimmerBlock className="h-14 w-full" />
                    <ShimmerBlock className="h-14 w-full" />
                    <ShimmerBlock className="h-14 w-full" />
                  </>
                ) : (
                  derived.frameworkStats.map((fw) => (
                    <button
                      key={fw.key}
                      type="button"
                      onClick={() => onEnterStudio('benchmarks')}
                      className="flex w-full items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#252525] px-4 py-3 text-left transition hover:border-white/[0.15] hover:bg-[#2A2A29]"
                    >
                      <div>
                        <div className={`text-xs font-semibold ${fw.accent}`}>{fw.label}</div>
                        <div className="mt-0.5 text-[11px] text-[#9B9A97] tabular-nums">
                          {fw.total} mapped controls
                        </div>
                      </div>
                      <div className="flex items-center gap-2 text-xs font-semibold tabular-nums">
                        <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2.5 py-0.5 text-[#FF7369]">
                          {fw.failing} failing
                        </span>
                        <span className="rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2.5 py-0.5 text-[#4DAB9A]">
                          {fw.passing} passing
                        </span>
                      </div>
                    </button>
                  ))
                )}
              </div>
            </div>

            <div className="mt-4 flex items-center justify-between text-xs text-[#9B9A97]">
              <span>Inspect every control x workload cell</span>
              <button
                type="button"
                onClick={() => onEnterStudio('benchmarks')}
                className="inline-flex items-center gap-1 font-semibold text-[#E6E6E5] transition hover:text-[#FFA344]"
              >
                <span>Open Matrix</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {/* Card 5 (Full Width): Live Risk vs Safe Split & Shadow AI Spotlight */}
          <div className="rounded-2xl border border-white/[0.08] bg-[#202020] p-6 lg:col-span-2">
            <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
              <div className="max-w-xl">
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  05 · Tenant risk split &amp; 24h telemetry volume
                </span>
                <h3 className="mt-2 text-xl font-semibold tracking-[-0.02em] text-[#F0F0EF]">
                  Risky AI workloads separated from your verified baseline
                </h3>
                <p className="mt-1.5 text-sm leading-relaxed text-[#9B9A97]">
                  Jump straight to the prioritized Risky vs Safe table or inspect causal edges
                  across identities, tools, and external hosts in the draggable topology canvas.
                </p>
              </div>

              {posture ? (
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-xl border border-[#FF7369]/20 bg-[#251C1D] px-4 py-3">
                    <div className="text-[11px] font-medium text-[#9B9A97]">Risky</div>
                    <div className="mt-1 font-display text-2xl font-semibold text-[#FF7369] tabular-nums">
                      {posture.risky_count ?? derived.risky.length}
                    </div>
                  </div>
                  <div className="rounded-xl border border-[#4DAB9A]/20 bg-[#1B2522] px-4 py-3">
                    <div className="text-[11px] font-medium text-[#9B9A97]">Safe</div>
                    <div className="mt-1 font-display text-2xl font-semibold text-[#4DAB9A] tabular-nums">
                      {posture.safe_count ??
                        derived.workloads.filter((w) => w.risk_level === 'SAFE').length}
                    </div>
                  </div>
                  <div className="rounded-xl border border-[#9A6DD7]/20 bg-[#251E2E] px-4 py-3">
                    <div className="text-[11px] font-medium text-[#9B9A97]">Shadow AI</div>
                    <div className="mt-1 font-display text-2xl font-semibold text-[#9A6DD7] tabular-nums">
                      {posture.shadow_count ?? derived.shadowApps.length}
                    </div>
                  </div>
                  <div className="rounded-xl border border-white/[0.08] bg-[#252525] px-4 py-3">
                    <div className="text-[11px] font-medium text-[#9B9A97]">24h tokens / egress</div>
                    <div className="mt-1 font-mono text-sm font-semibold text-[#F0F0EF] tabular-nums">
                      {formatCompactNumber(posture.total_tokens_24h)} tok ·{' '}
                      {formatBytes(posture.external_egress_bytes_24h)}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <ShimmerBlock className="h-16 w-28" />
                  <ShimmerBlock className="h-16 w-28" />
                  <ShimmerBlock className="h-16 w-28" />
                  <ShimmerBlock className="h-16 w-36" />
                </div>
              )}
            </div>

            <div className="mt-5 flex flex-wrap items-center gap-3 border-t border-white/[0.08] pt-4">
              <button
                type="button"
                onClick={() => onEnterStudio('overview')}
                className="landing-cta-primary inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold"
              >
                <span>Open Risky vs Safe Table</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onEnterStudio('topology')}
                className="landing-cta-secondary inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold"
              >
                <GitBranch className="h-3.5 w-3.5 text-[#529CCA]" />
                <span>Explore Topology Graph</span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Section 4: Scroll-Pinned Sticky Split Showcase (NO overflow-hidden ancestor!) */}
      <section
        id="architecture"
        aria-labelledby="sticky-architecture-heading"
        className="mx-auto w-full max-w-[1200px] px-5 py-16 sm:px-8 lg:py-24"
      >
        <div className="mb-10 max-w-2xl">
          <p className="font-sans text-xs font-medium tracking-[-0.01em] text-[#9B9A97]">
            Architecture · Three-layer proof
          </p>
          <h2
            id="sticky-architecture-heading"
            className="font-display mt-1.5 text-3xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-4xl"
          >
            How TangySauce correlates{' '}
            <span className="text-[#4DAB9A]">control plane, runtime, and egress</span>
          </h2>
        </div>

        <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-start">
          {/* Left column: 3 generous scroll beats */}
          <div className="space-y-6 lg:col-span-5">
            {beats.map((beat, idx) => {
              const isActive = activeBeat === idx
              return (
                <div
                  key={beat.num}
                  ref={(el) => {
                    beatRefs.current[idx] = el
                  }}
                  data-beat-index={idx}
                  className="flex min-h-[38vh] flex-col justify-center"
                >
                  <button
                    type="button"
                    onClick={() => scrollToBeat(idx)}
                    className={`rounded-2xl border p-6 text-left transition ${
                      isActive
                        ? 'border-white/[0.16] bg-[#252525]'
                        : 'border-white/[0.07] bg-[#202020]/70 opacity-75 hover:opacity-100'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-medium text-[#FFA344]">
                        {beat.num} · {beat.eyebrow}
                      </span>
                      <span
                        className={`h-2 w-2 rounded-full ${
                          isActive ? 'bg-[#4DAB9A]' : 'bg-[#3A3A39]'
                        }`}
                      />
                    </div>
                    <h3 className="mt-2.5 text-xl font-semibold tracking-[-0.02em] text-[#F0F0EF]">
                      {beat.title}
                    </h3>
                    <p className="mt-2 text-sm leading-relaxed text-[#9B9A97]">
                      {beat.description}
                    </p>
                  </button>
                </div>
              )
            })}
          </div>

          {/* Right column: sticky live evidence preview */}
          <div className="lg:sticky lg:top-24 lg:col-span-7">
            <div className="relative overflow-hidden rounded-3xl border border-white/[0.09] bg-[#202020] p-6 sm:p-8">
              <img
                src="/media/sticky-caustic-wave.jpg"
                alt=""
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 h-full w-full object-cover opacity-45 mix-blend-lighten select-none"
              />
              <div className="relative z-10">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] pb-4">
                  <div>
                    <span className="font-mono text-[11px] text-[#9B9A97]">
                      Beat {currentBeat.num} · Live tenant evidence
                    </span>
                    <h3 className="mt-1 text-lg font-semibold text-[#F0F0EF]">
                      {currentBeat.title}
                    </h3>
                  </div>

                  <div className="flex items-center gap-1.5">
                    {beats.map((b, idx) => (
                      <button
                        key={b.num}
                        type="button"
                        onClick={() => scrollToBeat(idx)}
                        className={`rounded-full px-2.5 py-1 font-mono text-[11px] font-medium transition ${
                          activeBeat === idx
                            ? 'bg-[#E6E6E5] text-[#191919]'
                            : 'border border-white/[0.08] bg-[#252525] text-[#9B9A97] hover:text-[#E6E6E5]'
                        }`}
                      >
                        {b.num}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="mt-5 min-h-[260px]">
                  {!posture ? (
                    <div className="space-y-3">
                      <ShimmerBlock className="h-16 w-full" />
                      <ShimmerBlock className="h-24 w-full" />
                      <ShimmerBlock className="h-12 w-2/3" />
                    </div>
                  ) : activeBeat === 0 ? (
                    <div className="space-y-3">
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div className="rounded-xl border border-white/[0.09] bg-[#191919]/85 p-4">
                          <div className="flex items-center gap-2 text-xs font-semibold text-[#4DAB9A]">
                            <Radar className="h-4 w-4" />
                            <span>Control plane inventory</span>
                          </div>
                          <div className="mt-2 font-display text-2xl font-semibold text-[#F0F0EF] tabular-nums">
                            {posture.total_workloads} resources
                          </div>
                          <div className="mt-1 text-xs text-[#9B9A97]">
                            {posture.resource_group} ({posture.location})
                          </div>
                        </div>

                        <div className="rounded-xl border border-white/[0.09] bg-[#191919]/85 p-4">
                          <div className="flex items-center gap-2 text-xs font-semibold text-[#FFA344]">
                            <Lock className="h-4 w-4" />
                            <span>RBAC &amp; local key findings</span>
                          </div>
                          <div className="mt-2 font-display text-2xl font-semibold text-[#F0F0EF] tabular-nums">
                            {derived.rbacWorkloads.length} privileged ·{' '}
                            {derived.keyAuthWorkloads.length} key-auth
                          </div>
                          <div className="mt-1 text-xs text-[#9B9A97]">
                            Reader principal holds Actions: [&quot;*/read&quot;]
                          </div>
                        </div>
                      </div>

                      {derived.rbacWorkloads.slice(0, 2).map((w) => (
                        <div
                          key={w.id}
                          className="rounded-xl border border-white/[0.08] bg-[#191919]/85 p-4"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-sans text-sm font-semibold text-[#F0F0EF]">
                              {w.name}
                            </span>
                            <span
                              className={`rounded-full border px-2 py-0.5 text-[10.5px] font-semibold tabular-nums ${riskPillClasses(
                                w.risk_level
                              )}`}
                            >
                              {w.risk_level} · {w.risk_score}
                            </span>
                          </div>
                          <div className="mt-2 flex flex-wrap gap-1.5">
                            {(w.managed_identity_roles || []).map((r, i) => (
                              <span
                                key={`${r.role_name}-${i}`}
                                className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                                  r.is_privileged
                                    ? 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                                    : 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
                                }`}
                              >
                                {r.role_name}
                              </span>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : activeBeat === 1 ? (
                    <div className="space-y-3">
                      {derived.topAgent ? (
                        <>
                          <div className="rounded-xl border border-white/[0.09] bg-[#191919]/85 p-4">
                            <div className="flex items-center justify-between gap-2">
                              <div>
                                <div className="text-sm font-semibold text-[#F0F0EF]">
                                  {derived.topAgent.name}
                                </div>
                                <div className="mt-0.5 text-xs text-[#9B9A97]">
                                  {formatKindLabel(derived.topAgent)} ·{' '}
                                  {derived.topAgent.call_count_24h} calls / 24h
                                </div>
                              </div>
                              <span
                                className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tabular-nums ${riskPillClasses(
                                  derived.topAgent.risk_level
                                )}`}
                              >
                                {derived.topAgent.risk_level} · {derived.topAgent.risk_score}
                              </span>
                            </div>

                            <div className="mt-3 flex flex-wrap gap-1.5">
                              {(derived.topAgent.sub_agents || []).map((ag) => (
                                <span
                                  key={ag}
                                  className="rounded-lg border border-[#9A6DD7]/25 bg-[#312442] px-2 py-0.5 font-mono text-[11px] text-[#9A6DD7]"
                                >
                                  {ag}
                                </span>
                              ))}
                              {(derived.topAgent.tools_observed || []).map((tool) => (
                                <span
                                  key={tool}
                                  className="rounded-lg border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 font-mono text-[11px] text-[#FF7369]"
                                >
                                  {tool}()
                                </span>
                              ))}
                            </div>
                          </div>

                          <div className="rounded-xl border border-white/[0.08] bg-[#161616]/90 p-4">
                            <div className="flex items-center justify-between text-xs text-[#9B9A97]">
                              <span className="font-mono">
                                {derived.topAgent.traces?.[0]?.conversation_id || 'Latest trace'}
                              </span>
                              <span className="tabular-nums">
                                {derived.topAgent.traces?.[0]?.span_count ?? 0} spans
                              </span>
                            </div>
                            <div className="mt-2.5 space-y-1.5">
                              {(derived.topAgent.traces?.[0]?.spans || [])
                                .slice(0, 4)
                                .map((sp, i) => (
                                  <div
                                    key={`${sp.operation}-${i}`}
                                    className="flex items-center justify-between gap-2 rounded-lg bg-[#202020] px-2.5 py-1.5 font-mono text-[11px]"
                                  >
                                    <span className="truncate text-[#E6E6E5]">
                                      <span className="text-[#9A6DD7]">{sp.operation}</span>{' '}
                                      {sp.tool_name || sp.agent_name || sp.target_host}
                                    </span>
                                    <span className="shrink-0 text-[#6E6D6A] tabular-nums">
                                      {sp.duration_ms != null ? `${Math.round(sp.duration_ms)}ms` : ''}
                                    </span>
                                  </div>
                                ))}
                            </div>
                          </div>
                        </>
                      ) : (
                        <p className="text-sm text-[#9B9A97]">
                          No agent traces observed in this tenant.
                        </p>
                      )}
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {derived.blindspotWorkload && (
                        <div className="rounded-xl border border-[#FF7369]/25 bg-[#191919]/85 p-4">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <ShieldAlert className="h-4 w-4 text-[#FF7369]" />
                              <span className="text-sm font-semibold text-[#F0F0EF]">
                                {derived.blindspotWorkload.name}
                              </span>
                            </div>
                            <span
                              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tabular-nums ${riskPillClasses(
                                derived.blindspotWorkload.risk_level
                              )}`}
                            >
                              {derived.blindspotWorkload.risk_level} ·{' '}
                              {derived.blindspotWorkload.risk_score}
                            </span>
                          </div>
                          <p className="mt-2 text-xs leading-relaxed text-[#9B9A97]">
                            {describeWorkloadPlainly(derived.blindspotWorkload).howCaught}
                          </p>
                        </div>
                      )}

                      <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#161616]/90">
                        <table className="w-full text-left text-xs">
                          <thead className="border-b border-white/[0.08] text-[#9B9A97]">
                            <tr>
                              <th className="px-3 py-2 font-medium">Workload</th>
                              <th className="px-3 py-2 font-medium">TLS SNI</th>
                              <th className="px-3 py-2 font-medium">Port</th>
                              <th className="px-3 py-2 font-medium">Bytes</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                            {derived.port443Flows.slice(0, 3).map((fl, i) => (
                              <tr key={`${fl.workloadId}-${i}`}>
                                <td className="px-3 py-2 font-medium text-[#F0F0EF]">
                                  {fl.workloadName}
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] text-[#FF7369]">
                                  {fl.tlsSni}
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] tabular-nums">
                                  {fl.dstPort}
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] tabular-nums">
                                  {formatBytes(fl.bytesTx + fl.bytesRx)}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>

                <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] pt-4">
                  <span className="inline-flex items-center gap-1.5 text-xs text-[#9B9A97]">
                    <ShieldCheck className="h-3.5 w-3.5 text-[#4DAB9A]" />
                    <span>Derived strictly from live Azure posture</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => onEnterStudio(currentBeat.targetTab, currentBeat.workloadId)}
                    className="landing-cta-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold"
                  >
                    <span>{currentBeat.ctaLabel}</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  )
}
