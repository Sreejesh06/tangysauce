import React, { useMemo } from 'react'
import {
  Activity,
  ArrowDownRight,
  ArrowRight,
  ArrowUpLeft,
  Bot,
  Cloud,
  Cpu,
  Globe,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-react'
import { describeWorkloadPlainly, formatKindLabel } from '../../data/fallbackPosture'

const RISK_STYLES = {
  SAFE: {
    label: 'Safe',
    washClass: 'wash-mint',
    badgeBg: 'bg-[#E6F6EE] text-[#1D6B4F] border-[#B6E4CE]',
    dot: 'bg-[#2E8B6E]',
    accentText: 'text-[#1D6B4F]',
  },
  GUARDED: {
    label: 'Guarded',
    washClass: 'wash-apricot',
    badgeBg: 'bg-[#FFF3E3] text-[#9A5218] border-[#F3CAA0]',
    dot: 'bg-[#D97724]',
    accentText: 'text-[#9A5218]',
  },
  HIGH: {
    label: 'High',
    washClass: 'wash-apricot',
    badgeBg: 'bg-[#FFEBE4] text-[#A23B1E] border-[#F2B7A0]',
    dot: 'bg-[#E05D38]',
    accentText: 'text-[#A23B1E]',
  },
  CRITICAL: {
    label: 'Critical',
    washClass: 'wash-rose',
    badgeBg: 'bg-[#FFECEF] text-[#9D243B] border-[#F2B6C0]',
    dot: 'bg-[#D93D59]',
    accentText: 'text-[#9D243B]',
  },
}

const CATEGORY_META = {
  subscription: { role: 'Azure subscription scope', Icon: Cloud },
  native_ai: { role: 'Azure OpenAI deployment', Icon: Sparkles },
  compute: { role: 'Hosted AI workload', Icon: Cpu },
  agent: { role: 'Autonomous sub-agent', Icon: Bot },
  tool: { role: 'Executable agent tool', Icon: Wrench },
  external_ai: { role: 'External shadow AI host', Icon: Globe },
  storage: { role: 'Privileged RBAC data target', Icon: ShieldAlert },
}

const SUBTITLE_OVERRIDES = {
  'MULTI AGENT SYSTEM': 'Multi-agent system',
  'STEALTH SHADOW LLM': 'Stealth shadow LLM',
  'SINGLE AGENT': 'Single agent',
  'NON AGENT LLM APP': 'Non-agent LLM app',
  'NATIVE MODEL SERVICE': 'Native model service',
  'Shadow AI Egress': 'Shadow AI egress',
  'Over-Privileged MI': 'Over-privileged MI',
}

function formatSubtitle(raw) {
  if (!raw) return ''
  return SUBTITLE_OVERRIDES[raw] || raw
}

function dedupeEdges(edgeList, keyField) {
  const seen = new Map()
  for (const edge of edgeList) {
    const key = `${edge[keyField]}::${edge.label || ''}`
    if (!seen.has(key)) {
      seen.set(key, { ...edge, count: 1 })
    } else {
      seen.get(key).count += 1
    }
  }
  return Array.from(seen.values())
}

export default function FlowNodeInspector({
  node,
  workload,
  nodes = [],
  edges = [],
  workloads = [],
  onSelectNode,
  onOpenXray,
}) {
  const nodeMap = useMemo(() => {
    const map = new Map()
    nodes.forEach((n) => map.set(n.id, n))
    return map
  }, [nodes])

  const upstreamCallers = useMemo(() => {
    if (!node) return []
    const incoming = edges.filter((e) => e.target === node.id)
    return dedupeEdges(incoming, 'source').map((edge) => ({
      ...edge,
      peer: nodeMap.get(edge.source),
    }))
  }, [edges, node, nodeMap])

  const downstreamTargets = useMemo(() => {
    if (!node) return []
    const outgoing = edges.filter((e) => e.source === node.id)
    return dedupeEdges(outgoing, 'target').map((edge) => ({
      ...edge,
      peer: nodeMap.get(edge.target),
    }))
  }, [edges, node, nodeMap])

  const subscriptionSummary = useMemo(() => {
    const totalCalls = workloads.reduce((sum, w) => sum + (w.call_count_24h || 0), 0)
    const totalTokens = workloads.reduce(
      (sum, w) => sum + (w.tokens_in_24h || 0) + (w.tokens_out_24h || 0),
      0
    )
    const shadowCount = workloads.filter((w) => w.is_shadow_ai).length
    const maxRisk = workloads.reduce((max, w) => Math.max(max, w.risk_score || 0), 0)
    return { totalCalls, totalTokens, shadowCount, maxRisk }
  }, [workloads])

  if (!node) {
    return (
      <aside className="flex h-full flex-col justify-center rounded-2xl border border-[var(--border-hairline,#E7E1D8)] bg-white/95 p-6 text-center shadow-sm">
        <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-xl bg-[#F4F1EC] text-[#6E675F]">
          <Activity className="h-5 w-5" />
        </div>
        <h3 className="text-sm font-semibold text-[#1A1816]">No node selected</h3>
        <p className="mt-1 text-xs leading-relaxed text-[#6E675F]">
          Click any workload, agent, tool, or egress node on the canvas to inspect its causal proof and jump to its behavior X-Ray.
        </p>
      </aside>
    )
  }

  const riskStyle = RISK_STYLES[node.risk_level] || RISK_STYLES.SAFE
  const catMeta = CATEGORY_META[node.category] || CATEGORY_META.compute
  const CategoryIcon = catMeta.Icon

  const plain = workload ? describeWorkloadPlainly(workload) : null
  const plainRole =
    (node.category === 'compute' || node.category === 'native_ai') && workload
      ? formatKindLabel(workload)
      : catMeta.role

  const totalTokens24h = workload
    ? (workload.tokens_in_24h || 0) + (workload.tokens_out_24h || 0)
    : subscriptionSummary.totalTokens
  const calls24h = workload ? workload.call_count_24h || 0 : subscriptionSummary.totalCalls
  const riskScore = workload ? workload.risk_score ?? 0 : subscriptionSummary.maxRisk

  const privilegedRoles = (workload?.managed_identity_roles || []).filter((r) => r.is_privileged)
  const standardRoles = (workload?.managed_identity_roles || []).filter((r) => !r.is_privileged)
  const observedTools = workload?.tools_observed || []
  const egressHosts = workload?.network_egress_hosts || []

  return (
    <aside
      aria-label="Node causal proof inspector"
      className="flex h-full flex-col overflow-hidden rounded-2xl border border-[var(--border-hairline,#E7E1D8)] bg-white/95 shadow-[0_1px_2px_oklch(0.25_0.02_260_/_0.04),0_12px_28px_-10px_oklch(0.25_0.03_260_/_0.06)]"
    >
      {/* Pastel header band */}
      <div
        className={`${riskStyle.washClass} border-b border-[var(--border-hairline,#E7E1D8)] px-4 py-3.5`}
        style={
          node.risk_level === 'HIGH'
            ? {
                background:
                  'linear-gradient(135deg, oklch(0.955 0.045 38) 0%, oklch(0.985 0.015 55) 100%)',
              }
            : undefined
        }
      >
        <div className="flex items-start justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-black/5 bg-white/85 text-[#1A1816] shadow-2xs">
              <CategoryIcon className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="text-[11px] font-medium text-[#6E675F]">{plainRole}</p>
              <h3 className="truncate text-sm font-semibold text-[#1A1816]" title={node.label}>
                {node.label}
              </h3>
            </div>
          </div>

          <span
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${riskStyle.badgeBg}`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${riskStyle.dot}`} />
            {riskStyle.label}
          </span>
        </div>

        {node.subtitle && (
          <p className="mt-2 truncate font-mono text-[11px] text-[#5B544D]">
            {formatSubtitle(node.subtitle)}
          </p>
        )}
      </div>

      {/* Scrollable body */}
      <div className="flex-1 space-y-4 overflow-y-auto p-4">
        {/* 24h tabular-nums metrics */}
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <span className="text-[11px] font-semibold tracking-wide text-[#6E675F]">
              24h telemetry
            </span>
            {workload && (
              <span className="text-[11px] text-[#857D74]">
                {workload.app_insights_enabled ? 'OTel instrumented' : 'Network-inferred'}
              </span>
            )}
          </div>
          <div className="grid grid-cols-3 gap-2">
            <div className="rounded-xl border border-[var(--border-hairline,#E7E1D8)] bg-[#FAF8F5] px-2.5 py-2">
              <div className="text-[11px] text-[#6E675F]">Calls</div>
              <div className="mt-0.5 text-base font-semibold text-[#1A1816] tabular-nums">
                {calls24h.toLocaleString()}
              </div>
            </div>
            <div className="rounded-xl border border-[var(--border-hairline,#E7E1D8)] bg-[#FAF8F5] px-2.5 py-2">
              <div className="text-[11px] text-[#6E675F]">Tokens</div>
              <div className="mt-0.5 text-base font-semibold text-[#1A1816] tabular-nums">
                {totalTokens24h.toLocaleString()}
              </div>
            </div>
            <div className="rounded-xl border border-[var(--border-hairline,#E7E1D8)] bg-[#FAF8F5] px-2.5 py-2">
              <div className="text-[11px] text-[#6E675F]">Risk score</div>
              <div className={`mt-0.5 text-base font-semibold tabular-nums ${riskStyle.accentText}`}>
                {riskScore}
                <span className="text-[11px] font-normal text-[#857D74]">/100</span>
              </div>
            </div>
          </div>
        </div>

        {/* Plain-English causal summary */}
        {plain ? (
          <div className="space-y-2 rounded-xl border border-[var(--border-hairline,#E7E1D8)] bg-[#FAF8F5] p-3">
            <div className="text-xs font-semibold text-[#1A1816]">{plain.headline}</div>
            <p className="text-xs leading-relaxed text-[#4C463F]">{plain.whyFlagged}</p>
            {plain.howCaught && (
              <p className="border-t border-[#EAE4DA] pt-2 text-[11px] leading-relaxed text-[#6E675F]">
                <span className="font-semibold text-[#4C463F]">Discovery proof: </span>
                {plain.howCaught}
              </p>
            )}
          </div>
        ) : (
          <div className="space-y-1.5 rounded-xl border border-[var(--border-hairline,#E7E1D8)] bg-[#FAF8F5] p-3">
            <div className="text-xs font-semibold text-[#1A1816]">
              Subscription discovery root
            </div>
            <p className="text-xs leading-relaxed text-[#4C463F]">
              Crawled <span className="font-semibold tabular-nums">{workloads.length}</span> AI workloads across this resource group using a verified read-only service principal.{' '}
              <span className="font-semibold tabular-nums">{subscriptionSummary.shadowCount}</span> workloads show unapproved or unlogged AI traffic.
            </p>
          </div>
        )}

        {/* Upstream callers */}
        <div>
          <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-[#6E675F]">
            <ArrowUpLeft className="h-3.5 w-3.5 text-[#857D74]" />
            <span>Upstream callers</span>
            <span className="ml-auto font-normal text-[#857D74] tabular-nums">
              {upstreamCallers.length}
            </span>
          </div>
          {upstreamCallers.length === 0 ? (
            <p className="rounded-xl border border-dashed border-[#E7E1D8] px-3 py-2 text-[11px] text-[#857D74]">
              Entry scope root — no upstream callers.
            </p>
          ) : (
            <div className="space-y-1.5">
              {upstreamCallers.map((edge) => {
                const peerRisk = RISK_STYLES[edge.peer?.risk_level] || RISK_STYLES.SAFE
                return (
                  <button
                    key={`${edge.source}-${edge.label}`}
                    type="button"
                    onClick={() => edge.peer && onSelectNode?.(edge.peer)}
                    className="flex w-full items-center justify-between gap-2 rounded-xl border border-[var(--border-hairline,#E7E1D8)] bg-white px-2.5 py-1.5 text-left transition-colors hover:border-[#D3C9BA] hover:bg-[#FAF8F5]"
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span className={`h-2 w-2 shrink-0 rounded-full ${peerRisk.dot}`} />
                      <span className="truncate text-xs font-medium text-[#1A1816]">
                        {edge.peer?.label || edge.source}
                      </span>
                    </span>
                    <span
                      className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        edge.risky
                          ? 'bg-[#FFECEF] text-[#9D243B]'
                          : 'bg-[#F4F1EC] text-[#6E675F]'
                      }`}
                    >
                      {edge.label}
                      {edge.count > 1 ? ` ×${edge.count}` : ''}
                    </span>
                  </button>
                )
              })}
            </div>
          )}
        </div>

        {/* Downstream targets */}
        <div>
          <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-[#6E675F]">
            <ArrowDownRight className="h-3.5 w-3.5 text-[#857D74]" />
            <span>Downstream connections</span>
            <span className="ml-auto font-normal text-[#857D74] tabular-nums">
              {downstreamTargets.length}
            </span>
          </div>
          {downstreamTargets.length === 0 ? (
            <p className="rounded-xl border border-dashed border-[#E7E1D8] px-3 py-2 text-[11px] text-[#857D74]">
              Terminal sink node — no downstream hops.
            </p>
          ) : (
            <div className="space-y-1.5">
              {downstreamTargets.map((edge) => {
                const peerRisk = RISK_STYLES[edge.peer?.risk_level] || RISK_STYLES.SAFE
                return (
                  <button
                    key={`${edge.target}-${edge.label}`}
                    type="button"
                    onClick={() => edge.peer && onSelectNode?.(edge.peer)}
                    className="flex w-full items-center justify-between gap-2 rounded-xl border border-[var(--border-hairline,#E7E1D8)] bg-white px-2.5 py-1.5 text-left transition-colors hover:border-[#D3C9BA] hover:bg-[#FAF8F5]"
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span className={`h-2 w-2 shrink-0 rounded-full ${peerRisk.dot}`} />
                      <span className="truncate text-xs font-medium text-[#1A1816]">
                        {edge.peer?.label || edge.target}
                      </span>
                    </span>
                    <span
                      className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        edge.risky
                          ? 'bg-[#FFECEF] text-[#9D243B]'
                          : 'bg-[#F4F1EC] text-[#6E675F]'
                      }`}
                    >
                      {edge.label}
                      {edge.count > 1 ? ` ×${edge.count}` : ''}
                    </span>
                  </button>
                )
              })}
            </div>
          )}
        </div>

        {/* Observed tools, external hosts, & RBAC assignments for linked workload */}
        {workload && (observedTools.length > 0 || egressHosts.length > 0 || (workload.managed_identity_roles || []).length > 0) && (
          <div className="space-y-3 border-t border-[var(--border-hairline,#E7E1D8)] pt-3">
            {observedTools.length > 0 && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold text-[#6E675F]">
                  Observed agent tools
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {observedTools.map((tool) => (
                    <span
                      key={tool}
                      className="inline-flex items-center gap-1 rounded-lg border border-[#E7E1D8] bg-[#FAF8F5] px-2 py-0.5 font-mono text-[11px] text-[#3A3530]"
                    >
                      <Wrench className="h-3 w-3 text-[#857D74]" />
                      {tool}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {egressHosts.length > 0 && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold text-[#6E675F]">
                  External & model hosts
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {egressHosts.map((host) => {
                    const isExternal = !host.endsWith('.azure.com') && !host.endsWith('.azure.net')
                    return (
                      <span
                        key={host}
                        className={`inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 font-mono text-[11px] ${
                          isExternal
                            ? 'border-[#F2B6C0] bg-[#FFECEF] text-[#9D243B]'
                            : 'border-[#E7E1D8] bg-[#FAF8F5] text-[#4C463F]'
                        }`}
                      >
                        <Globe className="h-3 w-3" />
                        {host}
                      </span>
                    )
                  })}
                </div>
              </div>
            )}

            {(privilegedRoles.length > 0 || standardRoles.length > 0) && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold text-[#6E675F]">
                  Managed identity RBAC
                </div>
                <div className="space-y-1">
                  {privilegedRoles.map((role) => (
                    <div
                      key={`${role.role_guid}-${role.scope}`}
                      className="flex items-center justify-between gap-2 rounded-lg border border-[#F2B6C0] bg-[#FFF4F6] px-2.5 py-1.5 text-[11px]"
                    >
                      <span className="truncate font-medium text-[#7D1D31]">{role.role_name}</span>
                      <span className="shrink-0 rounded-full bg-[#FFE0E6] px-1.5 py-0.5 text-[10px] font-semibold text-[#9D243B]">
                        Privileged
                      </span>
                    </div>
                  ))}
                  {standardRoles.map((role) => (
                    <div
                      key={`${role.role_guid}-${role.scope}`}
                      className="flex items-center justify-between gap-2 rounded-lg border border-[#E7E1D8] bg-[#FAF8F5] px-2.5 py-1.5 text-[11px]"
                    >
                      <span className="truncate font-medium text-[#3A3530]">{role.role_name}</span>
                      <span className="inline-flex shrink-0 items-center gap-1 text-[10px] font-medium text-[#1D6B4F]">
                        <ShieldCheck className="h-3 w-3" />
                        Scoped
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Footer primary CTA */}
      <div className="border-t border-[var(--border-hairline,#E7E1D8)] bg-[#FAF8F5]/90 p-3.5">
        {workload ? (
          <button
            type="button"
            onClick={() => onOpenXray?.(workload.id)}
            data-cursor-label="Inspect X-Ray"
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#1A1816] px-4 py-2.5 text-xs font-semibold text-white shadow-xs transition-colors hover:bg-[#312D29] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#E06D3B]"
          >
            <span>Open full behavior X-Ray</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        ) : (
          <div className="rounded-xl border border-[#E7E1D8] bg-white px-3 py-2 text-center text-[11px] text-[#6E675F]">
            Click any workload, agent, or tool node to open its full behavior X-Ray.
          </div>
        )}
      </div>
    </aside>
  )
}
