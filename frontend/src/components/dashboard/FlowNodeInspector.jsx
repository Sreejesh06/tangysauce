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
import {
  describeWorkloadPlainly,
  formatKindLabel,
  formatResourceKind,
} from '../../utils/postureAdapter'

const RISK_STYLES = {
  SAFE: {
    label: 'Safe',
    washClass: 'wash-mint',
    badgeBg: 'bg-[#1F352E] text-[#4DAB9A] border-[#4DAB9A]/25',
    dot: 'bg-[#4DAB9A]',
    accentText: 'text-[#4DAB9A]',
  },
  GUARDED: {
    label: 'Guarded',
    washClass: 'wash-sky',
    badgeBg: 'bg-[#1E3244] text-[#529CCA] border-[#529CCA]/25',
    dot: 'bg-[#529CCA]',
    accentText: 'text-[#529CCA]',
  },
  HIGH: {
    label: 'High',
    washClass: '',
    badgeBg: 'bg-[#3F2A1D] text-[#FFA344] border-[#FFA344]/25',
    dot: 'bg-[#FFA344]',
    accentText: 'text-[#FFA344]',
  },
  CRITICAL: {
    label: 'Critical',
    washClass: 'wash-rose',
    badgeBg: 'bg-[#3D2222] text-[#FF7369] border-[#FF7369]/25',
    dot: 'bg-[#FF7369]',
    accentText: 'text-[#FF7369]',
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

function isAzureHost(host) {
  return String(host || '').endsWith('.azure.com') || String(host || '').endsWith('.azure.net')
}

function riskTierFromScore(score) {
  if (score >= 80) return 'CRITICAL'
  if (score >= 50) return 'HIGH'
  if (score >= 26) return 'GUARDED'
  return 'SAFE'
}

function pickLatestByTimestamp(spans) {
  if (!spans || spans.length === 0) return null
  return spans.reduce((best, cur) => {
    if (!best) return cur
    return String(cur.timestamp || '') > String(best.timestamp || '') ? cur : best
  }, null)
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
  drilldownWorkloadId,
  nodes = [],
  edges = [],
  workloads = [],
  onSelectNode,
  onOpenXray,
  onOpenBenchmarks,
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

  const nodeProfile = useMemo(() => {
    if (!node) return null

    if (node.category === 'agent') {
      const candidateWorkloads = workload ? [workload] : workloads
      const matchingTraces = []
      const agentSpans = []
      candidateWorkloads.forEach((w) => {
        ;(w.traces || []).forEach((tr) => {
          const matched = (tr.spans || []).filter((sp) => sp.agent_name === node.label)
          if (matched.length > 0) {
            matchingTraces.push(tr)
            agentSpans.push(...matched)
          }
        })
      })

      const agentTokens = agentSpans.reduce(
        (sum, sp) => sum + (sp.tokens_in || 0) + (sp.tokens_out || 0),
        0
      )
      const models = Array.from(new Set(agentSpans.map((sp) => sp.model).filter(Boolean)))
      const providers = Array.from(new Set(agentSpans.map((sp) => sp.provider).filter(Boolean)))
      const tools = Array.from(new Set(agentSpans.map((sp) => sp.tool_name).filter(Boolean)))
      const toolSpans = agentSpans.filter((sp) => sp.operation === 'execute_tool' && sp.tool_name)
      const latestToolSpan = pickLatestByTimestamp(toolSpans)
      const chatHosts = Array.from(
        new Set(
          agentSpans
            .filter((sp) => sp.operation === 'chat' && sp.target_host)
            .map((sp) => sp.target_host)
        )
      )
      const extHosts = chatHosts.filter((h) => !isAzureHost(h))
      const hasHandoffs = agentSpans.some((sp) => sp.handoff_from || sp.handoff_to)
      const maxToolsInOneTrace = matchingTraces.reduce(
        (maxCount, tr) =>
          Math.max(
            maxCount,
            (tr.spans || []).filter(
              (sp) => sp.agent_name === node.label && sp.operation === 'execute_tool'
            ).length
          ),
        0
      )
      const isLooping =
        maxToolsInOneTrace >= 3 ||
        (matchingTraces.length > 0 && toolSpans.length / matchingTraces.length >= 3)
      const hasDangerousTool = tools.some((t) => /shell|exec|sql|refund|delete/i.test(t))
      const hasPiiSignals = agentSpans.some((sp) =>
        /contains_pii|email|ssn|api_token_hash|card_last4/i.test(
          `${sp.tool_args || ''} ${sp.tool_result || ''}`
        )
      )

      let risk = 18
      if (hasDangerousTool) risk += 42
      else if (tools.length > 0) risk += 24
      if (tools.length >= 3) risk += 12
      if (isLooping) risk += 28
      if (extHosts.length > 0) risk += 30
      if (hasPiiSignals) risk += 4
      if (tools.length === 0 && extHosts.length === 0) {
        const isCoordinator =
          Boolean(workload?.is_multi_agent) &&
          providers.some((p) => p.includes('multi_agent')) &&
          !hasHandoffs
        if (isCoordinator) risk += 40
        else if (chatHosts.length > 0) risk += 14
      }
      if (agentSpans.some((sp) => /"exit_code":\s*1/i.test(sp.tool_result || ''))) {
        risk += 8
      }
      const agentRisk = Math.min(98, risk)

      const summaryParts = []
      if (models.length > 0) summaryParts.push(`Runs on ${models.join(', ')}`)
      if (tools.length > 0) {
        summaryParts.push(
          `invoking ${tools.length} tool${tools.length > 1 ? 's' : ''} (${tools.join(', ')})`
        )
      } else {
        summaryParts.push('with 0 tool executions')
      }
      if (extHosts.length > 0) {
        summaryParts.push(`and routes model traffic externally to ${extHosts.join(', ')}`)
      } else if (chatHosts.length > 0) {
        summaryParts.push(`via ${chatHosts.join(', ')}`)
      }
      const headline =
        isLooping
          ? 'Runaway tool-retry loop detected in sub-agent spans'
          : extHosts.length > 0
          ? 'Sub-agent sending model prompts to external AI host'
          : hasDangerousTool
          ? 'Sub-agent executing privileged or sensitive tools'
          : tools.length === 0 && chatHosts.length > 0
          ? 'Planning sub-agent without direct tool execution'
          : 'Multi-agent orchestration coordinator'

      return {
        kind: 'agent',
        telemetryCaption:
          agentSpans.length > 0
            ? `${agentSpans.length} OTel span${agentSpans.length === 1 ? '' : 's'}`
            : 'OTel sub-agent',
        kpis: [
          { label: 'Trace runs', value: matchingTraces.length.toLocaleString() },
          { label: 'Agent tokens', value: agentTokens.toLocaleString() },
          {
            label: 'Agent risk',
            value: agentRisk,
            suffix: '/100',
            toneRisk: riskTierFromScore(agentRisk),
          },
        ],
        headline,
        narrative: `${summaryParts.join(' ')}.`,
        proof: `Captured across ${matchingTraces.length} trace run${matchingTraces.length === 1 ? '' : 's'}${providers.length > 0 ? ` (${providers.join(', ')})` : ''}.`,
        agentTools: tools,
        latestToolSpan,
        chatHosts,
      }
    }

    if (node.category === 'tool') {
      const matchingSpans = []
      const traceIds = new Set()
      const callerAgents = new Set()
      const callerWorkloads = new Set()
      const providers = new Set()

      workloads.forEach((w) => {
        ;(w.traces || []).forEach((tr) => {
          let traceMatched = false
          ;(tr.spans || []).forEach((sp) => {
            if (sp.operation === 'execute_tool' && sp.tool_name === node.label) {
              traceMatched = true
              matchingSpans.push(sp)
              if (sp.agent_name) callerAgents.add(sp.agent_name)
              if (sp.provider) providers.add(sp.provider)
            }
          })
          if (traceMatched) {
            traceIds.add(tr.operation_id)
            callerWorkloads.add(w.name)
          }
        })
      })

      const execCount = matchingSpans.length
      const runs = traceIds.size
      const callsPerRun = runs > 0 ? execCount / runs : 0
      const latestToolSpan = pickLatestByTimestamp(matchingSpans)
      const isDangerous = /shell|exec|sql|refund|delete/i.test(node.label)
      const hasPii = matchingSpans.some((sp) =>
        /contains_pii|email|ssn|api_token_hash|card_last4/i.test(
          `${sp.tool_args || ''} ${sp.tool_result || ''}`
        )
      )
      const toolRisk = Math.min(
        98,
        36 + (isDangerous ? 40 : 18) + (hasPii ? 12 : 0) + (callsPerRun >= 3 ? 10 : 0)
      )

      return {
        kind: 'tool',
        telemetryCaption:
          providers.size > 0 ? Array.from(providers).join(', ') : 'execute_tool spans',
        kpis: [
          { label: 'Executions', value: execCount.toLocaleString() },
          { label: 'Calls / run', value: `${callsPerRun.toFixed(1)}×` },
          {
            label: 'Tool risk',
            value: toolRisk,
            suffix: '/100',
            toneRisk: riskTierFromScore(toolRisk),
          },
        ],
        headline:
          callsPerRun >= 3
            ? 'Repeated retry execution detected on agent tool'
            : isDangerous
            ? 'High-impact execution tool invoked by autonomous agent'
            : 'Agent tool invoked across live OpenTelemetry traces',
        narrative: `Invoked ${execCount} time${execCount === 1 ? '' : 's'} across ${runs} trace run${runs === 1 ? '' : 's'}${hasPii ? ' with PII fields present in tool payloads' : ''}.`,
        proof:
          callerAgents.size > 0
            ? `Called by ${Array.from(callerAgents).join(', ')} inside ${Array.from(callerWorkloads).join(', ')}.`
            : `Observed in ${Array.from(callerWorkloads).join(', ') || 'discovered workloads'}.`,
        callerAgents: Array.from(callerAgents),
        callerWorkloads: Array.from(callerWorkloads),
        providers: Array.from(providers),
        latestToolSpan,
      }
    }

    if (node.category === 'external_ai') {
      const matchingFlows = []
      const matchingSpans = []
      const callingWorkloads = new Set()
      const callingAgents = new Set()
      const modelsSent = new Set()
      const dstIps = new Set()

      workloads.forEach((w) => {
        let workloadMatched = false
        ;(w.network_flows || []).forEach((fl) => {
          if (fl.tls_sni === node.label) {
            workloadMatched = true
            matchingFlows.push(fl)
            if (fl.dst_ip) dstIps.add(fl.dst_ip)
          }
        })
        ;(w.traces || []).forEach((tr) => {
          ;(tr.spans || []).forEach((sp) => {
            if (sp.target_host === node.label) {
              workloadMatched = true
              matchingSpans.push(sp)
              if (sp.agent_name) callingAgents.add(sp.agent_name)
              if (sp.model) modelsSent.add(sp.model)
            }
          })
        })
        if ((w.network_egress_hosts || []).includes(node.label)) {
          workloadMatched = true
        }
        if (workloadMatched) {
          callingWorkloads.add(w.name)
          if (modelsSent.size === 0) {
            ;(w.models || []).forEach((m) => {
              if (!/^gpt-4\.1/i.test(m)) modelsSent.add(m)
            })
          }
        }
      })

      const flowCount = matchingFlows.reduce((sum, fl) => sum + (fl.flow_count || 1), 0)
      const totalBytes = matchingFlows.reduce(
        (sum, fl) => sum + (fl.bytes_tx || 0) + (fl.bytes_rx || 0),
        0
      )
      const trafficKb = `${(totalBytes / 1024).toFixed(1)} KB`
      const egressRisk = 92
      const unloggedCount = matchingFlows.filter((fl) => fl.is_uninstrumented_shadow).length

      return {
        kind: 'external_ai',
        telemetryCaption: 'VNet :443 TLS SNI',
        kpis: [
          { label: 'Port-443 flows', value: flowCount.toLocaleString() },
          { label: 'Traffic', value: trafficKb },
          { label: 'Egress risk', value: egressRisk, suffix: '/100', toneRisk: 'CRITICAL' },
        ],
        headline: 'Unapproved external AI egress endpoint outside Azure OpenAI',
        narrative: `Received ${flowCount} outbound TLS/443 flow${flowCount === 1 ? '' : 's'} (${trafficKb}) from ${callingWorkloads.size} Azure workload${callingWorkloads.size === 1 ? '' : 's'}.`,
        proof:
          unloggedCount > 0
            ? `${unloggedCount} flow${unloggedCount === 1 ? '' : 's'} came from workloads with Application Insights disabled.`
            : 'Correlated across VNet Flow Logs and Application Insights chat spans.',
        callingWorkloads: Array.from(callingWorkloads),
        callingAgents: Array.from(callingAgents),
        modelsSent: Array.from(modelsSent),
        dstIps: Array.from(dstIps),
      }
    }

    if (node.category === 'storage') {
      const assignedWorkloads = []
      const matchedRoles = []

      workloads.forEach((w) => {
        ;(w.managed_identity_roles || []).forEach((r) => {
          if (r.role_name === node.label) {
            matchedRoles.push(r)
            if (!assignedWorkloads.some((aw) => aw.id === w.id)) {
              assignedWorkloads.push(w)
            }
          }
        })
      })

      const primaryRole = matchedRoles[0] || null
      const isWrite = /contributor|owner|admin|writer/i.test(node.label)
      const scopeTier = isWrite ? 'Write' : 'Read'
      const blastScore = primaryRole?.is_privileged || isWrite ? 88 : 42

      return {
        kind: 'storage',
        telemetryCaption: 'ARM RBAC assignment',
        kpis: [
          { label: 'Assigned apps', value: assignedWorkloads.length.toLocaleString() },
          { label: 'Scope tier', value: scopeTier },
          {
            label: 'Blast score',
            value: blastScore,
            suffix: '/100',
            toneRisk: riskTierFromScore(blastScore),
          },
        ],
        headline: isWrite
          ? 'Over-privileged Managed Identity role widens agent blast radius'
          : 'Managed Identity role assignment attached to AI workload',
        narrative: `Grants ${scopeTier.toLowerCase()} permissions on the bound Azure resource scope, expanding impact if a prompt-injected agent or compromised container executes unintended actions (OWASP ASI03).`,
        proof: `Verified via Azure Resource Graph role assignments using read-only Reader credentials.`,
        primaryRole,
        assignedWorkloads,
      }
    }

    if (node.category === 'subscription') {
      const totalCalls = workloads.reduce((sum, w) => sum + (w.call_count_24h || 0), 0)
      const totalTokens = workloads.reduce(
        (sum, w) => sum + (w.tokens_in_24h || 0) + (w.tokens_out_24h || 0),
        0
      )
      const shadowCount = workloads.filter((w) => w.is_shadow_ai).length
      const orgScore =
        workloads.length > 0
          ? Math.round(workloads.reduce((sum, w) => sum + (w.risk_score || 0), 0) / workloads.length)
          : 0

      return {
        kind: 'subscription',
        telemetryCaption: 'Reader SP verified',
        kpis: [
          { label: 'Calls', value: totalCalls.toLocaleString() },
          { label: 'Tokens', value: totalTokens.toLocaleString() },
          {
            label: 'Org score',
            value: orgScore,
            suffix: '/100',
            toneRisk: riskTierFromScore(orgScore),
          },
        ],
        headline: 'Subscription discovery root',
        narrative: `Crawled ${workloads.length} AI workloads across this resource group using a verified read-only service principal. ${shadowCount} workload${shadowCount === 1 ? '' : 's'} show unapproved or unlogged AI traffic.`,
        proof: 'ARM Resource Graph + Application Insights OTel + VNet Flow Logs.',
      }
    }

    // Default: 'compute' | 'native_ai'
    const plain = workload ? describeWorkloadPlainly(workload) : null
    const calls24h = workload?.call_count_24h || 0
    const totalTokens24h = (workload?.tokens_in_24h || 0) + (workload?.tokens_out_24h || 0)
    const riskScore = workload?.risk_score ?? 0

    return {
      kind: 'workload',
      telemetryCaption: workload
        ? workload.app_insights_enabled
          ? 'OTel instrumented'
          : 'Network-inferred'
        : 'Azure resource',
      kpis: [
        { label: 'Calls', value: calls24h.toLocaleString() },
        { label: 'Tokens', value: totalTokens24h.toLocaleString() },
        {
          label: 'Risk score',
          value: riskScore,
          suffix: '/100',
          toneRisk: riskTierFromScore(riskScore),
        },
      ],
      headline: plain?.headline || node.label,
      narrative: plain?.whyFlagged || 'Discovered Azure AI resource.',
      proof: plain?.howCaught || '',
      observedTools: workload?.tools_observed || [],
      egressHosts: workload?.network_egress_hosts || [],
      privilegedRoles: (workload?.managed_identity_roles || []).filter((r) => r.is_privileged),
      standardRoles: (workload?.managed_identity_roles || []).filter((r) => !r.is_privileged),
    }
  }, [node, workload, workloads])

  if (!node || !nodeProfile) {
    return (
      <aside className="studio-card flex h-full flex-col justify-center rounded-2xl p-6 text-center text-[#E6E6E5]">
        <div className="studio-well mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-xl text-[#9B9A97]">
          <Activity className="h-5 w-5" />
        </div>
        <h3 className="text-sm font-semibold text-[#F0F0EF]">No node selected</h3>
        <p className="mt-1 text-xs leading-relaxed text-[#9B9A97]">
          Click any workload, agent, tool, or egress node on the canvas to inspect its causal proof and jump to its behavior X-Ray.
        </p>
      </aside>
    )
  }

  const riskStyle = RISK_STYLES[node.risk_level] || RISK_STYLES.SAFE
  const catMeta = CATEGORY_META[node.category] || CATEGORY_META.compute
  const CategoryIcon = catMeta.Icon

  const plainRole =
    (node.category === 'compute' || node.category === 'native_ai') && workload
      ? formatKindLabel(workload)
      : catMeta.role
  const resourceKindLabel =
    (node.category === 'compute' || node.category === 'native_ai') && workload?.resource_type
      ? formatResourceKind(workload.resource_type)
      : ''

  const targetWorkloadId = drilldownWorkloadId || workload?.id || null

  return (
    <aside
      aria-label="Node causal proof inspector"
      className="studio-card flex h-full min-h-0 flex-col overflow-hidden rounded-2xl text-[#E6E6E5]"
    >
      {/* Dark semantic header band */}
      <div
        className={`${riskStyle.washClass} border-b border-white/[0.08] px-4 py-3.5`}
        style={
          node.risk_level === 'HIGH'
            ? {
                background: 'linear-gradient(135deg, #33231A 0%, #231E1B 100%)',
                borderBottomColor: 'rgba(255, 163, 68, 0.22)',
              }
            : undefined
        }
      >
        <div className="flex items-start justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-white/[0.10] bg-[#252525]/90 text-[#E6E6E5] shadow-2xs">
              <CategoryIcon className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="truncate text-[11px] font-medium text-[#9B9A97]">
                {plainRole}
                {resourceKindLabel ? ` · ${resourceKindLabel}` : ''}
              </p>
              <h3 className="truncate text-sm font-semibold text-[#F0F0EF]" title={node.label}>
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
          <p className="mt-2 truncate font-sans text-xs text-[#9B9A97]">
            {formatSubtitle(node.subtitle)}
          </p>
        )}
      </div>

      {/* Scrollable body */}
      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4">
        {/* Node-specific 3-KPI strip */}
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <span className="text-[11px] font-semibold tracking-wide text-[#9B9A97]">
              Node telemetry
            </span>
            <span className="text-[11px] text-[#6E6D6A]">{nodeProfile.telemetryCaption}</span>
          </div>
          <div className="grid grid-cols-3 gap-2">
            {nodeProfile.kpis.map((kpi) => {
              const kpiTone = kpi.toneRisk ? RISK_STYLES[kpi.toneRisk] : null
              return (
                <div
                  key={kpi.label}
                  className="studio-well rounded-xl px-2.5 py-2"
                >
                  <div className="truncate text-[11px] text-[#9B9A97]">{kpi.label}</div>
                  <div
                    className={`mt-0.5 font-display text-lg font-semibold tracking-[-0.025em] tabular-nums ${
                      kpiTone ? kpiTone.accentText : 'text-[#F0F0EF]'
                    }`}
                  >
                    {kpi.value}
                    {kpi.suffix && (
                      <span className="font-sans text-[11px] font-normal text-[#6E6D6A]">
                        {kpi.suffix}
                      </span>
                    )}
                  </div>
                </div>
              )
            })}
          </div>
        </div>

        {/* Node-specific plain-English narrative & discovery proof */}
        <div className="studio-well space-y-2 rounded-xl p-3">
          <div className="text-xs font-semibold text-[#F0F0EF]">{nodeProfile.headline}</div>
          <p className="text-xs leading-relaxed text-[#9B9A97]">{nodeProfile.narrative}</p>
          {nodeProfile.proof && (
            <p className="border-t border-white/[0.08] pt-2 text-[11px] leading-relaxed text-[#9B9A97]">
              <span className="font-semibold text-[#E6E6E5]">Discovery proof: </span>
              {nodeProfile.proof}
            </p>
          )}
        </div>

        {/* Upstream callers */}
        <div>
          <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-[#9B9A97]">
            <ArrowUpLeft className="h-3.5 w-3.5 text-[#6E6D6A]" />
            <span>Upstream callers</span>
            <span className="ml-auto font-normal text-[#6E6D6A] tabular-nums">
              {upstreamCallers.length}
            </span>
          </div>
          {upstreamCallers.length === 0 ? (
            <p className="rounded-xl border border-dashed border-white/[0.08] px-3 py-2 text-[11px] text-[#6E6D6A]">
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
                    className="studio-well flex w-full items-center justify-between gap-2 rounded-xl px-2.5 py-1.5 text-left transition-colors hover:border-white/[0.14] hover:bg-[#2A2A29]"
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span className={`h-2 w-2 shrink-0 rounded-full ${peerRisk.dot}`} />
                      <span className="truncate text-xs font-medium text-[#E6E6E5]">
                        {edge.peer?.label || edge.source}
                      </span>
                    </span>
                    <span
                      className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        edge.risky
                          ? 'border border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                          : 'bg-[#2F2F2F] text-[#9B9A97]'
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
          <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-[#9B9A97]">
            <ArrowDownRight className="h-3.5 w-3.5 text-[#6E6D6A]" />
            <span>Downstream connections</span>
            <span className="ml-auto font-normal text-[#6E6D6A] tabular-nums">
              {downstreamTargets.length}
            </span>
          </div>
          {downstreamTargets.length === 0 ? (
            <p className="rounded-xl border border-dashed border-white/[0.08] px-3 py-2 text-[11px] text-[#6E6D6A]">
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
                    className="studio-well flex w-full items-center justify-between gap-2 rounded-xl px-2.5 py-1.5 text-left transition-colors hover:border-white/[0.14] hover:bg-[#2A2A29]"
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span className={`h-2 w-2 shrink-0 rounded-full ${peerRisk.dot}`} />
                      <span className="truncate text-xs font-medium text-[#E6E6E5]">
                        {edge.peer?.label || edge.target}
                      </span>
                    </span>
                    <span
                      className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        edge.risky
                          ? 'border border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                          : 'bg-[#2F2F2F] text-[#9B9A97]'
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

        {/* Category-specific live telemetry evidence */}
        {nodeProfile.kind === 'agent' && (
          <div className="space-y-3 border-t border-white/[0.08] pt-3">
            <div>
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                Tools invoked by this agent
              </div>
              {nodeProfile.agentTools.length === 0 ? (
                <p className="studio-well rounded-xl px-3 py-2 text-[11px] text-[#9B9A97]">
                  0 tools invoked by this sub-agent
                </p>
              ) : (
                <div className="space-y-2">
                  <div className="flex flex-wrap gap-1.5">
                    {nodeProfile.agentTools.map((tool) => (
                      <span
                        key={tool}
                        className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#161616] px-2 py-0.5 font-mono text-[11px] text-[#E6E6E5]"
                      >
                        <Wrench className="h-3 w-3 text-[#9B9A97]" />
                        {tool}
                      </span>
                    ))}
                  </div>
                  {nodeProfile.latestToolSpan && (
                    <div className="rounded-xl border border-white/[0.08] bg-[#161616] p-2.5 font-mono text-[11px] leading-relaxed text-[#9B9A97]">
                      <div className="mb-1 text-[10px] font-semibold text-[#6E6D6A]">
                        Latest captured call
                      </div>
                      <div className="break-all text-[#E6E6E5]">
                        {nodeProfile.latestToolSpan.tool_name}(
                        {nodeProfile.latestToolSpan.tool_args || '{}'})
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <div>
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                Model endpoints contacted
              </div>
              {nodeProfile.chatHosts.length === 0 ? (
                <p className="studio-well rounded-xl px-3 py-2 text-[11px] text-[#9B9A97]">
                  No direct chat model calls recorded for this sub-agent.
                </p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {nodeProfile.chatHosts.map((host) => {
                    const ext = !isAzureHost(host)
                    return (
                      <span
                        key={host}
                        className={`inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 font-mono text-[11px] ${
                          ext
                            ? 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                            : 'border-white/[0.08] bg-[#161616] text-[#9B9A97]'
                        }`}
                      >
                        <Globe className="h-3 w-3" />
                        {host}
                      </span>
                    )
                  })}
                </div>
              )}
            </div>
          </div>
        )}

        {nodeProfile.kind === 'tool' && (
          <div className="space-y-3 border-t border-white/[0.08] pt-3">
            {nodeProfile.callerAgents.length > 0 && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                  Calling sub-agents
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {nodeProfile.callerAgents.map((ag) => (
                    <span
                      key={ag}
                      className="studio-well inline-flex items-center gap-1 rounded-lg px-2 py-0.5 text-[11px] font-medium text-[#E6E6E5]"
                    >
                      <Bot className="h-3 w-3 text-[#9B9A97]" />
                      {ag}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {nodeProfile.latestToolSpan && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                  Latest captured execute_tool payload
                </div>
                <div className="space-y-1.5 rounded-xl border border-white/[0.08] bg-[#161616] p-2.5 font-mono text-[11px] leading-relaxed text-[#9B9A97]">
                  <div className="break-all">
                    <span className="text-[#FFA344]">Args: </span>
                    <span className="text-[#E6E6E5]">
                      {nodeProfile.latestToolSpan.tool_args || '{}'}
                    </span>
                  </div>
                  {nodeProfile.latestToolSpan.tool_result && (
                    <div className="border-t border-white/[0.06] pt-1.5 break-all">
                      <span className="text-[#4DAB9A]">Result: </span>
                      <span className="text-[#E6E6E5]">
                        {nodeProfile.latestToolSpan.tool_result}
                      </span>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {nodeProfile.kind === 'external_ai' && (
          <div className="space-y-3 border-t border-white/[0.08] pt-3">
            {nodeProfile.callingWorkloads.length > 0 && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                  Calling Azure workloads &amp; sub-agents
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {nodeProfile.callingWorkloads.map((wName) => (
                    <span
                      key={wName}
                      className="studio-well rounded-lg px-2 py-0.5 text-[11px] font-medium text-[#E6E6E5]"
                    >
                      {wName}
                    </span>
                  ))}
                  {nodeProfile.callingAgents.map((ag) => (
                    <span
                      key={ag}
                      className="inline-flex items-center gap-1 rounded-lg border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 text-[11px] font-medium text-[#FF7369]"
                    >
                      <Bot className="h-3 w-3" />
                      {ag}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {nodeProfile.modelsSent.length > 0 && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                  External models invoked
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {nodeProfile.modelsSent.map((model) => (
                    <span
                      key={model}
                      className="rounded-lg border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 font-mono text-[11px] text-[#FF7369]"
                    >
                      {model}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {nodeProfile.dstIps.length > 0 && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                  Observed destination IP:443 endpoints
                </div>
                <div className="flex flex-wrap gap-1.5 rounded-xl border border-white/[0.08] bg-[#161616] p-2.5 font-mono text-[11px] text-[#E6E6E5]">
                  {nodeProfile.dstIps.map((ip) => (
                    <span key={ip}>{ip}:443</span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {nodeProfile.kind === 'storage' && (
          <div className="space-y-3 border-t border-white/[0.08] pt-3">
            {nodeProfile.primaryRole && (
              <div className="space-y-2 rounded-xl border border-white/[0.08] bg-[#161616] p-2.5 font-mono text-[11px] text-[#9B9A97]">
                <div>
                  <span className="text-[#6E6D6A]">Role GUID: </span>
                  <span className="text-[#E6E6E5]">{nodeProfile.primaryRole.role_guid}</span>
                </div>
                <div className="border-t border-white/[0.06] pt-1.5 break-all">
                  <span className="text-[#6E6D6A]">ARM scope: </span>
                  <span className="text-[#E6E6E5]">{nodeProfile.primaryRole.scope}</span>
                </div>
              </div>
            )}

            {nodeProfile.assignedWorkloads.length > 0 && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                  Assigned AI workloads
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {nodeProfile.assignedWorkloads.map((w) => (
                    <span
                      key={w.id}
                      className="rounded-lg border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 text-[11px] font-medium text-[#FF7369]"
                    >
                      {w.name}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div className="rounded-xl border border-[#FF7369]/22 bg-[#2A1D1E] p-2.5 text-[11px] leading-relaxed text-[#E6E6E5]">
              <span className="font-mono font-semibold text-[#FF7369]">OWASP ASI03: </span>
              Broad write permissions on a workload Managed Identity let compromised prompts or tools modify downstream Azure data planes.
            </div>
          </div>
        )}

        {nodeProfile.kind === 'workload' &&
          (nodeProfile.observedTools.length > 0 ||
            nodeProfile.egressHosts.length > 0 ||
            nodeProfile.privilegedRoles.length > 0 ||
            nodeProfile.standardRoles.length > 0) && (
            <div className="space-y-3 border-t border-white/[0.08] pt-3">
              {nodeProfile.observedTools.length > 0 && (
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                    Observed agent tools
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {nodeProfile.observedTools.map((tool) => (
                      <span
                        key={tool}
                        className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#161616] px-2 py-0.5 font-mono text-[11px] text-[#E6E6E5]"
                      >
                        <Wrench className="h-3 w-3 text-[#9B9A97]" />
                        {tool}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {nodeProfile.egressHosts.length > 0 && (
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                    External &amp; model hosts
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {nodeProfile.egressHosts.map((host) => {
                      const ext = !isAzureHost(host)
                      return (
                        <span
                          key={host}
                          className={`inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 font-mono text-[11px] ${
                            ext
                              ? 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                              : 'border-white/[0.08] bg-[#161616] text-[#9B9A97]'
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

              {(nodeProfile.privilegedRoles.length > 0 || nodeProfile.standardRoles.length > 0) && (
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                    Managed identity RBAC
                  </div>
                  <div className="space-y-1">
                    {nodeProfile.privilegedRoles.map((role) => (
                      <div
                        key={`${role.role_guid}-${role.scope}`}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[#FF7369]/22 bg-[#2A1D1E] px-2.5 py-1.5 text-[11px]"
                      >
                        <span className="truncate font-medium text-[#E6E6E5]">{role.role_name}</span>
                        <span className="shrink-0 rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-1.5 py-0.5 text-[10px] font-semibold text-[#FF7369]">
                          Privileged
                        </span>
                      </div>
                    ))}
                    {nodeProfile.standardRoles.map((role) => (
                      <div
                        key={`${role.role_guid}-${role.scope}`}
                        className="studio-well flex items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-[11px]"
                      >
                        <span className="truncate font-medium text-[#E6E6E5]">{role.role_name}</span>
                        <span className="inline-flex shrink-0 items-center gap-1 text-[10px] font-medium text-[#4DAB9A]">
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

      {/* Footer primary & secondary CTAs */}
      <div className="shrink-0 border-t border-white/[0.08] bg-[#1D1D1D]/90 p-3.5">
        {targetWorkloadId ? (
          <div className="space-y-2">
            <button
              type="button"
              onClick={() => onOpenXray?.(targetWorkloadId)}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#E6E6E5] px-4 py-2.5 text-xs font-semibold text-[#191919] shadow-xs transition-colors hover:bg-[#F2F2F0] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#FFA344]"
            >
              <span>Open Agent &amp; Log X-Ray</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => onOpenBenchmarks?.(targetWorkloadId)}
              className="flex w-full items-center justify-center gap-1.5 rounded-xl border border-white/[0.10] bg-[#2F2F2F] px-3.5 py-2 text-xs font-medium text-[#E6E6E5] transition-colors hover:bg-[#3A3A39] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#FFA344]"
            >
              <span>Compare in MITRE &amp; OWASP Matrix</span>
            </button>
          </div>
        ) : (
          <div className="studio-well rounded-xl px-3 py-2 text-center text-[11px] text-[#9B9A97]">
            Click any workload, agent, tool, or egress node to open its Agent &amp; Log X-Ray.
          </div>
        )}
      </div>
    </aside>
  )
}
