import React, { useMemo } from 'react'
import {
  ArrowDown,
  ArrowRight,
  Bot,
  Cpu,
  EyeOff,
  Lock,
  Network,
  Repeat,
  ShieldAlert,
  Wrench,
} from 'lucide-react'
import {
  cloudLabels,
  formatCloudIdentityLabel,
  formatResourceKind,
  getWorkloadCloud,
  isManagedCloudHost,
} from '../../utils/postureAdapter'

function isExternalAiDomain(host) {
  const h = String(host || '').trim().toLowerCase()
  if (!h || !h.includes('.')) return false
  return !isManagedCloudHost(h)
}

function formatManagedHostLabel(host, workload) {
  const h = String(host || '').trim().toLowerCase()
  if (h.endsWith('.amazonaws.com')) {
    if (h.includes('bedrock')) return 'Amazon Bedrock (managed)'
    if (h.includes('sagemaker')) return 'Amazon SageMaker (managed)'
    return 'AWS Managed AI (internal)'
  }
  if (h.endsWith('.googleapis.com') || h.endsWith('.run.app') || h.endsWith('.cloudfunctions.net')) {
    if (h.includes('aiplatform') || h.includes('vertex')) return 'Vertex AI (managed)'
    return 'GCP Managed AI (internal)'
  }
  if (h.endsWith('.azure.com') || h.endsWith('.azureml.ms') || h.endsWith('.windows.net')) {
    return 'Azure OpenAI / AI (internal)'
  }
  return `${cloudLabels(workload).managedAI} (internal)`
}

function isValidHostTarget(target) {
  const t = String(target || '').trim()
  if (!t || !t.includes('.')) return false
  if (t.startsWith('invoke_agent') || t.startsWith('execute_tool')) return false
  return true
}

function formatToolArgsPreview(rawArgs) {
  const raw = String(rawArgs || '').trim()
  if (!raw) return ''
  try {
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === 'object') {
      if (parsed.query) return String(parsed.query)
      if (parsed.command) return String(parsed.command)
      if (parsed.recipient) {
        const extra = parsed.subject || parsed.body || ''
        return extra ? `${parsed.recipient} · ${extra}` : String(parsed.recipient)
      }
      if (parsed.order_id) {
        return parsed.amount_usd != null
          ? `${parsed.order_id} · $${parsed.amount_usd}`
          : String(parsed.order_id)
      }
      if (parsed.email) return String(parsed.email)
    }
  } catch {
    // Fallback to raw string snippet
  }
  return raw
}

function getIdentitySummary(workload) {
  const cloud = getWorkloadCloud(workload)
  const identityLabel = formatCloudIdentityLabel(workload)
  const shortIdentity =
    cloud === 'aws' ? 'IAM Role' : cloud === 'gcp' ? 'Service Account' : 'MI'
  const roles = Array.isArray(workload?.managed_identity_roles)
    ? workload.managed_identity_roles
    : []
  const privileged = roles.filter((r) => r?.is_privileged).map((r) => r.role_name)
  if (privileged.length > 0) {
    return {
      label: `Over-privileged ${shortIdentity}: ${privileged.slice(0, 2).join(', ')}`,
      title: `${identityLabel} — Over-privileged roles: ${privileged.join(', ')}`,
      tone: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
      isPriv: true,
    }
  }
  if (roles.length > 0) {
    return {
      label: `Scoped ${shortIdentity}: ${roles[0].role_name}`,
      title: `${identityLabel} — ${roles.map((r) => r.role_name).join(', ')}`,
      tone: 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]',
      isPriv: false,
    }
  }
  if (workload?.local_auth_enabled) {
    return {
      label:
        cloud === 'aws'
          ? 'Unscoped IAM / credential access'
          : cloud === 'gcp'
            ? 'Unrestricted API key enabled'
            : 'Local API key enabled',
      title: identityLabel,
      tone: 'border-[#F2C94C]/25 bg-[#3B2E1D] text-[#F2C94C]',
      isPriv: false,
    }
  }
  return {
    label: 'Static / external API key',
    title: `${identityLabel} not bound`,
    tone: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
    isPriv: false,
  }
}

export default function AgentExecutionChain({
  workload,
  graphEdges = [],
  activeAgentFilter = null,
  onSelectAgentFilter,
  onOpenTopology,
}) {
  const isAgentWorkload = Boolean(
    workload?.is_agent ||
      (workload?.sub_agents || []).length > 0 ||
      (workload?.tools_observed || []).length > 0
  )

  const hasDirectLlmPath =
    !isAgentWorkload &&
    Boolean(
      (workload?.models || []).length > 0 || (workload?.network_egress_hosts || []).length > 0
    )

  const pipeline = useMemo(() => {
    if (!workload || !isAgentWorkload) return null

    const traces = Array.isArray(workload.traces) ? workload.traces : []
    const subAgents = Array.isArray(workload.sub_agents) ? workload.sub_agents : []
    const edges = Array.isArray(graphEdges) ? graphEdges : []

    // Pick trace with the richest distinct agent sequence
    let primaryTrace = traces[0] || null
    let maxDistinctAgents = -1
    for (const tr of traces) {
      const distinct = new Set(
        (tr.spans || []).map((sp) => sp.agent_name).filter(Boolean)
      ).size
      if (distinct > maxDistinctAgents) {
        maxDistinctAgents = distinct
        primaryTrace = tr
      }
    }

    // Reconstruct chronological stage order
    const orderedAgents = []
    const seen = new Set()
    for (const sp of primaryTrace?.spans || []) {
      if (sp.agent_name && !seen.has(sp.agent_name)) {
        seen.add(sp.agent_name)
        orderedAgents.push(sp.agent_name)
      }
    }
    for (const ag of subAgents) {
      if (ag && !seen.has(ag)) {
        seen.add(ag)
        orderedAgents.push(ag)
      }
    }
    if (orderedAgents.length === 0) {
      orderedAgents.push(workload.name)
    }

    const stages = orderedAgents.map((agentName, idx) => {
      const prevAgent = idx > 0 ? orderedAgents[idx - 1] : null

      // Determine handoff verb into this stage
      let handoffVerb = idx === 0 ? 'invoke_agent' : 'delegate'
      if (idx === 0) {
        const entryEdge = edges.find(
          (e) => e.source === workload.id && e.target === `${workload.id}::${agentName}`
        )
        if (entryEdge?.label) handoffVerb = entryEdge.label
      } else if (prevAgent) {
        const edge = edges.find(
          (e) =>
            e.source === `${workload.id}::${prevAgent}` &&
            e.target === `${workload.id}::${agentName}`
        )
        if (edge?.label) {
          handoffVerb = edge.label
        } else if (
          (primaryTrace?.spans || []).some(
            (sp) => sp.agent_name === prevAgent && sp.handoff_to === agentName
          )
        ) {
          handoffVerb = 'handoff'
        }
      }

      const modelSet = new Set()
      const toolMap = new Map()
      const hostSet = new Set()

      if (traces.length > 0) {
        for (const tr of traces) {
          const perRunToolCount = new Map()
          for (const sp of tr.spans || []) {
            if (sp.agent_name !== agentName) continue
            if (sp.model) modelSet.add(sp.model)
            if (sp.operation === 'execute_tool' && sp.tool_name) {
              perRunToolCount.set(sp.tool_name, (perRunToolCount.get(sp.tool_name) || 0) + 1)
              const existing = toolMap.get(sp.tool_name) || {
                name: sp.tool_name,
                totalCalls: 0,
                maxInSingleRun: 0,
                rawArgs: '',
                argPreview: '',
              }
              existing.totalCalls += 1
              if (sp.tool_args) {
                existing.rawArgs = sp.tool_args
                existing.argPreview = formatToolArgsPreview(sp.tool_args)
              }
              toolMap.set(sp.tool_name, existing)
            }
            if (sp.operation === 'chat' && isValidHostTarget(sp.target_host)) {
              hostSet.add(sp.target_host)
            }
          }
          for (const [tName, count] of perRunToolCount.entries()) {
            const existing = toolMap.get(tName)
            if (existing && count > existing.maxInSingleRun) {
              existing.maxInSingleRun = count
            }
          }
        }
      }

      // Supplement external shadow hosts from topology edges
      for (const edge of edges) {
        if (
          edge.source === `${workload.id}::${agentName}` &&
          String(edge.target || '').startsWith('ext::')
        ) {
          hostSet.add(String(edge.target).slice(5))
        }
      }

      // Graceful fallback when traces are empty
      if (traces.length === 0) {
        for (const m of workload.models || []) modelSet.add(m)
        if (idx === 0) {
          for (const t of workload.tools_observed || []) {
            toolMap.set(t, {
              name: t,
              totalCalls: 1,
              maxInSingleRun: 1,
              rawArgs: '',
              argPreview: '',
            })
          }
          for (const h of workload.network_egress_hosts || []) {
            if (isValidHostTarget(h)) hostSet.add(h)
          }
        }
      }

      const tools = Array.from(toolMap.values()).map((t) => ({
        ...t,
        isLoop: t.maxInSingleRun >= 3,
      }))
      const egress = Array.from(hostSet).map((host) => ({
        host,
        isExternalShadow: isExternalAiDomain(host),
      }))
      const hasRiskyTool = tools.some((t) =>
        /shell|exec|sql|refund|delete|email/i.test(t.name)
      )
      const isRiskyStage =
        egress.some((e) => e.isExternalShadow) ||
        tools.some((t) => t.isLoop) ||
        hasRiskyTool

      return {
        step: String(idx + 1).padStart(2, '0'),
        agentName,
        handoffVerb,
        models: Array.from(modelSet),
        tools,
        egress,
        isRiskyStage,
      }
    })

    const totalUniqueTools = new Set(
      stages.flatMap((s) => s.tools.map((t) => t.name))
    ).size
    const hasShadowEgress = stages.some((s) => s.egress.some((e) => e.isExternalShadow))
    const hasLoop = stages.some((s) => s.tools.some((t) => t.isLoop))

    return { stages, totalUniqueTools, hasShadowEgress, hasLoop }
  }, [workload, graphEdges, isAgentWorkload])

  if (!workload) return null

  // Layout A: Agent Workloads — 3-Column Connected Swimlane
  if (isAgentWorkload && pipeline) {
    const idSummary = getIdentitySummary(workload)

    return (
      <div className="studio-well min-w-0 rounded-xl p-4">
        {/* Header Row */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-[#9B9A97]">
              AGENT HANDOFF & TOOL CHAIN
            </span>
            <span className="rounded-md border border-white/[0.08] bg-[#202020] px-2 py-0.5 text-[10.5px] font-medium text-[#E6E6E5] tabular-nums">
              {pipeline.stages.length} {pipeline.stages.length === 1 ? 'stage' : 'stages'}
            </span>
            <span className="rounded-md border border-white/[0.08] bg-[#202020] px-2 py-0.5 text-[10.5px] font-medium text-[#E6E6E5] tabular-nums">
              {pipeline.totalUniqueTools} {pipeline.totalUniqueTools === 1 ? 'tool' : 'tools'}
            </span>
            {pipeline.hasShadowEgress && (
              <span className="rounded-md border border-[#9A6DD7]/30 bg-[#312442] px-2 py-0.5 text-[10.5px] font-semibold text-[#9A6DD7]">
                Shadow :443 egress
              </span>
            )}
            {pipeline.hasLoop && (
              <span className="rounded-md border border-[#FF7369]/30 bg-[#3D2222] px-2 py-0.5 text-[10.5px] font-semibold text-[#FF7369]">
                Loop detected
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {activeAgentFilter ? (
              <button
                type="button"
                onClick={() => onSelectAgentFilter?.(null)}
                className="rounded-lg border border-[#FFA344]/30 bg-[#3F2A1D] px-2.5 py-1 text-[11px] font-semibold text-[#FFA344] transition hover:brightness-110"
              >
                Filtering spans: {activeAgentFilter} ×
              </button>
            ) : (
              <span className="text-[11px] text-[#6E6D6A]">
                Click stage to filter OTel spans
              </span>
            )}
            {onOpenTopology && (
              <button
                type="button"
                onClick={() => onOpenTopology(workload.id)}
                className="hidden rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 text-[10.5px] font-medium text-[#9B9A97] transition hover:text-[#E6E6E5] sm:inline-flex"
              >
                Topology →
              </button>
            )}
          </div>
        </div>

        {/* Origin Compute Anchor */}
        <div className="mt-3 flex min-w-0 flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#202020] px-3 py-2">
          <div className="flex min-w-0 max-w-full items-center gap-2">
            <span className="shrink-0 rounded-md border border-white/[0.08] bg-[#2A2A29] px-1.5 py-0.5 text-[10px] font-medium text-[#9B9A97]">
              {formatResourceKind(workload.resource_type, workload.service_kind)}
            </span>
            <span className="min-w-0 truncate font-sans text-xs font-semibold tracking-[-0.015em] text-[#F0F0EF]">
              {workload.name}
            </span>
          </div>
          <span
            title={idSummary.title || idSummary.label}
            className={`inline-flex max-w-full min-w-0 items-center gap-1 rounded-md border px-2 py-0.5 text-[10.5px] font-medium ${idSummary.tone}`}
          >
            {idSummary.isPriv ? (
              <ShieldAlert className="h-3 w-3 shrink-0" />
            ) : (
              <Lock className="h-3 w-3 shrink-0" />
            )}
            <span className="min-w-0 truncate">{idSummary.label}</span>
          </span>
        </div>

        {/* Entry Connector */}
        <div className="ml-4 flex items-center gap-2 py-1">
          <div className="flex items-center gap-1 text-[#6E6D6A]">
            <span className="h-3 w-px bg-white/[0.14]" />
            <ArrowDown className="h-3 w-3 text-[#FFA344]" />
          </div>
          <span className="rounded border border-[#FFA344]/25 bg-[#3F2A1D] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#FFA344]">
            {pipeline.stages[0]?.handoffVerb || 'invoke_agent'}
          </span>
        </div>

        {/* Desktop Column Headers */}
        <div className="hidden gap-3 px-3 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#9B9A97] md:grid md:grid-cols-[1.05fr_1.25fr_1.05fr]">
          <span>Agent & Handoff Order</span>
          <span>Tools & Captured Args</span>
          <span>Model & TLS :443 Egress</span>
        </div>

        {/* Connected Swimlane Stages */}
        <div className="space-y-0">
          {pipeline.stages.map((stage, idx) => {
            const isSelected = activeAgentFilter === stage.agentName
            return (
              <React.Fragment key={stage.agentName}>
                <button
                  type="button"
                  onClick={() =>
                    onSelectAgentFilter?.(isSelected ? null : stage.agentName)
                  }
                  className={`grid w-full min-w-0 grid-cols-1 gap-3 rounded-xl border border-l-2 bg-[#202020] p-3 text-left transition hover:bg-[#252525] md:grid-cols-[1.05fr_1.25fr_1.05fr] ${
                    stage.isRiskyStage ? 'border-l-[#FF7369]' : 'border-l-[#529CCA]'
                  } ${
                    isSelected
                      ? 'border-white/25 ring-1 ring-[#E6E6E5]/55'
                      : 'border-white/[0.08]'
                  }`}
                >
                  {/* Col 1: Agent & Handoff Order */}
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="shrink-0 rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#9B9A97] tabular-nums">
                        {stage.step}
                      </span>
                      <Bot
                        className={`h-3.5 w-3.5 shrink-0 ${
                          stage.isRiskyStage ? 'text-[#FF7369]' : 'text-[#529CCA]'
                        }`}
                      />
                      <span className="truncate font-sans text-xs font-semibold text-[#F0F0EF]">
                        {stage.agentName}
                      </span>
                    </div>
                    {stage.models.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {stage.models.map((m) => (
                          <span
                            key={m}
                            title={m}
                            className="min-w-0 max-w-full truncate rounded border border-[#529CCA]/25 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] text-[#529CCA]"
                          >
                            {m}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Col 2: Tools & Captured Args */}
                  <div className="min-w-0 space-y-1.5">
                    {stage.tools.length > 0 ? (
                      stage.tools.map((tool) => (
                        <div key={tool.name} className="flex min-w-0 items-start gap-1.5">
                          <ArrowRight className="mt-1 h-3 w-3 shrink-0 text-[#FF7369]" />
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                              <span className="inline-flex max-w-full min-w-0 items-center gap-1 rounded border border-[#FF7369]/25 bg-[#3D2222] px-1.5 py-0.5 font-mono text-[10.5px] font-medium text-[#FF7369]">
                                <Wrench className="h-3 w-3 shrink-0" />
                                <span className="min-w-0 truncate">{tool.name}</span>
                              </span>
                              {tool.isLoop && (
                                <span className="inline-flex shrink-0 items-center gap-1 rounded border border-[#FF7369]/35 bg-[#3D2222] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#FF7369] tabular-nums">
                                  <Repeat className="h-2.5 w-2.5" />
                                  {tool.maxInSingleRun}× loop
                                </span>
                              )}
                            </div>
                            {tool.argPreview && (
                              <div
                                title={tool.rawArgs}
                                className="truncate rounded border border-white/[0.06] bg-[#151515] px-2 py-1 font-mono text-[10px] text-[#9B9A97]"
                              >
                                {tool.argPreview}
                              </div>
                            )}
                          </div>
                        </div>
                      ))
                    ) : (
                      <div className="flex h-full items-center text-[11px] text-[#6E6D6A]">
                        No tool call (routing / planning)
                      </div>
                    )}
                  </div>

                  {/* Col 3: Model & TLS :443 Egress */}
                  <div className="min-w-0 space-y-1.5">
                    {stage.egress.length > 0 ? (
                      stage.egress.map((eg) => (
                        <div
                          key={eg.host}
                          className="min-w-0 space-y-0.5 rounded-lg border border-white/[0.06] bg-[#161616] px-2 py-1.5"
                        >
                          <div className="flex min-w-0 items-center gap-1.5">
                            <Network
                              className={`h-3 w-3 shrink-0 ${
                                eg.isExternalShadow ? 'text-[#9A6DD7]' : 'text-[#4DAB9A]'
                              }`}
                            />
                            <span
                              title={`${eg.host}:443`}
                              className={`min-w-0 truncate font-mono text-[10.5px] font-semibold ${
                                eg.isExternalShadow ? 'text-[#9A6DD7]' : 'text-[#529CCA]'
                              }`}
                            >
                              {eg.host}:443
                            </span>
                          </div>
                          <div
                            className={`text-[10px] font-medium ${
                              eg.isExternalShadow ? 'text-[#FF7369]' : 'text-[#4DAB9A]'
                            }`}
                          >
                            {eg.isExternalShadow
                              ? 'External Shadow TLS'
                              : formatManagedHostLabel(eg.host, workload)}
                          </div>
                        </div>
                      ))
                    ) : (
                      <div className="flex h-full items-center text-[11px] text-[#6E6D6A]">
                        {idx === 0 && pipeline.stages.length > 1
                          ? 'In-cluster orchestration'
                          : 'Local container runtime'}
                      </div>
                    )}
                  </div>
                </button>

                {idx < pipeline.stages.length - 1 && (
                  <div className="ml-4 flex items-center gap-2 py-1">
                    <div className="flex items-center gap-1 text-[#6E6D6A]">
                      <span className="h-3 w-px bg-white/[0.14]" />
                      <ArrowDown className="h-3 w-3 text-[#FFA344]" />
                    </div>
                    <span className="rounded border border-[#FFA344]/25 bg-[#3F2A1D] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#FFA344]">
                      {pipeline.stages[idx + 1].handoffVerb}
                    </span>
                  </div>
                )}
              </React.Fragment>
            )
          })}
        </div>
      </div>
    )
  }

  // Layout B: Non-Agent Direct LLM Workloads — 3-Stage Horizontal Pipeline
  if (hasDirectLlmPath) {
    const L = cloudLabels(workload)
    const telemetryOff =
      workload.app_insights_enabled === false && workload.workload_kind !== 'NATIVE_MODEL_SERVICE'
    const hosts = Array.isArray(workload.network_egress_hosts)
      ? workload.network_egress_hosts
      : []

    return (
      <div className="studio-well min-w-0 rounded-xl p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#9B9A97]">
            Direct LLM request & egress path
          </span>
          <span className="rounded-md border border-white/[0.08] bg-[#202020] px-2 py-0.5 text-[10.5px] font-medium text-[#9B9A97]">
            Non-agent HTTP inference · 0 tools
          </span>
        </div>

        <div className="grid grid-cols-1 items-center gap-2.5 md:grid-cols-[1fr_auto_1fr_auto_1fr]">
          {/* Stage 1: Compute Source */}
          <div className="min-w-0 rounded-xl border border-white/[0.08] bg-[#202020] p-3">
            <div className="text-[10px] font-semibold uppercase tracking-wide text-[#9B9A97]">
              Compute Source
            </div>
            <div
              title={workload.name}
              className="mt-1 truncate font-sans text-xs font-semibold text-[#F0F0EF]"
            >
              {workload.name}
            </div>
            <div className="mt-1 text-[10.5px] text-[#6E6D6A]">
              0 sub-agents · 0 tools
            </div>
          </div>

          <div className="hidden justify-center md:flex">
            <ArrowRight className="h-4 w-4 text-[#529CCA]" />
          </div>

          {/* Stage 2: Direct Model Inference */}
          <div className="min-w-0 rounded-xl border border-white/[0.08] bg-[#202020] p-3">
            <div className="text-[10px] font-semibold uppercase tracking-wide text-[#9B9A97]">
              Direct Model Inference
            </div>
            <div className="mt-1.5 flex flex-wrap gap-1">
              {(workload.models || []).length > 0 ? (
                workload.models.map((m) => (
                  <span
                    key={m}
                    title={m}
                    className="inline-flex min-w-0 max-w-full items-center gap-1 truncate rounded border border-[#529CCA]/25 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10.5px] text-[#529CCA]"
                  >
                    <Cpu className="h-3 w-3 shrink-0" />
                    <span className="truncate">{m}</span>
                  </span>
                ))
              ) : (
                <span className="text-xs text-[#9B9A97]">Model unlogged</span>
              )}
            </div>
            <div className="mt-1.5">
              {telemetryOff ? (
                <span className="inline-flex items-center gap-1 text-[10.5px] font-semibold text-[#FF7369]">
                  <EyeOff className="h-3 w-3 shrink-0" /> {L.traceShort} OFF · Blindspot
                </span>
              ) : (
                <span className="text-[10.5px] font-medium text-[#529CCA]">
                  OTel Instrumented
                </span>
              )}
            </div>
          </div>

          <div className="hidden justify-center md:flex">
            <ArrowRight className="h-4 w-4 text-[#9A6DD7]" />
          </div>

          {/* Stage 3: Port-443 Destination */}
          <div className="min-w-0 rounded-xl border border-white/[0.08] bg-[#202020] p-3">
            <div className="text-[10px] font-semibold uppercase tracking-wide text-[#9B9A97]">
              Port-443 Destination
            </div>
            {hosts.length > 0 ? (
              <div className="mt-1.5 space-y-1">
                {hosts.map((host) => {
                  const ext = isExternalAiDomain(host)
                  return (
                    <div key={host} className="min-w-0">
                      <div
                        title={`${host}:443`}
                        className={`truncate font-mono text-[11px] font-semibold ${
                          ext ? 'text-[#9A6DD7]' : 'text-[#529CCA]'
                        }`}
                      >
                        {host}:443
                      </div>
                      <div
                        className={`text-[10.5px] font-medium ${
                          ext ? 'text-[#FF7369]' : 'text-[#4DAB9A]'
                        }`}
                      >
                        {ext ? 'External Shadow TLS :443' : formatManagedHostLabel(host, workload)}
                      </div>
                    </div>
                  )
                })}
              </div>
            ) : (
              <div className="mt-1 text-[11px] text-[#4DAB9A]">
                Managed {L.name} endpoint ({L.managedAI})
              </div>
            )}
          </div>
        </div>
      </div>
    )
  }

  return null
}
