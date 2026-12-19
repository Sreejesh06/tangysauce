import React, { useMemo, useState } from 'react'
import {
  Activity,
  Bot,
  CheckCircle2,
  EyeOff,
  Network,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { CloudBadge } from '../shared/ui'
import {
  cloudLabels,
  describeWorkloadPlainly,
  formatCloudIdentityLabel,
  formatResourceKind,
  getWorkloadCloud,
  isManagedCloudHost,
  isRiskyWorkload,
  splitRiskyAndSafe,
  summarizeLogScopes,
  summarizeWorkloadControls,
  evaluateWorkloadControlCell,
} from '../../utils/postureAdapter'

const RISK_PILL = {
  CRITICAL: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
  HIGH: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
  GUARDED: 'border-[#F2C94C]/25 bg-[#3B2E1D] text-[#F2C94C]',
  SAFE: 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]',
}

function getScopeBadgeStyle(badge) {
  if (badge === 'OTel Spans') return 'border-[#529CCA]/25 bg-[#1E3244] text-[#529CCA]'
  if (badge === 'App / Console Logs') return 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]'
  if (
    badge === 'VNet :443 Flow' ||
    badge === 'VPC / Egress :443' ||
    badge === 'VPC Flow / DNS' ||
    badge === 'DNS Query Logs'
  ) {
    return 'border-[#9A6DD7]/25 bg-[#312442] text-[#C8A8F8]'
  }
  if (badge === 'AzureDiagnostics' || badge === 'Cloud Audit' || badge === 'CloudTrail') {
    return 'border-[#529CCA]/25 bg-[#1B252E] text-[#529CCA]'
  }
  if (badge === 'Purview AI Audit' || badge === 'Power Platform') {
    return 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
  }
  return 'border-white/[0.08] bg-[#2A2A29] text-[#9B9A97]'
}

function getAuthPosture(w) {
  const cloudKey = getWorkloadCloud(w)
  const isGcp = cloudKey === 'gcp'
  const isAws = cloudKey === 'aws'
  const identityLabel = formatCloudIdentityLabel(w)
  const roles = Array.isArray(w?.managed_identity_roles) ? w.managed_identity_roles : []
  if (roles.some((r) => r?.is_privileged)) {
    return {
      label: isAws ? 'Over-privileged IAM role' : isGcp ? 'Over-privileged SA' : 'Over-privileged MI',
      title: `Privileged ${identityLabel}`,
      tone: 'text-[#FF7369]',
    }
  }
  if (roles.length > 0) {
    return {
      label: isAws ? 'Scoped IAM role' : isGcp ? 'Scoped SA' : 'Scoped MI',
      title: `Scoped ${identityLabel}`,
      tone: 'text-[#4DAB9A]',
    }
  }
  if (w?.local_auth_enabled === true) {
    return {
      label: isAws ? 'Unscoped IAM / Key' : isGcp ? 'Unrestricted API key' : 'Local API key',
      title: identityLabel,
      tone: 'text-[#F2C94C]',
    }
  }
  return { label: 'Static / external key', title: identityLabel, tone: 'text-[#FFA344]' }
}

function getArchitectureLabel(w) {
  if (w?.workload_kind === 'NATIVE_MODEL_SERVICE') return 'Native AI Service'
  if (w?.is_multi_agent) return `Multi-Agent (${(w.sub_agents || []).length || 1})`
  if (w?.is_agent) return 'Single Agent'
  return 'Non-Agent LLM'
}

const DRIFT_BADGE = {
  REGRESSION_DETECTED: {
    label: 'Regression detected',
    cls: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  },
  IMPROVED: {
    label: 'Posture improved',
    cls: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  },
  UNCHANGED: {
    label: 'Steady posture',
    cls: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]',
  },
  BASELINE_ESTABLISHED: {
    label: 'Baseline captured',
    cls: 'border-white/[0.12] bg-[#2A2A29] text-[#E6E6E5]',
  },
}

const DRIFT_EVENT_PILL = {
  CRITICAL: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  HIGH: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
  GUARDED: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  SAFE: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  INFO: 'border-white/[0.10] bg-[#2A2A29] text-[#9B9A97]',
}

export default function TriageOverview({
  posture,
  drift = null,
  cloudFilter = 'all',
  onChangeCloudFilter,
  onOpenXray,
  onOpenBenchmarks,
  onOpenSurface,
  onOpenGcpSurface,
  onOpenAwsSurface,
}) {
  const [scopeFilter, setScopeFilter] = useState('ALL')

  const workloads = posture?.workloads || []
  const matrix = posture?.framework_matrix || []

  const { risky, safeAndNative, agents, nonAgents, shadowApps } = useMemo(
    () => splitRiskyAndSafe(workloads),
    [workloads]
  )

  const riskyCount = risky.length
  const safeCount = workloads.filter((w) => w.risk_level === 'SAFE').length
  const nativeServiceCount = workloads.filter(
    (w) => w.workload_kind === 'NATIVE_MODEL_SERVICE'
  ).length
  const totalForBar = Math.max(1, workloads.length)
  const riskyPct = Math.round((riskyCount / totalForBar) * 100)
  const safePct = Math.max(0, 100 - riskyPct)

  const agentCount = agents.length
  const multiAgentCount = agents.filter((w) => Boolean(w.is_multi_agent)).length
  const nonAgentAppCount = nonAgents.length
  const shadowCount = shadowApps.length
  const blindspotCount = workloads.filter(
    (w) => w.app_insights_enabled === false && w.workload_kind !== 'NATIVE_MODEL_SERVICE'
  ).length
  const egressKb = ((posture?.external_egress_bytes_24h ?? 0) / 1024).toFixed(1)

  const filteredWorkloads = useMemo(() => {
    const ordered = [
      ...risky,
      ...[...safeAndNative].sort((a, b) => {
        const aSafe = a.risk_level === 'SAFE' ? 0 : 1
        const bSafe = b.risk_level === 'SAFE' ? 0 : 1
        if (aSafe !== bSafe) return aSafe - bSafe
        return (a.risk_score ?? 0) - (b.risk_score ?? 0)
      }),
    ]
    return ordered.filter((w) => {
      if (scopeFilter === 'RISKY') return isRiskyWorkload(w)
      if (scopeFilter === 'SAFE') return !isRiskyWorkload(w)
      if (scopeFilter === 'AGENTS') return Boolean(w.is_agent)
      if (scopeFilter === 'NON_AGENTS') {
        return !w.is_agent && w.workload_kind !== 'NATIVE_MODEL_SERVICE'
      }
      if (scopeFilter === 'LOGS_SHADOW') return w.governance_state === 'SHADOW' || Boolean(w.is_shadow_ai)
      return true
    })
  }, [risky, safeAndNative, scopeFilter])

  const filteredRisky = useMemo(
    () => filteredWorkloads.filter((w) => isRiskyWorkload(w)),
    [filteredWorkloads]
  )
  const filteredSafe = useMemo(
    () => filteredWorkloads.filter((w) => !isRiskyWorkload(w)),
    [filteredWorkloads]
  )

  const renderWorkloadRow = (w, dataTour = undefined) => {
    const plain = describeWorkloadPlainly(w)
    const { badges, telemetryBlindspot } = summarizeLogScopes(w)
    const ctrlSummary = summarizeWorkloadControls(w)
    const isRisky = isRiskyWorkload(w)
    const isSafe = w.risk_level === 'SAFE'
    const totalTokens = (w.tokens_in_24h ?? 0) + (w.tokens_out_24h ?? 0)
    const externalHosts = (Array.isArray(w.network_egress_hosts) ? w.network_egress_hosts : []).filter(
      (h) => !isManagedCloudHost(h)
    )
    const toolsCount = (Array.isArray(w.tools_observed) ? w.tools_observed : []).length
    const authPosture = getAuthPosture(w)
    const tokenSummary =
      !w.app_insights_enabled && totalTokens === 0
        ? 'tokens unlogged'
        : `${totalTokens.toLocaleString()} tok`
    const noLogsCount =
      w.app_insights_enabled === false && w.workload_kind !== 'NATIVE_MODEL_SERVICE'
        ? matrix.filter((ctrl) => evaluateWorkloadControlCell(w, ctrl).status === 'NO LOGS').length
        : 0

    const cloudKey = getWorkloadCloud(w)
    const labels = cloudLabels(w)
    const hasNetOrAudit =
      (Array.isArray(w.network_flows) && w.network_flows.length > 0) ||
      externalHosts.length > 0 ||
      badges.some((b) =>
        ['VNet :443 Flow', 'VPC / Egress :443', 'VPC Flow / DNS', 'DNS Query Logs', 'CloudTrail'].includes(b)
      )
    const blindspotLabel = hasNetOrAudit
      ? cloudKey === 'aws'
        ? `${labels.traceShort} OFF → VPC / Audit Caught`
        : cloudKey === 'gcp'
          ? `${labels.traceShort} OFF → Egress Caught`
          : `${labels.traceShort} OFF → VNet Caught`
      : `${labels.traceShort} OFF → Telemetry Blindspot`
    return (
      <tr
        key={`${cloudKey}:${w.resource_type || ''}:${w.id}`}
        data-tour={dataTour}
        onClick={() => onOpenXray?.(w.id)}
        className="cursor-pointer border-b border-white/[0.06] transition hover:bg-[#252525]/70"
      >
        {/* 1. AI Use Case & Verdict */}
        <td className="px-4 py-4 align-top">
          <div className="flex flex-wrap items-center gap-1.5">
            <span
              className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10.5px] font-semibold tabular-nums ${
                RISK_PILL[w.risk_level] || RISK_PILL.GUARDED
              }`}
            >
              {isRisky
                ? `RISKY · ${w.risk_level} ${w.risk_score}`
                : `${isSafe ? 'SAFE' : 'GUARDED'} · ${w.risk_score}`}
            </span>
            <span className="rounded-md border border-white/[0.08] bg-[#252525] px-2 py-0.5 text-[10.5px] font-semibold text-[#E6E6E5]">
              {getArchitectureLabel(w)}
            </span>
          </div>

          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <CloudBadge cloud={cloudKey} />
            <span className="font-sans text-[13px] font-semibold tracking-[-0.015em] text-[#F0F0EF]">
              {w.name}
            </span>
            <span className="rounded-md border border-white/[0.08] bg-[#2A2A29] px-1.5 py-0.5 text-[10px] font-medium text-[#9B9A97]">
              {formatResourceKind(w.resource_type, w.service_kind)}
            </span>
            {w.is_tag_shadow && (
              <span className="rounded-md border border-[#FFA344]/30 bg-[#3F2A1D] px-1.5 py-0.5 text-[10px] font-semibold text-[#FFA344]">
                Tag Shadow
              </span>
            )}
            {String(w.policy_compliance_state || '').toLowerCase() === 'noncompliant' && (
              <span className="rounded-md border border-[#FF7369]/30 bg-[#3D2222] px-1.5 py-0.5 text-[10px] font-semibold text-[#FF7369]">
                Policy NonCompliant
              </span>
            )}
            {w.diagnostic_settings_enabled === false && (
              <span className="rounded-md border border-[#F2C94C]/30 bg-[#3B2E1D] px-1.5 py-0.5 text-[10px] font-semibold text-[#F2C94C]">
                No Diagnostics
              </span>
            )}
          </div>

          <p className="mt-1 max-w-[310px] text-[11.5px] leading-snug text-[#9B9A97]">
            {plain.headline}
          </p>
        </td>

        {/* 2. Discovery & Log Scope */}
        <td className="px-4 py-4 align-top">
          <div className="flex flex-wrap gap-1">
            {badges.map((b) => (
              <span
                key={b}
                className={`rounded-md border px-1.5 py-0.5 text-[10px] font-medium ${getScopeBadgeStyle(
                  b
                )}`}
              >
                {b}
              </span>
            ))}
          </div>
          {telemetryBlindspot && (
            <div className="mt-1.5 inline-flex items-center gap-1 rounded-md border border-[#FF7369]/25 bg-[#3D2222] px-1.5 py-0.5 text-[10px] font-semibold text-[#FF7369]">
              <EyeOff className="h-3 w-3 shrink-0" /> {blindspotLabel}
            </div>
          )}
        </td>

        {/* 3. Runtime Behaviour */}
        <td className="px-4 py-4 align-top">
          <div className="truncate font-mono text-[11px] font-medium text-[#E6E6E5]">
            {(Array.isArray(w.models) ? w.models : []).join(', ') || '—'}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px]">
            {externalHosts.length > 0 ? (
              <span className="font-mono text-[10.5px] text-[#9A6DD7]">
                {externalHosts[0]}:443
              </span>
            ) : (
              <span className="text-[#4DAB9A]">
                {cloudKey === 'aws'
                  ? 'Bedrock / SageMaker only'
                  : cloudKey === 'gcp'
                    ? 'Vertex / GCP only'
                    : `${labels.managedAI} only`}
              </span>
            )}
          </div>
          <div className="mt-1 font-sans text-[11px] text-[#9B9A97] tabular-nums">
            {(w.call_count_24h ?? 0).toLocaleString()} calls · {tokenSummary} ·{' '}
            {toolsCount > 0 ? `${toolsCount} tools` : '0 tools'} ·{' '}
            <span className={`font-medium ${authPosture.tone}`} title={authPosture.title}>
              {authPosture.label}
            </span>
          </div>
        </td>

        {/* 4. MITRE & OWASP */}
        <td className="px-4 py-4 align-top">
          {ctrlSummary.isCompliant ? (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation()
                onOpenBenchmarks?.(w.id)
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-[#4DAB9A]/25 bg-[#1F352E] px-2 py-1 text-[11px] font-semibold text-[#4DAB9A] transition hover:bg-[#254038] tabular-nums"
            >
              <CheckCircle2 className="h-3 w-3" />
              <span>0 fails · {matrix.length}/{matrix.length} Pass ✓</span>
            </button>
          ) : (
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation()
                    onOpenBenchmarks?.(w.id)
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 text-[11px] font-semibold text-[#FF7369] transition hover:border-[#FF7369]/45 tabular-nums"
                >
                  <span>{ctrlSummary.failRulesCount} rules breached</span>
                </button>
                {noLogsCount > 0 && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation()
                      onOpenBenchmarks?.(w.id)
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-[#F2C94C]/30 bg-[#3B2E1D] px-2 py-0.5 text-[10.5px] font-semibold text-[#F2C94C] transition hover:border-[#F2C94C]/55 tabular-nums"
                  >
                    <span>NO LOGS: {noLogsCount} blindspots</span>
                  </button>
                )}
              </div>
              <div className="flex flex-wrap gap-1">
                {ctrlSummary.allFailedIds.slice(0, 3).map((id) => (
                  <button
                    key={id}
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation()
                      onOpenBenchmarks?.(w.id)
                    }}
                    className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] font-medium text-[#E6E6E5] hover:border-white/[0.16]"
                  >
                    {id}
                  </button>
                ))}
              </div>
            </div>
          )}
        </td>

        {/* 5. Inspect */}
        <td className="whitespace-nowrap px-4 py-4 text-right align-top">
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation()
              onOpenXray?.(w.id)
            }}
            className="rounded-lg bg-[#E6E6E5] px-2.5 py-1 text-[11px] font-semibold text-[#191919] shadow-xs transition hover:bg-[#F2F2F0]"
          >
            Inspect X-Ray →
          </button>
        </td>
      </tr>
    )
  }

  return (
    <div className="space-y-5">
      {/* Top 4 Sculpted Executive KPI Cards */}
      <div data-tour="kpi-row" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="studio-kpi studio-kpi-rose flex min-h-[138px] flex-col justify-between rounded-2xl p-5">
          <div>
            <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
              <span>Risky vs. Non-Risky Use Cases</span>
              <span className="flex h-8 w-8 items-center justify-center rounded-xl border border-white/[0.08] bg-white/[0.03]">
                <ShieldAlert className="h-4 w-4 text-[#FF7369]" />
              </span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-baseline gap-2">
              <span className="font-display text-[36px] leading-none font-semibold tracking-[-0.035em] text-[#F0F0EF] tabular-nums">
                {riskyCount}
              </span>
              <span className="font-sans text-sm font-medium tracking-[-0.01em] text-[#9B9A97]">
                risky
              </span>
              <span className="font-sans text-xs font-medium text-[#4DAB9A] tabular-nums">
                · {safeCount} safe (+ {nativeServiceCount} infra)
              </span>
            </div>
          </div>
          <div className="mt-4 border-t border-white/[0.06] pt-3">
            <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-[#2F2F2F]">
              <div className="h-full bg-[#FF7369]" style={{ width: `${riskyPct}%` }} />
              <div className="h-full bg-[#4DAB9A]" style={{ width: `${safePct}%` }} />
            </div>
          </div>
        </div>

        <div className="studio-kpi studio-kpi-sky flex min-h-[138px] flex-col justify-between rounded-2xl p-5">
          <div>
            <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
              <span>Agents vs. Non-Agents</span>
              <span className="flex h-8 w-8 items-center justify-center rounded-xl border border-white/[0.08] bg-white/[0.03]">
                <Bot className="h-4 w-4 text-[#529CCA]" />
              </span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-baseline gap-2">
              <span className="font-display text-[36px] leading-none font-semibold tracking-[-0.035em] text-[#F0F0EF] tabular-nums">
                {agentCount}
              </span>
              <span className="font-sans text-sm font-medium tracking-[-0.01em] text-[#9B9A97]">
                agents ({multiAgentCount} multi-agent)
              </span>
            </div>
          </div>
          <p className="mt-4 border-t border-white/[0.06] pt-3 text-xs text-[#9B9A97] tabular-nums">
            {nonAgentAppCount} plain LLM · {(posture?.total_tokens_24h ?? 0).toLocaleString()} tokens (24h)
          </p>
        </div>

        <div className="studio-kpi studio-kpi-lavender flex min-h-[138px] flex-col justify-between rounded-2xl p-5">
          <div>
            <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
              <span>Non-Native AI Caught via Logs</span>
              <span className="flex h-8 w-8 items-center justify-center rounded-xl border border-white/[0.08] bg-white/[0.03]">
                <Network className="h-4 w-4 text-[#9A6DD7]" />
              </span>
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="font-display text-[36px] leading-none font-semibold tracking-[-0.035em] text-[#F0F0EF] tabular-nums">
                {shadowCount}
              </span>
              <span className="font-sans text-sm font-medium tracking-[-0.01em] text-[#9B9A97]">
                caught
              </span>
            </div>
          </div>
          <p className="mt-4 border-t border-white/[0.06] pt-3 text-xs text-[#9B9A97] tabular-nums">
            {blindspotCount} with telemetry OFF · {egressKb} KB egress
          </p>
        </div>

        <button
          type="button"
          onClick={() => onOpenBenchmarks?.()}
          className="studio-kpi studio-kpi-mint group flex min-h-[138px] flex-col justify-between rounded-2xl p-5 text-left transition hover:border-[#4DAB9A]/35"
        >
          <div>
            <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
              <span>MITRE ATLAS & OWASP Benchmark</span>
              <span className="flex h-8 w-8 items-center justify-center rounded-xl border border-white/[0.08] bg-white/[0.03]">
                <ShieldCheck className="h-4 w-4 text-[#4DAB9A]" />
              </span>
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="font-display text-[36px] leading-none font-semibold tracking-[-0.035em] text-[#F0F0EF] tabular-nums">
                {matrix.length}
              </span>
              <span className="font-sans text-sm font-medium tracking-[-0.01em] text-[#9B9A97]">
                controls
              </span>
            </div>
          </div>
          <p className="mt-4 flex items-center justify-between border-t border-white/[0.06] pt-3 text-xs text-[#9B9A97] tabular-nums">
            <span>
              {safeCount} baseline · {riskyCount} risky flagged
            </span>
            <span className="font-semibold text-[#4DAB9A] group-hover:underline">
              Open Matrix →
            </span>
          </p>
        </button>
      </div>

      {/* Compact Azure 2.2 Surface Strip linking into Azure Posture view */}
      {(cloudFilter === 'all' || cloudFilter === 'azure') &&
        (posture?.foundry_posture ||
          posture?.aml_posture ||
          posture?.policy_compliance ||
          posture?.tag_governance ||
          posture?.runtime_network_posture) && (
        <div className="studio-well flex flex-wrap items-center justify-between gap-2 rounded-xl px-3.5 py-2.5 text-[11px]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-[#E6E6E5]">Azure Control &amp; Surface:</span>
            <button
              type="button"
              onClick={() => onOpenSurface?.('foundry')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#9A6DD7]/40 hover:text-[#9A6DD7]"
            >
              Foundry: {posture?.foundry_posture?.projects_count ?? 0} proj / {posture?.foundry_posture?.agents_count ?? 0} agents
            </button>
            <button
              type="button"
              onClick={() => onOpenSurface?.('aml')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#529CCA]/40 hover:text-[#529CCA]"
            >
              AML: {posture?.aml_posture?.workspaces_count ?? 0} ws / {posture?.aml_posture?.models_count ?? 0} models
            </button>
            <button
              type="button"
              onClick={() => onOpenSurface?.('policy')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#4DAB9A]/40 hover:text-[#4DAB9A]"
            >
              Policy: {posture?.policy_compliance?.non_compliant_count ?? 0} non-compliant
            </button>
            <button
              type="button"
              onClick={() => onOpenSurface?.('tags')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#FFA344]/40 hover:text-[#FFA344]"
            >
              Tag Shadow: {posture?.tag_governance?.untagged_or_incomplete_count ?? 0}
            </button>
            <button
              type="button"
              onClick={() => onOpenSurface?.('activity')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#529CCA]/40 hover:text-[#529CCA]"
            >
              Activity: {(posture?.activity_feed || []).length}
            </button>
          </div>
          <button
            type="button"
            onClick={() => onOpenSurface?.('ALL')}
            className="font-semibold text-[#529CCA] hover:underline"
          >
            Inspect Azure Posture →
          </button>
        </div>
      )}

      {/* Compact GCP Surface Strip when GCP discovery is active */}
      {(cloudFilter === 'all' || cloudFilter === 'gcp') && posture?.gcp_posture?.enabled && (
        <div className="studio-well flex flex-wrap items-center justify-between gap-2 rounded-xl px-3.5 py-2.5 text-[11px]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-[#E6E6E5]">GCP Control &amp; Surface:</span>
            <button
              type="button"
              onClick={() => onOpenGcpSurface?.('vertex')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#529CCA]/40 hover:text-[#529CCA]"
            >
              Vertex: {posture.gcp_posture.vertex?.endpoints_count ?? 0} ep / {posture.gcp_posture.vertex?.models_count ?? 0} models
            </button>
            <button
              type="button"
              onClick={() => onOpenGcpSurface?.('discovery')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#9A6DD7]/40 hover:text-[#9A6DD7]"
            >
              Discovery: {posture.gcp_posture.discovery_engine?.engines_count ?? 0} eng / {posture.gcp_posture.discovery_engine?.data_stores_count ?? 0} stores
            </button>
            <button
              type="button"
              onClick={() => onOpenGcpSurface?.('serverless')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#4DAB9A]/40 hover:text-[#4DAB9A]"
            >
              Run/Fn: {(posture.gcp_posture.serverless?.cloud_run_count ?? 0) + (posture.gcp_posture.serverless?.cloud_functions_count ?? 0)}
            </button>
            <button
              type="button"
              onClick={() => onOpenGcpSurface?.('labels')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#FFA344]/40 hover:text-[#FFA344]"
            >
              Label Shadow: {posture.gcp_posture.tag_governance?.untagged_or_incomplete_count ?? 0}
            </button>
            <button
              type="button"
              onClick={() => onOpenGcpSurface?.('audit')}
              className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#529CCA]/40 hover:text-[#529CCA]"
            >
              Audit: {(posture.gcp_posture.audit_feed || []).length}
            </button>
          </div>
          <button
            type="button"
            onClick={() => onOpenGcpSurface?.('ALL')}
            className="font-semibold text-[#529CCA] hover:underline"
          >
            Inspect GCP Posture →
          </button>
        </div>
      )}

      {/* Compact AWS Surface Strip when AWS discovery is active */}
      {(cloudFilter === 'all' || cloudFilter === 'aws') && posture?.aws_posture?.enabled && (
        <div className="studio-well flex flex-wrap items-center justify-between gap-2 rounded-xl px-3.5 py-2.5 text-[11px]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-[#E6E6E5]">AWS Control &amp; Surface:</span>
            {[
              { key: 'bedrock', label: `Bedrock: ${posture.aws_posture.bedrock?.agents_count ?? 0} agents / ${posture.aws_posture.bedrock?.guardrails_count ?? 0} guardrails` },
              { key: 'sagemaker', label: `SageMaker: ${posture.aws_posture.sagemaker?.endpoints_count ?? 0} ep` },
              { key: 'compute', label: `Lambda AI: ${posture.aws_posture.compute?.lambda_ai_count ?? 0}` },
              { key: 'network', label: `Network: ${posture.aws_posture.runtime_network?.visibility_status || 'unavailable'}` },
              { key: 'classification', label: `Unknown: ${(posture.aws_posture.unknown_workloads || []).length}` },
            ].map((b) => (
              <button
                key={b.key}
                type="button"
                onClick={() => onOpenAwsSurface?.(b.key)}
                className="rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5] transition hover:border-[#FFA344]/40 hover:text-[#FFA344]"
              >
                {b.label}
              </button>
            ))}
          </div>
          <button type="button" onClick={() => onOpenAwsSurface?.('ALL')} className="font-semibold text-[#FFA344] hover:underline">
            Inspect AWS Posture →
          </button>
        </div>
      )}

      {/* Main Centerpiece: Categorized AI Use Cases — Risky vs. Non-Risky (Safe) Executive Table */}
      <section data-tour="triage-table" className="studio-card overflow-hidden rounded-2xl">
        <div data-tour="triage-header" className="space-y-3 px-4 py-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[#F0F0EF]">
                Categorized AI Use Cases — Risky vs. Non-Risky (Safe)
              </h2>
              <p className="mt-0.5 text-xs text-[#9B9A97]">
                Correlated live across ARM Resource Graph, AWS API &amp; CloudTrail, GCP Cloud Asset Inventory, OpenTelemetry GenAI traces, App/Console logs, and port-443 egress flows.
              </p>
            </div>

            {drift && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-[#9B9A97]">
                  <Activity className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>Posture Drift</span>
                </span>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-[10.5px] font-semibold ${
                    (DRIFT_BADGE[drift.status] || DRIFT_BADGE.BASELINE_ESTABLISHED).cls
                  }`}
                >
                  {(DRIFT_BADGE[drift.status] || DRIFT_BADGE.BASELINE_ESTABLISHED).label}
                </span>
                {drift.has_baseline && (
                  <span className="rounded-full border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
                    Risk {drift.org_risk_delta >= 0 ? `+${drift.org_risk_delta}` : drift.org_risk_delta}
                  </span>
                )}
                <span className="font-mono text-[11px] text-[#9B9A97] tabular-nums">
                  {drift.current_scan_id ? `Scan #${drift.current_scan_id} · ` : ''}
                  {drift.total_scans_recorded || 1} snapshot
                  {(drift.total_scans_recorded || 1) === 1 ? '' : 's'}
                </span>
              </div>
            )}
          </div>

          {drift && Array.isArray(drift.events) && drift.events.length > 0 && (
            <div className="studio-well flex flex-wrap items-center gap-1.5 rounded-xl px-3 py-2">
              {drift.events.slice(0, 5).map((ev) => (
                <button
                  key={ev.drift_id}
                  type="button"
                  onClick={() => onOpenXray?.(ev.workload_id)}
                  title={ev.detail}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition hover:brightness-110 ${
                    DRIFT_EVENT_PILL[ev.severity] || DRIFT_EVENT_PILL.INFO
                  }`}
                >
                  <span className="font-mono text-[9.5px] uppercase">{ev.severity}</span>
                  <span className="font-semibold">{ev.workload_name}</span>
                  <span className="opacity-85">· {ev.title}</span>
                </button>
              ))}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="studio-well inline-flex flex-wrap items-center gap-1 rounded-xl p-1">
              {[
                { key: 'ALL', label: `All Scopes (${workloads.length})` },
                { key: 'RISKY', label: `Risky (${risky.length})` },
                { key: 'SAFE', label: `Non-Risky & Guarded (${safeAndNative.length})` },
                { key: 'AGENTS', label: `Agents (${agents.length})` },
                { key: 'NON_AGENTS', label: `Non-Agents (${nonAgentAppCount})` },
                { key: 'LOGS_SHADOW', label: `Caught via App / Network Logs (${shadowApps.length})` },
              ].map((pill) => {
                const active = scopeFilter === pill.key
                return (
                  <button
                    key={pill.key}
                    type="button"
                    onClick={() => setScopeFilter(pill.key)}
                    className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition tabular-nums ${
                      active
                        ? 'bg-[#343433] text-[#F0F0EF] shadow-xs'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    {pill.label}
                  </button>
                )
              })}
            </div>

            {onChangeCloudFilter && (
              <div className="studio-well inline-flex items-center gap-1 rounded-xl p-1">
                {[
                  { key: 'all', label: 'All Clouds' },
                  { key: 'azure', label: 'Azure' },
                  { key: 'aws', label: 'AWS' },
                  { key: 'gcp', label: 'GCP' },
                ].map((c) => {
                  const active = cloudFilter === c.key
                  return (
                    <button
                      key={c.key}
                      type="button"
                      onClick={() => onChangeCloudFilter(c.key)}
                      className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                        active
                          ? 'bg-[#343433] text-[#F0F0EF] shadow-xs'
                          : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                      }`}
                    >
                      {c.label}
                    </button>
                  )
                })}
              </div>
            )}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead data-tour="triage-thead">
              <tr className="border-y border-white/[0.07] bg-[#151515] text-[11px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                <th className="px-4 py-2.5">AI Use Case & Verdict</th>
                <th className="px-4 py-2.5">Discovery & Log Scope</th>
                <th className="px-4 py-2.5">Runtime Behaviour</th>
                <th className="px-4 py-2.5">MITRE & OWASP</th>
                <th className="px-4 py-2.5 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody>
              {filteredRisky.length > 0 && (
                <>
                  <tr data-tour="triage-group-risky" className="border-b border-[#FF7369]/20 bg-[#251C1D]/90">
                    <td
                      colSpan={5}
                      className="px-4 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#FF7369] tabular-nums"
                    >
                      RISKY AI USE CASES — REQUIRES GOVERNANCE ({filteredRisky.length})
                    </td>
                  </tr>
                  {filteredRisky.map((w, idx) =>
                    renderWorkloadRow(w, idx < 1 ? 'triage-top-rows' : undefined)
                  )}
                </>
              )}

              {filteredSafe.length > 0 && (
                <>
                  <tr className="border-b border-[#4DAB9A]/20 bg-[#1B2522]/90">
                    <td
                      colSpan={5}
                      className="px-4 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#4DAB9A] tabular-nums"
                    >
                      NON-RISKY (SAFE) BASELINE & NATIVE INFRASTRUCTURE ({filteredSafe.length})
                    </td>
                  </tr>
                  {filteredSafe.map((w) => renderWorkloadRow(w))}
                </>
              )}

              {filteredWorkloads.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-xs text-[#9B9A97]">
                    No workloads match the selected discovery scope filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
