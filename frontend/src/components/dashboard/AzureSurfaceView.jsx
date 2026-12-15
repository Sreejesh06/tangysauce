import React, { useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  Bot,
  Box,
  CheckCircle2,
  Cpu,
  Globe,
  History,
  Layers,
  Lock,
  Network,
  ShieldAlert,
  ShieldCheck,
  Tag,
  WifiOff,
} from 'lucide-react'

const SECTION_FILTERS = [
  { key: 'ALL', label: 'All Surfaces' },
  { key: 'foundry', label: 'Foundry' },
  { key: 'aml', label: 'Azure ML' },
  { key: 'cognitive', label: 'Cognitive Services' },
  { key: 'policy', label: 'Policy & Defender' },
  { key: 'tags', label: 'Tag Shadow AI' },
  { key: 'network', label: 'Network & Gateways' },
  { key: 'activity', label: 'Activity Feed' },
]

const NETWORK_STATE_META = {
  active: {
    label: 'Active Telemetry',
    cls: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  },
  configured: {
    label: 'Deployed · Configured',
    cls: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]',
  },
  deployed_no_telemetry: {
    label: 'Deployed · No Telemetry',
    cls: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
  },
  not_deployed: {
    label: 'Not Deployed',
    cls: 'border-white/[0.12] bg-[#252525] text-[#9B9A97]',
  },
}

const AGENT_DISCOVERY_META = {
  collected: {
    label: 'Agents Collected',
    cls: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  },
  disabled_by_default: {
    label: 'Opt-in Required (Reader-only)',
    cls: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]',
  },
  rbac_required: {
    label: 'Data-Plane RBAC Required',
    cls: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
  },
  error: {
    label: 'Collector Error',
    cls: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  },
}

const POLICY_STATUS_META = {
  available: { label: 'PolicyInsights Active', cls: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]' },
  empty: { label: '0 Policy States', cls: 'border-white/[0.12] bg-[#252525] text-[#9B9A97]' },
  unavailable: { label: 'PolicyInsights Unavailable', cls: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]' },
  not_queried: { label: 'Not Queried (Demo / Cached)', cls: 'border-white/[0.12] bg-[#252525] text-[#9B9A97]' },
}

function formatDate(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return String(iso)
  return d.toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function SectionCard({ id, title, subtitle, icon: Icon, iconColor = 'text-[#529CCA]', badge, children }) {
  return (
    <section id={id} className="studio-card rounded-2xl p-5">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.08] pb-3.5">
        <div className="flex items-start gap-2.5">
          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-white/[0.08] bg-[#252525]">
            <Icon className={`h-4 w-4 ${iconColor}`} />
          </span>
          <div>
            <h3 className="text-sm font-semibold text-[#F0F0EF]">{title}</h3>
            {subtitle && <p className="mt-0.5 text-xs text-[#9B9A97]">{subtitle}</p>}
          </div>
        </div>
        {badge}
      </div>
      <div className="mt-4">{children}</div>
    </section>
  )
}

function EmptyNotice({ message }) {
  return (
    <div className="studio-well rounded-xl px-4 py-5 text-center text-xs text-[#9B9A97]">
      {message}
    </div>
  )
}

export default function AzureSurfaceView({
  posture,
  initialSection = 'ALL',
  onOpenConnectAzure,
  onOpenXray,
}) {
  const [section, setSection] = useState(initialSection || 'ALL')
  const [tagFilter, setTagFilter] = useState('ALL')
  const [activityFilter, setActivityFilter] = useState('')

  useEffect(() => {
    setSection(initialSection || 'ALL')
  }, [initialSection])

  const foundry = posture?.foundry_posture || null
  const aml = posture?.aml_posture || null
  const cog = posture?.cognitive_services_posture || null
  const policy = posture?.policy_compliance || null
  const activityFeed = Array.isArray(posture?.activity_feed) ? posture.activity_feed : []
  const activitySource = posture?.activity_feed_source || 'none'
  const tagGov = posture?.tag_governance || null
  const net = posture?.runtime_network_posture || null
  const apimAcr = posture?.apim_and_acr_posture || null
  const collectorErrors = Array.isArray(posture?.collector_errors) ? posture.collector_errors : []

  const show = (key) => section === 'ALL' || section === key

  const networkComponents = useMemo(() => {
    if (!net) return []
    return [
      { key: 'azure_firewall', label: 'Azure Firewall', data: net.azure_firewall },
      { key: 'application_gateway', label: 'Application Gateway', data: net.application_gateway },
      { key: 'private_dns', label: 'Private DNS / Resolvers', data: net.private_dns },
      { key: 'vnet_flow_logs', label: 'VNet Flow Logs', data: net.vnet_flow_logs },
      { key: 'private_endpoints', label: 'Private Endpoints', data: net.private_endpoints },
    ].filter((item) => item.data)
  }, [net])

  const tagDetails = Array.isArray(tagGov?.details) ? tagGov.details : []
  const missingTagDetails = useMemo(
    () =>
      tagDetails.filter(
        (d) => d.is_tag_shadow || (Array.isArray(d.missing_tags) && d.missing_tags.length > 0)
      ),
    [tagDetails]
  )
  const tagShadowDetails = useMemo(
    () => tagDetails.filter((d) => d.is_tag_shadow),
    [tagDetails]
  )

  const filteredTagDetails = useMemo(() => {
    if (tagFilter === 'MISSING') return missingTagDetails
    if (tagFilter === 'SHADOW') return tagShadowDetails
    return tagDetails
  }, [tagDetails, missingTagDetails, tagShadowDetails, tagFilter])

  const filteredActivity = useMemo(() => {
    const q = activityFilter.trim().toLowerCase()
    if (!q) return activityFeed
    return activityFeed.filter((ev) =>
      `${ev.operation_name || ''} ${ev.resource_name || ''} ${ev.caller || ''} ${ev.resource_provider || ''} ${ev.status || ''}`
        .toLowerCase()
        .includes(q)
    )
  }, [activityFeed, activityFilter])

  const cogKinds = Object.entries(cog?.by_kind || {})
  const policyMeta = POLICY_STATUS_META[policy?.status || 'not_queried'] || POLICY_STATUS_META.not_queried
  const rawDefenderPlan = policy?.defender_ai_plan
  const defenderPlanLabel =
    !rawDefenderPlan || String(rawDefenderPlan).toLowerCase() === 'unknown'
      ? 'Defender for AI: Not Enabled / Unknown'
      : `Defender for AI: ${rawDefenderPlan}`
  const defenderPricings = Array.isArray(policy?.defender_pricings) ? policy.defender_pricings : []

  return (
    <div className="space-y-5">
      {/* Top KPI Strip */}
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-5">
        <button
          type="button"
          onClick={() => setSection('foundry')}
          className="studio-kpi studio-kpi-lavender flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#9A6DD7]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Microsoft Foundry</span>
            <Bot className="h-4 w-4 text-[#9A6DD7]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {foundry?.projects_count ?? 0}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">projects</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {foundry?.accounts_count ?? 0} accounts · {foundry?.agents_count ?? 0} agents
            </div>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSection('aml')}
          className="studio-kpi studio-kpi-sky flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#529CCA]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Azure Machine Learning</span>
            <Cpu className="h-4 w-4 text-[#529CCA]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {aml?.workspaces_count ?? 0}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">workspaces</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {aml?.models_count ?? 0} models · {(aml?.online_endpoints_count ?? 0) + (aml?.batch_endpoints_count ?? 0)} endpoints
            </div>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSection('policy')}
          className="studio-kpi studio-kpi-mint flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#4DAB9A]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Azure Policy</span>
            <ShieldCheck className="h-4 w-4 text-[#4DAB9A]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {policy?.non_compliant_count ?? 0}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">non-compliant</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {policy?.compliant_count ?? 0} compliant · {defenderPlanLabel}
            </div>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSection('tags')}
          className="studio-kpi studio-kpi-apricot flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#FFA344]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Tag Hygiene</span>
            <Tag className="h-4 w-4 text-[#FFA344]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {missingTagDetails.length}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">incomplete</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {tagGov?.compliant_count ?? 0} tagged · {tagShadowDetails.length} untagged shadow
            </div>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSection('network')}
          className="studio-kpi studio-kpi-rose flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#FF7369]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Network &amp; Activity</span>
            <Network className="h-4 w-4 text-[#FF7369]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {activityFeed.length}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">audit events</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {net?.vnets_count ?? 0} VNets · {net?.nsgs_count ?? 0} NSGs · {net?.private_endpoints_count ?? 0} PE
            </div>
          </div>
        </button>
      </div>

      {/* Section Filter Pills */}
      <div className="studio-well flex flex-wrap items-center justify-between gap-3 rounded-xl p-2">
        <div className="flex flex-wrap items-center gap-1">
          {SECTION_FILTERS.map((f) => {
            const active = section === f.key
            return (
              <button
                key={f.key}
                type="button"
                onClick={() => setSection(f.key)}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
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

        {onOpenConnectAzure && (
          <button
            type="button"
            onClick={onOpenConnectAzure}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#4DAB9A]/30 bg-[#1F352E] px-2.5 py-1 text-[11px] font-semibold text-[#4DAB9A] transition hover:bg-[#254038]"
          >
            <Lock className="h-3 w-3" />
            <span>Reader Scope &amp; Setup</span>
          </button>
        )}
      </div>

      {/* Collector Error Isolation Banner (if any partial collector failed) */}
      {collectorErrors.length > 0 && (
        <div className="rounded-2xl border border-[#FFA344]/30 bg-[#2B211B] p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#FFA344]">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>Partial collector notices ({collectorErrors.length}) — scan completed with error isolation</span>
          </div>
          <div className="mt-2 space-y-1.5">
            {collectorErrors.map((err, idx) => (
              <div
                key={`${err.collector}-${idx}`}
                className="flex flex-wrap items-baseline justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#191919] px-3 py-1.5 text-[11px]"
              >
                <span className="font-mono font-semibold text-[#FFA344]">
                  {err.collector}
                  {err.resource_id ? ` (${err.resource_id})` : ''}
                </span>
                <span className="text-[#E6E6E5]">{err.error}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 1. Microsoft Foundry */}
      {show('foundry') && (
        <SectionCard
          id="surface-foundry"
          title="Microsoft Foundry (Accounts, Projects & Agents)"
          subtitle="Control-plane discovery via ARM Reader role; agent listing gated behind explicit data-plane opt-in."
          icon={Bot}
          iconColor="text-[#9A6DD7]"
          badge={
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[10.5px] font-semibold ${
                foundry?.dataplane_opt_in_enabled
                  ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                  : 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]'
              }`}
            >
              {foundry?.dataplane_opt_in_enabled
                ? `${foundry.dataplane_env_var || 'CONNECTOR_ENABLE_FOUNDRY_DATAPLANE'}=1 (Enabled)`
                : 'Strict Reader Mode (Data-Plane Off)'}
            </span>
          }
        >
          {foundry?.rbac_tradeoff_note && (
            <div className="mb-3 rounded-xl border border-[#529CCA]/25 bg-[#1B252E] px-3.5 py-2.5 text-[11.5px] text-[#E6E6E5]">
              {foundry.rbac_tradeoff_note}
            </div>
          )}

          {!foundry || (foundry.projects || []).length === 0 ? (
            <EmptyNotice message="No Microsoft Foundry projects (microsoft.cognitiveservices/accounts/projects) discovered in this subscription scope." />
          ) : (
            <div className="space-y-3">
              {foundry.projects.map((proj) => {
                const discMeta =
                  AGENT_DISCOVERY_META[proj.agent_discovery_status] ||
                  AGENT_DISCOVERY_META.disabled_by_default
                return (
                  <div
                    key={proj.id || proj.name}
                    className="rounded-xl border border-white/[0.08] bg-[#191919] p-3.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-semibold text-[#F0F0EF]">{proj.name}</span>
                          <span className="rounded-md border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#9B9A97]">
                            Account: {proj.account_name || '—'}
                          </span>
                          <span className="rounded-md border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#9B9A97]">
                            {proj.location || 'azure'}
                          </span>
                        </div>
                        {proj.endpoint && (
                          <div className="mt-1 font-mono text-[10.5px] text-[#529CCA]">
                            {proj.endpoint}
                          </div>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${discMeta.cls}`}>
                          {discMeta.label}
                        </span>
                        {proj.public_network_access && (
                          <span className="rounded-md border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[10px] text-[#E6E6E5]">
                            Public Access: {proj.public_network_access}
                          </span>
                        )}
                      </div>
                    </div>

                    {proj.agent_discovery_note && (
                      <p className="mt-2 text-[11px] text-[#9B9A97]">{proj.agent_discovery_note}</p>
                    )}

                    {Array.isArray(proj.agents) && proj.agents.length > 0 && (
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {proj.agents.map((ag, idx) => (
                          <span
                            key={ag.id || ag.agent_guid || ag.name || idx}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-[#9A6DD7]/30 bg-[#312442] px-2 py-0.5 font-mono text-[10.5px] text-[#E6E6E5]"
                          >
                            <Bot className="h-3 w-3 text-[#9A6DD7]" />
                            <span>{ag.name || ag.id}</span>
                            {ag.model && <span className="text-[#9B9A97]">({ag.model})</span>}
                            {ag.kind && (
                              <span className="rounded bg-[#1F1829] px-1 py-0.2 text-[9.5px] text-[#FFA344]">
                                {ag.kind}
                              </span>
                            )}
                            {Array.isArray(ag.tools) && ag.tools.length > 0 && (
                              <span className="text-[9.5px] text-[#4DAB9A]">
                                {ag.tools.length} tool{ag.tools.length === 1 ? '' : 's'}
                              </span>
                            )}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </SectionCard>
      )}

      {/* 2. Azure Machine Learning */}
      {show('aml') && (
        <SectionCard
          id="surface-aml"
          title="Azure Machine Learning (Workspaces, Registries, Endpoints & Models)"
          subtitle="Inventory of AML workspaces, model registries, online/batch endpoints, deployments, data collection, and diagnostics."
          icon={Cpu}
          iconColor="text-[#529CCA]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {aml?.workspaces_with_diagnostics_count ?? 0}/{aml?.workspaces_count ?? 0} workspaces with diagnostics
            </span>
          }
        >
          {!aml ||
          ((aml.workspaces || []).length === 0 &&
            (aml.registries || []).length === 0 &&
            (aml.models || []).length === 0) ? (
            <EmptyNotice message="No Azure ML workspaces, registries, or model endpoints discovered in this subscription." />
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <div className="studio-well rounded-xl px-3 py-2">
                  <div className="text-[10.5px] text-[#9B9A97]">Workspaces / Registries</div>
                  <div className="mt-0.5 font-mono text-xs font-semibold text-[#F0F0EF] tabular-nums">
                    {aml.workspaces_count ?? 0} / {aml.registries_count ?? 0}
                  </div>
                </div>
                <div className="studio-well rounded-xl px-3 py-2">
                  <div className="text-[10.5px] text-[#9B9A97]">Online / Batch Endpoints</div>
                  <div className="mt-0.5 font-mono text-xs font-semibold text-[#F0F0EF] tabular-nums">
                    {aml.online_endpoints_count ?? 0} / {aml.batch_endpoints_count ?? 0}
                  </div>
                </div>
                <div className="studio-well rounded-xl px-3 py-2">
                  <div className="text-[10.5px] text-[#9B9A97]">Models / Jobs</div>
                  <div className="mt-0.5 font-mono text-xs font-semibold text-[#F0F0EF] tabular-nums">
                    {aml.models_count ?? 0} / {aml.jobs_count ?? 0}
                  </div>
                </div>
                <div className="studio-well rounded-xl px-3 py-2">
                  <div className="text-[10.5px] text-[#9B9A97]">Data Collection Active</div>
                  <div className="mt-0.5 font-mono text-xs font-semibold text-[#4DAB9A] tabular-nums">
                    {aml.data_collection_enabled_count ?? 0} / {aml.deployments_count ?? 0} deployments
                  </div>
                </div>
              </div>

              {(aml.workspaces || []).length > 0 && (
                <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase tracking-wide text-[#9B9A97]">
                      <tr>
                        <th className="px-3.5 py-2">Workspace</th>
                        <th className="px-3.5 py-2">Kind / Location</th>
                        <th className="px-3.5 py-2">Public Access</th>
                        <th className="px-3.5 py-2">Diagnostics</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                      {aml.workspaces.map((ws, idx) => (
                        <tr key={ws.id || ws.name || idx}>
                          <td className="px-3.5 py-2 font-semibold text-[#F0F0EF]">{ws.name}</td>
                          <td className="px-3.5 py-2 font-mono text-[11px] text-[#9B9A97]">
                            {ws.kind || 'Default'} · {ws.location || '—'}
                          </td>
                          <td className="px-3.5 py-2 font-mono text-[11px]">
                            {ws.public_network_access || '—'}
                          </td>
                          <td className="px-3.5 py-2">
                            <span
                              className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                                ws.diagnostic_settings_enabled
                                  ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                  : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                              }`}
                            >
                              {ws.diagnostic_settings_enabled ? 'Enabled' : 'Not configured'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {((aml.online_endpoints || []).length > 0 || (aml.models || []).length > 0) && (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="studio-well rounded-xl p-3">
                    <div className="text-[11px] font-semibold text-[#E6E6E5]">
                      Registered Models ({(aml.models || []).length})
                    </div>
                    {(aml.models || []).length === 0 ? (
                      <p className="mt-1.5 text-[11px] text-[#6E6D6A]">No registered models listed.</p>
                    ) : (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {aml.models.slice(0, 12).map((m, idx) => (
                          <span
                            key={m.id || m.name || idx}
                            className="rounded-md border border-white/[0.08] bg-[#202020] px-2 py-0.5 font-mono text-[10.5px] text-[#E6E6E5]"
                          >
                            {m.name}
                            {m.version ? `:${m.version}` : ''}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="studio-well rounded-xl p-3">
                    <div className="text-[11px] font-semibold text-[#E6E6E5]">
                      Online &amp; Batch Endpoints ({(aml.online_endpoints || []).length + (aml.batch_endpoints || []).length})
                    </div>
                    {(aml.online_endpoints || []).length + (aml.batch_endpoints || []).length === 0 ? (
                      <p className="mt-1.5 text-[11px] text-[#6E6D6A]">
                        No managed online or batch endpoints deployed (cost-guarded / idle).
                      </p>
                    ) : (
                      <div className="mt-2 space-y-1.5">
                        {[...(aml.online_endpoints || []), ...(aml.batch_endpoints || [])].map((ep, idx) => (
                          <div
                            key={ep.id || ep.name || idx}
                            className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#202020] px-2.5 py-1.5 text-[11px]"
                          >
                            <span className="font-mono font-semibold text-[#E6E6E5]">{ep.name}</span>
                            <span className="text-[#9B9A97]">{ep.auth_mode || ep.provisioning_state || 'Active'}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </SectionCard>
      )}

      {/* 3. Cognitive Services Breakdown & Usage by Identity */}
      {show('cognitive') && (
        <SectionCard
          id="surface-cognitive"
          title="Cognitive Services & Azure OpenAI Breakdown"
          subtitle="Account inventory by service kind, Monitor diagnostics coverage, and caller identity attribution."
          icon={Layers}
          iconColor="text-[#FFA344]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {cog?.total_accounts ?? 0} accounts
            </span>
          }
        >
          {!cog || (cog.total_accounts ?? 0) === 0 ? (
            <EmptyNotice message="No Cognitive Services or Azure OpenAI accounts discovered." />
          ) : (
            <div className="space-y-4">
              {cogKinds.length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {cogKinds.map(([kind, count]) => (
                    <span
                      key={kind}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.08] bg-[#252525] px-3 py-1.5 text-xs"
                    >
                      <span className="font-semibold text-[#F0F0EF]">{kind}</span>
                      <span className="rounded-md bg-[#161616] px-1.5 py-0.5 font-mono text-[10.5px] text-[#FFA344] tabular-nums">
                        {count}
                      </span>
                    </span>
                  ))}
                </div>
              )}

              {(cog.accounts_without_diagnostics || []).length > 0 && (
                <div className="rounded-xl border border-[#FFA344]/30 bg-[#2B211B] px-3.5 py-2.5 text-xs text-[#FFA344]">
                  <span className="font-semibold">Diagnostics missing on:</span>{' '}
                  <span className="font-mono text-[#E6E6E5]">
                    {cog.accounts_without_diagnostics.join(', ')}
                  </span>
                </div>
              )}

              <div className="studio-well rounded-xl p-3.5">
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-xs font-semibold text-[#F0F0EF]">
                    Usage by Identity (Activity &amp; Diagnostic Logs)
                  </span>
                  <span className="font-mono text-[10.5px] text-[#9B9A97] tabular-nums">
                    {(cog.usage_by_identity || []).length} records
                  </span>
                </div>
                {(cog.usage_by_identity || []).length === 0 ? (
                  <p className="text-[11px] text-[#9B9A97]">
                    No identity-attributed Cognitive Services calls found in the queried log window.
                  </p>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-white/[0.08] bg-[#191919]">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase text-[#9B9A97]">
                        <tr>
                          <th className="px-3 py-2">Account</th>
                          <th className="px-3 py-2">Caller Identity</th>
                          <th className="px-3 py-2">Caller IP</th>
                          <th className="px-3 py-2">Operations</th>
                          <th className="px-3 py-2 text-right">Calls</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                        {cog.usage_by_identity.slice(0, 12).map((u, idx) => (
                          <tr key={`${u.account_name}-${u.caller}-${idx}`}>
                            <td className="px-3 py-2 font-semibold">{u.account_name || '—'}</td>
                            <td className="px-3 py-2 font-mono text-[11px] text-[#529CCA]">
                              {u.caller || 'Unknown'}
                            </td>
                            <td className="px-3 py-2 font-mono text-[11px] text-[#9B9A97]">
                              {u.caller_ip || '—'}
                            </td>
                            <td className="px-3 py-2 font-mono text-[10.5px] text-[#9B9A97]">
                              {Array.isArray(u.operations) ? u.operations.slice(0, 3).join(', ') : u.operations || '—'}
                            </td>
                            <td className="px-3 py-2 text-right font-mono tabular-nums">
                              {u.call_count ?? 0}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}
        </SectionCard>
      )}

      {/* 4. Policy Compliance & Defender */}
      {show('policy') && (
        <SectionCard
          id="surface-policy"
          title="Azure Policy Compliance & Defender for AI"
          subtitle="Microsoft.PolicyInsights evaluation states and Microsoft Defender for Cloud plan status."
          icon={ShieldCheck}
          iconColor="text-[#4DAB9A]"
          badge={
            <span className={`rounded-full border px-2.5 py-0.5 text-[10.5px] font-semibold ${policyMeta.cls}`}>
              {policyMeta.label}
            </span>
          }
        >
          <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#191919] px-3.5 py-2.5 text-xs">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-[#529CCA]" />
              <span className="font-semibold text-[#F0F0EF]">{defenderPlanLabel}</span>
            </div>
            {defenderPricings.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {defenderPricings.map((p, idx) => (
                  <span
                    key={p.name || p.resource_type || idx}
                    className="rounded-md border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[10.5px] text-[#E6E6E5]"
                  >
                    {p.name || p.resource_type}: {p.pricing_tier || p.tier || 'Free'}
                  </span>
                ))}
              </div>
            ) : (
              <span className="font-mono text-[11px] text-[#9B9A97]">
                No Microsoft.Security/pricings rows returned
              </span>
            )}
          </div>

          {!policy || (policy.states || []).length === 0 ? (
            <EmptyNotice
              message={
                policy?.status === 'unavailable'
                  ? 'PolicyInsights query was unavailable for the active scope.'
                  : 'No policy compliance states returned for AI resources in this scope.'
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase text-[#9B9A97]">
                  <tr>
                    <th className="px-3.5 py-2">Resource</th>
                    <th className="px-3.5 py-2">Policy Definition / Assignment</th>
                    <th className="px-3.5 py-2">Compliance</th>
                    <th className="px-3.5 py-2 text-right">Evaluated</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                  {policy.states.slice(0, 20).map((st, idx) => {
                    const nonComp = String(st.compliance_state || '').toLowerCase() === 'noncompliant'
                    return (
                      <tr key={`${st.resource_id}-${st.policy_assignment_name}-${idx}`}>
                        <td className="px-3.5 py-2 font-semibold text-[#F0F0EF]">
                          {st.resource_name || st.resource_id || '—'}
                        </td>
                        <td className="px-3.5 py-2 text-[11px] text-[#9B9A97]">
                          {st.policy_assignment_name || st.policy_definition_name || '—'}
                        </td>
                        <td className="px-3.5 py-2">
                          <span
                            className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                              nonComp
                                ? 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
                                : 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                            }`}
                          >
                            {st.compliance_state || 'Unknown'}
                          </span>
                        </td>
                        <td className="px-3.5 py-2 text-right font-mono text-[10.5px] text-[#9B9A97]">
                          {formatDate(st.timestamp)}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      )}

      {/* 5. Tag-Based Shadow AI Governance */}
      {show('tags') && (
        <SectionCard
          id="surface-tags"
          title="Tag-Based Shadow AI Governance"
          subtitle="Detects AI and compute assets missing required governance tags (owner, agent, repo)."
          icon={Tag}
          iconColor="text-[#FFA344]"
          badge={
            <div className="flex flex-wrap items-center gap-1 rounded-xl border border-white/[0.08] bg-[#191919] p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setTagFilter('ALL')}
                className={`rounded-lg px-2.5 py-1 font-medium ${
                  tagFilter === 'ALL' ? 'bg-[#343433] text-[#F0F0EF]' : 'text-[#9B9A97]'
                }`}
              >
                All ({tagDetails.length})
              </button>
              <button
                type="button"
                onClick={() => setTagFilter('MISSING')}
                className={`rounded-lg px-2.5 py-1 font-medium ${
                  tagFilter === 'MISSING' ? 'bg-[#3F2A1D] text-[#FFA344]' : 'text-[#9B9A97]'
                }`}
              >
                Missing Tags ({missingTagDetails.length})
              </button>
              <button
                type="button"
                onClick={() => setTagFilter('SHADOW')}
                className={`rounded-lg px-2.5 py-1 font-medium ${
                  tagFilter === 'SHADOW' ? 'bg-[#3D2222] text-[#FF7369]' : 'text-[#9B9A97]'
                }`}
              >
                Untagged Shadow ({tagShadowDetails.length})
              </button>
            </div>
          }
        >
          {filteredTagDetails.length === 0 ? (
            <EmptyNotice message="No tag governance records match this filter." />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase text-[#9B9A97]">
                  <tr>
                    <th className="px-3.5 py-2">Asset</th>
                    <th className="px-3.5 py-2">owner</th>
                    <th className="px-3.5 py-2">agent</th>
                    <th className="px-3.5 py-2">repo</th>
                    <th className="px-3.5 py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                  {filteredTagDetails.map((row) => {
                    const missing = Array.isArray(row.missing_tags) ? row.missing_tags : []
                    return (
                      <tr
                        key={row.workload_id || row.name}
                        onClick={() => row.workload_id && onOpenXray?.(row.workload_id)}
                        className={row.workload_id ? 'cursor-pointer hover:bg-[#252525]/70' : ''}
                      >
                        <td className="px-3.5 py-2">
                          <div className="font-semibold text-[#F0F0EF]">{row.name}</div>
                          <div className="font-mono text-[10px] text-[#6E6D6A]">{row.resource_type}</div>
                        </td>
                        {[row.has_owner_tag, row.has_agent_tag, row.has_repo_tag].map((ok, i) => (
                          <td key={i} className="px-3.5 py-2">
                            {ok ? (
                              <CheckCircle2 className="h-3.5 w-3.5 text-[#4DAB9A]" />
                            ) : (
                              <ShieldAlert className="h-3.5 w-3.5 text-[#FFA344]" />
                            )}
                          </td>
                        ))}
                        <td className="px-3.5 py-2">
                          {row.is_tag_shadow ? (
                            <span className="rounded-full border border-[#FF7369]/30 bg-[#3D2222] px-2 py-0.5 text-[10px] font-semibold text-[#FF7369]">
                              Tag Shadow ({missing.join(', ')})
                            </span>
                          ) : missing.length > 0 ? (
                            <span className="rounded-full border border-[#FFA344]/30 bg-[#3F2A1D] px-2 py-0.5 text-[10px] font-semibold text-[#FFA344]">
                              Incomplete Tags ({missing.join(', ')})
                            </span>
                          ) : (
                            <span className="rounded-full border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 text-[10px] font-semibold text-[#4DAB9A]">
                              Tagged
                            </span>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      )}

      {/* 6. Runtime Network, Gateways, APIM & ACR */}
      {show('network') && (
        <SectionCard
          id="surface-network"
          title="Runtime Network, Gateways & Compute Surface"
          subtitle="Explicit deployment vs. telemetry coverage across Firewall, App Gateway, Private DNS, VNet Flow Logs, APIM, ACR, and Functions."
          icon={Network}
          iconColor="text-[#9A6DD7]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {apimAcr?.function_apps_count ?? 0} Functions · {(apimAcr?.apim_gateways || []).length} APIM · {(apimAcr?.container_registries || []).length} ACR
            </span>
          }
        >
          {networkComponents.length === 0 ? (
            <EmptyNotice message="Runtime network posture breakdown was not included in this scan snapshot." />
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
                {networkComponents.map(({ key, label, data }) => {
                  const meta = NETWORK_STATE_META[data.state] || NETWORK_STATE_META.not_deployed
                  return (
                    <div
                      key={key}
                      className="rounded-xl border border-white/[0.08] bg-[#191919] p-3.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-[#F0F0EF]">{label}</span>
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${meta.cls}`}>
                          {meta.label}
                        </span>
                      </div>
                      <div className="mt-2 flex items-center gap-3 font-mono text-[11px] text-[#E6E6E5] tabular-nums">
                        <span>Deployed: {data.deployed_count ?? 0}</span>
                        <span>·</span>
                        <span>24h events: {data.telemetry_events_24h ?? 0}</span>
                      </div>
                      {data.note && (
                        <p className="mt-1.5 text-[11px] leading-snug text-[#9B9A97]">{data.note}</p>
                      )}
                    </div>
                  )
                })}
              </div>

              {((apimAcr?.apim_gateways || []).length > 0 || (apimAcr?.container_registries || []).length > 0) && (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="studio-well rounded-xl p-3">
                    <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-[#F0F0EF]">
                      <Globe className="h-3.5 w-3.5 text-[#529CCA]" />
                      <span>APIM Gateways ({(apimAcr?.apim_gateways || []).length})</span>
                    </div>
                    {(apimAcr?.apim_gateways || []).map((gw, idx) => (
                      <div
                        key={gw.id || gw.name || idx}
                        className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-[#191919] px-2.5 py-1.5 text-[11px]"
                      >
                        <span className="font-semibold text-[#E6E6E5]">{gw.name}</span>
                        <span className="font-mono text-[#9B9A97]">
                          {(gw.ai_apis || gw.apis || []).length} APIs
                        </span>
                      </div>
                    ))}
                  </div>

                  <div className="studio-well rounded-xl p-3">
                    <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-[#F0F0EF]">
                      <Box className="h-3.5 w-3.5 text-[#4DAB9A]" />
                      <span>Container Registries ({(apimAcr?.container_registries || []).length})</span>
                    </div>
                    {(apimAcr?.container_registries || []).map((acr, idx) => (
                      <div
                        key={acr.id || acr.name || idx}
                        className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-[#191919] px-2.5 py-1.5 text-[11px]"
                      >
                        <span className="font-semibold text-[#E6E6E5]">{acr.name}</span>
                        <span className="font-mono text-[#9B9A97]">
                          {acr.sku || 'Basic'} {acr.admin_user_enabled ? '· Admin User ON' : ''}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </SectionCard>
      )}

      {/* 7. Activity Log Change Feed */}
      {show('activity') && (
        <SectionCard
          id="surface-activity"
          title="Azure Activity Log Change Feed"
          subtitle="Control-plane create/update, RBAC assignment, and network changes from ARM Activity Logs & AzureActivity."
          icon={History}
          iconColor="text-[#529CCA]"
          badge={
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#9B9A97]">
                Source: {activitySource}
              </span>
              <input
                type="text"
                value={activityFilter}
                onChange={(e) => setActivityFilter(e.target.value)}
                placeholder="Filter operations or caller…"
                aria-label="Filter activity log events"
                className="rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none"
              />
            </div>
          }
        >
          {filteredActivity.length === 0 ? (
            <EmptyNotice
              message={
                activitySource === 'none'
                  ? 'No Activity Log events captured (no events in window or Activity Log export inactive).'
                  : 'No Activity Log events match the current filter.'
              }
            />
          ) : (
            <div className="max-h-[400px] overflow-auto rounded-xl border border-white/[0.08] bg-[#191919]">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase text-[#9B9A97]">
                  <tr>
                    <th className="px-3.5 py-2">Time</th>
                    <th className="px-3.5 py-2">Operation</th>
                    <th className="px-3.5 py-2">Resource</th>
                    <th className="px-3.5 py-2">Caller</th>
                    <th className="px-3.5 py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                  {filteredActivity.slice(0, 40).map((ev, idx) => (
                    <tr key={ev.event_id || idx}>
                      <td className="whitespace-nowrap px-3.5 py-2 font-mono text-[10.5px] text-[#9B9A97]">
                        {formatDate(ev.timestamp)}
                      </td>
                      <td className="px-3.5 py-2 font-mono text-[11px] text-[#529CCA]">
                        {ev.operation_name || '—'}
                      </td>
                      <td className="px-3.5 py-2">
                        <div className="font-semibold text-[#F0F0EF]">{ev.resource_name || '—'}</div>
                        <div className="font-mono text-[10px] text-[#6E6D6A]">{ev.resource_provider}</div>
                      </td>
                      <td className="px-3.5 py-2 font-mono text-[11px] text-[#9B9A97]">
                        {ev.caller || '—'}
                      </td>
                      <td className="px-3.5 py-2 font-mono text-[10.5px]">{ev.status || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      )}
    </div>
  )
}
