import React, { useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  Bot,
  Box,
  CheckCircle2,
  Cpu,
  CreditCard,
  Database,
  GitBranch,
  Globe,
  HardDrive,
  History,
  KeyRound,
  Layers,
  Link2,
  Lock,
  Network,
  Radio,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Tag,
  Terminal,
  WifiOff,
} from 'lucide-react'

const SECTION_FILTERS = [
  { key: 'ALL', label: 'All Surfaces' },
  { key: 'foundry', label: 'Foundry' },
  { key: 'aml', label: 'Azure ML' },
  { key: 'cognitive', label: 'Cognitive Services' },
  { key: 'data_secrets', label: 'Data, Secrets & Platforms' },
  { key: 'secops', label: 'Alerts, Cost & Repos' },
  { key: 'policy', label: 'Policy & Defender' },
  { key: 'tags', label: 'Tag Shadow AI' },
  { key: 'network', label: 'Network, APIM & Compute' },
  { key: 'telemetry', label: 'Collector Telemetry' },
  { key: 'boundaries', label: 'Above-Reader Boundaries' },
  { key: 'activity', label: 'Activity Feed' },
]

const FALLBACK_ABOVE_READER_BOUNDARIES = [
  {
    surface: 'Copilot Studio / Power Platform / Power Automate / Agent 365',
    cloud: 'azure',
    required_permission: 'Power Platform / M365 Admin API',
    reader_boundary: 'Outside ARM Reader scope; requires tenant Power Platform or M365 Admin roles.',
  },
  {
    surface: 'Microsoft Purview DSPM for AI (data-plane)',
    cloud: 'azure',
    required_permission: 'Purview Data Reader',
    reader_boundary: 'ARM Microsoft.Purview/accounts posture is inventoried; data-plane DSPM requires Purview Data Reader.',
  },
  {
    surface: 'GKE Pod & Container Runtime Inspection',
    cloud: 'gcp',
    required_permission: 'In-cluster Kubernetes RBAC',
    reader_boundary: 'GKE clusters are discovered via Cloud Asset Inventory; pods require in-cluster Kubernetes RBAC.',
  },
  {
    surface: 'Gemini for Google Workspace',
    cloud: 'gcp',
    required_permission: 'Google Workspace Admin SDK',
    reader_boundary: 'Outside GCP project/folder Viewer scope; requires Workspace domain delegation.',
  },
]

const TELEMETRY_STATUS_META = {
  ok: { label: 'ok', cls: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]' },
  empty: { label: 'empty', cls: 'border-white/[0.12] bg-[#252525] text-[#9B9A97]' },
  table_not_present: {
    label: 'table_not_present',
    cls: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
  },
  error: { label: 'error', cls: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]' },
  skipped: { label: 'skipped', cls: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]' },
}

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
  const [telemetryStatusFilter, setTelemetryStatusFilter] = useState('ALL')
  const [capabilities, setCapabilities] = useState(null)

  useEffect(() => {
    setSection(initialSection || 'ALL')
  }, [initialSection])

  useEffect(() => {
    let cancelled = false
    fetch('/api/capabilities')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled && data) setCapabilities(data)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [])

  const foundry = posture?.foundry_posture || null
  const aml = posture?.aml_posture || null
  const cog = posture?.cognitive_services_posture || null
  const dataSecrets = posture?.data_and_secrets_posture || null
  const secOps = posture?.security_ops_posture || null
  const policy = posture?.policy_compliance || null
  const activityFeed = Array.isArray(posture?.activity_feed) ? posture.activity_feed : []
  const activitySource = posture?.activity_feed_source || 'none'
  const tagGov = posture?.tag_governance || null
  const net = posture?.runtime_network_posture || null
  const apimAcr = posture?.apim_and_acr_posture || null
  const collectorErrors = Array.isArray(posture?.collector_errors) ? posture.collector_errors : []
  const collectorTelemetry = Array.isArray(posture?.collector_telemetry) ? posture.collector_telemetry : []

  const keyVaults = Array.isArray(dataSecrets?.key_vaults) ? dataSecrets.key_vaults : []
  const storageAccounts = Array.isArray(dataSecrets?.storage_accounts) ? dataSecrets.storage_accounts : []
  const dataStores = Array.isArray(dataSecrets?.data_stores) ? dataSecrets.data_stores : []
  const appInsights = Array.isArray(dataSecrets?.app_insights_components)
    ? dataSecrets.app_insights_components
    : []
  const eventGrids = Array.isArray(dataSecrets?.event_grid_topics) ? dataSecrets.event_grid_topics : []
  const aiConnections = Array.isArray(dataSecrets?.ai_connections) ? dataSecrets.ai_connections : []
  const purviewAccounts = Array.isArray(dataSecrets?.purview_accounts) ? dataSecrets.purview_accounts : []
  const databricksWorkspaces = Array.isArray(dataSecrets?.databricks_workspaces)
    ? dataSecrets.databricks_workspaces
    : []
  const synapseWorkspaces = Array.isArray(dataSecrets?.synapse_workspaces)
    ? dataSecrets.synapse_workspaces
    : []
  const totalDataSecretsCount =
    keyVaults.length +
    storageAccounts.length +
    dataStores.length +
    appInsights.length +
    eventGrids.length +
    aiConnections.length +
    purviewAccounts.length +
    databricksWorkspaces.length +
    synapseWorkspaces.length

  const nsgs = Array.isArray(net?.nsgs) ? net.nsgs : []
  const computeApps = Array.isArray(apimAcr?.compute_apps) ? apimAcr.compute_apps : []
  const functionApps = Array.isArray(apimAcr?.function_apps)
    ? apimAcr.function_apps
    : computeApps.filter((app) => app.is_function_app)
  const apimGateways = Array.isArray(apimAcr?.apim_gateways) ? apimAcr.apim_gateways : []
  const botServices = Array.isArray(apimAcr?.bot_services) ? apimAcr.bot_services : []
  const logicApps = Array.isArray(apimAcr?.logic_apps) ? apimAcr.logic_apps : []
  const containerInstances = Array.isArray(apimAcr?.container_instances) ? apimAcr.container_instances : []

  const defenderAlerts = Array.isArray(secOps?.defender_alerts) ? secOps.defender_alerts : []
  const sentinelIncidents = Array.isArray(secOps?.sentinel_incidents) ? secOps.sentinel_incidents : []
  const costMgmt = secOps?.cost_management || null
  const costByAsset =
    Array.isArray(posture?.cost_by_asset) && posture.cost_by_asset.length > 0
      ? posture.cost_by_asset
      : Array.isArray(costMgmt?.by_asset)
        ? costMgmt.by_asset
        : []
  const totalActualCost30d =
    typeof posture?.total_actual_cost_30d === 'number'
      ? posture.total_actual_cost_30d
      : typeof costMgmt?.total_ai_spend_30d === 'number'
        ? costMgmt.total_ai_spend_30d
        : null
  const repoScan = secOps?.repo_scan || null
  const aboveReaderBoundaries =
    Array.isArray(capabilities?.out_of_scope_above_reader) &&
    capabilities.out_of_scope_above_reader.length > 0
      ? capabilities.out_of_scope_above_reader
      : FALLBACK_ABOVE_READER_BOUNDARIES

  const telemetrySummary = useMemo(() => {
    const counts = { ok: 0, empty: 0, table_not_present: 0, error: 0, skipped: 0 }
    let totalMs = 0
    for (const row of collectorTelemetry) {
      const st = String(row.status || 'ok')
      if (counts[st] !== undefined) counts[st] += 1
      totalMs += Number(row.duration_ms || 0)
    }
    return { counts, totalMs: Math.round(totalMs) }
  }, [collectorTelemetry])

  const filteredTelemetry = useMemo(() => {
    if (telemetryStatusFilter === 'ALL') return collectorTelemetry
    return collectorTelemetry.filter((row) => String(row.status || '') === telemetryStatusFilter)
  }, [collectorTelemetry, telemetryStatusFilter])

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
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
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
          onClick={() => setSection('data_secrets')}
          className="studio-kpi studio-kpi-mint flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#4DAB9A]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Data &amp; Secrets</span>
            <Database className="h-4 w-4 text-[#4DAB9A]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {keyVaults.length + dataStores.length + storageAccounts.length}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">stores</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {keyVaults.length} KV · {dataStores.length} DB · {aiConnections.length} AI conn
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
          onClick={() => setSection('telemetry')}
          className="studio-kpi studio-kpi-rose flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#FF7369]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Network &amp; Telemetry</span>
            <Network className="h-4 w-4 text-[#FF7369]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {collectorTelemetry.length || activityFeed.length}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">
                {collectorTelemetry.length > 0 ? 'queries' : 'audit events'}
              </span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {net?.vnets_count ?? 0} VNets · {nsgs.length || net?.nsgs_count || 0} NSGs · {functionApps.length || apimAcr?.function_apps_count || 0} Fn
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

      {/* 4. Data, Secrets & Storage Posture */}
      {show('data_secrets') && (
        <SectionCard
          id="surface-data-secrets"
          title="Data, Secrets & Storage Posture"
          subtitle="ARM control-plane posture for Key Vaults, PostgreSQL Flexible / Cosmos DB, Storage Accounts, App Insights, Event Grid, and Foundry/AML Connections (metadata only)."
          icon={Database}
          iconColor="text-[#4DAB9A]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {keyVaults.length} KV · {dataStores.length} DB · {storageAccounts.length} Storage · {aiConnections.length} Connections
            </span>
          }
        >
          {totalDataSecretsCount === 0 ? (
            <EmptyNotice message="No Key Vault, database, storage account, Application Insights, Event Grid, or AI connection records captured in this snapshot." />
          ) : (
            <div className="space-y-4">
              {/* Key Vaults & Data Stores */}
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                <div className="studio-well rounded-xl p-3.5">
                  <div className="mb-2.5 flex items-center justify-between gap-2 text-xs font-semibold text-[#F0F0EF]">
                    <span className="inline-flex items-center gap-1.5">
                      <KeyRound className="h-3.5 w-3.5 text-[#FFA344]" />
                      <span>Key Vaults ({keyVaults.length})</span>
                    </span>
                    <span className="font-mono text-[10px] text-[#9B9A97]">Reader reads ARM props only</span>
                  </div>
                  {keyVaults.length === 0 ? (
                    <p className="text-[11px] text-[#9B9A97]">No Key Vaults discovered in scope.</p>
                  ) : (
                    <div className="space-y-2">
                      {keyVaults.map((kv, idx) => {
                        const peCount = Array.isArray(kv.private_endpoint_connections)
                          ? kv.private_endpoint_connections.length
                          : 0
                        return (
                          <div
                            key={kv.id || kv.name || idx}
                            className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div>
                                <span className="font-semibold text-[#F0F0EF]">{kv.name}</span>
                                <span className="ml-2 font-mono text-[10px] text-[#9B9A97]">
                                  {kv.location || 'azure'} · {kv.sku || 'standard'}
                                </span>
                              </div>
                              <div className="flex flex-wrap gap-1">
                                <span
                                  className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                    kv.enable_rbac_authorization
                                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                      : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                  }`}
                                >
                                  {kv.enable_rbac_authorization ? 'RBAC Auth' : 'Access Policy'}
                                </span>
                                <span
                                  className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                    kv.enable_purge_protection
                                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                      : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                  }`}
                                >
                                  Purge Prot: {kv.enable_purge_protection ? 'ON' : 'OFF'}
                                </span>
                                <span
                                  className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                    kv.diagnostic_settings_enabled
                                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                      : 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
                                  }`}
                                >
                                  Diag: {kv.diagnostic_settings_enabled ? 'ON' : 'OFF'}
                                </span>
                              </div>
                            </div>
                            <div className="mt-1.5 flex flex-wrap items-center gap-3 font-mono text-[10px] text-[#9B9A97]">
                              <span>Public: {kv.public_network_access || 'Enabled'}</span>
                              <span>Soft Delete: {kv.enable_soft_delete ? 'ON' : 'OFF'}</span>
                              <span>PE: {peCount}</span>
                              {kv.vault_uri && <span className="truncate text-[#529CCA]">{kv.vault_uri}</span>}
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>

                <div className="studio-well rounded-xl p-3.5">
                  <div className="mb-2.5 flex items-center justify-between gap-2 text-xs font-semibold text-[#F0F0EF]">
                    <span className="inline-flex items-center gap-1.5">
                      <Database className="h-3.5 w-3.5 text-[#529CCA]" />
                      <span>PostgreSQL Flexible &amp; Cosmos DB ({dataStores.length})</span>
                    </span>
                    <span className="font-mono text-[10px] text-[#9B9A97]">Auth &amp; transport posture</span>
                  </div>
                  {dataStores.length === 0 ? (
                    <p className="text-[11px] text-[#9B9A97]">No PostgreSQL Flexible or Cosmos DB accounts discovered.</p>
                  ) : (
                    <div className="space-y-2">
                      {dataStores.map((ds, idx) => (
                        <div
                          key={ds.id || ds.name || idx}
                          className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <span className="font-semibold text-[#F0F0EF]">{ds.name}</span>
                              <span className="ml-2 rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] text-[#529CCA]">
                                {ds.store_type === 'postgresql_flexible'
                                  ? 'PostgreSQL Flexible'
                                  : ds.store_type === 'cosmosdb'
                                    ? 'Cosmos DB'
                                    : ds.store_type || 'Data Store'}
                              </span>
                            </div>
                            <div className="flex flex-wrap gap-1">
                              <span
                                className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                  ds.entra_auth_enabled
                                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                    : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                }`}
                              >
                                Entra: {ds.entra_auth_enabled ? 'ON' : 'OFF'}
                              </span>
                              <span
                                className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                  ds.local_auth_disabled
                                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                    : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                }`}
                              >
                                {ds.local_auth_disabled ? 'Local Auth Disabled' : 'Local Auth Active'}
                              </span>
                              <span
                                className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                  ds.diagnostic_settings_enabled
                                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                    : 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
                                }`}
                              >
                                Diag: {ds.diagnostic_settings_enabled ? 'ON' : 'OFF'}
                              </span>
                            </div>
                          </div>
                          <div className="mt-1.5 flex flex-wrap items-center gap-3 font-mono text-[10px] text-[#9B9A97]">
                            <span>{ds.sku || '—'}{ds.version ? ` (v${ds.version})` : ''}</span>
                            <span>Public: {ds.public_network_access || '—'}</span>
                            <span>SSL: {ds.ssl_enforcement || '—'}</span>
                            <span>{ds.location || 'azure'}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Storage Accounts */}
              {storageAccounts.length > 0 && (
                <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
                  <div className="flex items-center justify-between border-b border-white/[0.08] bg-[#151515] px-3.5 py-2 text-xs font-semibold text-[#F0F0EF]">
                    <span className="inline-flex items-center gap-1.5">
                      <HardDrive className="h-3.5 w-3.5 text-[#9A6DD7]" />
                      <span>Storage Accounts ({storageAccounts.length})</span>
                    </span>
                    <span className="font-mono text-[10px] text-[#9B9A97]">ARM blob/shared-key/TLS settings</span>
                  </div>
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/[0.08] bg-[#151515] text-[10px] uppercase text-[#9B9A97]">
                      <tr>
                        <th className="px-3.5 py-2">Account</th>
                        <th className="px-3.5 py-2">Public Blob</th>
                        <th className="px-3.5 py-2">Shared Key</th>
                        <th className="px-3.5 py-2">Public Net</th>
                        <th className="px-3.5 py-2">TLS / HTTPS</th>
                        <th className="px-3.5 py-2">PE / Diag</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                      {storageAccounts.map((st, idx) => {
                        const peCount = Array.isArray(st.private_endpoint_connections)
                          ? st.private_endpoint_connections.length
                          : 0
                        return (
                          <tr key={st.id || st.name || idx}>
                            <td className="px-3.5 py-2">
                              <div className="font-semibold text-[#F0F0EF]">{st.name}</div>
                              <div className="font-mono text-[10px] text-[#9B9A97]">
                                {st.location || 'azure'} · {st.sku || 'Standard_LRS'}
                              </div>
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px]">
                              <span
                                className={
                                  st.allow_blob_public_access
                                    ? 'text-[#FF7369]'
                                    : 'text-[#4DAB9A]'
                                }
                              >
                                {st.allow_blob_public_access ? 'Allowed' : 'Disabled'}
                              </span>
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px]">
                              <span
                                className={
                                  st.allow_shared_key_access
                                    ? 'text-[#FFA344]'
                                    : 'text-[#4DAB9A]'
                                }
                              >
                                {st.allow_shared_key_access ? 'Enabled' : 'Entra-only'}
                              </span>
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px] text-[#E6E6E5]">
                              {st.public_network_access || '—'}
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px] text-[#9B9A97]">
                              {st.minimum_tls_version || '—'} · {st.https_only ? 'HTTPS' : 'HTTP allowed'}
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px]">
                              <span className="text-[#E6E6E5]">{peCount} PE</span>
                              <span className="mx-1 text-[#6E6D6A]">·</span>
                              <span
                                className={
                                  st.diagnostic_settings_enabled ? 'text-[#4DAB9A]' : 'text-[#FF7369]'
                                }
                              >
                                Diag {st.diagnostic_settings_enabled ? 'ON' : 'OFF'}
                              </span>
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              {/* App Insights & Event Grid */}
              {(appInsights.length > 0 || eventGrids.length > 0) && (
                <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-[#F0F0EF]">
                      <Activity className="h-3.5 w-3.5 text-[#529CCA]" />
                      <span>Application Insights ({appInsights.length})</span>
                    </div>
                    {appInsights.length === 0 ? (
                      <p className="text-[11px] text-[#9B9A97]">No Application Insights components in scope.</p>
                    ) : (
                      <div className="space-y-2">
                        {appInsights.map((ai, idx) => (
                          <div
                            key={ai.id || ai.name || idx}
                            className="rounded-lg border border-white/[0.06] bg-[#191919] px-3 py-2 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-semibold text-[#F0F0EF]">{ai.name}</span>
                              <span
                                className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                  ai.disable_local_auth
                                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                    : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                }`}
                              >
                                {ai.disable_local_auth ? 'Entra Ingestion' : 'Instrumentation Key Allowed'}
                              </span>
                            </div>
                            <div className="mt-1 flex flex-wrap gap-3 font-mono text-[10px] text-[#9B9A97]">
                              <span>{ai.workspace_resource_id ? 'Workspace-backed' : 'Classic'}</span>
                              <span>Retention: {ai.retention_in_days ?? '—'}d</span>
                              <span>Sampling: {ai.sampling_percentage ?? 100}%</span>
                              <span>Ingest Public: {ai.public_network_access_for_ingestion || '—'}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-[#F0F0EF]">
                      <Radio className="h-3.5 w-3.5 text-[#9A6DD7]" />
                      <span>Event Grid System &amp; Custom Topics ({eventGrids.length})</span>
                    </div>
                    {eventGrids.length === 0 ? (
                      <p className="text-[11px] text-[#9B9A97]">No Event Grid topics discovered in scope.</p>
                    ) : (
                      <div className="space-y-2">
                        {eventGrids.map((eg, idx) => (
                          <div
                            key={eg.id || eg.name || idx}
                            className="rounded-lg border border-white/[0.06] bg-[#191919] px-3 py-2 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-semibold text-[#F0F0EF]">{eg.name}</span>
                              <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] text-[#9B9A97]">
                                {eg.topic_type || eg.topic_kind || 'Topic'}
                              </span>
                            </div>
                            <div className="mt-1 flex flex-wrap gap-3 font-mono text-[10px] text-[#9B9A97]">
                              <span>Public: {eg.public_network_access || '—'}</span>
                              <span>Local Auth Disabled: {eg.disable_local_auth ? 'true' : 'false'}</span>
                              <span>{eg.location || 'azure'}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Foundry & AML Connections */}
              <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#151515] px-3.5 py-2 text-xs font-semibold text-[#F0F0EF]">
                  <span className="inline-flex items-center gap-1.5">
                    <Link2 className="h-3.5 w-3.5 text-[#529CCA]" />
                    <span>Foundry &amp; AML Connections ({aiConnections.length})</span>
                  </span>
                  <span className="font-mono text-[10px] text-[#4DAB9A]">
                    Metadata only · zero secret values read
                  </span>
                </div>
                {aiConnections.length === 0 ? (
                  <p className="px-3.5 py-3 text-[11px] text-[#9B9A97]">
                    No Microsoft Foundry or Azure ML connections discovered.
                  </p>
                ) : (
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/[0.08] bg-[#151515] text-[10px] uppercase text-[#9B9A97]">
                      <tr>
                        <th className="px-3.5 py-2">Connection</th>
                        <th className="px-3.5 py-2">Parent</th>
                        <th className="px-3.5 py-2">Category</th>
                        <th className="px-3.5 py-2">Target</th>
                        <th className="px-3.5 py-2">Auth</th>
                        <th className="px-3.5 py-2">Scope</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                      {aiConnections.map((conn, idx) => {
                        const isAad = String(conn.auth_type || '').toUpperCase() === 'AAD'
                        return (
                          <tr key={conn.id || `${conn.parent_name}-${conn.name}-${idx}`}>
                            <td className="px-3.5 py-2 font-semibold text-[#F0F0EF]">{conn.name}</td>
                            <td className="px-3.5 py-2 font-mono text-[11px] text-[#9B9A97]">
                              {conn.parent_name || '—'}
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[11px] text-[#529CCA]">
                              {conn.category || '—'}
                            </td>
                            <td className="max-w-[260px] truncate px-3.5 py-2 font-mono text-[10.5px] text-[#E6E6E5]">
                              {conn.target || '—'}
                            </td>
                            <td className="px-3.5 py-2">
                              <span
                                className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                                  isAad
                                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                    : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                }`}
                              >
                                {conn.auth_type || 'Unknown'}
                              </span>
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px] text-[#9B9A97]">
                              {conn.is_shared_to_all ? 'Shared to All' : 'Scoped'}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                )}
              </div>

              {/* Expanded Data & Analytics Platforms: Purview, Databricks & Synapse */}
              {(purviewAccounts.length > 0 ||
                databricksWorkspaces.length > 0 ||
                synapseWorkspaces.length > 0) && (
                <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
                  {/* Microsoft Purview */}
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center justify-between gap-2 text-xs font-semibold text-[#F0F0EF]">
                      <span>Microsoft Purview ({purviewAccounts.length})</span>
                      <span className="font-mono text-[9.5px] text-[#FFA344]">ARM Reader Only</span>
                    </div>
                    {purviewAccounts.length === 0 ? (
                      <p className="text-[11px] text-[#9B9A97]">No Purview accounts discovered.</p>
                    ) : (
                      <div className="space-y-2">
                        {purviewAccounts.map((pv, idx) => (
                          <div
                            key={pv.id || pv.name || idx}
                            className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1.5">
                              <span className="font-semibold text-[#F0F0EF]">{pv.name}</span>
                              <span
                                className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                  pv.diagnostic_settings_enabled
                                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                    : 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
                                }`}
                              >
                                Diag: {pv.diagnostic_settings_enabled ? 'ON' : 'OFF'}
                              </span>
                            </div>
                            <div className="mt-1 font-mono text-[10px] text-[#9B9A97]">
                              Public: {pv.public_network_access || '—'} · {pv.location || 'azure'}
                            </div>
                            <p className="mt-1 text-[10px] leading-snug text-[#FFA344]">
                              {pv.note || 'DSPM for AI data-plane requires Purview Data Reader.'}
                            </p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Azure Databricks */}
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center justify-between gap-2 text-xs font-semibold text-[#F0F0EF]">
                      <span>Azure Databricks ({databricksWorkspaces.length})</span>
                      <span className="font-mono text-[9.5px] text-[#9B9A97]">VNet / No-Public-IP</span>
                    </div>
                    {databricksWorkspaces.length === 0 ? (
                      <p className="text-[11px] text-[#9B9A97]">No Databricks workspaces discovered.</p>
                    ) : (
                      <div className="space-y-2">
                        {databricksWorkspaces.map((dbw, idx) => (
                          <div
                            key={dbw.id || dbw.name || idx}
                            className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1.5">
                              <span className="font-semibold text-[#F0F0EF]">{dbw.name}</span>
                              <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] text-[#529CCA]">
                                {dbw.sku || 'standard'}
                              </span>
                            </div>
                            <div className="mt-1 flex flex-wrap gap-2 font-mono text-[10px] text-[#9B9A97]">
                              <span>NoPublicIP: {dbw.enable_no_public_ip ? 'true' : 'false'}</span>
                              <span>Public: {dbw.public_network_access || '—'}</span>
                              <span>NSG Rules: {dbw.required_nsg_rules || '—'}</span>
                            </div>
                            {dbw.workspace_url && (
                              <div className="mt-1 truncate font-mono text-[10px] text-[#529CCA]">
                                {dbw.workspace_url}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Azure Synapse */}
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center justify-between gap-2 text-xs font-semibold text-[#F0F0EF]">
                      <span>Azure Synapse ({synapseWorkspaces.length})</span>
                      <span className="font-mono text-[9.5px] text-[#9B9A97]">Managed VNet</span>
                    </div>
                    {synapseWorkspaces.length === 0 ? (
                      <p className="text-[11px] text-[#9B9A97]">No Synapse workspaces discovered.</p>
                    ) : (
                      <div className="space-y-2">
                        {synapseWorkspaces.map((syn, idx) => (
                          <div
                            key={syn.id || syn.name || idx}
                            className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1.5">
                              <span className="font-semibold text-[#F0F0EF]">{syn.name}</span>
                              <span
                                className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                  syn.managed_virtual_network
                                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                    : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                }`}
                              >
                                {syn.managed_virtual_network ? 'Managed VNet' : 'No Managed VNet'}
                              </span>
                            </div>
                            <div className="mt-1 flex flex-wrap gap-2 font-mono text-[10px] text-[#9B9A97]">
                              <span>Public: {syn.public_network_access || '—'}</span>
                              <span>Diag: {syn.diagnostic_settings_enabled ? 'ON' : 'OFF'}</span>
                              <span>{syn.location || 'azure'}</span>
                            </div>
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

      {/* 4b. Security Alerts, Sentinel Incidents, Cost & Repo Scanner */}
      {show('secops') && (
        <SectionCard
          id="surface-secops"
          title="Security Alerts, Cost Attribution & Repo Scanner"
          subtitle="Defender alerts, Sentinel incidents, Cost Management 30d spend per asset, and read-only Bicep / Terraform / GitHub / Azure DevOps IaC coverage."
          icon={ShieldAlert}
          iconColor="text-[#FF7369]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {defenderAlerts.length} Defender · {sentinelIncidents.length} Sentinel ·{' '}
              {totalActualCost30d !== null
                ? `${Number(totalActualCost30d).toFixed(2)} ${costMgmt?.currency || 'USD'} (30d)`
                : `${costByAsset.length} cost rows`}
            </span>
          }
        >
          <div className="space-y-4">
            {/* Defender Alerts & Sentinel Incidents */}
            <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
              <div className="studio-well rounded-xl p-3.5">
                <div className="mb-2 flex items-center justify-between text-xs font-semibold text-[#F0F0EF]">
                  <span>Microsoft Defender Alerts ({defenderAlerts.length})</span>
                  <span className="font-mono text-[10px] text-[#9B9A97]">ARM / SecurityAlert</span>
                </div>
                {defenderAlerts.length === 0 ? (
                  <p className="text-[11px] text-[#9B9A97]">No active Defender alerts returned in scope.</p>
                ) : (
                  <div className="max-h-[240px] space-y-2 overflow-auto">
                    {defenderAlerts.slice(0, 15).map((al, idx) => (
                      <div
                        key={al.id || al.name || idx}
                        className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-[#F0F0EF]">
                            {al.alert_display_name || al.name || 'Security Alert'}
                          </span>
                          <span className="rounded-full border border-[#FF7369]/30 bg-[#3D2222] px-2 py-0.5 font-mono text-[9.5px] font-semibold text-[#FF7369]">
                            {al.severity || 'Alert'} · {al.status || 'Active'}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap gap-2 font-mono text-[10px] text-[#9B9A97]">
                          <span>{al.compromised_entity || al.resource_id || '—'}</span>
                          {al.product_name && <span>· {al.product_name}</span>}
                          {al.time_generated_utc && <span>· {formatDate(al.time_generated_utc)}</span>}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="studio-well rounded-xl p-3.5">
                <div className="mb-2 flex items-center justify-between text-xs font-semibold text-[#F0F0EF]">
                  <span>Microsoft Sentinel Incidents ({sentinelIncidents.length})</span>
                  <span className="font-mono text-[10px] text-[#9B9A97]">SecurityIncident</span>
                </div>
                {sentinelIncidents.length === 0 ? (
                  <p className="text-[11px] text-[#9B9A97]">No Sentinel incidents returned in LAW window.</p>
                ) : (
                  <div className="max-h-[240px] space-y-2 overflow-auto">
                    {sentinelIncidents.slice(0, 15).map((inc, idx) => (
                      <div
                        key={inc.incident_number || inc.title || idx}
                        className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-[#F0F0EF]">
                            {inc.incident_number ? `#${inc.incident_number} ` : ''}
                            {inc.title || 'Incident'}
                          </span>
                          <span className="rounded-full border border-[#FFA344]/30 bg-[#3F2A1D] px-2 py-0.5 font-mono text-[9.5px] font-semibold text-[#FFA344]">
                            {inc.severity || 'Medium'} · {inc.status || 'Active'}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap gap-2 font-mono text-[10px] text-[#9B9A97]">
                          {inc.owner && <span>Owner: {inc.owner}</span>}
                          <span>Alerts: {Array.isArray(inc.alert_ids) ? inc.alert_ids.length : 0}</span>
                          {inc.time_generated_utc && <span>· {formatDate(inc.time_generated_utc)}</span>}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* Per-Asset 30d Actual Spend */}
            <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#151515] px-3.5 py-2 text-xs font-semibold text-[#F0F0EF]">
                <span className="inline-flex items-center gap-1.5">
                  <CreditCard className="h-3.5 w-3.5 text-[#4DAB9A]" />
                  <span>Per-Asset 30d Actual Spend ({costByAsset.length})</span>
                </span>
                <span className="font-mono text-[10px] text-[#9B9A97]">
                  Status: {costMgmt?.status || 'not_queried'}
                  {costMgmt?.total_subscription_spend_30d !== undefined &&
                  costMgmt?.total_subscription_spend_30d !== null
                    ? ` · Sub 30d: ${Number(costMgmt.total_subscription_spend_30d).toFixed(2)} ${costMgmt.currency || 'USD'}`
                    : ''}
                  {costMgmt?.fallback_estimated_ai_spend
                    ? ` · Fallback Est: ${costMgmt.fallback_estimated_ai_spend}`
                    : ''}
                </span>
              </div>
              {costByAsset.length === 0 ? (
                <p className="px-3.5 py-3 text-[11px] text-[#9B9A97]">
                  {costMgmt?.note ||
                    'No per-asset Cost Management rows returned in this snapshot.'}
                </p>
              ) : (
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-white/[0.08] bg-[#151515] text-[10px] uppercase text-[#9B9A97]">
                    <tr>
                      <th className="px-3.5 py-2">Asset</th>
                      <th className="px-3.5 py-2">Service</th>
                      <th className="px-3.5 py-2">Scope / RG</th>
                      <th className="px-3.5 py-2">Source</th>
                      <th className="px-3.5 py-2 text-right">30d Actual</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                    {costByAsset.slice(0, 20).map((row, idx) => (
                      <tr key={row.resource_id || `${row.asset_name}-${idx}`}>
                        <td className="px-3.5 py-2 font-semibold text-[#F0F0EF]">
                          {row.asset_name || row.resource_id || '—'}
                        </td>
                        <td className="px-3.5 py-2 font-mono text-[11px] text-[#529CCA]">
                          {row.service_name || '—'}
                        </td>
                        <td className="px-3.5 py-2 font-mono text-[10.5px] text-[#9B9A97]">
                          {row.resource_group || '—'}
                        </td>
                        <td className="px-3.5 py-2 font-mono text-[10.5px] text-[#9B9A97]">
                          {row.source || 'cost_management'}
                        </td>
                        <td className="px-3.5 py-2 text-right font-mono tabular-nums text-[#4DAB9A]">
                          {Number(row.actual_cost_30d ?? 0).toFixed(2)} {row.currency || 'USD'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            {/* Repo & IaC Scanner */}
            <div className="studio-well rounded-xl p-3.5">
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-[#F0F0EF]">
                <span className="inline-flex items-center gap-1.5">
                  <GitBranch className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>Repo &amp; IaC Scanner Coverage</span>
                </span>
                <span className="font-mono text-[10px] text-[#9B9A97]">
                  Status: {repoScan?.status || 'not_run'}
                </span>
              </div>
              {!repoScan ? (
                <p className="text-[11px] text-[#9B9A97]">
                  Repo &amp; IaC scanner telemetry was not included in this scan snapshot.
                </p>
              ) : (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
                    {[
                      { label: 'Bicep Files', val: repoScan.bicep_files_count ?? 0 },
                      { label: 'Terraform Files', val: repoScan.terraform_files_count ?? 0 },
                      { label: 'ARM Templates', val: repoScan.arm_templates_count ?? 0 },
                      { label: 'Remote IaC Decl', val: repoScan.remote_iac_declarations_count ?? 0 },
                      { label: 'AI SDKs Detected', val: (repoScan.ai_sdks_detected || []).length },
                    ].map((stat) => (
                      <div
                        key={stat.label}
                        className="rounded-lg border border-white/[0.06] bg-[#191919] px-3 py-2"
                      >
                        <div className="text-[10px] text-[#9B9A97]">{stat.label}</div>
                        <div className="mt-0.5 font-mono text-sm font-semibold text-[#F0F0EF] tabular-nums">
                          {stat.val}
                        </div>
                      </div>
                    ))}
                  </div>
                  <div className="flex flex-wrap gap-3 font-mono text-[10.5px] text-[#9B9A97]">
                    <span>
                      GitHub Repos Scanned: {Array.isArray(repoScan.github_repos_scanned) ? repoScan.github_repos_scanned.length : 0}
                    </span>
                    <span>·</span>
                    <span>
                      Azure DevOps Repos Scanned: {Array.isArray(repoScan.ado_repos_scanned) ? repoScan.ado_repos_scanned.length : 0}
                    </span>
                    {repoScan.dockerfiles_count !== undefined && (
                      <>
                        <span>·</span>
                        <span>Dockerfiles: {repoScan.dockerfiles_count}</span>
                      </>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        </SectionCard>
      )}

      {/* 5. Policy Compliance & Defender */}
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

      {/* 6. Runtime Network, Function Apps & NSG Rule Posture */}
      {show('network') && (
        <SectionCard
          id="surface-network"
          title="Runtime Network, Function Apps & NSG Rule Posture"
          subtitle="Explicit deployment vs. telemetry coverage across Firewall, App Gateway, Private DNS, VNet Flow Logs, NSG security rules, Function Apps, APIM, and ACR."
          icon={Network}
          iconColor="text-[#9A6DD7]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {nsgs.length || net?.nsgs_count || 0} NSGs · {functionApps.length || apimAcr?.function_apps_count || 0} Functions · {(apimAcr?.apim_gateways || []).length} APIM · {(apimAcr?.container_registries || []).length} ACR
            </span>
          }
        >
          {networkComponents.length === 0 && nsgs.length === 0 && computeApps.length === 0 ? (
            <EmptyNotice message="Runtime network posture breakdown was not included in this scan snapshot." />
          ) : (
            <div className="space-y-4">
              {networkComponents.length > 0 && (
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
              )}

              {/* NSG Rule Posture */}
              <div className="studio-well rounded-xl p-3.5">
                <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <span className="inline-flex items-center gap-1.5">
                    <ShieldAlert className="h-3.5 w-3.5 text-[#FFA344]" />
                    <span>NSG Rule Posture ({nsgs.length})</span>
                  </span>
                  <span className="font-mono text-[10px] text-[#9B9A97]">
                    Outbound :443, open inbound Any ports &amp; custom outbound deny rules
                  </span>
                </div>
                {nsgs.length === 0 ? (
                  <p className="text-[11px] text-[#9B9A97]">
                    No enriched NSG rule records present in this snapshot (NSG count: {net?.nsgs_count ?? 0}).
                  </p>
                ) : (
                  <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                    {nsgs.map((nsg, idx) => {
                      const openInbound = Array.isArray(nsg.open_inbound_any_ports)
                        ? nsg.open_inbound_any_ports
                        : []
                      const denyRules = Array.isArray(nsg.custom_outbound_deny_rules)
                        ? nsg.custom_outbound_deny_rules
                        : []
                      return (
                        <div
                          key={nsg.id || nsg.name || idx}
                          className="rounded-lg border border-white/[0.06] bg-[#191919] p-3 text-[11px]"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <span className="font-semibold text-[#F0F0EF]">{nsg.name}</span>
                              <span className="ml-2 font-mono text-[10px] text-[#9B9A97]">
                                {nsg.location || 'azure'} · {nsg.security_rules_count ?? 0} custom rules
                              </span>
                            </div>
                            <span
                              className={`rounded-full border px-2 py-0.5 font-mono text-[9.5px] font-semibold ${
                                nsg.allows_internet_outbound_443
                                  ? 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                  : 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                              }`}
                            >
                              {nsg.allows_internet_outbound_443 ? 'Outbound :443 Allowed' : 'Outbound :443 Blocked'}
                            </span>
                          </div>
                          <div className="mt-2 flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                            {openInbound.length > 0 ? (
                              openInbound.map((port) => (
                                <span
                                  key={String(port)}
                                  className="rounded-full border border-[#FF7369]/30 bg-[#3D2222] px-2 py-0.5 text-[#FF7369]"
                                >
                                  Open Inbound Any:{port}
                                </span>
                              ))
                            ) : (
                              <span className="rounded-full border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 text-[#4DAB9A]">
                                0 Open Inbound Any
                              </span>
                            )}
                            <span className="rounded-full border border-white/[0.08] bg-[#252525] px-2 py-0.5 text-[#E6E6E5]">
                              {denyRules.length} Outbound Deny Rules
                            </span>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>

              {/* Function Apps & App Service / Compute Posture */}
              <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#151515] px-3.5 py-2 text-xs font-semibold text-[#F0F0EF]">
                  <span className="inline-flex items-center gap-1.5">
                    <Server className="h-3.5 w-3.5 text-[#529CCA]" />
                    <span>
                      Function Apps &amp; Compute Posture ({functionApps.length} Functions · {computeApps.length} Total Compute)
                    </span>
                  </span>
                  <span className="font-mono text-[10px] text-[#9B9A97]">
                    Runtime, Easy Auth, Diagnostics &amp; Reader AppSettings boundary
                  </span>
                </div>
                {computeApps.length === 0 ? (
                  <p className="px-3.5 py-3 text-[11px] text-[#9B9A97]">
                    No enriched compute or Function App records captured in this snapshot.
                  </p>
                ) : (
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/[0.08] bg-[#151515] text-[10px] uppercase text-[#9B9A97]">
                      <tr>
                        <th className="px-3.5 py-2">App / Function</th>
                        <th className="px-3.5 py-2">Stack &amp; Functions</th>
                        <th className="px-3.5 py-2">Easy Auth</th>
                        <th className="px-3.5 py-2">Diagnostics</th>
                        <th className="px-3.5 py-2">Reader Boundary</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                      {computeApps.map((app, idx) => {
                        const fnNames = Array.isArray(app.function_names) ? app.function_names : []
                        const diagDest = Array.isArray(app.diagnostic_destinations)
                          ? app.diagnostic_destinations
                          : []
                        return (
                          <tr key={app.id || app.name || idx}>
                            <td className="px-3.5 py-2">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-semibold text-[#F0F0EF]">{app.name}</span>
                                {app.is_function_app && (
                                  <span className="rounded-full border border-[#9A6DD7]/30 bg-[#2C2338] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#9A6DD7]">
                                    Function App
                                  </span>
                                )}
                              </div>
                              <div className="font-mono text-[10px] text-[#9B9A97]">
                                {app.kind || app.type || 'compute'} · {app.location || 'azure'}
                              </div>
                            </td>
                            <td className="px-3.5 py-2">
                              <div className="font-mono text-[11px] text-[#529CCA]">
                                {app.runtime_stack || '—'}
                              </div>
                              {fnNames.length > 0 && (
                                <div className="mt-1 flex flex-wrap gap-1">
                                  {fnNames.map((fn) => (
                                    <span
                                      key={fn}
                                      className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] text-[#E6E6E5]"
                                    >
                                      {fn}()
                                    </span>
                                  ))}
                                </div>
                              )}
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px]">
                              <span
                                className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                                  app.easy_auth_enabled
                                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                    : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                }`}
                              >
                                {app.easy_auth_enabled
                                  ? `ON (${app.easy_auth_unauthenticated_action || 'Auth'})`
                                  : 'OFF'}
                              </span>
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px]">
                              <span
                                className={
                                  app.diagnostic_settings_enabled ? 'text-[#4DAB9A]' : 'text-[#FF7369]'
                                }
                              >
                                {app.diagnostic_settings_enabled ? 'ON' : 'OFF'}
                              </span>
                              {diagDest.length > 0 && (
                                <div className="text-[9.5px] text-[#9B9A97]">
                                  {diagDest.slice(0, 2).join(', ')}
                                </div>
                              )}
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10px]">
                              {app.appsettings_blocked_for_reader ? (
                                <span className="rounded-full border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 text-[#4DAB9A]">
                                  AppSettings Blocked (Reader)
                                </span>
                              ) : (
                                <span className="text-[#9B9A97]">Metadata Only</span>
                              )}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                )}
              </div>

              {((apimGateways.length > 0 || (apimAcr?.container_registries || []).length > 0) && (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center justify-between gap-1.5 text-xs font-semibold text-[#F0F0EF]">
                      <span className="inline-flex items-center gap-1.5">
                        <Globe className="h-3.5 w-3.5 text-[#529CCA]" />
                        <span>APIM AI Gateway Policies ({apimGateways.length})</span>
                      </span>
                      <span className="font-mono text-[10px] text-[#9B9A97]">Global &amp; per-API XML</span>
                    </div>
                    {apimGateways.length === 0 ? (
                      <p className="text-[11px] text-[#9B9A97]">No APIM gateways discovered.</p>
                    ) : (
                      <div className="space-y-2.5">
                        {apimGateways.map((gw, idx) => {
                          const controls = gw.ai_gateway_controls || {}
                          const apis = gw.ai_apis || gw.apis || []
                          const unprotected = Array.isArray(gw.unprotected_ai_apis)
                            ? gw.unprotected_ai_apis
                            : []
                          const policyFlags = [
                            { key: 'token_limit_enabled', label: 'llm-token-limit' },
                            { key: 'content_safety_enabled', label: 'llm-content-safety' },
                            { key: 'emit_token_metric_enabled', label: 'llm-emit-token-metric' },
                            { key: 'semantic_cache_enabled', label: 'semantic-cache' },
                            { key: 'rate_limit_enabled', label: 'rate-limit' },
                            { key: 'jwt_auth_enabled', label: 'validate-jwt' },
                            { key: 'managed_identity_backend_enabled', label: 'auth-managed-identity' },
                          ]
                          return (
                            <div
                              key={gw.id || gw.name || idx}
                              className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-semibold text-[#E6E6E5]">{gw.name}</span>
                                <span className="font-mono text-[10px] text-[#9B9A97]">
                                  {apis.length} APIs · Global Policy: {gw.global_policy?.present ? 'Present' : 'None'}
                                </span>
                              </div>
                              <div className="mt-2 flex flex-wrap gap-1">
                                {policyFlags.map((pf) => {
                                  const on = Boolean(controls[pf.key] || gw.global_policy?.[pf.key])
                                  return (
                                    <span
                                      key={pf.key}
                                      className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] ${
                                        on
                                          ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                          : 'border-white/[0.08] bg-[#252525] text-[#6E6D6A]'
                                      }`}
                                    >
                                      {pf.label}
                                    </span>
                                  )
                                })}
                              </div>
                              {unprotected.length > 0 && (
                                <div className="mt-2 rounded border border-[#FFA344]/30 bg-[#3F2A1D]/60 px-2 py-1 font-mono text-[10px] text-[#FFA344]">
                                  Unprotected AI APIs ({unprotected.length}): {unprotected.join(', ')}
                                </div>
                              )}
                            </div>
                          )
                        })}
                      </div>
                    )}
                  </div>

                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-[#F0F0EF]">
                      <Box className="h-3.5 w-3.5 text-[#4DAB9A]" />
                      <span>Container Registries ({(apimAcr?.container_registries || []).length})</span>
                    </div>
                    <div className="space-y-1.5">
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
                </div>
              ))}

              {/* Expanded Compute & Workflow Surfaces: Bot Service, Logic Apps, Container Instances */}
              {(botServices.length > 0 || logicApps.length > 0 || containerInstances.length > 0) && (
                <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
                  {/* Azure Bot Service */}
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center justify-between text-xs font-semibold text-[#F0F0EF]">
                      <span>Azure Bot Services ({botServices.length})</span>
                      <span className="font-mono text-[9.5px] text-[#9B9A97]">Channels &amp; Auth</span>
                    </div>
                    {botServices.length === 0 ? (
                      <p className="text-[11px] text-[#9B9A97]">No Bot Services discovered.</p>
                    ) : (
                      <div className="space-y-2">
                        {botServices.map((bot, idx) => (
                          <div
                            key={bot.id || bot.name || idx}
                            className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1.5">
                              <span className="font-semibold text-[#F0F0EF]">{bot.name}</span>
                              <span className="font-mono text-[9.5px] text-[#529CCA]">
                                {bot.msa_app_type || bot.kind || 'Bot'}
                              </span>
                            </div>
                            <div className="mt-1 flex flex-wrap gap-2 font-mono text-[10px] text-[#9B9A97]">
                              <span>Local Auth Off: {bot.disable_local_auth ? 'true' : 'false'}</span>
                              <span>AppInsights: {bot.app_insights_key_configured ? 'ON' : 'OFF'}</span>
                            </div>
                            {Array.isArray(bot.channels) && bot.channels.length > 0 && (
                              <div className="mt-1 font-mono text-[10px] text-[#4DAB9A]">
                                Channels: {bot.channels.join(', ')}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Azure Logic Apps */}
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center justify-between text-xs font-semibold text-[#F0F0EF]">
                      <span>Azure Logic Apps ({logicApps.length})</span>
                      <span className="font-mono text-[9.5px] text-[#9B9A97]">AI / MCP Connectors</span>
                    </div>
                    {logicApps.length === 0 ? (
                      <p className="text-[11px] text-[#9B9A97]">No Logic Apps discovered.</p>
                    ) : (
                      <div className="space-y-2">
                        {logicApps.map((la, idx) => (
                          <div
                            key={la.id || la.name || idx}
                            className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1.5">
                              <span className="font-semibold text-[#F0F0EF]">{la.name}</span>
                              <span
                                className={`rounded-full border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                                  la.references_ai
                                    ? 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                    : 'border-white/[0.08] bg-[#252525] text-[#9B9A97]'
                                }`}
                              >
                                {la.references_ai ? 'AI Referenced' : la.state || 'Enabled'}
                              </span>
                            </div>
                            <div className="mt-1 flex flex-wrap gap-2 font-mono text-[10px] text-[#9B9A97]">
                              <span>State: {la.state || '—'}</span>
                              <span>Diag: {la.diagnostic_settings_enabled ? 'ON' : 'OFF'}</span>
                            </div>
                            {Array.isArray(la.ai_references) && la.ai_references.length > 0 && (
                              <div className="mt-1 truncate font-mono text-[10px] text-[#529CCA]">
                                Refs: {la.ai_references.slice(0, 3).join(', ')}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Container Instances */}
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2 flex items-center justify-between text-xs font-semibold text-[#F0F0EF]">
                      <span>Container Instances ({containerInstances.length})</span>
                      <span className="font-mono text-[9.5px] text-[#9B9A97]">Images &amp; Env Hints</span>
                    </div>
                    {containerInstances.length === 0 ? (
                      <p className="text-[11px] text-[#9B9A97]">No ACI container groups discovered.</p>
                    ) : (
                      <div className="space-y-2">
                        {containerInstances.map((aci, idx) => (
                          <div
                            key={aci.id || aci.name || idx}
                            className="rounded-lg border border-white/[0.06] bg-[#191919] p-2.5 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1.5">
                              <span className="font-semibold text-[#F0F0EF]">{aci.name}</span>
                              <span className="font-mono text-[9.5px] text-[#9B9A97]">
                                {aci.ip_type || 'Private'} {aci.ip_address ? `· ${aci.ip_address}` : ''}
                              </span>
                            </div>
                            <div className="mt-1 font-mono text-[10px] text-[#529CCA]">
                              {(aci.container_images || []).slice(0, 2).join(', ') || 'No image metadata'}
                            </div>
                            {(aci.ai_env_hints || []).length > 0 && (
                              <div className="mt-1 font-mono text-[10px] text-[#FFA344]">
                                AI Env Hints: {aci.ai_env_hints.join(', ')}
                              </div>
                            )}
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

      {/* 8. Real-Time Collector Telemetry */}
      {show('telemetry') && (
        <SectionCard
          id="surface-telemetry"
          title="Real-Time Collector Telemetry"
          subtitle="Per-stage ARM, Resource Graph, and Log Analytics KQL query audit trail with exact table presence, row counts, and latency."
          icon={Terminal}
          iconColor="text-[#529CCA]"
          badge={
            <div className="flex flex-wrap items-center gap-1 rounded-xl border border-white/[0.08] bg-[#191919] p-0.5 text-[11px]">
              {[
                { key: 'ALL', label: `All (${collectorTelemetry.length})` },
                { key: 'ok', label: `ok (${telemetrySummary.counts.ok})` },
                { key: 'empty', label: `empty (${telemetrySummary.counts.empty})` },
                {
                  key: 'table_not_present',
                  label: `table_not_present (${telemetrySummary.counts.table_not_present})`,
                },
                { key: 'error', label: `error (${telemetrySummary.counts.error})` },
              ].map((pill) => (
                <button
                  key={pill.key}
                  type="button"
                  onClick={() => setTelemetryStatusFilter(pill.key)}
                  className={`rounded-lg px-2 py-1 font-mono text-[10.5px] font-medium ${
                    telemetryStatusFilter === pill.key
                      ? 'bg-[#343433] text-[#F0F0EF]'
                      : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                  }`}
                >
                  {pill.label}
                </button>
              ))}
              <span className="px-2 font-mono text-[10px] text-[#9B9A97] tabular-nums">
                {telemetrySummary.totalMs} ms total
              </span>
            </div>
          }
        >
          {filteredTelemetry.length === 0 ? (
            <EmptyNotice
              message={
                collectorTelemetry.length === 0
                  ? 'Per-stage collector telemetry is recorded during live Azure scans (not present in older cached or demo snapshots).'
                  : 'No collector telemetry rows match the selected status filter.'
              }
            />
          ) : (
            <div className="max-h-[420px] overflow-auto rounded-xl border border-white/[0.08] bg-[#191919]">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase text-[#9B9A97]">
                  <tr>
                    <th className="px-3.5 py-2">Stage</th>
                    <th className="px-3.5 py-2">Collector</th>
                    <th className="px-3.5 py-2">API / Table</th>
                    <th className="px-3.5 py-2 text-right">Latency</th>
                    <th className="px-3.5 py-2 text-right">Rows</th>
                    <th className="px-3.5 py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                  {filteredTelemetry.map((row, idx) => {
                    const stMeta =
                      TELEMETRY_STATUS_META[row.status] || TELEMETRY_STATUS_META.empty
                    return (
                      <tr key={`${row.stage}-${row.collector}-${row.api_or_table}-${idx}`}>
                        <td className="whitespace-nowrap px-3.5 py-2 font-mono text-[10.5px] text-[#9B9A97]">
                          {row.stage || '—'}
                        </td>
                        <td className="px-3.5 py-2 font-semibold text-[#F0F0EF]">
                          {row.collector || '—'}
                        </td>
                        <td className="px-3.5 py-2">
                          <div className="font-mono text-[11px] text-[#529CCA]">
                            {row.api_or_table || '—'}
                          </div>
                          {(row.api_version || row.note) && (
                            <div className="mt-0.5 text-[10px] text-[#9B9A97]">
                              {row.api_version ? `[${row.api_version}] ` : ''}
                              {row.note || ''}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-2 text-right font-mono text-[11px] tabular-nums text-[#E6E6E5]">
                          {row.duration_ms ?? 0} ms
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-2 text-right font-mono text-[11px] tabular-nums text-[#F0F0EF]">
                          {row.row_count ?? 0}
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-2">
                          <span
                            className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${stMeta.cls}`}
                          >
                            {stMeta.label}
                          </span>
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

      {/* 9. Explicit Above-Reader Boundaries */}
      {show('boundaries') && (
        <SectionCard
          id="surface-boundaries"
          title="Out-of-Scope Above-Reader Boundaries"
          subtitle="Surfaces intentionally outside Azure Reader (DataActions: []) and GCP Viewer permissions — never silently probed with elevated credentials."
          icon={Shield}
          iconColor="text-[#FFA344]"
          badge={
            <span className="rounded-full border border-[#FFA344]/30 bg-[#3F2A1D] px-2.5 py-0.5 font-mono text-[10.5px] font-semibold text-[#FFA344]">
              {capabilities?.out_of_scope_above_reader ? 'Live /api/capabilities' : 'Reader boundary spec'} · {aboveReaderBoundaries.length} boundaries
            </span>
          }
        >
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {aboveReaderBoundaries.map((b, idx) => (
              <div
                key={b.surface || idx}
                className="rounded-xl border border-white/[0.08] bg-[#191919] p-3.5 text-[11px]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[#F0F0EF]">{b.surface}</span>
                  <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] uppercase text-[#9B9A97]">
                    {b.cloud || 'multi'}
                  </span>
                </div>
                <div className="mt-1.5 font-mono text-[10px] text-[#FFA344]">
                  Requires: {b.required_permission}
                </div>
                <p className="mt-1 leading-relaxed text-[#9B9A97]">{b.reader_boundary}</p>
              </div>
            ))}
          </div>
        </SectionCard>
      )}

      {/* 10. Activity Log Change Feed */}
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
