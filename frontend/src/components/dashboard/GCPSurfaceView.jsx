import React, { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Bot,
  Box,
  CheckCircle2,
  Cloud,
  CreditCard,
  History,
  KeyRound,
  Lock,
  Network,
  PackageSearch,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Tag,
} from 'lucide-react'
import { StatusPill } from '../shared/ui'
import { formatEnumLabel, formatResourceKind, getWorkloadCloud } from '../../utils/postureAdapter'
import CloudExtrasPanel from './CloudExtrasPanel'

const SECTION_FILTERS = [
  { key: 'ALL', label: 'All Surfaces' },
  { key: 'vertex', label: 'Vertex AI' },
  { key: 'discovery', label: 'Discovery Engine' },
  { key: 'serverless', label: 'Cloud Run & Functions' },
  { key: 'cves', label: 'Container CVEs' },
  { key: 'services', label: 'AI Services & Keys' },
  { key: 'labels', label: 'Label Shadow AI' },
  { key: 'network', label: 'Network & SCC' },
  { key: 'gke', label: 'GKE & Boundaries' },
  { key: 'billing', label: 'Billing & Spend' },
  { key: 'audit', label: 'Audit & Org Policy' },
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
  not_accessible: {
    label: 'Not Accessible',
    cls: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  },
}

const SCC_STATUS_META = {
  available: {
    label: 'SCC Active',
    cls: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  },
  not_accessible: {
    label: 'Not Accessible (Project Scope)',
    cls: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  },
  not_enabled: {
    label: 'Not Enabled',
    cls: 'border-white/[0.12] bg-[#252525] text-[#9B9A97]',
  },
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

function mapGcpPillState(status) {
  const key = String(status || '').trim().toLowerCase()
  if (['available', 'active', 'collected', 'ok', 'enabled', 'verified', 'on', 'configured'].includes(key)) return 'on'
  if (['partial', 'deployed_no_telemetry', 'silent', 'warning', 'rbac_or_api_required', 'requires_kubernetes_rbac'].includes(key)) return 'partial'
  if (['not_accessible', 'unknown', 'not_queried'].includes(key)) return 'unknown'
  if (['not_enabled', 'not_deployed', 'not_configured', 'disabled', 'unavailable'].includes(key)) return 'disabled'
  if (['error', 'failed', 'off'].includes(key)) return 'off'
  return key || 'unknown'
}

export default function GCPSurfaceView({
  posture,
  initialSection = 'ALL',
  onOpenConnectCloud,
  onOpenXray,
}) {
  const [section, setSection] = useState(initialSection || 'ALL')
  const [labelFilter, setLabelFilter] = useState('ALL')
  const [auditFilter, setAuditFilter] = useState('')
  const [showEmptySurfaces, setShowEmptySurfaces] = useState(false)

  useEffect(() => {
    setSection(initialSection || 'ALL')
  }, [initialSection])

  const gcp = posture?.gcp_posture || null
  const auth = gcp?.auth || posture?.gcp_identity || null
  const vertex = gcp?.vertex || null
  const discovery = gcp?.discovery_engine || null
  const serverless = gcp?.serverless || null
  const aiServices = Array.isArray(gcp?.ai_services) ? gcp.ai_services : []
  const apiKeys = Array.isArray(gcp?.api_keys) ? gcp.api_keys : []
  const tagGov = gcp?.tag_governance || null
  const net = gcp?.runtime_network || null
  const auditFeed = Array.isArray(gcp?.audit_feed) ? gcp.audit_feed : []
  const dataAccessMap = gcp?.data_access_logging_enabled || {}
  const orgPolicy = gcp?.org_policy || null
  const scc = gcp?.scc_status || null
  const artifactAnalysis = gcp?.artifact_analysis || null
  const billing = gcp?.billing || null
  const gkeClusters = Array.isArray(gcp?.gke_clusters) ? gcp.gke_clusters : []
  const collectorErrors = Array.isArray(gcp?.collector_errors) ? gcp.collector_errors : []

  const vulnerableImages = useMemo(() => {
    if (!artifactAnalysis) return []
    if (Array.isArray(artifactAnalysis.vulnerable_images) && artifactAnalysis.vulnerable_images.length > 0) {
      return artifactAnalysis.vulnerable_images
    }
    return Object.entries(artifactAnalysis.images || {}).map(([uri, summary]) => ({
      uri,
      ...(summary || {}),
    }))
  }, [artifactAnalysis])

  const billingProjects = Array.isArray(billing?.projects) ? billing.projects : []
  const billingByService = Array.isArray(billing?.by_service) ? billing.by_service : []

  const show = (key) => section === 'ALL' || section === key

  const tagDetails = Array.isArray(tagGov?.details) ? tagGov.details : []
  const missingLabelDetails = useMemo(
    () =>
      tagDetails.filter(
        (d) =>
          d.is_tag_shadow ||
          d.tag_status === 'untagged_shadow' ||
          d.tag_status === 'incomplete' ||
          (Array.isArray(d.missing_tags) && d.missing_tags.length > 0)
      ),
    [tagDetails]
  )
  const unlabelledShadowDetails = useMemo(
    () => tagDetails.filter((d) => d.is_tag_shadow || d.tag_status === 'untagged_shadow'),
    [tagDetails]
  )
  const filteredLabelDetails = useMemo(() => {
    if (labelFilter === 'MISSING') return missingLabelDetails
    if (labelFilter === 'SHADOW') return unlabelledShadowDetails
    return tagDetails
  }, [tagDetails, missingLabelDetails, unlabelledShadowDetails, labelFilter])

  const networkComponents = useMemo(() => {
    if (!net) return []
    return [
      { key: 'cloud_nats', label: 'Cloud NAT', data: net.cloud_nats },
      { key: 'psc_endpoints', label: 'Private Service Connect', data: net.psc_endpoints },
      { key: 'vpc_flow_logs', label: 'VPC Flow Logs', data: net.vpc_flow_logs },
      { key: 'cloud_dns_logs', label: 'Cloud DNS Query Logs', data: net.cloud_dns_logs },
      { key: 'firewall_rules', label: 'VPC Firewall Rules', data: net.firewall_rules },
      { key: 'dns_policies', label: 'Cloud DNS Policies', data: net.dns_policies },
    ].filter((item) => item.data)
  }, [net])

  const filteredAudit = useMemo(() => {
    const q = auditFilter.trim().toLowerCase()
    if (!q) return auditFeed
    return auditFeed.filter((ev) =>
      `${ev.method_name || ev.operation_name || ''} ${ev.resource_name || ''} ${ev.principal_email || ev.caller || ''} ${ev.service_name || ''} ${ev.severity || ''}`
        .toLowerCase()
        .includes(q)
    )
  }, [auditFeed, auditFilter])

  const sccMeta = SCC_STATUS_META[scc?.status || 'not_accessible'] || SCC_STATUS_META.not_accessible

  const gcpWorkloadsCount = useMemo(
    () => (posture?.workloads || []).filter((w) => getWorkloadCloud(w) === 'gcp').length,
    [posture]
  )

  const hasAnyGcpSurfaceData = useMemo(() => {
    if (!gcp || !gcp.enabled) return false
    const vertexTotal =
      (vertex?.endpoints_count ?? 0) +
      (vertex?.models_count ?? 0) +
      (vertex?.reasoning_engines_count ?? 0) +
      (vertex?.jobs_and_pipelines?.length ?? 0)
    const discoveryTotal =
      (discovery?.engines_count ?? 0) +
      (discovery?.agents_count ?? 0) +
      (discovery?.data_stores_count ?? 0)
    const serverlessTotal =
      (serverless?.cloud_run_count ?? 0) +
      (serverless?.cloud_functions_count ?? 0) +
      (serverless?.artifact_registries_count ?? 0)
    return (
      gcpWorkloadsCount > 0 ||
      vertexTotal > 0 ||
      discoveryTotal > 0 ||
      serverlessTotal > 0 ||
      aiServices.length > 0 ||
      apiKeys.length > 0 ||
      tagDetails.length > 0 ||
      gkeClusters.length > 0 ||
      auditFeed.length > 0 ||
      billingProjects.length > 0
    )
  }, [
    gcp,
    gcpWorkloadsCount,
    vertex,
    discovery,
    serverless,
    aiServices.length,
    apiKeys.length,
    tagDetails.length,
    gkeClusters.length,
    auditFeed.length,
    billingProjects.length,
  ])

  if (!gcp || !gcp.enabled || (!hasAnyGcpSurfaceData && !showEmptySurfaces)) {
    const isDemoEmpty = !gcp?.enabled || String(auth?.auth_mode || '').toLowerCase() === 'demo'
    const configuredProjects = Array.isArray(gcp?.project_ids) ? gcp.project_ids.filter(Boolean) : []
    return (
      <div className="space-y-4">
        <div className="studio-card rounded-2xl p-8">
          <div className="mx-auto max-w-2xl text-center">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-[#4DAB9A]/30 bg-[#1F352E]">
              <Cloud className="h-6 w-6 text-[#4DAB9A]" />
            </div>
            <div className="mt-3 flex items-center justify-center gap-2">
              <StatusPill
                state={gcp?.enabled ? 'silent' : 'disabled'}
                label={gcp?.enabled ? 'Connected · 0 AI Workloads' : isDemoEmpty ? 'Demo Mode · No GCP Fixture' : 'Not Configured'}
              />
            </div>
            <h2 className="mt-3 text-base font-semibold text-[#F0F0EF]">
              {gcp?.enabled
                ? 'No GCP AI Workloads Discovered in Scanned Projects'
                : 'GCP Posture Not Enabled in This Scan'}
            </h2>
            <p className="mx-auto mt-1.5 max-w-xl text-xs leading-relaxed text-[#9B9A97]">
              {gcp?.enabled
                ? `Scanned ${configuredProjects.length ? configuredProjects.join(', ') : 'the configured project scope'} with zero Vertex AI, Discovery Engine, Cloud Run/Functions, or GKE AI assets found.`
                : auth?.note ||
                  'Demo Replay ships with Azure and optional AWS snapshots; no GCP demo fixture is bundled. Connect a live GCP project via keyless Workload Identity Federation (zero SA JSON keys) to inspect Vertex AI, Gemini Enterprise, Cloud Run, VPC Flow, DNS, and SCC.'}
            </p>
          </div>

          <div className="mx-auto mt-5 grid max-w-2xl grid-cols-1 gap-2.5 text-left sm:grid-cols-3">
            <div className="studio-well rounded-xl p-3">
              <div className="text-[11px] font-semibold text-[#F0F0EF]">1. Target Projects</div>
              <p className="mt-1 text-[11px] text-[#9B9A97]">
                Set <code className="text-[#E6E6E5]">GCP_PROJECT_IDS</code> (comma-separated project IDs).
              </p>
            </div>
            <div className="studio-well rounded-xl p-3">
              <div className="text-[11px] font-semibold text-[#F0F0EF]">2. Keyless WIF Auth</div>
              <p className="mt-1 text-[11px] text-[#9B9A97]">
                Set <code className="text-[#E6E6E5]">GCP_WIF_AUDIENCE</code> and{' '}
                <code className="text-[#E6E6E5]">GCP_READER_SA</code> (Entra → GCP WIF).
              </p>
            </div>
            <div className="studio-well rounded-xl p-3">
              <div className="text-[11px] font-semibold text-[#F0F0EF]">3. Read-Only Scope</div>
              <p className="mt-1 text-[11px] text-[#9B9A97]">
                Uses Cloud Asset Viewer, Logging Viewer, and Security Reviewer with zero write IAM.
              </p>
            </div>
          </div>

          {auth?.warning && (
            <div className="mx-auto mt-4 max-w-2xl rounded-xl border border-[#FFA344]/30 bg-[#2B211B] px-3.5 py-2.5 text-xs text-[#FFA344]">
              {auth.warning}
            </div>
          )}

          {collectorErrors.length > 0 && (
            <div className="mx-auto mt-4 max-w-2xl rounded-xl border border-[#FFA344]/30 bg-[#2B211B] p-3 text-left text-[11px] text-[#FFA344]">
              <div className="font-semibold">
                Partial GCP collector notices ({collectorErrors.length})
              </div>
              <ul className="mt-1.5 space-y-1 text-[#E6E6E5]">
                {collectorErrors.slice(0, 5).map((err, idx) => (
                  <li key={`${err.collector}-${idx}`}>
                    <span className="font-mono text-[#FFA344]">{formatEnumLabel(err.collector)}</span>: {err.error}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
            {onOpenConnectCloud && (
              <button
                type="button"
                onClick={onOpenConnectCloud}
                className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-4 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0]"
              >
                <Lock className="h-3.5 w-3.5" />
                <span>Open GCP WIF Setup Guide</span>
              </button>
            )}
            {gcp?.enabled && (
              <button
                type="button"
                onClick={() => setShowEmptySurfaces(true)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.12] bg-[#252525] px-3.5 py-2 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
              >
                <span>Inspect Empty Surface Panels</span>
              </button>
            )}
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-5">
      {/* Top 5 KPI Cards */}
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-5">
        <button
          type="button"
          onClick={() => setSection('vertex')}
          className="studio-kpi studio-kpi-sky flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#529CCA]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Vertex AI</span>
            <Sparkles className="h-4 w-4 text-[#529CCA]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {vertex?.endpoints_count ?? 0}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">endpoints</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {vertex?.models_count ?? 0} models · {vertex?.endpoints_with_logging_count ?? 0} logged · {vertex?.reasoning_engines_count ?? 0} agents
            </div>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSection('discovery')}
          className="studio-kpi studio-kpi-lavender flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#9A6DD7]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Discovery Engine</span>
            <Bot className="h-4 w-4 text-[#9A6DD7]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {discovery?.engines_count ?? 0}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">engines</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {discovery?.agents_count ?? 0} agents · {discovery?.data_stores_count ?? 0} data stores
            </div>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSection('serverless')}
          className="studio-kpi studio-kpi-mint flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#4DAB9A]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Cloud Run &amp; Functions</span>
            <Server className="h-4 w-4 text-[#4DAB9A]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {(serverless?.cloud_run_count ?? 0) + (serverless?.cloud_functions_count ?? 0)}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">services</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {serverless?.cloud_run_count ?? 0} Run · {serverless?.cloud_functions_count ?? 0} Fn · {serverless?.artifact_registries_count ?? 0} AR
            </div>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSection('labels')}
          className="studio-kpi studio-kpi-apricot flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#FFA344]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Label Hygiene</span>
            <Tag className="h-4 w-4 text-[#FFA344]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {missingLabelDetails.length}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">incomplete</span>
            </div>
            <div className="mt-1 text-[11px] text-[#9B9A97] tabular-nums">
              {tagGov?.compliant_count ?? 0} labelled · {unlabelledShadowDetails.length} unlabelled shadow
            </div>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSection('audit')}
          className="studio-kpi studio-kpi-rose flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-[#FF7369]/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
            <span>Audit, Policy &amp; SCC</span>
            <ShieldCheck className="h-4 w-4 text-[#FF7369]" />
          </div>
          <div>
            <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
              {auditFeed.length}
              <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">audit events</span>
            </div>
            <div className="mt-1 truncate text-[11px] text-[#9B9A97] tabular-nums">
              {(orgPolicy?.policies || []).length} org policies · SCC: {sccMeta.label}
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

        {onOpenConnectCloud && (
          <button
            type="button"
            onClick={onOpenConnectCloud}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#4DAB9A]/30 bg-[#1F352E] px-2.5 py-1 text-[11px] font-semibold text-[#4DAB9A] transition hover:bg-[#254038]"
          >
            <Lock className="h-3 w-3" />
            <span>WIF Auth &amp; Setup</span>
          </button>
        )}
      </div>

      {/* Keyless WIF Auth Proof Banner */}
      {auth && (
        <div className="studio-well flex flex-wrap items-center justify-between gap-3 rounded-xl px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10.5px] font-semibold ${
                auth.is_least_privilege_reader
                  ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                  : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
              }`}
            >
              <Lock className="h-3 w-3" />
              {auth.auth_mode === 'wif_entra'
                ? 'Entra → GCP WIF (Keyless)'
                : `Auth: ${formatEnumLabel(auth.auth_mode || 'wif_entra')}`}
            </span>
            <span className="font-mono text-[11px] text-[#E6E6E5]">
              {auth.reader_sa || 'sa-aispm-reader'}
            </span>
            <span className="font-mono text-[10.5px] text-[#9B9A97]">
              · Write perms granted: {(auth.granted_write_permissions || []).length} · User SA keys: {auth.user_managed_sa_keys_count ?? 0}
            </span>
          </div>
          <span className="font-mono text-[10.5px] text-[#9B9A97]">
            Projects: {(gcp.project_ids || []).join(', ') || '—'}
          </span>
        </div>
      )}

      {auth?.warning && (
        <div className="rounded-xl border border-[#FFA344]/30 bg-[#2B211B] px-3.5 py-2.5 text-xs text-[#FFA344]">
          {auth.warning}
        </div>
      )}

      {/* Collector Error Isolation Banner */}
      {collectorErrors.length > 0 && (
        <div className="rounded-2xl border border-[#FFA344]/30 bg-[#2B211B] p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#FFA344]">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>Partial GCP collector notices ({collectorErrors.length}) — scan completed with error isolation</span>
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

      {/* 1. Vertex AI */}
      {show('vertex') && (
        <SectionCard
          id="gcp-vertex"
          title="Vertex AI (Models, Endpoints, Pipelines & Agent Engine)"
          subtitle="Tracks Model Registry items, prediction request-response logging status, jobs, and reasoningEngines."
          icon={Sparkles}
          iconColor="text-[#529CCA]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {vertex?.endpoints_with_logging_count ?? 0}/{vertex?.endpoints_count ?? 0} endpoints logging
            </span>
          }
        >
          {!vertex ||
          ((vertex.models || []).length === 0 &&
            (vertex.endpoints || []).length === 0 &&
            (vertex.reasoning_engines || []).length === 0 &&
            (vertex.jobs_and_pipelines || []).length === 0) ? (
            <EmptyNotice message="No Vertex AI models, endpoints, pipelines, or Agent Engine resources discovered in this project scope." />
          ) : (
            <div className="space-y-4">
              {(vertex.endpoints || []).length > 0 && (
                <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase text-[#9B9A97]">
                      <tr>
                        <th className="px-3.5 py-2">Vertex Endpoint</th>
                        <th className="px-3.5 py-2">Location</th>
                        <th className="px-3.5 py-2">Request-Response Logging</th>
                        <th className="px-3.5 py-2">Deployed Models</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                      {vertex.endpoints.map((ep, idx) => (
                        <tr key={ep.id || ep.name || idx}>
                          <td className="px-3.5 py-2 font-semibold text-[#F0F0EF]">{ep.name}</td>
                          <td className="px-3.5 py-2 font-mono text-[11px] text-[#9B9A97]">{ep.location || '—'}</td>
                          <td className="px-3.5 py-2">
                            <span
                              className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                                ep.request_response_logging_enabled
                                  ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                  : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                              }`}
                            >
                              {ep.request_response_logging_enabled ? 'Enabled' : 'Disabled'}
                            </span>
                          </td>
                          <td className="px-3.5 py-2 font-mono text-[11px] text-[#9B9A97]">
                            {(ep.deployed_models || []).length}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="studio-well rounded-xl p-3">
                  <div className="text-[11px] font-semibold text-[#E6E6E5]">
                    Model Registry ({(vertex.models || []).length})
                  </div>
                  {(vertex.models || []).length === 0 ? (
                    <p className="mt-1.5 text-[11px] text-[#6E6D6A]">No Vertex models registered.</p>
                  ) : (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {vertex.models.slice(0, 12).map((m, idx) => (
                        <span
                          key={m.id || m.name || idx}
                          className="rounded-md border border-white/[0.08] bg-[#202020] px-2 py-0.5 font-mono text-[10.5px] text-[#E6E6E5]"
                        >
                          {m.display_name || m.name}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="studio-well rounded-xl p-3">
                  <div className="text-[11px] font-semibold text-[#E6E6E5]">
                    Reasoning Engines / Pipelines ({(vertex.reasoning_engines || []).length + (vertex.jobs_and_pipelines || []).length})
                  </div>
                  {(vertex.reasoning_engines || []).length + (vertex.jobs_and_pipelines || []).length === 0 ? (
                    <p className="mt-1.5 text-[11px] text-[#6E6D6A]">No Agent Engine or pipeline runs found.</p>
                  ) : (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {[...(vertex.reasoning_engines || []), ...(vertex.jobs_and_pipelines || [])]
                        .slice(0, 12)
                        .map((item, idx) => (
                          <span
                            key={item.id || item.name || idx}
                            className="rounded-md border border-[#9A6DD7]/30 bg-[#312442] px-2 py-0.5 font-mono text-[10.5px] text-[#E6E6E5]"
                          >
                            {item.display_name || item.name}
                          </span>
                        ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </SectionCard>
      )}

      {/* 2. Discovery Engine / Gemini Enterprise */}
      {show('discovery') && (
        <SectionCard
          id="gcp-discovery"
          title="Discovery Engine & Gemini Enterprise"
          subtitle="Search engines, assistants, agents, data stores, and usage audit logging posture."
          icon={Bot}
          iconColor="text-[#9A6DD7]"
          badge={
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[10.5px] font-semibold ${
                discovery?.usage_audit_logging_enabled
                  ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                  : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
              }`}
            >
              {discovery?.usage_audit_logging_enabled
                ? 'Data Access Audit Logging ON'
                : 'Data Access Audit Logging OFF'}
            </span>
          }
        >
          {!discovery ||
          ((discovery.engines || []).length === 0 &&
            (discovery.data_stores || []).length === 0 &&
            (discovery.agents || []).length === 0) ? (
            <EmptyNotice message="No Discovery Engine search apps, assistants, agents, or data stores found." />
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {[
                { label: 'Engines / Apps', items: discovery.engines || [] },
                { label: 'Assistants & Agents', items: [...(discovery.assistants || []), ...(discovery.agents || [])] },
                { label: 'Data Stores', items: discovery.data_stores || [] },
              ].map((group) => (
                <div key={group.label} className="studio-well rounded-xl p-3">
                  <div className="text-[11px] font-semibold text-[#E6E6E5]">
                    {group.label} ({group.items.length})
                  </div>
                  {group.items.length === 0 ? (
                    <p className="mt-1.5 text-[11px] text-[#6E6D6A]">None deployed</p>
                  ) : (
                    <div className="mt-2 space-y-1">
                      {group.items.slice(0, 8).map((it, idx) => (
                        <div
                          key={it.id || it.name || idx}
                          className="truncate rounded-md border border-white/[0.06] bg-[#191919] px-2.5 py-1 font-mono text-[10.5px] text-[#E6E6E5]"
                        >
                          {it.display_name || it.name}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </SectionCard>
      )}

      {/* 3. Cloud Run, Cloud Functions & Artifact Registry */}
      {show('serverless') && (
        <SectionCard
          id="gcp-serverless"
          title="Cloud Run, Cloud Run Functions & Artifact Registry"
          subtitle="Service account hygiene, allUsers public invoker exposure, Cloud Trace instrumentation, and ML container image hints."
          icon={Server}
          iconColor="text-[#4DAB9A]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {(serverless?.cloud_run_services || []).length} Run · {(serverless?.cloud_functions || []).length} Fn · {(serverless?.artifact_registries || []).length} AR
            </span>
          }
        >
          {(serverless?.cloud_run_services || []).length === 0 &&
          (serverless?.cloud_functions || []).length === 0 &&
          (serverless?.artifact_registries || []).length === 0 ? (
            <EmptyNotice message="No Cloud Run services, Cloud Run Functions, or Artifact Registry repositories found." />
          ) : (
            <div className="space-y-4">
              {((serverless?.cloud_run_services || []).length > 0 ||
                (serverless?.cloud_functions || []).length > 0) && (
                <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase text-[#9B9A97]">
                      <tr>
                        <th className="px-3.5 py-2">Service / Function</th>
                        <th className="px-3.5 py-2">Service Account</th>
                        <th className="px-3.5 py-2">Invoker</th>
                        <th className="px-3.5 py-2">Telemetry &amp; AI Hints</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                      {[
                        ...(serverless?.cloud_run_services || []).map((s) => ({ ...s, _kind: 'Cloud Run' })),
                        ...(serverless?.cloud_functions || []).map((f) => ({ ...f, _kind: 'Function' })),
                      ].map((svc, idx) => (
                        <tr key={svc.id || svc.name || idx}>
                          <td className="px-3.5 py-2">
                            <div className="font-semibold text-[#F0F0EF]">{svc.name}</div>
                            <div className="font-mono text-[10px] text-[#9B9A97]">
                              {svc._kind} · {svc.location || '—'}
                            </div>
                          </td>
                          <td className="px-3.5 py-2">
                            <div className="max-w-[220px] truncate font-mono text-[10.5px] text-[#E6E6E5]">
                              {svc.service_account || '—'}
                            </div>
                            {svc.is_default_compute_sa && (
                              <span className="mt-1 inline-block rounded border border-[#FF7369]/30 bg-[#3D2222] px-1.5 py-0.5 text-[9.5px] font-semibold text-[#FF7369]">
                                Default Compute SA
                              </span>
                            )}
                          </td>
                          <td className="px-3.5 py-2">
                            {svc.allow_unauthenticated ? (
                              <span className="rounded-full border border-[#FFA344]/30 bg-[#3F2A1D] px-2 py-0.5 text-[10px] font-semibold text-[#FFA344]">
                                Public (allUsers)
                              </span>
                            ) : (
                              <span className="rounded-full border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 text-[10px] font-semibold text-[#4DAB9A]">
                                Authenticated IAM
                              </span>
                            )}
                          </td>
                          <td className="px-3.5 py-2">
                            <div className="flex flex-wrap gap-1">
                              <span
                                className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                                  svc.has_cloud_trace_env
                                    ? 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
                                    : 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]'
                                }`}
                              >
                                {svc.has_cloud_trace_env ? 'Trace ON' : 'Trace OFF'}
                              </span>
                              {(svc.ai_env_hints || []).slice(0, 3).map((h) => (
                                <span
                                  key={h}
                                  className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#9B9A97]"
                                >
                                  {h}
                                </span>
                              ))}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {(serverless?.artifact_registries || []).length > 0 && (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {serverless.artifact_registries.map((ar, idx) => (
                    <div key={ar.id || ar.name || idx} className="studio-well rounded-xl p-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#F0F0EF]">
                          <Box className="h-3.5 w-3.5 text-[#529CCA]" />
                          {ar.name}
                        </span>
                        <span className="font-mono text-[10.5px] text-[#9B9A97]">
                          {ar.format || 'DOCKER'} · {ar.location || '—'}
                        </span>
                      </div>
                      {Array.isArray(ar.ai_package_hints) && ar.ai_package_hints.length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1">
                          {ar.ai_package_hints.map((pkg) => (
                            <span
                              key={pkg}
                              className="rounded border border-[#529CCA]/25 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] text-[#529CCA]"
                            >
                              {pkg}
                            </span>
                          ))}
                        </div>
                      )}
                      {ar.vulnerability_note && (
                        <p className="mt-1.5 text-[11px] text-[#9B9A97]">{ar.vulnerability_note}</p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </SectionCard>
      )}

      {/* 4. Document AI / Managed Services & API Keys */}
      {show('services') && (
        <SectionCard
          id="gcp-services"
          title="Document AI, Managed AI Services & API Keys"
          subtitle="Inventory of Document AI, Vision, Speech, Language resources and API key restriction posture."
          icon={KeyRound}
          iconColor="text-[#FFA344]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {aiServices.length} AI services · {apiKeys.length} API keys
            </span>
          }
        >
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="studio-well rounded-xl p-3.5">
              <div className="mb-2 text-xs font-semibold text-[#F0F0EF]">
                Managed AI Services ({aiServices.length})
              </div>
              {aiServices.length === 0 ? (
                <p className="text-[11px] text-[#9B9A97]">
                  No Document AI, Vision, Speech, or Language resources deployed.
                </p>
              ) : (
                <div className="space-y-1.5">
                  {aiServices.map((svc, idx) => (
                    <div
                      key={svc.id || svc.name || idx}
                      className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#191919] px-3 py-2 text-xs"
                    >
                      <span className="font-semibold text-[#F0F0EF]">{svc.name}</span>
                      <span className="rounded bg-[#252525] px-2 py-0.5 font-mono text-[10.5px] text-[#529CCA]">
                        {svc.kind || 'AI Service'} · {svc.location || 'global'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="studio-well rounded-xl p-3.5">
              <div className="mb-2 text-xs font-semibold text-[#F0F0EF]">
                GCP API Keys ({apiKeys.length})
              </div>
              {apiKeys.length === 0 ? (
                <p className="text-[11px] text-[#9B9A97]">No GCP API keys discovered in project.</p>
              ) : (
                <div className="space-y-1.5">
                  {apiKeys.map((k, idx) => (
                    <div
                      key={k.uid || k.name || idx}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#191919] px-3 py-2 text-xs"
                    >
                      <div>
                        <div className="font-semibold text-[#F0F0EF]">
                          {k.display_name || k.uid || k.name}
                        </div>
                        <div className="font-mono text-[10px] text-[#9B9A97]">
                          {k.allows_generative_language
                            ? 'Generative Language / Gemini enabled'
                            : 'Scoped API target'}
                        </div>
                      </div>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                          k.unrestricted
                            ? 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
                            : 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                        }`}
                      >
                        {k.unrestricted ? 'Unrestricted' : 'Restricted'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </SectionCard>
      )}

      {/* 5. Label-Based Shadow AI Governance */}
      {show('labels') && (
        <SectionCard
          id="gcp-labels"
          title="Label-Based Shadow AI Governance"
          subtitle="Detects GCP AI and serverless resources missing required governance labels (owner, agent, repo)."
          icon={Tag}
          iconColor="text-[#FFA344]"
          badge={
            <div className="flex flex-wrap items-center gap-1 rounded-xl border border-white/[0.08] bg-[#191919] p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setLabelFilter('ALL')}
                className={`rounded-lg px-2.5 py-1 font-medium ${
                  labelFilter === 'ALL' ? 'bg-[#343433] text-[#F0F0EF]' : 'text-[#9B9A97]'
                }`}
              >
                All ({tagDetails.length})
              </button>
              <button
                type="button"
                onClick={() => setLabelFilter('MISSING')}
                className={`rounded-lg px-2.5 py-1 font-medium ${
                  labelFilter === 'MISSING' ? 'bg-[#3F2A1D] text-[#FFA344]' : 'text-[#9B9A97]'
                }`}
              >
                Missing Labels ({missingLabelDetails.length})
              </button>
              <button
                type="button"
                onClick={() => setLabelFilter('SHADOW')}
                className={`rounded-lg px-2.5 py-1 font-medium ${
                  labelFilter === 'SHADOW' ? 'bg-[#3D2222] text-[#FF7369]' : 'text-[#9B9A97]'
                }`}
              >
                Unlabelled Shadow ({unlabelledShadowDetails.length})
              </button>
            </div>
          }
        >
          {filteredLabelDetails.length === 0 ? (
            <EmptyNotice message="No GCP label governance records match this filter." />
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
                  {filteredLabelDetails.map((row) => {
                    const missing = Array.isArray(row.missing_tags) ? row.missing_tags : []
                    const isShadow = row.is_tag_shadow || row.tag_status === 'untagged_shadow'
                    const isIncomplete = !isShadow && (row.tag_status === 'incomplete' || missing.length > 0)
                    return (
                      <tr
                        key={row.workload_id || row.name}
                        onClick={() => row.workload_id && onOpenXray?.(row.workload_id)}
                        className={row.workload_id ? 'cursor-pointer hover:bg-[#252525]/70' : ''}
                      >
                        <td className="px-3.5 py-2">
                          <div className="font-semibold text-[#F0F0EF]">{row.name}</div>
                          <div className="text-[10.5px] text-[#6E6D6A]" title={row.resource_type}>
                            {formatResourceKind(row.resource_type)}
                          </div>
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
                          {isShadow ? (
                            <span className="rounded-full border border-[#FF7369]/30 bg-[#3D2222] px-2 py-0.5 text-[10px] font-semibold text-[#FF7369]">
                              Unlabelled Shadow ({missing.join(', ')})
                            </span>
                          ) : isIncomplete ? (
                            <span className="rounded-full border border-[#FFA344]/30 bg-[#3F2A1D] px-2 py-0.5 text-[10px] font-semibold text-[#FFA344]">
                              Incomplete Labels ({missing.join(', ')})
                            </span>
                          ) : (
                            <span className="rounded-full border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 text-[10px] font-semibold text-[#4DAB9A]">
                              Labelled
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

      {/* 6. Runtime Network & SCC */}
      {show('network') && (
        <SectionCard
          id="gcp-network"
          title="GCP Runtime Network & Security Command Center"
          subtitle="VPC Flow Logs, Cloud DNS, Cloud NAT, PSC, Firewall posture, and honest SCC project-scope accessibility."
          icon={Network}
          iconColor="text-[#9A6DD7]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {net?.vpcs_count ?? 0} VPCs · {net?.firewall_rules_count ?? 0} Firewall rules
            </span>
          }
        >
          <div className="space-y-4">
            {/* SCC Status Banner */}
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#191919] px-3.5 py-2.5 text-xs">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-[#F2C94C]" />
                <span className="font-semibold text-[#F0F0EF]">Security Command Center (SCC)</span>
                <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${sccMeta.cls}`}>
                  {sccMeta.label}
                </span>
              </div>
              <span className="text-[11px] text-[#9B9A97]">
                {scc?.note || 'SCC organization findings require org-level IAM access.'}
              </span>
            </div>

            {networkComponents.length === 0 ? (
              <EmptyNotice message="GCP runtime network breakdown was not recorded in this scan." />
            ) : (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
                {networkComponents.map(({ key, label, data }) => {
                  const meta = NETWORK_STATE_META[data.state] || NETWORK_STATE_META.not_deployed
                  return (
                    <div key={key} className="rounded-xl border border-white/[0.08] bg-[#191919] p-3.5">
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
          </div>
        </SectionCard>
      )}

      {/* 7. Artifact Analysis (Container CVEs) */}
      {show('cves') && (
        <SectionCard
          id="gcp-cves"
          title="Artifact Analysis (Container CVEs)"
          subtitle="Read-only container vulnerability & AI package scan from containeranalysis.googleapis.com occurrences."
          icon={PackageSearch}
          iconColor="text-[#FF7369]"
          badge={
            <div className="flex flex-wrap items-center gap-1.5">
              <StatusPill
                state={mapGcpPillState(artifactAnalysis?.status || 'not_queried')}
                label={formatEnumLabel(artifactAnalysis?.status || 'not_queried')}
              />
              <span
                className={`rounded-full border px-2.5 py-0.5 font-mono text-[10.5px] font-semibold tabular-nums ${
                  (artifactAnalysis?.critical_total ?? 0) > 0
                    ? 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
                    : 'border-white/[0.10] bg-[#252525] text-[#E6E6E5]'
                }`}
              >
                {artifactAnalysis?.critical_total ?? 0} crit · {artifactAnalysis?.high_total ?? 0} high
              </span>
            </div>
          }
        >
          {!artifactAnalysis || Object.keys(artifactAnalysis).length === 0 ? (
            <EmptyNotice message="Container Analysis CVE telemetry was not present in this scan snapshot." />
          ) : artifactAnalysis.status === 'rbac_or_api_required' ? (
            <div className="rounded-xl border border-[#FFA344]/30 bg-[#2B211B] p-3.5 text-xs text-[#E6E6E5]">
              <div className="font-semibold text-[#FFA344]">Container Analysis API / Viewer Permission Required</div>
              <p className="mt-1 text-[11px] text-[#9B9A97]">
                {artifactAnalysis.note ||
                  'Grant roles/containeranalysis.occurrences.viewer and enable containeranalysis.googleapis.com to inspect image CVEs.'}
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <div className="rounded-xl border border-white/[0.08] bg-[#191919] p-3">
                  <div className="text-[10.5px] text-[#9B9A97]">Occurrences</div>
                  <div className="mt-1 font-mono text-lg font-semibold text-[#F0F0EF] tabular-nums">
                    {artifactAnalysis.occurrences_count ?? 0}
                  </div>
                </div>
                <div className="rounded-xl border border-white/[0.08] bg-[#191919] p-3">
                  <div className="text-[10.5px] text-[#9B9A97]">Vulnerable Images</div>
                  <div className="mt-1 font-mono text-lg font-semibold text-[#F0F0EF] tabular-nums">
                    {artifactAnalysis.vulnerable_images_count ?? vulnerableImages.length}
                  </div>
                </div>
                <div className="rounded-xl border border-[#FF7369]/25 bg-[#2A1B1B] p-3">
                  <div className="text-[10.5px] text-[#FF7369]">Critical CVEs</div>
                  <div className="mt-1 font-mono text-lg font-semibold text-[#FF7369] tabular-nums">
                    {artifactAnalysis.critical_total ?? 0}
                  </div>
                </div>
                <div className="rounded-xl border border-[#FFA344]/25 bg-[#2B211B] p-3">
                  <div className="text-[10.5px] text-[#FFA344]">High CVEs</div>
                  <div className="mt-1 font-mono text-lg font-semibold text-[#FFA344] tabular-nums">
                    {artifactAnalysis.high_total ?? 0}
                  </div>
                </div>
              </div>

              {vulnerableImages.length === 0 ? (
                <EmptyNotice
                  message={
                    artifactAnalysis.note ||
                    'No container vulnerability occurrences recorded across scanned Artifact Registry / GCR images.'
                  }
                />
              ) : (
                <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/[0.08] bg-[#151515] text-[10px] uppercase text-[#9B9A97]">
                      <tr>
                        <th className="px-3.5 py-2">Image URI</th>
                        <th className="px-3.5 py-2">Severity Counts</th>
                        <th className="px-3.5 py-2">Top CVEs</th>
                        <th className="px-3.5 py-2">AI Packages</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                      {vulnerableImages.slice(0, 15).map((img, idx) => {
                        const uri = img.uri || img.resource_uri || img.image || img.name || `image-${idx}`
                        const cves = Array.isArray(img.top_cves) ? img.top_cves : []
                        const aiPkgs = Array.isArray(img.ai_packages) ? img.ai_packages : []
                        return (
                          <tr key={`${uri}-${idx}`}>
                            <td className="max-w-[260px] truncate px-3.5 py-2 font-mono text-[11px] text-[#529CCA]">
                              {uri}
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px] tabular-nums">
                              <span className="text-[#FF7369]">{img.critical_count ?? 0}C</span>{' '}
                              <span className="text-[#FFA344]">{img.high_count ?? 0}H</span>{' '}
                              <span className="text-[#E6E6E5]">{img.medium_count ?? 0}M</span>{' '}
                              <span className="text-[#9B9A97]">({img.fix_available_count ?? 0} fixable)</span>
                            </td>
                            <td className="px-3.5 py-2">
                              <div className="flex flex-wrap gap-1">
                                {cves.length === 0 ? (
                                  <span className="text-[10.5px] text-[#6E6D6A]">—</span>
                                ) : (
                                  cves.slice(0, 4).map((cve) => (
                                    <span
                                      key={cve}
                                      className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] text-[#E6E6E5]"
                                    >
                                      {cve}
                                    </span>
                                  ))
                                )}
                              </div>
                            </td>
                            <td className="px-3.5 py-2 font-mono text-[10.5px] text-[#9A6DD7]">
                              {aiPkgs.length > 0 ? aiPkgs.slice(0, 4).join(', ') : '—'}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </SectionCard>
      )}

      {/* 8. GKE Control Plane & Explicit Boundaries */}
      {show('gke') && (
        <SectionCard
          id="gcp-gke"
          title="GKE Control Plane & Explicit Read-Only Boundaries"
          subtitle="GKE clusters discovered via Cloud Asset Inventory plus explicit permissions beyond GCP Reader."
          icon={Box}
          iconColor="text-[#9A6DD7]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {gkeClusters.length} GKE cluster(s)
            </span>
          }
        >
          <div className="space-y-3">
            {gkeClusters.length === 0 ? (
              <EmptyNotice message="No GKE clusters (container.googleapis.com/Cluster) discovered in Cloud Asset Inventory for these projects." />
            ) : (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {gkeClusters.map((cl, idx) => (
                  <div
                    key={cl.id || cl.name || idx}
                    className="rounded-xl border border-white/[0.08] bg-[#191919] p-3.5 text-[11px]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[#F0F0EF]">{cl.name}</span>
                      <StatusPill
                        state={mapGcpPillState(cl.pod_inspection_status || 'requires_kubernetes_rbac')}
                        label={formatEnumLabel(cl.pod_inspection_status || 'requires_kubernetes_rbac')}
                      />
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-3 font-mono text-[10px] text-[#9B9A97]">
                      <span>Project: {cl.project_id || '—'}</span>
                      <span>Location: {cl.location || '—'}</span>
                      <span>State: {cl.state || '—'}</span>
                    </div>
                    {cl.note && <p className="mt-1.5 text-[11px] leading-snug text-[#9B9A97]">{cl.note}</p>}
                  </div>
                ))}
              </div>
            )}

            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
              <div className="rounded-xl border border-[#FFA344]/25 bg-[#241E19] p-3 text-[11px]">
                <div className="font-semibold text-[#FFA344]">GKE Pod &amp; Container Runtime Inspection</div>
                <p className="mt-1 leading-relaxed text-[#9B9A97]">
                  Cloud Asset Inventory exposes control-plane cluster posture only. Inspecting running pods, sidecars, and in-cluster secrets requires explicit Kubernetes RBAC (<code className="text-[#E6E6E5]">pods/list</code>) beyond GCP Viewer.
                </p>
              </div>
              <div className="rounded-xl border border-[#FFA344]/25 bg-[#241E19] p-3 text-[11px]">
                <div className="font-semibold text-[#FFA344]">Gemini for Google Workspace</div>
                <p className="mt-1 leading-relaxed text-[#9B9A97]">
                  Workspace AI add-ons, Docs/Gmail/Drive extensions, and Workspace audit events require Google Workspace Admin SDK delegation beyond GCP IAM project/folder Reader roles.
                </p>
              </div>
            </div>
          </div>
        </SectionCard>
      )}

      {/* 9. GCP Billing & Cost Attribution */}
      {show('billing') && (
        <SectionCard
          id="gcp-billing"
          title="GCP Billing & Cost Attribution"
          subtitle="Project billing status from cloudbilling.googleapis.com and optional 30-day BigQuery billing export breakdown."
          icon={CreditCard}
          iconColor="text-[#4DAB9A]"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {billing?.total_cost_30d !== null && billing?.total_cost_30d !== undefined
                ? `30d: ${Number(billing.total_cost_30d).toFixed(2)} ${billing.currency || 'USD'}`
                : `BQ Export: ${formatEnumLabel(billing?.bq_export_status || 'not_configured')}`}
            </span>
          }
        >
          {!billing || Object.keys(billing).length === 0 ? (
            <EmptyNotice message="GCP Billing metadata was not included in this scan snapshot." />
          ) : (
            <div className="space-y-3">
              {billingProjects.length > 0 && (
                <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                  {billingProjects.map((proj, idx) => (
                    <div
                      key={proj.project_id || idx}
                      className="flex items-center justify-between rounded-xl border border-white/[0.08] bg-[#191919] px-3.5 py-2.5 text-xs"
                    >
                      <div>
                        <div className="font-semibold text-[#F0F0EF]">{proj.project_id || 'project'}</div>
                        <div className="font-mono text-[10px] text-[#9B9A97]">
                          {proj.billing_account_masked || proj.billing_account_name || 'Account hidden'}
                        </div>
                      </div>
                      <span
                        className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          proj.billing_enabled
                            ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                            : 'border-white/[0.12] bg-[#252525] text-[#9B9A97]'
                        }`}
                      >
                        {proj.billing_enabled
                          ? 'Billing Enabled'
                          : proj.status
                            ? formatEnumLabel(proj.status)
                            : 'Disabled / Unknown'}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {billingByService.length === 0 ? (
                <EmptyNotice
                  message={
                    billing.note ||
                    `BigQuery Cloud Billing Export status: ${formatEnumLabel(billing.bq_export_status || 'not_configured')}. Set GCP_BILLING_BQ_TABLE for per-service and per-resource 30d spend.`
                  }
                />
              ) : (
                <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/[0.08] bg-[#151515] text-[10px] uppercase text-[#9B9A97]">
                      <tr>
                        <th className="px-3.5 py-2">GCP Service</th>
                        <th className="px-3.5 py-2 text-right">30d Spend</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                      {billingByService.slice(0, 20).map((svc, idx) => (
                        <tr key={`${svc.service || svc.description || idx}-${idx}`}>
                          <td className="px-3.5 py-2 font-semibold text-[#F0F0EF]">
                            {svc.service || svc.description || svc.name || '—'}
                          </td>
                          <td className="px-3.5 py-2 text-right font-mono tabular-nums text-[#4DAB9A]">
                            {Number(svc.cost_30d ?? svc.cost ?? 0).toFixed(2)}{' '}
                            {svc.currency || billing.currency || 'USD'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </SectionCard>
      )}

      {/* 10. Cloud Audit Logs & Effective Org Policies */}
      {show('audit') && (
        <SectionCard
          id="gcp-audit"
          title="Cloud Audit Logs & Effective Org Policies"
          subtitle="Admin Activity + Data Access audit logging for aiplatform/discoveryengine and project effective Org Policies."
          icon={History}
          iconColor="text-[#529CCA]"
          badge={
            <div className="flex flex-wrap items-center gap-2">
              {Object.entries(dataAccessMap).map(([svc, enabled]) => (
                <span
                  key={svc}
                  className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                    enabled
                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                      : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                  }`}
                >
                  {svc.split('.')[0]} DataAccess: {enabled ? 'ON' : 'OFF'}
                </span>
              ))}
              <input
                type="text"
                value={auditFilter}
                onChange={(e) => setAuditFilter(e.target.value)}
                placeholder="Filter method or principal…"
                aria-label="Filter GCP audit events"
                className="rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none"
              />
            </div>
          }
        >
          <div className="space-y-4">
            {filteredAudit.length === 0 ? (
              <EmptyNotice message="No GCP Cloud Audit Log entries returned in this query window." />
            ) : (
              <div className="max-h-[360px] overflow-auto rounded-xl border border-white/[0.08] bg-[#191919]">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase text-[#9B9A97]">
                    <tr>
                      <th className="px-3.5 py-2">Time</th>
                      <th className="px-3.5 py-2">Method</th>
                      <th className="px-3.5 py-2">Resource</th>
                      <th className="px-3.5 py-2">Principal</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06] text-[#E6E6E5]">
                    {filteredAudit.slice(0, 40).map((ev, idx) => (
                      <tr key={ev.insert_id || ev.event_id || idx}>
                        <td className="whitespace-nowrap px-3.5 py-2 font-mono text-[10.5px] text-[#9B9A97]">
                          {formatDate(ev.timestamp)}
                        </td>
                        <td className="px-3.5 py-2 font-mono text-[11px] text-[#529CCA]">
                          {ev.method_name || ev.operation_name || '—'}
                        </td>
                        <td className="px-3.5 py-2 font-mono text-[10.5px] text-[#E6E6E5]">
                          {ev.resource_name || '—'}
                        </td>
                        <td className="px-3.5 py-2 font-mono text-[11px] text-[#9B9A97]">
                          {ev.principal_email || ev.caller || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Effective Org Policies */}
            <div className="studio-well rounded-xl p-3.5">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-xs font-semibold text-[#F0F0EF]">
                  Effective Project Org Policies ({(orgPolicy?.policies || []).length})
                </span>
                <StatusPill
                  state={mapGcpPillState(orgPolicy?.status || 'unknown')}
                  label={formatEnumLabel(orgPolicy?.status || 'unknown')}
                />
              </div>
              {(orgPolicy?.policies || []).length === 0 ? (
                <p className="text-[11px] text-[#9B9A97]">
                  No effective Org Policies returned (or policy viewer returned empty).
                </p>
              ) : (
                <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                  {orgPolicy.policies.map((p, idx) => (
                    <div
                      key={p.constraint || p.name || idx}
                      className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#191919] px-3 py-2 text-[11px]"
                    >
                      <span className="truncate font-mono text-[#E6E6E5]">
                        {p.constraint || p.name}
                      </span>
                      <span className="shrink-0 rounded bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#4DAB9A]">
                        {p.enforced ? 'Enforced' : p.status ? formatEnumLabel(p.status) : 'Configured'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Egress Controls (NGFW / SWP / DNS Response) & Monitoring Metrics */}
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="studio-well rounded-xl p-3.5">
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-xs font-semibold text-[#F0F0EF]">
                    AI Egress Controls (NGFW · SWP · DNS Response)
                  </span>
                  <span className="font-mono text-[10.5px] text-[#9B9A97]">
                    {(gcp?.egress_controls?.ngfw_policies || []).length} NGFW · {(gcp?.egress_controls?.dns_response_policies || []).length} DNS
                  </span>
                </div>
                <div className="space-y-1.5 text-[11px] text-[#9B9A97]">
                  {Object.entries(gcp?.egress_controls?.component_states || {}).map(([k, st]) => (
                    <div key={k} className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#191919] px-2.5 py-1.5">
                      <span className="font-medium text-[#E6E6E5]">{formatEnumLabel(k)}</span>
                      <div className="flex items-center gap-2 text-right">
                        {st?.state && (
                          <StatusPill state={mapGcpPillState(st.state)} label={formatEnumLabel(st.state)} />
                        )}
                        {st?.note && <span className="text-[10.5px] text-[#9B9A97]">{st.note}</span>}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
              <div className="studio-well rounded-xl p-3.5">
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-xs font-semibold text-[#F0F0EF]">
                    Cloud Monitoring AI Metrics &amp; Observability
                  </span>
                  <span className="font-mono text-[10.5px] text-[#9B9A97]">
                    {(gcp?.metrics?.series || []).length} series
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-[#9B9A97]">
                  <span>Metrics:</span>
                  <StatusPill
                    state={mapGcpPillState(gcp?.metrics?.status || 'unavailable')}
                    label={formatEnumLabel(gcp?.metrics?.status || 'unavailable')}
                  />
                  <span>
                    · Observability entries: <span className="font-mono text-[#E6E6E5]">{(gcp?.observability || []).length}</span>
                  </span>
                  <span>
                    · Privacy review flags: <span className="font-mono text-[#E6E6E5]">{(gcp?.privacy_review_resources || []).length}</span>
                  </span>
                </div>
                {(gcp?.privacy_review_resources || []).length > 0 && (
                  <p className="mt-1.5 font-mono text-[10.5px] text-[#F2C94C]">
                    Privacy review: {gcp.privacy_review_resources.join(', ')}
                  </p>
                )}
              </div>
            </div>

            {/* Flow Attribution, Classification Evidence, SCC Findings & Quarantine Readiness */}
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="studio-well rounded-xl p-3.5">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-xs font-semibold text-[#F0F0EF]">VPC Flow Attribution</span>
                  <span className="font-mono text-[10.5px] text-[#9B9A97]">
                    Attributed: {gcp?.flow_attribution?.attributed ?? 0} · Ambiguous: {gcp?.flow_attribution?.ambiguous ?? 0} · Unattributed: {gcp?.flow_attribution?.unattributed ?? 0}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-[#9B9A97]">
                  <span>SCC:</span>
                  <StatusPill state={mapGcpPillState(gcp?.scc_status?.status || 'not_accessible')} label={sccMeta.label} />
                  <span>
                    · Findings: <span className="font-mono text-[#E6E6E5]">{(gcp?.scc_status?.findings || []).length}</span>
                  </span>
                </div>
              </div>
              <div className="studio-well rounded-xl p-3.5">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-xs font-semibold text-[#F0F0EF]">Controls, Classification &amp; Integrations</span>
                  <span className="font-mono text-[10.5px] text-[#9B9A97]">
                    {(gcp?.enforcement_findings || []).length} policy finding(s)
                  </span>
                </div>
                <p className="text-[11px] text-[#9B9A97]">
                  CNAPP/SIEM: <span className="font-mono text-[#E6E6E5]">{gcp?.integrations?.cnapp || gcp?.integrations?.siem ? 'Configured' : 'Standby (Dry Run)'}</span>
                  {' · '}Quarantine gate: <span className="font-mono text-[#4DAB9A]">Separation of Duties + Fingerprint</span>
                </p>
              </div>
            </div>
          </div>
        </SectionCard>
      )}
      {section === 'ALL' && <CloudExtrasPanel cloud="gcp" data={gcp} />}
    </div>
  )
}

