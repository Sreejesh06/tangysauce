import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  ExternalLink,
  FileCode2,
  GitBranch,
  KeyRound,
  Layers,
  Loader2,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
  Terminal,
} from 'lucide-react'
import { CloudBadge, SectionCard, StatusPill } from '../shared/ui'
import {
  formatEnumLabel,
  formatGovernanceState,
  getGovernanceBadgeStyle,
} from '../../utils/postureAdapter'

const TOKEN_STORAGE_KEY = 'aispm_integration_token'

const PROVIDER_FILTERS = [
  { id: 'all', label: 'All Providers' },
  { id: 'github', label: 'GitHub' },
  { id: 'gitlab', label: 'GitLab' },
  { id: 'bitbucket', label: 'Bitbucket' },
  { id: 'azure_devops', label: 'Azure DevOps' },
]

const CLOUD_FILTERS = [
  { id: 'all', label: 'All Clouds' },
  { id: 'aws', label: 'AWS' },
  { id: 'azure', label: 'Azure' },
  { id: 'gcp', label: 'GCP' },
]

const CICD_RULES = ['ALL', 'CICD1', 'CICD2', 'CICD3', 'CICD4', 'CICD5', 'CICD6', 'CICD7']
const SEVERITY_FILTERS = ['ALL', 'critical', 'high', 'medium', 'low']

const RULE_REMEDIATION = {
  CICD1: 'Route pipeline AI SDK calls through an enterprise AI gateway with prompt logging and egress controls.',
  CICD2: 'Remove embedded or plain-text AI API keys; bind scoped workload identity / OIDC secrets instead.',
  CICD3: 'Verify model artifact checksums/signatures and pin immutable model revisions from approved registries.',
  CICD4: 'Require plan review, environment protection rules, and least-privilege IAM before deploying AI infrastructure.',
  CICD5: 'Add an OPA / Checkov / tfsec policy gate to CI before applying AI Terraform or Bicep changes.',
  CICD6: 'Replace long-lived static cloud credentials with short-lived OIDC federation (workload identity).',
  CICD7: 'Restrict untrusted PR triggers (e.g. pull_request_target / issue_comment) from invoking AI agents or write tokens.',
}

function readStoredToken() {
  if (typeof window === 'undefined') return ''
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || ''
  } catch {
    return ''
  }
}

function formatProviderLabel(provider) {
  const key = String(provider || '').trim().toLowerCase()
  if (key === 'github') return 'GitHub'
  if (key === 'gitlab') return 'GitLab'
  if (key === 'bitbucket') return 'Bitbucket'
  if (key === 'azure_devops' || key === 'ado') return 'Azure DevOps'
  if (key === 'local') return 'Local Repo'
  return formatEnumLabel(provider)
}

function providerTone(provider) {
  const key = String(provider || '').trim().toLowerCase()
  if (key === 'github') return 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]'
  if (key === 'gitlab') return 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
  if (key === 'bitbucket') return 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
  return 'border-white/[0.12] bg-[#252525] text-[#E6E6E5]'
}

function severityOrder(sev) {
  const key = String(sev || '').trim().toLowerCase()
  if (key === 'critical') return 0
  if (key === 'high') return 1
  if (key === 'medium') return 2
  if (key === 'low') return 3
  return 4
}

function extractRulePrefix(ruleId) {
  const raw = String(ruleId || '').trim().toUpperCase()
  return raw.split('-', 1)[0] || raw
}

function declHasIacDrift(decl) {
  const match = decl?.registry_match
  const items = Array.isArray(match?.iac_drift) ? match.iac_drift : []
  return Boolean(match?.has_iac_drift) || items.length > 0
}

export default function CodeCicdPanel({
  runtimeMode = 'live',
  refreshNonce = 0,
  onOpenIntegrations,
  onSwitchMode,
  onSelectWorkload,
}) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [actionBanner, setActionBanner] = useState(null)
  const [triggeringScan, setTriggeringScan] = useState(false)

  const [providerFilter, setProviderFilter] = useState('all')
  const [cloudFilter, setCloudFilter] = useState('all')
  const [selectedRepo, setSelectedRepo] = useState('')
  const [ruleFilter, setRuleFilter] = useState('ALL')
  const [severityFilter, setSeverityFilter] = useState('ALL')
  const [activeSection, setActiveSection] = useState('all')
  const [iacDriftOnly, setIacDriftOnly] = useState(false)

  const abortRef = useRef(null)
  const pollTimerRef = useRef(null)

  const loadCicdPosture = useCallback(async ({ silent = false } = {}) => {
    if (abortRef.current) abortRef.current.abort()
    const controller = new AbortController()
    abortRef.current = controller

    if (!silent) {
      setLoading(true)
      setError('')
    }

    try {
      const res = await fetch('/api/cicd-posture', { signal: controller.signal })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const payload = await res.json()
      if (!controller.signal.aborted) {
        setData(payload)
        setError('')
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return
      setError(`Unable to load Code & Terraform posture (${err.message}).`)
    } finally {
      if (!controller.signal.aborted && !silent) {
        setLoading(false)
      }
    }
  }, [])

  useEffect(() => {
    loadCicdPosture()
    return () => {
      if (abortRef.current) abortRef.current.abort()
      if (pollTimerRef.current) {
        window.clearTimeout(pollTimerRef.current)
        pollTimerRef.current = null
      }
    }
  }, [loadCicdPosture, runtimeMode, refreshNonce])

  const refreshInProgress = Boolean(data?.refresh_in_progress)

  // Live polling while background SCM scan is running
  useEffect(() => {
    if (pollTimerRef.current) {
      window.clearTimeout(pollTimerRef.current)
      pollTimerRef.current = null
    }
    if (!refreshInProgress) return
    pollTimerRef.current = window.setTimeout(() => {
      loadCicdPosture({ silent: true })
    }, 2000)
    return () => {
      if (pollTimerRef.current) {
        window.clearTimeout(pollTimerRef.current)
        pollTimerRef.current = null
      }
    }
  }, [refreshInProgress, data?.scanned_at, loadCicdPosture])

  const handleRescanRepos = async () => {
    setTriggeringScan(true)
    setActionBanner(null)
    try {
      const token = readStoredToken()
      const headers = { 'Content-Type': 'application/json' }
      if (token) headers['X-AISPM-Token'] = token

      const res = await fetch('/api/setup/scm/scan', {
        method: 'POST',
        headers,
      })
      if (res.status === 401) {
        setActionBanner({
          ok: false,
          text: 'Admin token required to start a remote repository scan. Unlock in Integrations Setup.',
        })
        if (typeof onOpenIntegrations === 'function') onOpenIntegrations('scm')
        return
      }
      if (!res.ok) {
        let detail = `HTTP ${res.status}`
        try {
          const body = await res.json()
          if (body?.detail) detail = String(body.detail)
        } catch {
          // ignore
        }
        throw new Error(detail)
      }
      const resData = await res.json()
      setActionBanner({
        ok: true,
        text:
          resData?.status === 'already_running'
            ? 'Repository & Terraform scan is already running…'
            : 'Repository & Terraform scan started. Polling for updated posture…',
      })
      await loadCicdPosture({ silent: true })
    } catch (err) {
      setActionBanner({
        ok: false,
        text: err?.message || 'Unable to start repository rescan.',
      })
    } finally {
      setTriggeringScan(false)
    }
  }

  const repositories = useMemo(
    () => (Array.isArray(data?.repositories) ? data.repositories : []),
    [data]
  )
  const rawFindings = useMemo(
    () => (Array.isArray(data?.findings) ? data.findings : []),
    [data]
  )
  const topErrors = useMemo(
    () => (Array.isArray(data?.errors) ? data.errors : []),
    [data]
  )

  const extraProviders = useMemo(() => {
    const known = new Set(PROVIDER_FILTERS.map((p) => p.id))
    const extras = []
    for (const r of repositories) {
      const p = String(r?.provider || '').toLowerCase()
      if (p && !known.has(p)) {
        known.add(p)
        extras.push({ id: p, label: formatProviderLabel(p) })
      }
    }
    return [...PROVIDER_FILTERS, ...extras]
  }, [repositories])

  const filteredRepos = useMemo(() => {
    return repositories.filter((repo) => {
      const prov = String(repo?.provider || '').toLowerCase()
      if (providerFilter !== 'all' && prov !== providerFilter) return false
      if (cloudFilter !== 'all') {
        const decls = Array.isArray(repo?.iac_declarations) ? repo.iac_declarations : []
        const hasCloud = decls.some(
          (d) => String(d?.cloud || '').toLowerCase() === cloudFilter
        )
        if (!hasCloud) return false
      }
      return true
    })
  }, [repositories, providerFilter, cloudFilter])

  const visibleRepoNames = useMemo(() => {
    if (selectedRepo) return new Set([selectedRepo])
    return new Set(filteredRepos.map((r) => r.full_name))
  }, [filteredRepos, selectedRepo])

  const iacDeclarations = useMemo(() => {
    const rows = []
    for (const repo of filteredRepos) {
      if (selectedRepo && repo.full_name !== selectedRepo) continue
      const decls = Array.isArray(repo?.iac_declarations) ? repo.iac_declarations : []
      for (const decl of decls) {
        if (!decl || typeof decl !== 'object') continue
        const cloud = String(decl.cloud || '').toLowerCase()
        if (cloudFilter !== 'all' && cloud !== cloudFilter) continue
        rows.push({
          ...decl,
          _repoName: repo.full_name || '',
          _provider: repo.provider || '',
        })
      }
    }
    return rows
  }, [filteredRepos, selectedRepo, cloudFilter])

  const filteredFindings = useMemo(() => {
    return rawFindings
      .filter((f) => {
        if (!f || typeof f !== 'object') return false
        const prov = String(f.provider || '').toLowerCase()
        if (providerFilter !== 'all' && prov && prov !== providerFilter) return false
        if (selectedRepo && f.repo !== selectedRepo) return false
        if (
          !selectedRepo &&
          (providerFilter !== 'all' || cloudFilter !== 'all') &&
          f.repo &&
          !visibleRepoNames.has(f.repo)
        ) {
          return false
        }
        const prefix = extractRulePrefix(f.rule_id)
        if (ruleFilter !== 'ALL' && prefix !== ruleFilter) return false
        const sev = String(f.severity || '').toLowerCase()
        if (severityFilter !== 'ALL' && sev !== severityFilter) return false
        return true
      })
      .sort((a, b) => severityOrder(a.severity) - severityOrder(b.severity))
  }, [
    rawFindings,
    providerFilter,
    cloudFilter,
    selectedRepo,
    visibleRepoNames,
    ruleFilter,
    severityFilter,
  ])

  const driftedIacCount = useMemo(
    () => iacDeclarations.filter(declHasIacDrift).length,
    [iacDeclarations]
  )

  const visibleIacDeclarations = useMemo(
    () => (iacDriftOnly ? iacDeclarations.filter(declHasIacDrift) : iacDeclarations),
    [iacDeclarations, iacDriftOnly]
  )

  const kpis = useMemo(() => {
    const summary = data?.summary || {}
    const totalIac = iacDeclarations.length
    const mcpServers = filteredRepos.reduce(
      (sum, r) => sum + (Array.isArray(r?.mcp_servers) ? r.mcp_servers.length : 0),
      0
    )
    const aiRepos = filteredRepos.filter(
      (r) =>
        (r.ai_sdks && r.ai_sdks.length > 0) ||
        (r.iac_declarations && r.iac_declarations.length > 0) ||
        (r.mcp_servers && r.mcp_servers.length > 0) ||
        (r.findings_count ?? 0) > 0
    ).length
    const highCount = filteredFindings.filter((f) => {
      const s = String(f.severity || '').toLowerCase()
      return s === 'high' || s === 'critical'
    }).length

    const hasActiveFilter =
      providerFilter !== 'all' ||
      cloudFilter !== 'all' ||
      Boolean(selectedRepo) ||
      ruleFilter !== 'ALL' ||
      severityFilter !== 'ALL'

    return {
      repos: hasActiveFilter ? filteredRepos.length : summary.repositories ?? repositories.length,
      aiRepos: hasActiveFilter ? aiRepos : summary.ai_repositories ?? aiRepos,
      iacResources: hasActiveFilter ? totalIac : summary.iac_declarations ?? totalIac,
      iacDrift: hasActiveFilter ? driftedIacCount : summary.iac_drift_count ?? driftedIacCount,
      mcpServers: hasActiveFilter ? mcpServers : summary.mcp_servers ?? mcpServers,
      highFindings: hasActiveFilter ? highCount : summary.high_findings ?? highCount,
    }
  }, [
    data,
    repositories.length,
    filteredRepos,
    iacDeclarations.length,
    driftedIacCount,
    filteredFindings,
    providerFilter,
    cloudFilter,
    selectedRepo,
    ruleFilter,
    severityFilter,
  ])

  const isDemo = Boolean(data?.demo || data?.status === 'demo' || runtimeMode === 'demo')
  const isEmpty = !loading && repositories.length === 0 && !refreshInProgress

  return (
    <div className="space-y-5">
      {/* Header Bar */}
      <div className="flex flex-wrap items-start justify-between gap-3 rounded-2xl border border-white/[0.08] bg-[#202020] p-4 sm:p-5">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#529CCA]/30 bg-[#1E3244] px-2.5 py-0.5 text-[10.5px] font-semibold text-[#529CCA]">
              <Code2 className="h-3 w-3" /> Shift-Left SCM &amp; IaC Posture
            </span>
            {data?.status && (
              <StatusPill
                state={
                  data.status === 'ok' || data.status === 'scanned'
                    ? 'ok'
                    : data.status === 'partial'
                      ? 'partial'
                      : data.status === 'demo'
                        ? 'warn'
                        : 'pending'
                }
                label={formatEnumLabel(data.status)}
              />
            )}
            {data?.scanned_at && (
              <span className="font-mono text-[10.5px] text-[#9B9A97]">
                Scanned {new Date(data.scanned_at).toLocaleTimeString()}
              </span>
            )}
          </div>
          <h1 className="mt-1.5 text-lg font-semibold text-[#F0F0EF]">
            Code, Terraform &amp; CI/CD AI Posture
          </h1>
          <p className="mt-0.5 text-xs text-[#9B9A97]">
            Discover AI SDKs, Terraform/Bicep/CloudFormation AI resources matched against the governance registry, and pipeline risks (`CICD1`–`CICD7`).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onOpenIntegrations?.('scm')}
            className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.12] bg-[#252525] px-3 py-2 text-xs font-semibold text-[#E6E6E5] transition hover:border-white/[0.20] hover:bg-[#2F2F2F]"
          >
            <SlidersHorizontal className="h-3.5 w-3.5 text-[#529CCA]" />
            <span>Configure SCM</span>
          </button>

          <button
            type="button"
            disabled={isDemo || triggeringScan || refreshInProgress}
            onClick={handleRescanRepos}
            className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-3.5 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-45"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${triggeringScan || refreshInProgress ? 'animate-spin' : ''}`}
            />
            <span>
              {refreshInProgress ? 'Scanning repos…' : triggeringScan ? 'Starting…' : 'Rescan Repos'}
            </span>
          </button>
        </div>
      </div>

      {/* Live Scanning Banner */}
      {refreshInProgress && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-[#529CCA]/35 bg-[#1E3244] px-4 py-2.5 text-xs text-[#E6E6E5]">
          <div className="flex items-center gap-2">
            <Loader2 className="h-4 w-4 animate-spin text-[#529CCA]" />
            <span>
              <strong>Scanning repositories…</strong> Parsing Terraform/IaC modules, AI SDK manifests, and CI/CD pipelines in background.
            </span>
          </div>
          <span className="font-mono text-[10.5px] text-[#529CCA]">Live polling</span>
        </div>
      )}

      {/* Demo Mode Notice */}
      {isDemo && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#FFA344]/35 bg-[#2B211B] px-4 py-2.5 text-xs">
          <div className="flex items-center gap-2 text-[#FFA344]">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              Demo Replay ($0/day) does not crawl live GitHub, GitLab, or Bitbucket repositories. Switch to Live mode to scan your SCM orgs.
            </span>
          </div>
          {onSwitchMode && (
            <button
              type="button"
              onClick={() => onSwitchMode('live')}
              className="rounded-lg bg-[#FFA344] px-3 py-1 text-[11px] font-semibold text-[#191919] transition hover:bg-[#FFB566]"
            >
              Switch to Live
            </button>
          )}
        </div>
      )}

      {actionBanner && (
        <div
          className={`flex items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
            actionBanner.ok
              ? 'border-[#4DAB9A]/30 bg-[#1B2825] text-[#4DAB9A]'
              : 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
          }`}
        >
          <span>{actionBanner.text}</span>
          <button
            type="button"
            onClick={() => setActionBanner(null)}
            className="text-[11px] font-semibold underline"
          >
            Dismiss
          </button>
        </div>
      )}

      {error && (
        <div className="flex items-center justify-between gap-2 rounded-xl border border-[#FF7369]/30 bg-[#3D2222] px-4 py-3 text-xs text-[#FF7369]">
          <span>{error}</span>
          <button type="button" onClick={() => loadCicdPosture()} className="font-semibold underline">
            Retry
          </button>
        </div>
      )}

      {/* Top-level SCM Errors (rate limits / invalid base URL / partial auth) */}
      {topErrors.length > 0 && (
        <div className="rounded-xl border border-[#FFA344]/30 bg-[#2B211B] p-3.5 text-xs space-y-1.5">
          <div className="flex items-center gap-2 font-semibold text-[#FFA344]">
            <AlertTriangle className="h-4 w-4" />
            <span>Partial SCM Collection Warnings ({topErrors.length})</span>
          </div>
          <ul className="space-y-1 font-mono text-[11px] text-[#E6E6E5]">
            {topErrors.slice(0, 6).map((err, idx) => (
              <li key={idx}>
                [{err.provider || 'scm'}{err.org ? `:${err.org}` : ''}] {err.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      {loading && !data ? (
        <div className="flex items-center justify-center gap-2 rounded-2xl border border-white/[0.08] bg-[#202020] py-16 text-xs text-[#9B9A97]">
          <Loader2 className="h-4 w-4 animate-spin text-[#529CCA]" />
          <span>Loading Code &amp; Terraform posture…</span>
        </div>
      ) : isEmpty ? (
        /* Rich Empty-State CTA */
        <div className="rounded-2xl border border-white/[0.10] bg-[#202020] p-8 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-[#529CCA]/30 bg-[#1E3244]">
            <GitBranch className="h-6 w-6 text-[#529CCA]" />
          </div>
          <h2 className="mt-4 text-base font-semibold text-[#F0F0EF]">
            Connect GitHub, GitLab, or Bitbucket to scan AI code &amp; Terraform
          </h2>
          <p className="mx-auto mt-1.5 max-w-xl text-xs leading-relaxed text-[#9B9A97]">
            Discover declared Vertex AI, Bedrock, SageMaker, and Azure OpenAI resources in Terraform/Bicep/CloudFormation, cross-match them against your runtime AI Registry, and flag pipeline risks (`CICD1`–`CICD7`) in one click.
          </p>
          <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
            <button
              type="button"
              onClick={() => onOpenIntegrations?.('scm')}
              className="inline-flex items-center gap-2 rounded-xl bg-[#E6E6E5] px-4 py-2.5 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0]"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span>Configure GitHub / GitLab / Bitbucket</span>
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* KPI Strip */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            {[
              { label: 'Repos Scanned', val: kpis.repos, tone: 'text-[#F0F0EF]', sub: 'Configured SCM orgs' },
              { label: 'AI Repos', val: kpis.aiRepos, tone: 'text-[#529CCA]', sub: 'AI SDKs, IaC, MCP, or pipelines' },
              {
                label: 'Terraform / IaC AI Resources',
                val: kpis.iacResources,
                tone: 'text-[#4DAB9A]',
                sub:
                  kpis.iacDrift > 0 ? (
                    <span className="font-mono font-semibold text-[#FFA344] tabular-nums">
                      IaC Drift: {kpis.iacDrift}
                    </span>
                  ) : (
                    'Declared cloud AI assets'
                  ),
              },
              {
                label: 'MCP Servers',
                val: kpis.mcpServers,
                tone: kpis.mcpServers > 0 ? 'text-[#529CCA]' : 'text-[#9B9A97]',
                sub: 'Declared MCP manifests',
              },
              {
                label: 'CI/CD High Findings',
                val: kpis.highFindings,
                tone: kpis.highFindings > 0 ? 'text-[#FF7369]' : 'text-[#4DAB9A]',
                sub: 'High & Critical CICD1–CICD7',
              },
            ].map((kpi) => (
              <div
                key={kpi.label}
                className="studio-well rounded-xl border border-white/[0.08] p-3.5"
              >
                <div className="text-[11px] font-medium text-[#9B9A97]">{kpi.label}</div>
                <div className={`mt-1 font-mono text-2xl font-semibold tabular-nums ${kpi.tone}`}>
                  {kpi.val}
                </div>
                <div className="mt-0.5 text-[10.5px] text-[#6E6D6A]">{kpi.sub}</div>
              </div>
            ))}
          </div>

          {/* Filter Strip */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-white/[0.08] bg-[#202020] px-3.5 py-2.5">
            <div className="flex flex-wrap items-center gap-2">
              {/* Provider Pills */}
              <div className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
                {extraProviders.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      setProviderFilter(p.id)
                      setSelectedRepo('')
                    }}
                    className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                      providerFilter === p.id
                        ? 'bg-[#343433] text-[#F0F0EF]'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>

              {/* Cloud Pills */}
              <div className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
                {CLOUD_FILTERS.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => setCloudFilter(c.id)}
                    className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                      cloudFilter === c.id
                        ? 'bg-[#343433] text-[#F0F0EF]'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    {c.label}
                  </button>
                ))}
              </div>

              {selectedRepo && (
                <button
                  type="button"
                  onClick={() => setSelectedRepo('')}
                  className="inline-flex items-center gap-1 rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1 font-mono text-[11px] text-[#529CCA]"
                >
                  <span>Repo: {selectedRepo}</span>
                  <span>×</span>
                </button>
              )}
            </div>

            {/* Section View Switcher */}
            <div className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
              {[
                { id: 'all', label: 'All Sections' },
                { id: 'repos', label: `Repos (${filteredRepos.length})` },
                { id: 'iac', label: `Terraform & IaC (${iacDeclarations.length})` },
                { id: 'findings', label: `CI/CD Findings (${filteredFindings.length})` },
              ].map((sec) => (
                <button
                  key={sec.id}
                  type="button"
                  onClick={() => setActiveSection(sec.id)}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                    activeSection === sec.id
                      ? 'bg-[#343433] text-[#F0F0EF]'
                      : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                  }`}
                >
                  {sec.label}
                </button>
              ))}
            </div>
          </div>

          {/* 1. Scanned Repositories */}
          {(activeSection === 'all' || activeSection === 'repos') && (
            <SectionCard
              title={`Scanned Repositories (${filteredRepos.length})`}
              icon={GitBranch}
              right={
                <span className="text-[11px] text-[#9B9A97]">
                  Click any repository card to filter IaC &amp; CI/CD findings
                </span>
              }
            >
              {filteredRepos.length === 0 ? (
                <p className="text-xs text-[#9B9A97]">No repositories match the current filters.</p>
              ) : (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {filteredRepos.map((repo) => {
                    const isSelected = selectedRepo === repo.full_name
                    const sdks = Array.isArray(repo.ai_sdks) ? repo.ai_sdks : []
                    const mcpServers = Array.isArray(repo.mcp_servers) ? repo.mcp_servers : []
                    const iacCount = Array.isArray(repo.iac_declarations)
                      ? repo.iac_declarations.length
                      : 0
                    const pipeCount = Array.isArray(repo.pipelines) ? repo.pipelines.length : 0
                    const repoErrors = Array.isArray(repo.errors) ? repo.errors : []

                    return (
                      <div
                        key={`${repo.provider}-${repo.full_name}`}
                        onClick={() =>
                          setSelectedRepo((prev) =>
                            prev === repo.full_name ? '' : repo.full_name
                          )
                        }
                        className={`cursor-pointer rounded-xl border p-3.5 transition ${
                          isSelected
                            ? 'border-[#529CCA]/50 bg-[#1D2832]'
                            : 'border-white/[0.08] bg-[#191919] hover:border-white/[0.16]'
                        }`}
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span
                                className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[10px] font-semibold ${providerTone(
                                  repo.provider
                                )}`}
                              >
                                {formatProviderLabel(repo.provider)}
                              </span>
                              <span className="truncate font-mono text-xs font-semibold text-[#F0F0EF]">
                                {repo.full_name}
                              </span>
                            </div>
                            <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[10.5px] text-[#9B9A97]">
                              {repo.default_branch && <span>branch: {repo.default_branch}</span>}
                              {repo.commit_sha && (
                                <span>sha: {String(repo.commit_sha).slice(0, 7)}</span>
                              )}
                            </div>
                          </div>

                          <div className="flex items-center gap-1.5">
                            {repo.truncated && (
                              <StatusPill state="partial" label="truncated" />
                            )}
                            {repo.archived && (
                              <StatusPill state="disabled" label="archived" />
                            )}
                            {repo.url && (
                              <a
                                href={repo.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                onClick={(e) => e.stopPropagation()}
                                className="rounded-md border border-white/[0.08] bg-[#252525] p-1 text-[#9B9A97] transition hover:text-[#E6E6E5]"
                                title="Open repository"
                              >
                                <ExternalLink className="h-3 w-3" />
                              </a>
                            )}
                          </div>
                        </div>

                        <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px]">
                          <span className="rounded-md border border-white/[0.06] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5]">
                            IaC: {iacCount}
                          </span>
                          <span className="rounded-md border border-white/[0.06] bg-[#252525] px-2 py-0.5 font-mono text-[#E6E6E5]">
                            Pipelines: {pipeCount}
                          </span>
                          {mcpServers.length > 0 && (
                            <span className="rounded-md border border-[#529CCA]/30 bg-[#1E3244] px-2 py-0.5 font-mono text-[#529CCA]">
                              MCP: {mcpServers.length}
                            </span>
                          )}
                          <span
                            className={`rounded-md border px-2 py-0.5 font-mono ${
                              (repo.findings_count ?? 0) > 0
                                ? 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                                : 'border-white/[0.06] bg-[#252525] text-[#9B9A97]'
                            }`}
                          >
                            Findings: {repo.findings_count ?? 0}
                          </span>
                        </div>

                        {sdks.length > 0 && (
                          <div className="mt-2.5 flex flex-wrap gap-1">
                            {sdks.map((sdk) => (
                              <span
                                key={sdk}
                                className="rounded border border-[#9A6DD7]/30 bg-[#312442] px-1.5 py-0.5 font-mono text-[10px] text-[#C8A8F8]"
                              >
                                {sdk}
                              </span>
                            ))}
                          </div>
                        )}

                        {mcpServers.length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1">
                            {mcpServers.map((srv, idx) => {
                              const name = srv?.name || 'unknown'
                              const tooltip = [
                                srv?.transport ? `transport: ${srv.transport}` : '',
                                srv?.target_host ? `host: ${srv.target_host}` : '',
                                srv?.path ? `path: ${srv.path}` : '',
                              ]
                                .filter(Boolean)
                                .join(' · ')
                              return (
                                <span
                                  key={`${name}-${srv?.path || idx}-${idx}`}
                                  title={tooltip || undefined}
                                  className="rounded border border-[#529CCA]/30 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] text-[#7CC4F5]"
                                >
                                  mcp:{name}
                                </span>
                              )
                            })}
                          </div>
                        )}

                        {repoErrors.length > 0 && (
                          <div className="mt-2.5 rounded-lg border border-[#FFA344]/25 bg-[#2B211B] px-2.5 py-1.5 font-mono text-[10.5px] text-[#FFA344]">
                            {repoErrors[0].message}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </SectionCard>
          )}

          {/* 2. Terraform & IaC AI Resources */}
          {(activeSection === 'all' || activeSection === 'iac') && (
            <SectionCard
              title={`Terraform & IaC AI Resources (${visibleIacDeclarations.length})`}
              icon={Layers}
              right={
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    aria-pressed={iacDriftOnly}
                    onClick={() => setIacDriftOnly((prev) => !prev)}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold transition tabular-nums ${
                      iacDriftOnly
                        ? 'border-[#FFA344]/50 bg-[#3F2A1D] text-[#FFA344]'
                        : driftedIacCount > 0
                          ? 'border-[#FFA344]/30 bg-[#2B211B] text-[#FFA344] hover:border-[#FFA344]/50'
                          : 'border-white/[0.10] bg-[#161616] text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    <AlertTriangle className="h-3 w-3 shrink-0" />
                    <span>IaC Drift Only ({driftedIacCount})</span>
                  </button>
                  <span className="text-[11px] text-[#9B9A97]">
                    Owner / team hints &amp; runtime AI Registry reconciliation
                  </span>
                </div>
              }
            >
              {visibleIacDeclarations.length === 0 ? (
                <p className="text-xs text-[#9B9A97]">
                  {iacDriftOnly
                    ? 'No drifted Terraform, Bicep, or CloudFormation AI resource declarations match the current filters.'
                    : 'No Terraform, Bicep, or CloudFormation AI resource declarations match the current filters.'}
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[820px] border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-white/[0.08] text-[10.5px] uppercase tracking-wider text-[#9B9A97]">
                        <th className="py-2 pr-3 font-semibold">Cloud</th>
                        <th className="py-2 pr-3 font-semibold">Resource Type</th>
                        <th className="py-2 pr-3 font-semibold">Name / Pattern</th>
                        <th className="py-2 pr-3 font-semibold">Module Address</th>
                        <th className="py-2 pr-3 font-semibold">File : Line</th>
                        <th className="py-2 pr-3 font-semibold">Owner / Team</th>
                        <th className="py-2 font-semibold">Registry Match</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.05]">
                      {visibleIacDeclarations.map((decl, idx) => {
                        const match = decl.registry_match || null
                        const matched = Boolean(match?.matched)
                        const iacDriftItems = Array.isArray(match?.iac_drift) ? match.iac_drift : []
                        const hasIacDrift = declHasIacDrift(decl)
                        const driftTooltip = iacDriftItems
                          .map((d) => d?.summary || d?.control)
                          .filter(Boolean)
                          .join(' • ')
                        const govState = match?.governance_state || ''
                        const govClass = getGovernanceBadgeStyle(govState)
                        const displayName = decl.name || decl.name_pattern || decl.logical_id || '—'
                        const ownerTeam = [decl.owner_hint, decl.team_hint]
                          .filter(Boolean)
                          .join(' · ')

                        return (
                          <tr
                            key={`${decl._repoName}-${decl.address || decl.file_path}-${idx}`}
                            className="hover:bg-white/[0.02]"
                          >
                            <td className="py-2.5 pr-3 align-top">
                              <CloudBadge cloud={decl.cloud || 'azure'} />
                            </td>
                            <td className="py-2.5 pr-3 align-top font-mono text-[11px] text-[#E6E6E5]">
                              <div>{decl.canonical_resource_type || '—'}</div>
                              {decl.iac_format && (
                                <span className="text-[10px] text-[#6E6D6A]">
                                  {decl.iac_format}
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 pr-3 align-top font-mono text-[11px] text-[#F0F0EF]">
                              {displayName}
                              {!decl.resolved && decl.name_pattern && (
                                <span className="ml-1.5 rounded border border-[#F2C94C]/30 bg-[#3B2E1D] px-1 py-0 text-[9.5px] text-[#F2C94C]">
                                  pattern
                                </span>
                              )}
                            </td>
                            <td className="max-w-[220px] truncate py-2.5 pr-3 align-top font-mono text-[11px] text-[#9B9A97]">
                              {decl.address || '—'}
                            </td>
                            <td className="py-2.5 pr-3 align-top font-mono text-[11px] text-[#9B9A97]">
                              <div>
                                {decl.file_path || '—'}
                                {decl.line ? `:${decl.line}` : ''}
                              </div>
                              {decl._repoName && (
                                <div className="text-[10px] text-[#6E6D6A]">{decl._repoName}</div>
                              )}
                            </td>
                            <td className="py-2.5 pr-3 align-top text-[11px] text-[#E6E6E5]">
                              {ownerTeam || <span className="text-[#6E6D6A]">Unassigned</span>}
                            </td>
                            <td className="py-2.5 align-top">
                              {matched ? (
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      match?.workload_id && onSelectWorkload?.(match.workload_id)
                                    }
                                    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10.5px] font-semibold transition hover:opacity-90 ${govClass}`}
                                    title={
                                      match?.workload_id
                                        ? `Inspect ${match.workload_name || match.workload_id}`
                                        : undefined
                                    }
                                  >
                                    <CheckCircle2 className="h-3 w-3 shrink-0" />
                                    <span>
                                      {match?.workload_name || 'Matched'}
                                      {govState ? ` · ${formatGovernanceState(govState)}` : ''}
                                    </span>
                                  </button>
                                  {hasIacDrift && (
                                    <span
                                      className="inline-flex items-center gap-1 rounded-full border border-[#FFA344]/40 bg-[#3F2A1D] px-2 py-0.5 text-[10px] font-semibold text-[#FFA344]"
                                      title={driftTooltip || 'IaC security drift detected'}
                                    >
                                      <AlertTriangle className="h-2.5 w-2.5 shrink-0" />
                                      <span>IaC Drift ({iacDriftItems.length})</span>
                                    </span>
                                  )}
                                </div>
                              ) : (
                                <span className="inline-flex items-center rounded-full border border-white/[0.10] bg-[#252525] px-2 py-0.5 font-mono text-[10px] text-[#9B9A97]">
                                  Unmatched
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

          {/* 3. CI/CD Findings (CICD1 - CICD7) */}
          {(activeSection === 'all' || activeSection === 'findings') && (
            <SectionCard
              title={`CI/CD Findings (${filteredFindings.length})`}
              icon={ShieldAlert}
              right={
                <div className="flex flex-wrap items-center gap-1.5">
                  <div className="inline-flex flex-wrap items-center gap-0.5 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
                    {CICD_RULES.map((rule) => (
                      <button
                        key={rule}
                        type="button"
                        onClick={() => setRuleFilter(rule)}
                        className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold transition ${
                          ruleFilter === rule
                            ? 'bg-[#343433] text-[#F0F0EF]'
                            : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                        }`}
                      >
                        {rule}
                      </button>
                    ))}
                  </div>
                  <div className="inline-flex items-center gap-0.5 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
                    {SEVERITY_FILTERS.map((sev) => (
                      <button
                        key={sev}
                        type="button"
                        onClick={() => setSeverityFilter(sev)}
                        className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase transition ${
                          severityFilter === sev
                            ? 'bg-[#343433] text-[#F0F0EF]'
                            : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                        }`}
                      >
                        {sev}
                      </button>
                    ))}
                  </div>
                </div>
              }
            >
              {filteredFindings.length === 0 ? (
                <p className="text-xs text-[#9B9A97]">
                  No CI/CD pipeline findings match the current rule and severity filters.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {filteredFindings.map((f, idx) => {
                    const prefix = extractRulePrefix(f.rule_id)
                    const remediation = f.remediation || RULE_REMEDIATION[prefix] || ''
                    return (
                      <div
                        key={`${f.repo}-${f.rule_id}-${f.path}-${f.line}-${idx}`}
                        className="rounded-xl border border-white/[0.08] bg-[#191919] p-3.5 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <StatusPill state={f.severity || 'medium'} label={f.severity} />
                            <span className="font-mono text-xs font-semibold text-[#F0F0EF]">
                              {f.rule_id}
                            </span>
                            {f.embedded_secret && (
                              <span className="inline-flex items-center gap-1 rounded border border-[#FF7369]/35 bg-[#3D2222] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FF7369]">
                                <KeyRound className="h-2.5 w-2.5" />
                                embedded secret
                              </span>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[10.5px] text-[#9B9A97]">
                            {f.repo && <span className="text-[#E6E6E5]">{f.repo}</span>}
                            {f.path && (
                              <span className="inline-flex items-center gap-1">
                                <FileCode2 className="h-3 w-3" />
                                {f.path}
                                {f.line ? `:${f.line}` : ''}
                              </span>
                            )}
                            {f.job && (
                              <span className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5">
                                <Terminal className="h-2.5 w-2.5" />
                                {f.job}
                              </span>
                            )}
                          </div>
                        </div>

                        {f.evidence && (
                          <p className="font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                            {f.evidence}
                          </p>
                        )}

                        {remediation && (
                          <p className="text-[11px] text-[#9B9A97]">
                            <span className="font-semibold text-[#4DAB9A]">Fix:</span> {remediation}
                          </p>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </SectionCard>
          )}
        </>
      )}
    </div>
  )
}
