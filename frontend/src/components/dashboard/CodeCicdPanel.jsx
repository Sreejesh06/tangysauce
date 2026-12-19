import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cloud,
  Code2,
  Database,
  ExternalLink,
  FileCode2,
  GitBranch,
  KeyRound,
  Layers,
  Loader2,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Workflow,
  X,
} from 'lucide-react'
import { CloudBadge, SectionCard, StatusPill } from '../shared/ui'
import {
  CICD_RULE_TITLES,
  formatCicdRule,
  formatEnumLabel,
  formatGovernanceState,
  formatIacDriftControl,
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
  CICD2: 'Remove embedded or plain-text AI API keys; bind scoped workload identity or OIDC secrets instead.',
  CICD3: 'Verify model artifact checksums or signatures and pin immutable model revisions from approved registries.',
  CICD4: 'Require plan review, environment protection rules, and least-privilege IAM before deploying AI infrastructure.',
  CICD5: 'Add an OPA, Checkov, or tfsec policy gate to CI before applying AI Terraform or Bicep changes.',
  CICD6: 'Replace long-lived static cloud credentials with short-lived OIDC workload identity federation.',
  CICD7: 'Restrict untrusted pull request triggers from invoking AI agents or accessing write tokens.',
}

const LINEAGE_DOT_CLASSES = {
  healthy: 'bg-[#4DAB9A]',
  drift: 'bg-[#FFA344]',
  high: 'bg-[#FF7369]',
  unmatched: 'bg-[#6E6D6A]',
}

const LINEAGE_STAGE_CLASSES = {
  healthy: 'border-[#4DAB9A]/30 bg-[#192320] hover:border-[#4DAB9A]/55',
  drift: 'border-[#FFA344]/35 bg-[#261E18] hover:border-[#FFA344]/60',
  high: 'border-[#FF7369]/35 bg-[#291B1B] hover:border-[#FF7369]/60',
  unmatched: 'border-white/[0.08] bg-[#191919] hover:border-white/[0.20]',
}

function readStoredToken() {
  if (typeof window === 'undefined') return ''
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || ''
  } catch {
    return ''
  }
}

function normalizeProviderKey(provider) {
  const key = String(provider || '').trim().toLowerCase()
  if (key === 'ado') return 'azure_devops'
  return key
}

function formatProviderLabel(provider) {
  const key = normalizeProviderKey(provider)
  if (key === 'github') return 'GitHub'
  if (key === 'gitlab') return 'GitLab'
  if (key === 'bitbucket') return 'Bitbucket'
  if (key === 'azure_devops') return 'Azure DevOps'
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

function makeDeclRowKey(decl, idx) {
  return `${decl._repoName || 'repo'}-${decl.address || decl.file_path || 'decl'}-${idx}`
}

function DriftDiffPanel({ decl, driftItems, onOpenRegistry, matchedWorkloadId, panelId }) {
  return (
    <div
      id={panelId}
      className="space-y-2.5 rounded-xl border border-[#FFA344]/30 bg-[#1C1612] p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-[#FFD5A8]">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#FFA344]" />
          <span>Declared vs Live configuration drift ({driftItems.length})</span>
        </div>
        {matchedWorkloadId && onOpenRegistry && (
          <button
            type="button"
            onClick={() => onOpenRegistry(matchedWorkloadId)}
            className="inline-flex min-h-[32px] items-center gap-1 rounded-lg border border-[#529CCA]/40 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#BFE0F5] transition hover:bg-[#264057]"
          >
            <span>View in registry</span>
            <ArrowRight className="h-3 w-3 shrink-0" />
          </button>
        )}
      </div>

      <div className="space-y-2">
        {driftItems.length === 0 ? (
          <p className="text-[11px] text-[#9B9A97]">
            Drift was flagged for this resource, but no individual control diff entries were attached.
          </p>
        ) : (
          driftItems.map((item, dIdx) => {
            const controlLabel = formatIacDriftControl(item?.control)
            const sev = String(item?.severity || 'high').toLowerCase()
            const fileCitation = item?.iac_file || decl.file_path || ''
            const lineCitation = item?.iac_line ?? decl.line ?? null
            const declaredVal = item?.declared === undefined ? true : item.declared
            const liveVal = item?.live === undefined ? false : item.live
            return (
              <div
                key={`${item?.control || 'ctrl'}-${dIdx}`}
                className="space-y-1.5 rounded-lg border border-white/[0.08] bg-[#161311] p-2.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusPill state={sev} label={sev} />
                    <span className="font-semibold text-[#F0F0EF]">{controlLabel}</span>
                  </div>
                  {fileCitation && (
                    <span className="inline-flex items-center gap-1 break-all font-mono text-[10.5px] text-[#9B9A97]">
                      <FileCode2 className="h-3 w-3 shrink-0" />
                      {fileCitation}
                      {lineCitation ? `:${lineCitation}` : ''}
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  <div className="flex items-center justify-between gap-2 rounded-md border border-[#4DAB9A]/30 bg-[#172420] px-2.5 py-1.5 text-[11px]">
                    <span className="text-[#9B9A97]">Declared in IaC</span>
                    <span className="font-mono font-semibold text-[#4DAB9A]">
                      {String(declaredVal)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2 rounded-md border border-[#FF7369]/30 bg-[#2A1919] px-2.5 py-1.5 text-[11px]">
                    <span className="text-[#9B9A97]">Observed in Cloud</span>
                    <span className="font-mono font-semibold text-[#FF7369]">
                      {String(liveVal)}
                    </span>
                  </div>
                </div>

                {item?.summary && (
                  <p className="break-words text-[11px] leading-relaxed text-[#C8C7C3]">
                    {item.summary}
                  </p>
                )}
              </div>
            )
          })
        )}
      </div>
    </div>
  )
}

export default function CodeCicdPanel({
  runtimeMode = 'live',
  refreshNonce = 0,
  initialRepoFilter = '',
  externalCloudFilter = '',
  onClearInitialRepoFilter,
  onOpenIntegrations,
  onSwitchMode,
  onOpenRegistryAsset,
  onOpenWorkload,
  onSelectWorkload,
}) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [actionBanner, setActionBanner] = useState(null)
  const [triggeringScan, setTriggeringScan] = useState(false)

  const [providerFilter, setProviderFilter] = useState('all')
  const [cloudFilter, setCloudFilter] = useState(() => {
    const ext = String(externalCloudFilter || '').trim().toLowerCase()
    return ext === 'aws' || ext === 'azure' || ext === 'gcp' || ext === 'all' ? ext : 'all'
  })
  const [selectedRepo, setSelectedRepo] = useState(initialRepoFilter || '')
  const [ruleFilter, setRuleFilter] = useState('ALL')
  const [severityFilter, setSeverityFilter] = useState('ALL')
  const [activeSection, setActiveSection] = useState('all')
  const [iacDriftOnly, setIacDriftOnly] = useState(false)
  const [expandedDriftKeys, setExpandedDriftKeys] = useState({})
  const [highlightTarget, setHighlightTarget] = useState('')

  const abortRef = useRef(null)
  const pollTimerRef = useRef(null)
  const highlightTimerRef = useRef(null)
  const reposRef = useRef(null)
  const iacRef = useRef(null)
  const findingsRef = useRef(null)

  const triggerHighlight = useCallback((target) => {
    setHighlightTarget(target)
    if (highlightTimerRef.current) window.clearTimeout(highlightTimerRef.current)
    highlightTimerRef.current = window.setTimeout(() => {
      setHighlightTarget('')
    }, 1800)
  }, [])

  const scrollToRef = useCallback((ref, targetName) => {
    if (targetName) triggerHighlight(targetName)
    window.requestAnimationFrame(() => {
      if (ref?.current && typeof ref.current.scrollIntoView === 'function') {
        ref.current.scrollIntoView({ behavior: 'smooth', block: 'start' })
      }
    })
  }, [triggerHighlight])

  // Sync global top-bar cloud filter when provided
  useEffect(() => {
    if (externalCloudFilter == null || String(externalCloudFilter).trim() === '') return
    const next = String(externalCloudFilter).trim().toLowerCase()
    if (next === 'all' || next === 'aws' || next === 'azure' || next === 'gcp') {
      setCloudFilter(next)
    }
  }, [externalCloudFilter])

  // Apply external initialRepoFilter prop cleanly when provided
  useEffect(() => {
    if (!initialRepoFilter) return
    setSelectedRepo(initialRepoFilter)
    setProviderFilter('all')
    setCloudFilter('all')
    setRuleFilter('ALL')
    setSeverityFilter('ALL')
    setIacDriftOnly(false)
    setActiveSection('all')
    scrollToRef(iacRef, 'filtered')
  }, [initialRepoFilter, scrollToRef])

  useEffect(() => {
    return () => {
      if (highlightTimerRef.current) window.clearTimeout(highlightTimerRef.current)
    }
  }, [])

  const openRegistryHandler = useCallback(
    (assetId) => {
      if (!assetId) return
      if (typeof onOpenRegistryAsset === 'function') {
        onOpenRegistryAsset(assetId)
      } else if (typeof onOpenWorkload === 'function') {
        onOpenWorkload(assetId)
      } else if (typeof onSelectWorkload === 'function') {
        onSelectWorkload(assetId)
      }
    },
    [onOpenRegistryAsset, onOpenWorkload, onSelectWorkload]
  )

  const hasSeparateXrayAction =
    typeof onSelectWorkload === 'function' &&
    (typeof onOpenRegistryAsset === 'function' || typeof onOpenWorkload === 'function')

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

  // Poll while a background SCM scan is running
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
          // ignore parse error
        }
        throw new Error(detail)
      }
      const resData = await res.json()
      setActionBanner({
        ok: true,
        text:
          resData?.status === 'already_running'
            ? 'Repository and Terraform scan is already running.'
            : 'Repository and Terraform scan started. Polling for updated posture.',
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

  const handleClearRepoFilter = useCallback(() => {
    setSelectedRepo('')
    if (typeof onClearInitialRepoFilter === 'function') onClearInitialRepoFilter()
  }, [onClearInitialRepoFilter])

  const handleSelectRepoCard = useCallback(
    (repoName) => {
      if (selectedRepo === repoName) {
        handleClearRepoFilter()
        return
      }
      setSelectedRepo(repoName)
      setActiveSection('all')
      scrollToRef(iacRef, 'filtered')
    },
    [selectedRepo, handleClearRepoFilter, scrollToRef]
  )

  const toggleDriftRow = useCallback((rowKey) => {
    setExpandedDriftKeys((prev) => ({
      ...prev,
      [rowKey]: !prev[rowKey],
    }))
  }, [])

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
      const p = normalizeProviderKey(r?.provider)
      if (p && !known.has(p)) {
        known.add(p)
        extras.push({ id: p, label: formatProviderLabel(p) })
      }
    }
    return [...PROVIDER_FILTERS, ...extras]
  }, [repositories])

  const filteredRepos = useMemo(() => {
    return repositories.filter((repo) => {
      const prov = normalizeProviderKey(repo?.provider)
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
        const prov = normalizeProviderKey(f.provider)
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

  const matchedIacDeclarations = useMemo(
    () => iacDeclarations.filter((d) => Boolean(d?.registry_match?.matched)),
    [iacDeclarations]
  )

  const pipelineCount = useMemo(
    () =>
      filteredRepos.reduce(
        (sum, r) =>
          sum +
          (selectedRepo && r.full_name !== selectedRepo
            ? 0
            : Array.isArray(r?.pipelines)
              ? r.pipelines.length
              : 0),
        0
      ),
    [filteredRepos, selectedRepo]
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

  const lineageStages = useMemo(() => {
    const matchedCount = matchedIacDeclarations.length
    const firstPassportTarget =
      matchedIacDeclarations.find((d) => declHasIacDrift(d) && d?.registry_match?.workload_id)
        ?.registry_match?.workload_id ||
      matchedIacDeclarations.find((d) => d?.registry_match?.workload_id)?.registry_match
        ?.workload_id ||
      ''
    const highFindingsCount = filteredFindings.filter((f) => {
      const s = String(f.severity || '').toLowerCase()
      return s === 'high' || s === 'critical'
    }).length

    return [
      {
        id: 'repo',
        label: 'Repo',
        count: selectedRepo ? 1 : filteredRepos.length,
        sub: selectedRepo ? 'Filtered repo' : `${kpis.aiRepos} with AI`,
        status: filteredRepos.length > 0 ? 'healthy' : 'unmatched',
        icon: GitBranch,
        onClick: () => {
          setActiveSection('all')
          scrollToRef(reposRef, 'repos')
        },
      },
      {
        id: 'pipeline',
        label: 'CI/CD Pipeline',
        count: pipelineCount || filteredFindings.length,
        sub: highFindingsCount > 0 ? `${highFindingsCount} high findings` : `${filteredFindings.length} findings`,
        status: highFindingsCount > 0 ? 'high' : filteredFindings.length > 0 ? 'drift' : 'healthy',
        icon: Workflow,
        onClick: () => {
          setActiveSection('all')
          scrollToRef(findingsRef, 'findings')
        },
      },
      {
        id: 'iac',
        label: 'IaC Template',
        count: iacDeclarations.length,
        sub: iacDeclarations.length > 0 ? 'Declared assets' : 'None declared',
        status: iacDeclarations.length > 0 ? 'healthy' : 'unmatched',
        icon: Layers,
        onClick: () => {
          setIacDriftOnly(false)
          setActiveSection('all')
          scrollToRef(iacRef, 'iac')
        },
      },
      {
        id: 'workload',
        label: 'Live Workload',
        count: matchedCount,
        sub: matchedCount > 0 ? 'Matched in cloud' : 'No live matches',
        status: matchedCount > 0 ? 'healthy' : 'unmatched',
        icon: Cloud,
        onClick: () => {
          setIacDriftOnly(false)
          setActiveSection('all')
          scrollToRef(iacRef, 'iac')
        },
      },
      {
        id: 'drift',
        label: 'Registry / Drift',
        count: driftedIacCount,
        sub: driftedIacCount > 0 ? `${driftedIacCount} drifted` : 'In sync',
        status: driftedIacCount > 0 ? 'drift' : matchedCount > 0 ? 'healthy' : 'unmatched',
        icon: AlertTriangle,
        onClick: () => {
          if (driftedIacCount > 0) setIacDriftOnly(true)
          setActiveSection('all')
          scrollToRef(iacRef, 'iac')
        },
      },
      {
        id: 'passport',
        label: 'Passport',
        count: matchedCount,
        sub: firstPassportTarget ? 'Open in registry' : 'Awaiting match',
        status: matchedCount > 0 ? 'healthy' : 'unmatched',
        icon: ShieldCheck,
        onClick: () => {
          if (firstPassportTarget && typeof onOpenRegistryAsset === 'function') {
            onOpenRegistryAsset(firstPassportTarget)
          } else if (firstPassportTarget) {
            openRegistryHandler(firstPassportTarget)
          } else {
            setActiveSection('all')
            scrollToRef(iacRef, 'iac')
          }
        },
      },
    ]
  }, [
    selectedRepo,
    filteredRepos.length,
    kpis.aiRepos,
    pipelineCount,
    filteredFindings,
    iacDeclarations.length,
    matchedIacDeclarations,
    driftedIacCount,
    onOpenRegistryAsset,
    openRegistryHandler,
    scrollToRef,
  ])

  const isDemo = Boolean(data?.demo || data?.status === 'demo' || runtimeMode === 'demo')
  const isEmpty = !loading && repositories.length === 0 && !refreshInProgress

  return (
    <div className="min-w-0 space-y-5">
      {/* Header Bar */}
      <div className="flex flex-wrap items-start justify-between gap-3 rounded-2xl border border-white/[0.08] bg-[#202020] p-4 sm:p-5">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#529CCA]/30 bg-[#1E3244] px-2.5 py-0.5 text-[10.5px] font-semibold text-[#529CCA]">
              <Code2 className="h-3 w-3 shrink-0" /> Shift-Left SCM &amp; IaC Posture
            </span>
            {data?.status && (
              <StatusPill
                state={
                  data.status === 'ok' || data.status === 'scanned'
                    ? 'ok'
                    : data.status === 'partial'
                      ? 'partial'
                      : data.status === 'demo'
                        ? 'built'
                        : 'pending'
                }
                label={data.status === 'demo' ? 'Demo replay' : formatEnumLabel(data.status)}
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
            Discover AI SDKs, Terraform/Bicep/CloudFormation AI resources matched against the governance registry, and pipeline risks (CICD1 to CICD7).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onOpenIntegrations?.('scm')}
            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-white/[0.12] bg-[#252525] px-3 py-2 text-xs font-semibold text-[#E6E6E5] transition hover:border-white/[0.20] hover:bg-[#2F2F2F]"
          >
            <SlidersHorizontal className="h-3.5 w-3.5 shrink-0 text-[#529CCA]" />
            <span>Configure SCM</span>
          </button>

          <button
            type="button"
            disabled={isDemo || triggeringScan || refreshInProgress}
            title={isDemo ? 'Live repository scans stay paused in Demo mode.' : 'Rescan configured repositories'}
            onClick={handleRescanRepos}
            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-3.5 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-45"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 shrink-0 ${triggeringScan || refreshInProgress ? 'animate-spin' : ''}`}
            />
            <span>
              {refreshInProgress ? 'Scanning repos...' : triggeringScan ? 'Starting...' : 'Rescan Repos'}
            </span>
          </button>
        </div>
      </div>

      {/* Live Scanning Banner */}
      {refreshInProgress && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#529CCA]/35 bg-[#1E3244] px-4 py-2.5 text-xs text-[#E6E6E5]">
          <div className="flex items-center gap-2">
            <Loader2 className="h-4 w-4 shrink-0 animate-spin text-[#529CCA]" />
            <span>
              <strong>Scanning repositories...</strong> Parsing Terraform/IaC modules, AI SDK manifests, and CI/CD pipelines in background.
            </span>
          </div>
          <span className="font-mono text-[10.5px] text-[#529CCA]">Live polling</span>
        </div>
      )}

      {/* Calm Demo Replay Notice */}
      {isDemo && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#529CCA]/30 bg-[#192632] px-4 py-2.5 text-xs">
          <div className="flex min-w-0 flex-1 items-start gap-2.5">
            <span className="mt-0.5 inline-flex items-center gap-1 rounded-full border border-[#529CCA]/40 bg-[#1E3244] px-2 py-0.5 text-[10.5px] font-semibold text-[#7DD3FC]">
              <Database className="h-3 w-3 shrink-0" />
              Demo replay dataset active
            </span>
            <span className="text-[#C8D4DE]">
              Multi-SCM fixture preloaded so you can explore repos, IaC drift, MCP manifests, and pipeline findings. Live scanning stays paused until switched to Live.
            </span>
          </div>
          {onSwitchMode && (
            <button
              type="button"
              onClick={() => onSwitchMode('live')}
              className="min-h-[34px] shrink-0 rounded-lg border border-white/[0.14] bg-[#252525] px-3 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#323232]"
            >
              Switch to Live
            </button>
          )}
        </div>
      )}

      {actionBanner && (
        <div
          className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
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
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#FF7369]/30 bg-[#3D2222] px-4 py-3 text-xs text-[#FF7369]">
          <span>{error}</span>
          <button type="button" onClick={() => loadCicdPosture()} className="font-semibold underline">
            Retry
          </button>
        </div>
      )}

      {/* Top-level SCM Errors */}
      {topErrors.length > 0 && (
        <div className="space-y-1.5 rounded-xl border border-[#FFA344]/30 bg-[#2B211B] p-3.5 text-xs">
          <div className="flex items-center gap-2 font-semibold text-[#FFA344]">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>Partial SCM Collection Warnings ({topErrors.length})</span>
          </div>
          <ul className="space-y-1 break-words font-mono text-[11px] text-[#E6E6E5]">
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
          <span>Loading Code &amp; Terraform posture...</span>
        </div>
      ) : isEmpty ? (
        <div className="rounded-2xl border border-white/[0.10] bg-[#202020] p-6 text-center sm:p-8">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-[#529CCA]/30 bg-[#1E3244]">
            <GitBranch className="h-6 w-6 text-[#529CCA]" />
          </div>
          <h2 className="mt-4 text-base font-semibold text-[#F0F0EF]">
            Connect GitHub, GitLab, or Bitbucket to scan AI code &amp; Terraform
          </h2>
          <p className="mx-auto mt-1.5 max-w-xl text-xs leading-relaxed text-[#9B9A97]">
            Discover declared Vertex AI, Bedrock, SageMaker, and Azure OpenAI resources in Terraform, Bicep, or CloudFormation, cross-match them against your runtime AI Registry, and flag pipeline risks (CICD1 to CICD7) in one click.
          </p>
          <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
            <button
              type="button"
              onClick={() => onOpenIntegrations?.('scm')}
              className="inline-flex min-h-[38px] items-center gap-2 rounded-xl bg-[#E6E6E5] px-4 py-2.5 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0]"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span>Configure SCM</span>
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* 6-Stage Clickable Lineage Stepper */}
          <div
            aria-label="Shift-left lineage stepper"
            className="rounded-2xl border border-white/[0.08] bg-[#202020] p-3 sm:p-3.5"
          >
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 px-0.5">
              <span className="text-[11px] font-semibold text-[#E6E6E5]">
                Lineage flow: select any stage to jump
              </span>
              <div className="flex flex-wrap items-center gap-3 text-[10.5px] text-[#9B9A97]">
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-[#4DAB9A]" /> Matched
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-[#FFA344]" /> Drift
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-[#FF7369]" /> High risk
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-[#6E6D6A]" /> Unmatched
                </span>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              {lineageStages.map((stage, idx) => {
                const Icon = stage.icon
                return (
                  <button
                    key={stage.id}
                    type="button"
                    onClick={stage.onClick}
                    className={`group relative flex min-h-[64px] min-w-0 flex-col justify-between rounded-xl border p-2.5 text-left transition ${LINEAGE_STAGE_CLASSES[stage.status]}`}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="inline-flex min-w-0 items-center gap-1.5 text-[11px] font-semibold text-[#E6E6E5]">
                        <Icon className="h-3.5 w-3.5 shrink-0 text-[#9B9A97] group-hover:text-[#F0F0EF]" />
                        <span className="truncate">{stage.label}</span>
                      </span>
                      <span
                        className={`h-2 w-2 shrink-0 rounded-full ${LINEAGE_DOT_CLASSES[stage.status]}`}
                        aria-hidden="true"
                      />
                    </div>
                    <div className="mt-1.5 flex items-baseline justify-between gap-1">
                      <span className="font-mono text-lg font-semibold leading-none tabular-nums text-[#F0F0EF]">
                        {stage.count}
                      </span>
                      <span className="truncate text-[10px] text-[#9B9A97]">{stage.sub}</span>
                    </div>
                    {idx < lineageStages.length - 1 && (
                      <ArrowRight
                        aria-hidden="true"
                        className="pointer-events-none absolute -right-2.5 top-1/2 z-10 hidden h-3.5 w-3.5 -translate-y-1/2 rounded-full bg-[#202020] p-0.5 text-[#9B9A97] lg:block"
                      />
                    )}
                  </button>
                )
              })}
            </div>
          </div>

          {/* Compact KPI Strip */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            {[
              { label: 'Repos Scanned', val: kpis.repos, tone: 'text-[#F0F0EF]', sub: 'Configured SCM orgs' },
              { label: 'AI Repos', val: kpis.aiRepos, tone: 'text-[#529CCA]', sub: 'AI SDKs, IaC, MCP, or CI' },
              {
                label: 'IaC AI Resources',
                val: kpis.iacResources,
                tone: 'text-[#4DAB9A]',
                sub:
                  kpis.iacDrift > 0 ? (
                    <span className="font-mono font-semibold tabular-nums text-[#FFA344]">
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
                sub: 'Secrets scrubbed',
              },
              {
                label: 'CI/CD High Findings',
                val: kpis.highFindings,
                tone: kpis.highFindings > 0 ? 'text-[#FF7369]' : 'text-[#4DAB9A]',
                sub: 'High & Critical (CICD1 to CICD7)',
              },
            ].map((kpi) => (
              <div
                key={kpi.label}
                className="studio-well min-w-0 rounded-xl border border-white/[0.08] p-3.5"
              >
                <div className="text-[11px] font-medium text-[#9B9A97]">{kpi.label}</div>
                <div className={`mt-1 font-mono text-2xl font-semibold tabular-nums ${kpi.tone}`}>
                  {kpi.val}
                </div>
                <div className="mt-0.5 text-[10.5px] text-[#9B9A97]">{kpi.sub}</div>
              </div>
            ))}
          </div>

          {/* Filter Strip */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-white/[0.08] bg-[#202020] px-3.5 py-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
                {extraProviders.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      setProviderFilter(p.id)
                      handleClearRepoFilter()
                    }}
                    className={`min-h-[30px] rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                      providerFilter === p.id
                        ? 'bg-[#343433] text-[#F0F0EF]'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>

              <div className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
                {CLOUD_FILTERS.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => setCloudFilter(c.id)}
                    className={`min-h-[30px] rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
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
                  onClick={handleClearRepoFilter}
                  aria-label={`Clear repository filter ${selectedRepo}`}
                  className="inline-flex min-h-[32px] max-w-full items-center gap-1.5 rounded-lg border border-[#529CCA]/45 bg-[#1E3244] px-2.5 py-1 font-mono text-[11px] font-semibold text-[#BFE0F5] transition hover:bg-[#264057]"
                >
                  <GitBranch className="h-3 w-3 shrink-0 text-[#529CCA]" />
                  <span className="truncate">Active repo: {selectedRepo}</span>
                  <X className="h-3.5 w-3.5 shrink-0" />
                </button>
              )}
            </div>

            <div className="inline-flex max-w-full flex-wrap items-center gap-1 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
              {[
                { id: 'all', label: 'All' },
                { id: 'repos', label: `Repos (${filteredRepos.length})` },
                { id: 'iac', label: `IaC (${iacDeclarations.length})` },
                { id: 'findings', label: `Findings (${filteredFindings.length})` },
              ].map((sec) => (
                <button
                  key={sec.id}
                  type="button"
                  onClick={() => setActiveSection(sec.id)}
                  className={`min-h-[30px] rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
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
            <div
              ref={reposRef}
              className={`scroll-mt-4 rounded-2xl transition ${
                highlightTarget === 'repos' ? 'ring-2 ring-[#529CCA]/50' : ''
              }`}
            >
              <SectionCard
                title={`Scanned Repositories (${filteredRepos.length})`}
                icon={GitBranch}
                right={
                  <span className="hidden text-[11px] text-[#9B9A97] sm:inline">
                    Select a repository card to filter IaC &amp; CI/CD findings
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
                          role="button"
                          tabIndex={0}
                          aria-pressed={isSelected}
                          onClick={() => handleSelectRepoCard(repo.full_name)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault()
                              handleSelectRepoCard(repo.full_name)
                            }
                          }}
                          className={`min-w-0 cursor-pointer rounded-xl border p-3.5 transition focus:outline-none focus:ring-2 focus:ring-[#529CCA]/50 ${
                            isSelected
                              ? 'border-[#529CCA]/65 bg-[#1B2834] ring-1 ring-[#529CCA]/35'
                              : 'border-white/[0.08] bg-[#191919] hover:border-white/[0.18]'
                          }`}
                        >
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span
                                  className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[10px] font-semibold ${providerTone(
                                    repo.provider
                                  )}`}
                                >
                                  {formatProviderLabel(repo.provider)}
                                </span>
                                <span className="break-all font-mono text-xs font-semibold text-[#F0F0EF]">
                                  {repo.full_name}
                                </span>
                                {isSelected && (
                                  <span className="inline-flex items-center gap-1 rounded-full border border-[#529CCA]/40 bg-[#1E3244] px-2 py-0.5 text-[10px] font-semibold text-[#7DD3FC]">
                                    <CheckCircle2 className="h-2.5 w-2.5" />
                                    Filtering
                                  </span>
                                )}
                              </div>
                              <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[10.5px] text-[#9B9A97]">
                                {repo.default_branch && <span>branch: {repo.default_branch}</span>}
                                {repo.commit_sha && (
                                  <span>sha: {String(repo.commit_sha).slice(0, 7)}</span>
                                )}
                              </div>
                            </div>

                            <div className="flex shrink-0 items-center gap-1.5">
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
                                  className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-white/[0.08] bg-[#252525] text-[#9B9A97] transition hover:text-[#E6E6E5]"
                                  aria-label={`Open ${repo.full_name} in browser`}
                                >
                                  <ExternalLink className="h-3.5 w-3.5" />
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
                              <span className="inline-flex items-center gap-1 rounded-md border border-[#529CCA]/30 bg-[#1E3244] px-2 py-0.5 font-mono text-[#7DD3FC]">
                                <Lock className="h-2.5 w-2.5 shrink-0" />
                                MCP: {mcpServers.length} (Secrets scrubbed)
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
                            <div className="mt-2 space-y-1">
                              <div className="flex flex-wrap items-center gap-1.5">
                                {mcpServers.map((srv, idx) => {
                                  const name = srv?.name || 'unknown'
                                  const envKeys = Array.isArray(srv?.env_keys) ? srv.env_keys : []
                                  const details = [
                                    srv?.transport || '',
                                    srv?.target_host || '',
                                    envKeys.length > 0 ? `${envKeys.length} env keys only` : '',
                                  ]
                                    .filter(Boolean)
                                    .join(' · ')
                                  return (
                                    <span
                                      key={`${name}-${srv?.path || idx}-${idx}`}
                                      className="inline-flex flex-wrap items-center gap-1 rounded border border-[#529CCA]/30 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[10px] text-[#7CC4F5]"
                                    >
                                      <span>mcp:{name}</span>
                                      {details && (
                                        <span className="text-[#9B9A97]">({details})</span>
                                      )}
                                    </span>
                                  )
                                })}
                              </div>
                              <div className="flex items-center gap-1 text-[10px] text-[#9B9A97]">
                                <Lock className="h-2.5 w-2.5 shrink-0 text-[#4DAB9A]" />
                                <span>Secrets scrubbed: URL credentials and env values are removed during parsing.</span>
                              </div>
                            </div>
                          )}

                          {repoErrors.length > 0 && (
                            <div className="mt-2.5 break-words rounded-lg border border-[#FFA344]/25 bg-[#2B211B] px-2.5 py-1.5 font-mono text-[10.5px] text-[#FFA344]">
                              {repoErrors[0].message}
                            </div>
                          )}
                        </div>
                      )
                    })}
                  </div>
                )}
              </SectionCard>
            </div>
          )}

          {/* 2. Terraform & IaC AI Resources */}
          {(activeSection === 'all' || activeSection === 'iac') && (
            <div
              ref={iacRef}
              className={`scroll-mt-4 rounded-2xl transition ${
                highlightTarget === 'iac' || highlightTarget === 'filtered'
                  ? 'ring-2 ring-[#529CCA]/55'
                  : ''
              }`}
            >
              <SectionCard
                title={`Terraform & IaC AI Resources (${visibleIacDeclarations.length})`}
                icon={Layers}
                right={
                  <button
                    type="button"
                    aria-pressed={iacDriftOnly}
                    onClick={() => setIacDriftOnly((prev) => !prev)}
                    className={`inline-flex min-h-[32px] shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold tabular-nums transition ${
                      iacDriftOnly
                        ? 'border-[#FFA344]/50 bg-[#3F2A1D] text-[#FFA344]'
                        : driftedIacCount > 0
                          ? 'border-[#FFA344]/30 bg-[#2B211B] text-[#FFA344] hover:border-[#FFA344]/50'
                          : 'border-white/[0.10] bg-[#161616] text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    <AlertTriangle className="h-3 w-3 shrink-0" />
                    <span>Drift Only ({driftedIacCount})</span>
                  </button>
                }
              >
                {selectedRepo && (
                  <div className="mb-3 flex flex-wrap items-center gap-2 text-[11px]">
                    <span className="rounded-full border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-0.5 font-mono text-[10.5px] text-[#7DD3FC]">
                      Filtered to {selectedRepo}
                    </span>
                  </div>
                )}
                {visibleIacDeclarations.length === 0 ? (
                  <p className="text-xs text-[#9B9A97]">
                    No Terraform, Bicep, or CloudFormation AI resource declarations match the current filters.
                  </p>
                ) : (
                  <>
                    {/* Mobile stacked cards (zero horizontal overflow at 390px) */}
                    <div className="space-y-3 md:hidden">
                      {visibleIacDeclarations.map((decl, idx) => {
                        const rowKey = makeDeclRowKey(decl, idx)
                        const panelId = `drift-mobile-${idx}`
                        const match = decl.registry_match || null
                        const matched = Boolean(match?.matched)
                        const iacDriftItems = Array.isArray(match?.iac_drift) ? match.iac_drift : []
                        const hasIacDrift = declHasIacDrift(decl)
                        const isExpanded = Boolean(expandedDriftKeys[rowKey])
                        const govState = match?.governance_state || ''
                        const govClass = getGovernanceBadgeStyle(govState)
                        const displayName = decl.name || decl.name_pattern || decl.logical_id || '-'
                        const ownerTeam = [decl.owner_hint, decl.team_hint]
                          .filter(Boolean)
                          .join(' · ')

                        return (
                          <div
                            key={rowKey}
                            className={`space-y-2.5 rounded-xl border p-3 ${
                              hasIacDrift
                                ? 'border-[#FFA344]/35 bg-[#1F1A16]'
                                : 'border-white/[0.08] bg-[#191919]'
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <CloudBadge cloud={decl.cloud || 'azure'} />
                              {matched ? (
                                <span
                                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10.5px] font-semibold ${govClass}`}
                                >
                                  <CheckCircle2 className="h-3 w-3 shrink-0" />
                                  {govState ? formatGovernanceState(govState) : 'Matched'}
                                </span>
                              ) : (
                                <span className="inline-flex items-center rounded-full border border-white/[0.10] bg-[#252525] px-2 py-0.5 font-mono text-[10px] text-[#9B9A97]">
                                  Unmatched
                                </span>
                              )}
                            </div>

                            <div className="min-w-0 space-y-0.5">
                              <div className="break-words font-mono text-xs font-semibold text-[#F0F0EF]">
                                {displayName}
                              </div>
                              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10.5px] text-[#9B9A97]">
                                <span className="break-all">
                                  {decl.canonical_resource_type || '-'}
                                </span>
                                {decl.iac_format && (
                                  <span className="inline-flex shrink-0 whitespace-nowrap rounded border border-white/[0.10] bg-[#252525] px-1.5 py-0.5 text-[10px] text-[#C8C7C3]">
                                    {decl.iac_format}
                                  </span>
                                )}
                              </div>
                              <div className="break-all font-mono text-[10.5px] text-[#9B9A97]">
                                {decl.file_path || '-'}
                                {decl.line ? `:${decl.line}` : ''}
                              </div>
                              {decl._repoName && (
                                <div className="break-all font-mono text-[10px] text-[#9B9A97]">
                                  {decl._repoName}
                                </div>
                              )}
                              <div className="text-[11px] text-[#E6E6E5]">
                                Owner: {ownerTeam || <span className="text-[#9B9A97]">Unassigned</span>}
                              </div>
                            </div>

                            <div className="flex flex-wrap items-center gap-2">
                              {matched && match?.workload_id && (
                                <button
                                  type="button"
                                  onClick={() => openRegistryHandler(match.workload_id)}
                                  className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-[#529CCA]/40 bg-[#1E3244] px-3 py-1.5 text-[11px] font-semibold text-[#BFE0F5]"
                                >
                                  <span>View in registry</span>
                                  <ArrowRight className="h-3 w-3 shrink-0" />
                                </button>
                              )}
                              {hasSeparateXrayAction && matched && match?.workload_id && (
                                <button
                                  type="button"
                                  onClick={() => onSelectWorkload(match.workload_id)}
                                  className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-white/[0.12] bg-[#252525] px-2.5 py-1.5 text-[11px] font-semibold text-[#E6E6E5]"
                                >
                                  <span>Inspect X-Ray</span>
                                </button>
                              )}
                              {hasIacDrift && (
                                <button
                                  type="button"
                                  aria-expanded={isExpanded}
                                  aria-controls={panelId}
                                  onClick={() => toggleDriftRow(rowKey)}
                                  className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-[#FFA344]/45 bg-[#3F2A1D] px-2.5 py-1.5 text-[11px] font-semibold text-[#FFA344]"
                                >
                                  <AlertTriangle className="h-3 w-3 shrink-0" />
                                  <span>
                                    {isExpanded ? 'Hide drift' : 'Inspect drift'} ({iacDriftItems.length})
                                  </span>
                                  {isExpanded ? (
                                    <ChevronUp className="h-3 w-3 shrink-0" />
                                  ) : (
                                    <ChevronDown className="h-3 w-3 shrink-0" />
                                  )}
                                </button>
                              )}
                            </div>

                            {hasIacDrift && isExpanded && (
                              <DriftDiffPanel
                                decl={decl}
                                driftItems={iacDriftItems}
                                panelId={panelId}
                                matchedWorkloadId={match?.workload_id}
                                onOpenRegistry={openRegistryHandler}
                              />
                            )}
                          </div>
                        )
                      })}
                    </div>

                    {/* Desktop table with accessible inline expandable Declared vs Live diff */}
                    <div className="hidden overflow-x-auto md:block">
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
                            const rowKey = makeDeclRowKey(decl, idx)
                            const panelId = `drift-desktop-${idx}`
                            const match = decl.registry_match || null
                            const matched = Boolean(match?.matched)
                            const iacDriftItems = Array.isArray(match?.iac_drift) ? match.iac_drift : []
                            const hasIacDrift = declHasIacDrift(decl)
                            const isExpanded = Boolean(expandedDriftKeys[rowKey])
                            const govState = match?.governance_state || ''
                            const govClass = getGovernanceBadgeStyle(govState)
                            const displayName = decl.name || decl.name_pattern || decl.logical_id || '-'
                            const ownerTeam = [decl.owner_hint, decl.team_hint]
                              .filter(Boolean)
                              .join(' · ')

                            return (
                              <React.Fragment key={rowKey}>
                                <tr
                                  className={
                                    isExpanded
                                      ? 'bg-[#211B16]'
                                      : 'hover:bg-white/[0.02]'
                                  }
                                >
                                  <td className="py-2.5 pr-3 align-top">
                                    <CloudBadge cloud={decl.cloud || 'azure'} />
                                  </td>
                                  <td className="py-2.5 pr-3 align-top font-mono text-[11px] text-[#E6E6E5]">
                                    <div>{decl.canonical_resource_type || '-'}</div>
                                    {decl.iac_format && (
                                      <span className="text-[10px] text-[#9B9A97]">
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
                                  <td className="max-w-[200px] truncate py-2.5 pr-3 align-top font-mono text-[11px] text-[#9B9A97]">
                                    {decl.address || '-'}
                                  </td>
                                  <td className="py-2.5 pr-3 align-top font-mono text-[11px] text-[#9B9A97]">
                                    <div>
                                      {decl.file_path || '-'}
                                      {decl.line ? `:${decl.line}` : ''}
                                    </div>
                                    {decl._repoName && (
                                      <div className="text-[10px] text-[#9B9A97]">{decl._repoName}</div>
                                    )}
                                  </td>
                                  <td className="py-2.5 pr-3 align-top text-[11px] text-[#E6E6E5]">
                                    {ownerTeam || <span className="text-[#9B9A97]">Unassigned</span>}
                                  </td>
                                  <td className="py-2.5 align-top">
                                    {matched ? (
                                      <div className="flex flex-col items-start gap-1.5">
                                        <div className="flex flex-wrap items-center gap-1.5">
                                          <span
                                            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10.5px] font-semibold ${govClass}`}
                                          >
                                            <CheckCircle2 className="h-3 w-3 shrink-0" />
                                            <span>
                                              {match?.workload_name || 'Matched'}
                                              {govState ? ` · ${formatGovernanceState(govState)}` : ''}
                                            </span>
                                          </span>
                                          {hasIacDrift && (
                                            <button
                                              type="button"
                                              aria-expanded={isExpanded}
                                              aria-controls={panelId}
                                              onClick={() => toggleDriftRow(rowKey)}
                                              className="inline-flex items-center gap-1 rounded-full border border-[#FFA344]/45 bg-[#3F2A1D] px-2 py-0.5 text-[10.5px] font-semibold text-[#FFA344] transition hover:bg-[#4F3524]"
                                            >
                                              <AlertTriangle className="h-3 w-3 shrink-0" />
                                              <span>
                                                {isExpanded ? 'Hide drift' : 'Inspect drift'} ({iacDriftItems.length})
                                              </span>
                                              {isExpanded ? (
                                                <ChevronUp className="h-3 w-3 shrink-0" />
                                              ) : (
                                                <ChevronDown className="h-3 w-3 shrink-0" />
                                              )}
                                            </button>
                                          )}
                                        </div>
                                        <div className="flex flex-wrap items-center gap-1.5">
                                          {match?.workload_id && (
                                            <button
                                              type="button"
                                              onClick={() => openRegistryHandler(match.workload_id)}
                                              className="inline-flex items-center gap-1 rounded-md border border-[#529CCA]/35 bg-[#1E3244] px-2 py-0.5 text-[10.5px] font-semibold text-[#BFE0F5] transition hover:bg-[#264057]"
                                            >
                                              <span>View in registry</span>
                                              <ArrowRight className="h-2.5 w-2.5 shrink-0" />
                                            </button>
                                          )}
                                          {hasSeparateXrayAction && match?.workload_id && (
                                            <button
                                              type="button"
                                              onClick={() => onSelectWorkload(match.workload_id)}
                                              className="inline-flex items-center gap-1 rounded-md border border-white/[0.12] bg-[#252525] px-2 py-0.5 text-[10.5px] font-medium text-[#C8C7C3] transition hover:bg-[#323232] hover:text-[#F0F0EF]"
                                            >
                                              <span>Inspect X-Ray</span>
                                            </button>
                                          )}
                                        </div>
                                      </div>
                                    ) : (
                                      <span className="inline-flex items-center rounded-full border border-white/[0.10] bg-[#252525] px-2 py-0.5 font-mono text-[10px] text-[#9B9A97]">
                                        Unmatched
                                      </span>
                                    )}
                                  </td>
                                </tr>
                                {hasIacDrift && isExpanded && (
                                  <tr>
                                    <td colSpan={7} className="pb-3 pt-1">
                                      <DriftDiffPanel
                                        decl={decl}
                                        driftItems={iacDriftItems}
                                        panelId={panelId}
                                        matchedWorkloadId={match?.workload_id}
                                        onOpenRegistry={openRegistryHandler}
                                      />
                                    </td>
                                  </tr>
                                )}
                              </React.Fragment>
                            )
                          })}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}
              </SectionCard>
            </div>
          )}

          {/* 3. CI/CD Findings (CICD1 to CICD7) */}
          {(activeSection === 'all' || activeSection === 'findings') && (
            <div
              ref={findingsRef}
              className={`scroll-mt-4 rounded-2xl transition ${
                highlightTarget === 'findings' || highlightTarget === 'filtered'
                  ? 'ring-2 ring-[#529CCA]/55'
                  : ''
              }`}
            >
              <SectionCard
                title={`CI/CD Findings (${filteredFindings.length})`}
                icon={ShieldAlert}
                right={
                  <span className="hidden text-[11px] text-[#9B9A97] sm:inline">
                    Rules CICD1 to CICD7
                  </span>
                }
              >
                <div className="mb-3 flex flex-wrap items-center gap-2">
                  <div className="inline-flex max-w-full flex-wrap items-center gap-0.5 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
                    {CICD_RULES.map((rule) => {
                      const meta = rule === 'ALL' ? null : CICD_RULE_TITLES[rule]
                      return (
                        <button
                          key={rule}
                          type="button"
                          title={meta ? `${meta.code}: ${meta.title}` : 'Show all CI/CD rules'}
                          onClick={() => setRuleFilter(rule)}
                          className={`min-h-[28px] rounded px-2 py-0.5 font-mono text-[10px] font-semibold transition ${
                            ruleFilter === rule
                              ? 'bg-[#343433] text-[#F0F0EF]'
                              : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                          }`}
                        >
                          {rule}
                        </button>
                      )
                    })}
                  </div>
                  <div className="inline-flex max-w-full flex-wrap items-center gap-0.5 rounded-lg border border-white/[0.08] bg-[#161616] p-0.5">
                    {SEVERITY_FILTERS.map((sev) => (
                      <button
                        key={sev}
                        type="button"
                        onClick={() => setSeverityFilter(sev)}
                        className={`min-h-[28px] rounded px-2 py-0.5 text-[10px] font-semibold uppercase transition ${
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
                {filteredFindings.length === 0 ? (
                  <p className="text-xs text-[#9B9A97]">
                    No CI/CD pipeline findings match the current rule and severity filters.
                  </p>
                ) : (
                  <div className="space-y-2.5">
                    {filteredFindings.map((f, idx) => {
                      const prefix = extractRulePrefix(f.rule_id)
                      const ruleMeta = formatCicdRule(f.rule_id)
                      const remediation = f.remediation || RULE_REMEDIATION[prefix] || ''
                      return (
                        <div
                          key={`${f.repo}-${f.rule_id}-${f.path}-${f.line}-${idx}`}
                          className="space-y-2 rounded-xl border border-white/[0.08] bg-[#191919] p-3.5"
                        >
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="flex min-w-0 flex-wrap items-center gap-2">
                              <StatusPill state={f.severity || 'medium'} label={f.severity} />
                              <span className="text-xs font-semibold text-[#F0F0EF]">
                                {ruleMeta.title}
                              </span>
                              <span className="rounded border border-white/[0.10] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#C8C7C3]">
                                {ruleMeta.code}
                              </span>
                              {f.embedded_secret && (
                                <span className="inline-flex items-center gap-1 rounded border border-[#FF7369]/35 bg-[#3D2222] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FF7369]">
                                  <KeyRound className="h-2.5 w-2.5 shrink-0" />
                                  embedded secret
                                </span>
                              )}
                            </div>
                            <div className="flex min-w-0 flex-wrap items-center gap-2 font-mono text-[10.5px] text-[#9B9A97]">
                              {f.repo && <span className="break-all text-[#E6E6E5]">{f.repo}</span>}
                              {f.path && (
                                <span className="inline-flex items-center gap-1 break-all">
                                  <FileCode2 className="h-3 w-3 shrink-0" />
                                  {f.path}
                                  {f.line ? `:${f.line}` : ''}
                                </span>
                              )}
                              {f.job && (
                                <span className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5">
                                  <Terminal className="h-2.5 w-2.5 shrink-0" />
                                  {f.job}
                                </span>
                              )}
                            </div>
                          </div>

                          {ruleMeta.whyItMatters && (
                            <p className="text-[11px] leading-relaxed text-[#9B9A97]">
                              {ruleMeta.whyItMatters}
                            </p>
                          )}

                          {f.evidence && (
                            <p className="break-words rounded-lg border border-white/[0.06] bg-[#141414] px-2.5 py-1.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                              {f.evidence}
                            </p>
                          )}

                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                            {remediation && (
                              <p className="min-w-0 flex-1 text-[#9B9A97]">
                                <span className="font-semibold text-[#4DAB9A]">Fix:</span> {remediation}
                              </p>
                            )}
                            {f.rule_id && (
                              <span className="font-mono text-[10px] text-[#9B9A97]">
                                {f.rule_id}
                              </span>
                            )}
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </SectionCard>
            </div>
          )}
        </>
      )}
    </div>
  )
}
