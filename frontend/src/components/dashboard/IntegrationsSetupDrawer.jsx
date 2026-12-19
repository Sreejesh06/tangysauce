import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Bell,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  FolderGit2,
  GitBranch,
  KeyRound,
  Loader2,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Unlock,
  Webhook,
  X,
  XCircle,
} from 'lucide-react'
import { StatusPill } from '../shared/ui'

const TOKEN_STORAGE_KEY = 'aispm_integration_token'
const BOOTSTRAP_CLI_COMMAND = './.venv/bin/python scripts/bootstrap_integrations.py'

const SCM_PROVIDERS = [
  {
    id: 'github',
    label: 'GitHub',
    scopeLabel: 'Organizations',
    inputLabel: 'GitHub Organizations',
    inputPlaceholder: 'Add org slug (e.g. acme-ai) and press Enter',
    inputAriaLabel: 'GitHub organizations',
    allowSlash: false,
    discoverLabel: 'Auto-Discover Orgs',
    placeholder: 'e.g. acme-ai-org',
    tokenLabel: 'Fine-Grained Personal Access Token',
    tokenUrl: 'https://github.com/settings/tokens?type=beta',
    tokenLinkLabel: 'Create read-only GitHub token',
    permissions: ['Metadata: Read-only', 'Contents: Read-only', 'Actions: Read-only'],
    accent: 'border-[#529CCA]/35 bg-[#1E3244] text-[#529CCA]',
  },
  {
    id: 'gitlab',
    label: 'GitLab',
    scopeLabel: 'Groups / Subgroups',
    inputLabel: 'GitLab Groups / Subgroups',
    inputPlaceholder: 'Add group path (e.g. ai-platform/agents)',
    inputAriaLabel: 'GitLab groups',
    allowSlash: true,
    discoverLabel: 'Auto-Discover Groups',
    placeholder: 'e.g. platform-ai or org/ml-team',
    tokenLabel: 'Personal or Group Access Token',
    tokenUrlForBase: (base) =>
      `${(base || 'https://gitlab.com').replace(/\/+$/, '')}/-/user_settings/personal_access_tokens?name=truvanai-readonly&scopes=read_api,read_repository`,
    tokenLinkLabel: 'Create read-only GitLab token',
    permissions: ['read_api', 'read_repository'],
    accent: 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFA344]',
  },
  {
    id: 'bitbucket',
    label: 'Bitbucket',
    scopeLabel: 'Workspaces',
    inputLabel: 'Bitbucket Workspaces',
    inputPlaceholder: 'Add workspace slug (e.g. acme-ws)',
    inputAriaLabel: 'Bitbucket workspaces',
    allowSlash: false,
    discoverLabel: 'Auto-Discover Workspaces',
    placeholder: 'e.g. acme-workspace',
    tokenLabel: 'Workspace Token (Premium) or Atlassian Scoped API Token',
    tokenUrl: 'https://id.atlassian.com/manage-profile/security/api-tokens',
    tokenLinkLabel: 'Create Atlassian Scoped API Token',
    permissions: ['Repositories: Read', 'Pipelines: Read'],
    accent: 'border-[#4DAB9A]/35 bg-[#1F352E] text-[#4DAB9A]',
  },
  {
    id: 'azure_devops',
    label: 'Azure DevOps',
    scopeLabel: 'Organizations',
    inputLabel: 'Azure DevOps Organizations',
    inputPlaceholder: 'Add org slug (e.g. contoso) and press Enter',
    inputAriaLabel: 'Azure DevOps organizations',
    allowSlash: true,
    discoverLabel: 'Auto-Discover Orgs',
    placeholder: 'e.g. contoso or contoso/project',
    tokenLabel: 'Personal Access Token (PAT) or Bearer Token',
    tokenUrl: 'https://dev.azure.com',
    tokenLinkLabel: 'Create read-only Azure DevOps PAT',
    permissions: ['Code: Read', 'Build: Read'],
    accent: 'border-[#9D7CD8]/35 bg-[#2A2338] text-[#B89DF0]',
  },
]

const LOOKBACK_OPTIONS = [
  { value: 24, label: '24h' },
  { value: 72, label: '72h' },
  { value: 168, label: '7d' },
  { value: 720, label: '30d' },
]

const ALERT_PULL_CARDS = [
  {
    key: 'defender_alerts_pull_enabled',
    title: 'Defender for Cloud (AI-only)',
    subtitle: 'Pull AI & ML workload security alerts from Microsoft Defender for Cloud.',
    scope: 'SecurityAlert.Read.All (AI filtered)',
  },
  {
    key: 'sentinel_alerts_pull_enabled',
    title: 'Microsoft Sentinel Incidents',
    subtitle: 'Correlate active Sentinel incidents mapped to discovered AI workspaces.',
    scope: 'Log Analytics / Sentinel Reader',
  },
  {
    key: 'guardduty_alerts_pull_enabled',
    title: 'AWS GuardDuty AI',
    subtitle: 'Include AI-relevant GuardDuty findings for Bedrock, SageMaker & IAM roles.',
    scope: 'guardduty:ListFindings / GetFindings',
  },
  {
    key: 'scc_alerts_pull_enabled',
    title: 'GCP Security Command Center',
    subtitle: 'Correlate SCC findings targeting Vertex AI, Discovery Engine & Cloud Run.',
    scope: 'securitycenter.findings.list',
  },
]

const SIEM_SINKS = [
  {
    id: 'webhook',
    toggleKey: 'siem_push_webhook_enabled',
    title: 'Generic HMAC Webhook',
    subtitle: 'Signed JSON batch delivery (X-AISPM-Signature HMAC-SHA256) in OCSF 1.3.',
  },
  {
    id: 'sentinel_dcr',
    toggleKey: 'siem_push_sentinel_enabled',
    title: 'Microsoft Sentinel DCR',
    subtitle: 'Logs Ingestion API via DCE + DCR with an isolated push Service Principal.',
  },
  {
    id: 'splunk_hec',
    toggleKey: 'siem_push_splunk_enabled',
    title: 'Splunk HEC',
    subtitle: 'HTTP Event Collector (/services/collector/event) with OCSF 1.3 sourcetype.',
  },
]

function readStoredToken() {
  if (typeof window === 'undefined') return ''
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || ''
  } catch {
    return ''
  }
}

function writeStoredToken(token) {
  if (typeof window === 'undefined') return
  try {
    if (token) {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token)
    } else {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY)
    }
  } catch {
    // Ignore sessionStorage restrictions
  }
}

function validateSlug(raw, { allowSlash = false, allowAt = false } = {}) {
  const val = String(raw || '').trim()
  if (!val) return 'Enter a value first.'
  if (/[\s\x00-\x1f]/.test(val)) return 'Whitespace and control characters are not allowed.'
  if (val.includes('..')) return 'Path traversal segments (..) are not allowed.'
  if (!allowSlash && val.includes('/')) return 'Use a single slug without "/" characters.'
  if (allowSlash) {
    if (val.startsWith('/') || val.endsWith('/') || val.includes('//')) {
      return 'Remove leading, trailing, or duplicate "/" slashes.'
    }
  }
  const pattern = allowAt
    ? /^[A-Za-z0-9._/@-]+$/
    : allowSlash
      ? /^[A-Za-z0-9._/-]+$/
      : /^[A-Za-z0-9._-]+$/
  if (!pattern.test(val)) {
    return 'Only letters, numbers, ".", "_", "-", and allowed separators are permitted.'
  }
  return ''
}

function validateHttpsBaseUrl(raw) {
  const val = String(raw || '').trim()
  if (!val) return ''
  try {
    const parsed = new URL(val)
    if (parsed.username || parsed.password) {
      return 'Do not embed credentials in the URL.'
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return 'URL must start with https://.'
    }
    if (
      parsed.protocol === 'http:' &&
      !['127.0.0.1', 'localhost', '::1', '[::1]'].includes(parsed.hostname.toLowerCase())
    ) {
      return 'Self-hosted URLs must use https://.'
    }
    return ''
  } catch {
    return 'Enter a valid URL (e.g. https://gitlab.example.com).'
  }
}

async function parseErrorMessage(res) {
  try {
    const ct = String(res.headers.get('content-type') || '').toLowerCase()
    if (ct.includes('application/json')) {
      const body = await res.json()
      const raw = body?.detail ?? body?.error ?? body?.message
      if (raw) return typeof raw === 'string' ? raw : JSON.stringify(raw)
    } else {
      const text = (await res.text()).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
      if (text) return `HTTP ${res.status}: ${text.slice(0, 160)}`
    }
  } catch {
    // Fallback to status
  }
  return `HTTP ${res.status}`
}

function buildHeaders(token, includeJson = false) {
  const headers = {}
  if (includeJson) headers['Content-Type'] = 'application/json'
  if (token) headers['X-AISPM-Token'] = token
  return headers
}

function normalizeOverview(data) {
  const raw = data && typeof data === 'object' ? data : {}
  const scm = raw.scm && typeof raw.scm === 'object' ? raw.scm : {}
  const gh = scm.github && typeof scm.github === 'object' ? scm.github : {}
  const gl = scm.gitlab && typeof scm.gitlab === 'object' ? scm.gitlab : {}
  const bb = scm.bitbucket && typeof scm.bitbucket === 'object' ? scm.bitbucket : {}
  const ado = scm.ado && typeof scm.ado === 'object' ? scm.ado : {}

  const alerts = raw.alerts && typeof raw.alerts === 'object' ? raw.alerts : {}
  const siem = raw.siem && typeof raw.siem === 'object' ? raw.siem : {}
  const wh = siem.webhook && typeof siem.webhook === 'object' ? siem.webhook : {}
  const sent = siem.sentinel_dcr && typeof siem.sentinel_dcr === 'object' ? siem.sentinel_dcr : {}
  const splunk = siem.splunk_hec && typeof siem.splunk_hec === 'object' ? siem.splunk_hec : {}

  const githubOrgs = Array.isArray(gh.orgs)
    ? gh.orgs
    : Array.isArray(scm.github_orgs)
      ? scm.github_orgs
      : []
  const gitlabGroups = Array.isArray(gl.groups)
    ? gl.groups
    : Array.isArray(scm.gitlab_groups)
      ? scm.gitlab_groups
      : []
  const bitbucketWorkspaces = Array.isArray(bb.workspaces)
    ? bb.workspaces
    : Array.isArray(scm.bitbucket_workspaces)
      ? scm.bitbucket_workspaces
      : []
  const adoOrgs = Array.isArray(ado.orgs)
    ? ado.orgs
    : Array.isArray(scm.ado_orgs)
      ? scm.ado_orgs
      : []

  const hasBbAppPassword = Boolean(bb.has_app_password ?? scm.has_bitbucket_app_password)
  const hasBbToken = Boolean(bb.has_token ?? scm.has_bitbucket_token)
  const bbUsername = String(bb.username ?? scm.bitbucket_username ?? '')

  return {
    demoMode: Boolean(raw.demo_mode),
    authRequired: Boolean(raw.auth_required),
    unlocked: raw.unlocked === undefined ? !raw.auth_required : Boolean(raw.unlocked),
    azureConnectorClientId: String(
      raw.azure_connector_client_id ||
        siem.azure_connector_client_id ||
        sent.azure_connector_client_id ||
        ''
    ),
    scm: {
      github: {
        configured: Boolean(gh.configured ?? githubOrgs.length > 0),
        orgs: githubOrgs,
        hasToken: Boolean(gh.has_token ?? scm.has_github_token),
      },
      gitlab: {
        configured: Boolean(gl.configured ?? gitlabGroups.length > 0),
        groups: gitlabGroups,
        baseUrl: String(gl.base_url ?? scm.gitlab_base_url ?? ''),
        hasToken: Boolean(gl.has_token ?? scm.has_gitlab_token),
      },
      bitbucket: {
        configured: Boolean(bb.configured ?? bitbucketWorkspaces.length > 0),
        workspaces: bitbucketWorkspaces,
        baseUrl: String(bb.base_url ?? scm.bitbucket_base_url ?? ''),
        username: bbUsername,
        authMode:
          bb.auth_mode ||
          ((hasBbAppPassword || bbUsername) && !hasBbToken ? 'app_password' : 'token'),
        hasToken: hasBbToken,
        hasAppPassword: hasBbAppPassword,
      },
      ado: {
        configured: Boolean(ado.configured ?? adoOrgs.length > 0),
        orgs: adoOrgs,
        hasPat: Boolean(ado.has_pat ?? scm.has_ado_pat),
        hasBearerToken: Boolean(ado.has_bearer_token ?? scm.has_ado_bearer_token),
      },
      localRepoPath: String(scm.local_repo_path ?? ''),
    },
    alerts: {
      defender_alerts_pull_enabled: Boolean(alerts.defender_alerts_pull_enabled),
      sentinel_alerts_pull_enabled: Boolean(alerts.sentinel_alerts_pull_enabled),
      guardduty_alerts_pull_enabled: Boolean(alerts.guardduty_alerts_pull_enabled),
      scc_alerts_pull_enabled: Boolean(alerts.scc_alerts_pull_enabled),
      alert_lookback_hours: Number(alerts.alert_lookback_hours ?? alerts.lookback_hours ?? 72) || 72,
      sentinel_workspace_ids: Array.isArray(alerts.sentinel_workspace_ids)
        ? alerts.sentinel_workspace_ids
        : [],
    },
    siem: {
      siem_push_enabled: Boolean(siem.siem_push_enabled),
      siem_push_webhook_enabled: Boolean(siem.siem_push_webhook_enabled ?? wh.enabled),
      siem_push_sentinel_enabled: Boolean(siem.siem_push_sentinel_enabled ?? sent.enabled),
      siem_push_splunk_enabled: Boolean(siem.siem_push_splunk_enabled ?? splunk.enabled),
      webhook: {
        configured: Boolean(wh.configured),
        url: String(wh.url ?? siem.webhook_url ?? ''),
        hasSecret: Boolean(wh.has_secret ?? siem.has_webhook_secret),
      },
      sentinel_dcr: {
        configured: Boolean(sent.configured),
        dceUrl: String(sent.dce_url ?? siem.sentinel_dce_url ?? ''),
        dcrImmutableId: String(sent.dcr_immutable_id ?? siem.sentinel_dcr_immutable_id ?? ''),
        streamName: String(
          sent.stream_name ?? siem.sentinel_stream_name ?? 'Custom-AISPM_OCSF_CL'
        ),
        tenantId: String(sent.tenant_id ?? siem.sentinel_push_tenant_id ?? ''),
        clientId: String(sent.client_id ?? siem.sentinel_push_client_id ?? ''),
        hasClientSecret: Boolean(sent.has_client_secret ?? siem.has_sentinel_push_client_secret),
        identityIsolated:
          sent.identity_isolated === undefined ? true : Boolean(sent.identity_isolated),
      },
      splunk_hec: {
        configured: Boolean(splunk.configured),
        url: String(splunk.url ?? siem.splunk_hec_url ?? ''),
        hasToken: Boolean(splunk.has_token ?? siem.has_splunk_hec_token),
        index: String(splunk.index ?? siem.splunk_hec_index ?? ''),
        source: String(splunk.source ?? siem.splunk_hec_source ?? 'azure-aispm'),
        sourcetype: String(splunk.sourcetype ?? siem.splunk_hec_sourcetype ?? 'ocsf:security_finding'),
      },
      watermarks: siem.watermarks || null,
    },
  }
}

function ChipTagInput({
  values,
  onChange,
  placeholder,
  disabled = false,
  validate,
  addButtonLabel = 'Add',
  ariaLabel,
}) {
  const [draft, setDraft] = useState('')
  const [error, setError] = useState('')

  const commitTokens = useCallback(
    (rawText) => {
      const parts = String(rawText || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
      if (parts.length === 0) return true

      const next = [...values]
      for (const part of parts) {
        if (validate) {
          const err = validate(part)
          if (err) {
            setError(err)
            return false
          }
        }
        if (!next.includes(part)) {
          next.push(part)
        }
      }
      onChange(next)
      setDraft('')
      setError('')
      return true
    },
    [values, onChange, validate]
  )

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault()
      commitTokens(draft)
    } else if (e.key === 'Backspace' && !draft && values.length > 0) {
      onChange(values.slice(0, -1))
    }
  }

  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-white/[0.10] bg-[#161616] px-2.5 py-2 focus-within:border-[#529CCA]/50">
        {values.map((chip) => (
          <span
            key={chip}
            className="inline-flex items-center gap-1 rounded-md border border-white/[0.12] bg-[#252525] px-2 py-0.5 font-mono text-[11px] text-[#F0F0EF]"
          >
            <span>{chip}</span>
            {!disabled && (
              <button
                type="button"
                onClick={() => onChange(values.filter((v) => v !== chip))}
                className="text-[#9B9A97] transition hover:text-[#FF7369]"
                aria-label={`Remove ${chip}`}
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </span>
        ))}
        <input
          type="text"
          value={draft}
          disabled={disabled}
          onChange={(e) => {
            setDraft(e.target.value)
            if (error) setError('')
          }}
          onKeyDown={handleKeyDown}
          onBlur={() => {
            if (draft.trim()) commitTokens(draft)
          }}
          placeholder={values.length === 0 ? placeholder : 'Add another…'}
          aria-label={ariaLabel}
          className="min-w-[160px] flex-1 bg-transparent font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:outline-none disabled:opacity-50"
        />
        <button
          type="button"
          disabled={disabled || !draft.trim()}
          onClick={() => commitTokens(draft)}
          className="inline-flex items-center gap-1 rounded-md border border-white/[0.10] bg-[#252525] px-2 py-1 text-[10.5px] font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-40"
        >
          <Plus className="h-3 w-3" />
          <span>{addButtonLabel}</span>
        </button>
      </div>
      {error && <p className="text-[11px] text-[#FF7369]">{error}</p>}
    </div>
  )
}

function SecretField({
  label,
  value,
  onChange,
  hasSaved,
  markedClear,
  onToggleClear,
  disabled = false,
  placeholder = 'Paste secret token',
}) {
  const [reveal, setReveal] = useState(false)

  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label className="text-[11px] font-semibold text-[#E6E6E5]">{label}</label>
        <div className="flex items-center gap-1.5">
          {markedClear ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-[#FFA344]/35 bg-[#3F2A1D] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#FFA344]">
              Will clear on save
            </span>
          ) : hasSaved ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#4DAB9A]">
              <Check className="h-2.5 w-2.5" />
              Saved ••••
            </span>
          ) : (
            <span className="font-mono text-[10px] text-[#6E6D6A]">Not saved</span>
          )}
          {hasSaved && onToggleClear && (
            <button
              type="button"
              disabled={disabled}
              onClick={onToggleClear}
              className="inline-flex items-center gap-1 rounded-md border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 text-[10px] font-medium text-[#9B9A97] transition hover:border-white/[0.16] hover:text-[#E6E6E5] disabled:opacity-40"
            >
              <Trash2 className="h-2.5 w-2.5" />
              <span>{markedClear ? 'Keep saved' : 'Clear token'}</span>
            </button>
          )}
        </div>
      </div>

      <div className="flex items-center gap-1.5 rounded-lg border border-white/[0.10] bg-[#161616] px-2.5 py-1.5 focus-within:border-[#529CCA]/50">
        <KeyRound className="h-3.5 w-3.5 shrink-0 text-[#6E6D6A]" />
        <input
          type={reveal ? 'text' : 'password'}
          value={value}
          disabled={disabled || markedClear}
          onChange={(e) => onChange(e.target.value)}
          placeholder={
            markedClear
              ? 'Saved token marked for removal'
              : hasSaved
                ? 'Leave blank to preserve saved token'
                : placeholder
          }
          autoComplete="new-password"
          className="w-full bg-transparent font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:outline-none disabled:opacity-50"
        />
        <button
          type="button"
          onClick={() => setReveal((v) => !v)}
          className="text-[#6E6D6A] transition hover:text-[#E6E6E5]"
          aria-label={reveal ? 'Hide secret' : 'Show secret'}
        >
          {reveal ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
        </button>
      </div>
    </div>
  )
}

function ScmDiscoverPanel({
  buttonLabel,
  values,
  onChange,
  discovering,
  result,
  onDiscover,
  disabled = false,
}) {
  const items = Array.isArray(result?.items) ? result.items : []
  const rawUserLogin =
    result?.provider === 'github' && typeof result?.user_login === 'string'
      ? result.user_login.trim()
      : ''
  const userLogin = rawUserLogin && !validateSlug(rawUserLogin) ? rawUserLogin : ''
  const canAddUserLogin = Boolean(userLogin) && !values.includes(userLogin)
  const allSelected = items.length > 0 && items.every((item) => values.includes(item))

  const toggleItem = (item) => {
    if (disabled) return
    if (values.includes(item)) {
      onChange(values.filter((v) => v !== item))
    } else {
      onChange([...values, item])
    }
  }

  const handleSelectAll = () => {
    if (disabled || items.length === 0) return
    const next = [...values]
    for (const item of items) {
      if (!next.includes(item)) next.push(item)
    }
    onChange(next)
  }

  const handleAddUserLogin = () => {
    if (disabled || !canAddUserLogin) return
    onChange([...values, userLogin])
  }

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          disabled={disabled || discovering}
          onClick={onDiscover}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#529CCA] transition hover:bg-[#253D52] disabled:opacity-45"
        >
          {discovering ? (
            <Loader2 className="h-3 w-3 animate-spin" />
          ) : (
            <Search className="h-3 w-3" />
          )}
          <span>{discovering ? 'Discovering…' : buttonLabel}</span>
        </button>
        <span className="text-[10.5px] text-[#6E6D6A]">
          Uses draft or saved credentials (if base URL unchanged)
        </span>
      </div>

      {result && !result.ok && (
        <div className="flex items-start gap-2 rounded-lg border border-[#FF7369]/30 bg-[#2A1D1E] px-2.5 py-2 text-[11px] text-[#FF7369]">
          <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{result.message || 'Auto-discovery failed.'}</span>
        </div>
      )}

      {result && result.ok && (
        <div
          className={`rounded-lg border p-2.5 space-y-2 ${
            items.length > 0
              ? 'border-[#4DAB9A]/25 bg-[#161E1C]'
              : 'border-white/[0.08] bg-[#161616]'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-[11px] font-medium text-[#E6E6E5]">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#4DAB9A]" />
              <span>
                {result.message ||
                  (items.length > 0
                    ? `Discovered ${items.length} accessible entries`
                    : 'No entries discovered for this credential.')}
              </span>
            </div>
            {items.length > 0 && (
              <button
                type="button"
                disabled={disabled || allSelected}
                onClick={handleSelectAll}
                className="inline-flex items-center gap-1 rounded-md border border-white/[0.12] bg-[#252525] px-2 py-0.5 text-[10.5px] font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-45"
              >
                <Check className="h-3 w-3 text-[#4DAB9A]" />
                <span>Select All</span>
              </button>
            )}
          </div>

          {items.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {items.map((item) => {
                const selected = values.includes(item)
                return (
                  <button
                    key={item}
                    type="button"
                    disabled={disabled}
                    aria-pressed={selected}
                    onClick={() => toggleItem(item)}
                    className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] transition disabled:opacity-50 ${
                      selected
                        ? 'border-[#4DAB9A]/45 bg-[#1F352E] text-[#4DAB9A]'
                        : 'border-white/[0.12] bg-[#202020] text-[#E6E6E5] hover:border-[#529CCA]/50 hover:bg-[#1E3244]'
                    }`}
                  >
                    {selected ? (
                      <Check className="h-3 w-3" />
                    ) : (
                      <Plus className="h-3 w-3 text-[#9B9A97]" />
                    )}
                    <span>{item}</span>
                  </button>
                )
              })}
            </div>
          )}

          {canAddUserLogin && (
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                disabled={disabled}
                onClick={handleAddUserLogin}
                className="inline-flex items-center gap-1 rounded-md border border-[#529CCA]/40 bg-[#1E3244] px-2.5 py-1 font-mono text-[11px] font-medium text-[#E6E6E5] transition hover:border-[#529CCA]/65 hover:bg-[#253D52] disabled:opacity-50"
              >
                <Plus className="h-3 w-3 text-[#529CCA]" />
                <span>Add @{userLogin}</span>
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export default function IntegrationsSetupDrawer({
  open,
  onClose,
  initialTab = 'scm',
  runtimeMode = 'live',
  onSwitchMode,
  onScmScanStarted,
  onConfigSaved,
}) {
  const [activeTab, setActiveTab] = useState(initialTab)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [overview, setOverview] = useState(null)

  // Auth unlock state (X-AISPM-Token stored in sessionStorage only)
  const [tokenInput, setTokenInput] = useState(() => readStoredToken())
  const [storedToken, setStoredToken] = useState(() => readStoredToken())
  const [unlocking, setUnlocking] = useState(false)
  const [unlockError, setUnlockError] = useState('')
  const [switchingLive, setSwitchingLive] = useState(false)

  // Tab 1: SCM state
  const [activeProvider, setActiveProvider] = useState('github')
  const [adoExpanded, setAdoExpanded] = useState(false)
  const [githubOrgs, setGithubOrgs] = useState([])
  const [githubToken, setGithubToken] = useState('')
  const [gitlabGroups, setGitlabGroups] = useState([])
  const [gitlabBaseUrl, setGitlabBaseUrl] = useState('')
  const [gitlabToken, setGitlabToken] = useState('')
  const [bitbucketWorkspaces, setBitbucketWorkspaces] = useState([])
  const [bitbucketBaseUrl, setBitbucketBaseUrl] = useState('')
  const [bitbucketAuthMode, setBitbucketAuthMode] = useState('token')
  const [bitbucketToken, setBitbucketToken] = useState('')
  const [bitbucketUsername, setBitbucketUsername] = useState('')
  const [bitbucketAppPassword, setBitbucketAppPassword] = useState('')
  const [adoOrgs, setAdoOrgs] = useState([])
  const [adoPat, setAdoPat] = useState('')
  const [adoBearerToken, setAdoBearerToken] = useState('')
  const [localRepoPath, setLocalRepoPath] = useState('')
  const [clearTokens, setClearTokens] = useState([])
  const [scmTesting, setScmTesting] = useState({})
  const [scmTestResults, setScmTestResults] = useState({})
  const [scmDiscovering, setScmDiscovering] = useState({})
  const [scmDiscoverResults, setScmDiscoverResults] = useState({})
  const [scmSaving, setScmSaving] = useState(false)
  const [scmScanning, setScmScanning] = useState(false)
  const [scmFeedback, setScmFeedback] = useState(null)
  const [bootstrapCopied, setBootstrapCopied] = useState(false)

  // Tab 2: AI Alert Pull state
  const [alertToggles, setAlertToggles] = useState({
    defender_alerts_pull_enabled: false,
    sentinel_alerts_pull_enabled: false,
    guardduty_alerts_pull_enabled: false,
    scc_alerts_pull_enabled: false,
  })
  const [lookbackHours, setLookbackHours] = useState(72)
  const [sentinelWorkspaceIds, setSentinelWorkspaceIds] = useState([])
  const [alertsSaving, setAlertsSaving] = useState(false)
  const [alertsFeedback, setAlertsFeedback] = useState(null)
  const [alertsPreview, setAlertsPreview] = useState(null)
  const [alertsPreviewLoading, setAlertsPreviewLoading] = useState(false)

  // Tab 3: SIEM Push state
  const [activeSink, setActiveSink] = useState('webhook')
  const [siemPushEnabled, setSiemPushEnabled] = useState(false)
  const [siemSinkToggles, setSiemSinkToggles] = useState({
    siem_push_webhook_enabled: false,
    siem_push_sentinel_enabled: false,
    siem_push_splunk_enabled: false,
  })
  const [webhookUrl, setWebhookUrl] = useState('')
  const [webhookSecret, setWebhookSecret] = useState('')
  const [sentinelDceUrl, setSentinelDceUrl] = useState('')
  const [sentinelDcrId, setSentinelDcrId] = useState('')
  const [sentinelStreamName, setSentinelStreamName] = useState('Custom-AISPM_OCSF_CL')
  const [sentinelTenantId, setSentinelTenantId] = useState('')
  const [sentinelClientId, setSentinelClientId] = useState('')
  const [sentinelClientSecret, setSentinelClientSecret] = useState('')
  const [splunkUrl, setSplunkUrl] = useState('')
  const [splunkToken, setSplunkToken] = useState('')
  const [splunkIndex, setSplunkIndex] = useState('')
  const [splunkSource, setSplunkSource] = useState('azure-aispm')
  const [splunkSourcetype, setSplunkSourcetype] = useState('ocsf:security_finding')
  const [siemWatermarks, setSiemWatermarks] = useState(null)
  const [siemSaving, setSiemSaving] = useState(false)
  const [siemTesting, setSiemTesting] = useState(false)
  const [siemPushing, setSiemPushing] = useState(false)
  const [siemFeedback, setSiemFeedback] = useState(null)

  const abortRef = useRef(null)
  const copyTimeoutRef = useRef(null)
  const storedTokenRef = useRef(storedToken)
  storedTokenRef.current = storedToken

  useEffect(() => {
    return () => {
      if (copyTimeoutRef.current) clearTimeout(copyTimeoutRef.current)
    }
  }, [])

  useEffect(() => {
    if (open && initialTab) {
      setActiveTab(initialTab)
    }
  }, [open, initialTab])

  useEffect(() => {
    if (!open) return
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  const hydrateFromOverview = useCallback((norm) => {
    setOverview(norm)
    setGithubOrgs(norm.scm.github.orgs)
    setGitlabGroups(norm.scm.gitlab.groups)
    setGitlabBaseUrl(norm.scm.gitlab.baseUrl)
    setBitbucketWorkspaces(norm.scm.bitbucket.workspaces)
    setBitbucketBaseUrl(norm.scm.bitbucket.baseUrl)
    setBitbucketUsername(norm.scm.bitbucket.username)
    setBitbucketAuthMode(norm.scm.bitbucket.authMode || 'token')
    setAdoOrgs(norm.scm.ado.orgs)
    setLocalRepoPath(norm.scm.localRepoPath)

    // Clear unsaved write-only inputs and clear markers on fresh load
    setGithubToken('')
    setGitlabToken('')
    setBitbucketToken('')
    setBitbucketAppPassword('')
    setAdoPat('')
    setAdoBearerToken('')
    setClearTokens([])

    setAlertToggles({
      defender_alerts_pull_enabled: norm.alerts.defender_alerts_pull_enabled,
      sentinel_alerts_pull_enabled: norm.alerts.sentinel_alerts_pull_enabled,
      guardduty_alerts_pull_enabled: norm.alerts.guardduty_alerts_pull_enabled,
      scc_alerts_pull_enabled: norm.alerts.scc_alerts_pull_enabled,
    })
    setLookbackHours(norm.alerts.alert_lookback_hours)
    setSentinelWorkspaceIds(norm.alerts.sentinel_workspace_ids)

    setSiemPushEnabled(norm.siem.siem_push_enabled)
    setSiemSinkToggles({
      siem_push_webhook_enabled: norm.siem.siem_push_webhook_enabled,
      siem_push_sentinel_enabled: norm.siem.siem_push_sentinel_enabled,
      siem_push_splunk_enabled: norm.siem.siem_push_splunk_enabled,
    })
    setWebhookUrl(norm.siem.webhook.url)
    setWebhookSecret('')
    setSentinelDceUrl(norm.siem.sentinel_dcr.dceUrl)
    setSentinelDcrId(norm.siem.sentinel_dcr.dcrImmutableId)
    setSentinelStreamName(norm.siem.sentinel_dcr.streamName || 'Custom-AISPM_OCSF_CL')
    setSentinelTenantId(norm.siem.sentinel_dcr.tenantId)
    setSentinelClientId(norm.siem.sentinel_dcr.clientId)
    setSentinelClientSecret('')
    setSplunkUrl(norm.siem.splunk_hec.url)
    setSplunkToken('')
    setSplunkIndex(norm.siem.splunk_hec.index)
    setSplunkSource(norm.siem.splunk_hec.source || 'azure-aispm')
    setSplunkSourcetype(norm.siem.splunk_hec.sourcetype || 'ocsf:security_finding')
    setSiemWatermarks(norm.siem.watermarks)
  }, [])

  const fetchAlertsPreview = useCallback(async () => {
    setAlertsPreviewLoading(true)
    try {
      const res = await fetch('/api/security-alerts')
      if (!res.ok) return
      const data = await res.json()
      setAlertsPreview(data)
    } catch {
      // Non-blocking preview
    } finally {
      setAlertsPreviewLoading(false)
    }
  }, [])

  const fetchOverview = useCallback(
    async (tokenOverride, { isUnlockAttempt = false } = {}) => {
      const activeToken =
        tokenOverride !== undefined ? tokenOverride : storedTokenRef.current
      if (abortRef.current) abortRef.current.abort()
      const controller = new AbortController()
      abortRef.current = controller

      if (isUnlockAttempt) {
        setUnlocking(true)
        setUnlockError('')
      } else {
        setLoading(true)
        setLoadError('')
      }

      try {
        const res = await fetch('/api/setup/overview', {
          headers: buildHeaders(activeToken, false),
          signal: controller.signal,
        })
        if (res.status === 401) {
          const msg = await parseErrorMessage(res)
          if (isUnlockAttempt) {
            setUnlockError(msg || 'Invalid X-AISPM-Token.')
          } else {
            writeStoredToken('')
            setStoredToken('')
            setOverview((prev) => ({
              ...(prev || normalizeOverview({})),
              authRequired: true,
              unlocked: false,
            }))
          }
          return false
        }
        if (!res.ok) {
          const msg = await parseErrorMessage(res)
          throw new Error(msg)
        }
        const raw = await res.json()
        if (controller.signal.aborted) return false
        const norm = normalizeOverview(raw)
        hydrateFromOverview(norm)
        if (activeToken && norm.unlocked) {
          writeStoredToken(activeToken)
          setStoredToken(activeToken)
          setUnlockError('')
        }
        return true
      } catch (err) {
        if (err?.name === 'AbortError' || controller.signal.aborted) return false
        setLoadError(err?.message || 'Unable to load integrations setup.')
        return false
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false)
          setUnlocking(false)
        }
      }
    },
    [hydrateFromOverview]
  )

  useEffect(() => {
    if (!open) return
    setScmFeedback(null)
    setAlertsFeedback(null)
    setSiemFeedback(null)
    setScmTestResults({})
    setScmDiscoverResults({})
    fetchOverview(storedTokenRef.current)
    fetchAlertsPreview()
    return () => {
      if (abortRef.current) {
        abortRef.current.abort()
        abortRef.current = null
      }
    }
  }, [open, runtimeMode, fetchOverview, fetchAlertsPreview])

  const effectiveDemoMode = Boolean(overview?.demoMode ?? runtimeMode === 'demo')
  const authLocked = Boolean(overview?.authRequired && !overview?.unlocked)
  const mutationsBlocked = effectiveDemoMode || authLocked

  const toggleClearToken = (tokenKey) => {
    setClearTokens((prev) =>
      prev.includes(tokenKey) ? prev.filter((k) => k !== tokenKey) : [...prev, tokenKey]
    )
  }

  const handleSwitchToLive = async () => {
    setSwitchingLive(true)
    setLoadError('')
    try {
      if (typeof onSwitchMode === 'function') {
        await onSwitchMode('live')
      } else {
        const res = await fetch('/api/mode', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode: 'live' }),
        })
        if (!res.ok) throw new Error(await parseErrorMessage(res))
      }
      await fetchOverview(storedToken)
      await fetchAlertsPreview()
    } catch (err) {
      setLoadError(`Unable to switch to Live mode: ${err.message}`)
    } finally {
      setSwitchingLive(false)
    }
  }

  const handleUnlockSubmit = async (e) => {
    e.preventDefault()
    const candidate = tokenInput.trim()
    if (!candidate) {
      setUnlockError('Enter your X-AISPM-Token first.')
      return
    }
    await fetchOverview(candidate, { isUnlockAttempt: true })
  }

  const handleLockSession = () => {
    writeStoredToken('')
    setStoredToken('')
    setTokenInput('')
    fetchOverview('')
  }

  const buildScmPayload = () => {
    const payload = {
      github_orgs: githubOrgs,
      gitlab_groups: gitlabGroups,
      gitlab_base_url: gitlabBaseUrl.trim(),
      bitbucket_workspaces: bitbucketWorkspaces,
      bitbucket_base_url: bitbucketBaseUrl.trim(),
      bitbucket_auth_mode: bitbucketAuthMode,
      bitbucket_username: bitbucketAuthMode === 'app_password' ? bitbucketUsername.trim() : '',
      ado_orgs: adoOrgs,
      local_repo_path: localRepoPath.trim(),
      clear_tokens: clearTokens,
    }
    if (githubToken.trim()) payload.github_token = githubToken.trim()
    if (gitlabToken.trim()) payload.gitlab_token = gitlabToken.trim()
    if (bitbucketAuthMode === 'token' && bitbucketToken.trim()) {
      payload.bitbucket_token = bitbucketToken.trim()
    }
    if (bitbucketAuthMode === 'app_password' && bitbucketAppPassword.trim()) {
      payload.bitbucket_app_password = bitbucketAppPassword.trim()
    }
    if (adoPat.trim()) payload.ado_pat = adoPat.trim()
    if (adoBearerToken.trim()) payload.ado_bearer_token = adoBearerToken.trim()
    return payload
  }

  const handleTestScmProvider = async (providerId) => {
    setScmTesting((prev) => ({ ...prev, [providerId]: true }))
    setScmFeedback(null)
    try {
      let body = { provider: providerId }
      if (providerId === 'github') {
        body = {
          provider: 'github',
          orgs: githubOrgs,
          ...(githubToken.trim() ? { token: githubToken.trim() } : {}),
        }
      } else if (providerId === 'gitlab') {
        const urlErr = validateHttpsBaseUrl(gitlabBaseUrl)
        if (urlErr) throw new Error(urlErr)
        body = {
          provider: 'gitlab',
          groups: gitlabGroups,
          ...(gitlabBaseUrl.trim() ? { base_url: gitlabBaseUrl.trim() } : {}),
          ...(gitlabToken.trim() ? { token: gitlabToken.trim() } : {}),
        }
      } else if (providerId === 'bitbucket') {
        const urlErr = validateHttpsBaseUrl(bitbucketBaseUrl)
        if (urlErr) throw new Error(urlErr)
        body = {
          provider: 'bitbucket',
          workspaces: bitbucketWorkspaces,
          auth_mode: bitbucketAuthMode,
          ...(bitbucketBaseUrl.trim() ? { base_url: bitbucketBaseUrl.trim() } : {}),
          ...(bitbucketAuthMode === 'token' && bitbucketToken.trim()
            ? { token: bitbucketToken.trim() }
            : {}),
          ...(bitbucketAuthMode === 'app_password' && bitbucketUsername.trim()
            ? { username: bitbucketUsername.trim() }
            : {}),
          ...(bitbucketAuthMode === 'app_password' && bitbucketAppPassword.trim()
            ? { app_password: bitbucketAppPassword.trim() }
            : {}),
        }
      }

      const res = await fetch('/api/setup/scm/test', {
        method: 'POST',
        headers: buildHeaders(storedToken, true),
        body: JSON.stringify(body),
      })
      if (res.status === 401) {
        setUnlockError('Admin token required or expired. Please unlock above.')
        fetchOverview('')
        return
      }
      if (!res.ok) {
        throw new Error(await parseErrorMessage(res))
      }
      const data = await res.json()
      setScmTestResults((prev) => ({ ...prev, [providerId]: data }))
    } catch (err) {
      setScmTestResults((prev) => ({
        ...prev,
        [providerId]: {
          ok: false,
          provider: providerId,
          message: err?.message || 'Connection test failed.',
          results: [],
        },
      }))
    } finally {
      setScmTesting((prev) => ({ ...prev, [providerId]: false }))
    }
  }

  const handleDiscoverScmProvider = async (providerId) => {
    setScmDiscovering((prev) => ({ ...prev, [providerId]: true }))
    setScmFeedback(null)
    try {
      let body = { provider: providerId }
      if (providerId === 'github') {
        body = {
          provider: 'github',
          ...(githubToken.trim() ? { token: githubToken.trim() } : {}),
        }
      } else if (providerId === 'gitlab') {
        const urlErr = validateHttpsBaseUrl(gitlabBaseUrl)
        if (urlErr) throw new Error(urlErr)
        body = {
          provider: 'gitlab',
          ...(gitlabBaseUrl.trim() ? { base_url: gitlabBaseUrl.trim() } : {}),
          ...(gitlabToken.trim() ? { token: gitlabToken.trim() } : {}),
        }
      } else if (providerId === 'bitbucket') {
        const urlErr = validateHttpsBaseUrl(bitbucketBaseUrl)
        if (urlErr) throw new Error(urlErr)
        body = {
          provider: 'bitbucket',
          ...(bitbucketBaseUrl.trim() ? { base_url: bitbucketBaseUrl.trim() } : {}),
          ...(bitbucketAuthMode === 'token' && bitbucketToken.trim()
            ? { token: bitbucketToken.trim() }
            : {}),
          ...(bitbucketAuthMode === 'app_password' && bitbucketUsername.trim()
            ? { username: bitbucketUsername.trim() }
            : {}),
          ...(bitbucketAuthMode === 'app_password' && bitbucketAppPassword.trim()
            ? { app_password: bitbucketAppPassword.trim() }
            : {}),
        }
      }

      const res = await fetch('/api/setup/scm/discover', {
        method: 'POST',
        headers: buildHeaders(storedToken, true),
        body: JSON.stringify(body),
      })
      if (res.status === 401) {
        setUnlockError('Admin token required or expired. Please unlock above.')
        fetchOverview('')
        return
      }
      if (!res.ok) {
        throw new Error(await parseErrorMessage(res))
      }
      const data = await res.json()
      const userLogin =
        providerId === 'github' && typeof data?.user_login === 'string'
          ? data.user_login.trim()
          : ''
      setScmDiscoverResults((prev) => ({
        ...prev,
        [providerId]: {
          ok: Boolean(data?.ok),
          provider: data?.provider || providerId,
          items: Array.isArray(data?.items) ? data.items : [],
          ...(userLogin ? { user_login: userLogin } : {}),
          message: data?.message || '',
        },
      }))
    } catch (err) {
      setScmDiscoverResults((prev) => ({
        ...prev,
        [providerId]: {
          ok: false,
          provider: providerId,
          items: [],
          message: err?.message || 'Auto-discovery failed.',
        },
      }))
    } finally {
      setScmDiscovering((prev) => ({ ...prev, [providerId]: false }))
    }
  }

  const handleCopyBootstrapCmd = async () => {
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(BOOTSTRAP_CLI_COMMAND)
      }
      setBootstrapCopied(true)
      if (copyTimeoutRef.current) clearTimeout(copyTimeoutRef.current)
      copyTimeoutRef.current = setTimeout(() => setBootstrapCopied(false), 2000)
    } catch {
      // Ignore clipboard permission errors
    }
  }

  const saveScmConfig = async () => {
    const glErr = validateHttpsBaseUrl(gitlabBaseUrl)
    if (glErr) throw new Error(`GitLab Base URL: ${glErr}`)
    const bbErr = validateHttpsBaseUrl(bitbucketBaseUrl)
    if (bbErr) throw new Error(`Bitbucket Base URL: ${bbErr}`)

    const res = await fetch('/api/setup/scm', {
      method: 'PUT',
      headers: buildHeaders(storedToken, true),
      body: JSON.stringify(buildScmPayload()),
    })
    if (res.status === 401) {
      setUnlockError('Admin token required or invalid.')
      fetchOverview('')
      throw new Error('Unauthorized (401)')
    }
    if (!res.ok) {
      throw new Error(await parseErrorMessage(res))
    }
    const saved = await res.json()
    if (saved?.scm || saved?.auth_required !== undefined) {
      hydrateFromOverview(normalizeOverview(saved))
    } else {
      await fetchOverview(storedToken)
    }
    if (typeof onConfigSaved === 'function') onConfigSaved()
    return saved
  }

  const handleSaveScm = async () => {
    setScmSaving(true)
    setScmFeedback(null)
    try {
      await saveScmConfig()
      setScmFeedback({
        ok: true,
        text: 'SCM configuration saved securely (write-only tokens preserved).',
      })
    } catch (err) {
      setScmFeedback({ ok: false, text: err?.message || 'Failed to save SCM config.' })
    } finally {
      setScmSaving(false)
    }
  }

  const handleSaveAndScanScm = async () => {
    setScmScanning(true)
    setScmFeedback(null)
    try {
      await saveScmConfig()
      const scanRes = await fetch('/api/setup/scm/scan', {
        method: 'POST',
        headers: buildHeaders(storedToken, true),
      })
      if (!scanRes.ok) {
        throw new Error(await parseErrorMessage(scanRes))
      }
      const scanData = await scanRes.json()
      setScmFeedback({
        ok: true,
        text:
          scanData?.status === 'already_running'
            ? 'Config saved. Repository and Terraform scan is already in progress.'
            : 'Config saved & repository/Terraform scan started. Refreshing Code & Terraform view…',
      })
      if (typeof onScmScanStarted === 'function') {
        onScmScanStarted()
      }
    } catch (err) {
      setScmFeedback({ ok: false, text: err?.message || 'Failed to start SCM scan.' })
    } finally {
      setScmScanning(false)
    }
  }

  const handleSaveAlerts = async () => {
    setAlertsSaving(true)
    setAlertsFeedback(null)
    try {
      const res = await fetch('/api/setup/alerts', {
        method: 'PUT',
        headers: buildHeaders(storedToken, true),
        body: JSON.stringify({
          ...alertToggles,
          alert_lookback_hours: lookbackHours,
          sentinel_workspace_ids: sentinelWorkspaceIds,
        }),
      })
      if (res.status === 401) {
        setUnlockError('Admin token required or invalid.')
        fetchOverview('')
        throw new Error('Unauthorized (401)')
      }
      if (!res.ok) {
        throw new Error(await parseErrorMessage(res))
      }
      const data = await res.json()
      if (data?.alerts || data?.auth_required !== undefined) {
        hydrateFromOverview(normalizeOverview(data))
      } else {
        await fetchOverview(storedToken)
      }
      await fetchAlertsPreview()
      if (typeof onConfigSaved === 'function') onConfigSaved()
      setAlertsFeedback({ ok: true, text: 'AI alert pull settings saved & preview updated.' })
    } catch (err) {
      setAlertsFeedback({ ok: false, text: err?.message || 'Failed to save alert settings.' })
    } finally {
      setAlertsSaving(false)
    }
  }

  const buildSiemPayload = () => {
    const payload = {
      siem_push_enabled: siemPushEnabled,
      ...siemSinkToggles,
      webhook_url: webhookUrl.trim(),
      sentinel_dce_url: sentinelDceUrl.trim(),
      sentinel_dcr_immutable_id: sentinelDcrId.trim(),
      sentinel_stream_name: sentinelStreamName.trim() || 'Custom-AISPM_OCSF_CL',
      sentinel_push_tenant_id: sentinelTenantId.trim(),
      sentinel_push_client_id: sentinelClientId.trim(),
      splunk_hec_url: splunkUrl.trim(),
      splunk_hec_index: splunkIndex.trim(),
      splunk_hec_source: splunkSource.trim() || 'azure-aispm',
      splunk_hec_sourcetype: splunkSourcetype.trim() || 'ocsf:security_finding',
      clear_tokens: clearTokens,
    }
    if (webhookSecret.trim()) payload.webhook_secret = webhookSecret.trim()
    if (sentinelClientSecret.trim()) payload.sentinel_push_client_secret = sentinelClientSecret.trim()
    if (splunkToken.trim()) payload.splunk_hec_token = splunkToken.trim()
    return payload
  }

  const handleSaveSiem = async () => {
    setSiemSaving(true)
    setSiemFeedback(null)
    try {
      for (const [name, url] of [
        ['Webhook URL', webhookUrl],
        ['Sentinel DCE URL', sentinelDceUrl],
        ['Splunk HEC URL', splunkUrl],
      ]) {
        const err = validateHttpsBaseUrl(url)
        if (err) throw new Error(`${name}: ${err}`)
      }
      const res = await fetch('/api/setup/siem', {
        method: 'PUT',
        headers: buildHeaders(storedToken, true),
        body: JSON.stringify(buildSiemPayload()),
      })
      if (res.status === 401) {
        setUnlockError('Admin token required or invalid.')
        fetchOverview('')
        throw new Error('Unauthorized (401)')
      }
      if (!res.ok) throw new Error(await parseErrorMessage(res))
      const data = await res.json()
      if (data?.siem || data?.auth_required !== undefined) {
        hydrateFromOverview(normalizeOverview(data))
      } else {
        await fetchOverview(storedToken)
      }
      if (typeof onConfigSaved === 'function') onConfigSaved()
      setSiemFeedback({ ok: true, text: 'SIEM push configuration saved.' })
    } catch (err) {
      setSiemFeedback({ ok: false, text: err?.message || 'Failed to save SIEM config.' })
    } finally {
      setSiemSaving(false)
    }
  }

  const handleTestSiem = async () => {
    setSiemTesting(true)
    setSiemFeedback(null)
    try {
      const res = await fetch('/api/setup/siem/test', {
        method: 'POST',
        headers: buildHeaders(storedToken, true),
        body: JSON.stringify({
          sinks: [activeSink],
          ...buildSiemPayload(),
        }),
      })
      if (res.status === 401) {
        setUnlockError('Admin token required or invalid.')
        fetchOverview('')
        throw new Error('Unauthorized (401)')
      }
      if (!res.ok) throw new Error(await parseErrorMessage(res))
      const data = await res.json()
      const sinkResults = data?.results || data?.sinks || {}
      const targetResult = sinkResults?.[activeSink]
      const ok = targetResult ? Boolean(targetResult.ok ?? targetResult.delivered) : Boolean(data?.ok ?? true)
      setSiemFeedback({
        ok,
        text: ok
          ? `Synthetic redacted OCSF 1.3 test event delivered to ${activeSink}.`
          : `Test delivery reported error: ${targetResult?.error || targetResult?.message || JSON.stringify(data)}`,
      })
    } catch (err) {
      setSiemFeedback({ ok: false, text: err?.message || 'Test OCSF push failed.' })
    } finally {
      setSiemTesting(false)
    }
  }

  const handlePushSiemNow = async () => {
    setSiemPushing(true)
    setSiemFeedback(null)
    try {
      const res = await fetch('/api/siem/push', {
        method: 'POST',
        headers: buildHeaders(storedToken, true),
        body: JSON.stringify({}),
      })
      if (res.status === 401) {
        setUnlockError('Admin token required or invalid.')
        fetchOverview('')
        throw new Error('Unauthorized (401)')
      }
      if (!res.ok) throw new Error(await parseErrorMessage(res))
      const data = await res.json()
      if (data?.watermark_summary) setSiemWatermarks(data.watermark_summary)
      const resultValues =
        data?.results && typeof data.results === 'object' ? Object.values(data.results) : []
      const hasPushedCounts = resultValues.some(
        (r) => r && r.pushed !== undefined && r.pushed !== null
      )
      const pushed = hasPushedCounts
        ? resultValues.reduce((sum, r) => sum + (Number(r?.pushed) || 0), 0)
        : Number(data?.events_sent ?? data?.sent ?? data?.events_count ?? 0) || 0
      const skipped = resultValues.reduce((sum, r) => sum + (Number(r?.skipped) || 0), 0)
      const failed = resultValues.reduce((sum, r) => sum + (Number(r?.failed) || 0), 0)
      const sinkErrors = resultValues.flatMap((r) => (Array.isArray(r?.errors) ? r.errors : []))
      const eventsCount = Number(data?.events_count) || 0

      if (pushed === 0 && failed > 0) {
        setSiemFeedback({
          ok: false,
          text: `SIEM push failed (${failed} failed)${sinkErrors.length ? `: ${sinkErrors[0]}` : '.'}`,
        })
      } else if (pushed === 0 && eventsCount > 0) {
        setSiemFeedback({
          ok: true,
          text:
            skipped > 0 && skipped !== eventsCount
              ? `All ${eventsCount} findings already synced (${skipped} skipped via watermark dedupe).`
              : `All ${eventsCount} findings already synced (watermark dedupe).`,
        })
      } else {
        const notes = []
        if (skipped > 0) notes.push(`${skipped} skipped via watermark dedupe`)
        if (failed > 0) notes.push(`${failed} failed`)
        const suffix = notes.length ? ` (${notes.join(', ')})` : ''
        setSiemFeedback({
          ok: true,
          text: `Pushed ${pushed} OCSF 1.3 finding events to enabled SIEM sinks${suffix}.`,
        })
      }
    } catch (err) {
      setSiemFeedback({ ok: false, text: err?.message || 'SIEM push failed.' })
    } finally {
      setSiemPushing(false)
    }
  }

  const sentinelClientIdConflict = useMemo(() => {
    const pushId = sentinelClientId.trim().toLowerCase()
    const connId = (overview?.azureConnectorClientId || '').trim().toLowerCase()
    if (pushId && connId && pushId === connId) return true
    if (
      overview?.siem?.sentinel_dcr?.clientId &&
      pushId === overview.siem.sentinel_dcr.clientId.toLowerCase() &&
      overview.siem.sentinel_dcr.identityIsolated === false
    ) {
      return true
    }
    return false
  }, [sentinelClientId, overview])

  if (!open) return null

  const activeProviderMeta = SCM_PROVIDERS.find((p) => p.id === activeProvider) || SCM_PROVIDERS[0]
  const activeScopeState =
    activeProvider === 'github'
      ? { values: githubOrgs, onChange: setGithubOrgs }
      : activeProvider === 'gitlab'
        ? { values: gitlabGroups, onChange: setGitlabGroups }
        : { values: bitbucketWorkspaces, onChange: setBitbucketWorkspaces }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-end bg-[#121212]/75 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Integrations and SCM setup"
    >
      <div
        className="flex h-full w-full max-w-3xl flex-col border-l border-white/[0.10] bg-[#191919] text-[#E6E6E5] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] bg-[#202020] px-5 py-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#529CCA]/30 bg-[#1E3244]">
              <SlidersHorizontal className="h-5 w-5 text-[#529CCA]" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2 py-0.5 text-[10.5px] font-semibold text-[#4DAB9A]">
                  <Lock className="h-3 w-3" /> Zero-Friction Setup
                </span>
                {overview?.authRequired && overview?.unlocked && (
                  <button
                    type="button"
                    onClick={handleLockSession}
                    className="inline-flex items-center gap-1 rounded-full border border-white/[0.10] bg-[#252525] px-2 py-0.5 text-[10px] font-medium text-[#9B9A97] transition hover:text-[#E6E6E5]"
                  >
                    <Unlock className="h-2.5 w-2.5 text-[#4DAB9A]" />
                    <span>Token unlocked · Clear</span>
                  </button>
                )}
              </div>
              <h2 className="mt-1 text-base font-semibold text-[#F0F0EF]">
                Integrations · Code, Alerts &amp; SIEM
              </h2>
              <p className="mt-0.5 text-xs text-[#9B9A97]">
                Click-to-configure SCM repositories, opt-in AI alert pulls, and OCSF 1.3 SIEM push sinks without editing <code className="text-[#E6E6E5]">.env</code>.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-white/[0.08] bg-[#252525] p-1.5 text-[#9B9A97] hover:text-[#E6E6E5]"
            aria-label="Close integrations drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Top Guards + Tabs */}
        <div className="space-y-3 border-b border-white/[0.08] bg-[#1D1D1D] px-5 py-3">
          {effectiveDemoMode && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#529CCA]/35 bg-[#192632] px-3.5 py-2.5 text-xs">
              <div className="flex items-start gap-2 text-[#BFE0F5]">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#529CCA]" />
                <div>
                  <span className="font-semibold text-[#E6E6E5]">Demo replay dataset active:</span>{' '}
                  <span className="text-[#B8C4CE]">
                    Preloaded fixture data is shown here. Saving live credentials, scanning remote repos, and sending test SIEM traffic stay paused until you switch to Live mode.
                  </span>
                </div>
              </div>
              <button
                type="button"
                disabled={switchingLive}
                onClick={handleSwitchToLive}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-[#E6E6E5] px-3 py-1.5 text-[11px] font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
              >
                {switchingLive && <Loader2 className="h-3 w-3 animate-spin" />}
                <span>{switchingLive ? 'Switching...' : 'Switch to Live'}</span>
              </button>
            </div>
          )}

          {authLocked && (
            <form
              onSubmit={handleUnlockSubmit}
              className="space-y-2 rounded-xl border border-[#9A6DD7]/35 bg-[#261E31] px-3.5 py-3 text-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-[#C8A8F8]">
                  <Lock className="h-3.5 w-3.5" />
                  <span>Unlock Admin Token (X-AISPM-Token)</span>
                </div>
                <span className="font-mono text-[10px] text-[#9B9A97]">Stored in sessionStorage only</span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="password"
                  value={tokenInput}
                  onChange={(e) => {
                    setTokenInput(e.target.value)
                    if (unlockError) setUnlockError('')
                  }}
                  placeholder="Enter AISPM_INTEGRATION_TOKEN"
                  className="min-w-[220px] flex-1 rounded-lg border border-white/[0.12] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#9A6DD7]/60 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={unlocking}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#E6E6E5] px-3 py-1.5 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
                >
                  {unlocking && <Loader2 className="h-3 w-3 animate-spin" />}
                  <span>{unlocking ? 'Verifying…' : 'Verify'}</span>
                </button>
              </div>
              {unlockError && <p className="text-[11px] text-[#FF7369]">{unlockError}</p>}
            </form>
          )}

          {loadError && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[#FF7369]/30 bg-[#3D2222] px-3 py-2 text-xs text-[#FF7369]">
              <span>{loadError}</span>
              <button
                type="button"
                onClick={() => fetchOverview(storedToken)}
                className="font-semibold underline"
              >
                Retry
              </button>
            </div>
          )}

          {/* 3-Tab Switcher */}
          <div className="studio-well inline-flex flex-wrap items-center gap-1 rounded-xl p-1">
            <button
              type="button"
              onClick={() => setActiveTab('scm')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                activeTab === 'scm'
                  ? 'bg-[#343433] text-[#F0F0EF]'
                  : 'text-[#9B9A97] hover:text-[#E6E6E5]'
              }`}
            >
              <Code2 className="h-3.5 w-3.5 text-[#529CCA]" />
              <span>Code &amp; Terraform</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('alerts')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                activeTab === 'alerts'
                  ? 'bg-[#343433] text-[#F0F0EF]'
                  : 'text-[#9B9A97] hover:text-[#E6E6E5]'
              }`}
            >
              <Bell className="h-3.5 w-3.5 text-[#FFA344]" />
              <span>AI Alert Pull</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('siem')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                activeTab === 'siem'
                  ? 'bg-[#343433] text-[#F0F0EF]'
                  : 'text-[#9B9A97] hover:text-[#E6E6E5]'
              }`}
            >
              <Webhook className="h-3.5 w-3.5 text-[#4DAB9A]" />
              <span>SIEM Push (OCSF 1.3)</span>
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
          {loading && !overview ? (
            <div className="flex items-center justify-center gap-2 py-12 text-xs text-[#9B9A97]">
              <Loader2 className="h-4 w-4 animate-spin text-[#529CCA]" />
              <span>Loading setup state…</span>
            </div>
          ) : activeTab === 'scm' ? (
            <>
              {/* Provider Cards */}
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                {SCM_PROVIDERS.map((prov) => {
                  const selected = activeProvider === prov.id
                  const count =
                    prov.id === 'github'
                      ? githubOrgs.length
                      : prov.id === 'gitlab'
                        ? gitlabGroups.length
                        : bitbucketWorkspaces.length
                  const hasSavedToken =
                    prov.id === 'github'
                      ? overview?.scm?.github?.hasToken
                      : prov.id === 'gitlab'
                        ? overview?.scm?.gitlab?.hasToken
                        : overview?.scm?.bitbucket?.hasToken ||
                          overview?.scm?.bitbucket?.hasAppPassword
                  const configured = count > 0

                  return (
                    <button
                      key={prov.id}
                      type="button"
                      onClick={() => setActiveProvider(prov.id)}
                      className={`rounded-xl border p-3 text-left transition ${
                        selected
                          ? 'border-[#529CCA]/50 bg-[#232930]'
                          : 'border-white/[0.08] bg-[#202020] hover:border-white/[0.16]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#F0F0EF]">
                          <GitBranch className="h-3.5 w-3.5 text-[#529CCA]" />
                          {prov.label}
                        </span>
                        <StatusPill
                          state={configured ? 'on' : 'pending'}
                          label={configured ? 'Configured' : 'Not configured'}
                        />
                      </div>
                      <div className="mt-2 flex items-center justify-between text-[11px] text-[#9B9A97]">
                        <span>
                          {count} {prov.scopeLabel.toLowerCase()}
                        </span>
                        {hasSavedToken && (
                          <span className="font-mono text-[10px] text-[#4DAB9A]">Saved ••••</span>
                        )}
                      </div>
                    </button>
                  )
                })}
              </div>

              {/* Active Provider Editor */}
              <div className="rounded-xl border border-white/[0.08] bg-[#202020] p-4 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.06] pb-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold text-[#F0F0EF]">
                        {activeProviderMeta.label} Read-Only Scanner
                      </h3>
                      {activeProviderMeta.permissions.map((perm) => (
                        <span
                          key={perm}
                          className="rounded border border-white/[0.10] bg-[#161616] px-1.5 py-0.5 font-mono text-[10px] text-[#9B9A97]"
                        >
                          {perm}
                        </span>
                      ))}
                    </div>
                    <p className="mt-1 text-[11px] text-[#9B9A97]">
                      Scans Terraform, CloudFormation, Bicep, AI SDK manifests, and CI/CD pipelines (CICD1 to CICD7) in memory without cloning secrets.
                    </p>
                  </div>
                  <a
                    href={
                      activeProviderMeta.tokenUrlForBase
                        ? activeProviderMeta.tokenUrlForBase(gitlabBaseUrl)
                        : activeProviderMeta.tokenUrl
                    }
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-[#529CCA]/30 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#529CCA] transition hover:bg-[#253D52]"
                  >
                    <span>{activeProviderMeta.tokenLinkLabel}</span>
                    <ExternalLink className="h-3 w-3" />
                  </a>
                </div>

                <div className="space-y-3">
                  <div className="space-y-2">
                    <label className="text-[11px] font-semibold text-[#E6E6E5]">
                      {activeProviderMeta.inputLabel}
                    </label>
                    <ChipTagInput
                      key={activeProvider}
                      values={activeScopeState.values}
                      onChange={activeScopeState.onChange}
                      placeholder={activeProviderMeta.inputPlaceholder}
                      disabled={mutationsBlocked}
                      validate={(v) => validateSlug(v, { allowSlash: activeProviderMeta.allowSlash })}
                      ariaLabel={activeProviderMeta.inputAriaLabel}
                    />
                    <ScmDiscoverPanel
                      buttonLabel={activeProviderMeta.discoverLabel}
                      values={activeScopeState.values}
                      onChange={activeScopeState.onChange}
                      discovering={Boolean(scmDiscovering[activeProvider])}
                      result={scmDiscoverResults[activeProvider]}
                      onDiscover={() => handleDiscoverScmProvider(activeProvider)}
                      disabled={mutationsBlocked}
                    />
                  </div>

                  {activeProvider === 'github' && (
                    <SecretField
                      label="GitHub Read-Only Token"
                      value={githubToken}
                      onChange={setGithubToken}
                      hasSaved={Boolean(overview?.scm?.github?.hasToken)}
                      markedClear={clearTokens.includes('github_token')}
                      onToggleClear={() => toggleClearToken('github_token')}
                      disabled={mutationsBlocked}
                      placeholder="github_pat_... or ghp_..."
                    />
                  )}

                  {activeProvider === 'gitlab' && (
                    <>
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">
                          GitLab Base URL (optional self-hosted HTTPS)
                        </label>
                        <input
                          type="url"
                          value={gitlabBaseUrl}
                          disabled={mutationsBlocked}
                          onChange={(e) => setGitlabBaseUrl(e.target.value)}
                          placeholder="https://gitlab.com"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                        />
                      </div>
                      <SecretField
                        label="GitLab Access Token"
                        value={gitlabToken}
                        onChange={setGitlabToken}
                        hasSaved={Boolean(overview?.scm?.gitlab?.hasToken)}
                        markedClear={clearTokens.includes('gitlab_token')}
                        onToggleClear={() => toggleClearToken('gitlab_token')}
                        disabled={mutationsBlocked}
                        placeholder="glpat-..."
                      />
                    </>
                  )}

                  {activeProvider === 'bitbucket' && (
                    <>
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">
                          Bitbucket Base URL (optional HTTPS override)
                        </label>
                        <input
                          type="url"
                          value={bitbucketBaseUrl}
                          disabled={mutationsBlocked}
                          onChange={(e) => setBitbucketBaseUrl(e.target.value)}
                          placeholder="https://api.bitbucket.org/2.0"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                        />
                      </div>

                      {/* Bitbucket Auth Mode Toggle */}
                      <div className="space-y-1.5">
                        <span className="text-[11px] font-semibold text-[#E6E6E5]">Auth Mode</span>
                        <div className="studio-well inline-flex items-center gap-1 rounded-lg p-1">
                          <button
                            type="button"
                            onClick={() => setBitbucketAuthMode('token')}
                            className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                              bitbucketAuthMode === 'token'
                                ? 'bg-[#343433] text-[#F0F0EF]'
                                : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                            }`}
                          >
                            Access Token
                          </button>
                          <button
                            type="button"
                            onClick={() => setBitbucketAuthMode('app_password')}
                            className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                              bitbucketAuthMode === 'app_password'
                                ? 'bg-[#343433] text-[#F0F0EF]'
                                : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                            }`}
                          >
                            Username + App Password
                          </button>
                        </div>
                      </div>

                      {bitbucketAuthMode === 'token' ? (
                        <SecretField
                          label="Bitbucket Access Token"
                          value={bitbucketToken}
                          onChange={setBitbucketToken}
                          hasSaved={Boolean(overview?.scm?.bitbucket?.hasToken)}
                          markedClear={clearTokens.includes('bitbucket_token')}
                          onToggleClear={() => toggleClearToken('bitbucket_token')}
                          disabled={mutationsBlocked}
                          placeholder="Workspace / repo access token"
                        />
                      ) : (
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <div className="space-y-1.5">
                            <label className="text-[11px] font-semibold text-[#E6E6E5]">
                              Bitbucket Username
                            </label>
                            <input
                              type="text"
                              value={bitbucketUsername}
                              disabled={mutationsBlocked}
                              onChange={(e) => setBitbucketUsername(e.target.value)}
                              placeholder="atlassian-username"
                              className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                            />
                          </div>
                          <SecretField
                            label="Bitbucket App Password"
                            value={bitbucketAppPassword}
                            onChange={setBitbucketAppPassword}
                            hasSaved={Boolean(overview?.scm?.bitbucket?.hasAppPassword)}
                            markedClear={clearTokens.includes('bitbucket_app_password')}
                            onToggleClear={() => toggleClearToken('bitbucket_app_password')}
                            disabled={mutationsBlocked}
                            placeholder="ATBB..."
                          />
                        </div>
                      )}
                    </>
                  )}
                </div>

                {/* Per-Provider Test Connection Action + Results */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.06] pt-3">
                  <button
                    type="button"
                    disabled={mutationsBlocked || Boolean(scmTesting[activeProvider])}
                    onClick={() => handleTestScmProvider(activeProvider)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.14] bg-[#252525] px-3 py-1.5 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-45"
                  >
                    {scmTesting[activeProvider] ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin text-[#529CCA]" />
                    ) : (
                      <Play className="h-3.5 w-3.5 text-[#529CCA]" />
                    )}
                    <span>
                      {scmTesting[activeProvider]
                        ? `Testing ${activeProviderMeta.label}…`
                        : `Test ${activeProviderMeta.label} Connection`}
                    </span>
                  </button>
                  <span className="text-[11px] text-[#6E6D6A]">
                    Tests current draft values (or saved token if left blank)
                  </span>
                </div>

                {scmTestResults[activeProvider] && (
                  <div
                    className={`rounded-lg border p-3 text-xs space-y-2 ${
                      scmTestResults[activeProvider].ok
                        ? 'border-[#4DAB9A]/30 bg-[#1B2825]'
                        : 'border-[#FF7369]/30 bg-[#2A1D1E]'
                    }`}
                  >
                    <div className="flex items-center gap-2 font-semibold">
                      {scmTestResults[activeProvider].ok ? (
                        <CheckCircle2 className="h-4 w-4 text-[#4DAB9A]" />
                      ) : (
                        <XCircle className="h-4 w-4 text-[#FF7369]" />
                      )}
                      <span>
                        {scmTestResults[activeProvider].message ||
                          (scmTestResults[activeProvider].ok
                            ? 'Connection verified'
                            : 'Connection check failed')}
                      </span>
                    </div>
                    {Array.isArray(scmTestResults[activeProvider].results) &&
                      scmTestResults[activeProvider].results.length > 0 && (
                        <div className="space-y-1">
                          {scmTestResults[activeProvider].results.map((r, idx) => (
                            <div
                              key={`${r.org || idx}-${idx}`}
                              className="flex flex-wrap items-center justify-between gap-2 rounded border border-white/[0.06] bg-[#161616] px-2.5 py-1.5 font-mono text-[11px]"
                            >
                              <span className="text-[#F0F0EF]">{r.org || 'default'}</span>
                              <div className="flex items-center gap-2">
                                {typeof r.repo_count === 'number' && (
                                  <span className="text-[#9B9A97]">{r.repo_count} repos</span>
                                )}
                                <StatusPill
                                  state={r.ok ? 'ok' : 'fail'}
                                  label={r.ok ? 'pass' : `fail${r.status ? ` (${r.status})` : ''}`}
                                />
                              </div>
                              {r.message && (
                                <span className="w-full text-[10.5px] text-[#9B9A97]">
                                  {r.message}
                                </span>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                  </div>
                )}
              </div>

              {/* Collapsible Optional Azure DevOps & Local Path */}
              <div className="rounded-xl border border-white/[0.08] bg-[#202020]">
                <button
                  type="button"
                  onClick={() => setAdoExpanded((v) => !v)}
                  className="flex w-full items-center justify-between px-4 py-3 text-left text-xs font-semibold text-[#E6E6E5] transition hover:bg-white/[0.02]"
                >
                  <span className="inline-flex items-center gap-2">
                    <FolderGit2 className="h-3.5 w-3.5 text-[#9B9A97]" />
                    <span>Optional: Azure DevOps &amp; Local Repository Path</span>
                  </span>
                  <span className="inline-flex items-center gap-2 text-[11px] text-[#9B9A97]">
                    {(adoOrgs.length > 0 || localRepoPath) && (
                      <StatusPill state="on" label="Configured" />
                    )}
                    {adoExpanded ? (
                      <ChevronDown className="h-4 w-4" />
                    ) : (
                      <ChevronRight className="h-4 w-4" />
                    )}
                  </span>
                </button>
                {adoExpanded && (
                  <div className="space-y-3 border-t border-white/[0.06] p-4">
                    <div className="space-y-1.5">
                      <label className="text-[11px] font-semibold text-[#E6E6E5]">
                        Azure DevOps Organizations (`org` or `org/project`)
                      </label>
                      <ChipTagInput
                        values={adoOrgs}
                        onChange={setAdoOrgs}
                        placeholder="e.g. contoso-ai or contoso-ai/llm-platform"
                        disabled={mutationsBlocked}
                        validate={(v) => validateSlug(v, { allowSlash: true })}
                        ariaLabel="Azure DevOps organizations"
                      />
                    </div>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <SecretField
                        label="Azure DevOps PAT"
                        value={adoPat}
                        onChange={setAdoPat}
                        hasSaved={Boolean(overview?.scm?.ado?.hasPat)}
                        markedClear={clearTokens.includes('ado_pat')}
                        onToggleClear={() => toggleClearToken('ado_pat')}
                        disabled={mutationsBlocked}
                        placeholder="ADO Personal Access Token"
                      />
                      <SecretField
                        label="ADO Entra Bearer Token (optional)"
                        value={adoBearerToken}
                        onChange={setAdoBearerToken}
                        hasSaved={Boolean(overview?.scm?.ado?.hasBearerToken)}
                        markedClear={clearTokens.includes('ado_bearer_token')}
                        onToggleClear={() => toggleClearToken('ado_bearer_token')}
                        disabled={mutationsBlocked}
                        placeholder="Bearer token"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <label className="text-[11px] font-semibold text-[#E6E6E5]">
                        Local Repository Path (optional)
                      </label>
                      <input
                        type="text"
                        value={localRepoPath}
                        disabled={mutationsBlocked}
                        onChange={(e) => setLocalRepoPath(e.target.value)}
                        placeholder="/path/to/local/repo"
                        className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                      />
                    </div>
                  </div>
                )}
              </div>

              {scmFeedback && (
                <div
                  className={`rounded-xl border px-3.5 py-2.5 text-xs ${
                    scmFeedback.ok
                      ? 'border-[#4DAB9A]/30 bg-[#1B2825] text-[#4DAB9A]'
                      : 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
                  }`}
                >
                  {scmFeedback.text}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  disabled={mutationsBlocked || scmSaving || scmScanning}
                  onClick={handleSaveScm}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.14] bg-[#252525] px-4 py-2 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-45"
                >
                  {scmSaving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  <span>Save Config</span>
                </button>
                <button
                  type="button"
                  disabled={mutationsBlocked || scmSaving || scmScanning}
                  onClick={handleSaveAndScanScm}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-4 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-45"
                >
                  {scmScanning ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3.5 w-3.5" />
                  )}
                  <span>{scmScanning ? 'Saving & Starting Scan…' : 'Save & Scan Now'}</span>
                </button>
              </div>
            </>
          ) : activeTab === 'alerts' ? (
            <>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {ALERT_PULL_CARDS.map((card) => {
                  const enabled = Boolean(alertToggles[card.key])
                  return (
                    <button
                      key={card.key}
                      type="button"
                      disabled={mutationsBlocked}
                      onClick={() =>
                        setAlertToggles((prev) => ({ ...prev, [card.key]: !prev[card.key] }))
                      }
                      className={`flex flex-col justify-between rounded-xl border p-3.5 text-left transition disabled:opacity-60 ${
                        enabled
                          ? 'border-[#4DAB9A]/40 bg-[#1B2825]'
                          : 'border-white/[0.08] bg-[#202020] hover:border-white/[0.16]'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-xs font-semibold text-[#F0F0EF]">{card.title}</span>
                        <StatusPill
                          state={enabled ? 'on' : 'disabled'}
                          label={enabled ? 'ON' : 'OFF'}
                        />
                      </div>
                      <p className="mt-1.5 text-[11px] leading-snug text-[#9B9A97]">
                        {card.subtitle}
                      </p>
                      <span className="mt-2 font-mono text-[10px] text-[#6E6D6A]">{card.scope}</span>
                    </button>
                  )
                })}
              </div>

              <div className="rounded-xl border border-white/[0.08] bg-[#202020] p-4 space-y-4">
                <div className="space-y-2">
                  <label className="text-xs font-semibold text-[#F0F0EF]">
                    Alert Lookback Window
                  </label>
                  <div className="flex flex-wrap gap-2">
                    {LOOKBACK_OPTIONS.map((opt) => (
                      <button
                        key={opt.value}
                        type="button"
                        disabled={mutationsBlocked}
                        onClick={() => setLookbackHours(opt.value)}
                        className={`rounded-lg border px-3 py-1.5 font-mono text-xs font-semibold transition disabled:opacity-50 ${
                          lookbackHours === opt.value
                            ? 'border-[#FFA344]/45 bg-[#3F2A1D] text-[#FFA344]'
                            : 'border-white/[0.08] bg-[#161616] text-[#9B9A97] hover:text-[#E6E6E5]'
                        }`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-semibold text-[#F0F0EF]">
                    Microsoft Sentinel Workspace IDs
                  </label>
                  <ChipTagInput
                    values={sentinelWorkspaceIds}
                    onChange={setSentinelWorkspaceIds}
                    placeholder="Add Log Analytics / Sentinel workspace GUID or resource ID"
                    disabled={mutationsBlocked}
                    validate={(v) => validateSlug(v, { allowSlash: true })}
                    ariaLabel="Sentinel workspace IDs"
                  />
                </div>
              </div>

              {/* Live Filtered / Suppressed Alert Preview */}
              <div className="rounded-xl border border-white/[0.08] bg-[#202020] p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <h3 className="text-xs font-semibold text-[#F0F0EF]">
                      Live AI-Filtered Alert Preview
                    </h3>
                    <p className="text-[11px] text-[#9B9A97]">
                      From <code className="text-[#E6E6E5]">GET /api/security-alerts</code>: non-AI noise is filtered out and deduplicated.
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={alertsPreviewLoading}
                    onClick={fetchAlertsPreview}
                    className="inline-flex items-center gap-1 rounded-lg border border-white/[0.10] bg-[#252525] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                  >
                    <RefreshCw
                      className={`h-3 w-3 ${alertsPreviewLoading ? 'animate-spin' : ''}`}
                    />
                    <span>Refresh</span>
                  </button>
                </div>

                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  {[
                    {
                      label: 'Active AI Alerts',
                      val: alertsPreview?.stats?.active_alerts ?? alertsPreview?.alerts?.length ?? 0,
                      tone: 'text-[#FFA344]',
                    },
                    {
                      label: 'Suppressed',
                      val:
                        alertsPreview?.stats?.suppressed_alerts ??
                        alertsPreview?.suppressed_alerts?.length ??
                        0,
                      tone: 'text-[#9B9A97]',
                    },
                    {
                      label: 'Non-AI Filtered Out',
                      val: alertsPreview?.filtered_out_count ?? 0,
                      tone: 'text-[#4DAB9A]',
                    },
                    {
                      label: 'Sentinel Incidents',
                      val:
                        alertsPreview?.stats?.incidents ?? alertsPreview?.incidents?.length ?? 0,
                      tone: 'text-[#529CCA]',
                    },
                  ].map((item) => (
                    <div
                      key={item.label}
                      className="rounded-lg border border-white/[0.06] bg-[#161616] px-3 py-2"
                    >
                      <div className="text-[10px] text-[#9B9A97]">{item.label}</div>
                      <div className={`mt-0.5 font-mono text-base font-semibold tabular-nums ${item.tone}`}>
                        {item.val}
                      </div>
                    </div>
                  ))}
                </div>
                {alertsPreview?.note && (
                  <p className="text-[11px] text-[#9B9A97]">{alertsPreview.note}</p>
                )}
              </div>

              {alertsFeedback && (
                <div
                  className={`rounded-xl border px-3.5 py-2.5 text-xs ${
                    alertsFeedback.ok
                      ? 'border-[#4DAB9A]/30 bg-[#1B2825] text-[#4DAB9A]'
                      : 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
                  }`}
                >
                  {alertsFeedback.text}
                </div>
              )}

              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={mutationsBlocked || alertsSaving}
                  onClick={handleSaveAlerts}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-4 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-45"
                >
                  {alertsSaving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  <span>Save Alert Settings</span>
                </button>
              </div>
            </>
          ) : (
            <>
              {/* Master Auto-Push Toggle */}
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#202020] p-4">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-[#F0F0EF]">
                      Master OCSF 1.3 Auto-Push
                    </span>
                    <StatusPill
                      state={siemPushEnabled ? 'on' : 'disabled'}
                      label={siemPushEnabled ? 'Auto-push ON' : 'Manual / Off'}
                    />
                  </div>
                  <p className="mt-1 text-[11px] text-[#9B9A97]">
                    Automatically push new failing AI posture findings after each scan using watermark deduplication.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={mutationsBlocked}
                  onClick={() => setSiemPushEnabled((v) => !v)}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition disabled:opacity-50 ${
                    siemPushEnabled
                      ? 'border-[#4DAB9A]/40 bg-[#1F352E] text-[#4DAB9A]'
                      : 'border-white/[0.12] bg-[#252525] text-[#E6E6E5] hover:bg-[#2F2F2F]'
                  }`}
                >
                  {siemPushEnabled ? 'Enabled (Click to disable)' : 'Disabled (Click to enable)'}
                </button>
              </div>

              {/* 3 Sink Cards */}
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                {SIEM_SINKS.map((sink) => {
                  const selected = activeSink === sink.id
                  const enabled = Boolean(siemSinkToggles[sink.toggleKey])
                  const configured = Boolean(overview?.siem?.[sink.id]?.configured)
                  return (
                    <div
                      key={sink.id}
                      onClick={() => setActiveSink(sink.id)}
                      className={`cursor-pointer rounded-xl border p-3 transition ${
                        selected
                          ? 'border-[#4DAB9A]/45 bg-[#1D2724]'
                          : 'border-white/[0.08] bg-[#202020] hover:border-white/[0.16]'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-1.5">
                        <span className="text-xs font-semibold text-[#F0F0EF]">{sink.title}</span>
                        <StatusPill
                          state={enabled && configured ? 'on' : configured ? 'built' : 'pending'}
                          label={enabled ? 'Enabled' : configured ? 'Ready' : 'Not set'}
                        />
                      </div>
                      <p className="mt-1.5 text-[10.5px] leading-snug text-[#9B9A97]">
                        {sink.subtitle}
                      </p>
                      <div className="mt-2.5 flex items-center justify-between">
                        <button
                          type="button"
                          disabled={mutationsBlocked}
                          onClick={(e) => {
                            e.stopPropagation()
                            setActiveSink(sink.id)
                            setSiemSinkToggles((prev) => ({
                              ...prev,
                              [sink.toggleKey]: !prev[sink.toggleKey],
                            }))
                          }}
                          className={`rounded border px-2 py-0.5 text-[10px] font-semibold transition ${
                            enabled
                              ? 'border-[#4DAB9A]/35 bg-[#1F352E] text-[#4DAB9A]'
                              : 'border-white/[0.10] bg-[#161616] text-[#9B9A97]'
                          }`}
                        >
                          {enabled ? 'Sink ON' : 'Sink OFF'}
                        </button>
                      </div>
                    </div>
                  )
                })}
              </div>

              {/* Active Sink Editor */}
              <div className="rounded-xl border border-white/[0.08] bg-[#202020] p-4 space-y-3">
                {activeSink === 'webhook' && (
                  <>
                    <h3 className="text-xs font-semibold text-[#F0F0EF]">
                      Generic HMAC Webhook Configuration
                    </h3>
                    <div className="space-y-1.5">
                      <label className="text-[11px] font-semibold text-[#E6E6E5]">
                        Webhook HTTPS Endpoint URL
                      </label>
                      <input
                        type="url"
                        value={webhookUrl}
                        disabled={mutationsBlocked}
                        onChange={(e) => setWebhookUrl(e.target.value)}
                        placeholder="https://siem.example.com/ingest/ocsf"
                        className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                      />
                    </div>
                    <SecretField
                      label="HMAC Signing Secret"
                      value={webhookSecret}
                      onChange={setWebhookSecret}
                      hasSaved={Boolean(overview?.siem?.webhook?.hasSecret)}
                      markedClear={clearTokens.includes('webhook_secret')}
                      onToggleClear={() => toggleClearToken('webhook_secret')}
                      disabled={mutationsBlocked}
                      placeholder="Shared HMAC-SHA256 signing secret"
                    />
                  </>
                )}

                {activeSink === 'sentinel_dcr' && (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-xs font-semibold text-[#F0F0EF]">
                        Microsoft Sentinel Data Collection Rule (DCR)
                      </h3>
                      <span className="inline-flex items-center gap-1 font-mono text-[10px] text-[#4DAB9A]">
                        <ShieldCheck className="h-3 w-3" /> Isolated write SP required
                      </span>
                    </div>

                    {sentinelClientIdConflict && (
                      <div className="flex items-start gap-2 rounded-lg border border-[#FF7369]/35 bg-[#3D2222] px-3 py-2.5 text-xs text-[#FF7369]">
                        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                        <div>
                          <span className="font-semibold">Identity isolation violation:</span>{' '}
                          <span className="text-[#E6E6E5]">
                            Sentinel push Client ID matches the read-only Azure connector Service Principal (<code className="font-mono">{overview?.azureConnectorClientId}</code>). Use a dedicated write-only DCR Service Principal.
                          </span>
                        </div>
                      </div>
                    )}

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">
                          Data Collection Endpoint (DCE) URL
                        </label>
                        <input
                          type="url"
                          value={sentinelDceUrl}
                          disabled={mutationsBlocked}
                          onChange={(e) => setSentinelDceUrl(e.target.value)}
                          placeholder="https://dce-aispm.eastus-1.ingest.monitor.azure.com"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">
                          DCR Immutable ID
                        </label>
                        <input
                          type="text"
                          value={sentinelDcrId}
                          disabled={mutationsBlocked}
                          onChange={(e) => setSentinelDcrId(e.target.value)}
                          placeholder="dcr-00000000000000000000000000000000"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">
                          Stream Name
                        </label>
                        <input
                          type="text"
                          value={sentinelStreamName}
                          disabled={mutationsBlocked}
                          onChange={(e) => setSentinelStreamName(e.target.value)}
                          placeholder="Custom-AISPM_OCSF_CL"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">
                          Push Tenant ID
                        </label>
                        <input
                          type="text"
                          value={sentinelTenantId}
                          disabled={mutationsBlocked}
                          onChange={(e) => setSentinelTenantId(e.target.value)}
                          placeholder="Entra Tenant GUID"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">
                          Dedicated Push Client ID
                        </label>
                        <input
                          type="text"
                          value={sentinelClientId}
                          disabled={mutationsBlocked}
                          onChange={(e) => setSentinelClientId(e.target.value)}
                          placeholder="Separate SP App ID (not CONNECTOR_CLIENT_ID)"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                        />
                      </div>
                      <SecretField
                        label="Push SP Client Secret"
                        value={sentinelClientSecret}
                        onChange={setSentinelClientSecret}
                        hasSaved={Boolean(overview?.siem?.sentinel_dcr?.hasClientSecret)}
                        markedClear={clearTokens.includes('sentinel_push_client_secret')}
                        onToggleClear={() => toggleClearToken('sentinel_push_client_secret')}
                        disabled={mutationsBlocked}
                        placeholder="Client secret for Sentinel push SP"
                      />
                    </div>
                  </>
                )}

                {activeSink === 'splunk_hec' && (
                  <>
                    <h3 className="text-xs font-semibold text-[#F0F0EF]">
                      Splunk HTTP Event Collector (HEC)
                    </h3>
                    <div className="space-y-1.5">
                      <label className="text-[11px] font-semibold text-[#E6E6E5]">
                        Splunk HEC URL
                      </label>
                      <input
                        type="url"
                        value={splunkUrl}
                        disabled={mutationsBlocked}
                        onChange={(e) => setSplunkUrl(e.target.value)}
                        placeholder="https://splunk.example.com:8088/services/collector/event"
                        className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/50 focus:outline-none disabled:opacity-50"
                      />
                    </div>
                    <SecretField
                      label="Splunk HEC Token"
                      value={splunkToken}
                      onChange={setSplunkToken}
                      hasSaved={Boolean(overview?.siem?.splunk_hec?.hasToken)}
                      markedClear={clearTokens.includes('splunk_hec_token')}
                      onToggleClear={() => toggleClearToken('splunk_hec_token')}
                      disabled={mutationsBlocked}
                      placeholder="Splunk HEC token"
                    />
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">Index</label>
                        <input
                          type="text"
                          value={splunkIndex}
                          disabled={mutationsBlocked}
                          onChange={(e) => setSplunkIndex(e.target.value)}
                          placeholder="security_ai"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:outline-none"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">Source</label>
                        <input
                          type="text"
                          value={splunkSource}
                          disabled={mutationsBlocked}
                          onChange={(e) => setSplunkSource(e.target.value)}
                          placeholder="azure-aispm"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:outline-none"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <label className="text-[11px] font-semibold text-[#E6E6E5]">Sourcetype</label>
                        <input
                          type="text"
                          value={splunkSourcetype}
                          disabled={mutationsBlocked}
                          onChange={(e) => setSplunkSourcetype(e.target.value)}
                          placeholder="ocsf:security_finding"
                          className="w-full rounded-lg border border-white/[0.10] bg-[#161616] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:outline-none"
                        />
                      </div>
                    </div>
                  </>
                )}
              </div>

              {siemWatermarks && (
                <div className="rounded-xl border border-white/[0.08] bg-[#1B1B1B] px-3.5 py-2.5 text-[11px] text-[#9B9A97]">
                  <span className="font-semibold text-[#E6E6E5]">Watermark Dedupe State:</span>{' '}
                  <span className="font-mono">
                    {Object.entries(siemWatermarks)
                      .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`)
                      .join(' · ') || 'No deliveries recorded yet'}
                  </span>
                </div>
              )}

              {siemFeedback && (
                <div
                  className={`rounded-xl border px-3.5 py-2.5 text-xs ${
                    siemFeedback.ok
                      ? 'border-[#4DAB9A]/30 bg-[#1B2825] text-[#4DAB9A]'
                      : 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]'
                  }`}
                >
                  {siemFeedback.text}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  disabled={mutationsBlocked || siemSaving || siemTesting || siemPushing}
                  onClick={handleSaveSiem}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.14] bg-[#252525] px-3.5 py-2 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-45"
                >
                  {siemSaving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  <span>Save SIEM Config</span>
                </button>
                <button
                  type="button"
                  disabled={mutationsBlocked || siemSaving || siemTesting || siemPushing}
                  onClick={handleTestSiem}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[#529CCA]/35 bg-[#1E3244] px-3.5 py-2 text-xs font-semibold text-[#529CCA] transition hover:bg-[#253D52] disabled:opacity-45"
                >
                  {siemTesting ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Send className="h-3.5 w-3.5" />
                  )}
                  <span>Send Test OCSF Event</span>
                </button>
                <button
                  type="button"
                  disabled={mutationsBlocked || siemSaving || siemTesting || siemPushing}
                  onClick={handlePushSiemNow}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-3.5 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-45"
                >
                  {siemPushing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  <span>Push Current Findings Now</span>
                </button>
              </div>
            </>
          )}
        </div>

        {/* Bottom CLI Bootstrap Helper Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.08] bg-[#202020] px-5 py-2.5 text-[11px]">
          <span className="text-[#9B9A97]">
            Prefer auto-login via <code className="font-mono text-[#E6E6E5]">gh</code> /{' '}
            <code className="font-mono text-[#E6E6E5]">az</code> CLI?
          </span>
          <div className="flex min-w-0 items-center gap-1.5 rounded-lg border border-white/[0.10] bg-[#161616] px-2.5 py-1">
            <code className="truncate font-mono text-[11px] text-[#E6E6E5]">
              {BOOTSTRAP_CLI_COMMAND}
            </code>
            <button
              type="button"
              onClick={handleCopyBootstrapCmd}
              className="inline-flex shrink-0 items-center gap-1 rounded border border-white/[0.10] bg-[#252525] px-1.5 py-0.5 text-[10px] font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
              aria-label="Copy bootstrap command"
            >
              {bootstrapCopied ? (
                <>
                  <Check className="h-2.5 w-2.5 text-[#4DAB9A]" />
                  <span className="text-[#4DAB9A]">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-2.5 w-2.5 text-[#9B9A97]" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
