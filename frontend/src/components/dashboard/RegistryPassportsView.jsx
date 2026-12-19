import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CloudBadge, ConfidenceBar, CoverageMeter, StatusPill } from '../shared/ui'
import RegistryImportDrawer from './RegistryImportDrawer'
import NotificationsDrawer from './NotificationsDrawer'
import RegistryReconcilePanel from './RegistryReconcilePanel'
import UnifiedRegistryStudio from './UnifiedRegistryStudio'
import {
  formatAssetType,
  formatEnumLabel,
  formatGovernanceReason,
  formatGovernanceState,
  formatGraceReason,
  formatGraceTimeRemaining,
  formatMethodLabel,
  formatMethodTone,
  formatRiskTier,
  formatShadowReason,
  formatValidationStatus,
  getGovernanceBadgeStyle,
  normalizeGovernanceState,
  resolveRawGovernanceStatus,
  resolveSlaHours,
} from '../../utils/postureAdapter'
import {
  Activity,
  AlertTriangle,
  Archive,
  ArrowUpRight,
  Ban,
  Bell,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Code2,
  Copy,
  Cpu,
  Database,
  Download,
  FileCode2,
  FileJson,
  Fingerprint,
  KeyRound,
  Layers,
  Loader2,
  Lock,
  Network,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Upload,
  UserCheck,
  Wrench,
  X,
} from 'lucide-react'

function formatAssetTypeLabel(assetType, isAgent) {
  if (assetType) return formatAssetType(assetType)
  return isAgent ? 'AI Agent' : 'Non-Agent AI'
}

const RISK_BADGE = {
  CRITICAL: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  TIER_1_CRITICAL: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  HIGH: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
  TIER_2_HIGH: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
  GUARDED: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  TIER_3_GUARDED: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  MEDIUM: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  SAFE: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  TIER_4_LOW: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  LOW: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
}

const CONFIDENCE_BADGE = {
  HIGH: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  MEDIUM: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]',
  LOW: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
}

const AZURE_ONLY_EMPTY_KEYS = new Set([
  'nsg_allows_internet_outbound_443',
  'nsg_open_inbound_any_ports',
  'nsg_custom_outbound_deny_rules',
  'easy_auth_enabled',
  'easy_auth_unauthenticated_action',
])

const ENUM_VALUE_KEYS = new Set([
  'exposure',
  'autonomy_level',
  'mode',
  'iac_status',
  'telemetry_mode',
  'pricing_source',
  'cost_source',
  'policy_compliance_state',
  'risk_level',
  'status',
  'change_event',
  'triage_action',
  'platform',
  'service_kind',
  'confidence',
])

function isEmptyOrNull(val) {
  return val === null || val === undefined || val === '' || (Array.isArray(val) && val.length === 0)
}

function shouldHideCloudKey(key, val, cloud) {
  if (!cloud || cloud === 'azure') return false
  if (AZURE_ONLY_EMPTY_KEYS.has(key) && isEmptyOrNull(val)) return true
  if (key.startsWith('nsg_') && isEmptyOrNull(val)) return true
  return false
}

const RAIL_FILTERS = [
  { key: 'ALL', label: 'All' },
  { key: 'REGISTERED', label: 'Registered' },
  { key: 'GRACE', label: 'Unregistered (<72h)' },
  { key: 'SHADOW', label: 'Shadow AI' },
  { key: 'REJECTED', label: 'Rejected' },
  { key: 'RETIRED', label: 'Retired' },
  { key: 'OVERDUE', label: 'SLA Overdue' },
  { key: 'IAC_DRIFT', label: 'IaC Drift' },
  { key: 'AGENTS', label: 'Agents' },
]

const POLICY_MODES = [
  { key: 'default', label: 'Default OWASP/MITRE' },
  { key: 'client', label: 'Client YAML' },
  { key: 'merged', label: 'Merged' },
]

const RUNTIME_SIGNAL_META = [
  {
    key: 'context_or_loop_drift',
    label: 'Context or Loop Drift',
    description: 'Detects runaway span loops, context window spikes, or agent step divergence.',
  },
  {
    key: 'new_tool_or_mcp',
    label: 'New Tool or MCP',
    description: 'Flags unapproved or newly introduced function tools and MCP server bindings.',
  },
  {
    key: 'permission_creep',
    label: 'Permission Creep',
    description: 'Monitors privileged RBAC roles, wildcard scopes, or expanded identity grants.',
  },
  {
    key: 'unusual_data_access',
    label: 'Unusual Data Access',
    description: 'Tracks unexpected RAG stores, external egress hosts, or unvetted data reach.',
  },
  {
    key: 'injection_signs',
    label: 'Injection Signs',
    description: 'Surfaces prompt-injection indicators, guardrail misses, or unsafe tool inputs.',
  },
  {
    key: 'cost_or_latency_spike',
    label: 'Cost or Latency Spike',
    description: 'Detects token cost surges or p95 latency anomalies above learned baselines.',
  },
]

const DEFAULT_CLIENT_YAML = `# Custom runtime governance policy
policy_name: custom-runtime-policy
max_span_depth: 6
max_repeat_cycle: 3
max_tokens_24h: 100000
max_latency_ms: 4000
allow_privileged_roles: false
allow_local_auth: false
block_injection_patterns: true
block_pii_in_telemetry: true
allow_unapproved_shadow_ai: false
allowed_external_ai_domains:
  - openai.azure.com
blocked_tools:
  - exec_shell_diagnostic
  - run_sql_query
`

function getConfidenceStyle(conf) {
  const upper = String(conf || 'MEDIUM').toUpperCase()
  return CONFIDENCE_BADGE[upper] || CONFIDENCE_BADGE.MEDIUM
}

function formatFieldLabel(key) {
  if (key === 'created_by_hint') return 'Created by (hint)'
  return formatEnumLabel(key)
}

function formatScalarValue(value, fieldKey = '') {
  if (value === null || value === undefined || value === '') return '-'
  if (typeof value === 'boolean') return value ? 'Yes' : 'No'
  if (typeof value === 'number') return Number.isFinite(value) ? value.toLocaleString() : String(value)
  const str = String(value)
  if (fieldKey === 'risk_tier') return formatRiskTier(str)
  if (fieldKey === 'governance_state') return formatGovernanceState(str)
  if (fieldKey === 'validation_status') return formatValidationStatus(str)
  if (fieldKey === 'shadow_reason') return formatShadowReason(str) || '-'
  if (fieldKey === 'grace_reason') return formatGraceReason(str) || '-'
  if (fieldKey === 'asset_type' || fieldKey === 'classification' || fieldKey === 'workload_kind') {
    return formatAssetType(str)
  }
  if (
    ENUM_VALUE_KEYS.has(fieldKey) &&
    !str.includes('://') &&
    !str.startsWith('arn:') &&
    !str.startsWith('/')
  ) {
    return formatEnumLabel(str)
  }
  return str
}

async function extractApiErrorMessage(res) {
  let raw = ''
  try {
    raw = await res.text()
  } catch {
    return `HTTP ${res.status}`
  }
  const trimmed = String(raw || '').trim()
  if (trimmed) {
    try {
      const json = JSON.parse(trimmed)
      if (typeof json?.detail === 'string' && json.detail.trim()) return json.detail.trim()
      if (Array.isArray(json?.detail) && json.detail.length > 0) {
        const parts = json.detail
          .map((item) => (typeof item === 'string' ? item : item?.msg || JSON.stringify(item)))
          .filter(Boolean)
        if (parts.length > 0) return parts.join('; ')
      }
      if (typeof json?.error === 'string' && json.error.trim()) return json.error.trim()
      if (typeof json?.message === 'string' && json.message.trim()) return json.message.trim()
    } catch {
      return trimmed
    }
  }
  return `HTTP ${res.status}`
}

function formatObjectChip(item) {
  if (!item || typeof item !== 'object') return String(item ?? '')
  if (item.alert_display_name || item.title) {
    const label = item.alert_display_name || item.title
    return item.severity ? `[${formatEnumLabel(item.severity)}] ${label}` : String(label)
  }
  if (item.from && item.to) {
    return `${item.from} → ${item.to}${item.count ? ` (${item.count}x)` : ''}`
  }
  if (item.handoff_from && item.handoff_to) {
    return `${item.handoff_from} → ${item.handoff_to}`
  }
  if (item.role_name) {
    return `${item.role_name}${item.is_privileged ? ' (privileged)' : ''}`
  }
  if (item.kind || item.auth_type) {
    const head = formatEnumLabel(item.kind || item.auth_type)
    const tail =
      item.name ||
      item.env_name ||
      item.env_var ||
      item.role_arn ||
      item.service_account ||
      item.status ||
      item.detail ||
      item.scope
    return tail ? `${head}: ${tail}` : head
  }
  if (item.role_arn) return `IAM Role: ${item.role_arn}`
  if (item.service_account) return `Service Account: ${item.service_account}`
  if (item.env_name || item.env_var) return `Env Var: ${item.env_name || item.env_var}`
  return (
    item.name ||
    item.id ||
    item.host ||
    item.model ||
    item.type ||
    Object.entries(item)
      .filter(([, v]) => v !== null && v !== undefined && v !== '')
      .map(([k, v]) => `${formatFieldLabel(k)}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
      .join(' · ')
  )
}

function renderValueNode(value, fieldKey = '', cloud = 'azure') {
  if (value === null || value === undefined || value === '') {
    return <span className="text-[#6E6D6A]">-</span>
  }
  if (fieldKey === 'collected_by' && Array.isArray(value)) {
    return <MethodBadges methods={value} />
  }
  if (typeof value === 'boolean') {
    return (
      <span
        className={`inline-flex items-center rounded-md border px-1.5 py-0.5 font-mono text-[10.5px] font-medium ${
          value
            ? 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
            : 'border-white/[0.08] bg-[#252525] text-[#9B9A97]'
        }`}
      >
        {value ? 'Yes' : 'No'}
      </span>
    )
  }
  if (typeof value === 'number') {
    return (
      <span className="font-mono text-xs text-[#E6E6E5] tabular-nums">
        {value.toLocaleString()}
      </span>
    )
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return <span className="text-[#6E6D6A]">None</span>
    return (
      <div className="flex flex-wrap gap-1 sm:justify-end">
        {value.map((item, idx) => {
          const text = formatObjectChip(item)
          return (
            <span
              key={`${text}-${idx}`}
              className="rounded-md border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5]"
            >
              {text}
            </span>
          )
        })}
      </div>
    )
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value).filter(([k, v]) => !shouldHideCloudKey(k, v, cloud))
    if (entries.length === 0) return <span className="text-[#6E6D6A]">-</span>
    return (
      <div className="space-y-1.5">
        {entries.map(([k, v]) => (
          <div key={k} className="flex flex-wrap items-start justify-between gap-2 text-[11px]">
            <span className="text-[#9B9A97]">{formatFieldLabel(k)}</span>
            {k === 'collected_by' && Array.isArray(v) ? (
              <MethodBadges methods={v} />
            ) : Array.isArray(v) ? (
              v.length === 0 ? (
                <span className="font-mono text-[#6E6D6A]">None</span>
              ) : (
                <div className="flex flex-wrap justify-end gap-1">
                  {v.map((x, i) => {
                    const chip = formatObjectChip(x)
                    return (
                      <span
                        key={`${chip}-${i}`}
                        className="rounded-md border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#E6E6E5]"
                      >
                        {chip}
                      </span>
                    )
                  })}
                </div>
              )
            ) : typeof v === 'object' && v !== null ? (
              <span className="font-mono text-[#E6E6E5]">{formatObjectChip(v)}</span>
            ) : (
              <span className="font-mono text-[#E6E6E5] tabular-nums">
                {formatScalarValue(v, k)}
              </span>
            )}
          </div>
        ))}
      </div>
    )
  }
  return <span className="break-all font-mono text-[11.5px] text-[#E6E6E5]">{formatScalarValue(value, fieldKey)}</span>
}

const REGISTRY_TOKEN_SESSION_KEY = 'truvan.registryAdminToken'

function readSessionAdminToken() {
  try {
    return window.sessionStorage.getItem(REGISTRY_TOKEN_SESSION_KEY) || ''
  } catch {
    return ''
  }
}

function writeSessionAdminToken(value) {
  try {
    if (value) {
      window.sessionStorage.setItem(REGISTRY_TOKEN_SESSION_KEY, value)
    } else {
      window.sessionStorage.removeItem(REGISTRY_TOKEN_SESSION_KEY)
    }
  } catch {
    // Ignore storage failures in restricted browser modes
  }
}

function downloadJsonBlob(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

function MethodBadges({ methods, showLabel = false }) {
  const list = Array.isArray(methods) ? methods : []
  if (list.length === 0) return <span className="text-[10.5px] text-[#6E6D6A]">-</span>
  return (
    <div className="flex flex-wrap gap-1">
      {list.map((m) => {
        const label = formatMethodLabel(m)
        const tooltip = label && label !== m ? `${m}: ${label}` : String(m)
        return (
          <span
            key={m}
            title={tooltip}
            className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${formatMethodTone(m)}`}
          >
            {showLabel && label && label !== m ? `${m} · ${label}` : m}
          </span>
        )
      })}
    </div>
  )
}

function ConfidenceBadge({ confidence }) {
  const upper = String(confidence || 'MEDIUM').toUpperCase()
  return (
    <span
      className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold uppercase ${getConfidenceStyle(
        upper
      )}`}
    >
      {formatEnumLabel(upper)}
    </span>
  )
}

function PassportSectionCard({ title, icon: Icon, accent = 'text-[#529CCA]', data, emptyMessage, cloud = 'azure' }) {
  const isEmptyNull = data === null || data === undefined
  const entries =
    !isEmptyNull && typeof data === 'object'
      ? Object.entries(data).filter(([key, val]) => !shouldHideCloudKey(key, val, cloud))
      : []

  return (
    <div className="studio-well rounded-xl p-3.5">
      <div className="mb-2.5 flex items-center justify-between gap-2 border-b border-white/[0.06] pb-2">
        <div className="flex items-center gap-2">
          <Icon className={`h-3.5 w-3.5 shrink-0 ${accent}`} />
          <h4 className="text-xs font-semibold text-[#F0F0EF]">{title}</h4>
        </div>
        {isEmptyNull && (
          <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] text-[#9B9A97]">
            N/A
          </span>
        )}
      </div>

      {isEmptyNull ? (
        <p className="text-xs italic text-[#9B9A97]">{emptyMessage || 'Not applicable'}</p>
      ) : entries.length === 0 ? (
        <p className="text-xs text-[#6E6D6A]">No fields recorded</p>
      ) : (
        <dl className="space-y-2">
          {entries.map(([key, val]) => (
            <div key={key} className="flex flex-col gap-0.5 sm:flex-row sm:items-start sm:justify-between sm:gap-3">
              <dt className="shrink-0 text-[11px] font-medium text-[#9B9A97]" title={key}>
                {formatFieldLabel(key)}
              </dt>
              <dd className="text-left sm:text-right">{renderValueNode(val, key, cloud)}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  )
}

function PassportExportBar({ passport }) {
  const [open, setOpen] = useState(false)
  const menuRef = useRef(null)

  useEffect(() => {
    if (!open) return undefined
    const onDocClick = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) setOpen(false)
    }
    const onKeyDown = (e) => {
      if (e.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onDocClick)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onDocClick)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  if (!passport?.passport_id) return null
  const id = encodeURIComponent(passport.passport_id)
  const cloudParam = encodeURIComponent(String(passport.asset_id || '').split(':')[0])
  const itemCls =
    'flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-1.5 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]'

  return (
    <div className="relative" ref={menuRef} data-testid="passport-export" data-tour="passport-export">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-haspopup="menu"
        aria-expanded={open}
        className="inline-flex min-h-[32px] items-center gap-1.5 rounded-lg border border-white/[0.12] bg-[#252525] px-3 py-1 text-[11.5px] font-semibold text-[#E6E6E5] transition hover:border-white/[0.22] hover:bg-[#2F2F2F]"
      >
        <Download className="h-3.5 w-3.5 text-[#529CCA]" />
        <span>Export passport</span>
        <ChevronDown className="h-3 w-3 text-[#9B9A97]" />
      </button>

      {open && (
        <div
          role="menu"
          className="absolute left-0 z-30 mt-1.5 w-52 max-w-[calc(100vw-2rem)] rounded-xl border border-white/[0.12] bg-[#202020] p-1 shadow-xl"
        >
          <a
            role="menuitem"
            className={itemCls}
            href={`/api/passports/${id}?format=html`}
            target="_blank"
            rel="noreferrer"
            onClick={() => setOpen(false)}
          >
            <span>HTML / PDF (Print)</span>
            <span className="font-mono text-[10px] text-[#9B9A97]">.html</span>
          </a>
          <a
            role="menuitem"
            className={itemCls}
            href={`/api/passports/${id}?format=md`}
            target="_blank"
            rel="noreferrer"
            onClick={() => setOpen(false)}
          >
            <span>Markdown</span>
            <span className="font-mono text-[10px] text-[#9B9A97]">.md</span>
          </a>
          <a
            role="menuitem"
            className={itemCls}
            href={`/api/passports/${id}`}
            target="_blank"
            rel="noreferrer"
            onClick={() => setOpen(false)}
          >
            <span>JSON</span>
            <span className="font-mono text-[10px] text-[#9B9A97]">.json</span>
          </a>
          <div className="my-1 border-t border-white/[0.08]" />
          <a
            role="menuitem"
            className={itemCls}
            href={`/api/aibom?cloud=${cloudParam}`}
            target="_blank"
            rel="noreferrer"
            onClick={() => setOpen(false)}
          >
            <span>AI-BOM (this cloud)</span>
            <span className="font-mono text-[10px] text-[#9B9A97]">bom</span>
          </a>
        </div>
      )}
    </div>
  )
}

/* Passport v2: sections that are the same for every cloud. Missing/unknown data is shown as such, never as "on". */
function PassportV2Sections({ passport, cloud = 'azure' }) {
  if (!passport || passport.schema_version !== '2') return null
  const ev = passport.classification_evidence || {}
  const evSignals = Array.isArray(ev?.signals) ? ev.signals : []
  const obs = passport.observability || {}
  const obsSignals = Array.isArray(obs?.signals) ? obs.signals : []
  const obsOptionalSignals = Array.isArray(obs?.optional_signals) ? obs.optional_signals : []
  const obsGaps = Array.isArray(obs?.gaps) ? obs.gaps : []
  const net = passport.network || {}
  const { attribution, ...netRest } = net
  const netEntries = Object.entries(netRest).filter(([k, v]) => !shouldHideCloudKey(k, v, cloud))
  const fc = passport.field_completeness || null
  const fcPct = Number(fc?.pct)
  const hasFcPct = Number.isFinite(fcPct)
  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-2" data-testid="passport-v2">
      <div className="studio-well rounded-xl p-3.5">
        <h4 className="mb-2 text-xs font-semibold text-[#F0F0EF]">12. Classification evidence</h4>
        {evSignals.length === 0 && !ev.classification ? (
          <p className="text-xs italic text-[#9B9A97]">No classification evidence recorded for this cloud&apos;s collector.</p>
        ) : (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <StatusPill state="on" label={formatEnumLabel(ev.classification || 'unclassified')} />
              {ev.strength && <span className="text-[#9B9A97]">Strength: {formatEnumLabel(ev.strength)}</span>}
              {ev.confidence != null && <ConfidenceBar value={ev.confidence} />}
              {ev.telemetry_incomplete && <StatusPill state="unknown" label="Telemetry Incomplete" />}
            </div>
            {evSignals.length > 0 ? (
              <ul className="space-y-1">
                {evSignals.map((sg, i) => (
                  <li key={i} className="text-[11px] text-[#E6E6E5]">
                    <span className="font-mono text-[#529CCA]">{formatEnumLabel(sg?.signal)}</span>{' '}
                    <span className="text-[#6E6D6A]">
                      ({formatEnumLabel(sg?.strength || 'signal')}, {formatEnumLabel(sg?.source || 'collector')})
                    </span>{' '}
                    {sg?.summary || ''}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-[11px] italic text-[#9B9A97]">No granular classification signals emitted.</p>
            )}
          </div>
        )}
      </div>
      <div className="studio-well rounded-xl p-3.5">
        <h4 className="mb-2 text-xs font-semibold text-[#F0F0EF]">13. Network</h4>
        <dl className="space-y-1.5 text-xs">
          {netEntries.map(([k, v]) => (
            <div key={k} className="flex justify-between gap-3">
              <dt className="text-[#9B9A97]" title={k}>{formatFieldLabel(k)}</dt>
              <dd className="text-right text-[#E6E6E5]">{renderValueNode(v, k, cloud)}</dd>
            </div>
          ))}
          {attribution && Object.keys(attribution).length > 0 && (
            <div className="flex items-center justify-between gap-3">
              <dt className="text-[#9B9A97]">Attribution</dt>
              <dd>
                {attribution.mapping_confidence != null ? (
                  <ConfidenceBar value={attribution.mapping_confidence} uncertain={attribution.ambiguous} />
                ) : (
                  <StatusPill state="unknown" label="Unknown" />
                )}
              </dd>
            </div>
          )}
        </dl>
      </div>
      <div className="studio-well rounded-xl p-3.5">
        <div className="mb-2 flex items-center justify-between">
          <h4 className="text-xs font-semibold text-[#F0F0EF]">14. Observability</h4>
          {obs.coverage_pct != null && Number.isFinite(Number(obs.coverage_pct)) && (
            <CoverageMeter pct={obs.coverage_pct} />
          )}
        </div>
        <ul className="space-y-1">
          {obsSignals.map((sg) => (
            <li key={sg.signal} className="flex items-center justify-between gap-2 text-[11px]" title={sg.note || sg.fix_hint || ''}>
              <span className="text-[#E6E6E5]">{sg.label || formatFieldLabel(sg.signal)}</span>
              <StatusPill state={sg.state} label={formatEnumLabel(sg.state)} />
            </li>
          ))}
        </ul>
        {obsOptionalSignals.length > 0 && (
          <div className="mt-2.5 border-t border-white/[0.06] pt-2">
            <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-[#9B9A97]">
              Optional Signals
            </div>
            <ul className="space-y-1">
              {obsOptionalSignals.map((sg) => (
                <li
                  key={sg.signal}
                  className="space-y-0.5 text-[11px]"
                  title={sg.note || sg.fix_hint || ''}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[#E6E6E5]">{sg.label || formatFieldLabel(sg.signal)}</span>
                    <StatusPill state={sg.state} label={formatEnumLabel(sg.state)} />
                  </div>
                  {sg.note && <p className="text-[10px] text-[#9B9A97]">{sg.note}</p>}
                </li>
              ))}
            </ul>
          </div>
        )}
        {obsGaps.length > 0 && (
          <p className="mt-2 text-[10.5px] text-[#F2C94C]">
            Gaps: {obsGaps.map(formatFieldLabel).join(', ')}
          </p>
        )}
      </div>
      <PassportSectionCard title="15. Controls" icon={ShieldCheck} accent="text-[#4DAB9A]" data={passport.controls} cloud={cloud} />
      <PassportSectionCard title="16. Lineage" icon={Clock} accent="text-[#529CCA]" data={passport.lineage} cloud={cloud} />
      <PassportSectionCard title="17. Cloud specific" icon={Layers} accent="text-[#9A6DD7]" data={passport.cloud_specific} cloud={cloud} />
      {fc?.fields && (
        <div className="studio-well rounded-xl p-3.5 md:col-span-2" data-testid="record-completeness">
          <div className="mb-2 flex items-center justify-between">
            <h4 className="text-xs font-semibold text-[#F0F0EF]">18. Common Asset Record completeness</h4>
            {hasFcPct && (
              <CoverageMeter
                pct={fcPct}
                label={`${fc.populated ?? 0} of ${fc.applicable ?? 0} applicable fields populated`}
              />
            )}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(fc.fields).map(([k, st]) => (
              <span
                key={k}
                title={
                  st === 'not_applicable'
                    ? `${k}: Endpoint-only field (not applicable for cloud-hosted workload)`
                    : st === 'empty'
                      ? `${k}: Could not be determined`
                      : `${k}: Populated`
                }
              >
                <StatusPill
                  state={st === 'populated' ? 'on' : st === 'empty' ? 'unknown' : 'not_applicable'}
                  label={formatFieldLabel(k)}
                />
              </span>
            ))}
          </div>
          {Array.isArray(fc.gaps) && fc.gaps.length > 0 && (
            <p className="mt-2 text-[10.5px] text-[#F2C94C]">
              Gaps: {fc.gaps.map(formatFieldLabel).join(', ')}
            </p>
          )}
        </div>
      )}
    </div>
  )
}

const DRIFT_CONTROL_LABELS = {
  local_auth_disabled: 'Local authentication disabled',
  public_network_access_disabled: 'Public network access disabled',
  guardrail_attached: 'Guardrail / safety policy attached',
  network_isolated: 'Network isolation configured',
  cmk_encrypted: 'Customer-managed key (CMK/KMS) encryption',
}

const DEMO_READONLY_REASON = 'Read-only in Demo Mode: switch to Live to approve or save changes.'

function parseRepoFromString(raw) {
  const str = typeof raw === 'string' ? raw.trim() : ''
  if (!str) return ''
  const urlMatch = str.match(/^https?:\/\/[^/]+\/([^@:\s]+?)(?:\.git)?(?:@[^:]+)?(?::|$)/i)
  if (urlMatch?.[1]) return urlMatch[1].replace(/\/$/, '')
  const colonIdx = str.indexOf(':')
  if (colonIdx > 0 && str.slice(0, colonIdx).includes('/')) {
    const candidate = str.slice(0, colonIdx).split('@')[0].trim()
    if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(candidate)) return candidate
  }
  return ''
}

function extractRepoFromIacRef(iacSource, driftItem = null, reconciliationExplanation = null) {
  if (driftItem?.repo && String(driftItem.repo).trim()) return String(driftItem.repo).trim()
  const refs = reconciliationExplanation?.source_refs
  if (Array.isArray(refs)) {
    const withRepo = refs.find((r) => r && String(r.repo || '').trim())
    if (withRepo) return String(withRepo.repo).trim()
  }
  if (reconciliationExplanation?.matched_repo && String(reconciliationExplanation.matched_repo).trim()) {
    return String(reconciliationExplanation.matched_repo).trim()
  }
  if (reconciliationExplanation?.repo && String(reconciliationExplanation.repo).trim()) {
    return String(reconciliationExplanation.repo).trim()
  }
  if (iacSource && typeof iacSource === 'object') {
    if (iacSource.repo && String(iacSource.repo).trim()) return String(iacSource.repo).trim()
    const fromSource = parseRepoFromString(iacSource.source)
    if (fromSource) return fromSource
    const fromFile = parseRepoFromString(iacSource.file)
    if (fromFile) return fromFile
  }
  const fromRaw = parseRepoFromString(iacSource)
  if (fromRaw) return fromRaw
  if (driftItem?.iac_file) {
    const fromDriftFile = parseRepoFromString(driftItem.iac_file)
    if (fromDriftFile) return fromDriftFile
  }
  return ''
}

function formatDriftControlTitle(control) {
  const key = String(control || '').trim().toLowerCase()
  return DRIFT_CONTROL_LABELS[key] || formatEnumLabel(control || 'IaC control drift')
}

function IacDriftCard({ items = [], iacSource = null, reconciliationExplanation = null, onOpenCodeRepo }) {
  const list = Array.isArray(items) ? items : []
  const topRepo =
    list.map((d) => extractRepoFromIacRef(iacSource, d, reconciliationExplanation)).find(Boolean) ||
    extractRepoFromIacRef(iacSource, null, reconciliationExplanation)

  return (
    <div className="min-w-0 rounded-xl border border-[#FFA344]/35 bg-[#2B211B] p-3.5 sm:p-4">
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 border-b border-[#FFA344]/20 pb-2">
        <div className="flex flex-wrap items-center gap-2">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#FFA344]" />
          <h4 className="text-xs font-semibold uppercase tracking-wide text-[#FFA344]">
            IaC security drift{list.length > 0 ? ` (${list.length})` : ''}
          </h4>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {topRepo && onOpenCodeRepo && (
            <button
              type="button"
              onClick={() => onOpenCodeRepo(topRepo)}
              className="inline-flex min-h-[28px] items-center gap-1 rounded-lg border border-[#529CCA]/40 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#8AC4E8] transition hover:bg-[#253D52]"
            >
              <span>Jump to Code &amp; IaC</span>
              <ArrowUpRight className="h-3 w-3" />
            </button>
          )}
          <span className="inline-flex items-center gap-1 rounded-md border border-[#FFA344]/35 bg-[#3F2A1D] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#FFA344]">
            <AlertTriangle className="h-2.5 w-2.5" />
            Drift detected
          </span>
        </div>
      </div>
      {list.length === 0 ? (
        <p className="text-xs text-[#E6E6E5]">
          Security drift flagged between declared IaC configuration and observed cloud posture.
        </p>
      ) : (
        <div className="space-y-2.5">
          {list.map((d, idx) => {
            const loc = [
              d?.iac_file,
              d?.iac_line !== null && d?.iac_line !== undefined && d?.iac_line !== ''
                ? d.iac_line
                : null,
            ]
              .filter((v) => v !== null && v !== undefined && v !== '')
              .join(':')
            const repoName = extractRepoFromIacRef(iacSource, d, reconciliationExplanation)
            const sev = String(d?.severity || 'medium').toUpperCase()
            const declaredLabel =
              typeof d?.declared === 'boolean'
                ? d.declared
                  ? 'Hardened (enabled in IaC)'
                  : 'Not required in IaC'
                : d?.declared != null
                  ? String(d.declared)
                  : 'Hardened in IaC'
            const liveLabel =
              typeof d?.live === 'boolean'
                ? d.live
                  ? 'Enforced in cloud'
                  : 'Not enforced (weakened live)'
                : d?.live != null
                  ? String(d.live)
                  : 'Weakened in cloud'

            return (
              <div
                key={`${d?.control || 'drift'}-${loc || idx}-${idx}`}
                className="rounded-lg border border-[#FFA344]/25 bg-[#191919] p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-[#FFD5A8]">
                      {formatDriftControlTitle(d?.control)}
                    </span>
                    <span
                      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${
                        sev === 'HIGH' || sev === 'CRITICAL'
                          ? 'border-[#FF7369]/35 bg-[#3A2322] text-[#FF9B93]'
                          : 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFB86C]'
                      }`}
                    >
                      {sev}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {loc && (
                      <span className="inline-flex items-center gap-1 break-all font-mono text-[10.5px] text-[#9B9A97]">
                        <FileCode2 className="h-3 w-3 shrink-0" />
                        <span>{loc}</span>
                      </span>
                    )}
                    {repoName && onOpenCodeRepo && (
                      <button
                        type="button"
                        onClick={() => onOpenCodeRepo(repoName)}
                        className="inline-flex items-center gap-1 text-[10.5px] font-semibold text-[#8AC4E8] underline-offset-2 hover:underline"
                      >
                        <span>{repoName}</span>
                        <ArrowUpRight className="h-3 w-3" />
                      </button>
                    )}
                  </div>
                </div>

                {/* Side-by-side Declared in IaC vs Observed in Cloud */}
                <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <div className="rounded-lg border border-[#4DAB9A]/30 bg-[#182722] px-2.5 py-2">
                    <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wide text-[#4DAB9A]">
                      <CheckCircle2 className="h-3 w-3 shrink-0" />
                      <span>Declared in IaC</span>
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-[#E6E6E5]">{declaredLabel}</div>
                  </div>
                  <div className="rounded-lg border border-[#FF7369]/30 bg-[#2C1D1C] px-2.5 py-2">
                    <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wide text-[#FF9B93]">
                      <AlertTriangle className="h-3 w-3 shrink-0" />
                      <span>Observed in cloud</span>
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-[#E6E6E5]">{liveLabel}</div>
                  </div>
                </div>

                {d?.summary && (
                  <p className="mt-2 text-[11px] leading-relaxed text-[#9B9A97]">{d.summary}</p>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

function AssetGroupCard({ title, icon: Icon, fields, fieldEvidence = {}, cloud = 'azure' }) {
  return (
    <div className="studio-well rounded-xl p-4">
      <div className="mb-3 flex items-center gap-2 border-b border-white/[0.06] pb-2">
        <Icon className="h-3.5 w-3.5 text-[#529CCA]" />
        <h4 className="text-xs font-semibold uppercase tracking-wide text-[#E6E6E5]">{title}</h4>
      </div>
      <div className="divide-y divide-white/[0.05]">
        {fields.map(({ key, label, value, highlightHash, evidenceKey }) => {
          const ev = fieldEvidence?.[evidenceKey || key]
          return (
            <div
              key={key}
              className="grid grid-cols-1 gap-2 py-2.5 first:pt-0 last:pb-0 sm:grid-cols-12 sm:items-start"
            >
              <div className="sm:col-span-4">
                <div className="text-[11.5px] font-medium text-[#9B9A97]" title={key}>{label}</div>
              </div>
              <div className="sm:col-span-5">
                {highlightHash ? (
                  <div className="space-y-1">
                    <span className="inline-flex items-center gap-1.5 rounded-md border border-[#4DAB9A]/25 bg-[#1B2825] px-2 py-0.5 font-mono text-[11px] text-[#4DAB9A]">
                      <Fingerprint className="h-3 w-3 shrink-0" />
                      {value || '-'}
                    </span>
                    <div className="text-[10px] text-[#9B9A97]">
                      SHA-256 digest only · raw prompts never stored
                    </div>
                  </div>
                ) : (
                  renderValueNode(value, key, cloud)
                )}
              </div>
              <div className="flex flex-wrap items-center justify-start gap-1.5 sm:col-span-3 sm:justify-end">
                {ev ? (
                  <>
                    <MethodBadges methods={ev.collected_by} />
                    <ConfidenceBadge confidence={ev.confidence} />
                  </>
                ) : (
                  <span className="text-[10px] text-[#6E6D6A]">Inherited</span>
                )}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}

export default function RegistryPassportsView({
  posture,
  selectedId,
  onSelectWorkload,
  runtimeMode,
  cloudFilter = 'all',
  onChangeCloudFilter,
  initialAssetId = '',
  initialEntryId = '',
  onClearDeepLink,
  onClearInitialAssetId,
  onOpenCodeRepo,
}) {
  const [assets, setAssets] = useState([])
  const [passports, setPassports] = useState([])
  const [registryData, setRegistryData] = useState({ summary: {}, records: [] })
  const [reconciliation, setReconciliation] = useState(null)
  const [reconciliationError, setReconciliationError] = useState('')
  const [capabilities, setCapabilities] = useState(null)
  const [policyReport, setPolicyReport] = useState(null)

  // Register import / manual entry / export UI state
  const [adminToken, setAdminToken] = useState(() => readSessionAdminToken())
  const [importDrawerOpen, setImportDrawerOpen] = useState(false)
  const [importDrawerTab, setImportDrawerTab] = useState('import')
  const [notificationsDrawerOpen, setNotificationsDrawerOpen] = useState(false)
  const [exportMenuOpen, setExportMenuOpen] = useState(false)
  const [exportBusyFormat, setExportBusyFormat] = useState('')
  const exportMenuRef = useRef(null)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [partialErrors, setPartialErrors] = useState([])
  const [railFilter, setRailFilter] = useState('ALL')
  const [searchQuery, setSearchQuery] = useState('')
  const [detailTab, setDetailTab] = useState('passport')
  const [localSelectedId, setLocalSelectedId] = useState('')
  const detailPanelRef = useRef(null)
  const handledInitialAssetRef = useRef('')
  const isDemo = runtimeMode === 'demo'

  // Stakeholder triage state
  const [ownerInput, setOwnerInput] = useState('')
  const [teamInput, setTeamInput] = useState('')
  const [triageBusy, setTriageBusy] = useState(false)
  const [triageFeedback, setTriageFeedback] = useState({ text: '', tone: 'info' })
  const ownerInputRef = useRef(null)

  // Policy mode & YAML editor state
  const [policyMode, setPolicyMode] = useState('merged')
  const [yamlOpen, setYamlOpen] = useState(false)
  const [yamlText, setYamlText] = useState(DEFAULT_CLIENT_YAML)
  const [policyBusy, setPolicyBusy] = useState(false)
  const [policyError, setPolicyError] = useState('')

  // Export & clipboard state
  const [downloadingBom, setDownloadingBom] = useState(false)
  const [copiedActionId, setCopiedActionId] = useState('')
  const fetchAbortRef = useRef(null)
  const copyTimerRef = useRef(null)

  useEffect(() => {
    return () => {
      if (fetchAbortRef.current) {
        fetchAbortRef.current.abort()
        fetchAbortRef.current = null
      }
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current)
        copyTimerRef.current = null
      }
    }
  }, [])

  useEffect(() => {
    if (!exportMenuOpen) return
    const onPointerDown = (e) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target)) {
        setExportMenuOpen(false)
      }
    }
    const onKeyDown = (e) => {
      if (e.key === 'Escape') setExportMenuOpen(false)
    }
    document.addEventListener('mousedown', onPointerDown)
    window.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [exportMenuOpen])

  const handleAdminTokenChange = useCallback((nextToken) => {
    setAdminToken(nextToken)
    writeSessionAdminToken(nextToken)
  }, [])

  const fetchAll = useCallback(async () => {
    if (fetchAbortRef.current) {
      fetchAbortRef.current.abort()
    }
    const controller = new AbortController()
    fetchAbortRef.current = controller
    const { signal } = controller

    setLoading(true)
    setError('')
    setPartialErrors([])

    const fetchJson = async (label, url) => {
      const res = await fetch(url, { signal })
      if (!res.ok) {
        throw new Error(`${label} (HTTP ${res.status})`)
      }
      const text = await res.text()
      if (!text.trim()) return null
      try {
        return JSON.parse(text)
      } catch {
        throw new Error(`${label} returned invalid JSON`)
      }
    }

    try {
      const specs = [
        { key: 'assets', label: 'Common Assets', url: '/api/assets' },
        { key: 'passports', label: 'AI Passports', url: '/api/passports' },
        { key: 'registry', label: 'AI Registry', url: '/api/registry' },
        { key: 'capabilities', label: 'Capabilities', url: '/api/capabilities' },
        {
          key: 'policy',
          label: 'Runtime Policy Engine',
          url: `/api/policies/evaluate?mode=${encodeURIComponent(policyMode)}`,
        },
        {
          key: 'reconciliation',
          label: 'Register Reconciliation',
          url: '/api/registry/reconciliation',
          optional: true,
        },
      ]

      const settled = await Promise.allSettled(
        specs.map((sp) => fetchJson(sp.label, sp.url))
      )
      if (signal.aborted) return

      const failures = []
      const results = {}
      settled.forEach((outcome, idx) => {
        const sp = specs[idx]
        if (outcome.status === 'fulfilled') {
          results[sp.key] = outcome.value
        } else if (outcome.reason?.name !== 'AbortError') {
          if (sp.optional) {
            setReconciliationError(outcome.reason?.message || '')
          } else {
            failures.push(outcome.reason?.message || `${sp.label} unavailable`)
          }
        }
      })

      if (results.reconciliation !== undefined) {
        setReconciliation(
          results.reconciliation && typeof results.reconciliation === 'object'
            ? results.reconciliation
            : null
        )
        setReconciliationError('')
      }

      if (results.assets !== undefined) {
        setAssets(Array.isArray(results.assets) ? results.assets : [])
      }
      if (results.passports !== undefined) {
        setPassports(Array.isArray(results.passports) ? results.passports : [])
      }
      if (results.registry !== undefined) {
        setRegistryData(
          results.registry && typeof results.registry === 'object'
            ? results.registry
            : { summary: {}, records: [] }
        )
      }
      if (results.capabilities !== undefined) {
        setCapabilities(results.capabilities)
      }
      if (results.policy !== undefined) {
        setPolicyReport(results.policy)
      }

      const coreAllFailed =
        results.assets === undefined &&
        results.passports === undefined &&
        results.registry === undefined
      if (coreAllFailed && failures.length > 0) {
        setError(`Unable to load registry & passport data: ${failures.join('; ')}`)
      } else if (failures.length > 0) {
        setPartialErrors(failures)
      }
    } catch (err) {
      if (err?.name === 'AbortError' || signal.aborted) return
      setError(err?.message || 'Unable to load normalized registry and passport data.')
    } finally {
      if (!signal.aborted) {
        setLoading(false)
      }
    }
  }, [policyMode])

  useEffect(() => {
    fetchAll()
  }, [fetchAll, posture?.scanned_at, runtimeMode])

  // Merge assets, passports, and registry records by asset_id (falling back to workload_id if absent)
  const unifiedItems = useMemo(() => {
    const registryByKey = new Map()
    for (const r of registryData?.records || []) {
      const key = r.asset_id || r.workload_id
      if (key) registryByKey.set(key, r)
    }

    const passportByKey = new Map()
    for (const p of passports) {
      const key = p.asset_id || p.workload_id
      if (key) passportByKey.set(key, p)
    }

    const assetByKey = new Map()
    for (const a of assets) {
      const key = a.asset_id || a.name
      if (key) assetByKey.set(key, a)
    }

    const keys = new Set()
    for (const p of passports) {
      const key = p.asset_id || p.workload_id
      if (key) keys.add(key)
    }
    for (const r of registryData?.records || []) {
      const key = r.asset_id || r.workload_id
      if (key) keys.add(key)
    }
    for (const a of assets) {
      const key = a.asset_id || a.name
      if (key) keys.add(key)
    }

    return Array.from(keys).map((itemKey) => {
      const passport = passportByKey.get(itemKey) || null
      const reg = registryByKey.get(itemKey) || null
      const asset = assetByKey.get(itemKey) || null
      const assetId = asset?.asset_id || passport?.asset_id || reg?.asset_id || itemKey
      const idParts = String(assetId || '').split(':')
      const bareWorkloadId =
        passport?.workload_id ||
        (idParts.length >= 3 ? idParts.slice(2).join(':') : reg?.workload_id || itemKey)
      const workloadId = reg?.workload_id || bareWorkloadId

      const rawGovernanceState = resolveRawGovernanceStatus(reg, passport, asset)
      const governanceState = normalizeGovernanceState(rawGovernanceState)
      const slaHours = resolveSlaHours(reg?.sla_hours ?? registryData?.summary?.sla_hours)
      const shadowReason = reg?.shadow_reason || ''
      const graceReason = reg?.grace_reason || ''
      const reasonLabel = formatGovernanceReason(shadowReason, graceReason, slaHours)
      const graceStartedAt = reg?.grace_started_at || ''
      const graceEndsAt = reg?.grace_ends_at || ''
      const ownerSource = reg?.owner_source || ''
      const createdByHint = reg?.created_by_hint || passport?.owner?.created_by_hint || ''
      const registryEvidence = Array.isArray(reg?.registry_evidence) ? reg.registry_evidence : []
      const owner = reg
        ? reg.owner || ''
        : asset?.owner && asset.owner !== createdByHint
          ? asset.owner
          : ''

      const isAgent =
        passport?.classification === 'AI_AGENT' ||
        Boolean(reg?.is_agent)

      const riskTier =
        asset?.risk_tier ||
        asset?.risk_level ||
        passport?.risk?.tier ||
        passport?.risk?.risk_level ||
        'GUARDED'

      const cloud = String(
        asset?.cloud ||
          asset?.platform ||
          (String(assetId || '').startsWith('gcp:') ? 'gcp' : String(assetId || '').startsWith('aws:') ? 'aws' : 'azure')
      ).toLowerCase()

      const iacDriftItems =
        Array.isArray(reg?.iac_drift) && reg.iac_drift.length > 0
          ? reg.iac_drift
          : Array.isArray(passport?.iac_drift) && passport.iac_drift.length > 0
            ? passport.iac_drift
            : Array.isArray(asset?.iac_drift) && asset.iac_drift.length > 0
              ? asset.iac_drift
              : Array.isArray(asset?.iac_source?.security_drift)
                ? asset.iac_source.security_drift
                : Array.isArray(reg?.iac_source?.security_drift)
                  ? reg.iac_source.security_drift
                  : Array.isArray(passport?.iac_source?.security_drift)
                    ? passport.iac_source.security_drift
                    : []
      const hasIacDrift = Boolean(
        reg?.has_iac_drift === true ||
          passport?.has_iac_drift === true ||
          asset?.has_iac_drift === true ||
          iacDriftItems.length > 0 ||
          asset?.iac_source?.has_security_drift === true ||
          reg?.iac_source?.has_security_drift === true ||
          passport?.iac_source?.has_security_drift === true
      )

      return {
        assetId,
        workloadId,
        bareWorkloadId,
        name: passport?.name || reg?.name || asset?.name || bareWorkloadId,
        cloud: cloud === 'gcp' ? 'gcp' : cloud === 'aws' ? 'aws' : 'azure',
        asset,
        passport,
        registry: reg,
        owner,
        ownerSource,
        createdByHint,
        rawGovernanceState,
        governanceState,
        slaHours,
        shadowReason,
        graceReason,
        reasonLabel,
        graceStartedAt,
        graceEndsAt,
        registryEvidence,
        validationStatus: rawGovernanceState,
        isAgent,
        assetType: asset?.asset_type || '',
        securityAlertsCount: Array.isArray(asset?.security_alerts)
          ? asset.security_alerts.length
          : (passport?.risk?.security_alerts_count ?? 0),
        sentinelIncidentsCount: Array.isArray(asset?.sentinel_incidents)
          ? asset.sentinel_incidents.length
          : (passport?.risk?.sentinel_incidents_count ?? 0),
        actualCost30d:
          typeof asset?.actual_cost_30d === 'number'
            ? asset.actual_cost_30d
            : (typeof passport?.cost?.actual_cost_30d === 'number' ? passport.cost.actual_cost_30d : null),
        costCurrency: asset?.cost_currency || passport?.cost?.cost_currency || 'USD',
        guardrailsCount: Array.isArray(asset?.guardrails_attached)
          ? asset.guardrails_attached.length
          : 0,
        iacDriftItems,
        hasIacDrift,
        isSlaOverdue: Boolean(reg?.is_sla_overdue),
        riskTier: String(riskTier).toUpperCase(),
        riskScore: asset?.risk_score ?? passport?.risk?.score ?? passport?.risk?.risk_score ?? 0,
      }
    })
  }, [assets, passports, registryData])

  const cloudScopedItems = useMemo(() => {
    if (!cloudFilter || cloudFilter === 'all') return unifiedItems
    const target = String(cloudFilter).toLowerCase()
    return unifiedItems.filter((item) => item.cloud === target)
  }, [unifiedItems, cloudFilter])

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return cloudScopedItems.filter((item) => {
      if (railFilter === 'REGISTERED' && item.governanceState !== 'REGISTERED') return false
      if (railFilter === 'GRACE' && item.governanceState !== 'UNREGISTERED_IN_GRACE') return false
      if (railFilter === 'SHADOW' && item.governanceState !== 'SHADOW') return false
      if (railFilter === 'REJECTED' && item.governanceState !== 'REJECTED') return false
      if (railFilter === 'RETIRED' && item.governanceState !== 'RETIRED') return false
      if (railFilter === 'OVERDUE' && !item.isSlaOverdue) return false
      if (railFilter === 'IAC_DRIFT' && !item.hasIacDrift) return false
      if (railFilter === 'AGENTS' && !item.isAgent) return false
      if (q) {
        const haystack = [
          item.name,
          item.assetId,
          item.workloadId,
          item.cloud,
          item.assetType,
          formatAssetTypeLabel(item.assetType, item.isAgent),
          item.owner,
          item.createdByHint,
          item.reasonLabel,
          item.asset?.region_or_location,
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase()
        if (!haystack.includes(q)) return false
      }
      return true
    })
  }, [cloudScopedItems, railFilter, searchQuery])

  useEffect(() => {
    if (!initialAssetId) {
      handledInitialAssetRef.current = ''
      return
    }
    if (handledInitialAssetRef.current === initialAssetId) return
    const match = unifiedItems.find(
      (item) =>
        item.assetId === initialAssetId ||
        item.workloadId === initialAssetId ||
        item.bareWorkloadId === initialAssetId
    )
    if (match) {
      handledInitialAssetRef.current = initialAssetId
      setLocalSelectedId(match.assetId)
      setRailFilter('ALL')
      setDetailTab('passport')
      setTimeout(() => {
        detailPanelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
      }, 100)
    }
  }, [initialAssetId, unifiedItems])

  useEffect(() => {
    if (!selectedId) return
    setLocalSelectedId((prev) => {
      const current = unifiedItems.find((item) => item.assetId === prev)
      if (
        current &&
        (current.assetId === selectedId ||
          current.workloadId === selectedId ||
          current.bareWorkloadId === selectedId)
      ) {
        return prev
      }
      return selectedId
    })
  }, [selectedId, unifiedItems])

  const activeSelection = localSelectedId || selectedId
  const selectedItem = useMemo(() => {
    const matchById = (list) =>
      list.find((item) => item.assetId === activeSelection) ||
      list.find(
        (item) => item.workloadId === activeSelection || item.bareWorkloadId === activeSelection
      )
    return (
      matchById(filteredItems) ||
      matchById(cloudScopedItems) ||
      filteredItems[0] ||
      cloudScopedItems[0] ||
      null
    )
  }, [cloudScopedItems, filteredItems, activeSelection])

  useEffect(() => {
    if (selectedItem) {
      setOwnerInput(selectedItem.owner || '')
      setTeamInput(selectedItem.registry?.team || selectedItem.asset?.team_or_project || '')
      setTriageFeedback({ text: '', tone: 'info' })
    }
  }, [selectedItem?.assetId, selectedItem?.owner, selectedItem?.registry?.team])

  const handleSelectItem = (item) => {
    setLocalSelectedId(item.assetId)
    onSelectWorkload?.(item.bareWorkloadId || item.workloadId)
  }

  const handleTriage = async (action) => {
    if (!selectedItem) return
    if (isDemo) {
      setTriageFeedback({
        text: DEMO_READONLY_REASON,
        tone: 'info',
      })
      return
    }
    const typedOwner = ownerInput.trim()
    const effectiveOwner = typedOwner || selectedItem.owner || ''
    if (action === 'ASSIGN_OWNER' && !typedOwner) {
      setTriageFeedback({
        text: 'Enter an owner email or identifier before assigning.',
        tone: 'error',
      })
      ownerInputRef.current?.focus()
      return
    }
    if (action === 'APPROVE' && !effectiveOwner) {
      setTriageFeedback({
        text: 'An owner is required to approve this workload. Enter an owner above, then click Approve asset.',
        tone: 'error',
      })
      ownerInputRef.current?.focus()
      return
    }
    setTriageBusy(true)
    setTriageFeedback({ text: '', tone: 'info' })
    try {
      const triageId = selectedItem.assetId || selectedItem.workloadId
      const res = await fetch(`/api/registry/${encodeURIComponent(triageId)}/triage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action,
          owner: action === 'APPROVE' ? effectiveOwner : typedOwner,
          team: teamInput.trim(),
          notes: `Updated from Studio Registry (${action})`,
        }),
      })
      if (!res.ok) {
        const msg = await extractApiErrorMessage(res)
        setTriageFeedback({ text: msg, tone: 'error' })
        if (res.status === 422) {
          ownerInputRef.current?.focus()
        }
        return
      }
      await fetchAll()
      setTriageFeedback({
        text:
          action === 'APPROVE'
            ? 'Workload approved and registered.'
            : action === 'ASSIGN_OWNER'
              ? `Owner assigned to ${typedOwner}.`
              : action === 'REJECT'
                ? 'Workload marked rejected in AI Registry.'
                : action === 'RETIRE'
                  ? 'Workload marked retired in AI Registry.'
                  : action === 'FLAG_SHADOW'
                    ? 'Workload flagged as Shadow AI.'
                    : 'Registry status updated.',
        tone: 'success',
      })
    } catch (err) {
      setTriageFeedback({
        text: `Triage update failed: ${err?.message || 'unknown error'}`,
        tone: 'error',
      })
    } finally {
      setTriageBusy(false)
    }
  }

  const handleEvaluateYaml = async () => {
    setPolicyBusy(true)
    setPolicyError('')
    try {
      const res = await fetch('/api/policies/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: policyMode,
          client_policy: yamlText,
        }),
      })
      if (!res.ok) {
        const msg = await res.text()
        throw new Error(msg || `HTTP ${res.status}`)
      }
      const json = await res.json()
      setPolicyReport(json)
    } catch (err) {
      setPolicyError(err?.message || 'Policy evaluation failed.')
    } finally {
      setPolicyBusy(false)
    }
  }

  const handleDownloadBom = async () => {
    setDownloadingBom(true)
    try {
      const res = await fetch('/api/aibom')
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const bom = await res.json()
      downloadJsonBlob('cyclonedx-1.7-aibom.json', bom)
    } catch (err) {
      setError(`AI-BOM export failed: ${err?.message || 'unknown error'}`)
    } finally {
      setDownloadingBom(false)
    }
  }

  const handleDownloadAssets = async () => {
    try {
      if (assets.length > 0) {
        downloadJsonBlob('common-asset-records.json', assets)
        return
      }
      const res = await fetch('/api/assets')
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      downloadJsonBlob('common-asset-records.json', data)
    } catch (err) {
      setError(`Common Assets export failed: ${err?.message || 'unknown error'}`)
    }
  }

  const handleExportRegistry = async (fmt) => {
    setExportMenuOpen(false)
    setExportBusyFormat(fmt)
    try {
      const res = await fetch(`/api/registry/export?format=${encodeURIComponent(fmt)}`)
      if (!res.ok) {
        const msg = await extractApiErrorMessage(res)
        throw new Error(msg)
      }
      const blob = await res.blob()
      const disposition = res.headers.get('content-disposition') || ''
      const match = disposition.match(/filename="?([^";]+)"?/i)
      const downloadName = match?.[1] || `ai-registry-export.${fmt}`
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = downloadName
      document.body.appendChild(link)
      link.click()
      link.remove()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError(`Registry export (${fmt.toUpperCase()}) failed: ${err?.message || 'unknown error'}`)
    } finally {
      setExportBusyFormat('')
    }
  }

  const handleCopyText = async (id, text) => {
    if (!text) return
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text)
      } else {
        throw new Error('Clipboard unavailable')
      }
      setCopiedActionId(id)
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
      copyTimerRef.current = setTimeout(() => {
        setCopiedActionId('')
        copyTimerRef.current = null
      }, 1800)
    } catch {
      setCopiedActionId('')
    }
  }

  // Derived KPI counts
  const summary = registryData?.summary || {}
  const isCloudFiltered = cloudFilter && cloudFilter !== 'all'

  const registeredCount = isCloudFiltered
    ? cloudScopedItems.filter((i) => i.governanceState === 'REGISTERED').length
    : summary.registered_count ??
      summary.approved_count ??
      cloudScopedItems.filter((i) => i.governanceState === 'REGISTERED').length

  const graceItems = useMemo(
    () => cloudScopedItems.filter((i) => i.governanceState === 'UNREGISTERED_IN_GRACE'),
    [cloudScopedItems]
  )
  const graceCount = isCloudFiltered
    ? graceItems.length
    : summary.unregistered_in_grace_count ?? graceItems.length

  const soonestGraceEndsAt = useMemo(() => {
    let minMs = Infinity
    let minIso = ''
    for (const item of graceItems) {
      if (!item.graceEndsAt) continue
      const ms = Date.parse(item.graceEndsAt)
      if (Number.isFinite(ms) && ms < minMs) {
        minMs = ms
        minIso = item.graceEndsAt
      }
    }
    return minIso
  }, [graceItems])
  const graceTimeLeft = formatGraceTimeRemaining(soonestGraceEndsAt)

  const shadowItems = useMemo(
    () => cloudScopedItems.filter((i) => i.governanceState === 'SHADOW'),
    [cloudScopedItems]
  )
  const shadowCount = isCloudFiltered
    ? shadowItems.length
    : summary.shadow_count ?? shadowItems.length
  const hasSummaryShadowSplit =
    !isCloudFiltered &&
    summary.shadow_agent_count != null &&
    summary.shadow_non_agent_count != null
  const shadowAgentCount = hasSummaryShadowSplit
    ? summary.shadow_agent_count
    : shadowItems.filter((i) => i.isAgent).length
  const shadowNonAgentCount = hasSummaryShadowSplit
    ? summary.shadow_non_agent_count
    : shadowItems.filter((i) => !i.isAgent).length

  const rejectedCount = isCloudFiltered
    ? cloudScopedItems.filter((i) => i.governanceState === 'REJECTED').length
    : summary.rejected_count ??
      cloudScopedItems.filter((i) => i.governanceState === 'REJECTED').length

  const retiredCount = isCloudFiltered
    ? cloudScopedItems.filter((i) => i.governanceState === 'RETIRED').length
    : summary.retired_count ??
      cloudScopedItems.filter((i) => i.governanceState === 'RETIRED').length

  const overdueCount = isCloudFiltered
    ? cloudScopedItems.filter((i) => i.isSlaOverdue).length
    : summary.sla_overdue_count ?? cloudScopedItems.filter((i) => i.isSlaOverdue).length

  const effectiveSlaHours = useMemo(() => {
    if (summary?.sla_hours != null) return resolveSlaHours(summary.sla_hours)
    const fromScoped = cloudScopedItems.find((i) => i.registry?.sla_hours != null)?.registry?.sla_hours
    if (fromScoped != null) return resolveSlaHours(fromScoped)
    const fromAny = (registryData?.records || []).find((r) => r?.sla_hours != null)?.sla_hours
    return resolveSlaHours(fromAny)
  }, [summary?.sla_hours, cloudScopedItems, registryData?.records])

  const methodsCount = (capabilities?.supported_methods || []).length
  const azureSurfacesCount = (capabilities?.azure_surfaces_covered || []).length
  const awsSurfacesCount = (capabilities?.aws_surfaces_covered || []).length
  const gcpSurfacesCount = (capabilities?.gcp_surfaces_covered || []).length
  const totalSurfacesCount = azureSurfacesCount + awsSurfacesCount + gcpSurfacesCount

  const railCounts = useMemo(
    () => ({
      ALL: cloudScopedItems.length,
      REGISTERED: cloudScopedItems.filter((i) => i.governanceState === 'REGISTERED').length,
      GRACE: cloudScopedItems.filter((i) => i.governanceState === 'UNREGISTERED_IN_GRACE').length,
      SHADOW: cloudScopedItems.filter((i) => i.governanceState === 'SHADOW').length,
      REJECTED: cloudScopedItems.filter((i) => i.governanceState === 'REJECTED').length,
      RETIRED: cloudScopedItems.filter((i) => i.governanceState === 'RETIRED').length,
      OVERDUE: cloudScopedItems.filter((i) => i.isSlaOverdue).length,
      IAC_DRIFT: cloudScopedItems.filter((i) => i.hasIacDrift).length,
      AGENTS: cloudScopedItems.filter((i) => i.isAgent).length,
    }),
    [cloudScopedItems]
  )

  const selectedOwnerSectionData = useMemo(() => {
    if (!selectedItem) return null
    const base = selectedItem.passport?.owner
    if (base && typeof base === 'object') {
      return {
        ...base,
        ...(selectedItem.registry ? { owner: selectedItem.owner || null } : {}),
        ...(selectedItem.ownerSource && !base.owner_source
          ? { owner_source: selectedItem.ownerSource }
          : {}),
        ...(selectedItem.createdByHint && !base.created_by_hint
          ? { created_by_hint: selectedItem.createdByHint }
          : {}),
      }
    }
    if (selectedItem.owner || selectedItem.createdByHint || selectedItem.ownerSource) {
      return {
        owner: selectedItem.owner || null,
        ...(selectedItem.ownerSource ? { owner_source: selectedItem.ownerSource } : {}),
        ...(selectedItem.createdByHint ? { created_by_hint: selectedItem.createdByHint } : {}),
      }
    }
    return null
  }, [selectedItem])

  // Selected workload policy evaluation entry + alerts
  const selectedPolicyWorkload = useMemo(() => {
    if (!selectedItem || !policyReport) return null
    const list = Array.isArray(policyReport.workloads) ? policyReport.workloads : []
    return (
      list.find(
        (w) =>
          w.asset_id === selectedItem.assetId ||
          w.workload_id === selectedItem.workloadId ||
          w.workload_id === selectedItem.bareWorkloadId ||
          w.name === selectedItem.name
      ) || null
    )
  }, [selectedItem, policyReport])

  const selectedAlerts = useMemo(() => {
    if (!selectedItem || !policyReport) return []
    const allAlerts = Array.isArray(policyReport.alerts) ? policyReport.alerts : []
    return allAlerts.filter(
      (a) =>
        a.asset_id === selectedItem.assetId ||
        a.workload_id === selectedItem.workloadId ||
        a.workload_id === selectedItem.bareWorkloadId ||
        a.workload_name === selectedItem.name
    )
  }, [selectedItem, policyReport])

  const resolvedSignals = useMemo(() => {
    const raw = selectedPolicyWorkload?.signals || selectedPolicyWorkload?.runtime_signals || {}
    return RUNTIME_SIGNAL_META.map((meta) => {
      const entry = raw?.[meta.key]
      if (entry && typeof entry === 'object') {
        return {
          ...meta,
          triggered: Boolean(entry.triggered ?? entry.detected ?? entry.status === 'ALERT' ?? entry.active),
          severity: String(entry.severity || (entry.triggered ? 'HIGH' : 'SAFE')).toUpperCase(),
          detail: entry.reason || entry.detail || entry.summary || meta.description,
          evidence: entry.evidence || '',
          owasp: Array.isArray(entry.owasp_agentic) ? entry.owasp_agentic : [],
          mitre: Array.isArray(entry.mitre_atlas) ? entry.mitre_atlas : [],
          baseline: entry.baseline ?? null,
          observed: entry.observed ?? null,
        }
      }
      return {
        ...meta,
        triggered: Boolean(entry),
        severity: entry ? 'HIGH' : 'SAFE',
        detail: meta.description,
        evidence: '',
        owasp: [],
        mitre: [],
        baseline: null,
        observed: null,
      }
    })
  }, [selectedPolicyWorkload])

  if (loading && unifiedItems.length === 0) {
    return (
      <div className="studio-card flex items-center justify-center gap-2.5 rounded-2xl p-10 text-xs text-[#9B9A97]">
        <Loader2 className="h-4 w-4 animate-spin text-[#529CCA]" />
        <span>Loading AI Registry, Passports, Capabilities & Runtime Policy Engine…</span>
      </div>
    )
  }

  return (
    <div className="space-y-5">
      {error && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-[#FF7369]/30 bg-[#2A1D1E] px-4 py-2.5 text-xs text-[#FF7369]">
          <span>{error}</span>
          <button
            type="button"
            onClick={fetchAll}
            className="inline-flex items-center gap-1 rounded-lg border border-[#FF7369]/30 px-2.5 py-1 font-semibold hover:bg-[#3D2222]"
          >
            <RefreshCw className="h-3 w-3" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {!error && partialErrors.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#FFA344]/30 bg-[#2B211B] px-4 py-2.5 text-xs text-[#FFA344]">
          <span className="inline-flex items-center gap-1.5">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span>
              Partial governance data loaded; unavailable endpoint(s): {partialErrors.join(' · ')}
            </span>
          </span>
          <button
            type="button"
            onClick={fetchAll}
            className="inline-flex items-center gap-1 rounded-lg border border-[#FFA344]/30 px-2.5 py-1 font-semibold hover:bg-[#3F2A1D]"
          >
            <RefreshCw className="h-3 w-3" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {/* Compact Single-Row Summary Strip + Action Bar */}
      <div className="space-y-2.5">
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          <div className="studio-kpi studio-kpi-mint flex items-center justify-between gap-2 rounded-xl px-3 py-2">
            <div className="min-w-0">
              <div className="truncate text-[10.5px] font-medium text-[#9B9A97]">Registered AI</div>
              <div className="font-display text-lg leading-tight font-semibold text-[#F0F0EF] tabular-nums">{registeredCount}</div>
            </div>
            <ShieldCheck className="h-4 w-4 shrink-0 text-[#4DAB9A]" />
          </div>

          <div className="studio-kpi studio-kpi-sky flex items-center justify-between gap-2 rounded-xl px-3 py-2">
            <div className="min-w-0">
              <div className="truncate text-[10.5px] font-medium text-[#9B9A97]">Unregistered (&lt;{effectiveSlaHours}h)</div>
              <div className="flex items-baseline gap-1.5">
                <span className="font-display text-lg leading-tight font-semibold text-[#F0F0EF] tabular-nums">{graceCount}</span>
                {graceTimeLeft && graceCount > 0 && (
                  <span className="truncate text-[10px] text-[#529CCA] tabular-nums">{graceTimeLeft}</span>
                )}
              </div>
            </div>
            <Clock className="h-4 w-4 shrink-0 text-[#529CCA]" />
          </div>

          <div className="studio-kpi studio-kpi-apricot flex items-center justify-between gap-2 rounded-xl px-3 py-2">
            <div className="min-w-0">
              <div className="truncate text-[10.5px] font-medium text-[#9B9A97]">Shadow AI</div>
              <div className="flex items-baseline gap-1.5">
                <span className="font-display text-lg leading-tight font-semibold text-[#F0F0EF] tabular-nums">{shadowCount}</span>
                <span className="truncate text-[10px] text-[#FFA344] tabular-nums">{shadowAgentCount}a/{shadowNonAgentCount}n</span>
              </div>
            </div>
            <ShieldAlert className="h-4 w-4 shrink-0 text-[#FFA344]" />
          </div>

          <div className="studio-kpi studio-kpi-rose flex items-center justify-between gap-2 rounded-xl px-3 py-2">
            <div className="min-w-0">
              <div className="truncate text-[10.5px] font-medium text-[#9B9A97]">Rejected</div>
              <div className="font-display text-lg leading-tight font-semibold text-[#F0F0EF] tabular-nums">{rejectedCount}</div>
            </div>
            <Ban className="h-4 w-4 shrink-0 text-[#FF7369]" />
          </div>

          <div className="studio-kpi flex items-center justify-between gap-2 rounded-xl px-3 py-2">
            <div className="min-w-0">
              <div className="truncate text-[10.5px] font-medium text-[#9B9A97]">Retired</div>
              <div className="font-display text-lg leading-tight font-semibold text-[#F0F0EF] tabular-nums">{retiredCount}</div>
            </div>
            <Archive className="h-4 w-4 shrink-0 text-[#9B9A97]" />
          </div>

          <div
            className={`studio-kpi ${
              overdueCount > 0 ? 'studio-kpi-rose' : 'studio-kpi-mint'
            } flex items-center justify-between gap-2 rounded-xl px-3 py-2`}
          >
            <div className="min-w-0">
              <div className="truncate text-[10.5px] font-medium text-[#9B9A97]">SLA overdue</div>
              <div className="flex items-baseline gap-1.5">
                <span
                  className={`font-display text-lg leading-tight font-semibold tabular-nums ${
                    overdueCount > 0 ? 'text-[#FF7369]' : 'text-[#F0F0EF]'
                  }`}
                >
                  {overdueCount}
                </span>
                <span className={`truncate text-[10px] font-medium ${overdueCount > 0 ? 'text-[#FF7369]' : 'text-[#4DAB9A]'}`}>
                  {overdueCount > 0 ? 'Due' : 'On track'}
                </span>
              </div>
            </div>
            <Clock className={`h-4 w-4 shrink-0 ${overdueCount > 0 ? 'text-[#FF7369]' : 'text-[#4DAB9A]'}`} />
          </div>
        </div>

        {/* Compact Action Strip */}
        <div className="studio-well flex flex-wrap items-center justify-between gap-2 rounded-xl px-3 py-2">
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-[#9B9A97]">
            <span className="font-semibold text-[#E6E6E5]">AI Registry &amp; BOM</span>
            <span className="text-[#6E6D6A]">·</span>
            <span className="font-mono tabular-nums">{methodsCount} methods</span>
            <span className="text-[#6E6D6A]">·</span>
            <span title={`Azure: ${azureSurfacesCount} · AWS: ${awsSurfacesCount} · GCP: ${gcpSurfacesCount}`}>
              {totalSurfacesCount} surfaces
            </span>
            {policyReport?.summary && (
              <>
                <span className="text-[#6E6D6A]">·</span>
                <span className="font-mono text-[#FFA344] tabular-nums">
                  {policyReport.summary.alerts_count ?? 0} policy alerts
                </span>
              </>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                setImportDrawerTab('import')
                setImportDrawerOpen(true)
              }}
              className="inline-flex min-h-[32px] items-center gap-1.5 rounded-lg bg-[#E6E6E5] px-2.5 py-1 text-[11.5px] font-semibold text-[#191919] transition hover:bg-[#F2F2F0]"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Import register</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setImportDrawerTab('manual')
                setImportDrawerOpen(true)
              }}
              className="inline-flex min-h-[32px] items-center gap-1.5 rounded-lg border border-[#4DAB9A]/35 bg-[#1F352E] px-2.5 py-1 text-[11.5px] font-semibold text-[#4DAB9A] transition hover:bg-[#254038]"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Add AI tool</span>
            </button>

            <div className="relative" ref={exportMenuRef}>
              <button
                type="button"
                onClick={() => setExportMenuOpen((v) => !v)}
                disabled={Boolean(exportBusyFormat) || downloadingBom}
                aria-haspopup="menu"
                aria-expanded={exportMenuOpen}
                className="inline-flex min-h-[32px] items-center gap-1.5 rounded-lg border border-white/[0.12] bg-[#252525] px-2.5 py-1 text-[11.5px] font-semibold text-[#E6E6E5] transition hover:border-white/[0.2] hover:bg-[#2F2F2F] disabled:opacity-50"
              >
                {exportBusyFormat || downloadingBom ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-[#529CCA]" />
                ) : (
                  <Download className="h-3.5 w-3.5 text-[#529CCA]" />
                )}
                <span>Export</span>
                <ChevronDown className="h-3 w-3 text-[#9B9A97]" />
              </button>

              {exportMenuOpen && (
                <div
                  role="menu"
                  className="absolute left-0 z-30 mt-1.5 w-56 max-w-[calc(100vw-2rem)] rounded-xl border border-white/[0.12] bg-[#202020] p-1 shadow-xl sm:right-0 sm:left-auto"
                >
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => handleExportRegistry('csv')}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs font-medium text-[#E6E6E5] hover:bg-[#2F2F2F]"
                  >
                    <span>Registry CSV</span>
                    <span className="font-mono text-[10px] text-[#9B9A97]">.csv</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => handleExportRegistry('json')}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs font-medium text-[#E6E6E5] hover:bg-[#2F2F2F]"
                  >
                    <span>Registry JSON</span>
                    <span className="font-mono text-[10px] text-[#9B9A97]">.json</span>
                  </button>
                  <div className="my-1 border-t border-white/[0.08]" />
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setExportMenuOpen(false)
                      handleDownloadBom()
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs font-medium text-[#8AC4E8] hover:bg-[#2F2F2F]"
                  >
                    <span>CycloneDX 1.7 AI-BOM</span>
                    <span className="font-mono text-[10px] text-[#9B9A97]">.json</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setExportMenuOpen(false)
                      handleDownloadAssets()
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs font-medium text-[#4DAB9A] hover:bg-[#2F2F2F]"
                  >
                    <span>Common assets export</span>
                    <span className="font-mono text-[10px] text-[#9B9A97]">.json</span>
                  </button>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => setNotificationsDrawerOpen(true)}
              className="inline-flex min-h-[32px] items-center gap-1.5 rounded-lg border border-white/[0.12] bg-[#252525] px-2.5 py-1 text-[11.5px] font-semibold text-[#E6E6E5] transition hover:border-white/[0.2] hover:bg-[#2F2F2F]"
            >
              <Bell className="h-3.5 w-3.5 text-[#529CCA]" />
              <span>Notifications</span>
            </button>
          </div>
        </div>
      </div>

      <UnifiedRegistryStudio
        adminToken={adminToken}
        runtimeMode={runtimeMode}
        cloudFilter={cloudFilter}
        initialAssetId={initialAssetId}
        onClearInitialAssetId={() => {
          onClearInitialAssetId?.()
          onClearDeepLink?.()
        }}
        onOpenCodeRepo={onOpenCodeRepo}
        onSelectAsset={(assetId) => {
          setLocalSelectedId(assetId)
          onClearInitialAssetId?.()
          onClearDeepLink?.()
        }}
        onMutated={fetchAll}
      />

      {reconciliation?.has_imports && (
        <RegistryReconcilePanel
          defaultExpanded={false}
          reconciliation={reconciliation}
          loading={loading}
          error={reconciliationError}
          adminToken={adminToken}
          onAdminTokenChange={handleAdminTokenChange}
          onMutated={fetchAll}
          onSelectAsset={(assetId) => setLocalSelectedId(assetId)}
          onOpenImport={(tab) => {
            setImportDrawerTab(tab || 'import')
            setImportDrawerOpen(true)
          }}
          cloudFilter={cloudFilter}
        />
      )}

      {/* Main Split Workspace: Left Asset Rail + Right Detail Studio */}
      <div ref={detailPanelRef} className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left Rail */}
        <aside className="studio-card flex flex-col rounded-2xl p-4 lg:col-span-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-[#E6E6E5]">
                AI Asset Inventory
              </h3>
              {cloudFilter && cloudFilter !== 'all' && (
                <span className="rounded-md border border-white/[0.1] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] uppercase text-[#9B9A97]">
                  {cloudFilter}
                </span>
              )}
            </div>
            <span className="font-mono text-[11px] text-[#9B9A97] tabular-nums">
              {filteredItems.length}/{cloudScopedItems.length}
            </span>
          </div>

          {/* Fast Asset Search */}
          <div className="relative mt-2.5">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#6E6D6A]" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search assets, owners, or regions…"
              aria-label="Search AI asset inventory"
              className="w-full rounded-xl border border-white/[0.10] bg-[#191919] py-1.5 pr-7 pl-8 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                aria-label="Clear asset search"
                className="absolute top-1/2 right-2 -translate-y-1/2 text-[#9B9A97] hover:text-[#F0F0EF]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {/* Filter Pills */}
          <div className="studio-well mt-2.5 flex flex-wrap gap-1 rounded-xl p-1">
            {RAIL_FILTERS.map((f) => {
              const active = railFilter === f.key
              const filterLabel =
                f.key === 'GRACE' ? `Unregistered (<${effectiveSlaHours}h)` : f.label
              return (
                <button
                  key={f.key}
                  type="button"
                  onClick={() => setRailFilter(f.key)}
                  className={`rounded-lg px-2 py-1 text-[10.5px] font-medium transition tabular-nums ${
                    active
                      ? 'bg-[#343433] text-[#F0F0EF] shadow-xs'
                      : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                  }`}
                >
                  {filterLabel} ({railCounts[f.key] ?? 0})
                </button>
              )
            })}
          </div>

          {/* Asset Cards */}
          <div className="mt-3 max-h-[70vh] space-y-2.5 overflow-y-auto pr-1">
            {filteredItems.length === 0 ? (
              <div className="studio-well rounded-xl p-6 text-center text-xs text-[#9B9A97]">
                No assets match the selected filter.
              </div>
            ) : (
              filteredItems.map((item) => {
                const isSelected = selectedItem?.assetId === item.assetId
                return (
                  <button
                    key={item.assetId}
                    type="button"
                    onClick={() => handleSelectItem(item)}
                    className={`w-full rounded-xl border p-3 text-left transition ${
                      isSelected
                        ? 'border-[#529CCA]/45 bg-[#252524] shadow-sm'
                        : 'border-white/[0.07] bg-[#191919]/75 hover:border-white/[0.15] hover:bg-[#222221]'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <span
                        className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10px] font-semibold ${
                          item.isAgent
                            ? 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]'
                            : 'border-white/[0.08] bg-[#252525] text-[#9B9A97]'
                        }`}
                      >
                        {item.isAgent ? (
                          <Bot className="h-2.5 w-2.5" />
                        ) : (
                          <Cpu className="h-2.5 w-2.5" />
                        )}
                        <span>{formatAssetTypeLabel(item.assetType, item.isAgent)}</span>
                      </span>

                      <span
                        className={`rounded-full border px-2 py-0.5 font-mono text-[9.5px] font-semibold ${
                          RISK_BADGE[item.riskTier] || RISK_BADGE.GUARDED
                        }`}
                      >
                        {formatRiskTier(item.riskTier)}
                      </span>
                    </div>

                    <div className="mt-2 truncate text-[13px] font-semibold text-[#F0F0EF]">
                      {item.name}
                    </div>

                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      <CloudBadge cloud={item.cloud} />
                      <span
                        className={`rounded-md border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${getGovernanceBadgeStyle(
                          item.rawGovernanceState
                        )}`}
                      >
                        {formatGovernanceState(item.rawGovernanceState, item.slaHours)}
                      </span>

                      {item.governanceState === 'UNREGISTERED_IN_GRACE' && item.graceEndsAt && (
                        <span className="inline-flex items-center gap-1 rounded-md border border-[#529CCA]/30 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#529CCA] tabular-nums">
                          <Clock className="h-2.5 w-2.5" />
                          <span>{formatGraceTimeRemaining(item.graceEndsAt)}</span>
                        </span>
                      )}

                      {(item.securityAlertsCount > 0 || item.sentinelIncidentsCount > 0) && (
                        <span className="inline-flex items-center gap-1 rounded-md border border-[#FF7369]/35 bg-[#3D2222] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#FF7369]">
                          <ShieldAlert className="h-2.5 w-2.5" />
                          <span>
                            {item.securityAlertsCount + item.sentinelIncidentsCount} alert
                            {item.securityAlertsCount + item.sentinelIncidentsCount === 1 ? '' : 's'}
                          </span>
                        </span>
                      )}

                      {item.isSlaOverdue && (
                        <span className="inline-flex items-center gap-1 rounded-md border border-[#FF7369]/35 bg-[#3D2222] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#FF7369]">
                          <Clock className="h-2.5 w-2.5" />
                          <span>Overdue &gt;{item.slaHours}h</span>
                        </span>
                      )}

                      {item.hasIacDrift && (
                        <span
                          className="inline-flex items-center gap-1 rounded-md border border-[#FFA344]/40 bg-[#3F2A1D] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#FFA344]"
                          title={
                            item.iacDriftItems
                              .map((d) => d?.summary || d?.control)
                              .filter(Boolean)
                              .join(' • ') || 'IaC security drift detected'
                          }
                        >
                          <AlertTriangle className="h-2.5 w-2.5" />
                          <span>
                            IaC Drift{item.iacDriftItems.length > 0 ? ` (${item.iacDriftItems.length})` : ''}
                          </span>
                        </span>
                      )}
                    </div>

                    {item.reasonLabel && (
                      <div className="mt-1.5 truncate text-[10.5px] text-[#9B9A97]">
                        {item.reasonLabel}
                      </div>
                    )}

                    <div className="mt-2 flex items-center justify-between gap-2 text-[10.5px] text-[#9B9A97]">
                      <span className="truncate">
                        {item.owner || 'Unassigned owner'}
                      </span>
                      <span className="shrink-0 font-mono tabular-nums">
                        {item.asset?.region_or_location || item.cloud}
                      </span>
                    </div>

                    {item.createdByHint && (
                      <div className="mt-0.5 truncate text-[10px] text-[#6E6D6A]">
                        Created by (hint): {item.createdByHint}
                      </div>
                    )}
                  </button>
                )
              })
            )}
          </div>
        </aside>

        {/* Right Detail Workspace */}
        <section className="studio-card rounded-2xl p-5 lg:col-span-8">
          {!selectedItem ? (
            <div className="py-12 text-center text-xs text-[#9B9A97]">
              Select an AI asset from the inventory rail to inspect its Passport, Common Asset Record, and Runtime Signals.
            </div>
          ) : (
            <div className="space-y-5">
              {/* Selected Asset Header */}
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.08] pb-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-display text-lg font-semibold tracking-[-0.02em] text-[#F0F0EF]">
                      {selectedItem.name}
                    </h2>
                    <CloudBadge cloud={selectedItem.cloud} />
                    <span
                      className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${getGovernanceBadgeStyle(
                        selectedItem.rawGovernanceState
                      )}`}
                    >
                      {formatGovernanceState(selectedItem.rawGovernanceState, selectedItem.slaHours)}
                    </span>
                    {selectedItem.reasonLabel && (
                      <span className="rounded-md border border-white/[0.10] bg-[#252525] px-2 py-0.5 text-[10.5px] font-medium text-[#E6E6E5]">
                        {selectedItem.reasonLabel}
                      </span>
                    )}
                    {selectedItem.governanceState === 'UNREGISTERED_IN_GRACE' &&
                      selectedItem.graceEndsAt && (
                        <span className="inline-flex items-center gap-1 rounded-md border border-[#529CCA]/35 bg-[#1E3244] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#529CCA] tabular-nums">
                          <Clock className="h-3 w-3" />
                          <span>{formatGraceTimeRemaining(selectedItem.graceEndsAt)}</span>
                        </span>
                      )}
                    {selectedItem.isSlaOverdue && (
                      <span className="inline-flex items-center gap-1 rounded-md border border-[#FF7369]/35 bg-[#3D2222] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#FF7369]">
                        <AlertTriangle className="h-3 w-3" />
                        <span>
                          SLA Overdue ({Math.round(selectedItem.registry?.hours_unassigned ?? selectedItem.slaHours)}h unassigned)
                        </span>
                      </span>
                    )}
                    {selectedItem.securityAlertsCount > 0 && (
                      <span className="inline-flex items-center gap-1 rounded-md border border-[#FF7369]/35 bg-[#3D2222] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#FF7369]">
                        <ShieldAlert className="h-3 w-3" />
                        <span>
                          {selectedItem.securityAlertsCount}{' '}
                          {selectedItem.cloud === 'azure' ? 'Defender Alert(s)' : 'Security Alert(s)'}
                        </span>
                      </span>
                    )}
                    {selectedItem.sentinelIncidentsCount > 0 && (
                      <span className="inline-flex items-center gap-1 rounded-md border border-[#FFA344]/35 bg-[#3F2A1D] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#FFA344]">
                        <ShieldAlert className="h-3 w-3" />
                        <span>{selectedItem.sentinelIncidentsCount} Sentinel Incident(s)</span>
                      </span>
                    )}
                    {selectedItem.hasIacDrift && (
                      <span
                        className="inline-flex items-center gap-1 rounded-md border border-[#FFA344]/40 bg-[#3F2A1D] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#FFA344]"
                        title={
                          selectedItem.iacDriftItems
                            .map((d) => d?.summary || d?.control)
                            .filter(Boolean)
                            .join(' • ') || 'IaC security drift detected'
                        }
                      >
                        <AlertTriangle className="h-3 w-3" />
                        <span>
                          IaC Drift{selectedItem.iacDriftItems.length > 0 ? ` (${selectedItem.iacDriftItems.length})` : ''}
                        </span>
                      </span>
                    )}
                    {selectedItem.guardrailsCount > 0 && (
                      <span className="inline-flex items-center gap-1 rounded-md border border-[#4DAB9A]/35 bg-[#1F352E] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#4DAB9A]">
                        <ShieldCheck className="h-3 w-3" />
                        <span>{selectedItem.guardrailsCount} Guardrail(s)</span>
                      </span>
                    )}
                    {(selectedItem.actualCost30d !== null ||
                      typeof selectedItem.passport?.cost?.estimated_daily_cost_usd === 'number') && (
                      <span className="inline-flex items-center gap-1 rounded-md border border-white/[0.12] bg-[#252525] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#E6E6E5] tabular-nums">
                        {selectedItem.actualCost30d !== null
                          ? `30d Actual: ${selectedItem.actualCost30d.toFixed(2)} ${selectedItem.costCurrency}`
                          : `Est: $${Number(selectedItem.passport.cost.estimated_daily_cost_usd).toFixed(2)}/d`}
                      </span>
                    )}
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#9B9A97]">
                    <span>{selectedItem.asset?.asset_id || selectedItem.workloadId}</span>
                    {selectedItem.assetType && (
                      <>
                        <span>·</span>
                        <span className="text-[#E6E6E5]">
                          {formatAssetTypeLabel(selectedItem.assetType, selectedItem.isAgent)}
                        </span>
                      </>
                    )}
                    <span>·</span>
                    <span>
                      {formatAssetType(selectedItem.passport?.classification || 'NON_AGENT_AI_SYSTEM')}
                    </span>
                    {selectedItem.passport?.model?.service_kind && (
                      <>
                        <span>·</span>
                        <span className="text-[#529CCA]">
                          {formatEnumLabel(selectedItem.passport.model.service_kind)}
                        </span>
                      </>
                    )}
                    {selectedItem.passport?.owner?.is_tag_shadow && (
                      <>
                        <span>·</span>
                        <span className="text-[#FFA344]">
                          Missing tags ({(selectedItem.passport.owner.missing_governance_tags || []).join(', ')})
                        </span>
                      </>
                    )}
                    {selectedItem.passport?.risk?.policy_compliance_state && (
                      <>
                        <span>·</span>
                        <span className="text-[#E6E6E5]">
                          Policy: {formatEnumLabel(selectedItem.passport.risk.policy_compliance_state)}
                        </span>
                      </>
                    )}
                    {selectedItem.registry?.iac_matched && (() => {
                      const iacRepo = extractRepoFromIacRef(
                        selectedItem.registry.iac_source || selectedItem.asset?.iac_source,
                        null,
                        selectedItem.registry?.reconciliation_explanation
                      )
                      return (
                        <>
                          <span>·</span>
                          <span className="inline-flex flex-wrap items-center gap-1.5 text-[#4DAB9A]">
                            <span>
                              IaC verified (
                              {typeof selectedItem.registry.iac_source === 'string'
                                ? selectedItem.registry.iac_source
                                : selectedItem.registry.iac_source?.file || 'IaC'}
                              )
                            </span>
                            {iacRepo && onOpenCodeRepo && (
                              <button
                                type="button"
                                onClick={() => onOpenCodeRepo(iacRepo)}
                                className="inline-flex items-center gap-0.5 font-semibold text-[#8AC4E8] underline-offset-2 hover:underline"
                              >
                                <span>Jump to Code &amp; IaC</span>
                                <ArrowUpRight className="h-3 w-3" />
                              </button>
                            )}
                          </span>
                        </>
                      )
                    })()}
                  </div>
                </div>

                {/* Detail Sub-tabs */}
                <div className="studio-well flex flex-wrap items-center gap-1 rounded-xl p-1">
                  {[
                    { key: 'passport', label: 'AI Passport' },
                    { key: 'asset', label: 'Common Asset Record' },
                    { key: 'signals', label: 'Runtime Policy & Signals' },
                  ].map((tab) => {
                    const active = detailTab === tab.key
                    return (
                      <button
                        key={tab.key}
                        type="button"
                        onClick={() => setDetailTab(tab.key)}
                        className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                          active
                            ? 'bg-[#343433] text-[#F0F0EF] shadow-xs'
                            : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                        }`}
                      >
                        {tab.label}
                      </button>
                    )
                  })}
                </div>
              </div>

              {/* SUB-TAB 1: AI PASSPORT */}
              {detailTab === 'passport' && (
                <div className="space-y-4">
                  {/* Interactive Stakeholder Triage Bar */}
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-[#F0F0EF]">
                          <UserCheck className="h-3.5 w-3.5 text-[#4DAB9A]" />
                          <span>Stakeholder Governance Triage ({selectedItem.slaHours}h SLA)</span>
                        </div>
                        <p className="mt-0.5 text-[11px] text-[#9B9A97]">
                          Assign an owner, approve into the AI Registry, reject unapproved workloads, or retire decommissioned ones.
                        </p>
                      </div>
                      {selectedItem.registry?.retired_with_active_traffic && (
                        <span className="rounded-md border border-[#FF7369]/35 bg-[#3D2222] px-2 py-0.5 text-[10.5px] font-semibold text-[#FF7369]">
                          Retired with active traffic detected
                        </span>
                      )}
                    </div>

                    <div className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-center">
                      <div className="flex flex-1 flex-wrap items-center gap-2">
                        <input
                          ref={ownerInputRef}
                          type="text"
                          value={ownerInput}
                          disabled={isDemo}
                          title={isDemo ? DEMO_READONLY_REASON : undefined}
                          onChange={(e) => setOwnerInput(e.target.value)}
                          placeholder="Owner email (required to approve)"
                          aria-label="Assign owner"
                          className="min-w-[180px] flex-1 rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none disabled:cursor-not-allowed disabled:opacity-55"
                        />
                        <input
                          type="text"
                          value={teamInput}
                          disabled={isDemo}
                          title={isDemo ? DEMO_READONLY_REASON : undefined}
                          onChange={(e) => setTeamInput(e.target.value)}
                          placeholder="Team / project"
                          aria-label="Assign team"
                          className="w-36 rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none disabled:cursor-not-allowed disabled:opacity-55"
                        />
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={triageBusy || isDemo}
                          title={isDemo ? DEMO_READONLY_REASON : 'Save owner and team for this workload'}
                          onClick={() => handleTriage('ASSIGN_OWNER')}
                          className="whitespace-nowrap rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-3 py-1.5 text-xs font-semibold text-[#529CCA] transition hover:bg-[#253D52] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          Assign owner
                        </button>
                        <button
                          type="button"
                          disabled={triageBusy || isDemo}
                          title={isDemo ? DEMO_READONLY_REASON : 'Approve this asset into the AI registry'}
                          onClick={() => handleTriage('APPROVE')}
                          className="whitespace-nowrap rounded-lg border border-[#4DAB9A]/35 bg-[#1F352E] px-3 py-1.5 text-xs font-semibold text-[#4DAB9A] transition hover:bg-[#254038] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          Approve asset
                        </button>
                        <button
                          type="button"
                          disabled={triageBusy || isDemo}
                          title={isDemo ? DEMO_READONLY_REASON : 'Reject this asset from the approved registry'}
                          onClick={() => handleTriage('REJECT')}
                          className="whitespace-nowrap rounded-lg border border-[#FF7369]/35 bg-[#3D2222] px-3 py-1.5 text-xs font-semibold text-[#FF7369] transition hover:bg-[#4A2727] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          Reject
                        </button>
                        <button
                          type="button"
                          disabled={triageBusy || isDemo}
                          title={isDemo ? DEMO_READONLY_REASON : 'Mark this workload as retired'}
                          onClick={() => handleTriage('RETIRE')}
                          className="whitespace-nowrap rounded-lg border border-white/[0.12] bg-[#252525] px-3 py-1.5 text-xs font-semibold text-[#E6E6E5] transition hover:border-[#FF7369]/40 hover:text-[#FF7369] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          Retire
                        </button>
                      </div>
                    </div>

                    {isDemo && (
                      <p className="mt-2 text-[11px] text-[#8AC4E8]">
                        {DEMO_READONLY_REASON}
                      </p>
                    )}

                    {selectedItem.createdByHint && (
                      <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-[#9B9A97]">
                        <span className="font-medium text-[#E6E6E5]">Created by (hint):</span>
                        <span className="font-mono text-[#E6E6E5]">{selectedItem.createdByHint}</span>
                        {!selectedItem.owner && (
                          <span className="text-[#6E6D6A]">
                            (hint only, not an assigned owner)
                          </span>
                        )}
                      </div>
                    )}

                    {triageFeedback?.text && (
                      <p
                        className={`mt-2 text-[11px] font-medium ${
                          triageFeedback.tone === 'error'
                            ? 'text-[#FF7369]'
                            : triageFeedback.tone === 'success'
                              ? 'text-[#4DAB9A]'
                              : 'text-[#529CCA]'
                        }`}
                      >
                        {triageFeedback.text}
                      </p>
                    )}
                  </div>

                  {selectedItem.hasIacDrift && (
                    <IacDriftCard
                      items={selectedItem.iacDriftItems}
                      iacSource={selectedItem.registry?.iac_source || selectedItem.asset?.iac_source}
                      reconciliationExplanation={selectedItem.registry?.reconciliation_explanation}
                      onOpenCodeRepo={onOpenCodeRepo}
                    />
                  )}

                  {/* Telemetry Sources */}
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-semibold text-[#9B9A97]">
                      Telemetry Sources:
                    </span>
                    {(selectedItem.passport?.telemetry_sources || []).length === 0 ? (
                      <span className="text-[11px] text-[#6E6D6A]">None recorded</span>
                    ) : (
                      (selectedItem.passport?.telemetry_sources || []).map((src) => {
                        const isMethod = /^[ROCAG]\d{2}$/i.test(String(src || '').trim())
                        const label = isMethod ? formatMethodLabel(src) : src
                        return (
                          <span
                            key={src}
                            title={isMethod ? `${src}: ${label}` : String(src)}
                            className={`rounded-md border px-2 py-0.5 font-mono text-[10.5px] font-medium ${
                              isMethod
                                ? formatMethodTone(src)
                                : 'border-[#529CCA]/25 bg-[#1E3244] text-[#529CCA]'
                            }`}
                          >
                            {isMethod && label !== src ? `${src} · ${label}` : src}
                          </span>
                        )
                      })
                    )}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <PassportExportBar passport={selectedItem.passport} />
                    <CloudBadge cloud={selectedItem.cloud} />
                  </div>

                  {/* 11 Passport Sections in 2-Column Grid */}
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <PassportSectionCard
                      title="1. Owner"
                      icon={UserCheck}
                      accent="text-[#4DAB9A]"
                      data={selectedOwnerSectionData}
                      cloud={selectedItem.cloud}
                    />
                    <PassportSectionCard
                      title="2. Purpose & Autonomy"
                      icon={Sparkles}
                      accent="text-[#FFA344]"
                      data={selectedItem.passport?.purpose_and_autonomy}
                      cloud={selectedItem.cloud}
                    />
                    <PassportSectionCard
                      title="3. Model"
                      icon={Cpu}
                      accent="text-[#529CCA]"
                      data={selectedItem.passport?.model}
                      cloud={selectedItem.cloud}
                    />
                    <PassportSectionCard
                      title="4. Permissions"
                      icon={Lock}
                      accent="text-[#9A6DD7]"
                      data={selectedItem.passport?.permissions}
                      cloud={selectedItem.cloud}
                    />
                    <PassportSectionCard
                      title="5. Tools & MCP"
                      icon={Wrench}
                      accent="text-[#FFA344]"
                      data={selectedItem.passport?.tools_and_mcp}
                      emptyMessage="Not applicable (non-agent AI system)"
                      cloud={selectedItem.cloud}
                    />
                    <PassportSectionCard
                      title="6. Data Access"
                      icon={Database}
                      accent="text-[#529CCA]"
                      data={selectedItem.passport?.data_access}
                      cloud={selectedItem.cloud}
                    />
                    <PassportSectionCard
                      title="7. Context & Memory"
                      icon={Layers}
                      accent="text-[#9A6DD7]"
                      data={selectedItem.passport?.context_and_memory}
                      cloud={selectedItem.cloud}
                    />
                    <PassportSectionCard
                      title="8. Agent Loop"
                      icon={Activity}
                      accent="text-[#FFA344]"
                      data={selectedItem.passport?.agent_loop}
                      cloud={selectedItem.cloud}
                    />
                    <PassportSectionCard
                      title="9. Cost"
                      icon={KeyRound}
                      accent="text-[#4DAB9A]"
                      data={selectedItem.passport?.cost}
                      cloud={selectedItem.cloud}
                    />
                    <PassportSectionCard
                      title="10. Latency"
                      icon={Clock}
                      accent="text-[#529CCA]"
                      data={selectedItem.passport?.latency}
                      cloud={selectedItem.cloud}
                    />
                    <div className="md:col-span-2">
                      <PassportSectionCard
                        title="11. Risk"
                        icon={ShieldAlert}
                        accent="text-[#FF7369]"
                        data={selectedItem.passport?.risk}
                        cloud={selectedItem.cloud}
                      />
                    </div>
                  </div>
                  <PassportV2Sections passport={selectedItem.passport} cloud={selectedItem.cloud} />
                </div>
              )}

              {/* SUB-TAB 2: COMMON ASSET RECORD */}
              {detailTab === 'asset' && selectedItem.asset && (
                <div className="space-y-4">
                  {/* Redaction & Provenance Summary Banner */}
                  <div className="studio-well flex flex-wrap items-center justify-between gap-3 rounded-xl px-4 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center gap-1.5 rounded-md border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 text-[11px] font-semibold text-[#4DAB9A]">
                        <ShieldCheck className="h-3.5 w-3.5" />
                        <span>
                          {selectedItem.asset.redaction_applied !== false
                            ? 'Redaction Verified'
                            : 'Redaction Pending'}
                        </span>
                      </span>
                      <span className="font-mono text-[11px] text-[#E6E6E5] tabular-nums">
                        {selectedItem.asset.redacted_items_count ?? 0} sensitive items redacted
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[11px] text-[#9B9A97]">Methods:</span>
                      <MethodBadges methods={selectedItem.asset.collected_by} />
                      <ConfidenceBadge confidence={selectedItem.asset.confidence} />
                    </div>
                  </div>

                  <AssetGroupCard
                    title="Identity"
                    icon={Fingerprint}
                    cloud={selectedItem.cloud}
                    fieldEvidence={selectedItem.asset.field_evidence}
                    fields={[
                      { key: 'asset_id', evidenceKey: 'identity', label: 'Asset ID', value: selectedItem.asset.asset_id },
                      { key: 'asset_type', evidenceKey: 'identity', label: 'Asset Type', value: selectedItem.asset.asset_type },
                      { key: 'platform', evidenceKey: 'identity', label: 'Platform', value: selectedItem.asset.platform },
                      { key: 'tenant_ref', evidenceKey: 'identity', label: 'Tenant / Scope Ref', value: selectedItem.asset.tenant_ref },
                      { key: 'name', evidenceKey: 'identity', label: 'Workload Name', value: selectedItem.asset.name },
                    ]}
                  />

                  <AssetGroupCard
                    title="Ownership"
                    icon={UserCheck}
                    cloud={selectedItem.cloud}
                    fieldEvidence={selectedItem.asset.field_evidence}
                    fields={[
                      {
                        key: 'owner',
                        evidenceKey: 'ownership',
                        label: 'Owner',
                        value: selectedItem.registry ? selectedItem.owner || null : selectedItem.asset.owner,
                      },
                      ...(selectedItem.createdByHint
                        ? [
                            {
                              key: 'created_by_hint',
                              evidenceKey: 'ownership',
                              label: 'Created by (hint)',
                              value: selectedItem.createdByHint,
                            },
                          ]
                        : []),
                      {
                        key: 'team_or_project',
                        evidenceKey: 'ownership',
                        label: 'Team or Project',
                        value: selectedItem.asset.team_or_project,
                      },
                    ]}
                  />

                  <AssetGroupCard
                    title="Lifecycle"
                    icon={Clock}
                    cloud={selectedItem.cloud}
                    fieldEvidence={selectedItem.asset.field_evidence}
                    fields={[
                      { key: 'created_at', evidenceKey: 'lifecycle', label: 'Created At', value: selectedItem.asset.created_at },
                      { key: 'updated_at', evidenceKey: 'lifecycle', label: 'Updated At', value: selectedItem.asset.updated_at },
                      { key: 'status', evidenceKey: 'lifecycle', label: 'Status', value: selectedItem.asset.status },
                      { key: 'last_activity', evidenceKey: 'lifecycle', label: 'Last Activity', value: selectedItem.asset.last_activity },
                    ]}
                  />

                  <AssetGroupCard
                    title="AI Content"
                    icon={Cpu}
                    cloud={selectedItem.cloud}
                    fieldEvidence={selectedItem.asset.field_evidence}
                    fields={[
                      { key: 'models', evidenceKey: 'models', label: 'Models', value: selectedItem.asset.models },
                      { key: 'tools', evidenceKey: 'tools', label: 'Tools', value: selectedItem.asset.tools },
                      { key: 'mcp_servers', evidenceKey: 'tools', label: 'MCP Servers', value: selectedItem.asset.mcp_servers },
                      {
                        key: 'knowledge_sources',
                        evidenceKey: 'access',
                        label: 'Knowledge Sources',
                        value: selectedItem.asset.knowledge_sources,
                      },
                      {
                        key: 'prompts_ref',
                        evidenceKey: 'logging',
                        label: 'Prompts Reference',
                        value: selectedItem.asset.prompts_ref,
                        highlightHash: true,
                      },
                    ]}
                  />

                  <AssetGroupCard
                    title="Access"
                    icon={Lock}
                    cloud={selectedItem.cloud}
                    fieldEvidence={selectedItem.asset.field_evidence}
                    fields={[
                      {
                        key: 'credential_refs',
                        evidenceKey: 'access',
                        label: 'Credential References',
                        value: selectedItem.asset.credential_refs,
                      },
                      {
                        key: 'embedded_secret_flag',
                        evidenceKey: 'access',
                        label: 'Embedded Secret Flag',
                        value: selectedItem.asset.embedded_secret_flag,
                      },
                      {
                        key: 'embedded_secret_locations',
                        evidenceKey: 'access',
                        label: 'Embedded Secret Locations',
                        value: selectedItem.asset.embedded_secret_locations,
                      },
                      { key: 'data_reach', evidenceKey: 'access', label: 'Data Reach', value: selectedItem.asset.data_reach },
                      { key: 'exposure', evidenceKey: 'network', label: 'Exposure', value: selectedItem.asset.exposure },
                    ]}
                  />

                  <AssetGroupCard
                    title="Cloud"
                    icon={Network}
                    cloud={selectedItem.cloud}
                    fieldEvidence={selectedItem.asset.field_evidence}
                    fields={[
                      {
                        key: 'region_or_location',
                        evidenceKey: 'identity',
                        label: 'Region or Location',
                        value: selectedItem.asset.region_or_location,
                      },
                      {
                        key: 'network_placement',
                        evidenceKey: 'network',
                        label: 'Network Placement',
                        value: selectedItem.asset.network_placement,
                      },
                      {
                        key: 'guardrails_attached',
                        evidenceKey: 'models',
                        label: 'Guardrails Attached',
                        value: selectedItem.asset.guardrails_attached,
                      },
                      {
                        key: 'invocation_logging',
                        evidenceKey: 'logging',
                        label: 'Invocation Logging',
                        value: selectedItem.asset.invocation_logging,
                      },
                      { key: 'iac_source', evidenceKey: 'iac_source', label: 'IaC Source', value: selectedItem.asset.iac_source },
                    ]}
                  />

                  {selectedItem.hasIacDrift && (
                    <IacDriftCard
                      items={selectedItem.iacDriftItems}
                      iacSource={selectedItem.registry?.iac_source || selectedItem.asset?.iac_source}
                      reconciliationExplanation={selectedItem.registry?.reconciliation_explanation}
                      onOpenCodeRepo={onOpenCodeRepo}
                    />
                  )}

                  <AssetGroupCard
                    title="Cost, Alerts & Guardrails"
                    icon={ShieldAlert}
                    cloud={selectedItem.cloud}
                    fieldEvidence={selectedItem.asset.field_evidence}
                    fields={[
                      {
                        key: 'actual_cost_30d',
                        evidenceKey: 'identity',
                        label: 'Actual Spend (30d)',
                        value:
                          typeof selectedItem.asset.actual_cost_30d === 'number'
                            ? `${selectedItem.asset.actual_cost_30d.toFixed(2)} ${selectedItem.asset.cost_currency || 'USD'}${
                                selectedItem.asset.cost_source ? ` (${formatEnumLabel(selectedItem.asset.cost_source)})` : ''
                              }`
                            : null,
                      },
                      {
                        key: 'estimated_daily_cost_usd',
                        evidenceKey: 'identity',
                        label: 'Estimated Daily Cost',
                        value:
                          typeof selectedItem.passport?.cost?.estimated_daily_cost_usd === 'number'
                            ? `$${Number(selectedItem.passport.cost.estimated_daily_cost_usd).toFixed(2)} / day`
                            : null,
                      },
                      {
                        key: 'security_alerts',
                        evidenceKey: 'logging',
                        label: selectedItem.cloud === 'azure' ? 'Defender Security Alerts' : 'Security Alerts',
                        value: selectedItem.asset.security_alerts || [],
                      },
                      ...(selectedItem.cloud === 'azure' || (selectedItem.asset.sentinel_incidents || []).length > 0
                        ? [
                            {
                              key: 'sentinel_incidents',
                              evidenceKey: 'logging',
                              label: 'Sentinel Incidents',
                              value: selectedItem.asset.sentinel_incidents || [],
                            },
                          ]
                        : []),
                      {
                        key: 'guardrails_attached',
                        evidenceKey: 'models',
                        label: selectedItem.cloud === 'azure' ? 'Guardrails & APIM Policies' : 'Guardrails & Policies',
                        value: selectedItem.asset.guardrails_attached || [],
                      },
                    ]}
                  />

                  <AssetGroupCard
                    title="Evidence & Endpoint Schema Parity"
                    icon={ShieldCheck}
                    cloud={selectedItem.cloud}
                    fieldEvidence={selectedItem.asset.field_evidence}
                    fields={[
                      { key: 'collected_by', label: 'Collected By (Methods)', value: selectedItem.asset.collected_by },
                      { key: 'collected_at', label: 'Collected At', value: selectedItem.asset.collected_at },
                      { key: 'confidence', label: 'Overall Confidence', value: selectedItem.asset.confidence },
                      { key: 'redaction_applied', label: 'Redaction Applied', value: selectedItem.asset.redaction_applied },
                      {
                        key: 'redacted_items_count',
                        label: 'Redacted Items Count',
                        value: selectedItem.asset.redacted_items_count,
                      },
                      { key: 'change_event', label: 'Change Event', value: selectedItem.asset.change_event },
                    ]}
                  />
                </div>
              )}

              {detailTab === 'asset' && !selectedItem.asset && (
                <div className="studio-well rounded-xl p-6 text-center text-xs text-[#9B9A97]">
                  Common Asset Record unavailable for this workload.
                </div>
              )}

              {/* SUB-TAB 3: RUNTIME POLICY & SIGNALS */}
              {detailTab === 'signals' && (
                <div className="space-y-4">
                  {/* Policy Mode Selector + Collapsible YAML Editor */}
                  <div className="studio-well space-y-3 rounded-xl p-4">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex items-center gap-2">
                        <Sliders className="h-4 w-4 text-[#9A6DD7]" />
                        <div>
                          <h4 className="text-xs font-semibold text-[#F0F0EF]">
                            Policy-as-Code Evaluation Mode
                          </h4>
                          <p className="text-[11px] text-[#9B9A97]">
                            Evaluate runtime behavior against OWASP/MITRE defaults, custom client YAML, or merged policy.
                          </p>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1 rounded-xl border border-white/[0.08] bg-[#191919] p-1">
                        {POLICY_MODES.map((m) => {
                          const active = policyMode === m.key
                          return (
                            <button
                              key={m.key}
                              type="button"
                              onClick={() => setPolicyMode(m.key)}
                              className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                                active
                                  ? 'bg-[#343433] text-[#F0F0EF]'
                                  : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                              }`}
                            >
                              {m.label}
                            </button>
                          )
                        })}
                      </div>
                    </div>

                    {/* Collapsible YAML Policy Editor */}
                    <div className="border-t border-white/[0.06] pt-2.5">
                      <button
                        type="button"
                        onClick={() => setYamlOpen((v) => !v)}
                        className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#E6E6E5] hover:text-[#FFA344]"
                      >
                        {yamlOpen ? (
                          <ChevronDown className="h-3.5 w-3.5" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5" />
                        )}
                        <FileCode2 className="h-3.5 w-3.5 text-[#FFA344]" />
                        <span>Client Policy YAML Editor</span>
                      </button>

                      {yamlOpen && (
                        <div className="mt-3 space-y-2.5">
                          <textarea
                            value={yamlText}
                            onChange={(e) => setYamlText(e.target.value)}
                            rows={8}
                            spellCheck={false}
                            aria-label="Client YAML policy specification"
                            className="w-full rounded-xl border border-white/[0.10] bg-[#141414] p-3 font-mono text-[11.5px] leading-relaxed text-[#E6E6E5] focus:border-[#9A6DD7]/60 focus:outline-none"
                          />
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-[11px] text-[#9B9A97]">
                              Submits to <code className="text-[#E6E6E5]">POST /api/policies/evaluate</code> in{' '}
                              <code className="text-[#FFA344]">{policyMode}</code> mode.
                            </span>
                            <button
                              type="button"
                              onClick={handleEvaluateYaml}
                              disabled={policyBusy}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-[#E6E6E5] px-3 py-1.5 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
                            >
                              {policyBusy ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              ) : (
                                <Code2 className="h-3.5 w-3.5" />
                              )}
                              <span>Evaluate Policy</span>
                            </button>
                          </div>
                          {policyError && (
                            <p className="text-[11px] text-[#FF7369]">{policyError}</p>
                          )}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Learned Baseline Indicator */}
                  <div className="studio-well flex flex-wrap items-center justify-between gap-3 rounded-xl px-4 py-3">
                    <div className="flex items-center gap-2.5">
                      <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#4DAB9A]/25 bg-[#1F352E]">
                        <Activity className="h-4 w-4 text-[#4DAB9A]" />
                      </span>
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-semibold text-[#F0F0EF]">
                            Learned Behavioral Baseline
                          </span>
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold uppercase ${
                              selectedPolicyWorkload?.baseline?.baseline_status === 'learned'
                                ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                                : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                            }`}
                          >
                            {formatEnumLabel(selectedPolicyWorkload?.baseline?.baseline_status || 'cold_start')}
                          </span>
                        </div>
                        <div className="text-[11px] text-[#9B9A97]">
                          {selectedPolicyWorkload?.baseline
                            ? `Calibrated across ${
                                selectedPolicyWorkload.baseline.samples_count ??
                                selectedPolicyWorkload.baseline.sample_count ??
                                0
                              } historical scan snapshot(s)`
                            : `Org-wide baselines active (${policyReport?.summary?.learned_baselines_count ?? 0} workloads profiled)`}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums">
                      {selectedPolicyWorkload?.baseline && (
                        <>
                          <span className="rounded-md border border-white/[0.08] bg-[#252525] px-2 py-0.5 text-[#E6E6E5]">
                            Avg Tokens: {formatScalarValue(selectedPolicyWorkload.baseline.avg_tokens_24h)}
                          </span>
                          <span className="rounded-md border border-white/[0.08] bg-[#252525] px-2 py-0.5 text-[#E6E6E5]">
                            Avg Spans: {formatScalarValue(selectedPolicyWorkload.baseline.avg_span_depth)}
                          </span>
                          <span className="rounded-md border border-white/[0.08] bg-[#252525] px-2 py-0.5 text-[#E6E6E5]">
                            Avg Latency: {formatScalarValue(selectedPolicyWorkload.baseline.avg_duration_ms)}ms
                          </span>
                        </>
                      )}
                    </div>
                  </div>

                  {/* 6 Runtime Signal Cards */}
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    {resolvedSignals.map((sig) => (
                      <div
                        key={sig.key}
                        className={`rounded-xl border p-3.5 ${
                          sig.triggered
                            ? 'border-[#FF7369]/30 bg-[#2A1D1E]/70'
                            : 'border-white/[0.08] bg-[#151515]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-[#F0F0EF]">{sig.label}</span>
                          <span
                            className={`rounded-full border px-2 py-0.5 font-mono text-[9.5px] font-semibold ${
                              sig.triggered
                                ? RISK_BADGE[sig.severity] || RISK_BADGE.HIGH
                                : 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                            }`}
                          >
                            {sig.triggered ? `${sig.severity} ALERT` : 'NOMINAL'}
                          </span>
                        </div>
                        <p className="mt-1.5 text-[11.5px] leading-snug text-[#9B9A97]">
                          {sig.detail}
                        </p>
                        {sig.evidence && (
                          <div className="mt-1.5 truncate font-mono text-[10px] text-[#6E6D6A]" title={sig.evidence}>
                            {sig.evidence}
                          </div>
                        )}
                        {(sig.owasp?.length > 0 || sig.mitre?.length > 0) && (
                          <div className="mt-2 flex flex-wrap gap-1">
                            {sig.owasp.map((id) => (
                              <span
                                key={id}
                                className="rounded border border-[#9A6DD7]/25 bg-[#312442] px-1.5 py-0.5 font-mono text-[9.5px] text-[#9A6DD7]"
                              >
                                {id}
                              </span>
                            ))}
                            {sig.mitre.map((id) => (
                              <span
                                key={id}
                                className="rounded border border-[#529CCA]/25 bg-[#1E3244] px-1.5 py-0.5 font-mono text-[9.5px] text-[#529CCA]"
                              >
                                {id}
                              </span>
                            ))}
                          </div>
                        )}
                        {(sig.baseline !== null || sig.observed !== null) && (
                          <div className="mt-2 flex flex-wrap gap-2 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
                            {sig.baseline !== null && (
                              <span className="rounded bg-[#252525] px-1.5 py-0.5">
                                baseline: {formatScalarValue(sig.baseline)}
                              </span>
                            )}
                            {sig.observed !== null && (
                              <span className="rounded bg-[#252525] px-1.5 py-0.5">
                                observed: {formatScalarValue(sig.observed)}
                              </span>
                            )}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>

                  {/* Advisory Actions */}
                  <div className="studio-well rounded-xl p-4">
                    <div className="mb-2.5 flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <CheckCircle2 className="h-3.5 w-3.5 text-[#529CCA]" />
                        <h4 className="text-xs font-semibold text-[#F0F0EF]">
                          Advisory Policy Actions
                        </h4>
                      </div>
                      <span className="rounded border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-mono text-[10px] text-[#9B9A97]">
                        Read-only / Advisory
                      </span>
                    </div>

                    {selectedAlerts.length === 0 ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#9B9A97]">
                        <span>No active policy alerts for {selectedItem.name}.</span>
                        <button
                          type="button"
                          onClick={() => handleTriage('FLAG_SHADOW')}
                          disabled={triageBusy}
                          className="rounded-lg border border-white/[0.12] bg-[#252525] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] hover:border-[#FFA344]/40 hover:text-[#FFA344]"
                        >
                          Flag for Shadow Review
                        </button>
                      </div>
                    ) : (
                      <div className="space-y-2.5">
                        {selectedAlerts.map((alert, idx) => {
                          const actions = Array.isArray(alert.ready_actions) ? alert.ready_actions : []
                          return (
                            <div
                              key={`${alert.signal || alert.rule_id || idx}`}
                              className="rounded-lg border border-white/[0.08] bg-[#191919] p-3"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="text-xs font-semibold text-[#F0F0EF]">
                                  {alert.title || formatEnumLabel(alert.signal) || 'Runtime Policy Alert'}
                                </span>
                                <span
                                  className={`rounded-full border px-2 py-0.5 font-mono text-[9.5px] font-semibold ${
                                    RISK_BADGE[String(alert.severity || 'HIGH').toUpperCase()] ||
                                    RISK_BADGE.HIGH
                                  }`}
                                >
                                  {formatEnumLabel(alert.severity || 'HIGH')}
                                </span>
                              </div>
                              {alert.detail && (
                                <p className="mt-1 text-[11.5px] text-[#9B9A97]">{alert.detail}</p>
                              )}
                              {actions.length > 0 && (
                                <div className="mt-2.5 flex flex-wrap gap-2">
                                  {actions.map((act, actIdx) => {
                                    const actionId = `${idx}-${actIdx}`
                                    const cmdText = act.command || act.cli || act.description || act.label || ''
                                    return (
                                      <button
                                        key={actionId}
                                        type="button"
                                        onClick={() => handleCopyText(actionId, cmdText)}
                                        className="inline-flex items-center gap-1.5 rounded-lg border border-[#529CCA]/30 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#529CCA] transition hover:bg-[#253D52]"
                                      >
                                        {copiedActionId === actionId ? (
                                          <>
                                            <Check className="h-3 w-3 text-[#4DAB9A]" />
                                            <span className="text-[#4DAB9A]">Copied action</span>
                                          </>
                                        ) : (
                                          <>
                                            <Copy className="h-3 w-3" />
                                            <span>{act.label || act.action || 'Copy Advisory Command'}</span>
                                          </>
                                        )}
                                      </button>
                                    )
                                  })}
                                </div>
                              )}
                            </div>
                          )
                        })}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      <RegistryImportDrawer
        open={importDrawerOpen}
        initialTab={importDrawerTab}
        onClose={() => setImportDrawerOpen(false)}
        adminToken={adminToken}
        onAdminTokenChange={handleAdminTokenChange}
        onMutated={fetchAll}
        runtimeMode={runtimeMode}
      />

      <NotificationsDrawer
        open={notificationsDrawerOpen}
        onClose={() => setNotificationsDrawerOpen(false)}
        adminToken={adminToken}
        onAdminTokenChange={handleAdminTokenChange}
        runtimeMode={runtimeMode}
      />
    </div>
  )
}
