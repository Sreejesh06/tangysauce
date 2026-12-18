import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Clock,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Mail,
  MessageSquare,
  RefreshCw,
  Save,
  Send,
  Webhook,
  X,
} from 'lucide-react'
import { StatusPill } from '../shared/ui'

const REGISTRY_TOKEN_SESSION_KEY = 'truvan.registryAdminToken'

const CHANNEL_ORDER = [
  { name: 'slack', label: 'Slack', icon: MessageSquare },
  { name: 'teams', label: 'Teams', icon: MessageSquare },
  { name: 'webhook', label: 'Webhook', icon: Webhook },
  { name: 'email', label: 'Email', icon: Mail },
]

const CHANNEL_LABELS = {
  slack: 'Slack',
  teams: 'Teams',
  webhook: 'Webhook',
  email: 'Email',
}

const TRIGGER_DEFINITIONS = [
  {
    key: 'NEW_UNREGISTERED',
    label: 'New unregistered AI',
    severity: 'info',
    description: 'First time an unregistered AI workload is discovered in its grace window.',
  },
  {
    key: 'GRACE_EXPIRED',
    label: 'Grace expired (Shadow AI)',
    severity: 'high',
    description: '72 hours passed and nobody claimed this AI workload.',
  },
  {
    key: 'RETIRED_OR_REJECTED_ACTIVE',
    label: 'Retired or rejected still active',
    severity: 'high',
    description: 'A retired or rejected AI workload still has active traffic or contradicts its declared status.',
  },
  {
    key: 'POSSIBLY_RETIRED',
    label: 'Possibly retired',
    severity: 'warning',
    description: 'A registered AI tool was not observed across recent cloud scans.',
  },
  {
    key: 'APPROVED_DRIFT',
    label: 'Approved workload drift',
    severity: 'warning',
    description: 'A registered AI workload drifted from its declared owner, status, or configuration.',
  },
]

const TRIGGER_META_MAP = Object.fromEntries(TRIGGER_DEFINITIONS.map((t) => [t.key, t]))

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

async function extractErrorDetail(res) {
  let raw = ''
  try {
    raw = await res.text()
  } catch {
    return `HTTP ${res.status}`
  }
  const trimmed = String(raw || '').trim()
  if (trimmed) {
    try {
      const parsed = JSON.parse(trimmed)
      if (typeof parsed?.detail === 'string' && parsed.detail.trim()) return parsed.detail.trim()
      if (Array.isArray(parsed?.detail) && parsed.detail.length > 0) {
        const joined = parsed.detail
          .map((item) => {
            if (typeof item === 'string') return item
            const loc = Array.isArray(item?.loc) ? item.loc.join('.') : ''
            const msg = item?.msg || JSON.stringify(item)
            return loc ? `${loc}: ${msg}` : msg
          })
          .filter(Boolean)
          .join('; ')
        if (joined) return joined
      }
      if (typeof parsed?.error === 'string' && parsed.error.trim()) return parsed.error.trim()
      if (typeof parsed?.message === 'string' && parsed.message.trim()) return parsed.message.trim()
    } catch {
      return trimmed.slice(0, 260)
    }
  }
  return `HTTP ${res.status}`
}

function buildAdminHeaders(adminToken) {
  const headers = { 'Content-Type': 'application/json' }
  const token = String(adminToken || '').trim()
  if (token) {
    headers['X-Registry-Admin-Token'] = token
  }
  return headers
}

function formatTimestamp(iso) {
  if (!iso) return '—'
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return String(iso)
  try {
    return new Date(ms).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    })
  } catch {
    return String(iso)
  }
}

function formatChannelName(name) {
  const key = String(name || '').toLowerCase()
  return CHANNEL_LABELS[key] || String(name || 'Unknown')
}

function formatTriggerLabel(trigger) {
  const key = String(trigger || '')
  if (TRIGGER_META_MAP[key]?.label) return TRIGGER_META_MAP[key].label
  return key
    .toLowerCase()
    .split('_')
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ')
}

function getSeverityMeta(severity, trigger) {
  const raw = String(severity || TRIGGER_META_MAP[trigger]?.severity || 'info').toLowerCase()
  if (raw === 'high' || raw === 'critical') {
    return { state: 'high', label: 'High' }
  }
  if (raw === 'warning' || raw === 'warn' || raw === 'medium') {
    return { state: 'warning', label: 'Warning' }
  }
  return { state: 'built', label: 'Info' }
}

function getEventStatusMeta(status) {
  const key = String(status || '').toLowerCase()
  switch (key) {
    case 'sent':
      return { state: 'on', label: 'Sent' }
    case 'failed':
    case 'error':
      return { state: 'failed', label: 'Failed' }
    case 'suppressed_demo':
      return { state: 'built', label: 'Would send in demo' }
    case 'cooldown':
      return { state: 'warning', label: 'Cooldown' }
    case 'disabled':
      return { state: 'disabled', label: 'Disabled' }
    default:
      return { state: 'pending', label: key ? key.replace(/_/g, ' ') : 'Pending' }
  }
}

function formatTestResultMessage(result) {
  const statusKey = String(result?.status || '').toLowerCase()
  if (statusKey === 'sent') return 'Test notification sent.'
  if (statusKey === 'suppressed_demo') return 'Would send in demo (nothing sent).'
  if (statusKey === 'failed') {
    return result?.error ? `Failed: ${result.error}` : 'Test delivery failed.'
  }
  if (statusKey === 'disabled') {
    return result?.error || 'Notifications are disabled.'
  }
  return result?.error || (statusKey ? `Result: ${statusKey.replace(/_/g, ' ')}` : 'Completed.')
}

function normalizeTriggersMap(rawTriggers) {
  const next = {}
  for (const def of TRIGGER_DEFINITIONS) {
    next[def.key] = rawTriggers && def.key in rawTriggers ? Boolean(rawTriggers[def.key]) : true
  }
  if (rawTriggers && typeof rawTriggers === 'object') {
    for (const [k, v] of Object.entries(rawTriggers)) {
      if (!(k in next)) {
        next[k] = Boolean(v)
      }
    }
  }
  return next
}

export default function NotificationsDrawer({
  open,
  onClose,
  adminToken: adminTokenProp,
  onAdminTokenChange,
  runtimeMode,
}) {
  const [localAdminToken, setLocalAdminToken] = useState(() => readSessionAdminToken())
  const adminToken = adminTokenProp !== undefined ? adminTokenProp : localAdminToken

  const handleTokenChange = useCallback(
    (next) => {
      if (onAdminTokenChange) {
        onAdminTokenChange(next)
      } else {
        setLocalAdminToken(next)
        writeSessionAdminToken(next)
      }
    },
    [onAdminTokenChange]
  )

  const [actor, setActor] = useState('studio-reviewer')
  const [showToken, setShowToken] = useState(false)
  const [tokenPrompted, setTokenPrompted] = useState(false)
  const tokenInputRef = useRef(null)

  const [statusData, setStatusData] = useState(null)
  const [statusLoading, setStatusLoading] = useState(false)
  const [statusError, setStatusError] = useState('')

  const [draftTriggers, setDraftTriggers] = useState(() => normalizeTriggersMap(null))
  const [savingTriggers, setSavingTriggers] = useState(false)
  const [triggersError, setTriggersError] = useState('')
  const [triggersSuccess, setTriggersSuccess] = useState('')

  const [testingChannel, setTestingChannel] = useState('')
  const [testResults, setTestResults] = useState({})

  const [events, setEvents] = useState([])
  const [eventsLoading, setEventsLoading] = useState(false)
  const [eventsError, setEventsError] = useState('')

  const statusAbortRef = useRef(null)
  const eventsAbortRef = useRef(null)

  const fetchStatus = useCallback(async () => {
    if (statusAbortRef.current) statusAbortRef.current.abort()
    const controller = new AbortController()
    statusAbortRef.current = controller
    setStatusLoading(true)
    setStatusError('')
    try {
      const res = await fetch('/api/notifications/status', { signal: controller.signal })
      if (!res.ok) {
        const msg = await extractErrorDetail(res)
        throw new Error(msg)
      }
      const data = await res.json()
      if (!controller.signal.aborted) {
        setStatusData(data)
        setDraftTriggers(normalizeTriggersMap(data?.triggers))
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return
      setStatusError(err?.message || 'Unable to load notification status.')
    } finally {
      if (!controller.signal.aborted) setStatusLoading(false)
    }
  }, [])

  const fetchEvents = useCallback(async () => {
    if (eventsAbortRef.current) eventsAbortRef.current.abort()
    const controller = new AbortController()
    eventsAbortRef.current = controller
    setEventsLoading(true)
    setEventsError('')
    try {
      const res = await fetch('/api/notifications/events?limit=100', { signal: controller.signal })
      if (!res.ok) {
        const msg = await extractErrorDetail(res)
        throw new Error(msg)
      }
      const data = await res.json()
      if (!controller.signal.aborted) {
        const list = Array.isArray(data?.events) ? data.events : Array.isArray(data) ? data : []
        setEvents(list)
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return
      setEventsError(err?.message || 'Unable to load recent notification events.')
    } finally {
      if (!controller.signal.aborted) setEventsLoading(false)
    }
  }, [])

  const refreshAll = useCallback(() => {
    fetchStatus()
    fetchEvents()
  }, [fetchStatus, fetchEvents])

  useEffect(() => {
    if (open) {
      setTokenPrompted(false)
      setTriggersError('')
      setTriggersSuccess('')
      refreshAll()
    }
    return () => {
      if (statusAbortRef.current) {
        statusAbortRef.current.abort()
        statusAbortRef.current = null
      }
      if (eventsAbortRef.current) {
        eventsAbortRef.current.abort()
        eventsAbortRef.current = null
      }
    }
  }, [open, refreshAll])

  useEffect(() => {
    if (!open) return
    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        onClose?.()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, onClose])

  const channels = useMemo(() => {
    const incoming = Array.isArray(statusData?.channels) ? statusData.channels : []
    const byName = new Map()
    for (const ch of incoming) {
      if (ch?.name) {
        byName.set(String(ch.name).toLowerCase(), Boolean(ch.configured))
      }
    }
    const base = CHANNEL_ORDER.map((meta) => ({
      ...meta,
      configured: byName.has(meta.name) ? byName.get(meta.name) : false,
    }))
    for (const [name, configured] of byName.entries()) {
      if (!CHANNEL_ORDER.some((c) => c.name === name)) {
        base.push({
          name,
          label: formatChannelName(name),
          icon: Bell,
          configured,
        })
      }
    }
    return base
  }, [statusData])

  const triggerRows = useMemo(() => {
    const base = TRIGGER_DEFINITIONS.map((def) => ({
      ...def,
      enabled: Boolean(draftTriggers[def.key]),
    }))
    for (const key of Object.keys(draftTriggers)) {
      if (!TRIGGER_META_MAP[key]) {
        base.push({
          key,
          label: formatTriggerLabel(key),
          severity: 'info',
          description: 'Governance notification trigger.',
          enabled: Boolean(draftTriggers[key]),
        })
      }
    }
    return base
  }, [draftTriggers])

  const serverTriggers = useMemo(
    () => normalizeTriggersMap(statusData?.triggers),
    [statusData?.triggers]
  )

  const triggersDirty = useMemo(() => {
    if (!statusData) return false
    const allKeys = new Set([...Object.keys(serverTriggers), ...Object.keys(draftTriggers)])
    for (const key of allKeys) {
      if (Boolean(serverTriggers[key]) !== Boolean(draftTriggers[key])) {
        return true
      }
    }
    return false
  }, [statusData, serverTriggers, draftTriggers])

  const handleToggleTrigger = (key) => {
    setTriggersError('')
    setTriggersSuccess('')
    setDraftTriggers((prev) => ({
      ...prev,
      [key]: !prev[key],
    }))
  }

  const handleSaveTriggers = async () => {
    setSavingTriggers(true)
    setTriggersError('')
    setTriggersSuccess('')
    try {
      const res = await fetch('/api/notifications/triggers', {
        method: 'PUT',
        headers: buildAdminHeaders(adminToken),
        body: JSON.stringify({
          triggers: draftTriggers,
          actor: actor.trim() || 'studio-reviewer',
        }),
      })
      if (!res.ok) {
        const detail = await extractErrorDetail(res)
        setTriggersError(
          res.status === 403 || res.status === 422 ? `HTTP ${res.status}: ${detail}` : detail
        )
        if (res.status === 403) {
          setTokenPrompted(true)
          tokenInputRef.current?.focus()
        }
        return
      }
      const updated = await res.json()
      setStatusData(updated)
      setDraftTriggers(normalizeTriggersMap(updated?.triggers))
      setTriggersSuccess('Trigger preferences saved.')
    } catch (err) {
      setTriggersError(err?.message || 'Failed to save trigger settings.')
    } finally {
      setSavingTriggers(false)
    }
  }

  const handleSendTest = async (channelName) => {
    setTestingChannel(channelName)
    setTestResults((prev) => ({
      ...prev,
      [channelName]: { loading: true },
    }))
    try {
      const res = await fetch('/api/notifications/test', {
        method: 'POST',
        headers: buildAdminHeaders(adminToken),
        body: JSON.stringify({
          channel: channelName,
          actor: actor.trim() || 'studio-reviewer',
        }),
      })
      if (!res.ok) {
        const detail = await extractErrorDetail(res)
        const formatted =
          res.status === 403 || res.status === 422 ? `HTTP ${res.status}: ${detail}` : detail
        setTestResults((prev) => ({
          ...prev,
          [channelName]: {
            loading: false,
            status: 'failed',
            error: formatted,
          },
        }))
        if (res.status === 403) {
          setTokenPrompted(true)
          tokenInputRef.current?.focus()
        }
        return
      }
      const data = await res.json()
      setTestResults((prev) => ({
        ...prev,
        [channelName]: {
          loading: false,
          status: data?.status || 'sent',
          error: data?.error || '',
        },
      }))
      fetchEvents()
      fetchStatus()
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [channelName]: {
          loading: false,
          status: 'failed',
          error: err?.message || 'Test request failed.',
        },
      }))
    } finally {
      setTestingChannel('')
    }
  }

  const isDemo = Boolean(statusData ? statusData.demo : runtimeMode === 'demo')
  const isEnabled = Boolean(statusData?.enabled)
  const overallState = isDemo ? 'demo' : isEnabled ? 'on' : 'off'

  const cooldownHours = statusData?.cooldown_hours
  const queuePending = Number(statusData?.queue?.pending ?? 0)
  const queueDropped = Number(statusData?.queue?.dropped ?? 0)

  if (!open) return null

  const drawerContent = (
    <div
      className="fixed inset-0 z-[100] flex justify-end bg-[#121212]/72 backdrop-blur-sm"
      onClick={() => onClose?.()}
      role="dialog"
      aria-modal="true"
      aria-label="Stakeholder Notifications"
    >
      <div
        className="relative flex h-full w-full max-w-3xl flex-col border-l border-white/[0.09] bg-[#202020] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] bg-[#252525] px-5 py-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1 rounded-full border border-[#529CCA]/30 bg-[#1E3244] px-2.5 py-0.5 text-[11px] font-semibold text-[#529CCA]">
                <Bell className="h-3 w-3" />
                <span>Stakeholder Notifications</span>
              </span>
              {isDemo && (
                <span className="rounded-full border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 text-[10.5px] font-medium text-[#4DAB9A]">
                  Demo mode (no token required)
                </span>
              )}
            </div>
            <h2 className="mt-1.5 text-base font-semibold text-[#F0F0EF]">
              Outbound governance notifications
            </h2>
            <p className="mt-0.5 text-xs text-[#9B9A97]">
              Opt-in, outbound only — notifies stakeholders when governance states change without altering cloud resources.
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={refreshAll}
              disabled={statusLoading || eventsLoading}
              className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#2F2F2F] px-2.5 py-1.5 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#383838] disabled:opacity-50"
              title="Refresh notification status and events"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${statusLoading || eventsLoading ? 'animate-spin' : ''}`}
              />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-white/[0.08] bg-[#2F2F2F] p-1.5 text-[#9B9A97] transition hover:text-[#E6E6E5]"
              aria-label="Close notifications drawer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Session Admin Token & Actor Bar */}
        <div
          className={`flex flex-wrap items-center gap-2.5 border-b px-5 py-2.5 ${
            tokenPrompted
              ? 'border-[#FFA344]/40 bg-[#2B211B]'
              : 'border-white/[0.08] bg-[#1D1D1D]'
          }`}
        >
          <div className="flex min-w-[220px] flex-1 items-center gap-2">
            <KeyRound
              className={`h-3.5 w-3.5 shrink-0 ${
                tokenPrompted ? 'text-[#FFA344]' : adminToken ? 'text-[#4DAB9A]' : 'text-[#9B9A97]'
              }`}
            />
            <div className="relative flex-1">
              <input
                ref={tokenInputRef}
                type={showToken ? 'text' : 'password'}
                value={adminToken}
                onChange={(e) => {
                  setTokenPrompted(false)
                  handleTokenChange(e.target.value)
                }}
                placeholder="Registry admin token (kept in session only)"
                aria-label="Registry admin token"
                autoComplete="off"
                className="w-full rounded-lg border border-white/[0.10] bg-[#141414] py-1 pr-14 pl-2.5 font-mono text-[11px] text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
              />
              <div className="absolute top-1/2 right-1.5 flex -translate-y-1/2 items-center gap-1">
                {adminToken && (
                  <button
                    type="button"
                    onClick={() => handleTokenChange('')}
                    className="rounded p-0.5 text-[#9B9A97] hover:text-[#E6E6E5]"
                    title="Clear session token"
                    aria-label="Clear session token"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setShowToken((v) => !v)}
                  className="rounded p-0.5 text-[#9B9A97] hover:text-[#E6E6E5]"
                  title={showToken ? 'Hide token' : 'Show token'}
                  aria-label={showToken ? 'Hide token' : 'Show token'}
                >
                  {showToken ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                </button>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <label htmlFor="notifications-actor-input" className="text-[11px] text-[#9B9A97]">
              Actor
            </label>
            <input
              id="notifications-actor-input"
              type="text"
              value={actor}
              onChange={(e) => setActor(e.target.value)}
              placeholder="studio-reviewer"
              className="w-36 rounded-lg border border-white/[0.10] bg-[#141414] px-2.5 py-1 text-[11px] text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
            />
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          {statusError && (
            <div
              role="alert"
              className="flex items-start justify-between gap-2 rounded-xl border border-[#FF7369]/35 bg-[#2A1D1E] px-3.5 py-2.5 text-xs text-[#FF7369]"
            >
              <span className="inline-flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span className="break-words">{statusError}</span>
              </span>
              <button
                type="button"
                onClick={fetchStatus}
                className="shrink-0 rounded-md border border-[#FF7369]/35 px-2 py-0.5 text-[11px] font-semibold hover:bg-[#3D2222]"
              >
                Retry
              </button>
            </div>
          )}

          {/* Overall State + Cooldown & Queue */}
          <section className="studio-well rounded-xl p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-xs font-semibold text-[#F0F0EF]">Delivery state</h3>
                  {statusLoading && !statusData ? (
                    <span className="inline-flex items-center gap-1 text-[11px] text-[#9B9A97]">
                      <Loader2 className="h-3 w-3 animate-spin text-[#529CCA]" />
                      <span>Loading…</span>
                    </span>
                  ) : overallState === 'demo' ? (
                    <StatusPill state="built" label="Demo" />
                  ) : overallState === 'on' ? (
                    <StatusPill state="on" label="On" />
                  ) : (
                    <StatusPill state="disabled" label="Off" />
                  )}
                </div>

                {overallState === 'demo' ? (
                  <p className="text-xs text-[#529CCA]">
                    Demo: nothing is sent; events below show what would be sent.
                  </p>
                ) : overallState === 'on' ? (
                  <p className="text-xs text-[#9B9A97]">
                    Active. Enabled triggers deliver to all configured channels after each scan.
                  </p>
                ) : (
                  <p className="text-xs text-[#9B9A97]">
                    Set{' '}
                    <code className="rounded bg-[#141414] px-1.5 py-0.5 font-mono text-[11px] text-[#E6E6E5]">
                      AISPM_NOTIFICATIONS_ENABLED=true
                    </code>{' '}
                    and a channel in the connector&apos;s environment.
                  </p>
                )}
              </div>

              {/* Read-only Cooldown & Queue Counters */}
              <div className="flex flex-wrap items-center gap-2">
                <div className="rounded-lg border border-white/[0.08] bg-[#191919] px-3 py-1.5">
                  <div className="flex items-center gap-1 text-[10px] font-medium uppercase tracking-wide text-[#9B9A97]">
                    <Clock className="h-3 w-3 text-[#529CCA]" />
                    <span>Cooldown</span>
                  </div>
                  <div className="mt-0.5 font-mono text-xs font-semibold text-[#F0F0EF] tabular-nums">
                    {cooldownHours != null ? `${cooldownHours}h` : '—'}
                  </div>
                </div>

                <div className="rounded-lg border border-white/[0.08] bg-[#191919] px-3 py-1.5">
                  <div className="text-[10px] font-medium uppercase tracking-wide text-[#9B9A97]">
                    Queue pending
                  </div>
                  <div className="mt-0.5 font-mono text-xs font-semibold text-[#F0F0EF] tabular-nums">
                    {statusData ? queuePending.toLocaleString() : '—'}
                  </div>
                </div>

                <div
                  className={`rounded-lg border px-3 py-1.5 ${
                    queueDropped > 0
                      ? 'border-[#FFA344]/35 bg-[#2B211B]'
                      : 'border-white/[0.08] bg-[#191919]'
                  }`}
                >
                  <div className="text-[10px] font-medium uppercase tracking-wide text-[#9B9A97]">
                    Queue dropped
                  </div>
                  <div
                    className={`mt-0.5 font-mono text-xs font-semibold tabular-nums ${
                      queueDropped > 0 ? 'text-[#FFA344]' : 'text-[#F0F0EF]'
                    }`}
                  >
                    {statusData ? queueDropped.toLocaleString() : '—'}
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* Channels */}
          <section className="studio-well rounded-xl p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] pb-2">
              <div>
                <h3 className="text-xs font-semibold text-[#F0F0EF]">Channels</h3>
                <p className="mt-0.5 text-[11px] text-[#9B9A97]">
                  Configured only in the connector&apos;s environment. No URLs, recipients, or secrets are stored or displayed.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {channels.map((ch) => {
                const Icon = ch.icon
                const resState = testResults[ch.name]
                const isSending = testingChannel === ch.name || Boolean(resState?.loading)
                const resultTone =
                  resState?.status === 'sent'
                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                    : resState?.status === 'suppressed_demo'
                      ? 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]'
                      : resState?.status === 'failed'
                        ? 'border-[#FF7369]/35 bg-[#2A1D1E] text-[#FF7369]'
                        : 'border-white/[0.08] bg-[#191919] text-[#E6E6E5]'

                return (
                  <div
                    key={ch.name}
                    className="flex flex-col justify-between gap-2.5 rounded-xl border border-white/[0.08] bg-[#191919] p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-white/[0.08] bg-[#252525] text-[#E6E6E5]">
                          <Icon className="h-3.5 w-3.5" />
                        </span>
                        <div className="min-w-0">
                          <div className="truncate text-xs font-semibold text-[#F0F0EF]">
                            {ch.label}
                          </div>
                          <div className="mt-0.5">
                            <StatusPill
                              state={ch.configured ? 'on' : 'disabled'}
                              label={ch.configured ? 'Configured' : 'Not configured'}
                            />
                          </div>
                        </div>
                      </div>

                      {ch.configured && (
                        <button
                          type="button"
                          onClick={() => handleSendTest(ch.name)}
                          disabled={Boolean(testingChannel)}
                          className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1.5 text-[11px] font-semibold text-[#529CCA] transition hover:bg-[#253D52] disabled:opacity-50"
                        >
                          {isSending ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Send className="h-3 w-3" />
                          )}
                          <span>Send test</span>
                        </button>
                      )}
                    </div>

                    {resState && !resState.loading && (
                      <div
                        role={resState.status === 'failed' ? 'alert' : 'status'}
                        className={`rounded-lg border px-2.5 py-1.5 text-[11px] break-words ${resultTone}`}
                      >
                        {formatTestResultMessage(resState)}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          </section>

          {/* Triggers */}
          <section className="studio-well rounded-xl p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] pb-2">
              <div>
                <h3 className="text-xs font-semibold text-[#F0F0EF]">Trigger toggles</h3>
                <p className="mt-0.5 text-[11px] text-[#9B9A97]">
                  Choose which governance transitions emit notifications. Stored in the registry database.
                </p>
              </div>
              <div className="flex items-center gap-2">
                {triggersDirty && (
                  <button
                    type="button"
                    disabled={savingTriggers}
                    onClick={() => {
                      setDraftTriggers(serverTriggers)
                      setTriggersError('')
                      setTriggersSuccess('')
                    }}
                    className="rounded-lg border border-white/[0.10] bg-[#252525] px-2.5 py-1 text-[11px] font-medium text-[#9B9A97] transition hover:text-[#E6E6E5] disabled:opacity-50"
                  >
                    Reset
                  </button>
                )}
                <button
                  type="button"
                  onClick={handleSaveTriggers}
                  disabled={savingTriggers || !statusData || !triggersDirty}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#E6E6E5] px-3 py-1.5 text-[11px] font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-45"
                >
                  {savingTriggers ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Save className="h-3.5 w-3.5" />
                  )}
                  <span>{savingTriggers ? 'Saving…' : 'Save triggers'}</span>
                </button>
              </div>
            </div>

            {triggersError && (
              <div
                role="alert"
                className="mb-3 flex items-start gap-2 rounded-xl border border-[#FF7369]/35 bg-[#2A1D1E] px-3.5 py-2.5 text-xs text-[#FF7369]"
              >
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span className="break-words">{triggersError}</span>
              </div>
            )}

            {triggersSuccess && (
              <div className="mb-3 flex items-center justify-between gap-2 rounded-xl border border-[#4DAB9A]/35 bg-[#1F352E] px-3.5 py-2 text-xs text-[#4DAB9A]">
                <span className="inline-flex items-center gap-2">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  <span>{triggersSuccess}</span>
                </span>
                <button
                  type="button"
                  onClick={() => setTriggersSuccess('')}
                  className="text-[#4DAB9A]/80 hover:text-[#4DAB9A]"
                  aria-label="Dismiss saved message"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            )}

            <div className="divide-y divide-white/[0.06]">
              {triggerRows.map((tr) => {
                const sev = getSeverityMeta(tr.severity, tr.key)
                return (
                  <div
                    key={tr.key}
                    className="flex items-start justify-between gap-3 py-2.5 first:pt-0 last:pb-0"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-[#F0F0EF]">{tr.label}</span>
                        <code className="rounded bg-[#141414] px-1.5 py-0.5 font-mono text-[10px] text-[#9B9A97]">
                          {tr.key}
                        </code>
                        <StatusPill state={sev.state} label={sev.label} />
                      </div>
                      <p className="mt-0.5 text-[11.5px] text-[#9B9A97]">{tr.description}</p>
                    </div>

                    <button
                      type="button"
                      role="switch"
                      aria-checked={tr.enabled}
                      aria-label={`Toggle ${tr.key}`}
                      disabled={savingTriggers || !statusData}
                      onClick={() => handleToggleTrigger(tr.key)}
                      className={`relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition focus:outline-none disabled:opacity-50 ${
                        tr.enabled
                          ? 'border-[#4DAB9A]/50 bg-[#1F352E]'
                          : 'border-white/[0.12] bg-[#141414]'
                      }`}
                    >
                      <span
                        className={`inline-block h-3.5 w-3.5 transform rounded-full transition ${
                          tr.enabled
                            ? 'translate-x-4 bg-[#4DAB9A]'
                            : 'translate-x-0.5 bg-[#6E6D6A]'
                        }`}
                      />
                    </button>
                  </div>
                )
              })}
            </div>
          </section>

          {/* Recent Events */}
          <section className="studio-well rounded-xl p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] pb-2">
              <div className="flex items-center gap-2">
                <h3 className="text-xs font-semibold text-[#F0F0EF]">Recent events</h3>
                <span className="rounded-md border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#9B9A97] tabular-nums">
                  {events.length}
                </span>
              </div>
              <button
                type="button"
                onClick={fetchEvents}
                disabled={eventsLoading}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.10] bg-[#252525] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-50"
              >
                <RefreshCw className={`h-3 w-3 ${eventsLoading ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </button>
            </div>

            {eventsError && (
              <div
                role="alert"
                className="mb-3 flex items-start gap-2 rounded-xl border border-[#FF7369]/35 bg-[#2A1D1E] px-3.5 py-2.5 text-xs text-[#FF7369]"
              >
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span className="break-words">{eventsError}</span>
              </div>
            )}

            {eventsLoading && events.length === 0 ? (
              <div className="flex items-center justify-center gap-2 py-8 text-xs text-[#9B9A97]">
                <Loader2 className="h-4 w-4 animate-spin text-[#529CCA]" />
                <span>Loading recent events…</span>
              </div>
            ) : events.length === 0 ? (
              <div className="rounded-xl border border-white/[0.06] bg-[#191919] px-4 py-6 text-center text-xs text-[#9B9A97]">
                No notification events recorded yet.
              </div>
            ) : (
              <div className="space-y-2">
                {events.map((ev, idx) => {
                  const key = ev.event_id || `${ev.trigger || 'evt'}-${ev.subject_key || idx}-${idx}`
                  const timestamp =
                    ev.last_sent_at || ev.detected_at || ev.created_at || ev.first_at || ev.timestamp
                  const subjectName =
                    ev.subject_name ||
                    ev.subject?.name ||
                    ev.name ||
                    ev.subject_key ||
                    ev.subject?.asset_id ||
                    ev.subject?.entry_id ||
                    '—'
                  const subjectKey = ev.subject_key || ev.subject?.asset_id || ev.subject?.entry_id || ''
                  const sev = getSeverityMeta(ev.severity, ev.trigger)
                  const st = getEventStatusMeta(ev.last_status || ev.status)
                  const evChannels = Array.isArray(ev.channels)
                    ? ev.channels
                    : ev.channel
                      ? [ev.channel]
                      : []
                  const shortError = ev.last_error || ev.error || ''

                  return (
                    <div
                      key={key}
                      className="rounded-xl border border-white/[0.07] bg-[#191919] p-3"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate text-xs font-semibold text-[#F0F0EF]">
                              {subjectName}
                            </span>
                            <StatusPill state={sev.state} label={sev.label} />
                            <StatusPill state={st.state} label={st.label} />
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-[#9B9A97]">
                            <span className="font-mono text-[#E6E6E5]">
                              {ev.trigger ? formatTriggerLabel(ev.trigger) : '—'}
                            </span>
                            {ev.trigger && (
                              <span className="font-mono text-[10px] text-[#6E6D6A]">
                                ({ev.trigger})
                              </span>
                            )}
                            {subjectKey && subjectKey !== subjectName && (
                              <span className="truncate font-mono text-[10px] text-[#6E6D6A]">
                                {subjectKey}
                              </span>
                            )}
                          </div>
                        </div>

                        <div className="shrink-0 text-right font-mono text-[10.5px] text-[#9B9A97] tabular-nums">
                          {formatTimestamp(timestamp)}
                        </div>
                      </div>

                      <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1">
                          <span className="text-[10.5px] text-[#6E6D6A]">Channels:</span>
                          {evChannels.length > 0 ? (
                            evChannels.map((ch) => (
                              <span
                                key={ch}
                                className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#E6E6E5]"
                              >
                                {formatChannelName(ch)}
                              </span>
                            ))
                          ) : (
                            <span className="font-mono text-[10.5px] text-[#6E6D6A]">—</span>
                          )}
                        </div>

                        {ev.send_count != null && Number(ev.send_count) > 1 && (
                          <span className="font-mono text-[10px] text-[#9B9A97] tabular-nums">
                            sent {ev.send_count}x
                          </span>
                        )}
                      </div>

                      {shortError && (
                        <div className="mt-2 flex items-start gap-1.5 rounded-lg border border-[#FF7369]/25 bg-[#2A1D1E] px-2.5 py-1.5 text-[11px] text-[#FF7369]">
                          <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                          <span className="break-words">{shortError}</span>
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  )

  return typeof document !== 'undefined'
    ? createPortal(drawerContent, document.body)
    : drawerContent
}
