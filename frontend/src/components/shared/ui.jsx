import React, { useCallback, useEffect, useRef, useState } from 'react'
import { AlertTriangle, Check, RefreshCw } from 'lucide-react'

/* Shared building blocks for the cross-cloud views (Overview matrix, Causal graph, Observability, Workflow). */

export const CLOUD_META = {
  azure: { label: 'Azure', tone: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]', dot: '#529CCA' },
  gcp: { label: 'GCP', tone: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]', dot: '#4DAB9A' },
  aws: { label: 'AWS', tone: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]', dot: '#FFA344' },
}
export const CLOUD_ORDER = ['azure', 'aws', 'gcp']

export function CloudBadge({ cloud, className = '' }) {
  const key = String(cloud || 'azure').toLowerCase()
  const meta = CLOUD_META[key] || {
    label: String(cloud || '?').toUpperCase(),
    tone: 'border-white/10 bg-[#252525] text-[#9B9A97]',
  }
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded-md border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${meta.tone} ${className}`}
    >
      {meta.label}
    </span>
  )
}

/* Observability and lifecycle states are honest: silent / unknown are never styled like "on". */
const STATE_TONE = {
  on: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  ok: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  complete: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  tested_offline: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  active: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  pass: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  safe: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  built: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]',
  running: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]',
  off: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  failed: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  fail: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  error: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  critical: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  silent: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  partial: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  warn: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  warning: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  high: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
  degraded: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
  unknown: 'border-[#9A6DD7]/30 bg-[#312442] text-[#9A6DD7]',
  guarded: 'border-[#9A6DD7]/30 bg-[#312442] text-[#9A6DD7]',
  medium: 'border-[#9A6DD7]/30 bg-[#312442] text-[#9A6DD7]',
  not_applicable: 'border-white/[0.08] bg-[#252525] text-[#6E6D6A]',
  skipped: 'border-white/[0.08] bg-[#252525] text-[#6E6D6A]',
  disabled: 'border-white/[0.08] bg-[#252525] text-[#6E6D6A]',
  unavailable: 'border-white/[0.08] bg-[#252525] text-[#6E6D6A]',
  pending: 'border-white/[0.08] bg-[#252525] text-[#9B9A97]',
}

export function StatusPill({ state, label }) {
  const raw = state == null ? '' : String(state).trim()
  const key = raw.toLowerCase()
  const tone = STATE_TONE[key] || STATE_TONE.pending
  const text =
    label != null && String(label).trim() !== ''
      ? String(label)
      : key
        ? key.replace(/_/g, ' ')
        : 'unknown'
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-medium ${tone}`}
    >
      {text}
    </span>
  )
}

export function CoverageMeter({ pct, label }) {
  const num = Number(pct)
  const v = Number.isFinite(num) ? Math.max(0, Math.min(100, num)) : 0
  const color = v >= 75 ? '#4DAB9A' : v >= 40 ? '#F2C94C' : '#FF7369'
  return (
    <div className="min-w-[90px]" title={label || `${v}% of applicable signals are on`}>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
        <div className="h-full rounded-full" style={{ width: `${v}%`, background: color }} />
      </div>
      <div className="mt-0.5 font-mono text-[10.5px] tabular-nums text-[#9B9A97]">{v.toFixed(0)}%</div>
    </div>
  )
}

export function ConfidenceBar({ value, uncertain }) {
  const num = Number(value)
  const v = Number.isFinite(num) ? Math.max(0, Math.min(1, num)) : 0
  return (
    <span
      className="inline-flex items-center gap-1.5"
      title={uncertain ? 'Uncertain: attribution is a guess' : 'Evidence-backed'}
    >
      <span className="h-1.5 w-14 overflow-hidden rounded-full bg-white/[0.08]">
        <span
          className={`block h-full rounded-full ${uncertain ? 'bg-[#F2C94C]' : 'bg-[#4DAB9A]'}`}
          style={{ width: `${v * 100}%` }}
        />
      </span>
      <span className="font-mono text-[10.5px] tabular-nums text-[#9B9A97]">{v.toFixed(2)}</span>
      {uncertain && <span className="text-[10px] font-semibold text-[#F2C94C]">uncertain</span>}
    </span>
  )
}

export function SectionCard({ title, icon: Icon, right, children, className = '' }) {
  return (
    <section className={`studio-well rounded-xl p-4 ${className}`}>
      <header className="mb-3 flex items-center justify-between gap-2 border-b border-white/[0.06] pb-2">
        <div className="flex items-center gap-2">
          {Icon && <Icon className="h-4 w-4 shrink-0 text-[#529CCA]" />}
          <h3 className="text-sm font-semibold text-[#F0F0EF]">{title}</h3>
        </div>
        {right}
      </header>
      {children}
    </section>
  )
}

const STRENGTH_TONE = {
  strong: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  high: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  medium: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  moderate: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  weak: 'border-white/[0.10] bg-[#252525] text-[#9B9A97]',
  low: 'border-white/[0.10] bg-[#252525] text-[#9B9A97]',
}

function renderEvidenceItem(item) {
  if (item == null) return null
  if (typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean') {
    return <span>{String(item)}</span>
  }
  if (typeof item === 'object') {
    const signal = item.signal != null ? String(item.signal) : ''
    const strength = item.strength != null ? String(item.strength) : ''
    const source = item.source != null ? String(item.source) : ''
    const summary =
      item.summary != null
        ? String(item.summary)
        : item.detail != null
          ? String(item.detail)
          : item.message != null
            ? String(item.message)
            : item.text != null
              ? String(item.text)
              : item.label != null
                ? String(item.label)
                : ''

    if (signal || strength || source || summary) {
      const strengthKey = strength.trim().toLowerCase()
      const strengthCls = STRENGTH_TONE[strengthKey] || STRENGTH_TONE.weak
      return (
        <span className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5 leading-snug">
          {strength && (
            <span
              className={`inline-flex shrink-0 items-center rounded border px-1 py-0 font-mono text-[9.5px] font-semibold uppercase ${strengthCls}`}
            >
              {strengthKey}
            </span>
          )}
          {signal && (
            <span className="font-mono text-[11px] font-medium text-[#F0F0EF]">
              {signal}
            </span>
          )}
          {source && (
            <span className="rounded border border-white/[0.08] bg-[#252525] px-1 py-0 font-mono text-[9.5px] text-[#9B9A97]">
              {source}
            </span>
          )}
          {summary && <span className="text-[#E6E6E5]">{summary}</span>}
        </span>
      )
    }

    try {
      return <span className="font-mono text-[11px] text-[#9B9A97]">{JSON.stringify(item)}</span>
    } catch {
      return <span>[Evidence record]</span>
    }
  }
  return <span>{String(item)}</span>
}

export function EvidenceList({ items, emptyText = 'No evidence recorded.' }) {
  if (!Array.isArray(items) || items.length === 0) {
    return <p className="text-xs text-[#6E6D6A]">{emptyText}</p>
  }
  return (
    <ul className="space-y-1.5">
      {items.map((it, i) => {
        const content = renderEvidenceItem(it)
        if (content == null) return null
        return (
          <li key={i} className="flex items-start gap-2 text-xs text-[#E6E6E5]">
            <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-[#529CCA]" />
            <div className="min-w-0 flex-1">{content}</div>
          </li>
        )
      })}
    </ul>
  )
}

export function Stepper({ steps, current = 0 }) {
  const list = Array.isArray(steps) ? steps : []
  const currentIdx = Number.isFinite(Number(current)) ? Number(current) : 0
  return (
    <ol className="flex flex-wrap items-stretch gap-2">
      {list.map((s, i) => {
        const done = i < currentIdx
        const active = i === currentIdx
        return (
          <li
            key={s?.key || i}
            className={`flex min-w-[140px] flex-1 items-start gap-2 rounded-lg border px-3 py-2 ${
              active
                ? 'border-[#529CCA]/40 bg-[#1E3244]'
                : done
                  ? 'border-[#4DAB9A]/25 bg-[#1F352E]'
                  : 'border-white/[0.08] bg-[#202020]'
            }`}
          >
            <span
              className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[9px] font-bold ${
                done
                  ? 'bg-[#4DAB9A] text-[#191919]'
                  : active
                    ? 'bg-[#529CCA] text-[#191919]'
                    : 'bg-white/10 text-[#9B9A97]'
              }`}
            >
              {done ? <Check className="h-3 w-3" /> : i + 1}
            </span>
            <span>
              <span className="block text-xs font-semibold text-[#F0F0EF]">{s?.label}</span>
              {s?.hint && <span className="block text-[10.5px] text-[#9B9A97]">{s.hint}</span>}
            </span>
          </li>
        )
      })}
    </ol>
  )
}

export class TabErrorBoundary extends React.Component {
  constructor(props) {
    super(props)
    this.state = { hasError: false, error: null }
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error }
  }

  componentDidCatch(error, info) {
    // Keep console visibility for diagnostics while isolating the crashed tab.
    console.error('[TabErrorBoundary]', error, info?.componentStack || '')
  }

  handleReset = () => {
    this.setState({ hasError: false, error: null })
    if (typeof this.props.onReset === 'function') {
      this.props.onReset()
    }
  }

  render() {
    if (this.state.hasError) {
      const viewLabel = this.props.label ? ` (${this.props.label})` : ''
      const message = this.state.error?.message || 'Unexpected rendering error in this view.'
      return (
        <div
          role="alert"
          className="mx-auto my-8 max-w-xl rounded-2xl border border-[#FF7369]/30 bg-[#2A1D1E] p-6 text-left shadow-float"
        >
          <div className="flex items-start gap-3">
            <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]">
              <AlertTriangle className="h-4 w-4" />
            </span>
            <div className="min-w-0 flex-1">
              <h2 className="text-sm font-semibold text-[#F0F0EF]">
                Unable to render view{viewLabel}
              </h2>
              <p className="mt-1 break-words font-mono text-[11.5px] leading-relaxed text-[#FF7369]">
                {message}
              </p>
              <p className="mt-2 text-xs text-[#9B9A97]">
                Other views remain unaffected. Retry rendering this panel or switch tabs above.
              </p>
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={this.handleReset}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-3.5 py-1.5 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0]"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>Retry view</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )
    }
    return this.props.children
  }
}

async function extractErrorText(res) {
  let detail = `HTTP ${res.status}`
  try {
    const contentType = String(res.headers?.get?.('content-type') || '').toLowerCase()
    if (contentType.includes('application/json')) {
      const body = await res.json()
      const raw = body?.detail ?? body?.error ?? body?.message
      if (raw) {
        detail = typeof raw === 'string' ? raw : JSON.stringify(raw)
      }
    } else {
      const text = await res.text()
      const stripped = String(text || '')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
      if (stripped) {
        detail = `HTTP ${res.status}: ${stripped.slice(0, 140)}`
      }
    }
  } catch {
    // Keep HTTP status fallback when response stream cannot be parsed.
  }
  return detail
}

async function parseJsonSafe(res) {
  const contentType = String(res.headers?.get?.('content-type') || '').toLowerCase()
  if (contentType.includes('application/json')) {
    return res.json()
  }
  const text = (await res.text()).trim()
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    throw new Error(`Unexpected non-JSON response (${res.status})`)
  }
}

/* Abort-safe fetch hook: { data, error, loading, reload }. Never throws; handles falsy URLs & non-JSON 5xx cleanly. */
export function useApi(url, deps = []) {
  const [state, setState] = useState(() => ({
    data: null,
    error: '',
    loading: Boolean(url),
  }))
  const controllerRef = useRef(null)

  const load = useCallback(async () => {
    if (controllerRef.current) {
      controllerRef.current.abort()
      controllerRef.current = null
    }
    if (!url) {
      setState({ data: null, error: '', loading: false })
      return
    }
    const controller = new AbortController()
    controllerRef.current = controller
    setState((prev) => ({ ...prev, loading: true, error: '' }))
    try {
      const res = await fetch(url, { signal: controller.signal })
      if (!res.ok) {
        const message = await extractErrorText(res)
        throw new Error(message)
      }
      const data = await parseJsonSafe(res)
      if (!controller.signal.aborted) {
        setState({ data, error: '', loading: false })
      }
    } catch (e) {
      if (e?.name === 'AbortError' || controller.signal.aborted) return
      setState({ data: null, error: String(e?.message || e), loading: false })
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, ...deps])

  useEffect(() => {
    load()
    return () => {
      if (controllerRef.current) {
        controllerRef.current.abort()
        controllerRef.current = null
      }
    }
  }, [load])

  return { ...state, reload: load }
}
