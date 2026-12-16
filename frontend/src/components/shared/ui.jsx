import React, { useCallback, useEffect, useState } from 'react'
import { Check } from 'lucide-react'

/* Shared building blocks for the cross-cloud views (Overview matrix, Causal graph, Observability, Workflow). */

export const CLOUD_META = {
  azure: { label: 'Azure', tone: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]', dot: '#529CCA' },
  gcp: { label: 'GCP', tone: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]', dot: '#4DAB9A' },
  aws: { label: 'AWS', tone: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]', dot: '#FFA344' },
}
export const CLOUD_ORDER = ['azure', 'aws', 'gcp']

export function CloudBadge({ cloud }) {
  const meta = CLOUD_META[String(cloud || 'azure').toLowerCase()] || { label: String(cloud || '?').toUpperCase(), tone: 'border-white/10 bg-[#252525] text-[#9B9A97]' }
  return <span className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${meta.tone}`}>{meta.label}</span>
}

/* Observability states are honest: silent / unknown are never styled like "on". */
const STATE_TONE = {
  on: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  off: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  silent: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  unknown: 'border-[#9A6DD7]/30 bg-[#312442] text-[#9A6DD7]',
  not_applicable: 'border-white/[0.08] bg-[#252525] text-[#6E6D6A]',
  ok: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
  partial: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]',
  failed: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  skipped: 'border-white/[0.08] bg-[#252525] text-[#6E6D6A]',
  pending: 'border-white/[0.08] bg-[#252525] text-[#9B9A97]',
  running: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]',
}

export function StatusPill({ state, label }) {
  const tone = STATE_TONE[state] || STATE_TONE.pending
  return <span className={`inline-flex items-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-medium ${tone}`}>{label || String(state).replace(/_/g, ' ')}</span>
}

export function CoverageMeter({ pct, label }) {
  const v = Math.max(0, Math.min(100, Number(pct) || 0))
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
  const v = Math.max(0, Math.min(1, Number(value) || 0))
  return (
    <span className="inline-flex items-center gap-1.5" title={uncertain ? 'Uncertain: attribution is a guess' : 'Evidence-backed'}>
      <span className="h-1.5 w-14 overflow-hidden rounded-full bg-white/[0.08]">
        <span className={`block h-full rounded-full ${uncertain ? 'bg-[#F2C94C]' : 'bg-[#4DAB9A]'}`} style={{ width: `${v * 100}%` }} />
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

export function EvidenceList({ items }) {
  if (!items || items.length === 0) return <p className="text-xs text-[#6E6D6A]">No evidence recorded.</p>
  return (
    <ul className="space-y-1">
      {items.map((it, i) => (
        <li key={i} className="flex gap-2 text-xs text-[#E6E6E5]">
          <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-[#529CCA]" />
          <span>{it}</span>
        </li>
      ))}
    </ul>
  )
}

export function Stepper({ steps, current }) {
  return (
    <ol className="flex flex-wrap items-stretch gap-2">
      {steps.map((s, i) => {
        const done = i < current
        const active = i === current
        return (
          <li key={s.key} className={`flex min-w-[140px] flex-1 items-start gap-2 rounded-lg border px-3 py-2 ${active ? 'border-[#529CCA]/40 bg-[#1E3244]' : done ? 'border-[#4DAB9A]/25 bg-[#1F352E]' : 'border-white/[0.08] bg-[#202020]'}`}>
            <span className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[9px] font-bold ${done ? 'bg-[#4DAB9A] text-[#191919]' : active ? 'bg-[#529CCA] text-[#191919]' : 'bg-white/10 text-[#9B9A97]'}`}>
              {done ? <Check className="h-3 w-3" /> : i + 1}
            </span>
            <span>
              <span className="block text-xs font-semibold text-[#F0F0EF]">{s.label}</span>
              {s.hint && <span className="block text-[10.5px] text-[#9B9A97]">{s.hint}</span>}
            </span>
          </li>
        )
      })}
    </ol>
  )
}

/* Minimal fetch hook: { data, error, loading, reload }. Never throws; errors are shown by the caller. */
export function useApi(url, deps = []) {
  const [state, setState] = useState({ data: null, error: '', loading: true })
  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true }))
    try {
      const res = await fetch(url)
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      setState({ data: await res.json(), error: '', loading: false })
    } catch (e) {
      setState({ data: null, error: String(e.message || e), loading: false })
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, ...deps])
  useEffect(() => { load() }, [load])
  return { ...state, reload: load }
}
