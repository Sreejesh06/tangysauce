import React, { useEffect, useMemo, useState } from 'react'
import { CheckCircle2, Eye, Loader2, Sparkles } from 'lucide-react'
import { CLOUD_META, CLOUD_ORDER, CloudBadge, CoverageMeter, SectionCard, StatusPill, useApi } from '../shared/ui'
import { formatEnumLabel } from '../../utils/postureAdapter'

const FALLBACK_SIGNAL_LABELS = {
  application_telemetry: 'App telemetry',
  audit: 'Audit log',
  network_flow: 'Network flow',
  dns: 'DNS',
  model_invocation_logging: 'Model invocation',
  metrics: 'Usage metrics',
  guardrail_logging: 'Guardrail log',
  ai_interaction_audit: 'AI interaction audit',
}

const LEGEND = [
  ['on', 'configured and events seen'],
  ['silent', 'deployed, nothing seen: not the same as safe'],
  ['off', 'verified absent or disabled'],
  ['unknown', 'could not be read (permissions, partial scan)'],
  ['not_applicable', 'does not apply to this kind of workload'],
]

function normalizeCloud(value) {
  const key = String(value || 'all').toLowerCase()
  return CLOUD_ORDER.includes(key) ? key : 'all'
}

function extractWorkloadId(row) {
  const raw = typeof row?.asset_id === 'string' ? row.asset_id : ''
  if (!raw) return row?.name || ''
  const parts = raw.split(':')
  return parts.length >= 3 ? parts.slice(2).join(':') : raw
}

export default function ObservabilityView({
  posture,
  cloudFilter = 'all',
  onChangeCloudFilter,
  onSelectWorkload,
}) {
  const [cloud, setCloud] = useState(() => normalizeCloud(cloudFilter))

  useEffect(() => {
    setCloud(normalizeCloud(cloudFilter))
  }, [cloudFilter])

  const handleSelectCloud = (next) => {
    const normalized = normalizeCloud(next)
    setCloud(normalized)
    onChangeCloudFilter?.(normalized)
  }

  const { data, error, loading } = useApi('/api/observability', [posture?.scanned_at])

  const clouds = useMemo(
    () => CLOUD_ORDER.filter((c) => Boolean(data?.clouds?.[c])),
    [data]
  )

  const coreSignals = useMemo(
    () => (Array.isArray(data?.signals) ? data.signals : []),
    [data]
  )

  const optionalSignals = useMemo(
    () => (Array.isArray(data?.optional_signals) ? data.optional_signals : []),
    [data]
  )

  const signalLabels = useMemo(
    () => (data?.signal_labels && typeof data.signal_labels === 'object' ? data.signal_labels : {}),
    [data]
  )

  const getSignalLabel = (sigKey, sigObj = null) => {
    const key = String(sigKey || '')
    return (
      signalLabels[key] ||
      sigObj?.label ||
      FALLBACK_SIGNAL_LABELS[key] ||
      formatEnumLabel(key)
    )
  }

  const activeClouds = useMemo(
    () => clouds.filter((c) => cloud === 'all' || c === cloud),
    [clouds, cloud]
  )

  const rows = useMemo(
    () =>
      activeClouds.flatMap((c) => {
        const detail = data?.clouds?.[c]?.workload_detail
        return Array.isArray(detail) ? detail : []
      }),
    [activeClouds, data]
  )

  const tenantSignalEntries = useMemo(
    () =>
      activeClouds.flatMap((c) => {
        const list = data?.clouds?.[c]?.tenant_signals
        if (!Array.isArray(list)) return []
        return list.map((ts) => ({
          cloud: c,
          ...ts,
          displayLabel: getSignalLabel(ts?.signal, ts),
        }))
      }),
    [activeClouds, data, signalLabels] // eslint-disable-line react-hooks/exhaustive-deps
  )

  const gapHints = useMemo(() => {
    const map = new Map()
    const pushHint = (cloudKey, sigObj, isOptional = false) => {
      if (!sigObj || !sigObj.signal) return
      const st = String(sigObj.state || '').toLowerCase()
      if (st === 'on' || st === 'not_applicable') return
      const hint = String(sigObj.fix_hint || '').trim()
      if (!hint) return
      const k = `${cloudKey}:${sigObj.signal}`
      if (!map.has(k)) {
        map.set(k, {
          cloud: cloudKey,
          signal: sigObj.signal,
          label: getSignalLabel(sigObj.signal, sigObj),
          hint,
          state: st,
          optional: isOptional,
        })
      }
    }

    for (const r of rows) {
      const c = String(r?.cloud || 'azure').toLowerCase()
      const sigs = Array.isArray(r?.signals) ? r.signals : []
      const optSigs = Array.isArray(r?.optional_signals) ? r.optional_signals : []
      for (const s of sigs) pushHint(c, s, false)
      for (const s of optSigs) pushHint(c, s, true)
    }

    for (const ts of tenantSignalEntries) {
      pushHint(ts.cloud, ts, true)
    }

    return Array.from(map.values())
  }, [rows, tenantSignalEntries, signalLabels]) // eslint-disable-line react-hooks/exhaustive-deps

  if (loading && !data) {
    return (
      <div className="flex items-center gap-2 p-6 text-sm text-[#9B9A97]">
        <Loader2 className="h-4 w-4 animate-spin" />
        Loading observability coverage...
      </div>
    )
  }
  if (error) {
    return (
      <div className="studio-well rounded-xl p-6 text-sm text-[#FF7369]">
        Observability data unavailable ({error}).
      </div>
    )
  }
  if (!clouds.length) {
    return (
      <div className="studio-well rounded-xl p-6 text-sm text-[#9B9A97]">
        No workloads in the latest scan.
      </div>
    )
  }

  return (
    <div className="space-y-4" data-tour="observability-view">
      {/* Per-cloud summary cards */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {clouds.map((c) => {
          const cloudInfo = data?.clouds?.[c] || {}
          const perSignal = cloudInfo.per_signal || {}
          return (
            <button
              key={c}
              type="button"
              onClick={() => handleSelectCloud(cloud === c ? 'all' : c)}
              className={`studio-well rounded-xl p-4 text-left transition hover:border-white/[0.14] ${
                cloud === c ? 'ring-1 ring-[#529CCA]/50' : ''
              }`}
            >
              <div className="mb-2 flex items-center justify-between">
                <CloudBadge cloud={c} />
                <span className="text-[10.5px] text-[#6E6D6A] tabular-nums">
                  {Number(cloudInfo.workloads ?? 0)} workload(s)
                </span>
              </div>
              <CoverageMeter pct={cloudInfo.coverage_pct ?? 0} />
              <div className="mt-2 flex flex-wrap gap-1">
                {coreSignals.map((s) => {
                  const t = perSignal[s] || {}
                  const bad =
                    Number(t.off || 0) + Number(t.silent || 0) + Number(t.unknown || 0)
                  if (!bad) return null
                  return (
                    <span
                      key={s}
                      className="rounded border border-white/[0.08] px-1.5 py-0.5 text-[10px] text-[#9B9A97]"
                    >
                      {getSignalLabel(s)}: {bad} gap{bad > 1 ? 's' : ''}
                    </span>
                  )
                })}
              </div>
            </button>
          )
        })}
      </div>

      {/* Optional & Tenant Signals strip (PR #4 Purview AI Interaction Audit & future opt-in dataplanes) */}
      {tenantSignalEntries.length > 0 && (
        <SectionCard
          title="Optional & Tenant Signals"
          icon={Sparkles}
          right={
            <span className="text-[10.5px] text-[#6E6D6A]">
              opt-in dataplanes · reported separately from core coverage %
            </span>
          }
        >
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 lg:grid-cols-3">
            {tenantSignalEntries.map((ts, idx) => (
              <div
                key={`${ts.cloud}:${ts.signal}:${idx}`}
                className="rounded-lg border border-white/[0.08] bg-[#202020] p-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <CloudBadge cloud={ts.cloud} />
                    <span className="truncate text-xs font-semibold text-[#F0F0EF]">
                      {ts.displayLabel}
                    </span>
                  </div>
                  <StatusPill state={ts.state} />
                </div>
                {ts.source && (
                  <div className="mt-1 font-mono text-[10px] text-[#6E6D6A]">
                    source: {ts.source}
                  </div>
                )}
                {ts.note && (
                  <p className="mt-1.5 text-[11px] leading-relaxed text-[#9B9A97]">{ts.note}</p>
                )}
                {ts.fix_hint && ts.state !== 'on' && ts.state !== 'not_applicable' && (
                  <p className="mt-1.5 border-t border-white/[0.06] pt-1.5 text-[10.5px] leading-relaxed text-[#529CCA]">
                    {ts.fix_hint}
                  </p>
                )}
              </div>
            ))}
          </div>
        </SectionCard>
      )}

      {/* Workload x Signal heatmap */}
      <SectionCard
        title="Coverage by workload and signal"
        icon={Eye}
        right={
          <div className="flex flex-wrap gap-1">
            {['all', ...clouds].map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => handleSelectCloud(c)}
                className={`rounded-md border px-2 py-0.5 text-[10.5px] font-semibold transition ${
                  cloud === c
                    ? 'border-[#529CCA]/40 bg-[#1E3244] text-[#529CCA]'
                    : 'border-white/[0.08] text-[#9B9A97] hover:text-[#E6E6E5]'
                }`}
              >
                {c === 'all' ? 'All' : CLOUD_META[c]?.label || c.toUpperCase()}
              </button>
            ))}
          </div>
        }
      >
        {rows.length === 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-3 py-6 text-xs text-[#9B9A97]">
            <span>
              No observability records for{' '}
              <strong className="text-[#E6E6E5]">
                {CLOUD_META[cloud]?.label || cloud.toUpperCase()}
              </strong>{' '}
              in the latest scan.
            </span>
            {cloud !== 'all' && (
              <button
                type="button"
                onClick={() => handleSelectCloud('all')}
                className="rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#529CCA] hover:bg-[#253D52]"
              >
                Show all clouds
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[920px] text-left text-xs">
              <thead>
                <tr className="text-[10.5px] uppercase tracking-wide text-[#6E6D6A]">
                  <th className="pb-2 pr-3 font-medium">Workload</th>
                  {coreSignals.map((s) => (
                    <th key={s} className="pb-2 pr-3 font-medium">
                      {getSignalLabel(s)}
                    </th>
                  ))}
                  {optionalSignals.map((s) => (
                    <th
                      key={`opt:${s}`}
                      className="border-l border-white/[0.06] pb-2 pl-3 pr-3 font-medium text-[#9B9A97]"
                    >
                      <span className="inline-flex items-center gap-1">
                        <span>{getSignalLabel(s)}</span>
                        <span className="rounded border border-white/[0.10] bg-[#252525] px-1 py-0 text-[9px] font-normal lowercase text-[#6E6D6A]">
                          opt
                        </span>
                      </span>
                    </th>
                  ))}
                  <th className="pb-2 font-medium">Coverage</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r, rowIdx) => {
                  const sigMap = new Map(
                    (Array.isArray(r?.signals) ? r.signals : []).map((s) => [s?.signal, s])
                  )
                  const optMap = new Map(
                    (Array.isArray(r?.optional_signals) ? r.optional_signals : []).map((s) => [
                      s?.signal,
                      s,
                    ])
                  )
                  const workloadId = extractWorkloadId(r)
                  return (
                    <tr
                      key={r?.asset_id || `${r?.cloud || 'cloud'}-${r?.name || rowIdx}`}
                      className="border-t border-white/[0.06] align-top"
                    >
                      <td className="py-2 pr-3">
                        <button
                          type="button"
                          onClick={() => workloadId && onSelectWorkload?.(workloadId)}
                          className="flex items-center gap-2 text-left hover:opacity-80"
                        >
                          <CloudBadge cloud={r?.cloud} />
                          <span className="text-[#E6E6E5]">{r?.name || workloadId || 'Workload'}</span>
                        </button>
                      </td>
                      {coreSignals.map((sigKey) => {
                        const s = sigMap.get(sigKey)
                        const tooltip = [s?.note, s?.fix_hint].filter(Boolean).join(' — ')
                        return (
                          <td key={sigKey} className="py-2 pr-3" title={tooltip || undefined}>
                            <StatusPill state={s?.state || 'unknown'} />
                          </td>
                        )
                      })}
                      {optionalSignals.map((sigKey) => {
                        const s = optMap.get(sigKey)
                        const tooltip = [s?.note, s?.fix_hint].filter(Boolean).join(' — ')
                        return (
                          <td
                            key={`opt:${sigKey}`}
                            className="border-l border-white/[0.06] py-2 pl-3 pr-3"
                            title={tooltip || undefined}
                          >
                            <StatusPill state={s?.state || 'not_applicable'} />
                          </td>
                        )
                      })}
                      <td className="py-2">
                        <CoverageMeter pct={r?.coverage_pct ?? 0} />
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 border-t border-white/[0.06] pt-2">
          {LEGEND.map(([k, d]) => (
            <span key={k} className="flex items-center gap-1.5 text-[10.5px] text-[#9B9A97]">
              <StatusPill state={k} />
              {d}
            </span>
          ))}
        </div>
      </SectionCard>

      {/* Gap Remediation Hints */}
      <SectionCard
        title="How to close the gaps"
        icon={Eye}
        right={
          <span className="font-mono text-[10.5px] text-[#6E6D6A] tabular-nums">
            {gapHints.length} actionable gap{gapHints.length === 1 ? '' : 's'}
          </span>
        }
      >
        {gapHints.length === 0 ? (
          <div className="flex items-center gap-2 rounded-lg border border-[#4DAB9A]/20 bg-[#1B2825] px-3 py-2.5 text-xs text-[#4DAB9A]">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>
              No open observability gaps with pending fixes in the current scope.
            </span>
          </div>
        ) : (
          <ul className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {gapHints.map((h) => (
              <li
                key={`${h.cloud}:${h.signal}`}
                className="flex items-start gap-2 rounded-lg border border-white/[0.06] bg-[#202020]/70 p-2.5 text-xs text-[#E6E6E5]"
              >
                <CloudBadge cloud={h.cloud} />
                <div className="min-w-0 flex-1 leading-relaxed">
                  <div className="mb-0.5 flex flex-wrap items-center gap-1.5">
                    <b className="text-[#F0F0EF]">{h.label}</b>
                    <StatusPill state={h.state} />
                    {h.optional && (
                      <span className="rounded border border-white/[0.10] bg-[#252525] px-1 py-0 text-[9.5px] text-[#9B9A97]">
                        optional
                      </span>
                    )}
                  </div>
                  <span className="text-[#9B9A97]">{h.hint}</span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </SectionCard>
    </div>
  )
}
