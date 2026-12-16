import React, { useMemo, useState } from 'react'
import { Eye, Loader2 } from 'lucide-react'
import { CLOUD_ORDER, CloudBadge, CoverageMeter, SectionCard, StatusPill, useApi } from '../shared/ui'

const SIGNAL_LABEL = {
  application_telemetry: 'App telemetry',
  audit: 'Audit log',
  network_flow: 'Network flow',
  dns: 'DNS',
  model_invocation_logging: 'Model invocation',
  metrics: 'Usage metrics',
  guardrail_logging: 'Guardrail log',
}
const LEGEND = [
  ['on', 'configured and events seen'],
  ['silent', 'deployed, nothing seen: not the same as safe'],
  ['off', 'verified absent or disabled'],
  ['unknown', 'could not be read (permissions, partial scan)'],
  ['not_applicable', 'does not apply to this kind of workload'],
]

export default function ObservabilityView({ posture, onSelectWorkload }) {
  const [cloud, setCloud] = useState('all')
  const { data, error, loading } = useApi('/api/observability', [posture?.scanned_at])
  const clouds = useMemo(() => CLOUD_ORDER.filter((c) => data?.clouds?.[c]), [data])
  const rows = useMemo(() => clouds.filter((c) => cloud === 'all' || c === cloud).flatMap((c) => data.clouds[c].workload_detail), [clouds, cloud, data])

  if (loading && !data) return <div className="flex items-center gap-2 p-6 text-sm text-[#9B9A97]"><Loader2 className="h-4 w-4 animate-spin" />Loading observability coverage...</div>
  if (error) return <div className="studio-well rounded-xl p-6 text-sm text-[#FF7369]">Observability data unavailable ({error}).</div>
  if (!clouds.length) return <div className="studio-well rounded-xl p-6 text-sm text-[#9B9A97]">No workloads in the latest scan.</div>

  return (
    <div className="space-y-4" data-tour="observability-view">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {clouds.map((c) => (
          <button key={c} type="button" onClick={() => setCloud(cloud === c ? 'all' : c)} className={`studio-well rounded-xl p-4 text-left ${cloud === c ? 'ring-1 ring-[#529CCA]/50' : ''}`}>
            <div className="mb-2 flex items-center justify-between"><CloudBadge cloud={c} /><span className="text-[10.5px] text-[#6E6D6A]">{data.clouds[c].workloads} workload(s)</span></div>
            <CoverageMeter pct={data.clouds[c].coverage_pct} />
            <div className="mt-2 flex flex-wrap gap-1">
              {data.signals.map((s) => {
                const t = data.clouds[c].per_signal[s]
                const bad = t.off + t.silent + t.unknown
                return bad ? <span key={s} className="rounded border border-white/[0.08] px-1.5 py-0.5 text-[10px] text-[#9B9A97]">{SIGNAL_LABEL[s]}: {bad} gap{bad > 1 ? 's' : ''}</span> : null
              })}
            </div>
          </button>
        ))}
      </div>

      <SectionCard title="Coverage by workload and signal" icon={Eye} right={
        <div className="flex gap-1">
          {['all', ...clouds].map((c) => (
            <button key={c} type="button" onClick={() => setCloud(c)} className={`rounded-md border px-2 py-0.5 text-[10.5px] font-semibold ${cloud === c ? 'border-[#529CCA]/40 bg-[#1E3244] text-[#529CCA]' : 'border-white/[0.08] text-[#9B9A97]'}`}>{c === 'all' ? 'All' : c.toUpperCase()}</button>
          ))}
        </div>
      }>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[860px] text-left text-xs">
            <thead>
              <tr className="text-[10.5px] uppercase tracking-wide text-[#6E6D6A]">
                <th className="pb-2 pr-3 font-medium">Workload</th>
                {data.signals.map((s) => <th key={s} className="pb-2 pr-3 font-medium">{SIGNAL_LABEL[s]}</th>)}
                <th className="pb-2 font-medium">Coverage</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.asset_id} className="border-t border-white/[0.06] align-top">
                  <td className="py-2 pr-3">
                    <button type="button" onClick={() => onSelectWorkload?.(r.asset_id.split(':').slice(2).join(':'))} className="flex items-center gap-2 text-left hover:opacity-80"><CloudBadge cloud={r.cloud} /><span className="text-[#E6E6E5]">{r.name}</span></button>
                  </td>
                  {r.signals.map((s) => (
                    <td key={s.signal} className="py-2 pr-3" title={[s.note, s.fix_hint].filter(Boolean).join(' - ')}><StatusPill state={s.state} /></td>
                  ))}
                  <td className="py-2"><CoverageMeter pct={r.coverage_pct} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 border-t border-white/[0.06] pt-2">
          {LEGEND.map(([k, d]) => <span key={k} className="flex items-center gap-1.5 text-[10.5px] text-[#9B9A97]"><StatusPill state={k} />{d}</span>)}
        </div>
      </SectionCard>

      <SectionCard title="How to close the gaps" icon={Eye}>
        <ul className="grid grid-cols-1 gap-1.5 md:grid-cols-2">
          {[...new Map(rows.flatMap((r) => r.signals.filter((s) => s.fix_hint).map((s) => [`${r.cloud}:${s.signal}`, { cloud: r.cloud, signal: s.signal, hint: s.fix_hint }]))).values()].map((h) => (
            <li key={`${h.cloud}${h.signal}`} className="flex items-start gap-2 text-xs text-[#E6E6E5]"><CloudBadge cloud={h.cloud} /><span><b className="text-[#F0F0EF]">{SIGNAL_LABEL[h.signal]}:</b> {h.hint}</span></li>
          ))}
        </ul>
      </SectionCard>
    </div>
  )
}
