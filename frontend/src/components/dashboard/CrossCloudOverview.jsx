import React, { useMemo } from 'react'
import { Activity, Layers, ShieldAlert, Workflow as WorkflowIcon } from 'lucide-react'
import { CLOUD_ORDER, CloudBadge, CoverageMeter, SectionCard, StatusPill, useApi } from '../shared/ui'

const RISKY = new Set(['CRITICAL', 'HIGH'])

function Kpi({ label, value, sub, tone = 'text-[#F0F0EF]' }) {
  return (
    <div className="studio-well rounded-xl px-4 py-3">
      <div className="text-[11px] font-medium text-[#9B9A97]">{label}</div>
      <div className={`mt-0.5 font-mono text-2xl font-semibold tabular-nums ${tone}`}>{value}</div>
      {sub && <div className="mt-0.5 text-[10.5px] text-[#6E6D6A]">{sub}</div>}
    </div>
  )
}

/* One page that answers "how do my three clouds compare?" using the same normalized model for all of them. */
export default function CrossCloudOverview({ posture, onOpenTab, onSelectWorkload }) {
  const obs = useApi('/api/observability', [posture?.scanned_at])
  const wf = useApi('/api/workflow/summary', [posture?.scanned_at])
  const pipe = useApi('/api/pipeline', [posture?.scanned_at])

  const rows = useMemo(() => {
    const wl = posture?.workloads || []
    return CLOUD_ORDER.map((cloud) => {
      const list = wl.filter((w) => String(w.cloud || 'azure').toLowerCase() === cloud)
      if (!list.length) return null
      const counts = wf.data?.counts_by_cloud?.[cloud] || {}
      const governed = (counts.APPROVED || 0) + (counts.VERIFIED || 0)
      return {
        cloud,
        total: list.length,
        agents: list.filter((w) => w.is_agent || w.is_multi_agent).length,
        shadow: list.filter((w) => w.is_shadow_ai).length,
        risky: list.filter((w) => RISKY.has(w.risk_level)).length,
        avgRisk: Math.round(list.reduce((a, w) => a + (w.risk_score || 0), 0) / list.length),
        coverage: obs.data?.clouds?.[cloud]?.coverage_pct,
        governedPct: wf.data ? Math.round((100 * governed) / list.length) : null,
        pipeline: pipe.data?.clouds?.[cloud],
      }
    }).filter(Boolean)
  }, [posture, obs.data, wf.data, pipe.data])

  const top = useMemo(() => [...(posture?.workloads || [])].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0)).slice(0, 8), [posture])
  const total = rows.reduce((a, r) => a + r.total, 0)
  const sum = (k) => rows.reduce((a, r) => a + r[k], 0)

  if (!rows.length) return null
  return (
    <div className="mb-6 space-y-4" data-testid="cross-cloud-overview" data-tour="cross-cloud-overview">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Kpi label="AI workloads (all clouds)" value={total} sub={`${rows.length} cloud${rows.length > 1 ? 's' : ''} in scope`} />
        <Kpi label="Agents" value={sum('agents')} />
        <Kpi label="Shadow AI" value={sum('shadow')} tone={sum('shadow') ? 'text-[#FFA344]' : undefined} />
        <Kpi label="Critical / High" value={sum('risky')} tone={sum('risky') ? 'text-[#FF7369]' : 'text-[#4DAB9A]'} />
        <Kpi label="Observability coverage" value={obs.data ? `${Math.round(obs.data.overall_coverage_pct)}%` : '-'} sub="signals that are on" />
      </div>

      <SectionCard title="Cloud comparison" icon={Layers} right={<span className="text-[10.5px] text-[#6E6D6A]">same model for every cloud</span>}>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-xs">
            <thead>
              <tr className="text-[10.5px] uppercase tracking-wide text-[#6E6D6A]">
                {['Cloud', 'Workloads', 'Agents', 'Shadow', 'Critical/High', 'Avg risk', 'Observability', 'Governed', 'Last scan'].map((h) => (
                  <th key={h} className="pb-2 pr-4 font-medium">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.cloud} className="border-t border-white/[0.06]">
                  <td className="py-2 pr-4"><button type="button" onClick={() => onOpenTab?.(r.cloud === 'azure' ? 'surface' : r.cloud)} className="hover:opacity-80"><CloudBadge cloud={r.cloud} /></button></td>
                  <td className="py-2 pr-4 font-mono tabular-nums">{r.total}</td>
                  <td className="py-2 pr-4 font-mono tabular-nums">{r.agents}</td>
                  <td className={`py-2 pr-4 font-mono tabular-nums ${r.shadow ? 'text-[#FFA344]' : ''}`}>{r.shadow}</td>
                  <td className={`py-2 pr-4 font-mono tabular-nums ${r.risky ? 'text-[#FF7369]' : ''}`}>{r.risky}</td>
                  <td className="py-2 pr-4 font-mono tabular-nums">{r.avgRisk}</td>
                  <td className="py-2 pr-4">{r.coverage == null ? <StatusPill state="unknown" /> : <CoverageMeter pct={r.coverage} />}</td>
                  <td className="py-2 pr-4">{r.governedPct == null ? <StatusPill state="unknown" /> : <CoverageMeter pct={r.governedPct} label="Approved or verified" />}</td>
                  <td className="py-2 pr-4">{r.pipeline ? <StatusPill state={r.pipeline.collector_errors ? 'partial' : 'ok'} label={r.pipeline.collector_errors ? `${r.pipeline.collector_errors} collector error(s)` : 'complete'} /> : <StatusPill state="unknown" />}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="mt-2 text-[10.5px] text-[#6E6D6A]">Observability counts only signals that are verifiably on; silent and unknown signals count as gaps. Governed = approved or verified in the lifecycle.</p>
      </SectionCard>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <SectionCard title="Highest risk across clouds" icon={ShieldAlert}>
          <ul className="space-y-1.5">
            {top.map((w) => (
              <li key={w.id}>
                <button type="button" onClick={() => onSelectWorkload?.(w.id)} className="flex w-full items-center justify-between gap-3 rounded-lg px-2 py-1.5 text-left hover:bg-white/[0.04]">
                  <span className="flex min-w-0 items-center gap-2"><CloudBadge cloud={w.cloud} /><span className="truncate text-xs text-[#E6E6E5]">{w.name}</span></span>
                  <span className="flex shrink-0 items-center gap-2"><StatusPill state={RISKY.has(w.risk_level) ? 'off' : 'on'} label={w.risk_level} /><span className="font-mono text-xs tabular-nums text-[#9B9A97]">{w.risk_score}</span></span>
                </button>
              </li>
            ))}
          </ul>
        </SectionCard>

        <SectionCard title="Governance & pipeline" icon={WorkflowIcon} right={<button type="button" onClick={() => onOpenTab?.('workflow')} className="text-[11px] font-semibold text-[#529CCA] hover:underline">Open workflow</button>}>
          {wf.data ? (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-1.5">
                {wf.data.states.map((s) => (
                  <span key={s} className="rounded-md border border-white/[0.08] bg-[#202020] px-2 py-1 text-[10.5px] text-[#E6E6E5]">{s.replace('_', ' ').toLowerCase()} <b className="font-mono tabular-nums text-[#F0F0EF]">{wf.data.totals[s]}</b></span>
                ))}
              </div>
              <p className="text-xs text-[#9B9A97]">{wf.data.sla_overdue ? <span className="font-semibold text-[#FF7369]">{wf.data.sla_overdue} workload(s) past the 72-hour ownership SLA.</span> : 'No workloads past the 72-hour ownership SLA.'}</p>
              {pipe.data && (
                <p className="flex items-center gap-2 text-xs text-[#9B9A97]"><Activity className="h-3.5 w-3.5" />Last scan ({pipe.data.mode}): <StatusPill state={pipe.data.state} /></p>
              )}
            </div>
          ) : (
            <p className="text-xs text-[#6E6D6A]">{wf.error ? `Workflow data unavailable (${wf.error}).` : 'Loading...'}</p>
          )}
        </SectionCard>
      </div>
    </div>
  )
}
