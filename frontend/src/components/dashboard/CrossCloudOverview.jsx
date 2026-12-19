import React, { useMemo, useState } from 'react'
import { Activity, ChevronDown, ChevronUp, Clock, Layers, RotateCcw, ShieldAlert, Workflow as WorkflowIcon } from 'lucide-react'
import { CLOUD_META, CLOUD_ORDER, CloudBadge, CoverageMeter, SectionCard, StatusPill, useApi } from '../shared/ui'
import { getWorkloadCloud } from '../../utils/postureAdapter'

const RISKY = new Set(['CRITICAL', 'HIGH'])
const ACTIVE_SLA_STATES = new Set(['DISCOVERED', 'CLASSIFIED', 'OWNER_ASSIGNED', 'REMEDIATING'])

function Kpi({ label, value, sub, tone = 'text-[#F0F0EF]' }) {
  return (
    <div className="studio-well rounded-xl px-3.5 py-2.5">
      <div className="text-[11px] font-medium text-[#9B9A97]">{label}</div>
      <div className="mt-0.5 flex items-baseline gap-2">
        <span className={`font-mono text-xl font-semibold leading-tight tabular-nums ${tone}`}>{value}</span>
        {sub && <span className="truncate text-[10.5px] text-[#9B9A97]">{sub}</span>}
      </div>
    </div>
  )
}

function formatShortTime(iso) {
  if (!iso) return null
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return null
  return dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

/* One page that answers "how do my three clouds compare?" using the same normalized model for all of them. */
export default function CrossCloudOverview({
  posture,
  cloudFilter = 'all',
  onChangeCloudFilter,
  onOpenTab,
  onSelectWorkload,
}) {
  const [breakdownOpen, setBreakdownOpen] = useState(false)
  const activeCloud = CLOUD_ORDER.includes(String(cloudFilter || 'all').toLowerCase())
    ? String(cloudFilter).toLowerCase()
    : 'all'
  const isFiltered = activeCloud !== 'all'
  const activeCloudLabel = CLOUD_META[activeCloud]?.label || activeCloud.toUpperCase()

  const obs = useApi('/api/observability', [posture?.scanned_at])
  const wf = useApi('/api/workflow/summary', [posture?.scanned_at])
  const pipe = useApi('/api/pipeline', [posture?.scanned_at])
  const schedule = useApi('/api/rescan/schedule', [posture?.scanned_at])

  const allWorkloads = useMemo(
    () => (Array.isArray(posture?.workloads) ? posture.workloads : []),
    [posture]
  )

  const scopedWorkloads = useMemo(
    () =>
      isFiltered
        ? allWorkloads.filter((w) => getWorkloadCloud(w) === activeCloud)
        : allWorkloads,
    [allWorkloads, activeCloud, isFiltered]
  )

  const rows = useMemo(() => {
    const targetClouds = isFiltered ? [activeCloud] : CLOUD_ORDER
    return targetClouds
      .map((cloud) => {
        const list = allWorkloads.filter((w) => getWorkloadCloud(w) === cloud)
        if (!list.length) return null
        const counts = wf.data?.counts_by_cloud?.[cloud] || {}
        const governed = Number(counts.APPROVED || 0) + Number(counts.VERIFIED || 0)
        const rawCoverage = obs.data?.clouds?.[cloud]?.coverage_pct
        const coverage = Number.isFinite(Number(rawCoverage)) ? Number(rawCoverage) : null
        return {
          cloud,
          total: list.length,
          agents: list.filter((w) => Boolean(w?.is_agent || w?.is_multi_agent)).length,
          shadow: list.filter((w) => w?.governance_state === 'SHADOW').length,
          risky: list.filter((w) => RISKY.has(String(w?.risk_level || '').toUpperCase())).length,
          avgRisk: Math.round(
            list.reduce((a, w) => a + Number(w?.risk_score || 0), 0) / list.length
          ),
          coverage,
          governedPct: wf.data ? Math.round((100 * governed) / list.length) : null,
          pipeline: pipe.data?.clouds?.[cloud] || null,
        }
      })
      .filter(Boolean)
  }, [allWorkloads, activeCloud, isFiltered, obs.data, wf.data, pipe.data])

  const top = useMemo(
    () =>
      [...scopedWorkloads]
        .sort((a, b) => Number(b?.risk_score || 0) - Number(a?.risk_score || 0))
        .slice(0, 8),
    [scopedWorkloads]
  )

  const coverageDisplay = useMemo(() => {
    const raw = isFiltered
      ? obs.data?.clouds?.[activeCloud]?.coverage_pct
      : obs.data?.overall_coverage_pct
    if (raw == null || raw === '') return '-'
    const num = Number(raw)
    return Number.isFinite(num) ? `${Math.round(num)}%` : '-'
  }, [obs.data, isFiltered, activeCloud])

  const wfStates = useMemo(
    () => (Array.isArray(wf.data?.states) ? wf.data.states : []),
    [wf.data]
  )

  const wfTotals = useMemo(() => {
    if (!wf.data) return {}
    if (isFiltered) {
      return wf.data?.counts_by_cloud?.[activeCloud] || {}
    }
    return wf.data?.totals || {}
  }, [wf.data, isFiltered, activeCloud])

  const slaOverdueCount = useMemo(() => {
    const cardsByState = wf.data?.cards
    if (cardsByState && typeof cardsByState === 'object') {
      let overdue = 0
      for (const st of wfStates) {
        if (!ACTIVE_SLA_STATES.has(st)) continue
        const list = Array.isArray(cardsByState[st]) ? cardsByState[st] : []
        for (const card of list) {
          if (isFiltered && String(card?.cloud || '').toLowerCase() !== activeCloud) continue
          if (card?.is_sla_overdue) overdue += 1
        }
      }
      return overdue
    }
    if (isFiltered) return 0
    const raw = Number(wf.data?.sla_overdue)
    return Number.isFinite(raw) ? raw : 0
  }, [wf.data, wfStates, isFiltered, activeCloud])

  const total = rows.reduce((a, r) => a + r.total, 0)
  const sum = (k) => rows.reduce((a, r) => a + r[k], 0)

  const scheduleData = schedule.data || null
  const scheduleNext = formatShortTime(scheduleData?.next_run_at)
  const scheduleLast = formatShortTime(scheduleData?.last_run_at)
  const scopedPipeline = isFiltered ? pipe.data?.clouds?.[activeCloud] || null : null

  if (!allWorkloads.length) return null

  return (
    <div className="mb-3 space-y-2.5" data-testid="cross-cloud-overview" data-tour="cross-cloud-overview">
      {isFiltered && (
        <div className="studio-well flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#529CCA]/25 px-3.5 py-2 text-xs">
          <div className="flex items-center gap-2 text-[#E6E6E5]">
            <span className="text-[#9B9A97]">Active cloud filter:</span>
            <CloudBadge cloud={activeCloud} />
            <span className="text-[11px] text-[#9B9A97] tabular-nums">
              {total} of {allWorkloads.length} workload{allWorkloads.length === 1 ? '' : 's'} shown
            </span>
          </div>
          {onChangeCloudFilter && (
            <button
              type="button"
              onClick={() => onChangeCloudFilter('all')}
              className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#529CCA] hover:underline"
            >
              <RotateCcw className="h-3 w-3" />
              <span>Reset to all clouds</span>
            </button>
          )}
        </div>
      )}

      {!rows.length ? (
        <div className="studio-well flex flex-wrap items-center justify-between gap-3 rounded-xl px-4 py-5 text-xs text-[#9B9A97]">
          <span>
            No <strong className="text-[#E6E6E5]">{activeCloudLabel}</strong> workloads were discovered in the latest scan.
          </span>
          {onChangeCloudFilter && (
            <button
              type="button"
              onClick={() => onChangeCloudFilter('all')}
              className="rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#529CCA] hover:bg-[#253D52]"
            >
              Show all clouds
            </button>
          )}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-5">
            <Kpi
              label={isFiltered ? `AI workloads (${activeCloudLabel})` : 'AI workloads'}
              value={total}
              sub={
                isFiltered
                  ? activeCloudLabel
                  : `${rows.length} cloud${rows.length > 1 ? 's' : ''}`
              }
            />
            <Kpi label="Critical / High" value={sum('risky')} tone={sum('risky') ? 'text-[#FF7369]' : 'text-[#4DAB9A]'} />
            <Kpi label="Shadow AI" value={sum('shadow')} tone={sum('shadow') ? 'text-[#FFA344]' : undefined} />
            <Kpi label="Agents" value={sum('agents')} tone="text-[#529CCA]" />
            <Kpi
              label="Observability"
              value={coverageDisplay}
              sub="signals on"
            />
          </div>

          <div className="studio-well rounded-xl px-3.5 py-2">
            <button
              type="button"
              onClick={() => setBreakdownOpen((v) => !v)}
              aria-expanded={breakdownOpen}
              className="flex w-full flex-wrap items-center justify-between gap-2 text-left text-[11px]"
            >
              <div className="flex flex-wrap items-center gap-2">
                <Layers className="h-3.5 w-3.5 text-[#529CCA]" />
                <span className="font-semibold text-[#E6E6E5]">
                  {isFiltered ? `${activeCloudLabel} breakdown & governance SLA` : 'Cloud comparison & governance SLA'}
                </span>
                <span className="flex flex-wrap items-center gap-1.5">
                  {rows.map((r) => (
                    <span key={r.cloud} className="inline-flex items-center gap-1 rounded-md border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 text-[10.5px] text-[#E6E6E5] tabular-nums">
                      <span className="uppercase text-[#9B9A97]">{r.cloud}</span>
                      <span>{r.total}</span>
                    </span>
                  ))}
                </span>
                {slaOverdueCount > 0 ? (
                  <span className="rounded-md border border-[#FF7369]/30 bg-[#3D2222] px-1.5 py-0.5 font-medium text-[#FF7369] tabular-nums">
                    {slaOverdueCount} SLA overdue
                  </span>
                ) : wf.data ? (
                  <span className="rounded-md border border-[#4DAB9A]/25 bg-[#1F352E] px-1.5 py-0.5 font-medium text-[#4DAB9A]">
                    72h SLA healthy
                  </span>
                ) : null}
              </div>
              <span className="inline-flex items-center gap-1 font-medium text-[#9B9A97]">
                <span>{breakdownOpen ? 'Hide details' : 'Show details'}</span>
                {breakdownOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
              </span>
            </button>
          </div>

          {breakdownOpen && (
            <div className="space-y-3">
          <SectionCard
            title={isFiltered ? `${activeCloudLabel} cloud posture` : 'Cloud comparison'}
            icon={Layers}
            right={
              <span className="text-[10.5px] text-[#9B9A97]">
                {isFiltered ? `scoped to ${activeCloudLabel}` : 'same model for every cloud'}
              </span>
            }
          >
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-left text-xs">
                <thead>
                  <tr className="text-[10.5px] uppercase tracking-wide text-[#9B9A97]">
                    {[
                      'Cloud',
                      'Workloads',
                      'Agents',
                      'Shadow',
                      'Critical/High',
                      'Avg risk',
                      'Observability',
                      'Governed',
                      'Last scan',
                    ].map((h) => (
                      <th key={h} className="pb-2 pr-4 font-medium">
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.cloud} className="border-t border-white/[0.06]">
                      <td className="py-2 pr-4">
                        <button
                          type="button"
                          onClick={() => onOpenTab?.(r.cloud === 'azure' ? 'surface' : r.cloud)}
                          className="hover:opacity-80"
                        >
                          <CloudBadge cloud={r.cloud} />
                        </button>
                      </td>
                      <td className="py-2 pr-4 font-mono tabular-nums">{r.total}</td>
                      <td className="py-2 pr-4 font-mono tabular-nums">{r.agents}</td>
                      <td className={`py-2 pr-4 font-mono tabular-nums ${r.shadow ? 'text-[#FFA344]' : ''}`}>
                        {r.shadow}
                      </td>
                      <td className={`py-2 pr-4 font-mono tabular-nums ${r.risky ? 'text-[#FF7369]' : ''}`}>
                        {r.risky}
                      </td>
                      <td className="py-2 pr-4 font-mono tabular-nums">{r.avgRisk}</td>
                      <td className="py-2 pr-4">
                        {r.coverage == null ? <StatusPill state="unknown" /> : <CoverageMeter pct={r.coverage} />}
                      </td>
                      <td className="py-2 pr-4">
                        {r.governedPct == null ? (
                          <StatusPill state="unknown" />
                        ) : (
                          <CoverageMeter pct={r.governedPct} label="Approved or verified" />
                        )}
                      </td>
                      <td className="py-2 pr-4">
                        {r.pipeline ? (
                          <StatusPill
                            state={r.pipeline.collector_errors ? 'partial' : 'ok'}
                            label={
                              r.pipeline.collector_errors
                                ? `${r.pipeline.collector_errors} collector error(s)`
                                : 'complete'
                            }
                          />
                        ) : (
                          <StatusPill state="unknown" />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mt-2 text-[10.5px] text-[#9B9A97]">
              Observability counts only signals that are verifiably on; silent and unknown signals count as gaps. Governed = approved or verified in the lifecycle.
            </p>
          </SectionCard>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SectionCard
              title={isFiltered ? `Highest risk in ${activeCloudLabel}` : 'Highest risk across clouds'}
              icon={ShieldAlert}
            >
              {top.length === 0 ? (
                <p className="text-xs text-[#9B9A97]">No workloads in scope.</p>
              ) : (
                <ul className="space-y-1.5">
                  {top.map((w) => {
                    const level = String(w?.risk_level || 'GUARDED').toUpperCase()
                    const cloud = getWorkloadCloud(w)
                    return (
                      <li key={w.id}>
                        <button
                          type="button"
                          onClick={() => onSelectWorkload?.(w.id)}
                          className="flex w-full items-center justify-between gap-3 rounded-lg px-2 py-1.5 text-left hover:bg-white/[0.04]"
                        >
                          <span className="flex min-w-0 items-center gap-2">
                            <CloudBadge cloud={cloud} />
                            <span className="truncate text-xs text-[#E6E6E5]">{w.name}</span>
                          </span>
                          <span className="flex shrink-0 items-center gap-2">
                            <StatusPill state={RISKY.has(level) ? 'off' : 'on'} label={level} />
                            <span className="font-mono text-xs tabular-nums text-[#9B9A97]">
                              {w.risk_score ?? 0}
                            </span>
                          </span>
                        </button>
                      </li>
                    )
                  })}
                </ul>
              )}
            </SectionCard>

            <SectionCard
              title="Governance & pipeline"
              icon={WorkflowIcon}
              right={
                <button
                  type="button"
                  onClick={() => onOpenTab?.('workflow')}
                  className="text-[11px] font-semibold text-[#529CCA] hover:underline"
                >
                  Open workflow
                </button>
              }
            >
              {wf.data ? (
                <div className="space-y-3">
                  <div className="flex flex-wrap gap-1.5">
                    {wfStates.map((s) => (
                      <span
                        key={s}
                        className="rounded-md border border-white/[0.08] bg-[#202020] px-2 py-1 text-[10.5px] text-[#E6E6E5]"
                      >
                        {String(s).replace(/_/g, ' ').toLowerCase()}{' '}
                        <b className="font-mono tabular-nums text-[#F0F0EF]">
                          {Number(wfTotals?.[s] ?? 0)}
                        </b>
                      </span>
                    ))}
                  </div>
                  <p className="text-xs text-[#9B9A97]">
                    {slaOverdueCount > 0 ? (
                      <span className="font-semibold text-[#FF7369]">
                        {slaOverdueCount} active workload{slaOverdueCount === 1 ? '' : 's'} past the 72-hour ownership SLA.
                      </span>
                    ) : (
                      `No active${isFiltered ? ` ${activeCloudLabel}` : ''} workloads past the 72-hour ownership SLA.`
                    )}
                  </p>
                  <div className="space-y-1.5 border-t border-white/[0.06] pt-2.5">
                    {pipe.data && (
                      <div className="flex flex-wrap items-center gap-2 text-xs text-[#9B9A97]">
                        <Activity className="h-3.5 w-3.5 shrink-0" />
                        <span>
                          Last scan ({pipe.data.mode || 'unknown'}
                          {isFiltered ? ` · ${activeCloudLabel}` : ''}):
                        </span>
                        <StatusPill
                          state={
                            scopedPipeline
                              ? scopedPipeline.collector_errors
                                ? 'partial'
                                : 'ok'
                              : pipe.data.state
                          }
                          label={
                            scopedPipeline
                              ? scopedPipeline.collector_errors
                                ? `${scopedPipeline.collector_errors} collector error(s)`
                                : 'complete'
                              : undefined
                          }
                        />
                      </div>
                    )}
                    {scheduleData && (
                      <div className="flex flex-wrap items-center gap-2 text-xs text-[#9B9A97]">
                        <Clock className="h-3.5 w-3.5 shrink-0" />
                        <span>Scheduled rescan:</span>
                        <StatusPill
                          state={
                            scheduleData.last_error
                              ? 'error'
                              : scheduleData.enabled
                                ? 'active'
                                : 'disabled'
                          }
                          label={
                            scheduleData.enabled
                              ? `every ${scheduleData.interval_minutes}m`
                              : 'manual only'
                          }
                        />
                        {scheduleData.enabled && scheduleNext && (
                          <span className="font-mono text-[10.5px] text-[#9B9A97] tabular-nums">
                            next {scheduleNext}
                          </span>
                        )}
                        {scheduleLast && (
                          <span className="font-mono text-[10.5px] text-[#9B9A97] tabular-nums">
                            last {scheduleLast} ({scheduleData.runs ?? 0} run{(scheduleData.runs ?? 0) === 1 ? '' : 's'})
                          </span>
                        )}
                        {scheduleData.last_error && (
                          <span className="truncate text-[10.5px] text-[#FF7369]" title={scheduleData.last_error}>
                            {scheduleData.last_error}
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <p className="text-xs text-[#9B9A97]">
                  {wf.error ? `Workflow data unavailable (${wf.error}).` : 'Loading...'}
                </p>
              )}
            </SectionCard>
          </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}
