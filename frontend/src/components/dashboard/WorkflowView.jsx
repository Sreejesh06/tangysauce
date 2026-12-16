import React, { useCallback, useEffect, useState } from 'react'
import { Activity, ClipboardList, Loader2, Wrench } from 'lucide-react'
import { CloudBadge, EvidenceList, SectionCard, Stepper, StatusPill, useApi } from '../shared/ui'

const STATE_TONE = {
  DISCOVERED: 'text-[#9B9A97]', CLASSIFIED: 'text-[#529CCA]', OWNER_ASSIGNED: 'text-[#9A6DD7]', APPROVED: 'text-[#4DAB9A]',
  REJECTED: 'text-[#FF7369]', REMEDIATING: 'text-[#FFA344]', VERIFIED: 'text-[#4DAB9A]', RETIRED: 'text-[#6E6D6A]',
}
const SUBTABS = [['board', 'Lifecycle'], ['remediation', 'Remediation'], ['pipeline', 'Scan pipeline']]
const STEP_LABELS = { advice: 'Advice', plan: 'Control plan', dry_run: 'Dry run', confirm: 'Confirm', verify: 'Verify' }

function Board({ posture, selected, onSelect }) {
  const { data, error, loading, reload } = useApi('/api/workflow/summary', [posture?.scanned_at])
  const [detail, setDetail] = useState(null)
  const [form, setForm] = useState({ owner: '', note: '' })
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')

  const loadDetail = useCallback(async (id) => {
    if (!id) return setDetail(null)
    try {
      const res = await fetch(`/api/workflow/${encodeURIComponent(id)}`)
      setDetail(res.ok ? await res.json() : null)
    } catch { setDetail(null) }
  }, [])
  useEffect(() => { loadDetail(selected) }, [selected, loadDetail])

  const move = async (to) => {
    setBusy(true); setMsg('')
    try {
      const res = await fetch(`/api/workflow/${encodeURIComponent(selected)}/transition`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to_state: to, owner: form.owner, note: form.note, actor: 'studio-user' }),
      })
      const body = await res.json()
      if (!res.ok) setMsg(body.detail || `HTTP ${res.status}`)
      else { setDetail(body); setMsg(`Moved to ${to}.`); setForm({ owner: '', note: '' }); reload() }
    } catch (e) { setMsg(String(e.message || e)) }
    setBusy(false)
  }

  if (loading && !data) return <div className="flex items-center gap-2 p-4 text-sm text-[#9B9A97]"><Loader2 className="h-4 w-4 animate-spin" />Loading lifecycle...</div>
  if (error) return <div className="studio-well rounded-xl p-4 text-sm text-[#FF7369]">Workflow unavailable ({error}).</div>

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_360px]">
      <div className="overflow-x-auto pb-2">
        <div className="flex min-w-max gap-3">
          {data.states.map((st) => (
            <div key={st} className="w-[190px] shrink-0">
              <div className="mb-2 flex items-center justify-between px-1">
                <span className={`text-[11px] font-semibold uppercase tracking-wide ${STATE_TONE[st]}`}>{st.replace('_', ' ')}</span>
                <span className="font-mono text-[10.5px] text-[#6E6D6A]">{data.totals[st]}</span>
              </div>
              <div className="space-y-2">
                {data.cards[st].map((c) => (
                  <button key={c.workload_id} type="button" onClick={() => { onSelect(c.workload_id); setMsg('') }}
                    className={`studio-well w-full rounded-lg p-2.5 text-left ${selected === c.workload_id ? 'ring-1 ring-[#529CCA]/60' : ''}`}>
                    <div className="mb-1 flex items-center justify-between gap-1"><CloudBadge cloud={c.cloud} />{c.is_sla_overdue && <StatusPill state="off" label="SLA overdue" />}</div>
                    <div className="truncate text-xs font-medium text-[#E6E6E5]">{c.name}</div>
                    <div className="mt-0.5 truncate text-[10.5px] text-[#6E6D6A]">{c.owner || 'no owner'}{c.is_agent ? ' · agent' : ''}</div>
                  </button>
                ))}
                {data.cards[st].length === 0 && <div className="rounded-lg border border-dashed border-white/[0.08] p-3 text-center text-[10.5px] text-[#6E6D6A]">empty</div>}
              </div>
            </div>
          ))}
        </div>
      </div>

      <SectionCard title={detail ? detail.name : 'Select a workload'} icon={ClipboardList} right={detail && <CloudBadge cloud={detail.cloud} />}>
        {!detail ? <p className="text-xs text-[#6E6D6A]">Pick a card to see its history and the transitions allowed from its current state.</p> : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className={`font-semibold ${STATE_TONE[detail.state]}`}>{detail.state.replace('_', ' ')}</span>
              {detail.sla.is_overdue ? <StatusPill state="off" label={`SLA overdue ${Math.round(detail.sla.hours_unassigned)}h`} /> : <StatusPill state="on" label={detail.owner ? 'owned' : `${Math.round(detail.sla.hours_unassigned)}h of ${detail.sla.sla_hours}h`} />}
            </div>
            <div className="grid grid-cols-1 gap-2">
              <input value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} placeholder="Owner (needed to assign or approve)" aria-label="Owner" className="rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A]" />
              <input value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} placeholder="Note (required to verify: what proves it is fixed)" aria-label="Note" className="rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A]" />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {detail.allowed_transitions.map((to) => (
                <button key={to} type="button" disabled={busy} onClick={() => move(to)} className="rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-2.5 py-1 text-[11px] font-semibold text-[#529CCA] hover:bg-[#253D52] disabled:opacity-50">{to.replace('_', ' ').toLowerCase()}</button>
              ))}
            </div>
            {msg && <p className="text-[11px] font-medium text-[#F2C94C]">{msg}</p>}
            <div>
              <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-[#6E6D6A]">History</h4>
              {detail.events.length === 0 ? <p className="text-xs text-[#6E6D6A]">No transitions recorded yet.</p> : (
                <ul className="space-y-1.5">{[...detail.events].reverse().map((e) => (
                  <li key={e.event_id} className="text-xs text-[#E6E6E5]"><span className="font-mono text-[10.5px] text-[#6E6D6A]">{new Date(e.at).toLocaleString()}</span><br />{e.from_state.toLowerCase()} → <b>{e.to_state.toLowerCase()}</b> by {e.actor}{e.note ? ` — ${e.note}` : ''}</li>
                ))}</ul>
              )}
            </div>
          </div>
        )}
      </SectionCard>
    </div>
  )
}

function Remediation({ selected, workloads, onSelect }) {
  const { data, error, loading } = useApi(selected ? `/api/workflow/${encodeURIComponent(selected)}/remediation` : '/api/workflow/summary', [selected])
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        <label htmlFor="wf-wl" className="text-xs text-[#9B9A97]">Workload</label>
        <select id="wf-wl" value={selected || ''} onChange={(e) => onSelect(e.target.value)} className="rounded-lg border border-white/[0.10] bg-[#191919] px-2.5 py-1.5 text-xs text-[#E6E6E5]">
          <option value="">Select...</option>
          {workloads.map((w) => <option key={w.id} value={w.id}>{String(w.cloud || 'azure').toUpperCase()} · {w.name}</option>)}
        </select>
      </div>
      {!selected ? <p className="text-xs text-[#6E6D6A]">Select a workload to see its remediation path.</p> : loading ? <Loader2 className="h-4 w-4 animate-spin text-[#9B9A97]" /> : error ? <div className="studio-well rounded-xl p-4 text-sm text-[#FF7369]">Unavailable ({error}).</div> : data?.steps && (
        <>
          <div className="flex flex-wrap items-center gap-2 text-xs text-[#9B9A97]">
            <CloudBadge cloud={data.cloud} /> {data.execution_path === 'none' ? 'No execution path on this cloud: advisory only.' : data.execution_enabled ? 'Execution is enabled on this server (opt-in, dry-run first).' : 'Execution is disabled on this server: plans and dry-runs only.'}
          </div>
          <Stepper current={0} steps={data.steps.map((s) => ({ key: s.step, label: STEP_LABELS[s.step], hint: s.status.replace('_', ' ') }))} />
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            {data.steps.map((s) => (
              <SectionCard key={s.step} title={STEP_LABELS[s.step]} icon={Wrench} right={<StatusPill state={['ready', 'available'].includes(s.status) ? 'on' : s.status === 'manual' ? 'silent' : 'not_applicable'} label={s.status.replace('_', ' ')} />}>
                {s.step === 'advice' && <><p className="mb-2 text-xs text-[#E6E6E5]">{s.rationale}</p>{s.cli && <pre className="max-h-40 overflow-auto rounded-lg bg-[#151515] p-2 font-mono text-[10.5px] text-[#9B9A97]">{s.cli}</pre>}{s.verification && <p className="mt-2 text-[11px] text-[#9B9A97]">Verify: {s.verification}</p>}</>}
                {s.step === 'plan' && (s.items.length ? <EvidenceList items={s.items.map((i) => `${i.rule_id} -> ${i.control}`)} /> : <p className="text-xs text-[#6E6D6A]">{s.status === 'not_applicable' ? 'No generated control plan for this cloud.' : 'No plan items for this workload.'}</p>)}
                {s.step === 'plan' && s.needs_configuration?.length > 0 && <p className="mt-2 text-[11px] text-[#F2C94C]">Needs configuration: {s.needs_configuration.join('; ')}</p>}
                {s.step === 'dry_run' && <p className="text-xs text-[#E6E6E5]">{s.note}{s.endpoint && <><br /><code className="font-mono text-[10.5px] text-[#529CCA]">POST {s.endpoint}</code> ({s.default})</>}</p>}
                {s.step === 'confirm' && <><p className="mb-1 text-xs text-[#E6E6E5]">{s.note}</p>{s.requires?.length > 0 && <EvidenceList items={s.requires} />}<p className="mt-2 text-[10.5px] text-[#6E6D6A]">The studio never holds control tokens: run the confirmed call from your own tooling.</p></>}
                {s.step === 'verify' && <p className="text-xs text-[#E6E6E5]">{s.note}</p>}
              </SectionCard>
            ))}
          </div>
        </>
      )}
    </div>
  )
}

function Pipeline({ posture }) {
  const { data, error, loading } = useApi('/api/pipeline', [posture?.scanned_at])
  if (loading && !data) return <Loader2 className="h-4 w-4 animate-spin text-[#9B9A97]" />
  if (error) return <div className="studio-well rounded-xl p-4 text-sm text-[#FF7369]">Pipeline status unavailable ({error}).</div>
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2 text-xs text-[#9B9A97]"><Activity className="h-3.5 w-3.5" />Run ({data.mode}) <StatusPill state={data.state} />{data.error && <span className="text-[#FF7369]">{data.error}</span>}</div>
      {Object.entries(data.clouds).map(([cloud, info]) => (
        <SectionCard key={cloud} title={`${cloud.toUpperCase()} pipeline`} icon={Activity} right={<span className="text-[10.5px] text-[#6E6D6A]">{info.workloads} workload(s) · {info.collector_errors} collector error(s)</span>}>
          <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
            {Object.entries(info.stages).map(([name, st]) => (
              <div key={name} className="rounded-lg border border-white/[0.08] bg-[#202020] p-2.5">
                <div className="mb-1 flex items-center justify-between"><span className="text-xs font-semibold capitalize text-[#F0F0EF]">{name}</span><StatusPill state={st.status} /></div>
                <div className="font-mono text-[10.5px] text-[#6E6D6A]">{st.duration_ms == null ? '-' : `${st.duration_ms} ms`}</div>
                {st.note && <div className="mt-0.5 text-[10.5px] text-[#9B9A97]">{st.note}</div>}
              </div>
            ))}
          </div>
        </SectionCard>
      ))}
    </div>
  )
}

export default function WorkflowView({ posture, selectedId, onSelectWorkload }) {
  const [tab, setTab] = useState('board')
  return (
    <div className="space-y-4" data-tour="workflow-view">
      <div className="flex gap-1 border-b border-white/[0.08]">
        {SUBTABS.map(([id, label]) => (
          <button key={id} type="button" onClick={() => setTab(id)} className={`-mb-px border-b-2 px-3 py-2 text-xs font-semibold ${tab === id ? 'border-[#529CCA] text-[#529CCA]' : 'border-transparent text-[#9B9A97] hover:text-[#E6E6E5]'}`}>{label}</button>
        ))}
      </div>
      {tab === 'board' && <Board posture={posture} selected={selectedId} onSelect={onSelectWorkload} />}
      {tab === 'remediation' && <Remediation selected={selectedId} workloads={posture?.workloads || []} onSelect={onSelectWorkload} />}
      {tab === 'pipeline' && <Pipeline posture={posture} />}
    </div>
  )
}
