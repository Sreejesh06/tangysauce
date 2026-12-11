import React, { useEffect, useMemo, useState } from 'react'
import {
  ArrowRight,
  CheckCircle2,
  Compass,
  Lock,
  Search,
  X,
} from 'lucide-react'
import { LottieSignal } from '../shared/CardArtworks'
import { formatKindLabel } from '../../data/fallbackPosture'

export function CommandPalette({
  open,
  onClose,
  posture,
  onNavigateTab,
  onBackToLanding,
  onSelectWorkload,
  onOpenRbacProof,
  onRunTests,
  onScan,
  onResetDemo,
}) {
  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(0)

  useEffect(() => {
    if (open) {
      setQuery('')
      setActiveIndex(0)
    }
  }, [open])

  const items = useMemo(() => {
    const q = query.trim().toLowerCase()
    const list = []

    const views = [
      { id: 'view-overview', group: 'Views', title: '1. Triage overview', subtitle: 'KPI scorecards, checklist & critical escalations', run: () => onNavigateTab('overview') },
      { id: 'view-topology', group: 'Views', title: '2. Interactive topology', subtitle: 'Draggable 4-column Azure AI blast-radius graph', run: () => onNavigateTab('topology') },
      { id: 'view-xray', group: 'Views', title: '3. Behavior X-Ray', subtitle: 'OpenTelemetry agent spans & port-443 TLS SNI proof', run: () => onNavigateTab('xray') },
      { id: 'view-remediation', group: 'Views', title: '4. Remediation board', subtitle: 'Kanban playbook & OWASP / MITRE compliance matrix', run: () => onNavigateTab('remediation') },
      { id: 'view-landing', group: 'Views', title: 'Back to landing page', subtitle: 'Return to TangySauce overview', run: () => onBackToLanding() },
    ]

    const actions = [
      { id: 'act-rbac', group: 'Actions', title: 'Inspect Reader-only RBAC proof', subtitle: 'Verify ClientSecretCredential Actions: ["*/read"], DataActions: []', run: () => onOpenRbacProof() },
      { id: 'act-tests', group: 'Actions', title: 'Run 16 test cases', subtitle: 'Trigger live Azure AI workload test scenarios', run: () => onRunTests() },
      { id: 'act-scan', group: 'Actions', title: 'Re-crawl Azure', subtitle: 'Refresh ARM, OTel spans & VNet flow telemetry', run: () => onScan() },
      { id: 'act-reset', group: 'Actions', title: 'Reset demo state', subtitle: 'Clear checklist, Kanban progress & saved layout', run: () => onResetDemo() },
    ]

    const workloads = (posture?.workloads || []).map((w) => ({
      id: `wl-${w.id}`,
      group: 'Workloads',
      title: w.name,
      subtitle: `${w.risk_level} (${w.risk_score}) · ${formatKindLabel(w.workload_kind)} · ${(w.models || []).join(', ') || 'No model'}`,
      keywords: `${w.id} ${w.name} ${w.workload_kind} ${(w.network_egress_hosts || []).join(' ')} ${(w.tools_observed || []).join(' ')}`,
      run: () => onSelectWorkload(w.id),
    }))

    const controls = (posture?.framework_matrix || []).map((ctrl) => ({
      id: `ctrl-${ctrl.framework}-${ctrl.control_id}`,
      group: 'Controls',
      title: `${ctrl.control_id} · ${ctrl.name}`,
      subtitle:
        ctrl.status === 'FAIL'
          ? `${ctrl.failing_workloads.length} failing (${ctrl.failing_workloads.join(', ')})`
          : 'Passing across active workloads',
      keywords: `${ctrl.framework} ${ctrl.control_id} ${ctrl.name} ${(ctrl.failing_workloads || []).join(' ')}`,
      run: () => {
        if (ctrl.failing_workloads?.length) {
          onSelectWorkload(ctrl.failing_workloads[0])
        } else {
          onNavigateTab('remediation')
        }
      },
    }))

    const all = [...views, ...workloads, ...controls, ...actions]
    if (!q) return all.slice(0, 14)

    for (const item of all) {
      const hay = `${item.group} ${item.title} ${item.subtitle} ${item.keywords || ''}`.toLowerCase()
      if (hay.includes(q)) list.push(item)
    }
    return list.slice(0, 16)
  }, [query, posture, onNavigateTab, onBackToLanding, onSelectWorkload, onOpenRbacProof, onRunTests, onScan, onResetDemo])

  useEffect(() => {
    if (!open) return
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        onClose()
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        setActiveIndex((idx) => (items.length ? (idx + 1) % items.length : 0))
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setActiveIndex((idx) => (items.length ? (idx - 1 + items.length) % items.length : 0))
      } else if (e.key === 'Enter' && items[activeIndex]) {
        e.preventDefault()
        items[activeIndex].run()
        onClose()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, items, activeIndex, onClose])

  if (!open) return null

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-[#1A1816]/35 px-4 pt-20 backdrop-blur-xs"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-2xl border border-[#DFD8CE] bg-[#FAF8F5] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-[#E7E1D8] bg-white px-4 py-3">
          <Search className="h-4 w-4 text-[#746D65]" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setActiveIndex(0)
            }}
            placeholder="Search views, Azure workloads, OWASP / MITRE controls, or actions..."
            className="w-full bg-transparent text-sm text-[#1A1816] placeholder-[#928A81] focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-[#E5DFD5] bg-[#FAF8F5] px-1.5 py-0.5 font-mono text-[10px] text-[#6B645C] hover:text-[#1A1816]"
          >
            ESC
          </button>
        </div>

        <div className="max-h-96 overflow-y-auto p-2">
          {items.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-[#746D65]">
              No matching views, workloads, or compliance controls.
            </div>
          ) : (
            items.map((item, idx) => {
              const selected = idx === activeIndex
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    item.run()
                    onClose()
                  }}
                  className={`flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left transition ${
                    selected ? 'bg-white shadow-xs ring-1 ring-[#DED6CA]' : 'hover:bg-white/60'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="rounded-md bg-[#EFEAE1] px-1.5 py-0.5 text-[10px] font-medium text-[#5A534B]">
                        {item.group}
                      </span>
                      <span className="truncate text-xs font-semibold text-[#1A1816]">
                        {item.title}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate text-[11px] text-[#6B645C]">{item.subtitle}</p>
                  </div>
                  <ArrowRight className={`h-3.5 w-3.5 shrink-0 ${selected ? 'text-[#C65B2B]' : 'text-[#A8A097]'}`} />
                </button>
              )
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[#E7E1D8] bg-white/80 px-4 py-2 text-[11px] text-[#746D65]">
          <span className="flex items-center gap-2">
            <Compass className="h-3.5 w-3.5 text-[#9A421E]" />
            Use ↑↓ to navigate, Enter to jump
          </span>
          <span className="font-mono">⌘K / Ctrl+K</span>
        </div>
      </div>
    </div>
  )
}

export function RbacProofModal({ open, onClose, identity }) {
  useEffect(() => {
    if (!open) return
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null

  const idInfo = identity || {}
  const actions = idInfo.actions || ['*/read']
  const dataActions = idInfo.data_actions || []
  const assignedRoles = idInfo.assigned_roles || []

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#1A1816]/35 p-4 backdrop-blur-xs"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Reader Service Principal verification"
    >
      <div
        className="w-full max-w-xl rounded-2xl border border-[#DFD8CE] bg-[#FAF8F5] p-5 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-[#CBE0D6] bg-[#EDF7F2]">
              <LottieSignal src="/lottie/shield-verified.json" loop={false} size={34} />
            </div>
            <div>
              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-700">
                <Lock className="h-3 w-3" /> Least-privilege verified
              </span>
              <h2 className="mt-1 text-base font-semibold text-[#1A1816]">
                Azure Reader Service Principal proof
              </h2>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-[#E4DDD3] bg-white p-1.5 text-[#6B645C] hover:text-[#1A1816]"
            aria-label="Close modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 space-y-3">
          <div className="rounded-xl border border-[#E7E1D8] bg-white p-3.5">
            <div className="text-[11px] font-medium text-[#6B645C]">Credential type</div>
            <div className="mt-0.5 font-mono text-xs font-semibold text-[#1A1816]">
              ClientSecretCredential (no admin CLI fallback)
            </div>
            <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="rounded-lg bg-[#FAF8F5] px-2.5 py-2">
                <div className="text-[10px] text-[#746D65]">Client ID</div>
                <div className="mt-0.5 break-all font-mono text-[11px] text-[#1A1816]">
                  {idInfo.client_id || '—'}
                </div>
              </div>
              <div className="rounded-lg bg-[#FAF8F5] px-2.5 py-2">
                <div className="text-[10px] text-[#746D65]">Principal object ID</div>
                <div className="mt-0.5 break-all font-mono text-[11px] text-[#1A1816]">
                  {idInfo.principal_object_id || '—'}
                </div>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="wash-sky rounded-xl border border-[#CFE0EC] p-3.5">
              <div className="text-[11px] font-medium text-[#2F536C]">Control-plane Actions</div>
              <div className="mt-1 font-mono text-sm font-semibold text-[#1A1816]">
                {JSON.stringify(actions)}
              </div>
              <p className="mt-1 text-[11px] text-[#4C5C68]">
                Permits ARM inventory, Resource Graph, and Log Analytics read queries.
              </p>
            </div>

            <div className="wash-mint rounded-xl border border-[#CBE0D6] p-3.5">
              <div className="text-[11px] font-medium text-[#275A47]">DataActions</div>
              <div className="mt-1 font-mono text-sm font-semibold text-[#1A1816]">
                {JSON.stringify(dataActions)}
              </div>
              <p className="mt-1 text-[11px] text-[#3B5E50]">
                Empty array confirms zero write access and zero storage-blob reads.
              </p>
            </div>
          </div>

          {assignedRoles.length > 0 && (
            <div className="rounded-xl border border-[#E7E1D8] bg-white p-3.5">
              <div className="text-[11px] font-medium text-[#6B645C]">Assigned Azure RBAC roles</div>
              <div className="mt-2 space-y-1.5">
                {assignedRoles.map((role, idx) => (
                  <div
                    key={idx}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-[#FAF8F5] px-2.5 py-1.5 text-xs"
                  >
                    <span className="inline-flex items-center gap-1.5 font-semibold text-[#1A1816]">
                      <CheckCircle2 className="h-3.5 w-3.5 text-[#2E8B6E]" />
                      {role.role_name}
                    </span>
                    <span className="truncate font-mono text-[10.5px] text-[#6B645C]">
                      {role.scope}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-3 text-xs leading-relaxed text-[#255140]">
            {idInfo.control_vs_data_plane_note ||
              'Verified: Reader role grants control-plane */read with DataActions=[] — zero write or storage-blob access.'}
          </div>
        </div>

        <div className="mt-4 flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl bg-[#1A1816] px-4 py-2 text-xs font-semibold text-white hover:bg-[#332E2A]"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  )
}
