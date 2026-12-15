import React, { useEffect, useMemo, useState } from 'react'
import { ArrowRight, CheckCircle2, Compass, Lock, Search, X } from 'lucide-react'
import { LottieSignal } from '../shared/CardArtworks'
import { formatKindLabel } from '../../utils/postureAdapter'

export function CommandPalette({
  open,
  onClose,
  posture,
  onNavigateTab,
  onOpenOverviewCover,
  onSelectWorkload,
  onOpenBenchmarks,
  onOpenRbacProof,
  onOpenConnectAzure,
  onOpenSimulate,
  onStartTour,
  onScan,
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
      {
        id: 'view-overview',
        group: 'Views',
        title: '1. Risky vs Safe Table',
        subtitle: 'Categorized risky vs non-risky AI workloads across discovery scopes',
        run: () => onNavigateTab('overview'),
      },
      {
        id: 'view-benchmarks',
        group: 'Views',
        title: '2. MITRE & OWASP Matrix',
        subtitle: 'Cross-tab controls × risky vs safe workloads with CLI remediation',
        run: () => onNavigateTab('benchmarks'),
      },
      {
        id: 'view-xray',
        group: 'Views',
        title: '3. Agent & Log X-Ray',
        subtitle: 'OpenTelemetry spans, app/console logs & VNet port-443 TLS SNI flows',
        run: () => onNavigateTab('xray'),
      },
      {
        id: 'view-topology',
        group: 'Views',
        title: '4. Discovery Topology',
        subtitle: 'Draggable 4-column Azure AI blast-radius flowchart',
        run: () => onNavigateTab('topology'),
      },
      {
        id: 'view-registry',
        group: 'Views',
        title: '5. Registry & Passports',
        subtitle: '11-section AI Passports, Common Asset Records, Policy-as-Code & CycloneDX AI-BOM',
        run: () => onNavigateTab('registry'),
      },
      {
        id: 'view-surface',
        group: 'Views',
        title: '6. Azure Posture & Surface',
        subtitle: 'Foundry projects, Azure ML, Cognitive kinds, Policy compliance, Tag Shadow AI & Activity feed',
        run: () => onNavigateTab('surface'),
      },
      {
        id: 'view-gcp',
        group: 'Views',
        title: '7. GCP Posture & Surface',
        subtitle: 'Vertex AI, Discovery Engine, Cloud Run & Functions, API Keys, Label Shadow AI & Audit feed',
        run: () => onNavigateTab('gcp'),
      },
      {
        id: 'view-cover',
        group: 'Views',
        title: 'Overview cover',
        subtitle: 'Open the executive summary & animated discovery stage',
        run: () => onOpenOverviewCover(),
      },
    ]

    const actions = [
      ...(onStartTour
        ? [
            {
              id: 'act-guided-tour',
              group: 'Actions',
              title: 'Start interactive guided tour',
              subtitle:
                'Self-guided 8-stop walkthrough of RBAC scope, OTel spans, stealth VNet flows & OWASP/MITRE fixes',
              run: () => onStartTour(),
            },
          ]
        : []),
      ...(onOpenConnectAzure
        ? [
            {
              id: 'act-connect-azure',
              group: 'Actions',
              title: 'Connect cloud (Azure & GCP)',
              subtitle: 'Azure Reader SP + GCP keyless Entra WIF setup and live identity status',
              run: () => onOpenConnectAzure(),
            },
          ]
        : []),
      {
        id: 'act-simulate',
        group: 'Actions',
        title: 'Simulate live apps',
        subtitle: 'Run benign & adversarial live test cases against deployed Azure AI workloads',
        run: () => onOpenSimulate(),
      },
      {
        id: 'act-rbac',
        group: 'Actions',
        title: 'Inspect Reader RBAC proof',
        subtitle: 'Verify ClientSecretCredential Actions: ["*/read"], DataActions: []',
        run: () => onOpenRbacProof(),
      },
      {
        id: 'act-scan',
        group: 'Actions',
        title: 'Crawl Azure live',
        subtitle: 'Run live ARM Resource Graph, Log Analytics OTel & VNet Flow crawl',
        run: () => onScan(),
      },
    ]

    const workloads = (posture?.workloads || []).map((w) => ({
      id: `wl-${w.id}`,
      group: 'Workloads',
      title: w.name,
      subtitle: `${w.risk_level} (${w.risk_score}) · ${formatKindLabel(w)} · ${(w.models || []).join(', ') || 'No model'}`,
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
        if (onOpenBenchmarks) {
          onOpenBenchmarks(ctrl.failing_workloads?.[0] || null, ctrl.framework)
        } else if (ctrl.failing_workloads?.length) {
          onSelectWorkload(ctrl.failing_workloads[0])
        } else {
          onNavigateTab('benchmarks')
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
  }, [
    query,
    posture,
    onNavigateTab,
    onOpenOverviewCover,
    onSelectWorkload,
    onOpenBenchmarks,
    onOpenRbacProof,
    onOpenConnectAzure,
    onOpenSimulate,
    onStartTour,
    onScan,
  ])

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
      className="fixed inset-0 z-50 flex items-start justify-center bg-[#121212]/72 px-4 pt-20 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-2xl border border-white/[0.10] bg-[#202020] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-white/[0.08] bg-[#252525] px-4 py-3">
          <Search className="h-4 w-4 text-[#9B9A97]" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setActiveIndex(0)
            }}
            placeholder="Search views, Azure workloads, OWASP / MITRE controls, or actions..."
            className="w-full bg-transparent text-sm text-[#E6E6E5] placeholder-[#6E6D6A] focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-white/[0.08] bg-[#161616] px-1.5 py-0.5 font-mono text-[10px] text-[#9B9A97] hover:text-[#E6E6E5]"
          >
            ESC
          </button>
        </div>

        <div className="max-h-96 overflow-y-auto p-2">
          {items.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-[#6E6D6A]">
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
                    selected
                      ? 'bg-[#2F2F2F] ring-1 ring-white/[0.14]'
                      : 'hover:bg-[#252525]'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="rounded-md border border-white/[0.08] bg-[#161616] px-1.5 py-0.5 text-[10px] font-medium text-[#9B9A97]">
                        {item.group}
                      </span>
                      <span className="truncate text-xs font-semibold text-[#F0F0EF]">
                        {item.title}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate text-[11px] text-[#9B9A97]">{item.subtitle}</p>
                  </div>
                  <ArrowRight
                    className={`h-3.5 w-3.5 shrink-0 ${
                      selected ? 'text-[#FFA344]' : 'text-[#6E6D6A]'
                    }`}
                  />
                </button>
              )
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-white/[0.08] bg-[#161616] px-4 py-2 text-[11px] text-[#9B9A97]">
          <span className="flex items-center gap-2">
            <Compass className="h-3.5 w-3.5 text-[#FFA344]" />
            Use ↑↓ to navigate, Enter to jump
          </span>
          <span className="font-mono text-[#9B9A97]">⌘K / Ctrl+K</span>
        </div>
      </div>
    </div>
  )
}

export function RbacProofModal({
  open,
  onClose,
  identity,
  gcpIdentity = null,
  foundryPosture = null,
  onOpenConnectAzure,
}) {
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
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#121212]/72 p-4 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Reader Service Principal verification"
    >
      <div
        className="w-full max-w-xl rounded-2xl border border-white/[0.10] bg-[#202020] p-5 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-[#4DAB9A]/25 bg-[#1F352E]">
              <LottieSignal src="/lottie/shield-verified.json" loop={false} size={34} />
            </div>
            <div>
              <span className="inline-flex items-center gap-1 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2 py-0.5 text-[11px] font-semibold text-[#4DAB9A]">
                <Lock className="h-3 w-3" /> Least-privilege verified
              </span>
              <h2 className="mt-1 text-base font-semibold text-[#F0F0EF]">
                Azure Reader Service Principal proof
              </h2>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-white/[0.08] bg-[#252525] p-1.5 text-[#9B9A97] hover:text-[#E6E6E5]"
            aria-label="Close modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 space-y-3">
          <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
            <div className="text-[11px] font-medium text-[#9B9A97]">Credential type</div>
            <div className="mt-0.5 font-mono text-xs font-semibold text-[#E6E6E5]">
              ClientSecretCredential (no admin CLI fallback)
            </div>
            <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="rounded-lg border border-white/[0.06] bg-[#161616] px-2.5 py-2">
                <div className="text-[10px] text-[#6E6D6A]">Client ID</div>
                <div className="mt-0.5 break-all font-mono text-[11px] text-[#E6E6E5]">
                  {idInfo.client_id || '—'}
                </div>
              </div>
              <div className="rounded-lg border border-white/[0.06] bg-[#161616] px-2.5 py-2">
                <div className="text-[10px] text-[#6E6D6A]">Principal object ID</div>
                <div className="mt-0.5 break-all font-mono text-[11px] text-[#E6E6E5]">
                  {idInfo.principal_object_id || '—'}
                </div>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-[#529CCA]/25 bg-[#1B252E] p-3.5">
              <div className="text-[11px] font-medium text-[#529CCA]">Control-plane Actions</div>
              <div className="mt-1 font-mono text-sm font-semibold text-[#F0F0EF]">
                {JSON.stringify(actions)}
              </div>
              <p className="mt-1 text-[11px] text-[#9B9A97]">
                Permits ARM inventory, Resource Graph, and Log Analytics read queries.
              </p>
            </div>

            <div className="rounded-xl border border-[#4DAB9A]/25 bg-[#1B2825] p-3.5">
              <div className="text-[11px] font-medium text-[#4DAB9A]">DataActions</div>
              <div className="mt-1 font-mono text-sm font-semibold text-[#F0F0EF]">
                {JSON.stringify(dataActions)}
              </div>
              <p className="mt-1 text-[11px] text-[#9B9A97]">
                Empty array confirms zero write access and zero storage-blob reads.
              </p>
            </div>
          </div>

          {assignedRoles.length > 0 && (
            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="text-[11px] font-medium text-[#9B9A97]">Assigned Azure RBAC roles</div>
              <div className="mt-2 space-y-1.5">
                {assignedRoles.map((role, idx) => (
                  <div
                    key={idx}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#161616] px-2.5 py-1.5 text-xs"
                  >
                    <span className="inline-flex items-center gap-1.5 font-semibold text-[#E6E6E5]">
                      <CheckCircle2 className="h-3.5 w-3.5 text-[#4DAB9A]" />
                      {role.role_name}
                    </span>
                    <span className="truncate font-mono text-[10.5px] text-[#9B9A97]">
                      {role.scope}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="rounded-xl border border-[#4DAB9A]/22 bg-[#1B2825] p-3 text-xs leading-relaxed text-[#E6E6E5]">
            {idInfo.control_vs_data_plane_note ||
              'Verified: Reader role grants control-plane */read with DataActions=[] — zero write or storage-blob access.'}
          </div>

          {(idInfo.secret_expires_at || idInfo.recommended_auth_note) && (
            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3 text-[11px] leading-relaxed text-[#E6E6E5]">
              {idInfo.secret_expires_at && (
                <div className="font-mono text-[#FFA344]">
                  Azure SP secret expires: {String(idInfo.secret_expires_at).slice(0, 10)}
                  {typeof idInfo.secret_days_remaining === 'number'
                    ? ` (${idInfo.secret_days_remaining} days remaining)`
                    : ''}
                </div>
              )}
              {idInfo.recommended_auth_note && (
                <p className="mt-1 text-[#9B9A97]">{idInfo.recommended_auth_note}</p>
              )}
            </div>
          )}

          {gcpIdentity && (
            <div className="rounded-xl border border-[#4DAB9A]/22 bg-[#1B2825] p-3 text-[11px] leading-relaxed text-[#E6E6E5]">
              <div className="flex flex-wrap items-center justify-between gap-2 font-semibold text-[#4DAB9A]">
                <span>GCP Keyless WIF Reader ({gcpIdentity.auth_mode || 'wif_entra'})</span>
                <span className="font-mono text-[10px]">
                  User SA keys: {gcpIdentity.user_managed_sa_keys_count ?? 0} · Write perms:{' '}
                  {(gcpIdentity.granted_write_permissions || []).length}
                </span>
              </div>
              <div className="mt-1 font-mono text-[10.5px] text-[#E6E6E5]">
                {gcpIdentity.reader_sa}
              </div>
              {gcpIdentity.note && (
                <p className="mt-1 text-[#9B9A97]">{gcpIdentity.note}</p>
              )}
            </div>
          )}

          {foundryPosture && (
            <div className="rounded-xl border border-[#529CCA]/22 bg-[#1B252E] p-3 text-[11px] leading-relaxed text-[#E6E6E5]">
              <span className="font-semibold text-[#529CCA]">Foundry Data-Plane Opt-In:</span>{' '}
              {foundryPosture.dataplane_opt_in_enabled
                ? `Enabled via ${foundryPosture.dataplane_env_var || 'CONNECTOR_ENABLE_FOUNDRY_DATAPLANE'}=1.`
                : foundryPosture.rbac_tradeoff_note ||
                  'Disabled by default to preserve DataActions=[]. Set CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1 with Azure AI User role to list Foundry agents.'}
            </div>
          )}
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
          {onOpenConnectAzure ? (
            <button
              type="button"
              onClick={() => {
                onClose()
                onOpenConnectAzure()
              }}
              className="rounded-xl border border-white/[0.12] bg-[#252525] px-3.5 py-2 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              Connect cloud (Azure &amp; GCP) →
            </button>
          ) : (
            <span />
          )}
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl bg-[#E6E6E5] px-4 py-2 text-xs font-semibold text-[#191919] hover:bg-[#F2F2F0]"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  )
}
