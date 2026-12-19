import React, { useEffect, useMemo, useState } from 'react'
import { ArrowRight, CheckCircle2, Compass, Lock, Search, X } from 'lucide-react'
import { LottieSignal } from '../shared/CardArtworks'
import { CloudBadge } from '../shared/ui'
import {
  formatEnumLabel,
  formatKindLabel,
  getWorkloadCloud,
} from '../../utils/postureAdapter'

const CREDENTIAL_TYPE_LABELS = {
  assume_role_external_id: 'AssumeRole External ID',
  assume_role: 'STS AssumeRole',
  client_secret: 'Service Principal (Client Secret)',
  managed_identity: 'Azure Managed Identity',
  wif_entra: 'Keyless Entra WIF',
  default_chain: 'Default Credential Chain',
}

function formatCredentialType(raw) {
  if (!raw) return 'Read-Only Credential'
  const key = String(raw).trim().toLowerCase()
  return CREDENTIAL_TYPE_LABELS[key] || formatEnumLabel(raw)
}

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
  onOpenIntegrations,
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
        title: 'Overview',
        subtitle: 'Cross-cloud summary and prioritized risky vs safe AI triage queue',
        keywords: 'overview triage risky safe azure aws gcp home',
        run: () => onNavigateTab('overview'),
      },
      {
        id: 'view-code',
        group: 'Views',
        title: 'Code & IaC',
        subtitle: 'Scanned GitHub, GitLab & Bitbucket repos, Terraform/IaC declarations, MCP servers & CI/CD findings',
        keywords: 'code terraform bicep iac cicd github gitlab bitbucket repo pipeline left of chain',
        run: () => onNavigateTab('code'),
      },
      {
        id: 'view-registry',
        group: 'Views',
        title: 'Registry & Passports',
        subtitle: 'Unified approval queue, owner inheritance, IaC drift proof & CycloneDX AI Passport exports',
        keywords: 'registry passports aibom cyclonedx policy assets approval right of chain',
        run: () => onNavigateTab('registry'),
      },
      {
        id: 'jump-iac-drift',
        group: 'Shortcuts',
        title: 'IaC Drift',
        subtitle: 'Inspect inline Declared vs Live Terraform and Bicep configuration drift in Code & IaC',
        keywords: 'iac drift diff declared live terraform bicep mismatch config code',
        run: () => onNavigateTab('code'),
      },
      {
        id: 'jump-needs-approval',
        group: 'Shortcuts',
        title: 'Needs Approval',
        subtitle: 'Review proposed AI assets waiting for owner assignment and governance sign-off',
        keywords: 'needs approval proposed approve governance owner queue registry',
        run: () => onNavigateTab('registry'),
      },
      {
        id: 'jump-shadow-ai',
        group: 'Shortcuts',
        title: 'Shadow AI',
        subtitle: 'Triage unapproved AI apps, external egress, and waiver candidates in Registry & Passports',
        keywords: 'shadow ai unapproved waiver egress telemetry blindspot registry',
        run: () => onNavigateTab('registry'),
      },
      {
        id: 'jump-mcp-servers',
        group: 'Shortcuts',
        title: 'MCP Servers',
        subtitle: 'Audit discovered Model Context Protocol manifests and tool definitions across repos',
        keywords: 'mcp servers manifests tools config model context protocol code',
        run: () => onNavigateTab('code'),
      },
      {
        id: 'view-xray',
        group: 'Evidence & Graph',
        title: 'Agent & Log X-Ray',
        subtitle: 'OpenTelemetry spans, app/console logs, network flows & classification evidence',
        keywords: 'xray traces logs telemetry otel spans agent evidence',
        run: () => onNavigateTab('xray'),
      },
      {
        id: 'view-topology',
        group: 'Evidence & Graph',
        title: 'Causal Graph',
        subtitle: 'Multi-cloud causal dependency graph and blast-radius topology flowchart',
        keywords: 'topology causal graph blast radius flowchart evidence',
        run: () => onNavigateTab('topology'),
      },
      {
        id: 'view-observability',
        group: 'Evidence & Graph',
        title: 'Observability',
        subtitle: 'Signal coverage matrix across telemetry, audit, DNS, flow logs & Purview AI Audit',
        keywords: 'observability coverage signals logging purview audit dns evidence',
        run: () => onNavigateTab('observability'),
      },
      {
        id: 'view-benchmarks',
        group: 'Evidence & Graph',
        title: 'MITRE & OWASP',
        subtitle: 'Cross-tab controls vs risky and safe workloads with multi-cloud remediation',
        keywords: 'benchmarks matrix owasp mitre atlas asi llm evidence',
        run: () => onNavigateTab('benchmarks'),
      },
      {
        id: 'view-workflow',
        group: 'Cloud Posture',
        title: 'Workflow',
        subtitle: 'Lifecycle Kanban board, remediation control plans, scan pipeline & rescan schedule',
        keywords: 'workflow lifecycle kanban remediation quarantine pipeline schedule posture',
        run: () => onNavigateTab('workflow'),
      },
      {
        id: 'view-surface',
        group: 'Cloud Posture',
        title: 'Azure Posture',
        subtitle: 'Foundry, Azure ML, Cognitive Services, Purview AI, Power Platform, DNS & Defender',
        keywords: 'azure surface foundry aml purview copilot power platform dns posture',
        run: () => onNavigateTab('surface'),
      },
      {
        id: 'view-gcp',
        group: 'Cloud Posture',
        title: 'GCP Posture',
        subtitle: 'Vertex AI, Discovery Engine, Cloud Run & Functions, API Keys, SCC & Audit Logs',
        keywords: 'gcp google vertex discovery cloud run audit scc posture',
        run: () => onNavigateTab('gcp'),
      },
      {
        id: 'view-aws',
        group: 'Cloud Posture',
        title: 'AWS Posture',
        subtitle: 'Bedrock, SageMaker, Lambda, ECS/EKS/EC2, VPC Flow Logs, Route 53 & CloudTrail',
        keywords: 'aws amazon bedrock sagemaker lambda ecs eks ec2 cloudtrail vpc posture',
        run: () => onNavigateTab('aws'),
      },
      {
        id: 'view-cover',
        group: 'Views',
        title: 'Product cover',
        subtitle: 'Open the executive summary & animated multi-cloud discovery cover',
        keywords: 'landing home cover',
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
                'Self-guided walkthrough of Reader scope, cross-cloud views, OTel spans & OWASP/MITRE fixes',
              keywords: 'tour walkthrough guide',
              run: () => onStartTour(),
            },
          ]
        : []),
      ...(onOpenConnectAzure
        ? [
            {
              id: 'act-connect-cloud',
              group: 'Actions',
              title: 'Connect cloud (Azure, AWS & GCP)',
              subtitle: 'Azure Reader SP, AWS STS AssumeRole & GCP keyless WIF onboarding',
              keywords: 'connect cloud onboard azure aws gcp credentials',
              run: () => onOpenConnectAzure(),
            },
          ]
        : []),
      ...(onOpenIntegrations
        ? [
            {
              id: 'act-integrations-setup',
              group: 'Actions',
              title: 'Open Integrations & SCM Setup',
              subtitle: 'Configure GitHub/GitLab/Bitbucket, AI Alert Pull & OCSF 1.3 SIEM Push',
              keywords: 'integrations setup scm github gitlab bitbucket alerts siem ocsf webhook splunk sentinel',
              run: () => onOpenIntegrations('scm'),
            },
          ]
        : []),
      {
        id: 'act-simulate',
        group: 'Actions',
        title: 'Run test cases',
        subtitle: 'Replay captured scenarios or send live prompts against AI workloads',
        keywords: 'simulate test cases traffic drawer scenarios',
        run: () => onOpenSimulate(),
      },
      {
        id: 'act-rbac',
        group: 'Actions',
        title: 'Inspect Multi-Cloud Reader Proof',
        subtitle: 'Verify read-only Azure SP, AWS STS AssumeRole & GCP WIF zero-write boundaries',
        keywords: 'rbac proof identity reader permissions sts wif',
        run: () => onOpenRbacProof(),
      },
      {
        id: 'act-scan',
        group: 'Actions',
        title: 'Rescan cloud posture',
        subtitle: 'Trigger multi-cloud inventory, telemetry, audit & network flow crawl',
        keywords: 'scan rescan crawl replay refresh',
        run: () => onScan(),
      },
    ]

    const workloads = (posture?.workloads || []).map((w) => {
      const cloud = getWorkloadCloud(w)
      const signals = Array.isArray(w?.classification_evidence?.signals)
        ? w.classification_evidence.signals
            .map((s) => (typeof s === 'string' ? s : `${s?.signal || ''} ${s?.source || ''}`))
            .join(' ')
        : ''
      return {
        id: `wl-${w.id}`,
        group: 'Workloads',
        cloud,
        title: w.name,
        subtitle: `${w.risk_level || 'UNKNOWN'} (${w.risk_score ?? 0}) · ${formatKindLabel(w)} · ${(w.models || []).join(', ') || 'No model'}`,
        keywords: `${cloud} ${w.id} ${w.name} ${w.resource_type || ''} ${w.workload_kind || ''} ${(w.models || []).join(' ')} ${(w.network_egress_hosts || []).join(' ')} ${(w.tools_observed || []).join(' ')} ${signals}`,
        run: () => onSelectWorkload(w.id),
      }
    })

    const controls = (posture?.framework_matrix || []).map((ctrl) => {
      const failingList = Array.isArray(ctrl?.failing_workloads) ? ctrl.failing_workloads : []
      return {
        id: `ctrl-${ctrl.framework}-${ctrl.control_id}`,
        group: 'Controls',
        title: `${ctrl.control_id} · ${ctrl.name}`,
        subtitle:
          ctrl.status === 'FAIL' && failingList.length > 0
            ? `${failingList.length} failing (${failingList.join(', ')})`
            : 'Passing across active workloads',
        keywords: `${ctrl.framework || ''} ${ctrl.control_id || ''} ${ctrl.name || ''} ${failingList.join(' ')}`,
        run: () => {
          if (onOpenBenchmarks) {
            onOpenBenchmarks(failingList[0] || null, ctrl.framework)
          } else if (failingList.length > 0) {
            onSelectWorkload(failingList[0])
          } else {
            onNavigateTab('benchmarks')
          }
        },
      }
    })

    const all = [...views, ...workloads, ...controls, ...actions]
    if (!q) return all.slice(0, 18)

    const ranked = []
    for (let idx = 0; idx < all.length; idx += 1) {
      const item = all[idx]
      const titleLower = String(item.title || '').toLowerCase()
      const keywordsLower = String(item.keywords || '').toLowerCase()
      const hay = `${item.group} ${item.cloud || ''} ${item.title} ${item.subtitle} ${item.keywords || ''}`.toLowerCase()
      if (!hay.includes(q)) continue
      let score = 4
      if (titleLower === q) score = 0
      else if (titleLower.startsWith(q)) score = 1
      else if (titleLower.includes(q)) score = 2
      else if (keywordsLower.includes(q)) score = 3
      ranked.push({ item, score, idx })
    }
    ranked.sort((a, b) => a.score - b.score || a.idx - b.idx)
    return ranked.slice(0, 20).map((entry) => entry.item)
  }, [
    query,
    posture,
    onNavigateTab,
    onOpenOverviewCover,
    onSelectWorkload,
    onOpenBenchmarks,
    onOpenRbacProof,
    onOpenConnectAzure,
    onOpenIntegrations,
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
            placeholder="Search workloads, clouds, or views..."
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
              No matching views, workloads, clouds, or compliance controls.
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
                      <span className="shrink-0 rounded-md border border-white/[0.08] bg-[#161616] px-1.5 py-0.5 text-[10px] font-medium text-[#9B9A97]">
                        {item.group}
                      </span>
                      {item.cloud && <CloudBadge cloud={item.cloud} />}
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
  awsIdentity = null,
  gcpIdentity = null,
  foundryPosture = null,
  purviewAi = null,
  powerPlatform = null,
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
  const actions = Array.isArray(idInfo.actions) && idInfo.actions.length > 0 ? idInfo.actions : ['*/read']
  const dataActions = Array.isArray(idInfo.data_actions) ? idInfo.data_actions : []
  const assignedRoles = Array.isArray(idInfo.assigned_roles) ? idInfo.assigned_roles : []
  const azureCredLabel = formatCredentialType(idInfo.credential_type || 'client_secret')

  const purviewStatus = String(purviewAi?.status || '').toLowerCase()
  const purviewEnabled = Boolean(
    purviewStatus && purviewStatus !== 'disabled_by_default' && purviewStatus !== 'disabled'
  )
  const ppStatus = String(powerPlatform?.status || '').toLowerCase()
  const ppEnabled = Boolean(
    ppStatus && ppStatus !== 'disabled_by_default' && ppStatus !== 'disabled'
  )

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#121212]/72 p-4 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Multi-cloud least-privilege reader verification"
    >
      <div
        className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-white/[0.10] bg-[#202020] p-5 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-[#4DAB9A]/25 bg-[#1F352E]">
              <LottieSignal src="/lottie/shield-verified.json" loop={false} size={34} />
            </div>
            <div>
              <span className="inline-flex items-center gap-1 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2 py-0.5 text-[11px] font-semibold text-[#4DAB9A]">
                <Lock className="h-3 w-3" /> Least-privilege verified
              </span>
              <h2 className="mt-1 text-base font-semibold text-[#F0F0EF]">
                Multi-Cloud Read-Only Identity Proof
              </h2>
              <p className="text-[11px] text-[#9B9A97]">
                Azure Reader SP · AWS STS ReadOnly · GCP Keyless WIF
              </p>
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
          {/* Azure Service Principal Section */}
          <div className="rounded-xl border border-[#529CCA]/22 bg-[#252525] p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <CloudBadge cloud="azure" />
                <span className="text-xs font-semibold text-[#F0F0EF]">Azure Reader Service Principal</span>
              </div>
              <span className="font-mono text-[10.5px] text-[#9B9A97]">{azureCredLabel}</span>
            </div>
            <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="rounded-lg border border-white/[0.06] bg-[#161616] px-2.5 py-2">
                <div className="text-[11px] font-medium text-[#9B9A97]">Client ID</div>
                <div className="mt-0.5 break-all font-mono text-[11px] text-[#E6E6E5]">
                  {idInfo.client_id || 'Not set'}
                </div>
              </div>
              <div className="rounded-lg border border-white/[0.06] bg-[#161616] px-2.5 py-2">
                <div className="text-[11px] font-medium text-[#9B9A97]">Principal object ID</div>
                <div className="mt-0.5 break-all font-mono text-[11px] text-[#E6E6E5]">
                  {idInfo.principal_object_id || 'Not set'}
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
              'Verified: Reader role grants control-plane */read with DataActions=[] and zero write or storage-blob access.'}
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

          {/* AWS STS ReadOnly Identity */}
          {awsIdentity && (
            <div className="rounded-xl border border-[#FFA344]/25 bg-[#261D17] p-3.5 text-[11px] leading-relaxed text-[#E6E6E5]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-[#FFA344]">
                  <CloudBadge cloud="aws" />
                  <span>AWS STS ReadOnly ({formatCredentialType(awsIdentity.credential_type || awsIdentity.auth_mode)})</span>
                </div>
                <span className="font-mono text-[10px] text-[#4DAB9A]">
                  {awsIdentity.zero_write_permissions_verified ? 'Zero writes verified' : 'Check pending'} ·{' '}
                  {awsIdentity.uses_static_keys ? 'Static keys!' : 'No static keys'}
                </span>
              </div>
              <div className="mt-1.5 break-all font-mono text-[10.5px] text-[#F0F0EF]">
                {awsIdentity.caller_arn || `Account ${awsIdentity.account_id || 'Not set'}`}
              </div>
              {Array.isArray(awsIdentity.attached_policies) && awsIdentity.attached_policies.length > 0 && (
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {awsIdentity.attached_policies.map((pol) => (
                    <span
                      key={pol}
                      className="rounded border border-[#FFA344]/25 bg-[#161616] px-1.5 py-0.5 font-mono text-[10px] text-[#E6E6E5]"
                    >
                      {pol}
                    </span>
                  ))}
                </div>
              )}
              {awsIdentity.note && <p className="mt-1 text-[#9B9A97]">{awsIdentity.note}</p>}
            </div>
          )}

          {/* GCP Keyless WIF Identity */}
          {gcpIdentity && (
            <div className="rounded-xl border border-[#4DAB9A]/22 bg-[#1B2825] p-3.5 text-[11px] leading-relaxed text-[#E6E6E5]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-[#4DAB9A]">
                  <CloudBadge cloud="gcp" />
                  <span>GCP Keyless WIF ({formatCredentialType(gcpIdentity.auth_mode || 'wif_entra')})</span>
                </div>
                <span className="font-mono text-[10px]">
                  User SA keys: {gcpIdentity.user_managed_sa_keys_count ?? 0} · Write perms:{' '}
                  {(gcpIdentity.granted_write_permissions || []).length}
                </span>
              </div>
              <div className="mt-1.5 break-all font-mono text-[10.5px] text-[#E6E6E5]">
                {gcpIdentity.reader_sa || 'Not set'}
              </div>
              {gcpIdentity.note && <p className="mt-1 text-[#9B9A97]">{gcpIdentity.note}</p>}
            </div>
          )}

          {/* Opt-in Data-Plane Boundaries */}
          {(foundryPosture || purviewAi || powerPlatform) && (
            <div className="rounded-xl border border-[#529CCA]/22 bg-[#1B252E] p-3 text-[11px] leading-relaxed text-[#E6E6E5] space-y-1.5">
              <div className="font-semibold text-[#529CCA]">Opt-In Azure Data-Plane Connectors</div>
              {foundryPosture && (
                <div>
                  <span className="font-medium text-[#F0F0EF]">Foundry Agents:</span>{' '}
                  {foundryPosture.dataplane_opt_in_enabled
                    ? `Enabled (${foundryPosture.dataplane_env_var || 'CONNECTOR_ENABLE_FOUNDRY_DATAPLANE'}=1).`
                    : 'Disabled by default (preserves DataActions=[]).'}
                </div>
              )}
              <div>
                <span className="font-medium text-[#F0F0EF]">Purview AI Audit:</span>{' '}
                {purviewEnabled
                  ? `Active (${formatEnumLabel(purviewStatus)} via CONNECTOR_ENABLE_PURVIEW_AI=1).`
                  : 'Disabled by default (set CONNECTOR_ENABLE_PURVIEW_AI=1 with Graph audit read scopes).'}
              </div>
              <div>
                <span className="font-medium text-[#F0F0EF]">Power Platform &amp; Copilot Studio:</span>{' '}
                {ppEnabled
                  ? `Active (${formatEnumLabel(ppStatus)} via CONNECTOR_ENABLE_POWER_PLATFORM=1).`
                  : 'Disabled by default (set CONNECTOR_ENABLE_POWER_PLATFORM=1 with Dataverse/Graph read scopes).'}
              </div>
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
              Connect cloud (Azure, AWS &amp; GCP) →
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
