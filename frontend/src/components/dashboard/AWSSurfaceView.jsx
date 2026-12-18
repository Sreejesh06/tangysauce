import React, { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowUpRight,
  Bot,
  Cloud,
  Cpu,
  Lock,
  Network,
  Server,
  ShieldCheck,
  Sparkles,
  Tag,
} from 'lucide-react'
import { ConfidenceBar, StatusPill } from '../shared/ui'
import {
  formatEnumLabel,
  formatKindLabel,
  formatMethodLabel,
  getWorkloadCloud,
} from '../../utils/postureAdapter'
import CloudExtrasPanel from './CloudExtrasPanel'

const SECTION_FILTERS = [
  { key: 'ALL', label: 'All Surfaces' },
  { key: 'bedrock', label: 'Bedrock' },
  { key: 'sagemaker', label: 'SageMaker' },
  { key: 'compute', label: 'Compute (Lambda · ECS · EKS · EC2)' },
  { key: 'network', label: 'Network Correlation' },
  { key: 'classification', label: 'Classification' },
  { key: 'tags', label: 'Tag Hygiene' },
  { key: 'audit', label: 'CloudTrail' },
  { key: 'catchers', label: 'Cross-Service Catchers' },
]

const CLASS_META = {
  confirmed_ai_agent: { label: 'Confirmed AI Agent', cls: 'border-[#9A6DD7]/30 bg-[#2B2140] text-[#9A6DD7]' },
  suspected_ai_agent: { label: 'Suspected AI Agent', cls: 'border-[#9A6DD7]/20 bg-[#251C36] text-[#B79BE0]' },
  confirmed_ai_application: { label: 'Confirmed AI App', cls: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]' },
  suspected_ai_application: { label: 'Suspected AI App', cls: 'border-[#529CCA]/20 bg-[#1A2B3B] text-[#7FB6DB]' },
  non_ai: { label: 'Non-AI', cls: 'border-white/[0.12] bg-[#252525] text-[#9B9A97]' },
  unknown: { label: 'Unknown (Telemetry Incomplete)', cls: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]' },
}

function mapAwsPillState(value) {
  const key = String(value || '').trim().toLowerCase()
  if (
    [
      'active',
      'on',
      'ready',
      'prepared',
      'inservice',
      'in_service',
      'running',
      'completed',
      'compliant',
      'safe',
      'disabled',
      'private',
    ].includes(key)
  ) {
    return key === 'disabled' ? 'disabled' : 'on'
  }
  if (['partial', 'updating', 'creating', 'pending', 'incomplete', 'guarded', 'medium', 'silent'].includes(key)) {
    return 'partial'
  }
  if (['high', 'untagged_shadow', 'tag_shadow', 'enabled_public', 'direct_igw'].includes(key)) {
    return 'high'
  }
  if (['off', 'failed', 'error', 'critical', 'stopped', 'terminated', 'deleting', 'noncompliant'].includes(key)) {
    return 'off'
  }
  if (['unavailable', 'not_deployed', 'none', 'not_applicable'].includes(key)) {
    return 'unavailable'
  }
  return 'unknown'
}

function formatAwsStatus(value, fallback = 'Unknown') {
  if (value == null || String(value).trim() === '') return fallback
  const raw = String(value).trim()
  if (/^[ROCAG]\d{2}$/i.test(raw)) return formatMethodLabel(raw)
  return formatEnumLabel(raw)
}

function SectionCard({ id, title, subtitle, icon: Icon, iconColor = 'text-[#529CCA]', badge, children }) {
  return (
    <section id={id} className="studio-card rounded-2xl p-5">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.08] pb-3.5">
        <div className="flex items-start gap-2.5">
          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-white/[0.08] bg-[#252525]">
            <Icon className={`h-4 w-4 ${iconColor}`} />
          </span>
          <div>
            <h3 className="text-sm font-semibold text-[#F0F0EF]">{title}</h3>
            {subtitle && <p className="mt-0.5 text-xs text-[#9B9A97]">{subtitle}</p>}
          </div>
        </div>
        {badge}
      </div>
      <div className="mt-4">{children}</div>
    </section>
  )
}

function EmptyNotice({ message }) {
  return <div className="studio-well rounded-xl px-4 py-5 text-center text-xs text-[#9B9A97]">{message}</div>
}

function Kpi({ tone, icon: Icon, iconColor, title, value, unit, detail, onClick }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`studio-kpi studio-kpi-${tone} flex min-h-[116px] flex-col justify-between rounded-2xl p-4 text-left transition hover:border-white/20`}
    >
      <div className="flex items-center justify-between text-xs font-medium text-[#9B9A97]">
        <span>{title}</span>
        <Icon className={`h-4 w-4 ${iconColor}`} />
      </div>
      <div>
        <div className="font-display text-[28px] leading-none font-semibold text-[#F0F0EF] tabular-nums">
          {value}
          <span className="ml-1.5 text-xs font-normal text-[#9B9A97]">{unit}</span>
        </div>
        <div className="mt-1 truncate text-[11px] text-[#9B9A97] tabular-nums">{detail}</div>
      </div>
    </button>
  )
}

function Table({ columns, rows, empty, onRowClick }) {
  if (!rows.length) return <EmptyNotice message={empty} />
  return (
    <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#191919]">
      <table className="w-full text-left text-xs">
        <thead>
          <tr className="border-b border-white/[0.08] bg-[#151515] text-[10.5px] uppercase tracking-wide text-[#9B9A97]">
            {columns.map((c) => (
              <th key={c.key} className="px-3 py-2 font-medium">{c.label}</th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-white/[0.05]">
          {rows.map((r, i) => {
            const clickable = typeof onRowClick === 'function' && Boolean(onRowClick(r, true))
            return (
              <tr
                key={r.id || r.arn || r.name || r.eni_id || i}
                onClick={clickable ? () => onRowClick(r, false) : undefined}
                className={`text-[#E6E6E5] ${clickable ? 'cursor-pointer transition hover:bg-[#252525]/80' : ''}`}
              >
                {columns.map((c) => (
                  <td key={c.key} className="px-3 py-2 align-top">{c.render ? c.render(r) : String(r[c.key] ?? '—')}</td>
                ))}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function SecurityGroupChips({ ids }) {
  const list = Array.isArray(ids) ? ids.filter(Boolean) : []
  if (list.length === 0) return <span className="text-[#6E6D6A]">—</span>
  return (
    <div className="flex flex-wrap gap-1">
      {list.slice(0, 4).map((sg) => (
        <span
          key={sg}
          className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#E6E6E5]"
        >
          {sg}
        </span>
      ))}
      {list.length > 4 && (
        <span className="text-[10px] text-[#9B9A97]">+{list.length - 4}</span>
      )}
    </div>
  )
}

function XrayButton({ workloadId, onOpenXray }) {
  if (!workloadId || !onOpenXray) return <span className="text-[#6E6D6A]">—</span>
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation()
        onOpenXray(workloadId)
      }}
      className="inline-flex items-center gap-1 rounded-md border border-[#529CCA]/30 bg-[#1E3244] px-2 py-0.5 text-[10.5px] font-semibold text-[#529CCA] transition hover:bg-[#253D52]"
    >
      <span>X-Ray</span>
      <ArrowUpRight className="h-3 w-3" />
    </button>
  )
}

const yesNo = (v) => (v === true ? 'Yes' : v === false ? 'No' : '—')
const arr = (v) => (Array.isArray(v) ? v : [])
const joinList = (v, n = 6) => (arr(v).length ? arr(v).slice(0, n).join(', ') + (arr(v).length > n ? ` +${arr(v).length - n}` : '') : '—')

// Renders a titled table only when it has rows (playbook-delta surfaces are often empty).
function SubTable({ title, rows, columns }) {
  const list = arr(rows)
  if (!list.length) return null
  return (
    <div className="mt-4">
      <div className="mb-1.5 flex items-center justify-between text-[11px] font-semibold text-[#9B9A97]">
        <span>{title}</span>
        <span className="tabular-nums">{list.length}</span>
      </div>
      <Table empty="" rows={list.slice(0, 100)} columns={columns} />
    </div>
  )
}

const NAME_COLS = [
  { key: 'name', label: 'Name', render: (r) => r.name || r.id || '—' },
  { key: 'status', label: 'Status', render: (r) => r.status || '—' },
  { key: 'region', label: 'Region', render: (r) => r.region || '—' },
]

export default function AWSSurfaceView({
  posture,
  initialSection = 'ALL',
  onOpenConnectCloud,
  onOpenXray,
}) {
  const [section, setSection] = useState(initialSection || 'ALL')
  useEffect(() => setSection(initialSection || 'ALL'), [initialSection])

  const aws = posture?.aws_posture || null
  const auth = aws?.auth || posture?.aws_identity || null
  const bedrock = aws?.bedrock || {}
  const agentcore = aws?.agentcore || {}
  const sm = aws?.sagemaker || {}
  const managedAi = aws?.managed_ai || {}
  const compute = aws?.compute || {}
  const cross = aws?.cross_service || {}
  const scope = cross.region_scope || {}
  const net = aws?.runtime_network || {}
  const counts = aws?.classification_counts || {}
  const unknowns = Array.isArray(aws?.unknown_workloads) ? aws.unknown_workloads : []
  const tagDetails = Array.isArray(aws?.tag_governance?.details) ? aws.tag_governance.details : []
  const audit = Array.isArray(aws?.audit_feed) ? aws.audit_feed : []
  const errors = Array.isArray(aws?.collector_errors) ? aws.collector_errors : []
  const permErrors = Array.isArray(auth?.permission_errors) ? auth.permission_errors : []
  const show = (key) => section === 'ALL' || section === key

  const lambdaFunctions = Array.isArray(compute.lambda_functions) ? compute.lambda_functions : []
  const ecsServices = Array.isArray(compute.ecs_services) ? compute.ecs_services : []
  const eksClusters = Array.isArray(compute.eks_clusters) ? compute.eks_clusters : []
  const ec2Instances = Array.isArray(compute.ec2_instances) ? compute.ec2_instances : []

  const incompleteTags = useMemo(
    () => tagDetails.filter((d) => d.is_tag_shadow || (Array.isArray(d.missing_tags) && d.missing_tags.length > 0)),
    [tagDetails]
  )
  const awsWorkloads = useMemo(
    () => (posture?.workloads || []).filter((w) => getWorkloadCloud(w) === 'aws'),
    [posture]
  )

  const workloadLookup = useMemo(() => {
    const map = new Map()
    for (const w of awsWorkloads) {
      const keys = [
        w.id,
        w.name,
        w.resource_id,
        w.raw_evidence?.arn,
        w.raw_evidence?.resource?.arn,
        w.raw_evidence?.resource?.id,
        w.raw_evidence?.resource?.name,
      ]
      for (const k of keys) {
        if (k) map.set(String(k).toLowerCase(), w.id)
      }
    }
    return map
  }, [awsWorkloads])

  const resolveWorkloadId = (row) => {
    if (!row || typeof row !== 'object') return null
    const candidates = [row.workload_id, row.arn, row.id, row.workload_name, row.name]
    for (const cand of candidates) {
      if (!cand) continue
      const match = workloadLookup.get(String(cand).toLowerCase())
      if (match) return match
    }
    return null
  }

  const handleRowOpenXray = (row, dryCheck) => {
    const wid = resolveWorkloadId(row)
    if (dryCheck) return Boolean(wid && onOpenXray)
    if (wid && onOpenXray) onOpenXray(wid)
    return false
  }

  const sources = [
    { key: 'cloudtrail', label: 'CloudTrail', data: net.cloudtrail },
    { key: 'vpc_flow_logs', label: 'VPC Flow Logs', data: net.vpc_flow_logs },
    { key: 'route53_resolver_logs', label: 'Route 53 Resolver Logs', data: net.route53_resolver_logs },
    { key: 'network_firewall_logs', label: 'Network Firewall Logs', data: net.network_firewall_logs },
  ]

  if (!aws || !aws.enabled) {
    return (
      <div className="studio-card rounded-2xl p-8 text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-[#FFA344]/30 bg-[#3F2A1D]">
          <Cloud className="h-6 w-6 text-[#FFA344]" />
        </div>
        <h2 className="mt-4 text-base font-semibold text-[#F0F0EF]">AWS Posture Not Enabled in This Scan</h2>
        <p className="mx-auto mt-1.5 max-w-xl text-xs leading-relaxed text-[#9B9A97]">
          Set <code className="text-[#E6E6E5]">AWS_REGIONS</code>, and for cross-account access{' '}
          <code className="text-[#E6E6E5]">AWS_ROLE_ARN</code> with <code className="text-[#E6E6E5]">AWS_EXTERNAL_ID</code>{' '}
          (STS AssumeRole, read-only, no stored access keys), then run a live multi-cloud scan.
        </p>
        {onOpenConnectCloud && (
          <button
            type="button"
            onClick={onOpenConnectCloud}
            className="mt-4 inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-4 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0]"
          >
            <Lock className="h-3.5 w-3.5" />
            <span>Open AWS Setup Guide</span>
          </button>
        )}
      </div>
    )
  }

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-5">
        <Kpi
          tone="sky"
          icon={Sparkles}
          iconColor="text-[#529CCA]"
          title="Bedrock"
          value={bedrock.agents_count ?? 0}
          unit="agents"
          detail={`${bedrock.guardrails_count ?? 0} guardrails · ${bedrock.knowledge_bases_count ?? 0} KBs · ${bedrock.agents_with_guardrail_count ?? 0} guarded`}
          onClick={() => setSection('bedrock')}
        />
        <Kpi
          tone="lavender"
          icon={Bot}
          iconColor="text-[#9A6DD7]"
          title="SageMaker"
          value={sm.endpoints_count ?? 0}
          unit="endpoints"
          detail={`${sm.models_count ?? 0} models · ${sm.notebooks_count ?? 0} notebooks · ${sm.endpoints_encrypted_count ?? 0} KMS-encrypted`}
          onClick={() => setSection('sagemaker')}
        />
        <Kpi
          tone="mint"
          icon={Server}
          iconColor="text-[#4DAB9A]"
          title="Compute AI Workloads"
          value={compute.lambda_ai_count ?? lambdaFunctions.length}
          unit="AI functions"
          detail={`${compute.lambda_count ?? lambdaFunctions.length} Lambda · ${compute.ecs_services_count ?? ecsServices.length} ECS · ${compute.eks_clusters_count ?? eksClusters.length} EKS · ${compute.ec2_count ?? ec2Instances.length} EC2`}
          onClick={() => setSection('compute')}
        />
        <Kpi
          tone="apricot"
          icon={Network}
          iconColor="text-[#FFA344]"
          title="Network Visibility"
          value={net.enis_count ?? (net.eni_correlations || []).length}
          unit="ENIs"
          detail={`${formatEnumLabel(net.visibility_status || 'unavailable')} · ${(net.eni_correlations || []).filter((e) => e.uncertain).length} uncertain`}
          onClick={() => setSection('network')}
        />
        <Kpi
          tone="rose"
          icon={ShieldCheck}
          iconColor="text-[#FF7369]"
          title="Unknown Coverage"
          value={unknowns.length}
          unit="unclassified"
          detail={`${counts.confirmed_ai_agent ?? 0} confirmed agents · ${counts.confirmed_ai_application ?? 0} confirmed apps`}
          onClick={() => setSection('classification')}
        />
      </div>

      <div className="studio-well flex flex-wrap items-center justify-between gap-3 rounded-xl p-2">
        <div className="flex flex-wrap items-center gap-1">
          {SECTION_FILTERS.map((f) => (
            <button
              key={f.key}
              type="button"
              onClick={() => setSection(f.key)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                section === f.key ? 'bg-[#E6E6E5] text-[#191919]' : 'text-[#9B9A97] hover:bg-white/[0.06] hover:text-[#E6E6E5]'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-1.5 px-2 text-[11px] text-[#9B9A97]">
          <span>
            Account <span className="font-mono text-[#E6E6E5]">{aws.account_id || '—'}</span>
          </span>
          <span>·</span>
          <span className="font-mono">{(aws.regions || []).join(', ') || '—'}</span>
          <span>·</span>
          <span>{formatEnumLabel(auth?.credential_type || 'default_chain')}</span>
          <span>·</span>
          <span>Least-privilege reader:</span>
          <StatusPill
            state={auth?.is_least_privilege_reader ? 'on' : 'partial'}
            label={yesNo(auth?.is_least_privilege_reader)}
          />
        </div>
      </div>

      {(permErrors.length > 0 || errors.length > 0) && (
        <div className="rounded-xl border border-[#F2C94C]/30 bg-[#3B2E1D] px-4 py-3 text-xs text-[#F2C94C]">
          <div className="flex items-center gap-1.5 font-semibold">
            <AlertTriangle className="h-3.5 w-3.5" /> Partial coverage. Missing permissions never mean &ldquo;clean&rdquo;.
          </div>
          <ul className="mt-1.5 list-disc space-y-0.5 pl-5 text-[#E6C76A]">
            {permErrors.slice(0, 6).map((p, i) => (
              <li key={`p${i}`}>
                {p.operation || p.service}
                {p.region ? ` (${p.region})` : ''}: {p.error_code || p.message}
              </li>
            ))}
            {errors.slice(0, 4).map((e, i) => (
              <li key={`e${i}`}>
                {e.operation || e.service || e.collector}
                {e.resource_id ? ` (${e.resource_id})` : ''}: {e.error_code || e.message || e.error}
              </li>
            ))}
          </ul>
        </div>
      )}

      {show('bedrock') && (
        <SectionCard
          id="aws-bedrock"
          title="Amazon Bedrock"
          icon={Sparkles}
          subtitle="Agents, guardrails, knowledge bases, and per-region model invocation logging"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {bedrock.foundation_models_count ?? 0} foundation models available
            </span>
          }
        >
          {Object.keys(bedrock.invocation_logging || {}).length > 0 && (
            <div className="mb-3 flex flex-wrap gap-2">
              {Object.entries(bedrock.invocation_logging || {}).map(([region, cfg]) => (
                <span
                  key={region}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-[#252525] px-2.5 py-1 text-[11px] text-[#E6E6E5]"
                >
                  <span className="font-mono">{region}</span>
                  <span className="text-[#9B9A97]">Invocation logging</span>
                  <StatusPill
                    state={cfg?.enabled ? 'on' : cfg?.enabled === false ? 'off' : 'unknown'}
                    label={cfg?.enabled ? 'On' : cfg?.enabled === false ? 'Off' : 'Unknown'}
                  />
                </span>
              ))}
            </div>
          )}
          <Table
            empty="No Bedrock agents discovered."
            rows={bedrock.agents || []}
            onRowClick={handleRowOpenXray}
            columns={[
              {
                key: 'name',
                label: 'Agent',
                render: (r) => <span className="font-semibold text-[#F0F0EF]">{r.name || r.id}</span>,
              },
              { key: 'foundation_model', label: 'Foundation Model', render: (r) => <span className="font-mono text-[11px] text-[#529CCA]">{r.foundation_model || '—'}</span> },
              {
                key: 'status',
                label: 'Status',
                render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status)} />,
              },
              {
                key: 'guardrail',
                label: 'Guardrail',
                render: (r) => (
                  <StatusPill
                    state={r.has_guardrail ? 'on' : 'high'}
                    label={r.has_guardrail ? 'Attached' : 'Missing'}
                  />
                ),
              },
              { key: 'ag', label: 'Action Groups', render: (r) => (r.action_groups || []).map((g) => g.name).join(', ') || '—' },
              { key: 'kb', label: 'KBs', render: (r) => (r.knowledge_bases || []).length },
              {
                key: 'prompts_ref',
                label: 'Prompt Ref (Hash)',
                render: (r) => <span className="font-mono text-[10.5px] text-[#9B9A97]">{r.prompts_ref || '—'}</span>,
              },
              ...(onOpenXray
                ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                : []),
            ]}
          />
          {(bedrock.guardrails || []).length > 0 && (
            <div className="mt-4">
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">Bedrock Guardrails ({bedrock.guardrails.length})</div>
              <Table
                empty=""
                rows={bedrock.guardrails}
                columns={[
                  { key: 'name', label: 'Guardrail' },
                  { key: 'id', label: 'ID', render: (r) => <span className="font-mono text-[11px]">{r.id || '—'}</span> },
                  { key: 'status', label: 'Status', render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status)} /> },
                  { key: 'region', label: 'Region' },
                ]}
              />
            </div>
          )}
          {(agentcore.memories || []).length > 0 && (
            <div className="mt-4">
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">AgentCore Memories ({agentcore.memories.length})</div>
              <Table
                empty=""
                rows={agentcore.memories}
                columns={[
                  { key: 'id', label: 'AgentCore Memory' },
                  { key: 'status', label: 'Status', render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status)} /> },
                  { key: 'region', label: 'Region' },
                  { key: 'created_at', label: 'Created' },
                ]}
              />
            </div>
          )}
          {(bedrock.knowledge_bases || []).length > 0 && (
            <div className="mt-4">
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">Bedrock Knowledge Bases ({bedrock.knowledge_bases.length})</div>
              <Table
                empty=""
                rows={bedrock.knowledge_bases}
                columns={[
                  { key: 'name', label: 'Knowledge Base' },
                  { key: 'status', label: 'Status', render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status)} /> },
                  { key: 'buckets', label: 'S3 Sources (Metadata Only)', render: (r) => (r.bucket_names || []).join(', ') || '—' },
                ]}
              />
            </div>
          )}
          <SubTable title="Custom models (fine-tuned / distilled)" rows={bedrock.custom_models}
            columns={[...NAME_COLS, { key: 'customization_type', label: 'Customization' }, { key: 'base_model_arn', label: 'Base model' }]} />
          <SubTable title="Imported models (custom weights)" rows={bedrock.imported_models}
            columns={[...NAME_COLS, { key: 'architecture', label: 'Architecture' }]} />
          <SubTable title="Custom model deployments" rows={bedrock.custom_model_deployments}
            columns={[...NAME_COLS, { key: 'model_arn', label: 'Model' }]} />
          <SubTable title="Application inference profiles" rows={bedrock.inference_profiles}
            columns={[...NAME_COLS, { key: 'models', label: 'Models', render: (r) => joinList(r.models, 2) }]} />
          <SubTable title="Marketplace model endpoints" rows={bedrock.marketplace_endpoints}
            columns={[...NAME_COLS, { key: 'model_source', label: 'Model source' }]} />
          <SubTable title="Custom prompt routers" rows={bedrock.prompt_routers}
            columns={[...NAME_COLS, { key: 'models', label: 'Routed models', render: (r) => joinList(r.models, 2) }]} />
          <SubTable title="Bedrock Flows" rows={bedrock.flows} columns={[...NAME_COLS, { key: 'version', label: 'Version' }]} />
          <SubTable title="Prompt Management (template text never fetched)" rows={bedrock.prompts}
            columns={[{ key: 'name', label: 'Prompt' }, { key: 'version', label: 'Version' }, { key: 'region', label: 'Region' }, { key: 'prompts_ref', label: 'Description ref (hash)' }]} />
          <SubTable title="Automated Reasoning policies" rows={bedrock.automated_reasoning_policies}
            columns={[{ key: 'name', label: 'Policy' }, { key: 'version', label: 'Version' }, { key: 'region', label: 'Region' }]} />
          <SubTable title="Customization / batch inference / evaluation jobs"
            rows={[...arr(bedrock.customization_jobs).map((r) => ({ ...r, kind: 'customization' })), ...arr(bedrock.invocation_jobs).map((r) => ({ ...r, kind: 'batch inference' })),
              ...arr(bedrock.evaluation_jobs).map((r) => ({ ...r, kind: 'evaluation' }))]}
            columns={[{ key: 'kind', label: 'Job type' }, ...NAME_COLS]} />
          <SubTable title="AgentCore built-in tools (browsers / code interpreters)"
            rows={[...arr(agentcore.browsers).map((r) => ({ ...r, kind: 'browser' })), ...arr(agentcore.code_interpreters).map((r) => ({ ...r, kind: 'code interpreter' }))]}
            columns={[{ key: 'kind', label: 'Tool' }, ...NAME_COLS]} />
          <SubTable title="AgentCore harnesses" rows={agentcore.harnesses} columns={[...NAME_COLS, { key: 'version', label: 'Version' }]} />
          <SubTable title="AgentCore custom evaluators" rows={agentcore.evaluators}
            columns={[...NAME_COLS, { key: 'evaluator_type', label: 'Type' }, { key: 'level', label: 'Level' }]} />
          <SubTable title="Agent registry records (MCP / agents / skills)" rows={agentcore.registry_records}
            columns={[...NAME_COLS, { key: 'record_type', label: 'Record type' }, { key: 'registry_id', label: 'Registry' }]} />
          <SubTable title="Bedrock Data Automation projects" rows={agentcore.data_automation_projects}
            columns={[{ key: 'name', label: 'Project' }, { key: 'stage', label: 'Stage' }, { key: 'project_type', label: 'Type' }, { key: 'region', label: 'Region' }]} />
        </SectionCard>
      )}

      {show('sagemaker') && (
        <SectionCard
          id="aws-sagemaker"
          title="Amazon SageMaker"
          icon={Bot}
          iconColor="text-[#9A6DD7]"
          subtitle="Endpoints, models, notebooks, and jobs (configuration metadata only)"
        >
          <Table
            empty="No SageMaker endpoints discovered."
            rows={sm.endpoints || []}
            onRowClick={handleRowOpenXray}
            columns={[
              { key: 'name', label: 'Endpoint', render: (r) => <span className="font-semibold text-[#F0F0EF]">{r.name}</span> },
              { key: 'status', label: 'Status', render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status)} /> },
              {
                key: 'encrypted',
                label: 'KMS Encryption',
                render: (r) => <StatusPill state={r.encrypted ? 'on' : 'high'} label={r.encrypted ? 'Encrypted' : 'Unencrypted'} />,
              },
              {
                key: 'dc',
                label: 'Data Capture',
                render: (r) => <StatusPill state={r.data_capture_enabled ? 'on' : 'partial'} label={yesNo(r.data_capture_enabled)} />,
              },
              { key: 'region', label: 'Region' },
              ...(onOpenXray
                ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                : []),
            ]}
          />
          {(sm.notebooks || []).length > 0 && (
            <div className="mt-4">
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">Notebook Instances ({sm.notebooks.length})</div>
              <Table
                empty=""
                rows={sm.notebooks}
                onRowClick={handleRowOpenXray}
                columns={[
                  { key: 'name', label: 'Notebook Instance' },
                  { key: 'status', label: 'Status', render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status)} /> },
                  {
                    key: 'direct_internet_access',
                    label: 'Direct Internet',
                    render: (r) => {
                      const open = String(r.direct_internet_access || '').toLowerCase() === 'enabled'
                      return (
                        <StatusPill
                          state={open ? 'high' : 'on'}
                          label={formatAwsStatus(r.direct_internet_access, 'Unknown')}
                        />
                      )
                    },
                  },
                  { key: 'kms', label: 'KMS', render: (r) => <StatusPill state={r.kms_key_id ? 'on' : 'high'} label={r.kms_key_id ? 'Yes' : 'No'} /> },
                  { key: 'region', label: 'Region' },
                  ...(onOpenXray
                    ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                    : []),
                ]}
              />
            </div>
          )}
          {(sm.models || []).length > 0 && (
            <div className="mt-4">
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">Models ({sm.models.length})</div>
              <Table
                empty=""
                rows={sm.models}
                columns={[
                  { key: 'name', label: 'Model' },
                  { key: 'region', label: 'Region' },
                  { key: 'created_at', label: 'Created' },
                ]}
              />
            </div>
          )}
          {(sm.pipelines || []).length > 0 && (
            <div className="mt-4">
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">Pipelines ({sm.pipelines.length})</div>
              <Table
                empty=""
                rows={sm.pipelines}
                columns={[
                  { key: 'name', label: 'Pipeline' },
                  { key: 'region', label: 'Region' },
                  { key: 'created_at', label: 'Created' },
                ]}
              />
            </div>
          )}
          {(sm.model_package_groups || []).length > 0 && (
            <div className="mt-4">
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">Model Package Groups ({sm.model_package_groups.length})</div>
              <Table
                empty=""
                rows={sm.model_package_groups}
                columns={[
                  { key: 'name', label: 'Model Package Group' },
                  { key: 'status', label: 'Status', render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status)} /> },
                  { key: 'region', label: 'Region' },
                ]}
              />
            </div>
          )}
          <SubTable title="Inference components" rows={sm.inference_components} columns={[...NAME_COLS, { key: 'endpoint', label: 'Endpoint' }]} />
          <SubTable title="HyperPod clusters" rows={sm.hyperpod_clusters} columns={NAME_COLS} />
          <SubTable title="Transform / tuning / AutoML jobs"
            rows={[...arr(sm.transform_jobs).map((r) => ({ ...r, kind: 'transform' })), ...arr(sm.tuning_jobs).map((r) => ({ ...r, kind: 'tuning' })),
              ...arr(sm.automl_jobs).map((r) => ({ ...r, kind: 'AutoML' }))]}
            columns={[{ key: 'kind', label: 'Job type' }, ...NAME_COLS]} />
          <SubTable title="Feature groups" rows={sm.feature_groups} columns={NAME_COLS} />
          <SubTable title="Partner AI apps" rows={sm.partner_apps} columns={[...NAME_COLS, { key: 'app_type', label: 'App' }]} />
        </SectionCard>
      )}

      {section === 'ALL' && [managedAi.resources, managedAi.usage_jobs, managedAi.q_apps, managedAi.qconnect_assistants, managedAi.s3_vector_buckets,
        managedAi.opensearch_vector_collections, managedAi.quicksight_agents, managedAi.quicksight_topics].some((x) => arr(x).length > 0) && (
        <SectionCard
          id="aws-managed-ai"
          title="Managed AI Services & Amazon Q"
          icon={Sparkles}
          iconColor="text-[#529CCA]"
          subtitle="Comprehend, Rekognition, Textract, Transcribe, Translate, Polly, Lex, Kendra, Personalize, Fraud Detector"
        >
          <Table
            empty="No Managed AI resources discovered."
            rows={managedAi.resources || []}
            onRowClick={handleRowOpenXray}
            columns={[
              { key: 'service', label: 'Service', render: (r) => formatAwsStatus(r.service) },
              { key: 'resource_type', label: 'Type', render: (r) => formatAwsStatus(r.resource_type) },
              { key: 'name', label: 'Resource', render: (r) => <span className="font-semibold text-[#F0F0EF]">{r.name}</span> },
              { key: 'status', label: 'Status', render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status, '—')} /> },
              { key: 'region', label: 'Region' },
              ...(onOpenXray
                ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                : []),
            ]}
          />
          <SubTable title="Usage proof: managed AI jobs & insights (not workloads)" rows={managedAi.usage_jobs}
            columns={[{ key: 'service', label: 'Service' }, { key: 'resource_type', label: 'Type' }, ...NAME_COLS]} />
          <SubTable title="Amazon Q Apps" rows={managedAi.q_apps} columns={[...NAME_COLS, { key: 'verified', label: 'Verified', render: (r) => yesNo(r.verified) }]} />
          <SubTable title="Amazon Q in Connect assistants" rows={managedAi.qconnect_assistants} columns={[...NAME_COLS, { key: 'type', label: 'Type' }]} />
          <SubTable title="Q in Connect custom AI agents" rows={managedAi.qconnect_ai_agents} columns={[...NAME_COLS, { key: 'type', label: 'Type' }]} />
          <SubTable title="Workforce assignments to Q / Studio apps (counts only)" rows={managedAi.sso_application_assignments}
            columns={[{ key: 'application_arn', label: 'Application' }, { key: 'users', label: 'Users' }, { key: 'groups', label: 'Groups' }]} />
          <SubTable title="Vector stores"
            rows={[...arr(managedAi.s3_vector_buckets).map((r) => ({ ...r, kind: 'S3 Vectors' })), ...arr(managedAi.opensearch_vector_collections).map((r) => ({ ...r, kind: 'OpenSearch VECTORSEARCH' }))]}
            columns={[{ key: 'kind', label: 'Store' }, ...NAME_COLS]} />
          <SubTable title="QuickSight AI agents & Q topics"
            rows={[...arr(managedAi.quicksight_agents).map((r) => ({ ...r, kind: 'agent' })), ...arr(managedAi.quicksight_topics).map((r) => ({ ...r, kind: 'topic' }))]}
            columns={[{ key: 'kind', label: 'Kind' }, ...NAME_COLS]} />
        </SectionCard>
      )}

      {show('compute') && (
        <SectionCard
          id="aws-compute"
          title="Compute AI Workloads (Lambda, ECS, EKS & EC2)"
          icon={Cpu}
          iconColor="text-[#4DAB9A]"
          subtitle="Environment variable names only (values never read), plus ECS/EKS/EC2 public exposure and security groups"
          badge={
            <span className="rounded-full border border-white/[0.10] bg-[#252525] px-2.5 py-0.5 font-mono text-[10.5px] text-[#E6E6E5] tabular-nums">
              {lambdaFunctions.length} Lambda · {ecsServices.length} ECS · {eksClusters.length} EKS · {ec2Instances.length} EC2
            </span>
          }
        >
          <div className="space-y-4">
            {/* Lambda Functions */}
            <div>
              <div className="mb-1.5 flex items-center justify-between text-[11px] font-semibold text-[#E6E6E5]">
                <span>AWS Lambda Functions ({lambdaFunctions.length})</span>
                <span className="font-mono text-[10px] text-[#9B9A97]">Function URL auth, VPC, security groups &amp; env names</span>
              </div>
              <Table
                empty="No Lambda functions discovered."
                rows={lambdaFunctions}
                onRowClick={handleRowOpenXray}
                columns={[
                  { key: 'name', label: 'Function', render: (r) => <span className="font-semibold text-[#F0F0EF]">{r.name}</span> },
                  { key: 'runtime', label: 'Runtime', render: (r) => <span className="font-mono text-[11px] text-[#9B9A97]">{r.runtime || '—'}</span> },
                  {
                    key: 'url',
                    label: 'Function URL Auth',
                    render: (r) => {
                      const authType = String(r.function_url_auth_type || '').toUpperCase()
                      if (!authType) return <span className="text-[#6E6D6A]">No URL</span>
                      return (
                        <StatusPill
                          state={authType === 'NONE' ? 'high' : 'on'}
                          label={authType === 'NONE' ? 'Public (None)' : formatEnumLabel(authType)}
                        />
                      )
                    },
                  },
                  { key: 'vpc', label: 'VPC', render: (r) => <span className="font-mono text-[11px]">{r.vpc_id || '—'}</span> },
                  { key: 'sgs', label: 'Security Groups', render: (r) => <SecurityGroupChips ids={r.security_group_ids} /> },
                  { key: 'env', label: 'Env Var Names', render: (r) => <span className="font-mono text-[10.5px] text-[#9B9A97]">{(r.env_var_names || []).join(', ') || '—'}</span> },
                  ...(onOpenXray
                    ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                    : []),
                ]}
              />
            </div>

            {/* ECS Services (PR #8 assign_public_ip + security_group_ids) */}
            <div>
              <div className="mb-1.5 flex items-center justify-between text-[11px] font-semibold text-[#E6E6E5]">
                <span>Amazon ECS Services ({ecsServices.length})</span>
                <span className="font-mono text-[10px] text-[#9B9A97]">awsvpc assignPublicIp, security groups &amp; containers</span>
              </div>
              <Table
                empty="No ECS services discovered in scanned regions."
                rows={ecsServices}
                onRowClick={handleRowOpenXray}
                columns={[
                  { key: 'name', label: 'ECS Service', render: (r) => <span className="font-semibold text-[#F0F0EF]">{r.name}</span> },
                  { key: 'status', label: 'Status', render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status)} /> },
                  {
                    key: 'assign_public_ip',
                    label: 'Assign Public IP',
                    render: (r) => {
                      const mode = String(r.assign_public_ip || '').trim().toUpperCase()
                      if (!mode) return <span className="text-[#6E6D6A]">—</span>
                      return (
                        <StatusPill
                          state={mode === 'ENABLED' ? 'high' : 'on'}
                          label={mode === 'ENABLED' ? 'Public IP Enabled' : formatEnumLabel(mode)}
                        />
                      )
                    },
                  },
                  { key: 'sgs', label: 'Security Groups', render: (r) => <SecurityGroupChips ids={r.security_group_ids} /> },
                  {
                    key: 'containers',
                    label: 'Containers / Env Hints',
                    render: (r) => {
                      const cts = Array.isArray(r.containers) ? r.containers : []
                      if (cts.length === 0) return '—'
                      return (
                        <div className="space-y-0.5 font-mono text-[10.5px]">
                          {cts.slice(0, 3).map((ct, idx) => (
                            <div key={ct.name || idx} className="text-[#E6E6E5]">
                              {ct.name || 'container'}
                              {Array.isArray(ct.env_var_names) && ct.env_var_names.length > 0 && (
                                <span className="text-[#9B9A97]"> ({ct.env_var_names.slice(0, 3).join(', ')})</span>
                              )}
                            </div>
                          ))}
                        </div>
                      )
                    },
                  },
                  { key: 'region', label: 'Region' },
                  ...(onOpenXray
                    ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                    : []),
                ]}
              />
            </div>

            {/* EKS Clusters */}
            <div>
              <div className="mb-1.5 flex items-center justify-between text-[11px] font-semibold text-[#E6E6E5]">
                <span>Amazon EKS Clusters ({eksClusters.length})</span>
                <span className="font-mono text-[10px] text-[#9B9A97]">Control-plane endpoint exposure &amp; VPC posture</span>
              </div>
              <Table
                empty="No EKS clusters discovered in scanned regions."
                rows={eksClusters}
                onRowClick={handleRowOpenXray}
                columns={[
                  { key: 'name', label: 'Cluster', render: (r) => <span className="font-semibold text-[#F0F0EF]">{r.name}</span> },
                  { key: 'status', label: 'Status', render: (r) => <StatusPill state={mapAwsPillState(r.status)} label={formatAwsStatus(r.status)} /> },
                  { key: 'version', label: 'Kubernetes', render: (r) => <span className="font-mono text-[11px]">{r.version || '—'}</span> },
                  {
                    key: 'endpoint_public_access',
                    label: 'Public API Endpoint',
                    render: (r) =>
                      r.endpoint_public_access == null ? (
                        <span className="text-[#6E6D6A]">—</span>
                      ) : (
                        <StatusPill
                          state={r.endpoint_public_access ? 'high' : 'on'}
                          label={r.endpoint_public_access ? 'Public' : 'Private'}
                        />
                      ),
                  },
                  { key: 'vpc_id', label: 'VPC', render: (r) => <span className="font-mono text-[11px]">{r.vpc_id || '—'}</span> },
                  { key: 'region', label: 'Region' },
                  ...(onOpenXray
                    ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                    : []),
                ]}
              />
            </div>

            {/* EC2 Instances */}
            <div>
              <div className="mb-1.5 flex items-center justify-between text-[11px] font-semibold text-[#E6E6E5]">
                <span>Amazon EC2 Instances ({ec2Instances.length})</span>
                <span className="font-mono text-[10px] text-[#9B9A97]">Public IP exposure, VPC placement &amp; IAM instance profiles</span>
              </div>
              <Table
                empty="No EC2 instances discovered in scanned regions."
                rows={ec2Instances}
                onRowClick={handleRowOpenXray}
                columns={[
                  {
                    key: 'name',
                    label: 'Instance',
                    render: (r) => (
                      <div>
                        <div className="font-semibold text-[#F0F0EF]">{r.name || r.id}</div>
                        {r.id && r.name && r.id !== r.name && (
                          <div className="font-mono text-[10px] text-[#9B9A97]">{r.id}</div>
                        )}
                      </div>
                    ),
                  },
                  { key: 'state', label: 'State', render: (r) => <StatusPill state={mapAwsPillState(r.state)} label={formatAwsStatus(r.state)} /> },
                  {
                    key: 'ips',
                    label: 'Private / Public IP',
                    render: (r) => (
                      <div className="space-y-0.5 font-mono text-[10.5px]">
                        <div>{r.private_ip || '—'}</div>
                        {r.public_ip && (
                          <StatusPill state="high" label={`Public ${r.public_ip}`} />
                        )}
                      </div>
                    ),
                  },
                  {
                    key: 'vpc',
                    label: 'VPC / Subnet',
                    render: (r) => (
                      <span className="font-mono text-[10.5px] text-[#9B9A97]">
                        {r.vpc_id || '—'}{r.subnet_id ? ` · ${r.subnet_id}` : ''}
                      </span>
                    ),
                  },
                  { key: 'region', label: 'Region' },
                  ...(onOpenXray
                    ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                    : []),
                ]}
              />
            </div>

            <SubTable title="Lambda layers / images with AI packages (names only; code never downloaded)"
              rows={arr(compute.lambda_details).filter((r) => arr(r.ai_hints).length)}
              columns={[{ key: 'name', label: 'Function' }, { key: 'layers', label: 'Layers', render: (r) => joinList(arr(r.layers).map((l) => l.name), 4) },
                { key: 'ai_hints', label: 'AI packages', render: (r) => joinList(r.ai_hints) }]} />
            <SubTable title="Step Functions invoking Bedrock / SageMaker" rows={arr(compute.state_machines).filter((r) => r.invokes_ai)}
              columns={[{ key: 'name', label: 'State machine' }, { key: 'ai_integrations', label: 'AI integrations', render: (r) => joinList(r.ai_integrations, 3) },
                { key: 'logging_level', label: 'Logging', render: (r) => r.logging_level || 'OFF' }, { key: 'region', label: 'Region' }]} />
            <SubTable title="App Runner services" rows={compute.app_runner_services}
              columns={[...NAME_COLS, { key: 'publicly_accessible', label: 'Public', render: (r) => yesNo(r.publicly_accessible) },
                { key: 'env', label: 'Env / secret names', render: (r) => joinList([...arr(r.env_var_names), ...arr(r.secret_names)], 4) }]} />
            <SubTable title="ECR repositories (scan-finding package names only)" rows={compute.ecr_repositories}
              columns={[{ key: 'name', label: 'Repository' }, { key: 'scan_on_push', label: 'Scan on push', render: (r) => yesNo(r.scan_on_push) },
                { key: 'ai_hints', label: 'AI packages / hints', render: (r) => joinList(r.ai_hints) }, { key: 'region', label: 'Region' }]} />
            <SubTable title="GPU / Neuron hosts (EC2, EKS node groups, Batch)"
              rows={[...arr(compute.ec2_instances).filter((r) => r.gpu || r.deep_learning_ami).map((r) => ({ ...r, kind: 'EC2', types: r.instance_type })),
                ...arr(compute.eks_nodegroups).filter((r) => r.gpu).map((r) => ({ ...r, kind: 'EKS node group', types: joinList(r.instance_types, 3) })),
                ...arr(compute.batch_compute_environments).filter((r) => r.gpu).map((r) => ({ ...r, kind: 'Batch CE', types: joinList(r.instance_types, 3) }))]}
              columns={[{ key: 'kind', label: 'Host' }, { key: 'name', label: 'Name' }, { key: 'types', label: 'Instance types' },
                { key: 'dlami', label: 'Deep Learning AMI', render: (r) => yesNo(r.deep_learning_ami) }, { key: 'region', label: 'Region' }]} />
            <SubTable title="AI container hosts (ECS task definitions / Batch jobs)"
              rows={[...arr(compute.ecs_task_definitions), ...arr(compute.batch_job_definitions)].filter((r) => r.gpu || arr(r.ai_hints).length)}
              columns={[{ key: 'name', label: 'Definition' }, { key: 'gpu', label: 'GPU', render: (r) => yesNo(r.gpu) },
                { key: 'ai_hints', label: 'AI image hints', render: (r) => joinList(r.ai_hints) }, { key: 'region', label: 'Region' }]} />
          </div>
        </SectionCard>
      )}

      {show('network') && (
        <SectionCard
          id="aws-network"
          title="Network Correlation & ENI Exposure"
          icon={Network}
          iconColor="text-[#FFA344]"
          subtitle="ENI, IGW route, security group, Flow Log, and DNS correlation. Network metadata alone never confirms AI usage."
          badge={
            <StatusPill
              state={mapAwsPillState(net.visibility_status || 'unavailable')}
              label={formatEnumLabel(net.visibility_status || 'unavailable')}
            />
          }
        >
          <div className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {sources.map((s) => (
              <div key={s.key} className="studio-well rounded-xl p-3">
                <div className="flex items-center justify-between gap-2 text-xs text-[#E6E6E5]">
                  <span>{s.label}</span>
                  <StatusPill
                    state={mapAwsPillState(s.data?.state || 'unavailable')}
                    label={formatEnumLabel(s.data?.state || 'unavailable')}
                  />
                </div>
                <div className="mt-1 text-[11px] text-[#9B9A97]">{s.data?.note || `${s.data?.telemetry_events ?? 0} events`}</div>
              </div>
            ))}
          </div>
          <Table
            empty="No ENI correlations available."
            rows={net.eni_correlations || []}
            onRowClick={handleRowOpenXray}
            columns={[
              {
                key: 'eni_id',
                label: 'ENI',
                render: (r) => (
                  <div>
                    <div className="font-mono text-[11px] text-[#F0F0EF]">{r.eni_id}</div>
                    {(r.vpc_id || r.subnet_id) && (
                      <div className="font-mono text-[10px] text-[#9B9A97]">
                        {[r.vpc_id, r.subnet_id].filter(Boolean).join(' · ')}
                      </div>
                    )}
                  </div>
                ),
              },
              {
                key: 'private_ip',
                label: 'Private / Public IP',
                render: (r) => (
                  <div className="space-y-1 font-mono text-[10.5px]">
                    <div>{r.private_ip || '—'}</div>
                    {r.public_ip && <StatusPill state="high" label={`Public ${r.public_ip}`} />}
                  </div>
                ),
              },
              {
                key: 'has_igw_route',
                label: 'IGW Route',
                render: (r) =>
                  r.has_igw_route === true ? (
                    <StatusPill state="high" label="Direct IGW" />
                  ) : r.has_igw_route === false ? (
                    <StatusPill state="on" label="Private Route" />
                  ) : (
                    <StatusPill state="unknown" label="Unknown" />
                  ),
              },
              {
                key: 'security_group_ids',
                label: 'Security Groups',
                render: (r) => <SecurityGroupChips ids={r.security_group_ids} />,
              },
              {
                key: 'workload_name',
                label: 'Workload',
                render: (r) =>
                  r.workload_name ? (
                    <span className="font-semibold text-[#F0F0EF]">{r.workload_name}</span>
                  ) : (
                    <span className="text-[#9B9A97]">Unmapped</span>
                  ),
              },
              {
                key: 'mapping_confidence',
                label: 'Confidence',
                render: (r) => <ConfidenceBar value={r.mapping_confidence} uncertain={r.uncertain} />,
              },
              {
                key: 'uncertain',
                label: 'Notes',
                render: (r) =>
                  r.uncertain ? (
                    <span className="text-[#F2C94C]">{r.uncertainty_reason || 'Uncertain mapping'}</span>
                  ) : (
                    <span className="text-[#4DAB9A]">Attributed</span>
                  ),
              },
              ...(onOpenXray
                ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                : []),
            ]}
          />
          {(net.destinations || []).length > 0 && (
            <div className="mt-4">
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">Observed Egress Destinations ({net.destinations.length})</div>
              <Table
                empty=""
                rows={net.destinations}
                columns={[
                  { key: 'destination', label: 'Destination', render: (r) => <span className="font-mono text-[11px] text-[#529CCA]">{r.destination}</span> },
                  { key: 'classification', label: 'Classification', render: (r) => formatAwsStatus(r.classification) },
                  {
                    key: 'confidence',
                    label: 'Confidence',
                    render: (r) =>
                      typeof r.confidence === 'number' ? (
                        <ConfidenceBar value={r.confidence} />
                      ) : (
                        <StatusPill state={mapAwsPillState(r.confidence)} label={formatAwsStatus(r.confidence)} />
                      ),
                  },
                  { key: 'provider_name', label: 'Provider', render: (r) => r.provider_name || '—' },
                ]}
              />
            </div>
          )}
          {(net.anomalies || []).length > 0 && (
            <ul className="mt-4 space-y-1.5 text-xs text-[#E6E6E5]">
              {net.anomalies.slice(0, 8).map((a, i) => (
                <li key={a.anomaly_id || i} className="studio-well rounded-lg px-3 py-2">
                  <span className="font-semibold text-[#FFA344]">{formatAwsStatus(a.anomaly_type)}</span> · {a.observed_behaviour}
                </li>
              ))}
            </ul>
          )}
        </SectionCard>
      )}

      {show('classification') && (
        <SectionCard
          id="aws-classification"
          title="Evidence-Driven Classification"
          icon={ShieldCheck}
          iconColor="text-[#FF7369]"
          subtitle="Strong evidence confirms; weak or missing telemetry stays suspected or unknown, never non-AI by default"
        >
          <div className="mb-3 flex flex-wrap gap-2">
            {Object.entries(counts).map(([k, v]) => {
              const meta = CLASS_META[k] || CLASS_META.unknown
              return (
                <span key={k} className={`rounded-md border px-2 py-1 text-[11px] font-semibold ${meta.cls}`}>
                  {meta.label}: {v}
                </span>
              )
            })}
          </div>
          <Table
            empty="Every discovered workload was classified."
            rows={unknowns}
            onRowClick={handleRowOpenXray}
            columns={[
              { key: 'name', label: 'Workload', render: (r) => <span className="font-semibold text-[#F0F0EF]">{r.name}</span> },
              { key: 'service', label: 'Service', render: (r) => formatAwsStatus(r.service) },
              { key: 'region', label: 'Region' },
              { key: 'classification', label: 'Class', render: (r) => (CLASS_META[r.classification] || CLASS_META.unknown).label },
              { key: 'reason', label: 'Why' },
            ]}
          />
          {awsWorkloads.length > 0 && (
            <div className="mt-4">
              <div className="mb-1.5 text-[11px] font-semibold text-[#9B9A97]">
                Correlated AWS AI Workloads ({awsWorkloads.length})
              </div>
              <Table
                empty=""
                onRowClick={handleRowOpenXray}
                rows={awsWorkloads.map((w) => ({
                  id: w.id,
                  workload_id: w.id,
                  name: w.name,
                  kind: formatKindLabel(w),
                  cls: w.raw_evidence?.classification?.classification,
                  conf: w.raw_evidence?.classification?.confidence,
                  riskLevel: w.risk_level,
                  riskScore: w.risk_score,
                  sources: Array.isArray(w.discovery_sources) ? w.discovery_sources : [],
                }))}
                columns={[
                  { key: 'name', label: 'AI Workload', render: (r) => <span className="font-semibold text-[#F0F0EF]">{r.name}</span> },
                  { key: 'kind', label: 'Kind' },
                  {
                    key: 'cls',
                    label: 'Classification',
                    render: (r) => {
                      const meta = CLASS_META[r.cls] || CLASS_META.unknown
                      return <span className={`rounded-md border px-1.5 py-0.5 text-[10.5px] font-semibold ${meta.cls}`}>{meta.label}</span>
                    },
                  },
                  { key: 'conf', label: 'Confidence', render: (r) => <ConfidenceBar value={r.conf} /> },
                  {
                    key: 'risk',
                    label: 'Risk',
                    render: (r) => (
                      <StatusPill
                        state={mapAwsPillState(r.riskLevel)}
                        label={`${formatEnumLabel(r.riskLevel)} (${r.riskScore ?? 0})`}
                      />
                    ),
                  },
                  {
                    key: 'sources',
                    label: 'Evidence Sources',
                    render: (r) =>
                      r.sources.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {r.sources.slice(0, 3).map((src) => (
                            <span
                              key={src}
                              title={formatAwsStatus(src)}
                              className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 text-[10px] text-[#9B9A97]"
                            >
                              {formatAwsStatus(src)}
                            </span>
                          ))}
                        </div>
                      ) : (
                        '—'
                      ),
                  },
                  ...(onOpenXray
                    ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={r.id} onOpenXray={onOpenXray} /> }]
                    : []),
                ]}
              />
            </div>
          )}
        </SectionCard>
      )}

      {show('tags') && (
        <SectionCard
          id="aws-tags"
          title="Tag Hygiene"
          icon={Tag}
          iconColor="text-[#FFA344]"
          subtitle="owner / agent / repo governance tags"
        >
          <Table
            empty="All AWS AI assets carry governance tags."
            rows={incompleteTags}
            onRowClick={handleRowOpenXray}
            columns={[
              {
                key: 'workload_name',
                label: 'Asset',
                render: (r) => <span className="font-semibold text-[#F0F0EF]">{r.workload_name || r.name || r.workload_id}</span>,
              },
              {
                key: 'tag_status',
                label: 'Status',
                render: (r) => (
                  <StatusPill
                    state={mapAwsPillState(r.tag_status || (r.is_tag_shadow ? 'untagged_shadow' : 'incomplete'))}
                    label={formatAwsStatus(r.tag_status || (r.is_tag_shadow ? 'untagged_shadow' : 'incomplete'))}
                  />
                ),
              },
              { key: 'missing', label: 'Missing Tags', render: (r) => (r.missing_tags || []).join(', ') || '—' },
              ...(onOpenXray
                ? [{ key: 'xray', label: 'Inspect', render: (r) => <XrayButton workloadId={resolveWorkloadId(r)} onOpenXray={onOpenXray} /> }]
                : []),
            ]}
          />
        </SectionCard>
      )}

      {show('audit') && (
        <SectionCard
          id="aws-audit"
          title="CloudTrail Audit Feed"
          icon={Lock}
          iconColor="text-[#529CCA]"
          subtitle="AI-related control-plane and invoke events"
          badge={
            <StatusPill
              state={mapAwsPillState(net.cloudtrail?.state || 'unavailable')}
              label={formatEnumLabel(net.cloudtrail?.state || 'unavailable')}
            />
          }
        >
          <Table
            empty="No AI-related CloudTrail events in the lookback window (or CloudTrail is not accessible)."
            rows={audit.slice(0, 50)}
            columns={[
              { key: 'event_time', label: 'Time', render: (r) => <span className="font-mono text-[10.5px] text-[#9B9A97]">{r.event_time || '—'}</span> },
              { key: 'event_name', label: 'Event', render: (r) => <span className="font-mono text-[11px] text-[#529CCA]">{r.event_name || '—'}</span> },
              { key: 'event_source', label: 'Source', render: (r) => <span className="font-mono text-[10.5px] text-[#9B9A97]">{r.event_source || '—'}</span> },
              { key: 'principal', label: 'Principal', render: (r) => <span className="font-mono text-[10.5px]">{r.principal || '—'}</span> },
              { key: 'region', label: 'Region' },
            ]}
          />
        </SectionCard>
      )}
      {show('catchers') && (
        <SectionCard id="aws-catchers" title="Cross-Service AI Catchers" icon={ShieldCheck} iconColor="text-[#4DAB9A]"
          subtitle="Security Hub AI inventory, Resource Explorer / Config, Inspector, IAM, secret NAMES, billing, CloudTrail Lake and traces"
          badge={<span className="text-[11px] text-[#9B9A97] tabular-nums">AI spend (14d): {Number(cross.ai_spend_14d ?? 0).toFixed(2)}</span>}>
          <div className="mb-3 flex flex-wrap gap-2 text-[11px]">
            <span className="rounded-md border border-white/[0.08] bg-[#252525] px-2 py-1 text-[#E6E6E5]">
              Region scope ({scope.source || 'not checked'}): {arr(scope.scanned).length} scanned / {arr(scope.enabled).length} enabled
            </span>
            {arr(scope.skipped_enabled).length > 0 && (
              <span className="rounded-md border border-[#F2C94C]/30 bg-[#3B2E1D] px-2 py-1 text-[#F2C94C]">
                Not scanned: {joinList(scope.skipped_enabled, 8)} (set AWS_REGIONS=all)
              </span>
            )}
          </div>
          {Object.values(cross.counts || {}).every((v) => !v) && (
            <EmptyNotice message="No cross-service signals in this scan (services disabled, not permitted, or nothing AI-related found). Missing permissions never mean clean." />
          )}
          <SubTable title="AI resources missed by per-service enumeration" rows={cross.uncorrelated_ai_resources}
            columns={[{ key: 'name', label: 'Resource' }, { key: 'resource_type', label: 'Type' }, { key: 'source', label: 'Found by' }, { key: 'region', label: 'Region' }]} />
          <SubTable title="Security Hub AI inventory" rows={cross.securityhub_ai_resources}
            columns={[{ key: 'name', label: 'Resource' }, { key: 'resource_type', label: 'Type' }, { key: 'sub_category', label: 'AI category' },
              { key: 'total_findings', label: 'Findings' }, { key: 'region', label: 'Region' }]} />
          <SubTable title="Security Hub findings on AI resources" rows={cross.securityhub_ai_findings}
            columns={[{ key: 'title', label: 'Finding' }, { key: 'severity', label: 'Severity' }, { key: 'product', label: 'Product' }, { key: 'region', label: 'Region' }]} />
          <SubTable title="AI credential secret / parameter NAMES (values never read)" rows={cross.secret_names}
            columns={[{ key: 'name', label: 'Name' }, { key: 'store', label: 'Store' }, { key: 'providers', label: 'Provider hint', render: (r) => joinList(r.providers) },
              { key: 'value_read', label: 'Value read', render: () => 'No' }, { key: 'region', label: 'Region' }]} />
          <SubTable title="Latent AI permissions (IAM)" rows={cross.latent_ai_permissions}
            columns={[{ key: 'name', label: 'Principal' }, { key: 'principal_type', label: 'Type' }, { key: 'ai_actions', label: 'AI actions', render: (r) => joinList(r.ai_actions, 4) },
              { key: 'policies', label: 'Managed / broad policies', render: (r) => joinList([...arr(r.aws_managed_ai_policies), ...arr(r.privileged_policies)], 3) }]} />
          <SubTable title="Simulated AI access (iam:SimulatePrincipalPolicy)" rows={cross.simulated_ai_permissions}
            columns={[{ key: 'principal_arn', label: 'Principal' }, { key: 'allowed_actions', label: 'Allowed', render: (r) => joinList(r.allowed_actions, 4) }]} />
          <SubTable title="AI packages on hosts (SSM Inventory / SBOM)"
            rows={[...arr(cross.ssm_ai_packages).map((r) => ({ name: r.instance_id, packages: r.packages, region: r.region, source: 'SSM Inventory' })),
              ...arr(cross.sbom_ai_packages).map((r) => ({ name: r.name, packages: [r.version], region: r.region, source: 'Inspector SBOM' }))]}
            columns={[{ key: 'source', label: 'Source' }, { key: 'name', label: 'Host / package' }, { key: 'packages', label: 'Packages / version', render: (r) => joinList(r.packages) }, { key: 'region', label: 'Region' }]} />
          <SubTable title="Inspector coverage (agentless SBOM scope)" rows={cross.inspector_coverage}
            columns={[{ key: 'resource_id', label: 'Resource' }, { key: 'resource_type', label: 'Type' }, { key: 'scan_status', label: 'Scan status' }, { key: 'region', label: 'Region' }]} />
          <SubTable title="AI spend by service (Cost Explorer, 14 days)" rows={cross.cost_services}
            columns={[{ key: 'service', label: 'Service' }, { key: 'cost_14d', label: 'Cost', render: (r) => Number(r.cost_14d ?? 0).toFixed(2) }]} />
          <SubTable title="AI spend by resource" rows={cross.cost_resources}
            columns={[{ key: 'service', label: 'Service' }, { key: 'resource_id', label: 'Resource', render: (r) => r.resource_id || '(no resource id: stateless / untagged)' },
              { key: 'cost', label: 'Cost', render: (r) => Number(r.cost ?? 0).toFixed(2) }]} />
          <SubTable title="CloudTrail Lake AI data events" rows={cross.cloudtrail_lake_invocations}
            columns={[{ key: 'event_name', label: 'Event' }, { key: 'event_source', label: 'Source' }, { key: 'principal', label: 'Principal' }, { key: 'calls', label: 'Calls' }, { key: 'region', label: 'Region' }]} />
          <SubTable title="Runtime AI dependencies (X-Ray / Application Signals)" rows={cross.trace_dependencies}
            columns={[{ key: 'service', label: 'Caller' }, { key: 'dependency', label: 'Dependency' }, { key: 'provider', label: 'Provider' },
              { key: 'external', label: 'External', render: (r) => yesNo(r.external) }, { key: 'source', label: 'Source' }]} />
          <SubTable title="Non-AWS destination IPs (ip-ranges.json)" rows={cross.non_aws_destinations}
            columns={[{ key: 'destination', label: 'IP' }, { key: 'connection_count', label: 'Connections' }, { key: 'total_bytes', label: 'Bytes' }, { key: 'classification', label: 'Class' }]} />
        </SectionCard>
      )}
      {section === 'ALL' && <CloudExtrasPanel cloud="aws" data={aws} />}
    </div>
  )
}
