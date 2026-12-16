import React, { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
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
import CloudExtrasPanel from './CloudExtrasPanel'

const SECTION_FILTERS = [
  { key: 'ALL', label: 'All Surfaces' },
  { key: 'bedrock', label: 'Bedrock' },
  { key: 'sagemaker', label: 'SageMaker' },
  { key: 'compute', label: 'Lambda & Compute' },
  { key: 'network', label: 'Network Correlation' },
  { key: 'classification', label: 'Classification' },
  { key: 'tags', label: 'Tag Hygiene' },
  { key: 'audit', label: 'CloudTrail' },
]

// Visibility of each telemetry source. `unavailable` is never treated as "clean".
const VISIBILITY_META = {
  active: { label: 'Active', cls: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]' },
  partial: { label: 'Partial', cls: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]' },
  unavailable: { label: 'Unavailable', cls: 'border-white/[0.12] bg-[#252525] text-[#9B9A97]' },
}

const CLASS_META = {
  confirmed_ai_agent: { label: 'Confirmed AI agent', cls: 'border-[#9A6DD7]/30 bg-[#2B2140] text-[#9A6DD7]' },
  suspected_ai_agent: { label: 'Suspected AI agent', cls: 'border-[#9A6DD7]/20 bg-[#251C36] text-[#B79BE0]' },
  confirmed_ai_application: { label: 'Confirmed AI app', cls: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]' },
  suspected_ai_application: { label: 'Suspected AI app', cls: 'border-[#529CCA]/20 bg-[#1A2B3B] text-[#7FB6DB]' },
  non_ai: { label: 'Non-AI', cls: 'border-white/[0.12] bg-[#252525] text-[#9B9A97]' },
  unknown: { label: 'Unknown (telemetry incomplete)', cls: 'border-[#F2C94C]/30 bg-[#3B2E1D] text-[#F2C94C]' },
}

function StatePill({ state }) {
  const meta = VISIBILITY_META[state] || VISIBILITY_META.unavailable
  return <span className={`rounded-md border px-1.5 py-0.5 text-[10px] font-semibold ${meta.cls}`}>{meta.label}</span>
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

function Table({ columns, rows, empty }) {
  if (!rows.length) return <EmptyNotice message={empty} />
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-xs">
        <thead>
          <tr className="border-b border-white/[0.08] text-[#9B9A97]">
            {columns.map((c) => (
              <th key={c.key} className="px-2 py-2 font-medium">{c.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={r.id || r.name || r.eni_id || i} className="border-b border-white/[0.04] text-[#E6E6E5]">
              {columns.map((c) => (
                <td key={c.key} className="px-2 py-2 align-top">{c.render ? c.render(r) : String(r[c.key] ?? '—')}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const yesNo = (v) => (v === true ? 'Yes' : v === false ? 'No' : '—')

export default function AWSSurfaceView({ posture, initialSection = 'ALL', onOpenConnectCloud }) {
  const [section, setSection] = useState(initialSection || 'ALL')
  useEffect(() => setSection(initialSection || 'ALL'), [initialSection])

  const aws = posture?.aws_posture || null
  const auth = aws?.auth || posture?.aws_identity || null
  const bedrock = aws?.bedrock || {}
  const agentcore = aws?.agentcore || {}
  const sm = aws?.sagemaker || {}
  const managedAi = aws?.managed_ai || {}
  const compute = aws?.compute || {}
  const net = aws?.runtime_network || {}
  const counts = aws?.classification_counts || {}
  const unknowns = Array.isArray(aws?.unknown_workloads) ? aws.unknown_workloads : []
  const tagDetails = Array.isArray(aws?.tag_governance?.details) ? aws.tag_governance.details : []
  const audit = Array.isArray(aws?.audit_feed) ? aws.audit_feed : []
  const errors = Array.isArray(aws?.collector_errors) ? aws.collector_errors : []
  const permErrors = Array.isArray(auth?.permission_errors) ? auth.permission_errors : []
  const show = (key) => section === 'ALL' || section === key

  const incompleteTags = useMemo(
    () => tagDetails.filter((d) => d.is_tag_shadow || (Array.isArray(d.missing_tags) && d.missing_tags.length > 0)),
    [tagDetails]
  )
  const awsWorkloads = useMemo(
    () => (posture?.workloads || []).filter((w) => w.cloud === 'aws'),
    [posture]
  )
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
        <Kpi tone="sky" icon={Sparkles} iconColor="text-[#529CCA]" title="Bedrock" value={bedrock.agents_count ?? 0} unit="agents"
          detail={`${bedrock.guardrails_count ?? 0} guardrails · ${bedrock.knowledge_bases_count ?? 0} KBs · ${bedrock.agents_with_guardrail_count ?? 0} guarded`}
          onClick={() => setSection('bedrock')} />
        <Kpi tone="lavender" icon={Bot} iconColor="text-[#9A6DD7]" title="SageMaker" value={sm.endpoints_count ?? 0} unit="endpoints"
          detail={`${sm.models_count ?? 0} models · ${sm.notebooks_count ?? 0} notebooks · ${sm.endpoints_encrypted_count ?? 0} KMS-encrypted`}
          onClick={() => setSection('sagemaker')} />
        <Kpi tone="mint" icon={Server} iconColor="text-[#4DAB9A]" title="Lambda AI Workloads" value={compute.lambda_ai_count ?? 0} unit="functions"
          detail={`${compute.lambda_count ?? 0} Lambda total · ${compute.ecs_services_count ?? 0} ECS · ${compute.eks_clusters_count ?? 0} EKS`}
          onClick={() => setSection('compute')} />
        <Kpi tone="apricot" icon={Network} iconColor="text-[#FFA344]" title="Network Visibility" value={net.enis_count ?? 0} unit="ENIs"
          detail={`${net.visibility_status || 'unavailable'} · ${(net.eni_correlations || []).filter((e) => e.uncertain).length} uncertain`}
          onClick={() => setSection('network')} />
        <Kpi tone="rose" icon={ShieldCheck} iconColor="text-[#FF7369]" title="Unknown Coverage" value={unknowns.length} unit="unclassified"
          detail={`${counts.confirmed_ai_agent ?? 0} confirmed agents · ${counts.confirmed_ai_application ?? 0} confirmed apps`}
          onClick={() => setSection('classification')} />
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
        <div className="px-2 text-[11px] text-[#9B9A97]">
          Account <span className="text-[#E6E6E5]">{aws.account_id || '—'}</span> · {(aws.regions || []).join(', ') || '—'} ·{' '}
          {auth?.credential_type || 'default chain'} · least-privilege reader:{' '}
          <span className={auth?.is_least_privilege_reader ? 'text-[#4DAB9A]' : 'text-[#FFA344]'}>{yesNo(auth?.is_least_privilege_reader)}</span>
        </div>
      </div>

      {(permErrors.length > 0 || errors.length > 0) && (
        <div className="rounded-xl border border-[#F2C94C]/30 bg-[#3B2E1D] px-4 py-3 text-xs text-[#F2C94C]">
          <div className="flex items-center gap-1.5 font-semibold">
            <AlertTriangle className="h-3.5 w-3.5" /> Partial coverage. Missing permissions never mean &ldquo;clean&rdquo;.
          </div>
          <ul className="mt-1.5 list-disc space-y-0.5 pl-5 text-[#E6C76A]">
            {permErrors.slice(0, 6).map((p, i) => (
              <li key={`p${i}`}>{p.operation || p.service}{p.region ? ` (${p.region})` : ''}: {p.error_code || p.message}</li>
            ))}
            {errors.slice(0, 4).map((e, i) => (
              <li key={`e${i}`}>{e.operation || e.service || e.collector}{e.resource_id ? ` (${e.resource_id})` : ''}: {e.error_code || e.message || e.error}</li>
            ))}
          </ul>
        </div>
      )}

      {show('bedrock') && (
        <SectionCard id="aws-bedrock" title="Amazon Bedrock" icon={Sparkles}
          subtitle="Agents, guardrails, knowledge bases and per-region model invocation logging"
          badge={<span className="text-[11px] text-[#9B9A97]">{bedrock.foundation_models_count ?? 0} foundation models available</span>}>
          <div className="mb-3 flex flex-wrap gap-2">
            {Object.entries(bedrock.invocation_logging || {}).map(([region, cfg]) => (
              <span key={region} className="rounded-md border border-white/[0.08] bg-[#252525] px-2 py-1 text-[11px] text-[#E6E6E5]">
                {region}: invocation logging{' '}
                <span className={cfg?.enabled ? 'text-[#4DAB9A]' : cfg?.enabled === false ? 'text-[#FF7369]' : 'text-[#F2C94C]'}>
                  {cfg?.enabled ? 'on' : cfg?.enabled === false ? 'OFF' : 'unknown'}
                </span>
              </span>
            ))}
          </div>
          <Table
            empty="No Bedrock agents discovered."
            rows={bedrock.agents || []}
            columns={[
              { key: 'name', label: 'Agent' },
              { key: 'foundation_model', label: 'Foundation model' },
              { key: 'guardrail', label: 'Guardrail', render: (r) => yesNo(r.has_guardrail) },
              { key: 'ag', label: 'Action groups', render: (r) => (r.action_groups || []).map((g) => g.name).join(', ') || '—' },
              { key: 'kb', label: 'KBs', render: (r) => (r.knowledge_bases || []).length },
              { key: 'prompts_ref', label: 'Prompt ref (hash only)' },
            ]}
          />
          {(bedrock.guardrails || []).length > 0 && (
            <div className="mt-4">
              <Table
                empty=""
                rows={bedrock.guardrails}
                columns={[
                  { key: 'name', label: 'Guardrail' },
                  { key: 'id', label: 'ID' },
                  { key: 'status', label: 'Status' },
                  { key: 'region', label: 'Region' },
                ]}
              />
            </div>
          )}
          {(agentcore.memories || []).length > 0 && (
            <div className="mt-4">
              <Table
                empty=""
                rows={agentcore.memories}
                columns={[
                  { key: 'id', label: 'AgentCore Memory' },
                  { key: 'status', label: 'Status' },
                  { key: 'region', label: 'Region' },
                  { key: 'created_at', label: 'Created' },
                ]}
              />
            </div>
          )}
          {(bedrock.knowledge_bases || []).length > 0 && (
            <div className="mt-4">
              <Table
                empty=""
                rows={bedrock.knowledge_bases}
                columns={[
                  { key: 'name', label: 'Knowledge base' },
                  { key: 'status', label: 'Status' },
                  { key: 'buckets', label: 'S3 sources (metadata only)', render: (r) => (r.bucket_names || []).join(', ') || '—' },
                ]}
              />
            </div>
          )}
        </SectionCard>
      )}

      {show('sagemaker') && (
        <SectionCard id="aws-sagemaker" title="Amazon SageMaker" icon={Bot} iconColor="text-[#9A6DD7]"
          subtitle="Endpoints, models, notebooks and jobs (configuration metadata only)">
          <Table
            empty="No SageMaker endpoints discovered."
            rows={sm.endpoints || []}
            columns={[
              { key: 'name', label: 'Endpoint' },
              { key: 'status', label: 'Status' },
              { key: 'encrypted', label: 'KMS', render: (r) => yesNo(r.encrypted) },
              { key: 'dc', label: 'Data capture', render: (r) => yesNo(r.data_capture_enabled) },
              { key: 'region', label: 'Region' },
            ]}
          />
          {(sm.notebooks || []).length > 0 && (
            <div className="mt-4">
              <Table
                empty=""
                rows={sm.notebooks}
                columns={[
                  { key: 'name', label: 'Notebook instance' },
                  { key: 'status', label: 'Status' },
                  { key: 'direct_internet_access', label: 'Direct internet' },
                  { key: 'kms', label: 'KMS', render: (r) => r.kms_key_id ? 'Yes' : 'No' },
                  { key: 'region', label: 'Region' },
                ]}
              />
            </div>
          )}
          {(sm.models || []).length > 0 && (
            <div className="mt-4">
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
              <Table
                empty=""
                rows={sm.model_package_groups}
                columns={[
                  { key: 'name', label: 'Model package group' },
                  { key: 'status', label: 'Status' },
                  { key: 'region', label: 'Region' },
                ]}
              />
            </div>
          )}
        </SectionCard>
      )}

      {(section === 'ALL') && (managedAi.resources || []).length > 0 && (
        <SectionCard id="aws-managed-ai" title="Managed AI Services & Amazon Q" icon={Sparkles} iconColor="text-[#529CCA]"
          subtitle="Comprehend, Rekognition, Textract, Transcribe, Translate, Polly, Lex, Kendra, Personalize, Fraud Detector">
          <Table
            empty="No Managed AI resources discovered."
            rows={managedAi.resources || []}
            columns={[
              { key: 'service', label: 'Service' },
              { key: 'resource_type', label: 'Type' },
              { key: 'name', label: 'Resource' },
              { key: 'status', label: 'Status', render: (r) => r.status || '—' },
              { key: 'region', label: 'Region' },
            ]}
          />
        </SectionCard>
      )}

      {show('compute') && (
        <SectionCard id="aws-compute" title="Lambda & Compute AI Workloads" icon={Cpu} iconColor="text-[#4DAB9A]"
          subtitle="Environment variable NAMES only; values are never read">
          <Table
            empty="No Lambda functions discovered."
            rows={compute.lambda_functions || []}
            columns={[
              { key: 'name', label: 'Function' },
              { key: 'runtime', label: 'Runtime' },
              { key: 'url', label: 'Function URL auth', render: (r) => r.function_url_auth_type || 'none' },
              { key: 'vpc', label: 'VPC', render: (r) => r.vpc_id || '—' },
              { key: 'env', label: 'Env var names', render: (r) => (r.env_var_names || []).join(', ') || '—' },
            ]}
          />
        </SectionCard>
      )}

      {show('network') && (
        <SectionCard id="aws-network" title="Network Correlation" icon={Network} iconColor="text-[#FFA344]"
          subtitle="ENI, Flow Log and DNS correlation. Network metadata alone never confirms AI usage."
          badge={<StatePill state={net.visibility_status} />}>
          <div className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {sources.map((s) => (
              <div key={s.key} className="studio-well rounded-xl p-3">
                <div className="flex items-center justify-between text-xs text-[#E6E6E5]">
                  <span>{s.label}</span>
                  <StatePill state={s.data?.state} />
                </div>
                <div className="mt-1 text-[11px] text-[#9B9A97]">{s.data?.note || `${s.data?.telemetry_events ?? 0} events`}</div>
              </div>
            ))}
          </div>
          <Table
            empty="No ENI correlations available."
            rows={net.eni_correlations || []}
            columns={[
              { key: 'eni_id', label: 'ENI' },
              { key: 'private_ip', label: 'Private IP' },
              { key: 'workload_name', label: 'Workload', render: (r) => r.workload_name || 'unmapped' },
              { key: 'mapping_confidence', label: 'Confidence', render: (r) => Number(r.mapping_confidence ?? 0).toFixed(2) },
              { key: 'uncertain', label: 'Uncertain', render: (r) => (r.uncertain ? r.uncertainty_reason || 'Yes' : 'No') },
            ]}
          />
          {(net.destinations || []).length > 0 && (
            <div className="mt-4">
              <Table
                empty=""
                rows={net.destinations}
                columns={[
                  { key: 'destination', label: 'Destination' },
                  { key: 'classification', label: 'Class' },
                  { key: 'confidence', label: 'Confidence' },
                  { key: 'provider_name', label: 'Provider', render: (r) => r.provider_name || '—' },
                ]}
              />
            </div>
          )}
          {(net.anomalies || []).length > 0 && (
            <ul className="mt-4 space-y-1.5 text-xs text-[#E6E6E5]">
              {net.anomalies.slice(0, 8).map((a, i) => (
                <li key={a.anomaly_id || i} className="studio-well rounded-lg px-3 py-2">
                  <span className="font-semibold text-[#FFA344]">{a.anomaly_type}</span> · {a.observed_behaviour}
                </li>
              ))}
            </ul>
          )}
        </SectionCard>
      )}

      {show('classification') && (
        <SectionCard id="aws-classification" title="Evidence-Driven Classification" icon={ShieldCheck} iconColor="text-[#FF7369]"
          subtitle="Strong evidence confirms; weak or missing telemetry stays suspected or unknown, never non-AI by default">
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
            columns={[
              { key: 'name', label: 'Workload' },
              { key: 'service', label: 'Service' },
              { key: 'region', label: 'Region' },
              { key: 'classification', label: 'Class', render: (r) => (CLASS_META[r.classification] || CLASS_META.unknown).label },
              { key: 'reason', label: 'Why' },
            ]}
          />
          {awsWorkloads.length > 0 && (
            <div className="mt-4">
              <Table
                empty=""
                rows={awsWorkloads.map((w) => ({
                  id: w.id,
                  name: w.name,
                  kind: w.workload_kind,
                  cls: w.raw_evidence?.classification?.classification,
                  conf: w.raw_evidence?.classification?.confidence,
                  risk: `${w.risk_level} (${w.risk_score})`,
                }))}
                columns={[
                  { key: 'name', label: 'AI workload' },
                  { key: 'kind', label: 'Kind' },
                  { key: 'cls', label: 'Classification', render: (r) => (CLASS_META[r.cls] || CLASS_META.unknown).label },
                  { key: 'conf', label: 'Confidence', render: (r) => Number(r.conf ?? 0).toFixed(2) },
                  { key: 'risk', label: 'Risk' },
                ]}
              />
            </div>
          )}
        </SectionCard>
      )}

      {show('tags') && (
        <SectionCard id="aws-tags" title="Tag Hygiene" icon={Tag} iconColor="text-[#FFA344]" subtitle="owner / agent / repo governance tags">
          <Table
            empty="All AWS AI assets carry governance tags."
            rows={incompleteTags}
            columns={[
              { key: 'workload_name', label: 'Asset', render: (r) => r.workload_name || r.name || r.workload_id },
              { key: 'tag_status', label: 'Status' },
              { key: 'missing', label: 'Missing', render: (r) => (r.missing_tags || []).join(', ') || '—' },
            ]}
          />
        </SectionCard>
      )}

      {show('audit') && (
        <SectionCard id="aws-audit" title="CloudTrail Audit Feed" icon={Lock} iconColor="text-[#529CCA]"
          subtitle="AI-related control-plane and invoke events"
          badge={<StatePill state={net.cloudtrail?.state} />}>
          <Table
            empty="No AI-related CloudTrail events in the lookback window (or CloudTrail is not accessible)."
            rows={audit.slice(0, 50)}
            columns={[
              { key: 'event_time', label: 'Time' },
              { key: 'event_name', label: 'Event' },
              { key: 'event_source', label: 'Source' },
              { key: 'principal', label: 'Principal' },
              { key: 'region', label: 'Region' },
            ]}
          />
        </SectionCard>
      )}
      {section === 'ALL' && <CloudExtrasPanel cloud="aws" data={aws} />}
    </div>
  )
}

