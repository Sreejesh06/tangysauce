import React, { useEffect, useRef, useState } from 'react'
import {
  Activity,
  ArrowRight,
  EyeOff,
  GitBranch,
  Lock,
  Network,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import { ServiceTile } from './ServiceBrandIcons'

const ARCHETYPES = [
  {
    id: 'crew',
    tab: 'Multi-Agent Crew',
    title: 'Orchestrated Multi-Agent Crew',
    subtitle: 'Container Apps / ECS / Cloud Run · Autonomous Handoffs',
    iconId: 'langgraph',
    badge: 'CRITICAL · Loop & RBAC Guard',
    badgeClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
    flow: ['Orchestrator', 'Planner Agent', 'SQL / Shell Tools', 'External Egress'],
    indicators: [
      { label: 'Privilege scope', value: 'Contributor RBAC flagged', tone: 'text-[#FF7369]' },
      { label: 'Execution loop', value: 'Retry cascade guard', tone: 'text-[#FFA344]' },
    ],
  },
  {
    id: 'copilot',
    tab: 'Tool-Calling Copilot',
    title: 'Customer Operations Copilot',
    subtitle: 'Container Apps · Transactional & PII Tooling',
    iconId: 'azure-openai',
    badge: 'HIGH · Missing HITL Gate',
    badgeClass: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
    flow: ['Copilot Agent', 'Customer PII Lookup', 'Refund Action', 'Outbound Mail'],
    indicators: [
      { label: 'Human approval', value: 'Approval gate missing', tone: 'text-[#FFA344]' },
      { label: 'Telemetry', value: 'OTel GenAI spans active', tone: 'text-[#4DAB9A]' },
    ],
  },
  {
    id: 'shadow',
    tab: 'Shadow API App',
    title: 'Unmonitored Shadow LLM App',
    subtitle: 'Lambda / App Service / Containers · External Inference',
    iconId: 'groq',
    badge: 'CRITICAL · App Logging Off',
    badgeClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
    flow: ['Cloud Workload', 'TLS Handshake', 'Port 443 SNI', 'External LLM API'],
    indicators: [
      { label: 'APM status', value: 'Tracing / logging disabled', tone: 'text-[#F2C94C]' },
      { label: 'Detection path', value: 'VNet / VPC port-443 SNI', tone: 'text-[#9A6DD7]' },
    ],
  },
]

const PORT_443_PROVIDERS = [
  {
    id: 'groq',
    host: 'api.groq.com:443',
    label: 'Fast External Inference',
    detail: 'Caught via VNet / VPC Flow TLS SNI even with APM disabled',
    status: 'Shadow Egress',
    statusClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
  },
  {
    id: 'openai',
    host: 'api.openai.com:443',
    label: 'External OpenAI Endpoint',
    detail: 'Bypassing managed Azure OpenAI, Bedrock & Vertex guardrails',
    status: 'Unapproved API',
    statusClass: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
  },
  {
    id: 'anthropic',
    host: 'api.anthropic.com:443',
    label: 'External Claude Inference',
    detail: 'Outbound port-443 session correlated to container IP',
    status: 'Shadow Egress',
    statusClass: 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]',
  },
  {
    id: 'aws-bedrock',
    host: 'bedrock-runtime.*.amazonaws.com',
    label: 'Governed Cloud AI Endpoints',
    detail: 'Private Entra, AWS IAM & Vertex Service Account auth',
    status: 'Governed',
    statusClass: 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]',
  },
]

const OTEL_SPAN_TYPES = [
  {
    id: 'langgraph',
    op: 'invoke_agent',
    label: 'Agent Handoff & Routing',
    detail: 'Captures orchestrator-to-subagent delegation depth',
    tag: 'GenAI Span',
    tagClass: 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]',
  },
  {
    id: 'otel',
    op: 'execute_tool',
    label: 'Tool Invocation & Arguments',
    detail: 'Audits SQL, shell, PII lookup, and refund payloads',
    tag: 'Tool Trace',
    tagClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
  },
  {
    id: 'azure-openai',
    op: 'chat',
    label: 'Model Tokens & Target Host',
    detail: 'Tracks prompt/completion token volume and provider routing',
    tag: 'Token Audit',
    tagClass: 'border-[#529CCA]/25 bg-[#1E3244] text-[#529CCA]',
  },
  {
    id: 'autogen',
    op: 'loop_guard',
    label: 'Retry Cascade Detection',
    detail: 'Flags runaway multi-turn tool retries before cost spikes',
    tag: 'Loop Alert',
    tagClass: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
  },
]

const COVERAGE_COLUMNS = [
  {
    title: 'Multi-Cloud Managed AI',
    items: [
      { id: 'azure-openai', name: 'Azure OpenAI & Foundry', role: 'Entra Auth, Purview & RAI' },
      { id: 'aws-bedrock', name: 'Amazon Bedrock', role: 'Agents, Guardrails & IAM' },
      { id: 'gcp-vertex', name: 'GCP Vertex AI', role: 'Models, Agents & Armor' },
    ],
  },
  {
    title: 'Cloud Runtimes & Identity',
    items: [
      { id: 'container-apps', name: 'Container Apps & AKS', role: 'Azure Compute & Flows' },
      { id: 'aws-sagemaker', name: 'SageMaker, Lambda & ECS', role: 'AWS Compute & VPC Logs' },
      { id: 'gcp-cloud-run', name: 'Cloud Run & Cloud IAM', role: 'GCP Serverless & SA RBAC' },
    ],
  },
  {
    title: 'Agent Frameworks & Traces',
    items: [
      { id: 'langgraph', name: 'LangGraph & CrewAI', role: 'Multi-Agent Graphs' },
      { id: 'autogen', name: 'AutoGen & SK', role: 'Planner & Tool Loops' },
      { id: 'otel', name: 'OpenTelemetry', role: 'GenAI Semantic Spans' },
    ],
  },
  {
    title: 'External Model APIs',
    items: [
      { id: 'openai', name: 'OpenAI API', role: 'Direct Public Egress' },
      { id: 'anthropic', name: 'Anthropic Claude', role: 'Shadow API Detection' },
      { id: 'groq', name: 'Groq Cloud', role: 'Port-443 TLS SNI' },
    ],
  },
]

export default function LandingBentoAndSticky({ onEnterStudio }) {
  const [archetypeId, setArchetypeId] = useState('crew')
  const [telemetryMode, setTelemetryMode] = useState('vnet')
  const [activeBeat, setActiveBeat] = useState(0)
  const beatRefs = useRef([])

  useEffect(() => {
    const nodes = beatRefs.current.filter(Boolean)
    if (!nodes.length || typeof IntersectionObserver === 'undefined') return undefined

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            const idx = Number(entry.target.getAttribute('data-beat-index'))
            if (!Number.isNaN(idx)) {
              setActiveBeat(idx)
            }
          }
        }
      },
      {
        rootMargin: '-28% 0px -42% 0px',
        threshold: 0.25,
      }
    )

    nodes.forEach((el) => observer.observe(el))
    return () => observer.disconnect()
  }, [])

  const scrollToBeat = (index) => {
    setActiveBeat(index)
    beatRefs.current[index]?.scrollIntoView({ behavior: 'smooth', block: 'center' })
  }

  const activeArchetype =
    ARCHETYPES.find((a) => a.id === archetypeId) || ARCHETYPES[0]

  const beats = [
    {
      num: '01',
      eyebrow: 'Control Plane · Identity',
      title: 'Control-Plane & Identity Blast Radius',
      description:
        'Enumerate AI workloads across Azure Resource Graph, AWS APIs, and GCP Cloud Asset Inventory while mapping Entra, IAM role, and Service Account privilege boundaries.',
      targetTab: 'overview',
      ctaLabel: 'Open Risky vs Safe Table',
    },
    {
      num: '02',
      eyebrow: 'Runtime · GenAI Traces',
      title: 'Multi-Agent Handoff & Tool Execution Graph',
      description:
        'Reconstruct chronological orchestrator-to-subagent chains, inspect exact tool arguments, and catch runaway retry cascades directly from OpenTelemetry GenAI spans.',
      targetTab: 'xray',
      ctaLabel: 'Explore Agent X-Ray →',
    },
    {
      num: '03',
      eyebrow: 'Network · Encrypted Egress',
      title: 'Encrypted Port-443 Shadow AI Detection',
      description:
        'Correlate VNet/VPC flow logs, DNS queries, and TLS SNI headers back to source compute workloads to uncover unmonitored external LLM API traffic even when tracing is disabled.',
      targetTab: 'topology',
      ctaLabel: 'View Topology Graph',
    },
  ]

  const currentBeat = beats[activeBeat] || beats[0]

  return (
    <>
      {/* Section 3: Asymmetric 2x2 + Full-Width SaaS Bento Grid */}
      <section
        id="capabilities"
        aria-labelledby="bento-heading"
        className="mx-auto w-full max-w-[1200px] px-5 py-16 sm:px-8 lg:py-20"
      >
        <div className="mb-8 flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
          <div className="max-w-2xl">
            <p className="font-sans text-xs font-medium tracking-[-0.01em] text-[#9B9A97]">
              Platform capabilities
            </p>
            <h2
              id="bento-heading"
              className="font-display mt-1.5 text-3xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-4xl"
            >
              Complete visibility across{' '}
              <span className="text-[#FFA344]">agents, models, and network flows</span>
            </h2>
          </div>
          <p className="max-w-sm text-sm leading-relaxed text-[#9B9A97]">
            Built for cloud security teams auditing autonomous AI agents and shadow model traffic
            without deploying sidecars.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Card 01: Autonomous Agent & Tool X-Ray */}
          <div className="studio-card flex flex-col justify-between rounded-2xl p-6">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  01 · Autonomous Agent &amp; Tool X-Ray
                </span>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-[10.5px] font-semibold ${activeArchetype.badgeClass}`}
                >
                  {activeArchetype.badge}
                </span>
              </div>

              <div
                role="tablist"
                aria-label="Workload archetypes"
                className="mt-4 grid grid-cols-3 gap-1.5 rounded-xl border border-white/[0.08] bg-[#161616] p-1"
              >
                {ARCHETYPES.map((arch) => {
                  const isActive = arch.id === activeArchetype.id
                  return (
                    <button
                      key={arch.id}
                      type="button"
                      role="tab"
                      aria-selected={isActive}
                      onClick={() => setArchetypeId(arch.id)}
                      className={`rounded-lg px-2 py-1.5 text-[11px] font-medium transition ${
                        isActive
                          ? 'bg-[#2F2F2F] text-[#F0F0EF]'
                          : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                      }`}
                    >
                      {arch.tab}
                    </button>
                  )
                })}
              </div>

              <div className="mt-4 rounded-xl border border-white/[0.08] bg-[#252524] p-4">
                <div className="flex items-center gap-3">
                  <ServiceTile id={activeArchetype.iconId} size={38} iconSize={20} />
                  <div className="min-w-0">
                    <div className="truncate text-sm font-semibold text-[#F0F0EF]">
                      {activeArchetype.title}
                    </div>
                    <div className="truncate text-xs text-[#9B9A97]">
                      {activeArchetype.subtitle}
                    </div>
                  </div>
                </div>

                {/* Mini causal flow preview */}
                <div className="mt-4 flex flex-wrap items-center gap-1.5">
                  {activeArchetype.flow.map((step, i) => (
                    <React.Fragment key={step}>
                      <span className="rounded-lg border border-white/[0.08] bg-[#191919] px-2.5 py-1 text-[11px] font-medium text-[#E6E6E5]">
                        {step}
                      </span>
                      {i < activeArchetype.flow.length - 1 && (
                        <ArrowRight className="h-3 w-3 shrink-0 text-[#6E6D6A]" />
                      )}
                    </React.Fragment>
                  ))}
                </div>

                <div className="mt-4 grid grid-cols-1 gap-2 border-t border-white/[0.07] pt-3 sm:grid-cols-2">
                  {activeArchetype.indicators.map((ind) => (
                    <div
                      key={ind.label}
                      className="rounded-lg border border-white/[0.06] bg-[#1C1C1B] px-3 py-2"
                    >
                      <div className="text-[10.5px] text-[#6E6D6A]">{ind.label}</div>
                      <div className={`mt-0.5 text-xs font-semibold ${ind.tone}`}>
                        {ind.value}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="mt-4 flex items-center justify-between gap-3">
              <span className="text-xs text-[#6E6D6A]">
                Span-level handoffs, tools, and RBAC context
              </span>
              <button
                type="button"
                onClick={() => onEnterStudio('xray')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-3 py-1.5 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39]"
              >
                <span>Explore Agent X-Ray →</span>
              </button>
            </div>
          </div>

          {/* Card 02: Runtime Spans + Port-443 TLS Correlation */}
          <div className="studio-card relative flex flex-col justify-between overflow-hidden rounded-2xl p-6">
            <img
              src="/media/bento-horizon-aura.jpg"
              alt=""
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 bottom-0 h-36 w-full object-cover opacity-35 mix-blend-lighten select-none"
            />
            <div className="relative z-10">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  02 · Runtime Spans + Port-443 TLS Correlation
                </span>

                <div
                  role="tablist"
                  aria-label="Telemetry correlation mode"
                  className="inline-flex rounded-lg border border-white/[0.08] bg-[#161616] p-0.5 text-xs"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={telemetryMode === 'vnet'}
                    onClick={() => setTelemetryMode('vnet')}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      telemetryMode === 'vnet'
                        ? 'bg-[#2F2F2F] text-[#F0F0EF]'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    VNet / VPC Port-443 Catch
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={telemetryMode === 'otel'}
                    onClick={() => setTelemetryMode('otel')}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      telemetryMode === 'otel'
                        ? 'bg-[#2F2F2F] text-[#F0F0EF]'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    OpenTelemetry GenAI Spans
                  </button>
                </div>
              </div>

              <h3 className="mt-3 text-base font-semibold text-[#F0F0EF]">
                {telemetryMode === 'vnet'
                  ? 'Encrypted outbound LLM traffic caught without APM'
                  : 'Semantic GenAI span capture across agent loops'}
              </h3>

              <div className="mt-3 space-y-2">
                {telemetryMode === 'vnet'
                  ? PORT_443_PROVIDERS.map((row) => (
                      <button
                        key={row.id}
                        type="button"
                        onClick={() => onEnterStudio('xray')}
                        className="flex w-full items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#252524]/90 px-3 py-2 text-left transition hover:border-white/[0.15]"
                      >
                        <div className="flex min-w-0 items-center gap-3">
                          <ServiceTile id={row.id} size={32} iconSize={17} />
                          <div className="min-w-0">
                            <div className="truncate font-mono text-xs font-semibold text-[#F0F0EF]">
                              {row.host}
                            </div>
                            <div className="truncate text-[11px] text-[#9B9A97]">
                              {row.detail}
                            </div>
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${row.statusClass}`}
                        >
                          {row.status}
                        </span>
                      </button>
                    ))
                  : OTEL_SPAN_TYPES.map((span) => (
                      <button
                        key={span.op}
                        type="button"
                        onClick={() => onEnterStudio('xray')}
                        className="flex w-full items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#252524]/90 px-3 py-2 text-left transition hover:border-white/[0.15]"
                      >
                        <div className="flex min-w-0 items-center gap-3">
                          <ServiceTile id={span.id} size={32} iconSize={17} />
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-[10.5px] font-semibold text-[#FFA344]">
                                {span.op}
                              </span>
                              <span className="truncate text-xs font-semibold text-[#F0F0EF]">
                                {span.label}
                              </span>
                            </div>
                            <div className="truncate text-[11px] text-[#9B9A97]">
                              {span.detail}
                            </div>
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${span.tagClass}`}
                        >
                          {span.tag}
                        </span>
                      </button>
                    ))}
              </div>
            </div>

            <div className="relative z-10 mt-4 flex flex-wrap items-center justify-between gap-2 text-xs text-[#9B9A97]">
              <span>Scores signal coverage (on, silent, off, unknown) per cloud</span>
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => onEnterStudio('observability')}
                  className="font-semibold text-[#529CCA] transition hover:text-[#7EC1E8]"
                >
                  Observability →
                </button>
                <button
                  type="button"
                  onClick={() => onEnterStudio('xray')}
                  className="font-semibold text-[#E6E6E5] transition hover:text-[#FFA344]"
                >
                  Inspect X-Ray →
                </button>
              </div>
            </div>
          </div>

          {/* Card 03: Agentless 60-Second Cloud Onboarding */}
          <div className="studio-card flex flex-col justify-between rounded-2xl p-6">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  03 · Agentless 60-Second Cloud Onboarding
                </span>
                <span className="rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2.5 py-0.5 font-mono text-[10.5px] font-medium text-[#4DAB9A]">
                  */read · 0 writes
                </span>
              </div>

              <h3 className="mt-3 text-base font-semibold text-[#F0F0EF]">
                Five read-only hops from Cloud IAM Reader to posture graph
              </h3>

              <div className="studio-well mt-4 rounded-xl p-4">
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                  {[
                    { id: 'entra-id', label: 'Cloud Reader', sub: 'Entra / IAM / SA' },
                    { id: 'container-apps', label: 'Asset Graph', sub: 'Az / AWS / GCP' },
                    { id: 'otel', label: 'OTel & Logs', sub: 'Agent Spans' },
                    { id: 'vnet-tls', label: 'VNet / VPC', sub: 'TLS SNI & DNS' },
                    { id: 'owasp-mitre', label: 'Posture & SLA', sub: 'Risk & Workflow' },
                  ].map((hop, idx) => (
                    <div
                      key={hop.id}
                      className="relative flex flex-col items-center rounded-xl border border-white/[0.08] bg-[#202020] p-3 text-center"
                    >
                      <ServiceTile id={hop.id} size={36} iconSize={19} />
                      <div className="mt-2 text-[11px] font-semibold text-[#F0F0EF]">
                        {hop.label}
                      </div>
                      <div className="text-[10px] text-[#9B9A97]">{hop.sub}</div>
                      {idx < 4 && (
                        <ArrowRight className="mt-1 hidden h-3 w-3 text-[#FFA344] sm:block" />
                      )}
                    </div>
                  ))}
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                {['Zero Sidecars', '0 Write Scopes', 'Read-Only API'].map((pill) => (
                  <span
                    key={pill}
                    className="inline-flex items-center gap-1.5 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-3 py-1 text-[11px] font-medium text-[#4DAB9A]"
                  >
                    <ShieldCheck className="h-3 w-3" />
                    {pill}
                  </span>
                ))}
              </div>
            </div>

            <div className="mt-4 flex items-center justify-between text-xs text-[#9B9A97]">
              <span>Connects via Azure Reader, AWS STS ReadOnly, or GCP Viewer</span>
              <button
                type="button"
                onClick={() => onEnterStudio('topology')}
                className="font-semibold text-[#E6E6E5] transition hover:text-[#FFA344]"
              >
                View Topology →
              </button>
            </div>
          </div>

          {/* Card 04: Continuous OWASP & MITRE ATLAS Governance */}
          <div className="studio-card flex flex-col justify-between rounded-2xl p-6">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  04 · Continuous OWASP &amp; MITRE ATLAS Governance
                </span>
                <span className="inline-flex items-center gap-1.5 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2.5 py-0.5 text-[10.5px] font-semibold text-[#4DAB9A]">
                  <Terminal className="h-3 w-3" />
                  Multi-Cloud CLI Fixes Ready
                </span>
              </div>

              <div className="mt-4 flex items-center gap-3">
                <ServiceTile id="owasp-mitre" size={40} iconSize={21} />
                <div>
                  <h3 className="text-base font-semibold text-[#F0F0EF]">
                    Live control evaluation across AI security benchmarks
                  </h3>
                  <p className="text-xs text-[#9B9A97]">
                    Maps every finding to concrete controls and copyable remediation commands
                  </p>
                </div>
              </div>

              <div className="mt-4 space-y-2.5">
                {[
                  {
                    framework: 'OWASP Agentic Top 10 (2026)',
                    focus: 'Goal Hijack & Tool Misuse',
                    accent: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
                    desc: 'Evaluates autonomous handoffs, unapproved mutating tools, and privileged identities.',
                  },
                  {
                    framework: 'OWASP LLM Top 10 (2026)',
                    focus: 'Prompt Injection & PII Leaks',
                    accent: 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]',
                    desc: 'Detects sensitive data in telemetry, static key auth, and unbounded consumption.',
                  },
                  {
                    framework: 'MITRE ATLAS',
                    focus: 'Adversarial Agents & Cost Loops',
                    accent: 'border-[#529CCA]/25 bg-[#1E3244] text-[#529CCA]',
                    desc: 'Traces shadow external inference APIs, credential exposure, and retry cascades.',
                  },
                ].map((item) => (
                  <div
                    key={item.framework}
                    className="rounded-xl border border-white/[0.08] bg-[#252524] p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[#F0F0EF]">
                        {item.framework}
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${item.accent}`}
                      >
                        {item.focus}
                      </span>
                    </div>
                    <p className="mt-1 text-[11.5px] text-[#9B9A97]">{item.desc}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 text-xs text-[#9B9A97]">
              <span>Cross-cloud matrix, ownership SLAs &amp; remediation workflow</span>
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => onEnterStudio('workflow')}
                  className="inline-flex items-center gap-1 font-semibold text-[#4DAB9A] transition hover:brightness-110"
                >
                  <span>Workflow</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onEnterStudio('benchmarks')}
                  className="inline-flex items-center gap-1 font-semibold text-[#E6E6E5] transition hover:text-[#FFA344]"
                >
                  <span>Open Matrix</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>

          {/* Card 05 (Full-Width): Ecosystem Coverage Matrix */}
          <div className="studio-card rounded-2xl p-6 lg:col-span-2">
            <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
              <div>
                <span className="font-sans text-xs font-medium text-[#9B9A97]">
                  05 · Ecosystem Coverage Matrix
                </span>
                <h3 className="mt-1 text-xl font-semibold tracking-[-0.02em] text-[#F0F0EF]">
                  Unified posture across cloud runtimes, agent frameworks, and model providers
                </h3>
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => onEnterStudio('overview')}
                  className="landing-cta-primary inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold"
                >
                  <span>Launch Live Posture Studio →</span>
                </button>
                <button
                  type="button"
                  onClick={() => onEnterStudio('observability')}
                  className="landing-cta-secondary inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold"
                >
                  <Activity className="h-3.5 w-3.5 text-[#4DAB9A]" />
                  <span>Observability</span>
                </button>
                <button
                  type="button"
                  onClick={() => onEnterStudio('workflow')}
                  className="landing-cta-secondary inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold"
                >
                  <ShieldCheck className="h-3.5 w-3.5 text-[#FFA344]" />
                  <span>Governance Workflow</span>
                </button>
                <button
                  type="button"
                  onClick={() => onEnterStudio('topology')}
                  className="landing-cta-secondary inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold"
                >
                  <GitBranch className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>Causal Graph</span>
                </button>
              </div>
            </div>

            <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {COVERAGE_COLUMNS.map((col) => (
                <div
                  key={col.title}
                  className="rounded-xl border border-white/[0.08] bg-[#191919] p-3.5"
                >
                  <div className="text-xs font-semibold text-[#E6E6E5]">{col.title}</div>
                  <div className="mt-3 space-y-2.5">
                    {col.items.map((item) => (
                      <div key={item.id} className="flex items-center gap-2.5">
                        <ServiceTile id={item.id} size={32} iconSize={17} />
                        <div className="min-w-0">
                          <div className="truncate text-xs font-semibold text-[#F0F0EF]">
                            {item.name}
                          </div>
                          <div className="truncate text-[10.5px] text-[#9B9A97]">
                            {item.role}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Section 4: Scroll-Pinned Sticky Split Showcase (NO overflow-hidden ancestor!) */}
      <section
        id="architecture"
        aria-labelledby="sticky-architecture-heading"
        className="mx-auto w-full max-w-[1200px] px-5 py-16 sm:px-8 lg:py-24"
      >
        <div className="mb-10 max-w-2xl">
          <p className="font-sans text-xs font-medium tracking-[-0.01em] text-[#9B9A97]">
            Architecture · Three-layer proof
          </p>
          <h2
            id="sticky-architecture-heading"
            className="font-display mt-1.5 text-3xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-4xl"
          >
            How TangySauce correlates{' '}
            <span className="text-[#4DAB9A]">control plane, runtime, and egress</span>
          </h2>
        </div>

        <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-start">
          {/* Left column: 3 generous scroll beats */}
          <div className="space-y-6 lg:col-span-5">
            {beats.map((beat, idx) => {
              const isActive = activeBeat === idx
              return (
                <div
                  key={beat.num}
                  ref={(el) => {
                    beatRefs.current[idx] = el
                  }}
                  data-beat-index={idx}
                  className="flex min-h-[38vh] flex-col justify-center"
                >
                  <button
                    type="button"
                    onClick={() => scrollToBeat(idx)}
                    className={`rounded-2xl border p-6 text-left transition ${
                      isActive
                        ? 'border-white/[0.16] bg-[#252525]'
                        : 'border-white/[0.07] bg-[#202020]/70 opacity-75 hover:opacity-100'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-medium text-[#FFA344]">
                        {beat.num} · {beat.eyebrow}
                      </span>
                      <span
                        className={`h-2 w-2 rounded-full ${
                          isActive ? 'bg-[#4DAB9A]' : 'bg-[#3A3A39]'
                        }`}
                      />
                    </div>
                    <h3 className="mt-2.5 text-xl font-semibold tracking-[-0.02em] text-[#F0F0EF]">
                      {beat.title}
                    </h3>
                    <p className="mt-2 text-sm leading-relaxed text-[#9B9A97]">
                      {beat.description}
                    </p>
                  </button>
                </div>
              )
            })}
          </div>

          {/* Right column: sticky visual architecture preview */}
          <div className="lg:sticky lg:top-24 lg:col-span-7">
            <div className="relative overflow-hidden rounded-3xl border border-white/[0.09] bg-[#202020] p-6 sm:p-8">
              <img
                src="/media/sticky-caustic-wave.jpg"
                alt=""
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 h-full w-full object-cover opacity-45 mix-blend-lighten select-none"
              />
              <div className="relative z-10">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] pb-4">
                  <div>
                    <span className="font-mono text-[11px] text-[#9B9A97]">
                      Beat {currentBeat.num} · Architecture Blueprint
                    </span>
                    <h3 className="mt-1 text-lg font-semibold text-[#F0F0EF]">
                      {currentBeat.title}
                    </h3>
                  </div>

                  <div className="flex items-center gap-1.5">
                    {beats.map((b, idx) => (
                      <button
                        key={b.num}
                        type="button"
                        onClick={() => scrollToBeat(idx)}
                        className={`rounded-full px-2.5 py-1 font-mono text-[11px] font-medium transition ${
                          activeBeat === idx
                            ? 'bg-[#E6E6E5] text-[#191919]'
                            : 'border border-white/[0.08] bg-[#252525] text-[#9B9A97] hover:text-[#E6E6E5]'
                        }`}
                      >
                        {b.num}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="mt-5 min-h-[260px]">
                  {activeBeat === 0 && (
                    <div className="space-y-3">
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div className="rounded-xl border border-white/[0.09] bg-[#191919]/85 p-4">
                          <div className="flex items-center gap-2.5">
                            <ServiceTile id="container-apps" size={34} iconSize={18} />
                            <div>
                              <div className="text-xs font-semibold text-[#F0F0EF]">
                                Cross-Cloud Asset Inventory
                              </div>
                              <div className="text-[11px] text-[#4DAB9A]">
                                Azure ARM · AWS API · GCP CAI
                              </div>
                            </div>
                          </div>
                          <p className="mt-2.5 text-xs text-[#9B9A97]">
                            Discovers Container Apps, Bedrock, SageMaker, Lambda, Vertex AI, and
                            Cloud Run into one normalized model.
                          </p>
                        </div>

                        <div className="rounded-xl border border-white/[0.09] bg-[#191919]/85 p-4">
                          <div className="flex items-center gap-2.5">
                            <ServiceTile id="entra-id" size={34} iconSize={18} />
                            <div>
                              <div className="text-xs font-semibold text-[#F0F0EF]">
                                Cloud Identity Boundaries
                              </div>
                              <div className="text-[11px] text-[#FFA344]">
                                Entra RBAC · AWS IAM · GCP SA
                              </div>
                            </div>
                          </div>
                          <p className="mt-2.5 text-xs text-[#9B9A97]">
                            Flags over-privileged execution roles, Contributor bindings, and static
                            subscription or API keys.
                          </p>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#191919]/85 p-4">
                        <div className="flex items-center gap-3">
                          <ServiceTile id="azure-openai" size={32} iconSize={17} />
                          <div>
                            <div className="text-xs font-semibold text-[#F0F0EF]">
                              Managed AI Endpoint Baseline
                            </div>
                            <div className="text-[11px] text-[#9B9A97]">
                              Verifies Entra, AWS IAM &amp; Vertex auth plus guardrail bindings
                            </div>
                          </div>
                        </div>
                        <span className="inline-flex items-center gap-1 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2.5 py-0.5 text-[10.5px] font-semibold text-[#4DAB9A]">
                          <Radar className="h-3 w-3" />
                          Zero writes
                        </span>
                      </div>
                    </div>
                  )}

                  {activeBeat === 1 && (
                    <div className="space-y-3">
                      <div className="rounded-xl border border-white/[0.09] bg-[#191919]/85 p-4">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2.5">
                            <ServiceTile id="langgraph" size={34} iconSize={18} />
                            <div>
                              <div className="text-xs font-semibold text-[#F0F0EF]">
                                Chronological Agent Handoff Chain
                              </div>
                              <div className="text-[11px] text-[#9A6DD7]">
                                Orchestrator → Planner → Tool Executors
                              </div>
                            </div>
                          </div>
                          <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2.5 py-0.5 text-[10.5px] font-semibold text-[#FF7369]">
                            Loop Guard
                          </span>
                        </div>

                        <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-3">
                          {[
                            { op: 'invoke_agent', label: 'Planner Routing', icon: 'autogen' },
                            { op: 'execute_tool', label: 'SQL & Shell Args', icon: 'otel' },
                            { op: 'chat', label: 'Model & Token Cost', icon: 'azure-openai' },
                          ].map((step) => (
                            <div
                              key={step.op}
                              className="flex items-center gap-2 rounded-lg border border-white/[0.07] bg-[#252524] p-2.5"
                            >
                              <ServiceTile id={step.icon} size={28} iconSize={15} />
                              <div className="min-w-0">
                                <div className="font-mono text-[10px] text-[#FFA344]">
                                  {step.op}
                                </div>
                                <div className="truncate text-[11px] font-semibold text-[#F0F0EF]">
                                  {step.label}
                                </div>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#161616]/90 px-4 py-3 text-xs">
                        <span className="inline-flex items-center gap-2 text-[#9B9A97]">
                          <Activity className="h-4 w-4 text-[#9A6DD7]" />
                          Click any sub-agent in X-Ray to filter its span timeline
                        </span>
                        <span className="font-mono text-[11px] text-[#4DAB9A]">OTel GenAI</span>
                      </div>
                    </div>
                  )}

                  {activeBeat === 2 && (
                    <div className="space-y-3">
                      <div className="rounded-xl border border-[#FF7369]/25 bg-[#191919]/85 p-4">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2.5">
                            <ServiceTile id="vnet-tls" size={34} iconSize={18} />
                            <div>
                              <div className="text-xs font-semibold text-[#F0F0EF]">
                                Unmonitored Port-443 TLS SNI Correlation
                              </div>
                              <div className="text-[11px] text-[#FF7369]">
                                Catches external LLM APIs when App Insights, CloudWatch, or Cloud Trace is off
                              </div>
                            </div>
                          </div>
                          <span className="inline-flex items-center gap-1 rounded-full border border-[#F2C94C]/25 bg-[#3B2E1D] px-2.5 py-0.5 text-[10.5px] font-semibold text-[#F2C94C]">
                            <EyeOff className="h-3 w-3" />
                            APM Off
                          </span>
                        </div>

                        <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-3">
                          {[
                            { id: 'groq', host: 'api.groq.com:443', tag: 'Fast Inference' },
                            { id: 'openai', host: 'api.openai.com:443', tag: 'External LLM' },
                            { id: 'anthropic', host: 'api.anthropic.com:443', tag: 'External LLM' },
                          ].map((target) => (
                            <div
                              key={target.id}
                              className="flex items-center gap-2.5 rounded-lg border border-white/[0.07] bg-[#252524] p-2.5"
                            >
                              <ServiceTile id={target.id} size={28} iconSize={15} />
                              <div className="min-w-0">
                                <div className="truncate font-mono text-[10.5px] font-semibold text-[#FF7369]">
                                  {target.host}
                                </div>
                                <div className="truncate text-[10.5px] text-[#9B9A97]">
                                  {target.tag}
                                </div>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#161616]/90 px-4 py-3 text-xs">
                        <span className="inline-flex items-center gap-2 text-[#9B9A97]">
                          <Network className="h-4 w-4 text-[#FF7369]" />
                          Correlates VNet / VPC flow bytes, DNS &amp; SNI hosts to source workloads
                        </span>
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#4DAB9A]">
                          <Lock className="h-3 w-3" />
                          No proxy
                        </span>
                      </div>
                    </div>
                  )}
                </div>

                <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] pt-4">
                  <span className="inline-flex items-center gap-1.5 text-xs text-[#9B9A97]">
                    <ShieldAlert className="h-3.5 w-3.5 text-[#FFA344]" />
                    <span>Zero agents or inline proxies deployed</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => onEnterStudio(currentBeat.targetTab)}
                    className="landing-cta-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold"
                  >
                    <span>{currentBeat.ctaLabel}</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  )
}
