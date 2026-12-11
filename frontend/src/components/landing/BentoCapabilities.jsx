import React from 'react'
import { ArrowUpRight } from 'lucide-react'
import { BentoCardArtwork } from '../shared/CardArtworks'

export default function BentoCapabilities({ posture, onEnterStudio }) {
  const totalWorkloads = posture?.total_workloads ?? 6
  const shadowCount = posture?.shadow_count ?? 3
  const agentCount = posture?.agent_count ?? 2
  const matrixCount = posture?.framework_matrix?.length ?? 16

  const cards = [
    {
      num: '01',
      title: 'Triage overview & posture score',
      description:
        'Rank native Azure OpenAI deployments and shadow AI containers by blast radius, active tools, and external egress.',
      metric: `${totalWorkloads} live workloads`,
      washClass: 'wash-apricot',
      artwork: 'panes',
      spanClass: 'md:col-span-7',
      targetTab: 'overview',
      workloadId: null,
      tone: 'apricot',
    },
    {
      num: '02',
      title: 'Interactive blast-radius topology',
      description:
        'Drag nodes across Azure scope, compute, autonomous agents, and RBAC roles to trace upstream and downstream exposure.',
      metric: '4-column causal graph',
      washClass: 'wash-lavender',
      artwork: 'orb-flow',
      spanClass: 'md:col-span-5',
      targetTab: 'topology',
      workloadId: null,
      tone: 'lavender',
    },
    {
      num: '03',
      title: 'Multi-agent span X-Ray',
      description:
        'Inspect OpenTelemetry GenAI spans across orchestrators, sub-agents, SQL queries, shell tools, and retry loops.',
      metric: `${agentCount} agentic systems`,
      washClass: 'wash-sky',
      artwork: 'agent-chain',
      spanClass: 'md:col-span-4',
      targetTab: 'xray',
      workloadId: 'ca-ops-triage-crew',
      tone: 'sky',
    },
    {
      num: '04',
      title: 'Port-443 shadow egress catch',
      description:
        'Correlate VNet flow logs and TLS SNI headers to catch containers calling api.groq.com even when Application Insights is off.',
      metric: `${shadowCount} shadow catches`,
      washClass: 'wash-rose',
      artwork: 'port-radar',
      spanClass: 'md:col-span-4',
      targetTab: 'xray',
      workloadId: 'ca-stealth-shadow-bot',
      tone: 'rose',
    },
    {
      num: '05',
      title: 'OWASP & MITRE ATLAS matrix',
      description:
        'Evaluate every workload against OWASP Agentic 2026, OWASP LLM 2025, and MITRE ATLAS controls with direct evidence links.',
      metric: `${matrixCount} mapped controls`,
      washClass: 'wash-mint',
      artwork: 'shield-mesh',
      spanClass: 'md:col-span-4',
      targetTab: 'remediation',
      workloadId: null,
      tone: 'mint',
    },
    {
      num: '06',
      title: 'Kanban & Azure CLI playbooks',
      description:
        'Move findings from triage to verified resolution with ready-to-run az role, containerapp, and NSG commands.',
      metric: 'Copyable CLI fixes',
      washClass: 'wash-apricot',
      artwork: 'cli-playbook',
      spanClass: 'md:col-span-12',
      targetTab: 'remediation',
      workloadId: null,
      tone: 'apricot',
    },
  ]

  return (
    <section
      id="capabilities"
      aria-labelledby="capabilities-heading"
      className="mx-auto w-full max-w-[1200px] px-5 py-16 sm:px-8 lg:py-20"
    >
      <div className="mb-10 flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div className="max-w-2xl">
          <p className="font-mono text-xs tracking-wide text-[#736D66]">
            Capabilities · Six studio surfaces
          </p>
          <h2
            id="capabilities-heading"
            className="mt-2 text-3xl font-semibold tracking-tight text-[#1A1816] sm:text-4xl"
          >
            Every surface linked to{' '}
            <span className="font-editorial italic font-normal text-[#C85A2D]">
              live Azure proof
            </span>
          </h2>
        </div>
        <p className="max-w-sm text-sm leading-relaxed text-[#57524C]">
          Select any card to jump directly into that view inside the governance studio.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
        {cards.map((card) => (
          <button
            key={card.num}
            type="button"
            onClick={() => onEnterStudio(card.targetTab, card.workloadId)}
            data-cursor-label="Open in studio"
            data-cursor-tone={card.tone}
            className={`group relative flex min-h-[236px] flex-col justify-between overflow-hidden rounded-3xl border border-[#E5DDD1] p-6 text-left shadow-[0_1px_2px_oklch(0.25_0.02_260/0.04),0_12px_28px_-12px_oklch(0.25_0.03_260/0.07)] transition-transform duration-300 hover:-translate-y-0.5 hover:border-[#D3C8B8] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#C85A2D] ${card.washClass} ${card.spanClass}`}
          >
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 opacity-75 transition-opacity duration-300 group-hover:opacity-95"
            >
              <BentoCardArtwork
                variant={card.artwork}
                className="h-full w-full object-cover"
              />
            </div>

            <div className="relative z-10 flex items-center justify-between gap-3">
              <span className="inline-flex items-center gap-2 rounded-full border border-[#1A1816]/10 bg-white/80 px-2.5 py-1 font-mono text-[11px] font-semibold text-[#3A3631] backdrop-blur-xs tabular-nums">
                {card.num}
              </span>
              <span className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-[#1A1816]/10 bg-white/85 text-[#1A1816] transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5">
                <ArrowUpRight className="h-4 w-4" />
              </span>
            </div>

            <div className="relative z-10 mt-10 max-w-xl">
              <div className="font-mono text-[11px] font-medium text-[#57524C] tabular-nums">
                {card.metric}
              </div>
              <h3 className="mt-1.5 text-xl font-semibold tracking-tight text-[#1A1816]">
                {card.title}
              </h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#46413B]">
                {card.description}
              </p>
            </div>
          </button>
        ))}
      </div>
    </section>
  )
}
