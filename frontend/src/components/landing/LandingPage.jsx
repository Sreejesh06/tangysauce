import React from 'react'
import {
  ArrowRight,
  CheckCircle2,
  GitBranch,
  Lock,
  Network,
  Radar,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react'
import { KineticText, MagneticButton } from '../../motion/MotionProvider'
import { LottieSignal, TangyBrandMark } from '../shared/CardArtworks'
import { describeWorkloadPlainly, formatKindLabel } from '../../data/fallbackPosture'
import SelfPlayingStage from './SelfPlayingStage'
import BentoCapabilities from './BentoCapabilities'

export default function LandingPage({ posture, onEnterStudio, onTriggerScan, scanning }) {
  const totalWorkloads = posture?.total_workloads ?? 6
  const shadowCount = posture?.shadow_count ?? 3
  const agentCount = posture?.agent_count ?? 2
  const dataActions = posture?.identity?.data_actions ?? []
  const dataActionsLabel = `DataActions: [${dataActions.join(', ')}]`
  const clientId = posture?.identity?.client_id ?? 'a1b2c3d4-0000-4000-8000-000000000003'
  const resourceGroup = posture?.resource_group ?? 'rg-aispm-demo'
  const location = posture?.location ?? 'uaenorth'
  const controlNote =
    posture?.identity?.control_vs_data_plane_note ??
    'Verified: Reader role grants control-plane */read (ARM, Resource Graph, and Log Analytics query/read) with DataActions=[] — zero write or storage-blob access.'

  const featuredWorkloads = (posture?.workloads ?? []).slice(0, 3)

  return (
    <div className="relative z-10 min-h-screen overflow-x-clip bg-transparent text-[#1A1816]">
      {/* Frosted sticky navbar */}
      <header className="sticky top-0 z-50 border-b border-[#E7E0D6]/80 bg-[#FAF8F5]/82 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1200px] items-center justify-between gap-3 px-4 py-3 sm:px-8">
          <a
            href="#top"
            className="inline-flex shrink-0 items-center gap-2.5 text-[#1A1816] focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#C85A2D]"
          >
            <TangyBrandMark size={30} />
            <span className="text-base font-semibold tracking-tight">TangySauce</span>
          </a>

          <nav
            aria-label="Landing page sections"
            className="hidden items-center gap-6 text-sm font-medium text-[#57524C] md:flex"
          >
            <a href="#how-discovery-works" className="transition hover:text-[#1A1816]">
              How discovery works
            </a>
            <a href="#interactive-stage" className="transition hover:text-[#1A1816]">
              Interactive stage
            </a>
            <a href="#capabilities" className="transition hover:text-[#1A1816]">
              Capabilities
            </a>
            <a href="#read-only-proof" className="transition hover:text-[#1A1816]">
              Read-only proof
            </a>
          </nav>

          <div className="flex shrink-0 items-center gap-2">
            <MagneticButton
              as="button"
              type="button"
              onClick={() => onEnterStudio('overview')}
              cursorLabel="Open studio"
              data-cursor-tone="apricot"
              className="inline-flex items-center gap-1.5 rounded-full bg-[#1A1816] px-4 py-2 text-xs font-semibold text-[#FAF8F5] shadow-xs transition hover:bg-[#332F2B] sm:px-5 sm:text-sm"
            >
              <span>Open live studio →</span>
            </MagneticButton>
          </div>
        </div>
      </header>

      <main id="top">
        {/* Hero section */}
        <section className="mx-auto max-w-[1200px] px-5 pt-14 pb-12 sm:px-8 sm:pt-20 sm:pb-16">
          <div className="max-w-4xl">
            <div className="inline-flex flex-wrap items-center gap-2 rounded-full border border-[#DCE8E0] bg-white/85 px-3.5 py-1.5 text-xs font-medium text-[#1E6B52] shadow-xs backdrop-blur-xs">
              <LottieSignal src="/lottie/radar-pulse.json" size={20} loop />
              <span>Azure Reader credential · Zero write permissions</span>
              <span className="hidden font-mono text-[11px] text-[#57524C] sm:inline">
                · {resourceGroup} ({location})
              </span>
            </div>

            <KineticText
              as="h1"
              text="See every AI agent and"
              accentText="shadow model in Azure."
              className="mt-6 text-4xl font-semibold leading-[1.08] tracking-tight text-[#1A1816] sm:text-6xl lg:text-[64px]"
            />

            <p className="mt-6 max-w-2xl text-base leading-relaxed text-[#57524C] sm:text-lg">
              TangySauce connects to your subscription with a single{' '}
              <code className="rounded bg-[#F1ECE4] px-1.5 py-0.5 font-mono text-[0.9em] text-[#1A1816]">
                Reader
              </code>{' '}
              credential, correlating ARM Resource Graph inventory, OpenTelemetry GenAI spans, and
              VNet port-443 flow logs in one workspace.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-3">
              <MagneticButton
                as="button"
                type="button"
                onClick={() => onEnterStudio('overview')}
                cursorLabel="Enter studio"
                data-cursor-tone="apricot"
                className="inline-flex items-center gap-2 rounded-full bg-[#1A1816] px-6 py-3 text-sm font-semibold text-[#FAF8F5] shadow-[0_10px_24px_-10px_rgba(26,24,22,0.45)] transition hover:bg-[#322E2A]"
              >
                <span>Open live studio</span>
                <ArrowRight className="h-4 w-4" />
              </MagneticButton>

              <button
                type="button"
                onClick={() => onEnterStudio('topology')}
                data-cursor-label="Try topology"
                data-cursor-tone="lavender"
                className="inline-flex items-center gap-2 rounded-full border border-[#DFD7CA] bg-white/90 px-5 py-3 text-sm font-semibold text-[#1A1816] shadow-xs transition hover:border-[#CBBFAD] hover:bg-white"
              >
                <GitBranch className="h-4 w-4 text-[#7C5CBF]" />
                <span>Try draggable topology</span>
              </button>

              {onTriggerScan && (
                <button
                  type="button"
                  onClick={onTriggerScan}
                  disabled={scanning}
                  className="inline-flex items-center gap-1.5 rounded-full px-4 py-3 text-xs font-medium text-[#57524C] transition hover:bg-[#EFEAE2] hover:text-[#1A1816] disabled:opacity-60"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
                  <span>{scanning ? 'Crawling Azure…' : 'Refresh live scan'}</span>
                </button>
              )}
            </div>
          </div>

          {/* Live tabular-nums metric strip */}
          <div className="mt-12 grid grid-cols-2 gap-3 lg:grid-cols-4">
            <div className="wash-apricot rounded-2xl border border-[#EAE0D3] p-4 sm:p-5">
              <div className="font-mono text-[11px] font-medium text-[#736D66]">
                Total AI workloads
              </div>
              <div className="mt-2 text-3xl font-semibold tracking-tight text-[#1A1816] tabular-nums">
                {totalWorkloads}
              </div>
              <div className="mt-1 text-xs text-[#57524C]">
                Discovered in {resourceGroup}
              </div>
            </div>

            <div className="wash-rose rounded-2xl border border-[#ECD8DC] p-4 sm:p-5">
              <div className="font-mono text-[11px] font-medium text-[#736D66]">
                Shadow AI caught
              </div>
              <div className="mt-2 text-3xl font-semibold tracking-tight text-[#1A1816] tabular-nums">
                {shadowCount}
              </div>
              <div className="mt-1 text-xs text-[#57524C]">
                External egress or unlogged containers
              </div>
            </div>

            <div className="wash-lavender rounded-2xl border border-[#E3DCF0] p-4 sm:p-5">
              <div className="font-mono text-[11px] font-medium text-[#736D66]">
                Autonomous agents
              </div>
              <div className="mt-2 text-3xl font-semibold tracking-tight text-[#1A1816] tabular-nums">
                {agentCount}
              </div>
              <div className="mt-1 text-xs text-[#57524C]">
                Tool-calling & multi-agent crews
              </div>
            </div>

            <div className="wash-mint rounded-2xl border border-[#D4E6DC] p-4 sm:p-5">
              <div className="font-mono text-[11px] font-medium text-[#736D66]">
                Credential scope
              </div>
              <div className="mt-2 font-mono text-xl font-semibold tracking-tight text-[#1E6B52] tabular-nums sm:text-2xl">
                {dataActionsLabel}
              </div>
              <div className="mt-1 text-xs text-[#57524C]">
                Control-plane read only · 0 writes
              </div>
            </div>
          </div>
        </section>

        {/* How discovery works */}
        <section
          id="how-discovery-works"
          aria-labelledby="discovery-heading"
          className="mx-auto max-w-[1200px] px-5 py-16 sm:px-8 lg:py-20"
        >
          <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
            <div className="max-w-2xl">
              <p className="font-mono text-xs tracking-wide text-[#736D66]">
                How discovery works · Three telemetry signals
              </p>
              <h2
                id="discovery-heading"
                className="mt-2 text-3xl font-semibold tracking-tight text-[#1A1816] sm:text-4xl"
              >
                Three read-only signals,{' '}
                <span className="font-editorial italic font-normal text-[#C85A2D]">
                  one causal picture
                </span>
              </h2>
            </div>
            <p className="max-w-md text-sm leading-relaxed text-[#57524C]">
              Teams disable Application Insights or route requests to external inference APIs.
              Correlating three Azure signals closes the blind spots without deploying agents or
              proxies.
            </p>
          </div>

          <div className="mt-8 grid grid-cols-1 gap-4 md:grid-cols-3">
            <div className="rounded-3xl border border-[#E6DFD4] bg-white p-6 shadow-xs">
              <div className="inline-flex h-10 w-10 items-center justify-center rounded-2xl bg-[#FDF0E9] text-[#C85A2D]">
                <Radar className="h-5 w-5" />
              </div>
              <div className="mt-4 font-mono text-[11px] text-[#736D66]">01 · Control plane</div>
              <h3 className="mt-1 text-lg font-semibold text-[#1A1816]">
                ARM Resource Graph & RBAC
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-[#57524C]">
                Queries Azure Resource Graph for Container Apps, App Services, and Cognitive
                Services, then maps Managed Identity permissions such as Storage Blob Data
                Contributor.
              </p>
            </div>

            <div className="rounded-3xl border border-[#E6DFD4] bg-white p-6 shadow-xs">
              <div className="inline-flex h-10 w-10 items-center justify-center rounded-2xl bg-[#F3EFFB] text-[#7C5CBF]">
                <GitBranch className="h-5 w-5" />
              </div>
              <div className="mt-4 font-mono text-[11px] text-[#736D66]">
                02 · Runtime telemetry
              </div>
              <h3 className="mt-1 text-lg font-semibold text-[#1A1816]">
                OpenTelemetry GenAI spans
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-[#57524C]">
                Reads Log Analytics{' '}
                <code className="font-mono text-xs">AppDependencies</code> traces to rebuild
                agent handoffs, tool arguments, token counts, and runaway retry cascades.
              </p>
            </div>

            <div className="rounded-3xl border border-[#E6DFD4] bg-white p-6 shadow-xs">
              <div className="inline-flex h-10 w-10 items-center justify-center rounded-2xl bg-[#FBECEF] text-[#B33F4F]">
                <Network className="h-5 w-5" />
              </div>
              <div className="mt-4 font-mono text-[11px] text-[#736D66]">03 · Network egress</div>
              <h3 className="mt-1 text-lg font-semibold text-[#1A1816]">
                VNet port-443 & TLS SNI
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-[#57524C]">
                Matches outbound TCP port 443 flows and TLS SNI hosts like{' '}
                <code className="font-mono text-xs">api.groq.com</code> back to source container
                IPs even when APM logging is turned off.
              </p>
            </div>
          </div>

          {featuredWorkloads.length > 0 && (
            <div className="mt-6 grid grid-cols-1 gap-3 md:grid-cols-3">
              {featuredWorkloads.map((w) => {
                const summary = describeWorkloadPlainly(w)
                return (
                  <button
                    key={w.id}
                    type="button"
                    onClick={() => onEnterStudio('xray', w.id)}
                    data-cursor-label="Inspect X-Ray"
                    data-cursor-tone={summary?.surfaceTone || 'apricot'}
                    className="group flex flex-col justify-between rounded-2xl border border-[#E6DFD4] bg-[#FFFDFB] p-4 text-left transition hover:border-[#CFC4B4] hover:bg-white"
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-[#1A1816]">
                          {w.name}
                        </span>
                        <span className="rounded-full bg-[#F4EFE8] px-2 py-0.5 font-mono text-[10.5px] font-medium text-[#57524C] tabular-nums">
                          {w.risk_level} · {w.risk_score}
                        </span>
                      </div>
                      <div className="mt-1 text-xs font-medium text-[#736D66]">
                        {formatKindLabel(w)}
                      </div>
                      <p className="mt-2 text-xs leading-relaxed text-[#57524C]">
                        {summary?.headline}
                      </p>
                    </div>
                    <div className="mt-3 inline-flex items-center gap-1 text-xs font-semibold text-[#C85A2D] group-hover:underline">
                      <span>Open behavior X-Ray</span>
                      <ArrowRight className="h-3 w-3" />
                    </div>
                  </button>
                )
              })}
            </div>
          )}
        </section>

        {/* Choreographed self-playing stage */}
        <SelfPlayingStage posture={posture} onEnterStudio={onEnterStudio} />

        {/* 6 pastel bento capabilities */}
        <BentoCapabilities posture={posture} onEnterStudio={onEnterStudio} />

        {/* Least-Privilege Architecture Band */}
        <section
          id="read-only-proof"
          aria-labelledby="proof-heading"
          className="mx-auto max-w-[1200px] px-5 py-16 sm:px-8 lg:py-20"
        >
          <div className="rounded-3xl border border-[#D8E5DD] bg-[#F5FAF7] p-6 sm:p-10">
            <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-center">
              <div className="lg:col-span-6">
                <div className="inline-flex items-center gap-2 rounded-full border border-[#C3DDD0] bg-white px-3 py-1 text-xs font-medium text-[#1E6B52]">
                  <LottieSignal src="/lottie/shield-verified.json" size={18} loop={false} />
                  <span>Least-privilege architecture</span>
                </div>

                <h2
                  id="proof-heading"
                  className="mt-4 text-3xl font-semibold tracking-tight text-[#1A1816] sm:text-4xl"
                >
                  Verified{' '}
                  <span className="font-editorial italic font-normal text-[#1E6B52]">
                    read-only access
                  </span>{' '}
                  by Azure RBAC
                </h2>

                <p className="mt-3 text-sm leading-relaxed text-[#44504A] sm:text-base">
                  {controlNote}
                </p>

                <div className="mt-5 rounded-2xl border border-[#D4E4DA] bg-white/90 p-4 font-mono text-xs text-[#2D3833]">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#EDF3EF] pb-2">
                    <span className="text-[#637069]">Service principal client_id</span>
                    <span className="font-semibold text-[#1A1816] break-all">{clientId}</span>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[#637069]">Assigned role</span>
                    <span className="rounded-full bg-[#EAF6F0] px-2.5 py-0.5 font-semibold text-[#1E6B52]">
                      Reader · Actions: [&quot;*/read&quot;]
                    </span>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:col-span-6">
                <div className="rounded-2xl border border-[#CFE4D8] bg-white p-5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-[#1E6B52]">
                    <ShieldCheck className="h-4 w-4" />
                    <span>Control plane */read</span>
                  </div>
                  <ul className="mt-3 space-y-2.5 text-xs leading-relaxed text-[#44504A]">
                    <li className="flex items-start gap-2">
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#2E8B6E]" />
                      <span>ARM Resource Graph queries for AI & compute inventory</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#2E8B6E]" />
                      <span>Managed Identity RBAC role assignment inspection</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#2E8B6E]" />
                      <span>Log Analytics KQL reads for GenAI spans & flow logs</span>
                    </li>
                  </ul>
                </div>

                <div className="rounded-2xl border border-[#E7DCE0] bg-white p-5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-[#9B2F25]">
                    <Lock className="h-4 w-4" />
                    <span>DataActions: []</span>
                  </div>
                  <ul className="mt-3 space-y-2.5 text-xs leading-relaxed text-[#57524C]">
                    <li className="flex items-start gap-2">
                      <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#B33F4F]" />
                      <span>Zero access to Storage Blobs, Key Vault secrets, or SQL rows</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#B33F4F]" />
                      <span>Zero write, delete, or role-assignment mutation permissions</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#B33F4F]" />
                      <span>No inline network proxy or sidecar injection required</span>
                    </li>
                  </ul>
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Clean SaaS footer */}
      <footer className="border-t border-[#E6DFD4] bg-[#F5F2EC]">
        <div className="mx-auto flex max-w-[1200px] flex-col gap-6 px-5 py-10 sm:px-8 md:flex-row md:items-center md:justify-between">
          <div>
            <div className="inline-flex items-center gap-2.5">
              <TangyBrandMark size={26} />
              <span className="text-sm font-semibold text-[#1A1816]">TangySauce</span>
            </div>
            <p className="mt-1.5 text-xs text-[#6B645C]">
              Read-only Azure AI & autonomous agent posture studio.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs font-medium text-[#57524C]">
            <button
              type="button"
              onClick={() => onEnterStudio('overview')}
              className="transition hover:text-[#1A1816]"
            >
              Triage overview
            </button>
            <button
              type="button"
              onClick={() => onEnterStudio('topology')}
              className="transition hover:text-[#1A1816]"
            >
              Interactive topology
            </button>
            <button
              type="button"
              onClick={() => onEnterStudio('xray')}
              className="transition hover:text-[#1A1816]"
            >
              Behavior X-Ray
            </button>
            <button
              type="button"
              onClick={() => onEnterStudio('remediation')}
              className="transition hover:text-[#1A1816]"
            >
              Remediation board
            </button>
          </div>
        </div>
      </footer>
    </div>
  )
}
