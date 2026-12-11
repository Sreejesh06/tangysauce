import React, { useEffect, useRef, useState } from 'react'
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  Compass,
  GitBranch,
  Lock,
  Menu,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Star,
  Table2,
  X,
  XCircle,
} from 'lucide-react'
import { KineticText } from '../../motion/MotionProvider'
import { LottieSignal, TangyBrandMark } from '../shared/CardArtworks'
import { MONITORED_SERVICES, ServiceTile } from './ServiceBrandIcons'
import LandingBentoAndSticky from './LandingBentoAndSticky'
import SelfPlayingStage from './SelfPlayingStage'

const GITHUB_REPO_URL = 'https://github.com/Sreejesh06/tangysauce'

function GitHubMark({ className = 'h-3.5 w-3.5' }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      className={className}
      aria-hidden="true"
    >
      <path d="M12 1.5C6.2 1.5 1.5 6.2 1.5 12c0 4.64 3.01 8.57 7.18 9.96.52.1.72-.23.72-.5 0-.25-.01-1.08-.01-1.96-2.92.63-3.54-1.24-3.54-1.24-.48-1.21-1.17-1.53-1.17-1.53-.95-.65.07-.64.07-.64 1.06.07 1.61 1.08 1.61 1.08.94 1.6 2.46 1.14 3.06.87.09-.68.37-1.14.67-1.4-2.33-.26-4.78-1.16-4.78-5.18 0-1.14.41-2.08 1.08-2.81-.11-.27-.47-1.33.1-2.78 0 0 .88-.28 2.89 1.07a10.02 10.02 0 0 1 5.26 0c2.01-1.35 2.89-1.07 2.89-1.07.57 1.45.21 2.51.1 2.78.67.73 1.08 1.67 1.08 2.81 0 4.03-2.45 4.92-4.79 5.18.38.33.71.97.71 1.96 0 1.42-.01 2.56-.01 2.91 0 .28.19.61.73.5A10.51 10.51 0 0 0 22.5 12c0-5.8-4.7-10.5-10.5-10.5Z" />
    </svg>
  )
}

const WORKLOAD_ARCHETYPES = [
  {
    id: 'multi-agent',
    name: 'Multi-Agent Triage Orchestrator',
    detail: 'Container Apps · 4 cooperating agents · 2 tools',
    iconId: 'langgraph',
    status: 'CRITICAL · Privileged RBAC & External Egress',
    statusClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
    controlTag: 'OWASP ASI02',
    controlClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
    targetTab: 'xray',
  },
  {
    id: 'shadow-inference',
    name: 'Unmonitored Shadow Inference Service',
    detail: 'Container Apps · App Logging Disabled',
    iconId: 'groq',
    status: 'CRITICAL · Caught via VNet Port-443 SNI',
    statusClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
    controlTag: 'OWASP ASI10',
    controlClass: 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]',
    targetTab: 'xray',
  },
  {
    id: 'ops-copilot',
    name: 'Autonomous Customer Operations Copilot',
    detail: 'Container Apps · 3 unapproved PII & refund tools',
    iconId: 'azure-openai',
    status: 'HIGH · Missing Human-in-the-Loop Gate',
    statusClass: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
    controlTag: 'OWASP ASI01',
    controlClass: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
    targetTab: 'benchmarks',
  },
  {
    id: 'policy-assistant',
    name: 'Enterprise Policy Assistant',
    detail: 'Managed Identity · Private Azure OpenAI Endpoint',
    iconId: 'entra-id',
    status: 'SAFE · 19/19 Controls Verified',
    statusClass: 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]',
    controlTag: 'VERIFIED',
    controlClass: 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]',
    targetTab: 'overview',
  },
]

const STUDIO_LENSES = [
  {
    id: 'overview',
    title: 'Executive Triage',
    step: 'Step 1 · Risky vs Safe',
    summary:
      'Ranked table separating critical multi-agent and shadow AI apps from your compliant managed model baseline.',
    cta: 'Open Risky vs Safe Table',
    icon: Table2,
    accent: 'text-[#FF7369]',
  },
  {
    id: 'benchmarks',
    title: 'MITRE & OWASP Matrix',
    step: 'Step 2 · Control Coverage',
    summary:
      'Cross-tab matrix evaluating every discovered workload against OWASP Agentic 2026, OWASP LLM 2025, and MITRE ATLAS.',
    cta: 'Open MITRE & OWASP Matrix',
    icon: ShieldAlert,
    accent: 'text-[#FFA344]',
  },
  {
    id: 'xray',
    title: 'Agent X-Ray',
    step: 'Step 3 · Spans & Flows',
    summary:
      'OpenTelemetry GenAI span timelines, console AI log captures, and port-443 TLS SNI egress with copyable Azure CLI fixes.',
    cta: 'Explore Agent X-Ray →',
    icon: Activity,
    accent: 'text-[#9A6DD7]',
  },
  {
    id: 'topology',
    title: 'Topology Graph',
    step: 'Step 4 · Blast Radius',
    summary:
      'Draggable 4-column causal graph tracing cloud scope to container workloads, sub-agents, tools, external hosts, and RBAC roles.',
    cta: 'Open Topology Graph',
    icon: GitBranch,
    accent: 'text-[#529CCA]',
  },
]

function LandingNavbar({
  activeSection,
  onEnterStudio,
  onStartTour,
  onTriggerScan,
  scanning,
}) {
  const [moreOpen, setMoreOpen] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const moreRef = useRef(null)

  useEffect(() => {
    const handleOutside = (event) => {
      if (moreRef.current && !moreRef.current.contains(event.target)) {
        setMoreOpen(false)
      }
    }
    const handleKey = (event) => {
      if (event.key === 'Escape') {
        setMoreOpen(false)
        setMobileOpen(false)
      }
    }
    document.addEventListener('mousedown', handleOutside)
    document.addEventListener('keydown', handleKey)
    return () => {
      document.removeEventListener('mousedown', handleOutside)
      document.removeEventListener('keydown', handleKey)
    }
  }, [])

  const scrollToSection = (id) => {
    setMobileOpen(false)
    setMoreOpen(false)
    const target = document.getElementById(id)
    if (target) {
      target.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }

  const navItems = [
    { id: 'hero', label: 'Overview' },
    { id: 'correlation', label: 'Telemetry' },
    { id: 'architecture', label: 'Architecture' },
  ]

  return (
    <header className="fixed inset-x-0 top-0 z-40 px-4 pt-3 md:px-6">
      <div className="landing-edge-fade-top pointer-events-none absolute inset-x-0 top-0 h-24" />

      <div className="relative mx-auto flex max-w-[1200px] items-center justify-between gap-3">
        {/* Left split-box cluster */}
        <div className="flex items-center gap-2">
          <a
            href="#hero"
            onClick={(e) => {
              e.preventDefault()
              scrollToSection('hero')
            }}
            className="inline-flex h-[35px] shrink-0 items-center gap-2 rounded-[8px] border border-white/[0.08] bg-[#202020]/90 px-3 text-[#F0F0EF] backdrop-blur-md transition hover:border-white/[0.15]"
          >
            <TangyBrandMark className="h-4 w-4" size={16} />
            <span className="text-[13px] font-semibold tracking-tight">TangySauce</span>
          </a>

          <nav
            aria-label="Landing sections"
            className="hidden h-[35px] items-center gap-1 rounded-[8px] border border-white/[0.08] bg-[#202020]/90 px-1.5 backdrop-blur-md lg:flex"
          >
            {navItems.map((item) => {
              const isActive =
                activeSection === item.id ||
                (item.id === 'hero' && activeSection === 'capabilities')
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => scrollToSection(item.id)}
                  className={`rounded-[6px] px-2.5 py-1 text-xs font-medium transition ${
                    isActive
                      ? 'bg-[#2F2F2F] text-[#F0F0EF]'
                      : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                  }`}
                >
                  {item.label}
                </button>
              )
            })}

            <div ref={moreRef} className="relative">
              <button
                type="button"
                aria-expanded={moreOpen}
                onClick={() => setMoreOpen((v) => !v)}
                className={`inline-flex items-center gap-1 rounded-[6px] px-2.5 py-1 text-xs font-medium transition ${
                  moreOpen
                    ? 'bg-[#2F2F2F] text-[#F0F0EF]'
                    : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                }`}
              >
                <span>More</span>
                <ChevronDown className="h-3 w-3" />
              </button>

              {moreOpen && (
                <div className="absolute left-0 top-full mt-2 w-52 rounded-xl border border-white/[0.10] bg-[#202020] p-1.5 shadow-xl">
                  {onStartTour && (
                    <button
                      type="button"
                      onClick={() => {
                        setMoreOpen(false)
                        onStartTour()
                      }}
                      className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-semibold text-[#FFA344] transition hover:bg-[#2F2F2F]"
                    >
                      <span>Guided Tour (8 stops)</span>
                      <Compass className="h-3.5 w-3.5 text-[#FFA344]" />
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      setMoreOpen(false)
                      onEnterStudio('benchmarks')
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                  >
                    <span>Compliance Matrix</span>
                    <ArrowRight className="h-3 w-3 text-[#9B9A97]" />
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMoreOpen(false)
                      onEnterStudio('topology')
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                  >
                    <span>Topology Graph</span>
                    <ArrowRight className="h-3 w-3 text-[#9B9A97]" />
                  </button>
                  {onTriggerScan && (
                    <button
                      type="button"
                      disabled={scanning}
                      onClick={() => {
                        setMoreOpen(false)
                        onTriggerScan()
                      }}
                      className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#4DAB9A] transition hover:bg-[#2F2F2F] disabled:opacity-50"
                    >
                      <span>{scanning ? 'Scanning Tenant…' : 'Run Live Scan'}</span>
                      <RefreshCw className={`h-3 w-3 ${scanning ? 'animate-spin' : ''}`} />
                    </button>
                  )}
                </div>
              )}
            </div>
          </nav>
        </div>

        {/* Right action cluster */}
        <div className="flex items-center gap-2">
          <a
            href={GITHUB_REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="landing-cta-secondary group hidden h-[35px] items-center gap-1.5 px-3 text-xs font-medium md:inline-flex"
          >
            <GitHubMark className="h-3.5 w-3.5 text-[#E6E6E5]" />
            <span>Star</span>
            <Star className="h-3 w-3 text-[#FFA344] transition-all group-hover:fill-[#FFA344]" />
          </a>

          <button
            type="button"
            onClick={() => (onTriggerScan ? onTriggerScan() : onEnterStudio('overview'))}
            disabled={scanning}
            className="landing-cta-secondary hidden h-[35px] items-center gap-1.5 px-3 text-xs font-medium sm:inline-flex disabled:opacity-60"
          >
            {onTriggerScan ? (
              <>
                <RefreshCw className={`h-3.5 w-3.5 text-[#4DAB9A] ${scanning ? 'animate-spin' : ''}`} />
                <span>{scanning ? 'Scanning…' : 'Scan Tenant'}</span>
              </>
            ) : (
              <span>Open Studio</span>
            )}
          </button>

          <button
            type="button"
            onClick={() => onEnterStudio('overview')}
            className="landing-cta-primary inline-flex h-[35px] items-center gap-1.5 px-3.5 text-xs font-semibold"
          >
            <span>Inspect Posture →</span>
          </button>

          <button
            type="button"
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((v) => !v)}
            className="inline-flex h-[35px] w-[35px] items-center justify-center rounded-[8px] border border-white/[0.08] bg-[#202020]/90 text-[#E6E6E5] backdrop-blur-md lg:hidden"
          >
            {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {/* Responsive mobile drawer */}
      {mobileOpen && (
        <div className="relative mx-auto mt-2 max-w-[1200px] rounded-xl border border-white/[0.09] bg-[#202020] p-3 shadow-xl lg:hidden">
          <div className="grid grid-cols-1 gap-1">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => scrollToSection(item.id)}
                className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
              >
                {item.label}
              </button>
            ))}
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false)
                onEnterStudio('benchmarks')
              }}
              className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              Compliance Matrix
            </button>
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false)
                onEnterStudio('topology')
              }}
              className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              Topology Graph
            </button>
            {onStartTour && (
              <button
                type="button"
                onClick={() => {
                  setMobileOpen(false)
                  onStartTour()
                }}
                className="flex items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-semibold text-[#FFA344] transition hover:bg-[#2F2F2F]"
              >
                <span>Guided Tour (8 stops)</span>
                <Compass className="h-3.5 w-3.5 text-[#FFA344]" />
              </button>
            )}
            {onTriggerScan && (
              <button
                type="button"
                disabled={scanning}
                onClick={() => {
                  setMobileOpen(false)
                  onTriggerScan()
                }}
                className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#4DAB9A] transition hover:bg-[#2F2F2F] disabled:opacity-50"
              >
                {scanning ? 'Scanning Tenant…' : 'Run Live Scan'}
              </button>
            )}
            <a
              href={GITHUB_REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              onClick={() => setMobileOpen(false)}
              className="inline-flex items-center gap-2 rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              <GitHubMark className="h-3.5 w-3.5" />
              <span>Star on GitHub</span>
              <Star className="h-3 w-3 text-[#FFA344]" />
            </a>
          </div>
        </div>
      )}
    </header>
  )
}

export default function LandingPage({ onEnterStudio, onStartTour, onTriggerScan, scanning }) {
  const [activeSection, setActiveSection] = useState('hero')
  const [selectedLens, setSelectedLens] = useState('overview')

  useEffect(() => {
    const ids = ['hero', 'capabilities', 'architecture', 'correlation']
    const elements = ids.map((id) => document.getElementById(id)).filter(Boolean)
    if (!elements.length || typeof IntersectionObserver === 'undefined') return undefined

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting && entry.target.id) {
            setActiveSection(entry.target.id)
          }
        }
      },
      { rootMargin: '-30% 0px -45% 0px', threshold: 0.1 }
    )

    elements.forEach((el) => observer.observe(el))
    return () => observer.disconnect()
  }, [])

  const currentLens = STUDIO_LENSES.find((l) => l.id === selectedLens) || STUDIO_LENSES[0]

  const scrollToId = (id) => {
    const el = document.getElementById(id)
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  return (
    <div className="relative z-10 min-h-screen overflow-x-clip bg-[#191919] text-[#E6E6E5]">
      {/* Section 1: Fixed Modular Split-Box Navbar */}
      <LandingNavbar
        activeSection={activeSection}
        onEnterStudio={onEnterStudio}
        onStartTour={onStartTour}
        onTriggerScan={onTriggerScan}
        scanning={scanning}
      />

      <main>
        {/* Section 2: Centered Hero + Ecosystem Icon Marquee + Product Preview Console */}
        <section
          id="hero"
          className="relative overflow-hidden px-5 pt-28 pb-16 sm:px-8 sm:pt-36 sm:pb-20"
        >
          <img
            src="/media/hero-amber-grain.jpg"
            alt=""
            aria-hidden="true"
            className="landing-hero-backdrop-mask pointer-events-none absolute inset-x-0 top-0 mx-auto h-[580px] w-full max-w-[1280px] object-cover opacity-[0.52] mix-blend-lighten select-none"
          />

          <div className="relative z-10 mx-auto max-w-[1000px] text-center">
            <div className="inline-flex flex-wrap items-center justify-center gap-2 rounded-full border border-white/[0.09] bg-[#202020]/90 px-3.5 py-1.5 text-xs font-medium text-[#E6E6E5] backdrop-blur-md">
              <LottieSignal src="/lottie/radar-pulse.json" size={18} loop />
              <span>Agentless Cloud AI &amp; Autonomous Agent Security · Read-Only Onboarding</span>
            </div>

            <KineticText
              as="h1"
              text="Discover and govern every AI agent"
              accentText="and shadow model in your cloud."
              className="font-display mx-auto mt-6 max-w-4xl text-4xl font-semibold leading-[1.06] tracking-[-0.03em] text-[#F0F0EF] sm:text-5xl lg:text-[56px]"
            />

            <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-[#9B9A97] sm:text-lg">
              Correlate cloud resource inventory, OpenTelemetry GenAI traces, and VNet port-443
              traffic to secure autonomous agents, model endpoints, and external LLM APIs—with
              zero write permissions.
            </p>

            <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => onEnterStudio('overview')}
                className="landing-cta-primary inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold"
              >
                <span>Inspect Posture →</span>
              </button>

              {onStartTour && (
                <button
                  type="button"
                  onClick={onStartTour}
                  className="landing-cta-secondary inline-flex items-center gap-2 border-[#FFA344]/35 bg-[#2B211B]/90 px-4 py-2.5 text-sm font-semibold text-[#FFA344] hover:border-[#FFA344]/60 hover:bg-[#382A21]"
                >
                  <Compass className="h-4 w-4 text-[#FFA344]" />
                  <span>Guided Tour</span>
                </button>
              )}

              <button
                type="button"
                onClick={() => onEnterStudio('topology')}
                className="landing-cta-secondary inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold"
              >
                <GitBranch className="h-4 w-4 text-[#529CCA]" />
                <span>Explore Topology</span>
              </button>

              <a
                href={GITHUB_REPO_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="landing-cta-secondary group inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold"
              >
                <GitHubMark className="h-4 w-4 text-[#E6E6E5]" />
                <span>Star on GitHub</span>
                <Star className="h-3.5 w-3.5 text-[#FFA344] transition-all group-hover:fill-[#FFA344]" />
              </a>
            </div>

            <p className="mt-3.5 font-mono text-[11.5px] text-[#6E6D6A]">
              Read-only Service Principal (*/read) · Zero write scopes
            </p>
          </div>

          {/* Ecosystem & Monitored Services Icon Marquee */}
          <div className="relative z-10 mx-auto mt-12 max-w-[1140px]">
            <p className="text-center text-[11px] font-medium uppercase tracking-[0.14em] text-[#9B9A97]">
              Monitors your entire cloud AI, agent &amp; model ecosystem
            </p>

            <div className="landing-marquee-mask landing-marquee-wrap mt-4 overflow-hidden py-2">
              <div className="landing-marquee-track flex w-max items-center gap-3">
                <div className="flex items-center gap-3 pr-3">
                  {MONITORED_SERVICES.map((svc) => (
                    <div
                      key={`svc-1-${svc.id}`}
                      className="inline-flex shrink-0 items-center gap-2.5 rounded-xl border border-white/[0.08] bg-[#202020]/90 px-3 py-2"
                    >
                      <ServiceTile id={svc.id} size={32} iconSize={17} />
                      <div className="leading-tight">
                        <div className="text-xs font-semibold whitespace-nowrap text-[#F0F0EF]">
                          {svc.name}
                        </div>
                        <div className="text-[10.5px] whitespace-nowrap text-[#9B9A97]">
                          {svc.category}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
                <div aria-hidden="true" className="flex items-center gap-3 pr-3">
                  {MONITORED_SERVICES.map((svc) => (
                    <div
                      key={`svc-2-${svc.id}`}
                      className="inline-flex shrink-0 items-center gap-2.5 rounded-xl border border-white/[0.08] bg-[#202020]/90 px-3 py-2"
                    >
                      <ServiceTile id={svc.id} size={32} iconSize={17} />
                      <div className="leading-tight">
                        <div className="text-xs font-semibold whitespace-nowrap text-[#F0F0EF]">
                          {svc.name}
                        </div>
                        <div className="text-[10.5px] whitespace-nowrap text-[#9B9A97]">
                          {svc.category}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Hero Product Preview Console (General SaaS Workload Archetypes) */}
          <div className="studio-card relative z-10 mx-auto mt-10 max-w-[980px] overflow-hidden rounded-2xl">
            <img
              src="/media/bento-horizon-aura.jpg"
              alt=""
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 bottom-0 h-44 w-full object-cover opacity-35 mix-blend-lighten select-none"
            />

            <div className="relative z-10 flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.08] bg-[#252524]/90 px-4 py-3 sm:px-5">
              <div className="flex items-center gap-2 text-xs">
                <span className="h-2 w-2 rounded-full bg-[#4DAB9A]" />
                <span className="font-semibold text-[#F0F0EF]">
                  AI &amp; Agent Posture Workspace · Read-Only Discovery
                </span>
              </div>

              <span className="rounded-full border border-white/[0.08] bg-[#191919] px-2.5 py-0.5 text-[11px] font-medium text-[#9B9A97]">
                Risky vs Safe Automated Triage
              </span>
            </div>

            <div className="relative z-10 divide-y divide-white/[0.06]">
              {WORKLOAD_ARCHETYPES.map((row) => (
                <button
                  key={row.id}
                  type="button"
                  onClick={() => onEnterStudio(row.targetTab)}
                  className="group flex w-full flex-col gap-2.5 px-4 py-3.5 text-left transition hover:bg-white/[0.04] sm:flex-row sm:items-center sm:justify-between sm:px-5"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <ServiceTile id={row.iconId} size={36} iconSize={19} />
                    <div className="min-w-0">
                      <div className="truncate font-sans text-sm font-semibold tracking-[-0.015em] text-[#F0F0EF] group-hover:text-white">
                        {row.name}
                      </div>
                      <div className="truncate text-xs text-[#9B9A97]">{row.detail}</div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 text-xs">
                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-[10.5px] font-semibold ${row.statusClass}`}
                    >
                      {row.status}
                    </span>
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[10.5px] font-medium ${row.controlClass}`}
                    >
                      {row.controlTag}
                    </span>
                    <ArrowRight className="h-3.5 w-3.5 text-[#6E6D6A] transition-transform group-hover:translate-x-0.5 group-hover:text-[#F0F0EF]" />
                  </div>
                </button>
              ))}
            </div>
          </div>
        </section>

        {/* Sections 3 & 4: Asymmetric Bento Grid + Scroll-Pinned Sticky Split Showcase */}
        <LandingBentoAndSticky onEnterStudio={onEnterStudio} />

        {/* Section 5: Interactive Correlation Stage + Studio Entry Customizer & Zero-Trust Proof */}
        <SelfPlayingStage onEnterStudio={onEnterStudio} id="correlation" />

        <section
          aria-labelledby="customizer-heading"
          className="mx-auto max-w-[1200px] px-5 pb-16 sm:px-8 lg:pb-20"
        >
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* Left: Studio Entry Customizer */}
            <div className="studio-card rounded-2xl p-6 lg:col-span-7">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-sans text-xs font-medium text-[#9B9A97]">
                    Studio entry customizer
                  </span>
                  <h3
                    id="customizer-heading"
                    className="mt-1 text-lg font-semibold tracking-[-0.02em] text-[#F0F0EF]"
                  >
                    Choose your inspection lens
                  </h3>
                </div>
                <span className="font-mono text-[11px] text-[#6E6D6A]">{currentLens.step}</span>
              </div>

              <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
                {STUDIO_LENSES.map((lens) => {
                  const Icon = lens.icon
                  const isActive = lens.id === selectedLens
                  return (
                    <button
                      key={lens.id}
                      type="button"
                      onClick={() => setSelectedLens(lens.id)}
                      className={`rounded-xl border p-3 text-left transition ${
                        isActive
                          ? 'border-white/[0.16] bg-[#2F2F2F] text-[#F0F0EF]'
                          : 'border-white/[0.07] bg-[#252524] text-[#9B9A97] hover:border-white/[0.12] hover:text-[#E6E6E5]'
                      }`}
                    >
                      <Icon className={`h-4 w-4 ${lens.accent}`} />
                      <div className="mt-2 text-xs font-semibold leading-snug">{lens.title}</div>
                    </button>
                  )
                })}
              </div>

              <div className="studio-well mt-4 rounded-xl p-4">
                <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
                  <div className="max-w-md">
                    <div className="text-xs font-semibold text-[#F0F0EF]">
                      {currentLens.title}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-[#9B9A97]">
                      {currentLens.summary}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onEnterStudio(currentLens.id)}
                    className="landing-cta-primary inline-flex shrink-0 items-center gap-1.5 px-4 py-2 text-xs font-semibold"
                  >
                    <span>{currentLens.cta}</span>
                  </button>
                </div>
              </div>
            </div>

            {/* Right: Zero-Trust Read-Only Security Guarantee */}
            <div className="studio-card rounded-2xl p-6 lg:col-span-5">
              <div className="flex items-center justify-between gap-2">
                <div className="inline-flex items-center gap-2 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-3 py-1 text-xs font-medium text-[#4DAB9A]">
                  <LottieSignal src="/lottie/shield-verified.json" size={16} loop={false} />
                  <span>Azure Reader Role</span>
                </div>
                <span className="font-mono text-[11px] text-[#9B9A97]">Zero-Trust Read-Only</span>
              </div>

              <h3 className="mt-3 text-base font-semibold text-[#F0F0EF]">
                Zero-Trust Read-Only Security Guarantee
              </h3>
              <p className="mt-1.5 text-xs leading-relaxed text-[#9B9A97]">
                Operates strictly through Azure RBAC control-plane queries with zero data-plane
                permissions or workload mutations.
              </p>

              <div className="studio-well mt-4 space-y-2 rounded-xl p-3.5 font-mono text-[11px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#6E6D6A]">Actions</span>
                  <span className="text-[#4DAB9A]">[&quot;*/read&quot;]</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#6E6D6A]">DataActions</span>
                  <span className="text-[#FF7369]">[]</span>
                </div>
              </div>

              <div className="mt-4 space-y-2 text-xs">
                <div className="flex items-center gap-2 text-[#4DAB9A]">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  <span>Zero sidecars or inline proxies</span>
                </div>
                <div className="flex items-center gap-2 text-[#4DAB9A]">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  <span>Zero prompt payload storage</span>
                </div>
                <div className="flex items-center gap-2 text-[#FF7369]">
                  <XCircle className="h-3.5 w-3.5 shrink-0" />
                  <span>Zero write or storage scopes</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Section 6: Closing CTA Banner */}
        <section className="mx-auto max-w-[1200px] px-5 pb-16 sm:px-8 lg:pb-24">
          <div className="studio-card relative overflow-hidden rounded-3xl px-6 py-12 text-center sm:px-12 sm:py-16">
            <img
              src="/media/hero-amber-grain.jpg"
              alt=""
              aria-hidden="true"
              className="landing-hero-backdrop-mask pointer-events-none absolute inset-0 h-full w-full object-cover opacity-40 mix-blend-lighten select-none"
            />
            <div className="relative z-10 mx-auto max-w-2xl">
              <div className="inline-flex items-center gap-2 rounded-full border border-white/[0.09] bg-[#252525]/90 px-3 py-1 text-xs font-medium text-[#9B9A97]">
                <Radar className="h-3.5 w-3.5 text-[#FFA344]" />
                <span>Agentless Cloud AI Posture Studio</span>
              </div>

              <h2 className="font-display mt-4 text-3xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-4xl">
                Audit every AI workload with zero write access
              </h2>

              <p className="mt-3 text-sm leading-relaxed text-[#9B9A97] sm:text-base">
                Open the live studio to inspect prioritized risks, OWASP and MITRE ATLAS coverage,
                agent execution spans, and interactive blast-radius topology.
              </p>

              <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
                <button
                  type="button"
                  onClick={() => onEnterStudio('overview')}
                  className="landing-cta-primary inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold"
                >
                  <span>Inspect Posture →</span>
                </button>
                <button
                  type="button"
                  onClick={() => onEnterStudio('benchmarks')}
                  className="landing-cta-secondary inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold"
                >
                  <span>Open Compliance Matrix</span>
                </button>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Section 7: 4-Column Asymmetric Footer */}
      <footer className="border-t border-white/[0.08] bg-[#161616]">
        <div className="mx-auto max-w-[1200px] px-5 py-12 sm:px-8">
          <div className="grid grid-cols-1 gap-8 lg:grid-cols-[1.5fr_1fr_1fr_1fr]">
            <div>
              <div className="inline-flex items-center gap-2.5">
                <TangyBrandMark size={26} />
                <span className="text-sm font-semibold text-[#F0F0EF]">TangySauce</span>
              </div>
              <p className="mt-3 max-w-sm text-xs leading-relaxed text-[#9B9A97]">
                Agentless Cloud AI and autonomous agent posture platform correlating ARM inventory,
                OpenTelemetry GenAI spans, and VNet port-443 egress.
              </p>
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <div className="inline-flex items-center gap-2 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-3 py-1 text-[11px] font-medium text-[#4DAB9A]">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>Zero-Write Guarantee · Actions: [&quot;*/read&quot;]</span>
                </div>
                <a
                  href={GITHUB_REPO_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="group inline-flex items-center gap-1.5 rounded-full border border-white/[0.10] bg-[#202020] px-3 py-1 text-[11px] font-medium text-[#E6E6E5] transition hover:border-white/[0.20] hover:bg-[#2A2A29]"
                >
                  <GitHubMark className="h-3.5 w-3.5" />
                  <span>Star on GitHub</span>
                  <Star className="h-3 w-3 text-[#FFA344] transition-all group-hover:fill-[#FFA344]" />
                </a>
              </div>
            </div>

            <div>
              <div className="text-xs font-semibold text-[#F0F0EF]">Platform</div>
              <ul className="mt-3 space-y-2 text-xs text-[#9B9A97]">
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('overview')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    1. Risky vs Safe Table
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('benchmarks')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    2. MITRE &amp; OWASP Matrix
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('xray')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    3. Agent &amp; Log X-Ray
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('topology')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    4. Discovery Topology
                  </button>
                </li>
              </ul>
            </div>

            <div>
              <div className="text-xs font-semibold text-[#F0F0EF]">Monitored Stack</div>
              <ul className="mt-3 space-y-2 text-xs text-[#9B9A97]">
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('hero')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Cloud AI &amp; Agent Ecosystem
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('capabilities')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Platform Capabilities
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('architecture')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Three-Layer Correlation
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('correlation')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Interactive Stage
                  </button>
                </li>
                {onTriggerScan && (
                  <li>
                    <button
                      type="button"
                      disabled={scanning}
                      onClick={onTriggerScan}
                      className="text-[#4DAB9A] transition hover:text-[#E6E6E5] disabled:opacity-50"
                    >
                      {scanning ? 'Running Live Scan…' : 'Run Live Scan'}
                    </button>
                  </li>
                )}
              </ul>
            </div>

            <div>
              <div className="text-xs font-semibold text-[#F0F0EF]">Security &amp; Governance</div>
              <div className="mt-3 space-y-2 text-xs text-[#9B9A97]">
                <div className="inline-flex items-center gap-1.5 text-[#4DAB9A]">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>Azure Reader Role</span>
                </div>
                <div className="font-mono text-[11px] text-[#6E6D6A]">
                  Actions: [&quot;*/read&quot;]
                </div>
                <div className="font-mono text-[11px] text-[#6E6D6A]">
                  DataActions: []
                </div>
                <div className="flex items-center gap-1.5 text-[11px] text-[#9B9A97]">
                  <Lock className="h-3 w-3 text-[#9B9A97]" />
                  <span>0 write or storage scopes</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </footer>
    </div>
  )
}
