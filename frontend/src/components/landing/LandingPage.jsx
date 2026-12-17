import React, { useEffect, useRef, useState } from 'react'
import {
  ArrowRight,
  ChevronDown,
  Menu,
  Radar,
  RefreshCw,
  ShieldCheck,
  Star,
  X,
} from 'lucide-react'
import { KineticText } from '../../motion/MotionProvider'
import { LottieSignal } from '../shared/CardArtworks'
import { MONITORED_SERVICES, ServiceTile } from './ServiceBrandIcons'
import { TangyWordmark } from './TangyMascotEmblem'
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
    detail: 'Azure Container Apps · 4 cooperating agents · 2 tools',
    iconId: 'langgraph',
    status: 'CRITICAL · Privileged RBAC & External Egress',
    statusClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
    controlTag: 'OWASP ASI02',
    controlClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
    targetTab: 'xray',
  },
  {
    id: 'shadow-inference',
    name: 'Unmonitored Shadow Inference Lambda',
    detail: 'AWS Lambda · CloudWatch Traces Disabled · VPC Flow Caught',
    iconId: 'aws-bedrock',
    status: 'CRITICAL · Caught via VPC Port-443 SNI',
    statusClass: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
    controlTag: 'OBSERVABILITY',
    controlClass: 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]',
    targetTab: 'observability',
  },
  {
    id: 'ops-copilot',
    name: 'Autonomous Customer Operations Copilot',
    detail: 'GCP Vertex AI / Cloud Run · 3 unapproved PII & refund tools',
    iconId: 'gcp-vertex',
    status: 'HIGH · Missing Human-in-the-Loop Gate',
    statusClass: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
    controlTag: 'OWASP ASI01',
    controlClass: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
    targetTab: 'benchmarks',
  },
  {
    id: 'policy-assistant',
    name: 'Enterprise Policy Assistant',
    detail: 'Scoped Cloud Identity · Governed Managed AI Endpoint',
    iconId: 'entra-id',
    status: 'SAFE · Verified in Governance Workflow',
    statusClass: 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]',
    controlTag: 'WORKFLOW',
    controlClass: 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]',
    targetTab: 'workflow',
  },
]

function LandingNavbar({
  activeSection,
  onEnterStudio,
  onOpenConnectAzure,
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
            className="inline-flex h-[35px] shrink-0 items-center rounded-[8px] border border-[#FFA344]/25 bg-[#22201E]/95 px-3 shadow-[0_0_20px_-6px_rgba(255,163,68,0.35)] backdrop-blur-md transition hover:border-[#FFA344]/45"
          >
            <TangyWordmark size="sm" />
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
                      onEnterStudio('observability')
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                  >
                    <span>Observability Coverage</span>
                    <ArrowRight className="h-3 w-3 text-[#9B9A97]" />
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMoreOpen(false)
                      onEnterStudio('workflow')
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                  >
                    <span>Governance Workflow</span>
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
                    <span>Causal Topology Graph</span>
                    <ArrowRight className="h-3 w-3 text-[#9B9A97]" />
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMoreOpen(false)
                      onEnterStudio('registry')
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                  >
                    <span>Registry &amp; Passports</span>
                    <ArrowRight className="h-3 w-3 text-[#9B9A97]" />
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMoreOpen(false)
                      onEnterStudio('surface')
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                  >
                    <span>Azure Posture &amp; Surface</span>
                    <ArrowRight className="h-3 w-3 text-[#9B9A97]" />
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMoreOpen(false)
                      onEnterStudio('aws')
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                  >
                    <span>AWS Posture &amp; Surface</span>
                    <ArrowRight className="h-3 w-3 text-[#9B9A97]" />
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMoreOpen(false)
                      onEnterStudio('gcp')
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                  >
                    <span>GCP Posture &amp; Surface</span>
                    <ArrowRight className="h-3 w-3 text-[#9B9A97]" />
                  </button>
                  {onOpenConnectAzure && (
                    <button
                      type="button"
                      onClick={() => {
                        setMoreOpen(false)
                        onOpenConnectAzure()
                      }}
                      className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium text-[#FFA344] transition hover:bg-[#2F2F2F]"
                    >
                      <span>Connect cloud</span>
                      <ArrowRight className="h-3 w-3" />
                    </button>
                  )}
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
                onEnterStudio('observability')
              }}
              className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              Observability Coverage
            </button>
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false)
                onEnterStudio('workflow')
              }}
              className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              Governance Workflow
            </button>
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false)
                onEnterStudio('topology')
              }}
              className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              Causal Topology Graph
            </button>
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false)
                onEnterStudio('registry')
              }}
              className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              Registry &amp; Passports
            </button>
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false)
                onEnterStudio('surface')
              }}
              className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              Azure Posture &amp; Surface
            </button>
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false)
                onEnterStudio('aws')
              }}
              className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              AWS Posture &amp; Surface
            </button>
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false)
                onEnterStudio('gcp')
              }}
              className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              GCP Posture &amp; Surface
            </button>
            {onOpenConnectAzure && (
              <button
                type="button"
                onClick={() => {
                  setMobileOpen(false)
                  onOpenConnectAzure()
                }}
                className="rounded-lg px-3 py-2 text-left text-xs font-medium text-[#FFA344] transition hover:bg-[#2F2F2F]"
              >
                Connect cloud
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

export default function LandingPage({
  posture = null,
  onEnterStudio,
  onOpenConnectAzure,
  onTriggerScan,
  scanning,
}) {
  const [activeSection, setActiveSection] = useState('hero')
  const discoveredCount = Number(posture?.total_workloads || 0)
  const scannedClouds = Array.isArray(posture?.clouds_scanned)
    ? posture.clouds_scanned.map((c) => String(c || '').toUpperCase()).filter(Boolean)
    : []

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
        onOpenConnectAzure={onOpenConnectAzure}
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
              <span>Agentless Multi-Cloud AI &amp; Autonomous Agent Security · Azure · AWS · GCP</span>
            </div>

            <KineticText
              as="h1"
              text="Discover and govern every AI agent"
              accentText="and shadow model in your cloud."
              className="font-display mx-auto mt-6 max-w-4xl text-4xl font-semibold leading-[1.06] tracking-[-0.03em] text-[#F0F0EF] sm:text-5xl lg:text-[56px]"
            />

            <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-[#9B9A97] sm:text-lg">
              Correlate Azure, AWS, and GCP resource inventory, OpenTelemetry GenAI traces, and
              VNet/VPC port-443 traffic to secure autonomous agents, model endpoints, and external
              LLM APIs—with zero write permissions.
            </p>

            <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => onEnterStudio('overview')}
                className="landing-cta-primary inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold"
              >
                <span>Inspect Posture →</span>
              </button>

              {onOpenConnectAzure && (
                <button
                  type="button"
                  onClick={onOpenConnectAzure}
                  className="landing-cta-secondary inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold"
                >
                  <span>Connect cloud</span>
                </button>
              )}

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
              Azure Reader (*/read) · AWS STS ReadOnly · GCP Viewer · Zero write scopes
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
              <div className="flex items-center gap-2.5 text-xs">
                <img
                  src="/media/mascot-discover.png"
                  alt=""
                  aria-hidden="true"
                  className="h-9 w-9 shrink-0 object-contain"
                />
                <span className="h-2 w-2 rounded-full bg-[#4DAB9A]" />
                <span className="font-semibold text-[#F0F0EF]">
                  AI &amp; Agent Posture Workspace · Read-Only Discovery
                </span>
              </div>

              <span className="rounded-full border border-white/[0.08] bg-[#191919] px-2.5 py-0.5 text-[11px] font-medium text-[#9B9A97] tabular-nums">
                {discoveredCount > 0
                  ? `${discoveredCount} workloads live${scannedClouds.length > 0 ? ` · ${scannedClouds.join(' + ')}` : ''}`
                  : 'Risky vs Safe Automated Triage'}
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

        {/* Section 5: Scroll-Driven Mascot Correlation Stage */}
        <SelfPlayingStage posture={posture} onEnterStudio={onEnterStudio} id="correlation" />

        {/* Section 6: Closing CTA Banner */}
        <section className="mx-auto max-w-[1200px] px-5 pt-6 pb-16 sm:px-8 lg:pb-24">
          <div className="studio-card relative overflow-hidden rounded-3xl px-6 py-12 text-center sm:px-12 sm:py-16">
            <img
              src="/media/hero-amber-grain.jpg"
              alt=""
              aria-hidden="true"
              className="landing-hero-backdrop-mask pointer-events-none absolute inset-0 h-full w-full object-cover opacity-40 mix-blend-lighten select-none"
            />
            <div className="relative z-10 mx-auto max-w-2xl">
              <img
                src="/media/mascot-guard.png"
                alt="TangySauce verification mascot"
                className="mx-auto mb-4 h-20 w-20 object-contain drop-shadow-[0_12px_24px_rgba(0,0,0,0.6)] sm:h-24 sm:w-24"
              />
              <div className="inline-flex items-center gap-2 rounded-full border border-white/[0.09] bg-[#252525]/90 px-3 py-1 text-xs font-medium text-[#9B9A97]">
                <Radar className="h-3.5 w-3.5 text-[#FFA344]" />
                <span>Agentless Cloud AI Posture Studio</span>
              </div>

              <h2 className="font-display mt-4 text-3xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-4xl">
                Audit every AI workload with zero write access
              </h2>

              <p className="mt-3 text-sm leading-relaxed text-[#9B9A97] sm:text-base">
                Open the live studio to inspect cross-cloud risks across Azure, AWS, and GCP,
                observability coverage, governance workflows, OWASP &amp; MITRE ATLAS controls, and
                causal blast-radius topology.
              </p>

              <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
                <button
                  type="button"
                  onClick={() => onEnterStudio('overview')}
                  className="landing-cta-primary inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold"
                >
                  <span>Inspect Posture →</span>
                </button>
                <a
                  href={GITHUB_REPO_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="landing-cta-secondary group inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold"
                >
                  <GitHubMark className="h-4 w-4 text-[#E6E6E5]" />
                  <span>Star on GitHub</span>
                  <Star className="h-3.5 w-3.5 text-[#FFA344] transition-all group-hover:fill-[#FFA344]" />
                </a>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Section 7: Architectural Dark-Tangy 4-Column SaaS Footer */}
      <footer className="relative overflow-hidden bg-[#141413]">
        <div className="h-px w-full bg-gradient-to-r from-transparent via-[#FFA344]/35 to-transparent" />

        <div className="relative z-10 mx-auto max-w-[1200px] px-5 pt-14 pb-10 sm:px-8">
          <div className="grid grid-cols-1 gap-8 lg:grid-cols-[1.6fr_1fr_1fr_1fr]">
            <div>
              <TangyWordmark size="md" showTag />
              <p className="mt-3.5 max-w-sm text-xs leading-relaxed text-[#9B9A97]">
                Agentless multi-cloud AI and autonomous agent posture platform correlating Azure,
                AWS, and GCP inventory, OpenTelemetry GenAI spans, and VNet/VPC port-443 egress.
              </p>
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <div className="inline-flex items-center gap-2 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-3 py-1 text-[11px] font-medium text-[#4DAB9A]">
                  <span className="h-1.5 w-1.5 rounded-full bg-[#4DAB9A]" />
                  <span>Zero-Write Reader Engine · Actions: [&quot;*/read&quot;]</span>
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
              <ul className="mt-3.5 space-y-2.5 text-xs text-[#9B9A97]">
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('overview')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Risky vs Safe Triage
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('benchmarks')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    OWASP &amp; MITRE Matrix
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('xray')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Agent &amp; Log X-Ray
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('observability')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Observability Coverage
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('workflow')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Governance Workflow
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('topology')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Causal Topology Graph
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('registry')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Registry &amp; Passports
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('surface')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Azure Posture &amp; Surface
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('aws')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    AWS Posture &amp; Surface
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => onEnterStudio('gcp')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    GCP Posture &amp; Surface
                  </button>
                </li>
              </ul>
            </div>

            <div>
              <div className="text-xs font-semibold text-[#F0F0EF]">Architecture</div>
              <ul className="mt-3.5 space-y-2.5 text-xs text-[#9B9A97]">
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('hero')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Ecosystem Integrations
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('capabilities')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Capability Bento
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('architecture')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Three-Layer Proof
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('correlation')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Mascot Scroll Tour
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
              <div className="text-xs font-semibold text-[#F0F0EF]">Standards &amp; Trust</div>
              <ul className="mt-3.5 space-y-2.5 text-xs text-[#9B9A97]">
                <li className="flex items-center gap-2">
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#FFA344]" />
                  <span>OWASP Agentic Top 10 · 2026</span>
                </li>
                <li className="flex items-center gap-2">
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#9A6DD7]" />
                  <span>OWASP LLM Top 10 · 2026</span>
                </li>
                <li className="flex items-center gap-2">
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#529CCA]" />
                  <span>MITRE ATLAS Controls</span>
                </li>
                <li className="font-mono text-[11px] text-[#6E6D6A]">
                  DataActions: [] · 0 Sidecars
                </li>
              </ul>
            </div>
          </div>

          <div className="mt-10 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] pt-6 text-xs text-[#6E6D6A]">
            <span>TangySauce · Agentless Cloud AI &amp; Autonomous Agent Security</span>
            <span>Open Source · Read-Only Cloud Connector</span>
          </div>
        </div>

        <div
          aria-hidden="true"
          className="pointer-events-none -mb-6 select-none text-center font-display text-[84px] leading-none font-bold tracking-[-0.04em] text-[#F0F0EF] opacity-[0.03] sm:text-[136px] lg:text-[180px]"
        >
          TangySauce
        </div>
      </footer>
    </div>
  )
}
