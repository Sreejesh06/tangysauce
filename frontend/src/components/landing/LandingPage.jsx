import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  GitBranch,
  Lock,
  Menu,
  Network,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Table2,
  X,
  XCircle,
} from 'lucide-react'
import { KineticText } from '../../motion/MotionProvider'
import { LottieSignal, TangyBrandMark } from '../shared/CardArtworks'
import {
  formatKindLabel,
  splitRiskyAndSafe,
  summarizeWorkloadControls,
} from '../../utils/postureAdapter'
import LandingBentoAndSticky from './LandingBentoAndSticky'
import SelfPlayingStage from './SelfPlayingStage'

function ShimmerBar({ className = 'h-4 w-28' }) {
  return <div className={`shimmer-skeleton animate-pulse rounded-md bg-[#2A2A29] ${className}`} />
}

function riskBadgeStyle(riskLevel) {
  const level = String(riskLevel || '').toUpperCase()
  if (level === 'CRITICAL') return 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
  if (level === 'HIGH') return 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]'
  if (level === 'GUARDED' || level === 'MEDIUM') {
    return 'border-[#F2C94C]/25 bg-[#3B2E1D] text-[#F2C94C]'
  }
  return 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
}

const STUDIO_LENSES = [
  {
    id: 'overview',
    title: 'Executive Triage',
    step: 'Step 1 · Risky vs Safe',
    summary:
      'Ranked table separating critical multi-agent and shadow AI apps from your compliant Azure OpenAI baseline.',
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
    cta: 'Open Agent & Log X-Ray',
    icon: Activity,
    accent: 'text-[#9A6DD7]',
  },
  {
    id: 'topology',
    title: 'Topology Graph',
    step: 'Step 4 · Blast Radius',
    summary:
      'Draggable 4-column causal graph tracing Azure scope to container workloads, sub-agents, tools, external hosts, and RBAC roles.',
    cta: 'Open Topology Graph',
    icon: GitBranch,
    accent: 'text-[#529CCA]',
  },
]

function LandingNavbar({
  activeSection,
  onEnterStudio,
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
          </div>
        </div>
      )}
    </header>
  )
}

export default function LandingPage({ posture, onEnterStudio, onTriggerScan, scanning }) {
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

  const workloads = posture?.workloads ?? []
  const { risky, safeAndNative, agents, shadowApps } = useMemo(
    () => splitRiskyAndSafe(workloads),
    [workloads]
  )

  const orderedWorkloads = useMemo(() => [...risky, ...safeAndNative], [risky, safeAndNative])

  const safeCount =
    posture?.safe_count ?? workloads.filter((w) => w.risk_level === 'SAFE').length
  const riskyCount = posture?.risky_count ?? risky.length
  const actions = posture?.identity?.actions ?? []
  const dataActions = posture?.identity?.data_actions ?? []
  const clientId = posture?.identity?.client_id
  const assignedRole = posture?.identity?.assigned_roles?.[0]?.role_name || 'Reader'
  const controlNote = posture?.identity?.control_vs_data_plane_note
  const isLeastPrivilege = posture?.identity?.is_least_privilege_reader

  const marqueeItems = useMemo(() => {
    if (!posture) {
      return [
        { label: 'ARM Resource Graph', tone: 'text-[#FFA344]' },
        { label: 'OpenTelemetry GenAI Spans', tone: 'text-[#9A6DD7]' },
        { label: 'VNet Port-443 TLS SNI', tone: 'text-[#FF7369]' },
        { label: 'Reader RBAC · */read', tone: 'text-[#4DAB9A]' },
        { label: 'OWASP Agentic 2026', tone: 'text-[#529CCA]' },
        { label: 'MITRE ATLAS Controls', tone: 'text-[#E6E6E5]' },
      ]
    }
    return [
      { label: `${posture.total_workloads} Azure AI assets`, tone: 'text-[#F0F0EF]' },
      { label: `${riskyCount} risky · ${safeCount} safe`, tone: 'text-[#FF7369]' },
      { label: `${agents.length} autonomous agents`, tone: 'text-[#9A6DD7]' },
      { label: `${shadowApps.length} shadow AI workloads`, tone: 'text-[#FFA344]' },
      { label: `Org risk score ${posture.org_risk_score}`, tone: 'text-[#529CCA]' },
      { label: `${posture.framework_matrix?.length ?? 0} OWASP & ATLAS controls`, tone: 'text-[#4DAB9A]' },
      { label: `DataActions: [${dataActions.join(', ')}]`, tone: 'text-[#4DAB9A]' },
    ]
  }, [posture, riskyCount, safeCount, agents.length, shadowApps.length, dataActions])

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
        onTriggerScan={onTriggerScan}
        scanning={scanning}
      />

      <main>
        {/* Section 2: Centered Hero + Infinite Marquee + Live Workload Picker */}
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
            <div className="inline-flex flex-wrap items-center justify-center gap-2 rounded-full border border-white/[0.09] bg-[#202020]/90 px-3.5 py-1.5 text-xs font-medium text-[#9B9A97] backdrop-blur-md">
              <LottieSignal src="/lottie/radar-pulse.json" size={18} loop />
              {posture ? (
                <>
                  <span className="text-[#E6E6E5]">{posture.resource_group}</span>
                  <span className="text-[#6E6D6A]">·</span>
                  <span className="tabular-nums text-[#4DAB9A]">
                    {posture.total_workloads} resources
                  </span>
                  <span className="text-[#6E6D6A]">·</span>
                  <span className="tabular-nums text-[#FFA344]">
                    Risk score {posture.org_risk_score}
                  </span>
                </>
              ) : (
                <span>Connecting read-only Azure Reader crawler…</span>
              )}
            </div>

            <KineticText
              as="h1"
              text="See every AI agent and"
              accentText="shadow model in Azure."
              className="font-display mx-auto mt-6 max-w-4xl text-4xl font-semibold leading-[1.06] tracking-[-0.03em] text-[#F0F0EF] sm:text-5xl lg:text-[56px]"
            />

            <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-[#9B9A97] sm:text-lg">
              Read-only Azure Resource Graph discovery correlated with OpenTelemetry GenAI traces
              and VNet port-443 flow logs in one posture workspace.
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
                onClick={() => onEnterStudio('topology')}
                className="landing-cta-secondary inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold"
              >
                <GitBranch className="h-4 w-4 text-[#529CCA]" />
                <span>Explore Topology</span>
              </button>
            </div>

            <p className="mt-3.5 font-mono text-[11.5px] text-[#6E6D6A]">
              Read-only Service Principal (*/read) · Zero write scopes
            </p>
          </div>

          {/* Infinite Marquee */}
          <div className="landing-marquee-mask landing-marquee-wrap relative z-10 mx-auto mt-10 max-w-[1100px] overflow-hidden py-2">
            <div className="landing-marquee-track flex w-max items-center gap-3">
              <div className="flex items-center gap-3 pr-3">
                {marqueeItems.map((item, idx) => (
                  <span
                    key={`m1-${item.label}-${idx}`}
                    className="inline-flex shrink-0 items-center gap-2 rounded-full border border-white/[0.08] bg-[#202020]/90 px-3.5 py-1.5 text-xs font-medium whitespace-nowrap"
                  >
                    <span className="h-1.5 w-1.5 rounded-full bg-[#4DAB9A]" />
                    <span className={item.tone}>{item.label}</span>
                  </span>
                ))}
              </div>
              <div aria-hidden="true" className="flex items-center gap-3 pr-3">
                {marqueeItems.map((item, idx) => (
                  <span
                    key={`m2-${item.label}-${idx}`}
                    className="inline-flex shrink-0 items-center gap-2 rounded-full border border-white/[0.08] bg-[#202020]/90 px-3.5 py-1.5 text-xs font-medium whitespace-nowrap"
                  >
                    <span className="h-1.5 w-1.5 rounded-full bg-[#4DAB9A]" />
                    <span className={item.tone}>{item.label}</span>
                  </span>
                ))}
              </div>
            </div>
          </div>

          {/* Centered Frosted Live Workload Picker */}
          <div className="relative z-10 mx-auto mt-10 max-w-[980px] overflow-hidden rounded-2xl border border-white/[0.09] bg-[#202020]/90 backdrop-blur-md">
            <img
              src="/media/bento-horizon-aura.jpg"
              alt=""
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 bottom-0 h-44 w-full object-cover opacity-35 mix-blend-lighten select-none"
            />

            <div className="relative z-10 flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.08] bg-[#252525]/85 px-4 py-3 sm:px-5">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-semibold text-[#F0F0EF]">Live Workload Picker</span>
                {posture?.subscription_id ? (
                  <span className="font-mono text-[11px] text-[#9B9A97]">
                    Sub {posture.subscription_id}
                  </span>
                ) : (
                  <ShimmerBar className="h-3.5 w-44" />
                )}
              </div>

              {posture ? (
                <div className="flex items-center gap-2 text-xs font-semibold tabular-nums">
                  <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2.5 py-0.5 text-[#FF7369]">
                    {riskyCount} Risky
                  </span>
                  <span className="rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2.5 py-0.5 text-[#4DAB9A]">
                    {safeCount} Safe
                  </span>
                </div>
              ) : (
                <ShimmerBar className="h-5 w-28" />
              )}
            </div>

            <div className="relative z-10 divide-y divide-white/[0.06]">
              {!posture ? (
                [0, 1, 2, 3].map((slot) => (
                  <div
                    key={slot}
                    className="flex items-center justify-between gap-4 px-4 py-3.5 sm:px-5"
                  >
                    <ShimmerBar className="h-4 w-48" />
                    <ShimmerBar className="h-4 w-32" />
                  </div>
                ))
              ) : (
                orderedWorkloads.map((w) => {
                  const controls = summarizeWorkloadControls(w)
                  const topFailed = controls.allFailedIds[0]
                  const egressCount = (w.network_egress_hosts || []).length
                  return (
                    <button
                      key={w.id}
                      type="button"
                      onClick={() => onEnterStudio('xray', w.id)}
                      className="group flex w-full flex-col gap-2 px-4 py-3 text-left transition hover:bg-white/[0.04] sm:flex-row sm:items-center sm:justify-between sm:px-5"
                    >
                      <div className="flex min-w-0 items-center gap-3">
                        <span
                          className={`shrink-0 rounded-full border px-2.5 py-0.5 font-sans text-[10.5px] font-semibold tabular-nums ${riskBadgeStyle(
                            w.risk_level
                          )}`}
                        >
                          {w.risk_level} · {w.risk_score}
                        </span>
                        <div className="min-w-0">
                          <div className="truncate font-sans text-sm font-semibold tracking-[-0.015em] text-[#F0F0EF] group-hover:text-white">
                            {w.name}
                          </div>
                          <div className="text-[11.5px] text-[#9B9A97]">
                            {formatKindLabel(w)}
                          </div>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-3 text-xs text-[#9B9A97] tabular-nums">
                        <span>{w.call_count_24h ?? 0} calls/24h</span>
                        <span className="inline-flex items-center gap-1">
                          <Network className="h-3.5 w-3.5 text-[#529CCA]" />
                          {egressCount} {egressCount === 1 ? 'host' : 'hosts'}
                        </span>
                        {topFailed ? (
                          <span className="rounded border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 font-mono text-[10.5px] text-[#FF7369]">
                            {topFailed}
                          </span>
                        ) : (
                          <span className="rounded border border-[#4DAB9A]/25 bg-[#1F352E] px-2 py-0.5 font-mono text-[10.5px] text-[#4DAB9A]">
                            PASS
                          </span>
                        )}
                        <ArrowRight className="h-3.5 w-3.5 text-[#6E6D6A] transition-transform group-hover:translate-x-0.5 group-hover:text-[#F0F0EF]" />
                      </div>
                    </button>
                  )
                })
              )}
            </div>
          </div>
        </section>

        {/* Sections 3 & 4: Asymmetric Bento Grid + Scroll-Pinned Sticky Split Showcase */}
        <LandingBentoAndSticky posture={posture} onEnterStudio={onEnterStudio} />

        {/* Section 5: Interactive Correlation Stage + 2-Column Studio Customizer */}
        <SelfPlayingStage posture={posture} onEnterStudio={onEnterStudio} id="correlation" />

        <section
          aria-labelledby="customizer-heading"
          className="mx-auto max-w-[1200px] px-5 pb-16 sm:px-8 lg:pb-20"
        >
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* Left: Studio Entry Customizer */}
            <div className="rounded-2xl border border-white/[0.08] bg-[#202020] p-6 lg:col-span-7">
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
                          : 'border-white/[0.07] bg-[#252525] text-[#9B9A97] hover:border-white/[0.12] hover:text-[#E6E6E5]'
                      }`}
                    >
                      <Icon className={`h-4 w-4 ${lens.accent}`} />
                      <div className="mt-2 text-xs font-semibold leading-snug">{lens.title}</div>
                    </button>
                  )
                })}
              </div>

              <div className="mt-4 rounded-xl border border-white/[0.08] bg-[#161616] p-4">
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
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>

            {/* Right: Live SP RBAC Proof Card */}
            <div className="rounded-2xl border border-white/[0.08] bg-[#202020] p-6 lg:col-span-5">
              <div className="flex items-center justify-between gap-2">
                <div className="inline-flex items-center gap-2 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-3 py-1 text-xs font-medium text-[#4DAB9A]">
                  <LottieSignal src="/lottie/shield-verified.json" size={16} loop={false} />
                  <span>
                    {isLeastPrivilege ? 'Verified Reader SP' : 'Service Principal RBAC'}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-[#9B9A97]">{assignedRole}</span>
              </div>

              <p className="mt-3 text-xs leading-relaxed text-[#9B9A97]">
                {controlNote ||
                  'Waiting for live Azure RBAC assignment inspection from the Reader service principal.'}
              </p>

              {posture ? (
                <div className="mt-4 space-y-2 rounded-xl border border-white/[0.08] bg-[#161616] p-3.5 font-mono text-[11px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[#6E6D6A]">client_id</span>
                    <span className="truncate text-[#E6E6E5]">{clientId}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[#6E6D6A]">actions</span>
                    <span className="text-[#4DAB9A]">
                      [{actions.map((a) => `"${a}"`).join(', ')}]
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[#6E6D6A]">data_actions</span>
                    <span className="text-[#FF7369]">[{dataActions.join(', ')}]</span>
                  </div>
                </div>
              ) : (
                <div className="mt-4 space-y-2">
                  <ShimmerBar className="h-16 w-full" />
                </div>
              )}

              <div className="mt-4 grid grid-cols-2 gap-2 text-[11px]">
                <div className="flex items-center gap-1.5 rounded-lg border border-white/[0.07] bg-[#252525] px-2.5 py-2 text-[#4DAB9A]">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  <span>Control-plane reads</span>
                </div>
                <div className="flex items-center gap-1.5 rounded-lg border border-white/[0.07] bg-[#252525] px-2.5 py-2 text-[#FF7369]">
                  <XCircle className="h-3.5 w-3.5 shrink-0" />
                  <span>0 write or blob scopes</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Section 6: Closing CTA Banner */}
        <section className="mx-auto max-w-[1200px] px-5 pb-16 sm:px-8 lg:pb-24">
          <div className="relative overflow-hidden rounded-3xl border border-white/[0.09] bg-[#202020] px-6 py-12 text-center sm:px-12 sm:py-16">
            <img
              src="/media/hero-amber-grain.jpg"
              alt=""
              aria-hidden="true"
              className="landing-hero-backdrop-mask pointer-events-none absolute inset-0 h-full w-full object-cover opacity-40 mix-blend-lighten select-none"
            />
            <div className="relative z-10 mx-auto max-w-2xl">
              <div className="inline-flex items-center gap-2 rounded-full border border-white/[0.09] bg-[#252525]/90 px-3 py-1 text-xs font-medium text-[#9B9A97]">
                <Radar className="h-3.5 w-3.5 text-[#FFA344]" />
                {posture ? (
                  <span className="tabular-nums">
                    {posture.total_workloads} workloads mapped in {posture.resource_group} (
                    {posture.location})
                  </span>
                ) : (
                  <span>Ready for live Azure inspection</span>
                )}
              </div>

              <h2 className="font-display mt-4 text-3xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-4xl">
                Audit every AI workload with zero write access
              </h2>

              <p className="mt-3 text-sm leading-relaxed text-[#9B9A97] sm:text-base">
                Open the studio to inspect prioritized risks, OWASP and MITRE ATLAS coverage,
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
                Read-only Azure AI and autonomous agent posture studio correlating ARM inventory,
                OpenTelemetry GenAI spans, and VNet port-443 egress.
              </p>
              {posture ? (
                <div className="mt-4 space-y-1 font-mono text-[11px] text-[#6E6D6A]">
                  <div>Sub: {posture.subscription_id}</div>
                  <div>
                    Region: {posture.location} · Role: {assignedRole}
                  </div>
                </div>
              ) : (
                <div className="mt-4">
                  <ShimmerBar className="h-8 w-52" />
                </div>
              )}
            </div>

            <div>
              <div className="text-xs font-semibold text-[#F0F0EF]">Studio Views</div>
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
              <div className="text-xs font-semibold text-[#F0F0EF]">Discovery Layers</div>
              <ul className="mt-3 space-y-2 text-xs text-[#9B9A97]">
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('hero')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Live Workload Picker
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToId('capabilities')}
                    className="transition hover:text-[#E6E6E5]"
                  >
                    Telemetry Bento Grid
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
                    Correlation Stage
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
              <div className="text-xs font-semibold text-[#F0F0EF]">Governance</div>
              <div className="mt-3 space-y-2 text-xs text-[#9B9A97]">
                <div className="inline-flex items-center gap-1.5 text-[#4DAB9A]">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>Least-privilege Reader</span>
                </div>
                <div className="font-mono text-[11px] text-[#6E6D6A]">
                  Actions: [{actions.map((a) => `"${a}"`).join(', ') || '"*/read"'}]
                </div>
                <div className="font-mono text-[11px] text-[#6E6D6A]">
                  DataActions: [{dataActions.join(', ')}]
                </div>
                <div className="flex items-center gap-1.5 text-[11px] text-[#9B9A97]">
                  <Lock className="h-3 w-3 text-[#9B9A97]" />
                  <span>0 write permissions</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </footer>
    </div>
  )
}
