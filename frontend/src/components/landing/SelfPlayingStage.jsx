import React, { useLayoutEffect, useMemo, useRef, useState } from 'react'
import gsap from 'gsap'
import {
  Activity,
  ArrowRight,
  Check,
  Copy,
  EyeOff,
  GripVertical,
  Network,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import { useMotion } from '../../motion/MotionProvider'
import { formatKindLabel, splitRiskyAndSafe } from '../../utils/postureAdapter'

const BEAT_SECONDS = 3.8

const PHASES = [
  {
    id: 0,
    tag: '01 · ARM & RBAC',
    title: 'Control plane inventory',
    summary:
      'ARM Resource Graph enumerates AI containers and model services, then inspects Managed Identity role assignments.',
    accentDot: 'bg-[#FFA344]',
    accentStroke: '#FFA344',
  },
  {
    id: 1,
    tag: '02 · OTel spans',
    title: 'Multi-agent trace X-Ray',
    summary:
      'OpenTelemetry GenAI spans reconstruct orchestrator handoffs, tool calls, model choices, and retry cascades.',
    accentDot: 'bg-[#9A6DD7]',
    accentStroke: '#9A6DD7',
  },
  {
    id: 2,
    tag: '03 · VNet port 443',
    title: 'Unlogged port-443 catch',
    summary:
      'VNet flow logs and TLS SNI correlation catch outbound port-443 inference even when Application Insights is disabled.',
    accentDot: 'bg-[#FF7369]',
    accentStroke: '#FF7369',
  },
  {
    id: 3,
    tag: '04 · Remediation',
    title: 'OWASP & CLI remediation',
    summary:
      'Every finding maps to OWASP Agentic 2026 and MITRE ATLAS controls with a scoped Azure CLI command ready to copy.',
    accentDot: 'bg-[#4DAB9A]',
    accentStroke: '#4DAB9A',
  },
]

const TOTAL_SECONDS = PHASES.length * BEAT_SECONDS

const INITIAL_CARD_OFFSETS = {
  posture: { x: 0, y: 0 },
  signal: { x: 0, y: 0 },
}

function ShimmerLine({ className = 'h-3 w-32' }) {
  return <div className={`shimmer-skeleton animate-pulse rounded-md bg-[#2A2A29] ${className}`} />
}

export default function SelfPlayingStage({ posture, onEnterStudio, id = 'correlation' }) {
  const { prefersReducedMotion, freezeTime } = useMotion()
  const stageRef = useRef(null)
  const tlRef = useRef(null)
  const progressRefs = useRef([])
  const connectorRefs = useRef([])

  const initialPhase = (() => {
    if (typeof window === 'undefined') return 0
    const params = new URLSearchParams(window.location.search)
    const phaseParam = Number.parseInt(params.get('phase') ?? '', 10)
    if (!Number.isNaN(phaseParam) && phaseParam >= 0 && phaseParam < PHASES.length) {
      return phaseParam
    }
    return 0
  })()

  const [activePhase, setActivePhase] = useState(initialPhase)
  const [isPaused, setIsPaused] = useState(
    () => prefersReducedMotion || freezeTime !== null
  )
  const [userLockedPause, setUserLockedPause] = useState(false)
  const [copiedCli, setCopiedCli] = useState(false)

  const [cardOffsets, setCardOffsets] = useState(INITIAL_CARD_OFFSETS)
  const dragStateRef = useRef(null)

  // Derive every stage detail strictly from live Azure posture
  const derived = useMemo(() => {
    const workloads = posture?.workloads ?? []
    const { risky, agents, shadowApps } = splitRiskyAndSafe(workloads)
    const topRisky = risky[0] || workloads[0] || null

    const rbacWorkload =
      workloads.find((w) =>
        (w.managed_identity_roles || []).some((r) => r.is_privileged)
      ) ||
      workloads.find((w) => (w.managed_identity_roles || []).length > 0) ||
      topRisky

    const keyAuthWorkload =
      workloads.find((w) => w.id !== rbacWorkload?.id && w.local_auth_enabled === true) ||
      workloads.find((w) => w.id !== rbacWorkload?.id) ||
      null

    const agentWorkload =
      agents.find((w) => (w.traces || []).length > 0) ||
      agents[0] ||
      workloads.find((w) => (w.traces || []).length > 0) ||
      null

    const latestTrace = agentWorkload?.traces?.[0] || null

    const traceSteps = (() => {
      if (latestTrace?.spans?.length) {
        const picked = []
        const seenLabels = new Set()
        for (const sp of latestTrace.spans) {
          const title = sp.tool_name
            ? `${sp.tool_name}()`
            : sp.agent_name || sp.target_host || sp.operation
          const key = `${sp.operation}:${title}`
          if (seenLabels.has(key)) continue
          seenLabels.add(key)
          picked.push({
            operation: sp.operation,
            title,
            meta: sp.target_host || sp.model || sp.provider || '',
            isTool: sp.operation === 'execute_tool',
          })
          if (picked.length >= 4) break
        }
        return picked
      }
      if (agentWorkload) {
        const fallbackSteps = [
          ...(agentWorkload.sub_agents || []).slice(0, 2).map((ag) => ({
            operation: 'invoke_agent',
            title: ag,
            meta: agentWorkload.models?.[0] || '',
            isTool: false,
          })),
          ...(agentWorkload.tools_observed || []).slice(0, 2).map((tool) => ({
            operation: 'execute_tool',
            title: `${tool}()`,
            meta: 'Observed tool',
            isTool: true,
          })),
        ]
        return fallbackSteps.slice(0, 4)
      }
      return []
    })()

    const stealthWorkload =
      workloads.find(
        (w) =>
          !w.app_insights_enabled &&
          ((w.network_flows || []).length > 0 || (w.network_egress_hosts || []).length > 0)
      ) ||
      shadowApps.find((w) => (w.network_flows || []).length > 0) ||
      shadowApps[0] ||
      null

    const networkRows = workloads
      .filter((w) => (w.network_flows || []).length > 0)
      .sort((a, b) => Number(a.app_insights_enabled) - Number(b.app_insights_enabled))
      .flatMap((w) =>
        (w.network_flows || []).slice(0, 1).map((fl) => ({
          workloadId: w.id,
          workloadName: w.name,
          appInsightsEnabled: Boolean(w.app_insights_enabled),
          tlsSni: fl.tls_sni || w.network_egress_hosts?.[0] || 'External host',
          dstPort: fl.dst_port ?? 443,
          sourceTable: fl.source_table || 'VNet Flow Logs',
        }))
      )
      .slice(0, 3)

    const failingFindings = workloads.flatMap((w) =>
      (w.findings || [])
        .filter((f) => f && f.passed === false)
        .map((f) => ({ ...f, workloadId: w.id, workloadName: w.name }))
    )

    const frameworkTags = []
    const seenTags = new Set()
    for (const f of failingFindings) {
      for (const code of f.owasp_agentic || []) {
        const tag = `OWASP ${code}`
        if (!seenTags.has(tag)) {
          seenTags.add(tag)
          frameworkTags.push({ label: tag, tone: 'rose' })
        }
      }
      for (const code of f.owasp_llm || []) {
        const tag = `OWASP ${code}`
        if (!seenTags.has(tag)) {
          seenTags.add(tag)
          frameworkTags.push({ label: tag, tone: 'lavender' })
        }
      }
      for (const code of f.mitre_atlas || []) {
        const tag = `MITRE ${code}`
        if (!seenTags.has(tag)) {
          seenTags.add(tag)
          frameworkTags.push({ label: tag, tone: 'mint' })
        }
      }
      if (frameworkTags.length >= 6) break
    }

    const cliFinding =
      failingFindings.find((f) => Boolean(f.remediation_cli && f.remediation_cli.trim())) ||
      null

    return {
      topRisky,
      rbacWorkload,
      keyAuthWorkload,
      agentWorkload,
      latestTrace,
      traceSteps,
      stealthWorkload,
      networkRows,
      frameworkTags,
      cliFinding,
      failingCount: failingFindings.length,
    }
  }, [posture])

  useLayoutEffect(() => {
    const root = stageRef.current
    if (!root) return

    const ctx = gsap.context(() => {
      const tl = gsap.timeline({
        repeat: prefersReducedMotion || freezeTime !== null ? 0 : -1,
        paused: prefersReducedMotion || freezeTime !== null,
      })

      PHASES.forEach((phase, index) => {
        const beatStart = index * BEAT_SECONDS
        const fillEl = progressRefs.current[index]
        const pathEl = connectorRefs.current[index]

        tl.call(
          () => {
            setActivePhase(index)
          },
          [],
          beatStart
        )

        if (fillEl) {
          tl.set(fillEl, { scaleX: 0, transformOrigin: 'left center' }, beatStart)
          tl.to(
            fillEl,
            {
              scaleX: 1,
              duration: BEAT_SECONDS,
              ease: 'none',
            },
            beatStart
          )
        }

        if (pathEl && !prefersReducedMotion) {
          tl.fromTo(
            pathEl,
            { strokeDashoffset: 1, opacity: 0.35 },
            { strokeDashoffset: 0, opacity: 1, duration: 0.9, ease: 'power2.out' },
            beatStart + 0.1
          )
        }
      })

      tlRef.current = tl

      if (freezeTime !== null && Number.isFinite(freezeTime)) {
        const clamped = ((freezeTime % TOTAL_SECONDS) + TOTAL_SECONDS) % TOTAL_SECONDS
        const phaseAtT = Math.min(
          PHASES.length - 1,
          Math.floor(clamped / BEAT_SECONDS)
        )
        tl.seek(clamped, false)
        tl.pause()
        setActivePhase(phaseAtT)
        setIsPaused(true)
        if (typeof window !== 'undefined') {
          window.__ready = true
        }
      } else if (prefersReducedMotion) {
        tl.seek(initialPhase * BEAT_SECONDS + 0.4, false)
        tl.pause()
        setIsPaused(true)
      } else if (initialPhase > 0) {
        tl.seek(initialPhase * BEAT_SECONDS + 0.15, false)
        tl.play()
      } else {
        tl.play()
      }
    }, stageRef)

    return () => {
      ctx.revert()
      tlRef.current = null
    }
  }, [prefersReducedMotion, freezeTime, initialPhase])

  const pauseTimeline = (lock = false) => {
    if (tlRef.current) tlRef.current.pause()
    setIsPaused(true)
    if (lock) setUserLockedPause(true)
  }

  const resumeTimeline = () => {
    if (prefersReducedMotion || freezeTime !== null) return
    setUserLockedPause(false)
    setIsPaused(false)
    if (tlRef.current) tlRef.current.play()
  }

  const handlePhaseSelect = (index) => {
    setActivePhase(index)
    if (tlRef.current) {
      tlRef.current.seek(index * BEAT_SECONDS + 0.45, false)
      tlRef.current.pause()
    }
    setIsPaused(true)
    setUserLockedPause(true)
  }

  const handleStageMouseEnter = () => {
    if (!prefersReducedMotion && freezeTime === null) {
      pauseTimeline(false)
    }
  }

  const handleStageMouseLeave = () => {
    if (!prefersReducedMotion && freezeTime === null && !userLockedPause) {
      resumeTimeline()
    }
  }

  const handleCopyCli = async () => {
    const command = derived.cliFinding?.remediation_cli
    if (!command) return
    try {
      await navigator.clipboard.writeText(command)
      setCopiedCli(true)
      window.setTimeout(() => setCopiedCli(false), 1800)
    } catch {
      setCopiedCli(true)
      window.setTimeout(() => setCopiedCli(false), 1800)
    }
  }

  const handleCardPointerDown = (key, event) => {
    if (event.button !== 0 && event.pointerType === 'mouse') return
    event.currentTarget.setPointerCapture(event.pointerId)
    dragStateRef.current = {
      key,
      pointerId: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      originX: cardOffsets[key].x,
      originY: cardOffsets[key].y,
    }
    pauseTimeline(true)
  }

  const handleCardPointerMove = (key, event) => {
    const drag = dragStateRef.current
    if (!drag || drag.key !== key || drag.pointerId !== event.pointerId) return
    const dx = Math.max(-180, Math.min(180, drag.originX + (event.clientX - drag.startX)))
    const dy = Math.max(-110, Math.min(110, drag.originY + (event.clientY - drag.startY)))
    setCardOffsets((prev) => ({
      ...prev,
      [key]: { x: dx, y: dy },
    }))
  }

  const handleCardPointerUp = (key, event) => {
    const drag = dragStateRef.current
    if (!drag || drag.key !== key || drag.pointerId !== event.pointerId) return
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId)
    }
    dragStateRef.current = null
  }

  const cardsMoved =
    cardOffsets.posture.x !== 0 ||
    cardOffsets.posture.y !== 0 ||
    cardOffsets.signal.x !== 0 ||
    cardOffsets.signal.y !== 0

  const currentPhase = PHASES[activePhase] || PHASES[0]
  const dataActionsLabel = posture
    ? `DataActions: [${(posture.identity?.data_actions || []).join(', ')}]`
    : null

  const activeSignalWorkload = derived.stealthWorkload || derived.topRisky
  const activeSignalHost =
    activeSignalWorkload?.network_egress_hosts?.[0] ||
    activeSignalWorkload?.network_flows?.[0]?.tls_sni ||
    null

  const inspectTargetTab =
    activePhase === 3
      ? 'benchmarks'
      : activePhase === 1 || activePhase === 2
        ? 'xray'
        : 'topology'
  const inspectTargetWorkloadId =
    activePhase === 2
      ? derived.stealthWorkload?.id || derived.topRisky?.id || null
      : activePhase === 1
        ? derived.agentWorkload?.id || derived.topRisky?.id || null
        : derived.topRisky?.id || null

  return (
    <section
      id={id}
      aria-labelledby="stage-heading"
      className="mx-auto w-full max-w-[1200px] px-5 py-14 sm:px-8 lg:py-20"
    >
      <div className="mb-6 flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
        <div className="max-w-2xl">
          <p className="font-sans text-xs font-medium tracking-[-0.01em] text-[#9B9A97]">
            Live correlation stage · Four-step discovery loop
          </p>
          <h2
            id="stage-heading"
            className="font-display mt-1.5 text-2xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-3xl"
          >
            From Azure scope to{' '}
            <span className="font-display font-semibold tracking-[-0.03em] text-[#FFA344]">
              verified remediation
            </span>
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-[#9B9A97]">
            Hover or click any phase to pause playback, inspect live Azure findings, or drag the
            floating telemetry cards across the canvas.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!prefersReducedMotion && freezeTime === null && (
            <button
              type="button"
              onClick={() => (isPaused ? resumeTimeline() : pauseTimeline(true))}
              className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.10] bg-[#252525] px-3.5 py-1.5 text-xs font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
            >
              {isPaused ? (
                <>
                  <Play className="h-3.5 w-3.5 text-[#FFA344]" />
                  <span>Resume tour</span>
                </>
              ) : (
                <>
                  <Pause className="h-3.5 w-3.5 text-[#9B9A97]" />
                  <span>Pause tour</span>
                </>
              )}
            </button>
          )}
          {cardsMoved && (
            <button
              type="button"
              onClick={() => setCardOffsets(INITIAL_CARD_OFFSETS)}
              className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.10] bg-[#252525] px-3 py-1.5 text-xs font-medium text-[#9B9A97] transition hover:bg-[#2F2F2F] hover:text-[#E6E6E5]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reset cards</span>
            </button>
          )}
        </div>
      </div>

      <div
        ref={stageRef}
        onMouseEnter={handleStageMouseEnter}
        onMouseLeave={handleStageMouseLeave}
        onFocusCapture={() => {
          if (!prefersReducedMotion && freezeTime === null) pauseTimeline(false)
        }}
        className="overflow-hidden rounded-3xl border border-white/[0.09] bg-[#202020] shadow-[0_24px_60px_-20px_rgba(0,0,0,0.55)]"
      >
        {/* Window chrome header */}
        <div className="flex items-center justify-between gap-3 border-b border-white/[0.08] bg-[#252525] px-4 py-2.5 sm:px-5">
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full bg-[#3A3A39]" />
            <span className="h-2.5 w-2.5 rounded-full bg-[#3A3A39]" />
            <span className="h-2.5 w-2.5 rounded-full bg-[#3A3A39]" />
            <span className="ml-2 font-sans text-xs font-medium text-[#9B9A97]">
              {posture ? `${posture.resource_group} · Live posture stage` : 'Azure discovery stage'}
            </span>
          </div>
          <span className="rounded-full border border-white/[0.08] bg-[#1C1C1C] px-2.5 py-0.5 font-mono text-[10.5px] text-[#9B9A97]">
            {isPaused ? 'Paused' : 'Playing'}
          </span>
        </div>

        <div className="p-3 sm:p-5">
          {/* 4 clickable phase pills with scaleX progress bars */}
          <div
            role="tablist"
            aria-label="Discovery and triage stages"
            className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4"
          >
            {PHASES.map((phase, idx) => {
              const isActive = idx === activePhase
              return (
                <button
                  key={phase.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => handlePhaseSelect(idx)}
                  className={`group relative overflow-hidden rounded-2xl border px-3.5 py-3 text-left transition ${
                    isActive
                      ? 'border-white/[0.12] bg-[#252525] text-[#F0F0EF]'
                      : 'border-white/[0.06] bg-[#1C1C1C] text-[#9B9A97] hover:bg-[#232323] hover:text-[#E6E6E5]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-sans text-[11px] font-medium tracking-[-0.01em] text-[#9B9A97] tabular-nums">
                      {phase.tag}
                    </span>
                    <span
                      className={`h-2 w-2 rounded-full transition-opacity ${phase.accentDot} ${
                        isActive ? 'opacity-100' : 'opacity-35'
                      }`}
                    />
                  </div>
                  <div className="mt-1 text-sm font-semibold text-[#F0F0EF]">{phase.title}</div>
                  <div className="mt-2.5 h-1 w-full overflow-hidden rounded-full bg-[#2F2F2F]">
                    <div
                      ref={(el) => {
                        progressRefs.current[idx] = el
                      }}
                      style={{
                        transform:
                          idx < activePhase
                            ? 'scaleX(1)'
                            : idx === activePhase && prefersReducedMotion
                              ? 'scaleX(1)'
                              : 'scaleX(0)',
                        transformOrigin: 'left center',
                      }}
                      className={`h-full w-full rounded-full ${phase.accentDot}`}
                    />
                  </div>
                </button>
              )
            })}
          </div>

          {/* Main choreographed visual stage */}
          <div className="canvas-dots relative mt-4 min-h-[400px] overflow-hidden rounded-2xl border border-white/[0.08] bg-[#191919] p-5 sm:p-7">
            {/* SVG pathLength="1" draw-on connectors */}
            <svg
              aria-hidden="true"
              viewBox="0 0 960 360"
              preserveAspectRatio="none"
              className="pointer-events-none absolute inset-0 h-full w-full"
            >
              <path
                d="M 150 118 C 280 118, 290 94, 430 94"
                fill="none"
                stroke="rgba(255, 255, 255, 0.12)"
                strokeWidth="2"
              />
              <path
                ref={(el) => {
                  connectorRefs.current[0] = el
                }}
                pathLength="1"
                strokeDasharray="1"
                strokeDashoffset={prefersReducedMotion ? 0 : activePhase === 0 ? 0 : 0.25}
                d="M 150 118 C 280 118, 290 94, 430 94"
                fill="none"
                stroke="#FFA344"
                strokeWidth="2.4"
                strokeLinecap="round"
              />

              <path
                d="M 430 130 C 550 130, 560 155, 690 155"
                fill="none"
                stroke="rgba(255, 255, 255, 0.12)"
                strokeWidth="2"
              />
              <path
                ref={(el) => {
                  connectorRefs.current[1] = el
                }}
                pathLength="1"
                strokeDasharray="1"
                strokeDashoffset={prefersReducedMotion ? 0 : activePhase === 1 ? 0 : 0.25}
                d="M 430 130 C 550 130, 560 155, 690 155"
                fill="none"
                stroke="#9A6DD7"
                strokeWidth="2.4"
                strokeLinecap="round"
              />

              <path
                d="M 190 232 C 340 232, 420 264, 650 240"
                fill="none"
                stroke="rgba(255, 255, 255, 0.12)"
                strokeWidth="2"
              />
              <path
                ref={(el) => {
                  connectorRefs.current[2] = el
                }}
                pathLength="1"
                strokeDasharray="1"
                strokeDashoffset={prefersReducedMotion ? 0 : activePhase === 2 ? 0 : 0.25}
                d="M 190 232 C 340 232, 420 264, 650 240"
                fill="none"
                stroke="#FF7369"
                strokeWidth="2.4"
                strokeLinecap="round"
              />

              <path
                d="M 500 260 C 600 260, 640 200, 770 198"
                fill="none"
                stroke="rgba(255, 255, 255, 0.12)"
                strokeWidth="2"
              />
              <path
                ref={(el) => {
                  connectorRefs.current[3] = el
                }}
                pathLength="1"
                strokeDasharray="1"
                strokeDashoffset={prefersReducedMotion ? 0 : activePhase === 3 ? 0 : 0.25}
                d="M 500 260 C 600 260, 640 200, 770 198"
                fill="none"
                stroke="#4DAB9A"
                strokeWidth="2.4"
                strokeLinecap="round"
              />
            </svg>

            {/* Stage top summary + 2 pointer-draggable floating telemetry cards */}
            <div className="relative z-10 flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
              <div className="max-w-xl rounded-2xl border border-white/[0.09] bg-[#202020]/95 p-4 backdrop-blur-sm">
                <div className="flex items-center gap-2">
                  <span className="rounded-full border border-white/[0.08] bg-[#2A2A29] px-2.5 py-0.5 font-sans text-[11px] font-medium tracking-[-0.01em] text-[#E6E6E5]">
                    {currentPhase.tag}
                  </span>
                  <span className="text-xs text-[#9B9A97]">
                    {isPaused ? 'Paused for inspection' : 'Live sequence'}
                  </span>
                </div>
                <h3 className="mt-2 text-lg font-semibold text-[#F0F0EF]">{currentPhase.title}</h3>
                <p className="mt-1 text-sm leading-relaxed text-[#9B9A97]">{currentPhase.summary}</p>
              </div>

              {/* Two pointer-draggable floating telemetry cards */}
              <div className="flex flex-wrap items-start gap-3">
                <div
                  onPointerDown={(e) => handleCardPointerDown('posture', e)}
                  onPointerMove={(e) => handleCardPointerMove('posture', e)}
                  onPointerUp={(e) => handleCardPointerUp('posture', e)}
                  onPointerCancel={(e) => handleCardPointerUp('posture', e)}
                  data-cursor-label="Drag card"
                  data-cursor-tone="mint"
                  style={{
                    transform: `translate3d(${cardOffsets.posture.x}px, ${cardOffsets.posture.y}px, 0)`,
                  }}
                  className="w-56 touch-none select-none cursor-grab active:cursor-grabbing rounded-2xl border border-white/[0.12] bg-[#252525]/95 p-3.5 text-[#E6E6E5] shadow-[0_14px_30px_-14px_rgba(0,0,0,0.6)] backdrop-blur-xs"
                >
                  <div className="flex items-center justify-between text-[11px] text-[#9B9A97]">
                    <span className="font-sans font-medium tracking-[-0.01em]">
                      Reader SP · Live posture
                    </span>
                    <GripVertical className="h-3.5 w-3.5 text-[#6E6D6A]" />
                  </div>
                  {posture ? (
                    <>
                      <div className="mt-2 flex items-baseline justify-between">
                        <span className="font-display text-2xl font-semibold tracking-[-0.03em] text-[#F0F0EF] tabular-nums">
                          {posture.total_workloads} assets
                        </span>
                        <span className="rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2 py-0.5 font-sans text-[11px] font-semibold text-[#4DAB9A] tabular-nums">
                          Score {posture.org_risk_score}
                        </span>
                      </div>
                      <div className="mt-2 flex items-center justify-between border-t border-white/[0.08] pt-2 text-[10.5px] text-[#9B9A97]">
                        <span className="font-mono">{dataActionsLabel}</span>
                        <span className="font-sans font-medium tabular-nums">
                          {posture.shadow_count} shadow
                        </span>
                      </div>
                    </>
                  ) : (
                    <div className="mt-2.5 space-y-2">
                      <ShimmerLine className="h-6 w-28" />
                      <ShimmerLine className="h-3 w-40" />
                    </div>
                  )}
                </div>

                <div
                  onPointerDown={(e) => handleCardPointerDown('signal', e)}
                  onPointerMove={(e) => handleCardPointerMove('signal', e)}
                  onPointerUp={(e) => handleCardPointerUp('signal', e)}
                  onPointerCancel={(e) => handleCardPointerUp('signal', e)}
                  data-cursor-label="Drag card"
                  data-cursor-tone="rose"
                  style={{
                    transform: `translate3d(${cardOffsets.signal.x}px, ${cardOffsets.signal.y}px, 0)`,
                  }}
                  className="w-60 touch-none select-none cursor-grab active:cursor-grabbing rounded-2xl border border-white/[0.12] bg-[#252525]/95 p-3.5 text-[#E6E6E5] shadow-[0_14px_30px_-14px_rgba(0,0,0,0.6)] backdrop-blur-xs"
                >
                  <div className="flex items-center justify-between text-[11px] text-[#9B9A97]">
                    <span className="font-sans font-medium tracking-[-0.01em] text-[#FF7369]">
                      Active signal · Port 443
                    </span>
                    <GripVertical className="h-3.5 w-3.5 text-[#6E6D6A]" />
                  </div>
                  {activeSignalWorkload ? (
                    <>
                      <div className="mt-2 truncate font-sans text-[12.5px] font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                        {activeSignalWorkload.name}
                      </div>
                      <div className="mt-1 flex items-center gap-1.5 text-xs text-[#9B9A97]">
                        <Network className="h-3.5 w-3.5 shrink-0 text-[#FF7369]" />
                        <span
                          className={`truncate ${
                            activeSignalHost ? 'font-mono text-[11px] text-[#E6E6E5]' : 'font-sans'
                          }`}
                        >
                          {activeSignalHost
                            ? `${activeSignalHost}:443`
                            : formatKindLabel(activeSignalWorkload)}
                        </span>
                      </div>
                      <div className="mt-2 flex items-center justify-between border-t border-white/[0.08] pt-2 text-[11px] text-[#9B9A97]">
                        <span className="inline-flex items-center gap-1 text-[#FF7369]">
                          <EyeOff className="h-3 w-3" />
                          {activeSignalWorkload.app_insights_enabled
                            ? 'Telemetry on'
                            : 'App Insights off'}
                        </span>
                        <span className="font-sans font-semibold text-[#E6E6E5] tabular-nums">
                          {activeSignalWorkload.risk_level} · {activeSignalWorkload.risk_score}
                        </span>
                      </div>
                    </>
                  ) : (
                    <div className="mt-2.5 space-y-2">
                      <ShimmerLine className="h-4 w-36" />
                      <ShimmerLine className="h-3 w-28" />
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Phase-specific live causal showcase body */}
            <div className="relative z-10 mt-6">
              {!posture ? (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                  {[0, 1, 2].map((slot) => (
                    <div
                      key={slot}
                      className="space-y-2.5 rounded-2xl border border-white/[0.08] bg-[#202020] p-4"
                    >
                      <ShimmerLine className="h-3 w-24" />
                      <ShimmerLine className="h-4 w-40" />
                      <ShimmerLine className="h-3 w-full" />
                    </div>
                  ))}
                </div>
              ) : (
                <>
                  {activePhase === 0 && (
                    <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                      <div className="rounded-2xl border border-white/[0.08] bg-[#202020] p-4">
                        <div className="font-sans text-[11px] font-medium text-[#9B9A97]">
                          Subscription scope
                        </div>
                        <div className="mt-1.5 font-sans text-sm font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                          {posture.resource_group}
                        </div>
                        <p className="mt-1 text-xs leading-relaxed text-[#9B9A97]">
                          ARM Resource Graph inventoried{' '}
                          <span className="font-semibold text-[#E6E6E5] tabular-nums">
                            {posture.total_workloads}
                          </span>{' '}
                          AI workloads in{' '}
                          <span className="font-sans font-medium text-[#E6E6E5]">
                            {posture.location}
                          </span>{' '}
                          under one read-only principal.
                        </p>
                      </div>

                      {derived.rbacWorkload && (
                        <div className="rounded-2xl border border-[#FFA344]/25 bg-[#202020] p-4">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-sans text-[11px] font-medium text-[#FFA344]">
                              Identity blast radius
                            </span>
                            <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2 py-0.5 font-sans text-[10px] font-semibold text-[#FF7369] tabular-nums">
                              {derived.rbacWorkload.risk_level} · {derived.rbacWorkload.risk_score}
                            </span>
                          </div>
                          <div className="mt-1.5 truncate font-sans text-sm font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                            {derived.rbacWorkload.name}
                          </div>
                          <div className="mt-2 flex flex-wrap gap-1.5">
                            {(derived.rbacWorkload.managed_identity_roles || [])
                              .slice(0, 2)
                              .map((role, i) => (
                                <span
                                  key={`${role.role_name}-${i}`}
                                  className={`rounded-lg border px-2 py-0.5 text-[11px] font-medium ${
                                    role.is_privileged
                                      ? 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                                      : 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
                                  }`}
                                >
                                  {role.role_name}
                                </span>
                              ))}
                          </div>
                        </div>
                      )}

                      {derived.keyAuthWorkload && (
                        <div className="rounded-2xl border border-white/[0.08] bg-[#202020] p-4">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-sans text-[11px] font-medium text-[#9B9A97]">
                              Control plane check
                            </span>
                            <span className="rounded-full border border-[#FFA344]/25 bg-[#3F2A1D] px-2 py-0.5 font-sans text-[10px] font-semibold text-[#FFA344] tabular-nums">
                              {derived.keyAuthWorkload.risk_level} ·{' '}
                              {derived.keyAuthWorkload.risk_score}
                            </span>
                          </div>
                          <div className="mt-1.5 truncate font-sans text-sm font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                            {derived.keyAuthWorkload.name}
                          </div>
                          <p
                            className={`mt-1.5 text-[11px] text-[#E6E6E5] ${
                              derived.keyAuthWorkload.local_auth_enabled === true
                                ? 'font-mono'
                                : 'font-sans font-medium'
                            }`}
                          >
                            {derived.keyAuthWorkload.local_auth_enabled === true
                              ? 'disableLocalAuth: false'
                              : formatKindLabel(derived.keyAuthWorkload)}
                          </p>
                          <p className="mt-1 text-xs text-[#9B9A97]">
                            {derived.keyAuthWorkload.local_auth_enabled === true
                              ? 'Static API keys remain active alongside Entra ID tokens.'
                              : `${derived.keyAuthWorkload.discovery_sources?.join(' · ') || 'ARM inventory'}`}
                          </p>
                        </div>
                      )}
                    </div>
                  )}

                  {activePhase === 1 && (
                    <div className="rounded-2xl border border-white/[0.09] bg-[#202020] p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] pb-3">
                        <div className="flex items-center gap-2">
                          <Activity className="h-4 w-4 text-[#9A6DD7]" />
                          <span className="font-sans text-xs font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                            {derived.latestTrace ? (
                              <>
                                <span className="font-mono font-medium text-[#9B9A97]">
                                  {derived.latestTrace.conversation_id}
                                </span>{' '}
                                · {derived.agentWorkload?.name}
                              </>
                            ) : (
                              derived.agentWorkload?.name || 'Agent telemetry'
                            )}
                          </span>
                        </div>
                        {derived.latestTrace && (
                          <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2.5 py-0.5 font-sans text-[11px] font-medium text-[#FF7369] tabular-nums">
                            {derived.latestTrace.span_count} spans
                            {derived.latestTrace.is_runaway_loop ? ' · retry cascade' : ''}
                          </span>
                        )}
                      </div>

                      <div className="mt-4 flex flex-wrap items-center gap-2.5">
                        {derived.traceSteps.map((step, i) => (
                          <React.Fragment key={`${step.operation}-${step.title}-${i}`}>
                            <div
                              className={`rounded-xl border px-3 py-2 ${
                                step.isTool
                                  ? 'border-[#FF7369]/25 bg-[#2A1D1E]'
                                  : 'border-[#9A6DD7]/25 bg-[#252525]'
                              }`}
                            >
                              <div
                                className={`font-mono text-[10px] ${
                                  step.isTool ? 'text-[#FF7369]' : 'text-[#9A6DD7]'
                                }`}
                              >
                                {step.operation}
                              </div>
                              <div className="text-xs font-semibold text-[#F0F0EF]">{step.title}</div>
                              {step.meta && (
                                <div className="font-mono text-[10px] text-[#9B9A97]">
                                  {step.meta}
                                </div>
                              )}
                            </div>
                            {i < derived.traceSteps.length - 1 && (
                              <ArrowRight className="h-4 w-4 shrink-0 text-[#6E6D6A]" />
                            )}
                          </React.Fragment>
                        ))}
                      </div>
                    </div>
                  )}

                  {activePhase === 2 && (
                    <div className="rounded-2xl border border-white/[0.09] bg-[#202020] p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] pb-3">
                        <div className="flex items-center gap-2">
                          <ShieldAlert className="h-4 w-4 text-[#FF7369]" />
                          <span className="text-sm font-semibold text-[#F0F0EF]">
                            Egress correlated via VNet flow logs & TLS SNI
                          </span>
                        </div>
                        {derived.stealthWorkload && !derived.stealthWorkload.app_insights_enabled && (
                          <span className="rounded-full border border-[#FF7369]/25 bg-[#3D2222] px-2.5 py-0.5 font-sans text-[11px] font-medium text-[#FF7369]">
                            App Insights disabled on {derived.stealthWorkload.name}
                          </span>
                        )}
                      </div>

                      {derived.networkRows.length > 0 ? (
                        <div className="mt-3 overflow-x-auto rounded-xl border border-white/[0.08]">
                          <table className="w-full min-w-[560px] text-left text-xs">
                            <thead className="bg-[#161616]">
                              <tr className="border-b border-white/[0.08] text-[#9B9A97]">
                                <th className="px-3 py-2 font-medium">Workload</th>
                                <th className="px-3 py-2 font-medium">App Insights</th>
                                <th className="px-3 py-2 font-medium">Destination TLS SNI</th>
                                <th className="px-3 py-2 font-medium">Port</th>
                                <th className="px-3 py-2 font-medium">Log source</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-white/[0.06] bg-[#202020] font-sans text-xs text-[#E6E6E5]">
                              {derived.networkRows.map((row) => (
                                <tr key={row.workloadId}>
                                  <td className="px-3 py-2.5 font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                                    {row.workloadName}
                                  </td>
                                  <td
                                    className={`px-3 py-2.5 font-medium ${
                                      row.appInsightsEnabled ? 'text-[#4DAB9A]' : 'text-[#FF7369]'
                                    }`}
                                  >
                                    {row.appInsightsEnabled ? 'Enabled' : 'Disabled'}
                                  </td>
                                  <td className="px-3 py-2.5 font-mono text-[11.5px] font-semibold text-[#FF7369]">
                                    {row.tlsSni}
                                  </td>
                                  <td className="px-3 py-2.5 font-mono text-[11.5px] tabular-nums">
                                    {row.dstPort}
                                  </td>
                                  <td className="px-3 py-2.5 text-[#9B9A97]">{row.sourceTable}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      ) : (
                        <p className="mt-3 text-xs text-[#9B9A97]">
                          Zero unapproved port-443 external AI flows observed in this crawl.
                        </p>
                      )}
                    </div>
                  )}

                  {activePhase === 3 && (
                    <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
                      <div className="rounded-2xl border border-white/[0.09] bg-[#202020] p-4 lg:col-span-5">
                        <div className="flex items-center justify-between gap-2 text-xs font-semibold text-[#4DAB9A]">
                          <span className="inline-flex items-center gap-1.5">
                            <ShieldCheck className="h-4 w-4" />
                            <span>Framework controls mapped</span>
                          </span>
                          <span className="font-sans text-[11px] font-medium text-[#9B9A97] tabular-nums">
                            {derived.failingCount} findings
                          </span>
                        </div>
                        <div className="mt-3 flex flex-wrap gap-1.5 font-mono text-[11px]">
                          {derived.frameworkTags.map((tag) => (
                            <span
                              key={tag.label}
                              className={`rounded-lg border px-2 py-1 ${
                                tag.tone === 'rose'
                                  ? 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                                  : tag.tone === 'lavender'
                                    ? 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]'
                                    : 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
                              }`}
                            >
                              {tag.label}
                            </span>
                          ))}
                        </div>
                      </div>

                      <div className="rounded-2xl border border-white/[0.09] bg-[#161616] p-4 text-[#E6E6E5] lg:col-span-7">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2 font-sans text-[11px] font-medium text-[#4DAB9A]">
                            <Terminal className="h-3.5 w-3.5" />
                            <span>
                              {derived.cliFinding
                                ? `Scoped Azure CLI fix · ${derived.cliFinding.workloadName}`
                                : 'Scoped Azure CLI fix'}
                            </span>
                          </div>
                          {derived.cliFinding?.remediation_cli && (
                            <button
                              type="button"
                              onClick={handleCopyCli}
                              className="inline-flex items-center gap-1 rounded-lg border border-white/[0.10] bg-[#252525] px-2.5 py-1 text-[11px] font-medium text-[#E6E6E5] transition hover:bg-[#2F2F2F]"
                            >
                              {copiedCli ? (
                                <>
                                  <Check className="h-3 w-3 text-[#4DAB9A]" />
                                  <span>Copied</span>
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3" />
                                  <span>Copy az command</span>
                                </>
                              )}
                            </button>
                          )}
                        </div>
                        <pre className="mt-2.5 overflow-x-auto font-mono text-[11.5px] leading-relaxed text-[#E6E6E5]">
                          <code>
                            {derived.cliFinding?.remediation_cli ||
                              'No failing CLI remediations queued in the current posture.'}
                          </code>
                        </pre>
                      </div>
                    </div>
                  )}
                </>
              )}

              <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
                <span className="text-xs text-[#9B9A97]">
                  {posture ? (
                    <>
                      Live data hydrated from{' '}
                      <span className="font-sans font-medium text-[#E6E6E5]">
                        {posture.resource_group}
                      </span>{' '}
                      telemetry.
                    </>
                  ) : (
                    'Waiting for live Azure Reader crawl…'
                  )}
                </span>
                <button
                  type="button"
                  onClick={() => onEnterStudio(inspectTargetTab, inspectTargetWorkloadId)}
                  className="landing-cta-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold"
                >
                  <span>
                    {activePhase === 0
                      ? 'Open Discovery Topology'
                      : activePhase === 1
                        ? 'Inspect Agent Spans in X-Ray'
                        : activePhase === 2
                          ? 'Inspect Port-443 Flows in X-Ray'
                          : 'Open MITRE & OWASP Matrix'}
                  </span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
