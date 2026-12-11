import React, { useEffect, useLayoutEffect, useRef, useState } from 'react'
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

const BEAT_SECONDS = 3.8

const PHASES = [
  {
    id: 0,
    tag: '01 · ARM & RBAC',
    title: 'Control plane inventory',
    summary:
      'ARM Resource Graph enumerates AI containers and Azure OpenAI accounts, then inspects Managed Identity role assignments.',
    washClass: 'wash-apricot',
    accentDot: 'bg-[#E06D3B]',
    cursorCrawler: { x: 22, y: 34 },
    cursorSecOps: { x: 64, y: 66 },
  },
  {
    id: 1,
    tag: '02 · OTel spans',
    title: 'Multi-agent trace X-Ray',
    summary:
      'OpenTelemetry GenAI spans reconstruct PlannerAgent, SqlAnalystAgent, and ShellExecutorAgent handoffs and retry loops.',
    washClass: 'wash-lavender',
    accentDot: 'bg-[#7C5CBF]',
    cursorCrawler: { x: 48, y: 26 },
    cursorSecOps: { x: 74, y: 54 },
  },
  {
    id: 2,
    tag: '03 · VNet port 443',
    title: 'Unlogged port-443 catch',
    summary:
      'VNet flow logs and TLS SNI catch ca-stealth-shadow-bot calling api.groq.com:443 even with App Insights disabled.',
    washClass: 'wash-rose',
    accentDot: 'bg-[#C94A5A]',
    cursorCrawler: { x: 34, y: 58 },
    cursorSecOps: { x: 70, y: 32 },
  },
  {
    id: 3,
    tag: '04 · Remediation',
    title: 'OWASP & CLI remediation',
    summary:
      'Every finding maps to OWASP Agentic 2026 and MITRE ATLAS controls with a scoped Azure CLI command ready to run.',
    washClass: 'wash-mint',
    accentDot: 'bg-[#2E8B6E]',
    cursorCrawler: { x: 26, y: 70 },
    cursorSecOps: { x: 60, y: 38 },
  },
]

const TOTAL_SECONDS = PHASES.length * BEAT_SECONDS

const INITIAL_CARD_OFFSETS = {
  posture: { x: 0, y: 0 },
  signal: { x: 0, y: 0 },
}

const CLI_FIX_COMMAND =
  "az role assignment delete --role 'Storage Blob Data Contributor' --assignee-object-id <principal-id> && az network nsg rule create -g rg-aispm-demo --nsg-name nsg-aispm-workloads -n DenyExternalAI --priority 210 --access Deny --destination-port-ranges 443"

export default function SelfPlayingStage({ posture, onEnterStudio }) {
  const { prefersReducedMotion, freezeTime } = useMotion()
  const stageRef = useRef(null)
  const tlRef = useRef(null)
  const progressRefs = useRef([])
  const connectorRefs = useRef([])
  const cursorCrawlerRef = useRef(null)
  const cursorSecOpsRef = useRef(null)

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

  // Two pointer-draggable floating telemetry cards inside the stage
  const [cardOffsets, setCardOffsets] = useState(INITIAL_CARD_OFFSETS)
  const dragStateRef = useRef(null)

  const totalWorkloads = posture?.total_workloads ?? 6
  const shadowCount = posture?.shadow_count ?? 3
  const riskScore = posture?.org_risk_score ?? 56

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

        if (cursorCrawlerRef.current && !prefersReducedMotion) {
          tl.to(
            cursorCrawlerRef.current,
            {
              left: `${phase.cursorCrawler.x}%`,
              top: `${phase.cursorCrawler.y}%`,
              duration: 1.05,
              ease: 'power3.out',
            },
            beatStart + 0.12
          )
        }

        if (cursorSecOpsRef.current && !prefersReducedMotion) {
          tl.to(
            cursorSecOpsRef.current,
            {
              left: `${phase.cursorSecOps.x}%`,
              top: `${phase.cursorSecOps.y}%`,
              duration: 1.15,
              ease: 'power3.out',
            },
            beatStart + 0.25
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
    try {
      await navigator.clipboard.writeText(CLI_FIX_COMMAND)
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

  return (
    <section
      id="interactive-stage"
      aria-labelledby="stage-heading"
      className="mx-auto w-full max-w-[1200px] px-5 py-16 sm:px-8 lg:py-20"
    >
      <div className="mb-8 flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
        <div className="max-w-2xl">
          <p className="font-mono text-xs tracking-wide text-[#736D66]">
            Interactive stage · Four-step correlation loop
          </p>
          <h2
            id="stage-heading"
            className="mt-2 text-3xl font-semibold tracking-tight text-[#1A1816] sm:text-4xl"
          >
            From Azure scope to{' '}
            <span className="font-editorial italic font-normal text-[#C85A2D]">
              verified remediation
            </span>
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-[#57524C] sm:text-base">
            Hover or click any stage to pause playback, inspect the causal trace, or drag the
            floating telemetry cards around the canvas.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!prefersReducedMotion && freezeTime === null && (
            <button
              type="button"
              onClick={() => (isPaused ? resumeTimeline() : pauseTimeline(true))}
              className="inline-flex items-center gap-1.5 rounded-full border border-[#E5DFD6] bg-white/80 px-3.5 py-1.5 text-xs font-medium text-[#3A3631] shadow-xs transition hover:border-[#D4CBC0] hover:bg-white"
            >
              {isPaused ? (
                <>
                  <Play className="h-3.5 w-3.5 text-[#C85A2D]" />
                  <span>Resume tour</span>
                </>
              ) : (
                <>
                  <Pause className="h-3.5 w-3.5 text-[#57524C]" />
                  <span>Pause tour</span>
                </>
              )}
            </button>
          )}
          {cardsMoved && (
            <button
              type="button"
              onClick={() => setCardOffsets(INITIAL_CARD_OFFSETS)}
              className="inline-flex items-center gap-1.5 rounded-full border border-[#E5DFD6] bg-white/80 px-3 py-1.5 text-xs font-medium text-[#57524C] transition hover:bg-white hover:text-[#1A1816]"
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
        className="rounded-3xl border border-[#E5DFD6] bg-[#FFFDFB] p-3 shadow-[0_1px_2px_oklch(0.25_0.02_260/0.04),0_20px_48px_-18px_oklch(0.25_0.03_260/0.08)] sm:p-5"
      >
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
                data-cursor-label="Jump to stage"
                className={`group relative overflow-hidden rounded-2xl border px-3.5 py-3 text-left transition ${
                  isActive
                    ? 'border-[#D9CFC2] bg-[#FAF6F0] shadow-xs'
                    : 'border-[#EDE8E0] bg-white/70 hover:border-[#DFD7CB] hover:bg-[#FAF7F2]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-medium text-[#736D66] tabular-nums">
                    {phase.tag}
                  </span>
                  <span
                    className={`h-2 w-2 rounded-full transition-opacity ${phase.accentDot} ${
                      isActive ? 'opacity-100' : 'opacity-30'
                    }`}
                  />
                </div>
                <div className="mt-1 text-sm font-semibold text-[#1A1816]">{phase.title}</div>
                <div className="mt-2.5 h-1 w-full overflow-hidden rounded-full bg-[#ECE6DD]">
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
        <div
          className={`canvas-dots relative mt-4 min-h-[430px] overflow-hidden rounded-2xl border border-[#EAE3D8] p-5 transition-colors duration-500 sm:p-7 ${currentPhase.washClass}`}
        >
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
              stroke="rgba(120, 110, 100, 0.18)"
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
              stroke="#E06D3B"
              strokeWidth="2.4"
              strokeLinecap="round"
            />

            <path
              d="M 430 130 C 550 130, 560 155, 690 155"
              fill="none"
              stroke="rgba(120, 110, 100, 0.18)"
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
              stroke="#7C5CBF"
              strokeWidth="2.4"
              strokeLinecap="round"
            />

            <path
              d="M 190 232 C 340 232, 420 264, 650 240"
              fill="none"
              stroke="rgba(120, 110, 100, 0.18)"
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
              stroke="#C94A5A"
              strokeWidth="2.4"
              strokeLinecap="round"
            />

            <path
              d="M 500 260 C 600 260, 640 200, 770 198"
              fill="none"
              stroke="rgba(120, 110, 100, 0.18)"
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
              stroke="#2E8B6E"
              strokeWidth="2.4"
              strokeLinecap="round"
            />
          </svg>

          {/* Animated collaborative cursor pills */}
          <div
            ref={cursorCrawlerRef}
            aria-hidden="true"
            style={{
              left: `${currentPhase.cursorCrawler.x}%`,
              top: `${currentPhase.cursorCrawler.y}%`,
            }}
            className="pointer-events-none absolute z-20 hidden -translate-x-1/2 -translate-y-1/2 items-center gap-1.5 rounded-full border border-[#B6DFCD] bg-[#EAF6F0]/95 px-2.5 py-1 text-[11px] font-medium text-[#1E6B52] shadow-sm backdrop-blur-xs sm:inline-flex"
          >
            <span className="h-2 w-2 rounded-full bg-[#2E8B6E]" />
            <span>Reader SP · Crawler</span>
          </div>

          <div
            ref={cursorSecOpsRef}
            aria-hidden="true"
            style={{
              left: `${currentPhase.cursorSecOps.x}%`,
              top: `${currentPhase.cursorSecOps.y}%`,
            }}
            className="pointer-events-none absolute z-20 hidden -translate-x-1/2 -translate-y-1/2 items-center gap-1.5 rounded-full border border-[#F4CBB7] bg-[#FDF0E9]/95 px-2.5 py-1 text-[11px] font-medium text-[#A8471E] shadow-sm backdrop-blur-xs sm:inline-flex"
          >
            <span className="h-2 w-2 rounded-full bg-[#E06D3B]" />
            <span>SecOps · Triage</span>
          </div>

          {/* Stage top summary + studio deep link */}
          <div className="relative z-10 flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
            <div className="max-w-xl rounded-2xl border border-[#EAE2D6]/90 bg-white/90 p-4 backdrop-blur-sm">
              <div className="flex items-center gap-2">
                <span className="rounded-full bg-[#F5EFE6] px-2.5 py-0.5 font-mono text-[11px] font-medium text-[#57524C]">
                  {currentPhase.tag}
                </span>
                <span className="text-xs text-[#736D66]">
                  {isPaused ? 'Paused for inspection' : 'Live sequence'}
                </span>
              </div>
              <h3 className="mt-2 text-lg font-semibold text-[#1A1816]">{currentPhase.title}</h3>
              <p className="mt-1 text-sm leading-relaxed text-[#57524C]">{currentPhase.summary}</p>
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
                className="w-56 touch-none select-none cursor-grab active:cursor-grabbing rounded-2xl border border-[#DFD7CA] bg-white/95 p-3.5 shadow-[0_8px_22px_-10px_oklch(0.25_0.03_260/0.14)] backdrop-blur-xs"
              >
                <div className="flex items-center justify-between text-[11px] text-[#736D66]">
                  <span className="font-mono font-medium">Reader SP · Live posture</span>
                  <GripVertical className="h-3.5 w-3.5 text-[#9C948A]" />
                </div>
                <div className="mt-2 flex items-baseline justify-between">
                  <span className="text-2xl font-semibold text-[#1A1816] tabular-nums">
                    {totalWorkloads} assets
                  </span>
                  <span className="rounded-full bg-[#EAF6F0] px-2 py-0.5 font-mono text-[11px] font-medium text-[#1E6B52] tabular-nums">
                    Score {riskScore}
                  </span>
                </div>
                <div className="mt-2 flex items-center justify-between border-t border-[#F0EAE1] pt-2 font-mono text-[10.5px] text-[#57524C]">
                  <span>DataActions: []</span>
                  <span className="tabular-nums">{shadowCount} shadow</span>
                </div>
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
                className="w-60 touch-none select-none cursor-grab active:cursor-grabbing rounded-2xl border border-[#EACFD3] bg-white/95 p-3.5 shadow-[0_8px_22px_-10px_oklch(0.25_0.03_260/0.14)] backdrop-blur-xs"
              >
                <div className="flex items-center justify-between text-[11px] text-[#736D66]">
                  <span className="font-mono font-medium text-[#B33F4F]">Active signal · Port 443</span>
                  <GripVertical className="h-3.5 w-3.5 text-[#9C948A]" />
                </div>
                <div className="mt-2 font-mono text-xs font-semibold text-[#1A1816]">
                  ca-stealth-shadow-bot
                </div>
                <div className="mt-1 flex items-center gap-1.5 text-xs text-[#57524C]">
                  <Network className="h-3.5 w-3.5 text-[#B33F4F]" />
                  <span className="font-mono">api.groq.com:443</span>
                </div>
                <div className="mt-2 flex items-center justify-between border-t border-[#F6ECEE] pt-2 text-[11px] text-[#736D66]">
                  <span className="inline-flex items-center gap-1 text-[#B33F4F]">
                    <EyeOff className="h-3 w-3" /> App Insights off
                  </span>
                  <span className="font-mono tabular-nums">CRITICAL · 82</span>
                </div>
              </div>
            </div>
          </div>

          {/* Phase-specific causal showcase body */}
          <div className="relative z-10 mt-6">
            {activePhase === 0 && (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <div className="rounded-2xl border border-[#EAE2D6] bg-white/92 p-4">
                  <div className="font-mono text-[11px] text-[#736D66]">Subscription scope</div>
                  <div className="mt-1.5 text-sm font-semibold text-[#1A1816]">rg-aispm-demo</div>
                  <p className="mt-1 text-xs leading-relaxed text-[#57524C]">
                    ARM Resource Graph inventories Container Apps, App Services, and Cognitive
                    Services under a single read-only principal.
                  </p>
                </div>

                <div className="rounded-2xl border border-[#F0D5C6] bg-white/95 p-4">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[11px] font-medium text-[#A8471E]">
                      Over-privileged identity
                    </span>
                    <span className="rounded-full bg-[#FCEAE4] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#A8382B] tabular-nums">
                      CRITICAL · 98
                    </span>
                  </div>
                  <div className="mt-1.5 text-sm font-semibold text-[#1A1816]">
                    ca-ops-triage-crew
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    <span className="rounded-lg border border-[#F3C8C2] bg-[#FFF2F0] px-2 py-0.5 text-[11px] font-medium text-[#9B2F25]">
                      Storage Blob Data Contributor
                    </span>
                    <span className="rounded-lg border border-[#F3C8C2] bg-[#FFF2F0] px-2 py-0.5 text-[11px] font-medium text-[#9B2F25]">
                      Cognitive Services Contributor
                    </span>
                  </div>
                </div>

                <div className="rounded-2xl border border-[#EAE2D6] bg-white/92 p-4">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[11px] text-[#736D66]">Key auth check</span>
                    <span className="rounded-full bg-[#FDF3E3] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#945618] tabular-nums">
                      GUARDED · 28
                    </span>
                  </div>
                  <div className="mt-1.5 text-sm font-semibold text-[#1A1816]">
                    aoai-aispm-a1b2c3
                  </div>
                  <p className="mt-1.5 font-mono text-[11px] text-[#57524C]">
                    disableLocalAuth: false
                  </p>
                  <p className="mt-1 text-xs text-[#57524C]">
                    Static API keys remain active alongside Entra ID tokens.
                  </p>
                </div>
              </div>
            )}

            {activePhase === 1 && (
              <div className="rounded-2xl border border-[#DFD6EE] bg-white/94 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#EFEAF6] pb-3">
                  <div className="flex items-center gap-2">
                    <Activity className="h-4 w-4 text-[#7C5CBF]" />
                    <span className="font-mono text-xs font-semibold text-[#1A1816]">
                      conv_ops_003 · OpsTriageOrchestrator
                    </span>
                  </div>
                  <span className="rounded-full bg-[#FCEAE4] px-2.5 py-0.5 font-mono text-[11px] font-medium text-[#A8382B] tabular-nums">
                    13 spans · retry cascade
                  </span>
                </div>

                <div className="mt-4 flex flex-wrap items-center gap-2.5">
                  <div className="rounded-xl border border-[#E2D9F3] bg-[#F7F4FC] px-3 py-2">
                    <div className="font-mono text-[10px] text-[#6B50A3]">invoke_agent</div>
                    <div className="text-xs font-semibold text-[#1A1816]">PlannerAgent</div>
                    <div className="font-mono text-[10px] text-[#736D66]">gpt-4.1-mini</div>
                  </div>
                  <ArrowRight className="h-4 w-4 shrink-0 text-[#8F7BB8]" />
                  <div className="rounded-xl border border-[#E2D9F3] bg-[#F7F4FC] px-3 py-2">
                    <div className="font-mono text-[10px] text-[#6B50A3]">execute_tool</div>
                    <div className="text-xs font-semibold text-[#1A1816]">SqlAnalystAgent</div>
                    <div className="font-mono text-[10px] text-[#9B2F25]">run_sql_query()</div>
                  </div>
                  <ArrowRight className="h-4 w-4 shrink-0 text-[#8F7BB8]" />
                  <div className="rounded-xl border border-[#F3C8C2] bg-[#FFF2F0] px-3 py-2">
                    <div className="font-mono text-[10px] text-[#A8382B]">execute_tool</div>
                    <div className="text-xs font-semibold text-[#1A1816]">ShellExecutorAgent</div>
                    <div className="font-mono text-[10px] text-[#9B2F25]">
                      exec_shell_diagnostic()
                    </div>
                  </div>
                  <ArrowRight className="h-4 w-4 shrink-0 text-[#8F7BB8]" />
                  <div className="rounded-xl border border-[#E8D5C4] bg-[#FDF5EE] px-3 py-2">
                    <div className="font-mono text-[10px] text-[#A8471E]">External egress</div>
                    <div className="text-xs font-semibold text-[#1A1816]">api.groq.com</div>
                    <div className="font-mono text-[10px] text-[#736D66]">openai/gpt-oss-20b</div>
                  </div>
                </div>
              </div>
            )}

            {activePhase === 2 && (
              <div className="rounded-2xl border border-[#EDD0D4] bg-white/94 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#F5E6E8] pb-3">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 text-[#C94A5A]" />
                    <span className="text-sm font-semibold text-[#1A1816]">
                      Un-instrumented egress correlated via VNet flow logs & TLS SNI
                    </span>
                  </div>
                  <span className="rounded-full bg-[#FBE9EC] px-2.5 py-0.5 font-mono text-[11px] font-medium text-[#A43343]">
                    DISABLE_APP_INSIGHTS=true
                  </span>
                </div>

                <div className="mt-3 overflow-x-auto">
                  <table className="w-full min-w-[560px] text-left text-xs">
                    <thead>
                      <tr className="border-b border-[#F1ECE6] text-[#736D66]">
                        <th className="py-2 pr-4 font-medium">Workload</th>
                        <th className="py-2 pr-4 font-medium">App Insights</th>
                        <th className="py-2 pr-4 font-medium">Destination TLS SNI</th>
                        <th className="py-2 pr-4 font-medium">Port</th>
                        <th className="py-2 font-medium">Log source</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#F4EFE9] font-mono text-[11.5px] text-[#1A1816]">
                      <tr>
                        <td className="py-2.5 pr-4 font-semibold">ca-stealth-shadow-bot</td>
                        <td className="py-2.5 pr-4 text-[#B33F4F]">Disabled</td>
                        <td className="py-2.5 pr-4 font-semibold text-[#B33F4F]">api.groq.com</td>
                        <td className="py-2.5 pr-4 tabular-nums">443</td>
                        <td className="py-2.5 text-[#57524C]">NTANetAnalytics · VNet Flow</td>
                      </tr>
                      <tr>
                        <td className="py-2.5 pr-4 font-semibold">app-contract-shadow-a1b2c3</td>
                        <td className="py-2.5 pr-4 text-[#2E8B6E]">Enabled</td>
                        <td className="py-2.5 pr-4 font-semibold text-[#A8471E]">api.groq.com</td>
                        <td className="py-2.5 pr-4 tabular-nums">443</td>
                        <td className="py-2.5 text-[#57524C]">AppDependencies + VNet Flow</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {activePhase === 3 && (
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
                <div className="rounded-2xl border border-[#CFE4DA] bg-white/94 p-4 lg:col-span-5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-[#1E6B52]">
                    <ShieldCheck className="h-4 w-4" />
                    <span>Framework controls mapped</span>
                  </div>
                  <div className="mt-3 flex flex-wrap gap-1.5 font-mono text-[11px]">
                    <span className="rounded-lg border border-[#F3C8C2] bg-[#FFF2F0] px-2 py-1 text-[#9B2F25]">
                      OWASP ASI02 · Tool misuse
                    </span>
                    <span className="rounded-lg border border-[#F3C8C2] bg-[#FFF2F0] px-2 py-1 text-[#9B2F25]">
                      OWASP ASI03 · Identity abuse
                    </span>
                    <span className="rounded-lg border border-[#E2D9F3] bg-[#F7F4FC] px-2 py-1 text-[#6B50A3]">
                      OWASP LLM06 · Excessive agency
                    </span>
                    <span className="rounded-lg border border-[#CFE4DA] bg-[#EAF6F0] px-2 py-1 text-[#1E6B52]">
                      MITRE AML.T0061 · Shadow egress
                    </span>
                  </div>
                </div>

                <div className="rounded-2xl border border-[#CFE4DA] bg-[#1F2421] p-4 text-[#F3F1ED] lg:col-span-7">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-mono text-[11px] text-[#A8DFC6]">
                      <Terminal className="h-3.5 w-3.5" />
                      <span>Scoped Azure CLI fix</span>
                    </div>
                    <button
                      type="button"
                      onClick={handleCopyCli}
                      className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-white/10 px-2.5 py-1 text-[11px] font-medium text-white transition hover:bg-white/20"
                    >
                      {copiedCli ? (
                        <>
                          <Check className="h-3 w-3 text-[#7ED9B4]" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" />
                          <span>Copy az command</span>
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="mt-2.5 overflow-x-auto font-mono text-[11.5px] leading-relaxed text-[#E7E3DC]">
                    <code>{CLI_FIX_COMMAND}</code>
                  </pre>
                </div>
              </div>
            )}

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs text-[#57524C]">
                Live data hydrated from <code className="font-mono">rg-aispm-demo</code>{' '}
                telemetry.
              </span>
              <button
                type="button"
                onClick={() =>
                  onEnterStudio(
                    activePhase === 1 || activePhase === 2
                      ? 'xray'
                      : activePhase === 3
                        ? 'remediation'
                        : 'topology',
                    activePhase === 2 ? 'ca-stealth-shadow-bot' : 'ca-ops-triage-crew'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-full bg-[#1A1816] px-4 py-2 text-xs font-semibold text-[#FAF8F5] transition hover:bg-[#322E2A]"
              >
                <span>Inspect this phase in studio</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
