import React, { useLayoutEffect, useRef, useState } from 'react';
import gsap from 'gsap';
import {
  ArrowDown,
  ArrowRight,
  Check,
  Copy,
  EyeOff,
  GripVertical,
  Pause,
  Play,
  RotateCcw,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { KineticText, useMotion } from '../../motion/MotionProvider';
import { ServiceTile } from './ServiceBrandIcons';

const BEAT_SECONDS = 4.0;

const PHASES = [
  {
    id: 0,
    tabLabel: '01 Cloud & RBAC',
    spotlightTitle: '01 · Cloud & Identity Inventory',
    sourceTitle: 'Entra & Resource Graph',
    sourceSubtitle: 'ARM inventory & RBAC scopes',
    serviceId: 'entra-id',
    accentColor: '#FFA344',
    accentDot: 'bg-[#FFA344]',
    activeBorder: 'border-[#FFA344]/40',
    outcomeSeverity: 'HIGH',
    outcomeBadgeClass: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
    outcomeServiceId: 'azure-openai',
    outcomeTitle: 'Over-privileged identity & local keys',
    outcomeSummary:
      'Flags Contributor RBAC bindings on agent containers alongside static API key auth.',
    targetTab: 'topology',
  },
  {
    id: 1,
    tabLabel: '02 Agent Runtime',
    spotlightTitle: '02 · Multi-Agent & Tool X-Ray',
    sourceTitle: 'OpenTelemetry GenAI',
    sourceSubtitle: 'Handoffs, tool args & loops',
    serviceId: 'otel',
    accentColor: '#9A6DD7',
    accentDot: 'bg-[#9A6DD7]',
    activeBorder: 'border-[#9A6DD7]/40',
    outcomeSeverity: 'CRITICAL',
    outcomeBadgeClass: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
    outcomeServiceId: 'langgraph',
    outcomeTitle: 'Unapproved shell & billing tools',
    outcomeSummary:
      'Reconstructs multi-agent handoff chains, exposed PII arguments, and retry cascades.',
    targetTab: 'xray',
  },
  {
    id: 2,
    tabLabel: '03 Shadow TLS :443',
    spotlightTitle: '03 · Unmonitored Shadow AI Catch',
    sourceTitle: 'VNet Port-443 TLS SNI',
    sourceSubtitle: 'Encrypted external inference',
    serviceId: 'vnet-tls',
    accentColor: '#FF7369',
    accentDot: 'bg-[#FF7369]',
    activeBorder: 'border-[#FF7369]/40',
    outcomeSeverity: 'CRITICAL',
    outcomeBadgeClass: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
    outcomeServiceId: 'groq',
    outcomeTitle: 'Unlogged external AI egress',
    outcomeSummary:
      'Detects outbound port-443 SNI calls to unapproved LLM providers even with telemetry off.',
    targetTab: 'xray',
  },
  {
    id: 3,
    tabLabel: '04 OWASP & CLI Fix',
    spotlightTitle: '04 · Benchmark & Scoped CLI Fix',
    sourceTitle: 'OWASP & MITRE Policy',
    sourceSubtitle: 'Agentic, LLM & ATLAS mapping',
    serviceId: 'owasp-mitre',
    accentColor: '#4DAB9A',
    accentDot: 'bg-[#4DAB9A]',
    activeBorder: 'border-[#4DAB9A]/40',
    outcomeSeverity: 'REMEDIATE',
    outcomeBadgeClass: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]',
    outcomeServiceId: 'owasp-mitre',
    outcomeTitle: 'Copyable least-privilege CLI',
    outcomeSummary:
      'Maps every control breach to OWASP Agentic 2026 & MITRE ATLAS with scoped Azure CLI fixes.',
    targetTab: 'benchmarks',
  },
];

const TOTAL_SECONDS = PHASES.length * BEAT_SECONDS;

const INITIAL_CARD_OFFSETS = {
  guarantee: { x: 0, y: 0 },
  outcome: { x: 0, y: 0 },
};

const REMEDIATION_SNIPPET =
  'az role assignment delete --role "Storage Blob Data Contributor"\n' +
  'az cognitiveservices account update --disable-local-auth true';

export default function SelfPlayingStage({
  posture,
  onEnterStudio,
  id = 'correlation',
}) {
  const { prefersReducedMotion, freezeTime } = useMotion();
  const stageRef = useRef(null);
  const tlRef = useRef(null);
  const progressRefs = useRef([]);

  const initialPhase = (() => {
    if (typeof window === 'undefined') return 0;
    const params = new URLSearchParams(window.location.search);
    const phaseParam = Number.parseInt(params.get('phase') ?? '', 10);
    if (!Number.isNaN(phaseParam) && phaseParam >= 0 && phaseParam < PHASES.length) {
      return phaseParam;
    }
    return 0;
  })();

  const [activePhase, setActivePhase] = useState(initialPhase);
  const [isPaused, setIsPaused] = useState(
    () => prefersReducedMotion || freezeTime !== null
  );
  const [userLockedPause, setUserLockedPause] = useState(false);
  const [copiedCli, setCopiedCli] = useState(false);

  const [cardOffsets, setCardOffsets] = useState(INITIAL_CARD_OFFSETS);
  const dragStateRef = useRef(null);

  useLayoutEffect(() => {
    const root = stageRef.current;
    if (!root) return;

    const ctx = gsap.context(() => {
      const tl = gsap.timeline({
        repeat: prefersReducedMotion || freezeTime !== null ? 0 : -1,
        paused: prefersReducedMotion || freezeTime !== null,
      });

      PHASES.forEach((phase, index) => {
        const beatStart = index * BEAT_SECONDS;
        const fillEl = progressRefs.current[index];

        tl.call(
          () => {
            setActivePhase(index);
          },
          [],
          beatStart
        );

        if (fillEl) {
          tl.set(fillEl, { scaleX: 0, transformOrigin: 'left center' }, beatStart);
          tl.to(
            fillEl,
            {
              scaleX: 1,
              duration: BEAT_SECONDS,
              ease: 'none',
            },
            beatStart
          );
        }
      });

      tlRef.current = tl;

      if (freezeTime !== null && Number.isFinite(freezeTime)) {
        const clamped = ((freezeTime % TOTAL_SECONDS) + TOTAL_SECONDS) % TOTAL_SECONDS;
        const phaseAtT = Math.min(
          PHASES.length - 1,
          Math.floor(clamped / BEAT_SECONDS)
        );
        tl.seek(clamped, false);
        tl.pause();
        setActivePhase(phaseAtT);
        setIsPaused(true);
        if (typeof window !== 'undefined') {
          window.__ready = true;
        }
      } else if (prefersReducedMotion) {
        tl.seek(initialPhase * BEAT_SECONDS + 0.4, false);
        tl.pause();
        setIsPaused(true);
      } else if (initialPhase > 0) {
        tl.seek(initialPhase * BEAT_SECONDS + 0.15, false);
        tl.play();
      } else {
        tl.play();
      }
    }, stageRef);

    return () => {
      ctx.revert();
      tlRef.current = null;
    };
  }, [prefersReducedMotion, freezeTime, initialPhase]);

  const pauseTimeline = (lock = false) => {
    if (tlRef.current) tlRef.current.pause();
    setIsPaused(true);
    if (lock) setUserLockedPause(true);
  };

  const resumeTimeline = () => {
    if (prefersReducedMotion || freezeTime !== null) return;
    setUserLockedPause(false);
    setIsPaused(false);
    if (tlRef.current) tlRef.current.play();
  };

  const handlePhaseSelect = (index) => {
    setActivePhase(index);
    if (tlRef.current) {
      tlRef.current.seek(index * BEAT_SECONDS + 0.45, false);
      tlRef.current.pause();
    }
    setIsPaused(true);
    setUserLockedPause(true);
  };

  const handleStageMouseEnter = () => {
    if (!prefersReducedMotion && freezeTime === null) {
      pauseTimeline(false);
    }
  };

  const handleStageMouseLeave = () => {
    if (!prefersReducedMotion && freezeTime === null && !userLockedPause) {
      resumeTimeline();
    }
  };

  const handleCopyCli = async () => {
    try {
      await navigator.clipboard.writeText(REMEDIATION_SNIPPET);
      setCopiedCli(true);
      window.setTimeout(() => setCopiedCli(false), 1800);
    } catch {
      setCopiedCli(true);
      window.setTimeout(() => setCopiedCli(false), 1800);
    }
  };

  const handleCardPointerDown = (key, event) => {
    if (event.button !== 0 && event.pointerType === 'mouse') return;
    event.currentTarget.setPointerCapture(event.pointerId);
    dragStateRef.current = {
      key,
      pointerId: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      originX: cardOffsets[key].x,
      originY: cardOffsets[key].y,
    };
    pauseTimeline(true);
  };

  const handleCardPointerMove = (key, event) => {
    const drag = dragStateRef.current;
    if (!drag || drag.key !== key || drag.pointerId !== event.pointerId) return;
    const dx = Math.max(-140, Math.min(140, drag.originX + (event.clientX - drag.startX)));
    const dy = Math.max(-90, Math.min(90, drag.originY + (event.clientY - drag.startY)));
    setCardOffsets((prev) => ({
      ...prev,
      [key]: { x: dx, y: dy },
    }));
  };

  const handleCardPointerUp = (key, event) => {
    const drag = dragStateRef.current;
    if (!drag || drag.key !== key || drag.pointerId !== event.pointerId) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    dragStateRef.current = null;
  };

  const cardsMoved =
    cardOffsets.guarantee.x !== 0 ||
    cardOffsets.guarantee.y !== 0 ||
    cardOffsets.outcome.x !== 0 ||
    cardOffsets.outcome.y !== 0;

  const currentPhase = PHASES[activePhase] || PHASES[0];
  const liveWorkloadTotal = posture?.total_workloads;

  return (
    <section
      id={id}
      aria-labelledby="stage-heading"
      className="mx-auto w-full max-w-[1200px] px-5 py-14 sm:px-8 lg:py-20"
    >
      <div className="mb-6 flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
        <div className="max-w-2xl">
          <p className="font-sans text-xs font-medium tracking-[-0.01em] text-[#9B9A97]">
            Continuous correlation engine · Agentless pipeline
          </p>
          <KineticText
            as="h2"
            text="From cloud discovery to"
            accentText="verified guardrails"
            className="font-display mt-1.5 text-2xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-3xl"
          />
          <p className="mt-1.5 text-sm leading-relaxed text-[#9B9A97]">
            TangySauce links cloud resource inventory, runtime OpenTelemetry agent traces, and
            encrypted port-443 network flows into one continuous posture loop.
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
                  <span>Resume sequence</span>
                </>
              ) : (
                <>
                  <Pause className="h-3.5 w-3.5 text-[#9B9A97]" />
                  <span>Pause sequence</span>
                </>
              )}
            </button>
          )}
          <button
            type="button"
            onClick={() => setCardOffsets(INITIAL_CARD_OFFSETS)}
            disabled={!cardsMoved}
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-medium transition ${
              cardsMoved
                ? 'border-white/[0.12] bg-[#252525] text-[#E6E6E5] hover:bg-[#2F2F2F]'
                : 'border-white/[0.06] bg-[#1D1D1D] text-[#6E6D6A] opacity-65'
            }`}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset cards</span>
          </button>
        </div>
      </div>

      <div
        ref={stageRef}
        onMouseEnter={handleStageMouseEnter}
        onMouseLeave={handleStageMouseLeave}
        onFocusCapture={() => {
          if (!prefersReducedMotion && freezeTime === null) pauseTimeline(false);
        }}
        className="studio-card overflow-hidden rounded-3xl"
      >
        {/* Top window bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.08] bg-[#252525] px-4 py-3 sm:px-5">
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full bg-[#3A3A39]" />
            <span className="h-2.5 w-2.5 rounded-full bg-[#3A3A39]" />
            <span className="h-2.5 w-2.5 rounded-full bg-[#3A3A39]" />
            <span className="ml-2 font-sans text-xs font-medium text-[#E6E6E5]">
              TangySauce Correlation Engine · Read-Only Cloud Telemetry
            </span>
          </div>
          <div className="flex items-center gap-2">
            {typeof liveWorkloadTotal === 'number' && (
              <span className="rounded-full border border-white/[0.08] bg-[#1C1C1C] px-2.5 py-0.5 font-sans text-[11px] font-medium text-[#9B9A97] tabular-nums">
                Live telemetry connected
              </span>
            )}
            <span className="rounded-full border border-white/[0.08] bg-[#1C1C1C] px-2.5 py-0.5 font-mono text-[10.5px] text-[#9B9A97]">
              {isPaused ? 'Paused' : 'Auto-cycling'}
            </span>
          </div>
        </div>

        {/* 4 interactive phase progress tabs */}
        <div className="border-b border-white/[0.07] bg-[#1C1C1C]/70 p-3 sm:px-5">
          <div
            role="tablist"
            aria-label="Correlation pipeline stages"
            className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4"
          >
            {PHASES.map((phase, idx) => {
              const isActive = idx === activePhase;
              return (
                <button
                  key={phase.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => handlePhaseSelect(idx)}
                  className={`relative overflow-hidden rounded-xl border px-3.5 py-2.5 text-left transition ${
                    isActive
                      ? 'border-white/[0.14] bg-[#252525] text-[#F0F0EF]'
                      : 'border-white/[0.06] bg-[#191919] text-[#9B9A97] hover:bg-[#222221] hover:text-[#E6E6E5]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-sans text-xs font-semibold tracking-[-0.01em] tabular-nums">
                      {phase.tabLabel}
                    </span>
                    <span
                      className={`h-2 w-2 rounded-full transition-opacity ${phase.accentDot} ${
                        isActive ? 'opacity-100' : 'opacity-35'
                      }`}
                    />
                  </div>
                  <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-[#2F2F2F]">
                    <div
                      ref={(el) => {
                        progressRefs.current[idx] = el;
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
              );
            })}
          </div>
        </div>

        {/* Unified 3-Column Connected Architecture Stage */}
        <div className="canvas-dots grid grid-cols-1 items-stretch gap-5 p-5 sm:p-7 lg:grid-cols-12">
          {/* Left: Telemetry Sources Stack */}
          <div className="flex flex-col justify-between gap-2.5 lg:col-span-3">
            <div className="px-1 font-sans text-[11px] font-semibold uppercase tracking-wider text-[#9B9A97]">
              Telemetry sources
            </div>
            <div className="flex flex-1 flex-col justify-between gap-2.5">
              {PHASES.map((phase, idx) => {
                const isActive = idx === activePhase;
                return (
                  <button
                    key={phase.id}
                    type="button"
                    onClick={() => handlePhaseSelect(idx)}
                    className={`flex items-center justify-between gap-3 rounded-2xl border p-3 text-left transition ${
                      isActive
                        ? `${phase.activeBorder} bg-[#252525] shadow-[0_8px_22px_-12px_rgba(0,0,0,0.65)]`
                        : 'border-white/[0.08] bg-[#202020]/90 hover:border-white/[0.14] hover:bg-[#252524]'
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <ServiceTile id={phase.serviceId} size={34} iconSize={18} />
                      <div className="min-w-0">
                        <div className="truncate font-sans text-xs font-semibold text-[#F0F0EF]">
                          {phase.sourceTitle}
                        </div>
                        <div className="truncate font-sans text-[11px] text-[#9B9A97]">
                          {phase.sourceSubtitle}
                        </div>
                      </div>
                    </div>
                    <ArrowRight
                      className="h-3.5 w-3.5 shrink-0 transition-transform"
                      style={{
                        color: isActive ? phase.accentColor : '#6E6D6A',
                        transform: isActive ? 'translateX(1px)' : 'none',
                      }}
                    />
                  </button>
                );
              })}
            </div>
          </div>

          {/* Center: Active Correlation Spotlight */}
          <div className="relative flex flex-col justify-between overflow-hidden rounded-2xl border border-white/[0.09] bg-[#1A1A19] p-5 lg:col-span-5">
            <img
              src="/media/bento-horizon-aura.jpg"
              alt=""
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 bottom-0 h-44 w-full select-none object-cover opacity-30 mix-blend-lighten"
              style={{
                WebkitMaskImage:
                  'linear-gradient(to top, rgba(0,0,0,0.9) 0%, transparent 100%)',
                maskImage:
                  'linear-gradient(to top, rgba(0,0,0,0.9) 0%, transparent 100%)',
              }}
            />

            <div className="relative z-10">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 rounded-full border border-white/[0.09] bg-[#252525] px-2.5 py-0.5 font-sans text-[11px] font-semibold text-[#F0F0EF]">
                  <span className={`h-1.5 w-1.5 rounded-full ${currentPhase.accentDot}`} />
                  {currentPhase.spotlightTitle}
                </span>
                <span className="font-mono text-[10.5px] text-[#9B9A97]">Read-only</span>
              </div>

              {/* Phase 0: Cloud & Identity Inventory */}
              {activePhase === 0 && (
                <div className="mt-4 space-y-3">
                  <div className="grid grid-cols-2 gap-2.5">
                    {[
                      {
                        id: 'azure-openai',
                        title: 'Azure OpenAI',
                        note: 'Check disableLocalAuth',
                        status: 'API key audit',
                        tone: 'text-[#FFA344]',
                      },
                      {
                        id: 'container-apps',
                        title: 'Container Apps',
                        note: 'Agent runtime hosts',
                        status: 'ARM Resource Graph',
                        tone: 'text-[#529CCA]',
                      },
                      {
                        id: 'app-service',
                        title: 'App Service',
                        note: 'Web & LLM endpoints',
                        status: 'Env & identity scan',
                        tone: 'text-[#9A6DD7]',
                      },
                      {
                        id: 'entra-id',
                        title: 'Entra Managed ID',
                        note: 'Actions: ["*/read"]',
                        status: 'Contributor RBAC check',
                        tone: 'text-[#4DAB9A]',
                      },
                    ].map((item) => (
                      <div
                        key={item.id}
                        className="rounded-xl border border-white/[0.08] bg-[#202020]/95 p-3"
                      >
                        <div className="flex items-center gap-2.5">
                          <ServiceTile id={item.id} size={30} iconSize={16} />
                          <div className="min-w-0">
                            <div className="truncate font-sans text-xs font-semibold text-[#F0F0EF]">
                              {item.title}
                            </div>
                            <div className={`truncate font-sans text-[10.5px] font-medium ${item.tone}`}>
                              {item.status}
                            </div>
                          </div>
                        </div>
                        <div className="mt-2 truncate font-mono text-[10.5px] text-[#9B9A97]">
                          {item.note}
                        </div>
                      </div>
                    ))}
                  </div>
                  <div className="studio-well flex items-center justify-between rounded-xl px-3 py-2 text-[11px]">
                    <span className="text-[#9B9A97]">Connector RBAC boundary</span>
                    <span className="font-mono text-[#4DAB9A]">
                      Actions: [&quot;*/read&quot;] · DataActions: []
                    </span>
                  </div>
                </div>
              )}

              {/* Phase 1: Multi-Agent & Tool X-Ray */}
              {activePhase === 1 && (
                <div className="mt-4 space-y-2.5">
                  <div className="rounded-xl border border-white/[0.08] bg-[#202020]/95 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <ServiceTile id="langgraph" size={32} iconSize={17} />
                        <div>
                          <div className="font-sans text-xs font-semibold text-[#F0F0EF]">
                            Orchestrator Agent
                          </div>
                          <div className="font-mono text-[10.5px] text-[#9B9A97]">
                            invoke_agent · gen_ai.handoff
                          </div>
                        </div>
                      </div>
                      <span className="rounded-full border border-[#9A6DD7]/30 bg-[#312442] px-2 py-0.5 font-sans text-[10.5px] font-semibold text-[#9A6DD7]">
                        Stage 01
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center justify-center">
                    <ArrowDown className="h-3.5 w-3.5 text-[#9A6DD7]" />
                  </div>

                  <div className="rounded-xl border border-[#FF7369]/25 bg-[#202020]/95 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <ServiceTile id="otel" size={32} iconSize={17} />
                        <div>
                          <div className="font-sans text-xs font-semibold text-[#F0F0EF]">
                            SQL &amp; Shell Sub-Agents
                          </div>
                          <div className="font-mono text-[10.5px] text-[#FFA344]">
                            execute_tool · ai.hitl.required=false
                          </div>
                        </div>
                      </div>
                      <span className="rounded-full border border-[#FF7369]/30 bg-[#3D2222] px-2 py-0.5 font-sans text-[10.5px] font-semibold text-[#FF7369]">
                        Unapproved tool
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center justify-center">
                    <ArrowDown className="h-3.5 w-3.5 text-[#FFA344]" />
                  </div>

                  <div className="studio-well flex items-center justify-between rounded-xl px-3 py-2.5 text-xs">
                    <span className="font-sans font-medium text-[#E6E6E5]">Tool Loop Guard</span>
                    <span className="rounded-full border border-[#FFA344]/30 bg-[#3F2A1D] px-2 py-0.5 font-mono text-[10.5px] text-[#FFA344]">
                      Retry cascade flagged
                    </span>
                  </div>
                </div>
              )}

              {/* Phase 2: Unmonitored Shadow AI Catch */}
              {activePhase === 2 && (
                <div className="mt-4 space-y-3">
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                    <div className="rounded-xl border border-[#FF7369]/25 bg-[#251C1D] p-3">
                      <div className="flex items-center gap-1.5 font-sans text-[11px] font-semibold text-[#FF7369]">
                        <EyeOff className="h-3.5 w-3.5" />
                        <span>App Logging: Disabled</span>
                      </div>
                      <p className="mt-1.5 font-sans text-xs leading-relaxed text-[#9B9A97]">
                        Zero OTel model spans emitted when instrumentation is omitted or stripped.
                      </p>
                    </div>
                    <div className="rounded-xl border border-[#4DAB9A]/25 bg-[#1B2522] p-3">
                      <div className="flex items-center gap-1.5 font-sans text-[11px] font-semibold text-[#4DAB9A]">
                        <ShieldCheck className="h-3.5 w-3.5" />
                        <span>VNet Port-443 SNI: Captured</span>
                      </div>
                      <p className="mt-1.5 font-sans text-xs leading-relaxed text-[#9B9A97]">
                        Network flow correlation isolates outbound TLS/443 handshakes without sidecars.
                      </p>
                    </div>
                  </div>

                  <div className="space-y-2">
                    {[
                      { id: 'groq', host: 'api.groq.com:443', label: 'External fast inference' },
                      { id: 'openai', host: 'api.openai.com:443', label: 'Direct public LLM API' },
                      { id: 'anthropic', host: 'api.anthropic.com:443', label: 'Ungoverned Claude egress' },
                    ].map((row) => (
                      <div
                        key={row.id}
                        className="flex items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#202020]/95 px-3 py-2"
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <ServiceTile id={row.id} size={28} iconSize={15} />
                          <span className="truncate font-mono text-[11px] text-[#E6E6E5]">
                            {row.host}
                          </span>
                        </div>
                        <span className="shrink-0 font-sans text-[10.5px] font-medium text-[#FF7369]">
                          {row.label}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Phase 3: Benchmark & Scoped CLI Fix */}
              {activePhase === 3 && (
                <div className="mt-4 space-y-3">
                  <div className="flex flex-wrap gap-1.5">
                    {[
                      { label: 'OWASP ASI01', cls: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]' },
                      { label: 'OWASP LLM06', cls: 'border-[#9A6DD7]/30 bg-[#312442] text-[#9A6DD7]' },
                      { label: 'MITRE AML.T0061', cls: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]' },
                    ].map((badge) => (
                      <span
                        key={badge.label}
                        className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${badge.cls}`}
                      >
                        {badge.label}
                      </span>
                    ))}
                  </div>

                  <div className="studio-well rounded-xl p-3">
                    <div className="flex items-center justify-between gap-2 border-b border-white/[0.07] pb-2">
                      <span className="inline-flex items-center gap-1.5 font-sans text-[11px] font-semibold text-[#E6E6E5]">
                        <Terminal className="h-3.5 w-3.5 text-[#4DAB9A]" />
                        Scoped Azure CLI remediation
                      </span>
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
                            <Copy className="h-3 w-3 text-[#9B9A97]" />
                            <span>Copy CLI</span>
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="mt-2.5 overflow-x-auto font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                      {REMEDIATION_SNIPPET}
                    </pre>
                  </div>
                </div>
              )}
            </div>

            <div className="relative z-10 mt-4 flex items-center justify-between border-t border-white/[0.07] pt-3 text-[11px] text-[#9B9A97]">
              <span>Stage {activePhase + 1} of 4</span>
              <span className="font-sans font-medium text-[#E6E6E5]">
                Zero agents or proxies installed
              </span>
            </div>
          </div>

          {/* Right: 2 Pointer-Draggable Verdict Cards */}
          <div className="flex flex-col justify-between gap-3 lg:col-span-4">
            <div className="flex items-center justify-between px-1">
              <span className="font-sans text-[11px] font-semibold uppercase tracking-wider text-[#9B9A97]">
                Draggable verdict cards
              </span>
              <span className="font-mono text-[10.5px] text-[#6E6D6A]">Drag to inspect</span>
            </div>

            {/* Card 1: Zero-Trust Posture Guarantee */}
            <div
              onPointerDown={(e) => handleCardPointerDown('guarantee', e)}
              onPointerMove={(e) => handleCardPointerMove('guarantee', e)}
              onPointerUp={(e) => handleCardPointerUp('guarantee', e)}
              onPointerCancel={(e) => handleCardPointerUp('guarantee', e)}
              data-cursor-label="Drag card"
              data-cursor-tone="mint"
              style={{
                transform: `translate3d(${cardOffsets.guarantee.x}px, ${cardOffsets.guarantee.y}px, 0)`,
              }}
              className="touch-none select-none cursor-grab active:cursor-grabbing rounded-2xl border border-white/[0.12] bg-[#252525]/95 p-4 text-[#E6E6E5] shadow-[0_14px_30px_-14px_rgba(0,0,0,0.6)] backdrop-blur-xs"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <ServiceTile id="entra-id" size={34} iconSize={18} />
                  <div>
                    <div className="font-sans text-xs font-semibold text-[#F0F0EF]">
                      Zero-Trust Posture Guarantee
                    </div>
                    <div className="font-sans text-[11px] text-[#4DAB9A]">
                      Read-Only Principal · 0 Sidecars
                    </div>
                  </div>
                </div>
                <GripVertical className="h-4 w-4 shrink-0 text-[#6E6D6A]" />
              </div>

              <div className="mt-3 grid grid-cols-3 gap-1.5 text-center">
                {[
                  { label: 'Write scopes', val: '0' },
                  { label: 'Sidecars', val: '0' },
                  { label: 'Drift check', val: 'Live' },
                ].map((stat) => (
                  <div
                    key={stat.label}
                    className="rounded-lg border border-white/[0.07] bg-[#1C1C1C] px-2 py-1.5"
                  >
                    <div className="font-display text-sm font-semibold text-[#F0F0EF] tabular-nums">
                      {stat.val}
                    </div>
                    <div className="font-sans text-[10px] text-[#9B9A97]">{stat.label}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* Card 2: Active Phase Security Outcome */}
            <div
              onPointerDown={(e) => handleCardPointerDown('outcome', e)}
              onPointerMove={(e) => handleCardPointerMove('outcome', e)}
              onPointerUp={(e) => handleCardPointerUp('outcome', e)}
              onPointerCancel={(e) => handleCardPointerUp('outcome', e)}
              data-cursor-label="Drag card"
              data-cursor-tone={activePhase === 3 ? 'mint' : activePhase === 0 ? 'apricot' : 'rose'}
              style={{
                transform: `translate3d(${cardOffsets.outcome.x}px, ${cardOffsets.outcome.y}px, 0)`,
              }}
              className="flex flex-1 flex-col justify-between touch-none select-none cursor-grab active:cursor-grabbing rounded-2xl border border-white/[0.12] bg-[#252525]/95 p-4 text-[#E6E6E5] shadow-[0_14px_30px_-14px_rgba(0,0,0,0.6)] backdrop-blur-xs"
            >
              <div>
                <div className="flex items-start justify-between gap-2">
                  <span
                    className={`rounded-full border px-2.5 py-0.5 font-sans text-[10.5px] font-semibold ${currentPhase.outcomeBadgeClass}`}
                  >
                    {currentPhase.outcomeSeverity}
                  </span>
                  <GripVertical className="h-4 w-4 shrink-0 text-[#6E6D6A]" />
                </div>

                <div className="mt-3 flex items-center gap-2.5">
                  <ServiceTile id={currentPhase.outcomeServiceId} size={32} iconSize={17} />
                  <div className="font-sans text-sm font-semibold text-[#F0F0EF]">
                    {currentPhase.outcomeTitle}
                  </div>
                </div>

                <p className="mt-2 font-sans text-xs leading-relaxed text-[#9B9A97]">
                  {currentPhase.outcomeSummary}
                </p>
              </div>

              <button
                type="button"
                onPointerDown={(e) => e.stopPropagation()}
                onClick={() => onEnterStudio?.(currentPhase.targetTab)}
                className="landing-cta-primary mt-4 inline-flex w-full items-center justify-center gap-2 px-3.5 py-2 text-xs font-semibold"
              >
                <span>Open in Live Studio</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
