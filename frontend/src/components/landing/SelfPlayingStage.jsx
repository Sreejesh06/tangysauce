import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import {
  ArrowDown,
  ArrowRight,
  Check,
  Copy,
  EyeOff,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { KineticText, useMotion } from '../../motion/MotionProvider';
import { ServiceTile } from './ServiceBrandIcons';
import { TangyMascotMark } from './TangyMascotEmblem';

gsap.registerPlugin(ScrollTrigger);

const PHASES = [
  {
    id: 0,
    tabLabel: '01 Cloud & RBAC',
    badgeLabel: 'Discover',
    spotlightTitle: '01 · Cloud & Identity Inventory',
    mascotSrc: '/media/mascot-discover.png',
    mascotAlt: 'TangySauce mascot discovering cloud AI workloads',
    lesson:
      'First, I connect with read-only cloud roles across Azure, AWS, and GCP—mapping every AI runtime, model endpoint, and over-privileged identity without touching production.',
    accentColor: '#FFA344',
    accentDot: 'bg-[#FFA344]',
    auraStyle:
      'radial-gradient(circle at 50% 45%, rgba(255, 163, 68, 0.22) 0%, rgba(255, 163, 68, 0.06) 46%, transparent 74%)',
    targetTab: 'topology',
  },
  {
    id: 1,
    tabLabel: '02 Agent Runtime',
    badgeLabel: 'Agent Runtime',
    spotlightTitle: '02 · Multi-Agent & Tool X-Ray',
    mascotSrc: '/media/mascot-agents.png',
    mascotAlt: 'TangySauce mascot inspecting multi-agent traces',
    lesson:
      'Next, I trace multi-agent handoffs in OpenTelemetry—catching which sub-agent ran SQL or entered a runaway shell retry loop.',
    accentColor: '#9A6DD7',
    accentDot: 'bg-[#9A6DD7]',
    auraStyle:
      'radial-gradient(circle at 50% 45%, rgba(154, 109, 215, 0.24) 0%, rgba(154, 109, 215, 0.06) 46%, transparent 74%)',
    targetTab: 'xray',
  },
  {
    id: 2,
    tabLabel: '03 Shadow TLS :443',
    badgeLabel: 'Shadow TLS :443',
    spotlightTitle: '03 · Unmonitored Shadow AI Catch',
    mascotSrc: '/media/mascot-shadow.png',
    mascotAlt: 'TangySauce mascot catching unlogged port-443 shadow traffic',
    lesson:
      'App logging turned off? I still catch shadow LLM calls at the VNet/VPC layer by correlating port-443 TLS SNI and DNS telemetry.',
    accentColor: '#FF7369',
    accentDot: 'bg-[#FF7369]',
    auraStyle:
      'radial-gradient(circle at 50% 45%, rgba(255, 115, 105, 0.22) 0%, rgba(255, 115, 105, 0.06) 46%, transparent 74%)',
    targetTab: 'xray',
  },
  {
    id: 3,
    tabLabel: '04 OWASP & CLI Fix',
    badgeLabel: 'OWASP & CLI Fix',
    spotlightTitle: '04 · Benchmark & Scoped CLI Fix',
    mascotSrc: '/media/mascot-guard.png',
    mascotAlt: 'TangySauce mascot verifying OWASP and MITRE guardrails',
    lesson:
      'Finally, I map every exposure to OWASP & MITRE ATLAS, track lifecycle remediation, and hand you cloud-native CLI and policy fixes.',
    accentColor: '#4DAB9A',
    accentDot: 'bg-[#4DAB9A]',
    auraStyle:
      'radial-gradient(circle at 50% 45%, rgba(77, 171, 154, 0.24) 0%, rgba(77, 171, 154, 0.06) 46%, transparent 74%)',
    targetTab: 'benchmarks',
  },
];

const REMEDIATION_SNIPPET =
  '# Azure: remove excess RBAC & enforce Entra-only auth\n' +
  'az role assignment delete --role "Storage Blob Data Contributor"\n' +
  'az cognitiveservices account update --disable-local-auth true\n' +
  '# AWS: scope Bedrock execution role & enable invocation logs\n' +
  'aws bedrock put-model-invocation-logging-configuration --logging-config file://log.json';

export default function SelfPlayingStage({
  posture,
  onEnterStudio,
  id = 'correlation',
}) {
  const { prefersReducedMotion, freezeTime } = useMotion();
  const trackRef = useRef(null);
  const scrubBarRef = useRef(null);
  const blueprintRef = useRef(null);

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
  const [copiedCli, setCopiedCli] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const copyTimerRef = useRef(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  // Scroll-linked phase progression using CSS sticky (no GSAP pin: true DOM wrapping)
  useLayoutEffect(() => {
    const track = trackRef.current;
    if (!track) return undefined;

    if (freezeTime !== null && Number.isFinite(freezeTime)) {
      const clamped = ((freezeTime % 16) + 16) % 16;
      const params = new URLSearchParams(window.location.search);
      const explicitPhase = params.get('phase');
      const phaseAtT =
        explicitPhase !== null
          ? initialPhase
          : Math.min(3, Math.floor((clamped / 16) * 4));
      setActivePhase(phaseAtT);
      if (scrubBarRef.current) {
        gsap.set(scrubBarRef.current, { scaleX: (phaseAtT + 0.5) / 4 });
      }
      if (typeof window !== 'undefined') {
        window.__ready = true;
      }
      return undefined;
    }

    if (prefersReducedMotion) {
      if (scrubBarRef.current) {
        gsap.set(scrubBarRef.current, { scaleX: (activePhase + 1) / 4 });
      }
      return undefined;
    }

    const ctx = gsap.context(() => {
      if (scrubBarRef.current) {
        gsap.set(scrubBarRef.current, {
          scaleX: Math.max(0.08, (initialPhase + 0.25) / 4),
          transformOrigin: 'left center',
        });
      }

      ScrollTrigger.create({
        trigger: track,
        start: 'top top',
        end: 'bottom bottom',
        scrub: 0.6,
        onUpdate: (self) => {
          const progress = Math.max(0, Math.min(1, self.progress));
          if (scrubBarRef.current) {
            gsap.set(scrubBarRef.current, {
              scaleX: Math.max(0.04, progress),
              transformOrigin: 'left center',
            });
          }
          const nextPhase = Math.min(3, Math.floor(progress * 3.999));
          setActivePhase((prev) => (prev === nextPhase ? prev : nextPhase));
        },
      });
    }, trackRef);

    return () => ctx.revert();
  }, [prefersReducedMotion, freezeTime, initialPhase]);

  // Subtle staggered reveal on blueprint cards when activePhase changes
  useEffect(() => {
    const panel = blueprintRef.current;
    if (!panel || prefersReducedMotion || freezeTime !== null) return undefined;

    const ctx = gsap.context(() => {
      const items = panel.querySelectorAll('[data-stage-reveal]');
      if (!items.length) return;
      gsap.fromTo(
        items,
        { y: 10, opacity: 0.25 },
        {
          y: 0,
          opacity: 1,
          duration: 0.34,
          stagger: 0.045,
          ease: 'power2.out',
        }
      );
    }, blueprintRef);

    return () => ctx.revert();
  }, [activePhase, prefersReducedMotion, freezeTime]);

  const handlePhaseSelect = (index) => {
    setActivePhase(index);
    if (scrubBarRef.current) {
      gsap.set(scrubBarRef.current, {
        scaleX: (index + 0.4) / 4,
        transformOrigin: 'left center',
      });
    }

    if (
      typeof window !== 'undefined' &&
      window.innerWidth >= 1024 &&
      !prefersReducedMotion &&
      freezeTime === null &&
      trackRef.current
    ) {
      const rect = trackRef.current.getBoundingClientRect();
      const trackTop = window.scrollY + rect.top;
      const scrollable = Math.max(1, trackRef.current.offsetHeight - window.innerHeight);
      const targetProgress = (index + 0.18) / 4;
      window.scrollTo({
        top: trackTop + scrollable * targetProgress,
        behavior: 'smooth',
      });
    }
  };

  const handleCopyCli = async () => {
    if (copyTimerRef.current) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }

    if (!navigator.clipboard?.writeText) {
      setCopiedCli(false);
      setCopyFailed(true);
      copyTimerRef.current = window.setTimeout(() => {
        setCopyFailed(false);
        copyTimerRef.current = null;
      }, 2200);
      return;
    }

    try {
      await navigator.clipboard.writeText(REMEDIATION_SNIPPET);
      setCopyFailed(false);
      setCopiedCli(true);
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedCli(false);
        copyTimerRef.current = null;
      }, 1800);
    } catch {
      setCopiedCli(false);
      setCopyFailed(true);
      copyTimerRef.current = window.setTimeout(() => {
        setCopyFailed(false);
        copyTimerRef.current = null;
      }, 2200);
    }
  };

  const currentPhase = PHASES[activePhase] || PHASES[0];
  const liveConnected = Boolean(posture);

  return (
    <section
      id={id}
      ref={trackRef}
      aria-labelledby="stage-heading"
      className="relative lg:h-[340vh]"
    >
      <div className="py-14 lg:sticky lg:top-16 lg:flex lg:min-h-[calc(100vh-4rem)] lg:items-center lg:py-6">
        <div className="mx-auto w-full max-w-[1200px] px-5 sm:px-8">
          {/* Header */}
          <div className="mb-5 flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
            <div className="max-w-2xl">
              <p className="font-sans text-xs font-medium tracking-[-0.01em] text-[#9B9A97]">
                Scroll-linked mascot tour · Agentless correlation pipeline
              </p>
              <KineticText
                as="h2"
                text="Four steps from cloud inventory to"
                accentText="verified guardrails"
                className="font-display mt-1.5 text-2xl font-semibold tracking-[-0.03em] text-[#F0F0EF] sm:text-3xl"
              />
            </div>

            <div className="flex items-center gap-2 text-xs text-[#9B9A97]">
              <span className="rounded-full border border-white/[0.08] bg-[#202020] px-3 py-1 font-sans font-medium tabular-nums">
                Scroll or select a step ({activePhase + 1}/4)
              </span>
            </div>
          </div>

          {/* Main Showcase Window */}
          <div className="studio-card overflow-hidden rounded-3xl">
            {/* Window Chrome */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.08] bg-[#252525] px-4 py-2.5 sm:px-5">
              <div className="flex items-center gap-2.5">
                <TangyMascotMark size={20} />
                <span className="font-sans text-xs font-medium text-[#E6E6E5]">
                  TangySauce Correlation Tour · Scroll-Linked Guide
                </span>
              </div>
              <div className="flex items-center gap-2">
                {liveConnected && (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2.5 py-0.5 font-sans text-[10.5px] font-medium text-[#4DAB9A]">
                    <span className="h-1.5 w-1.5 rounded-full bg-[#4DAB9A]" />
                    Live posture connected
                  </span>
                )}
                <span className="rounded-full border border-white/[0.08] bg-[#1C1C1C] px-2.5 py-0.5 font-mono text-[10.5px] text-[#9B9A97] tabular-nums">
                  Stage 0{activePhase + 1} / 04
                </span>
              </div>
            </div>

            {/* Scrubbed 0 -> 100% progress track */}
            <div className="h-1 w-full bg-[#2A2A29]">
              <div
                ref={scrubBarRef}
                className="h-full w-full origin-left bg-gradient-to-r from-[#FFA344] via-[#9A6DD7] to-[#4DAB9A]"
                style={{
                  transform: `scaleX(${(activePhase + 1) / 4})`,
                }}
              />
            </div>

            {/* 4 Interactive Stage Pills */}
            <div className="border-b border-white/[0.07] bg-[#1C1C1C]/75 px-3 py-2.5 sm:px-5">
              <div
                role="tablist"
                aria-label="Mascot correlation tour stages"
                className="grid grid-cols-2 gap-2 lg:grid-cols-4"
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
                      className={`flex items-center justify-between gap-2 rounded-xl border px-3 py-2 text-left transition ${
                        isActive
                          ? 'border-white/[0.16] bg-[#252525] text-[#F0F0EF] shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]'
                          : 'border-white/[0.06] bg-[#191919] text-[#9B9A97] hover:bg-[#222221] hover:text-[#E6E6E5]'
                      }`}
                    >
                      <span className="truncate font-sans text-xs font-semibold tracking-[-0.01em] tabular-nums">
                        {phase.tabLabel}
                      </span>
                      <span
                        className={`h-2 w-2 shrink-0 rounded-full transition-opacity ${phase.accentDot} ${
                          isActive ? 'opacity-100' : 'opacity-35'
                        }`}
                      />
                    </button>
                  );
                })}
              </div>
            </div>

            {/* 2-Column Mascot Teacher + Animated Visual Telemetry Blueprint */}
            <div className="canvas-dots grid grid-cols-1 items-stretch gap-5 p-4 sm:p-6 lg:grid-cols-12">
              {/* Left Column: Mascot Teacher Showcase */}
              <div className="relative flex flex-col justify-between overflow-hidden rounded-2xl border border-white/[0.08] bg-[#1B1B1A]/90 p-4 sm:p-5 lg:col-span-5">
                {/* Stage-reactive ambient radial aura */}
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 transition-all duration-500"
                  style={{ background: currentPhase.auraStyle }}
                />

                <div className="relative z-10 flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.09] bg-[#252525]/90 px-2.5 py-0.5 font-sans text-[11px] font-semibold text-[#F0F0EF]">
                    <span className={`h-1.5 w-1.5 rounded-full ${currentPhase.accentDot}`} />
                    Tangy Guide · {currentPhase.badgeLabel}
                  </span>
                  <span className="font-mono text-[10.5px] text-[#9B9A97]">
                    Read-only
                  </span>
                </div>

                {/* Fixed-height frame preloading and crossfading all 4 PNG cutouts */}
                <div className="relative z-10 my-3 h-[210px] w-full sm:h-[250px]">
                  {PHASES.map((phase, idx) => {
                    const isCurrent = idx === activePhase;
                    return (
                      <img
                        key={phase.id}
                        src={phase.mascotSrc}
                        alt={phase.mascotAlt}
                        aria-hidden={!isCurrent}
                        className={`pointer-events-none absolute inset-0 mx-auto h-full w-auto select-none object-contain drop-shadow-[0_18px_32px_rgba(0,0,0,0.65)] transition-all duration-500 ease-out ${
                          isCurrent
                            ? 'translate-y-0 scale-100 opacity-100'
                            : 'translate-y-3 scale-95 opacity-0'
                        }`}
                      />
                    );
                  })}
                </div>

                {/* Mascot Teacher Lesson Bubble */}
                <div className="studio-well relative z-10 rounded-2xl border border-white/[0.09] p-4">
                  <div className="flex items-center gap-2 text-[11px] font-semibold text-[#FFA344]">
                    <TangyMascotMark size={16} />
                    <span>Lesson 0{activePhase + 1}</span>
                  </div>
                  <p className="mt-1.5 font-sans text-[13px] leading-relaxed text-[#E6E6E5]">
                    &ldquo;{currentPhase.lesson}&rdquo;
                  </p>
                </div>
              </div>

              {/* Right Column: Animated Visual Telemetry Blueprint */}
              <div
                ref={blueprintRef}
                className="relative flex flex-col justify-between overflow-hidden rounded-2xl border border-white/[0.09] bg-[#1A1A19] p-5 lg:col-span-7"
              >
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
                  <div
                    data-stage-reveal
                    className="flex flex-wrap items-center justify-between gap-2"
                  >
                    <span className="inline-flex items-center gap-2 rounded-full border border-white/[0.09] bg-[#252525] px-3 py-1 font-sans text-xs font-semibold text-[#F0F0EF]">
                      <span className={`h-2 w-2 rounded-full ${currentPhase.accentDot}`} />
                      {currentPhase.spotlightTitle}
                    </span>
                    <span className="font-mono text-[11px] text-[#9B9A97]">
                      Agentless cloud telemetry
                    </span>
                  </div>

                  {/* Stage 0: Cloud & Identity Inventory */}
                  {activePhase === 0 && (
                    <div className="mt-4 space-y-3">
                      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                        {[
                          {
                            id: 'azure-openai',
                            title: 'Azure OpenAI & Foundry',
                            status: 'Local API key & RBAC audit',
                            detail: 'Checks disableLocalAuth, Purview & RAI policy',
                            tone: 'text-[#529CCA]',
                          },
                          {
                            id: 'aws-bedrock',
                            title: 'Amazon Bedrock & Lambda',
                            status: 'AWS IAM & CloudTrail',
                            detail: 'Enumerates Bedrock agents, SageMaker & VPC egress',
                            tone: 'text-[#FFA344]',
                          },
                          {
                            id: 'gcp-vertex',
                            title: 'GCP Vertex AI & Cloud Run',
                            status: 'Cloud Asset Inventory',
                            detail: 'Inspects Vertex models, Model Armor & SA bindings',
                            tone: 'text-[#4DAB9A]',
                          },
                          {
                            id: 'entra-id',
                            title: 'Cross-Cloud Identity',
                            status: 'Least-privilege blast radius',
                            detail: 'Flags broad Entra RBAC, AWS IAM & GCP SA scopes',
                            tone: 'text-[#9A6DD7]',
                          },
                        ].map((card) => (
                          <div
                            key={card.id}
                            data-stage-reveal
                            className="rounded-xl border border-white/[0.08] bg-[#202020]/95 p-3.5"
                          >
                            <div className="flex items-center gap-2.5">
                              <ServiceTile id={card.id} size={32} iconSize={17} />
                              <div className="min-w-0">
                                <div className="truncate font-sans text-xs font-semibold text-[#F0F0EF]">
                                  {card.title}
                                </div>
                                <div className={`truncate font-sans text-[11px] font-medium ${card.tone}`}>
                                  {card.status}
                                </div>
                              </div>
                            </div>
                            <p className="mt-2 font-sans text-[11.5px] text-[#9B9A97]">
                              {card.detail}
                            </p>
                          </div>
                        ))}
                      </div>

                      <div
                        data-stage-reveal
                        className="studio-well flex flex-wrap items-center justify-between gap-2 rounded-xl px-3.5 py-2.5 text-xs"
                      >
                        <span className="font-sans text-[#9B9A97]">
                          Least-privilege onboarding scope
                        </span>
                        <span className="font-mono text-[11px] text-[#4DAB9A]">
                          Azure */read · AWS ReadOnly · GCP Viewer
                        </span>
                      </div>
                    </div>
                  )}

                  {/* Stage 1: Multi-Agent & Tool X-Ray */}
                  {activePhase === 1 && (
                    <div className="mt-4 space-y-2.5">
                      <div
                        data-stage-reveal
                        className="rounded-xl border border-white/[0.08] bg-[#202020]/95 p-3.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-3">
                            <ServiceTile id="langgraph" size={34} iconSize={18} />
                            <div>
                              <div className="font-sans text-xs font-semibold text-[#F0F0EF]">
                                Orchestrator Agent
                              </div>
                              <div className="font-mono text-[11px] text-[#9B9A97]">
                                invoke_agent · gen_ai.handoff chain
                              </div>
                            </div>
                          </div>
                          <span className="rounded-full border border-[#9A6DD7]/30 bg-[#312442] px-2.5 py-0.5 font-sans text-[10.5px] font-semibold text-[#9A6DD7]">
                            Step 01
                          </span>
                        </div>
                      </div>

                      <div data-stage-reveal className="flex justify-center">
                        <ArrowDown className="h-4 w-4 text-[#9A6DD7]" />
                      </div>

                      <div
                        data-stage-reveal
                        className="rounded-xl border border-[#FF7369]/25 bg-[#202020]/95 p-3.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-3">
                            <ServiceTile id="otel" size={34} iconSize={18} />
                            <div>
                              <div className="font-sans text-xs font-semibold text-[#F0F0EF]">
                                SQL &amp; Shell Sub-Agents
                              </div>
                              <div className="font-mono text-[11px] text-[#FFA344]">
                                execute_tool · ai.hitl.required=false
                              </div>
                            </div>
                          </div>
                          <span className="rounded-full border border-[#FF7369]/30 bg-[#3D2222] px-2.5 py-0.5 font-sans text-[10.5px] font-semibold text-[#FF7369]">
                            Unapproved tool
                          </span>
                        </div>
                      </div>

                      <div data-stage-reveal className="flex justify-center">
                        <ArrowDown className="h-4 w-4 text-[#FFA344]" />
                      </div>

                      <div
                        data-stage-reveal
                        className="studio-well flex flex-wrap items-center justify-between gap-2 rounded-xl px-3.5 py-2.5 text-xs"
                      >
                        <div className="flex items-center gap-2.5">
                          <ServiceTile id="autogen" size={28} iconSize={15} />
                          <span className="font-sans font-medium text-[#E6E6E5]">
                            Tool Loop &amp; PII Telemetry Guard
                          </span>
                        </div>
                        <span className="rounded-full border border-[#FFA344]/30 bg-[#3F2A1D] px-2.5 py-0.5 font-mono text-[10.5px] text-[#FFA344]">
                          Retry cascade detected
                        </span>
                      </div>
                    </div>
                  )}

                  {/* Stage 2: Unmonitored Shadow AI Catch */}
                  {activePhase === 2 && (
                    <div className="mt-4 space-y-3">
                      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                        <div
                          data-stage-reveal
                          className="rounded-xl border border-[#FF7369]/25 bg-[#251C1D] p-3.5"
                        >
                          <div className="flex items-center gap-1.5 font-sans text-xs font-semibold text-[#FF7369]">
                            <EyeOff className="h-3.5 w-3.5" />
                            <span>App Logging: Disabled</span>
                          </div>
                          <p className="mt-1.5 font-sans text-xs leading-relaxed text-[#9B9A97]">
                            Zero OTel model spans emitted when App Insights, CloudWatch, or Cloud Trace is omitted.
                          </p>
                        </div>

                        <div
                          data-stage-reveal
                          className="rounded-xl border border-[#4DAB9A]/25 bg-[#1B2522] p-3.5"
                        >
                          <div className="flex items-center gap-1.5 font-sans text-xs font-semibold text-[#4DAB9A]">
                            <ShieldCheck className="h-3.5 w-3.5" />
                            <span>VNet / VPC Port-443 SNI: Captured</span>
                          </div>
                          <p className="mt-1.5 font-sans text-xs leading-relaxed text-[#9B9A97]">
                            Network flow &amp; DNS logs isolate outbound TLS/443 handshakes with zero sidecars.
                          </p>
                        </div>
                      </div>

                      <div className="space-y-2">
                        {[
                          { id: 'groq', host: 'api.groq.com:443', note: 'External fast inference' },
                          { id: 'openai', host: 'api.openai.com:443', note: 'Direct public LLM API' },
                          { id: 'anthropic', host: 'api.anthropic.com:443', note: 'External Claude egress' },
                        ].map((row) => (
                          <div
                            key={row.id}
                            data-stage-reveal
                            className="flex items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#202020]/95 px-3.5 py-2.5"
                          >
                            <div className="flex min-w-0 items-center gap-2.5">
                              <ServiceTile id={row.id} size={28} iconSize={15} />
                              <span className="truncate font-mono text-xs text-[#E6E6E5]">
                                {row.host}
                              </span>
                            </div>
                            <span className="shrink-0 font-sans text-[11px] font-medium text-[#FF7369]">
                              {row.note}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Stage 3: Benchmark & Scoped CLI Fix */}
                  {activePhase === 3 && (
                    <div className="mt-4 space-y-3">
                      <div data-stage-reveal className="flex flex-wrap items-center gap-2">
                        <ServiceTile id="owasp-mitre" size={32} iconSize={17} />
                        {[
                          { label: 'OWASP ASI01', cls: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]' },
                          { label: 'OWASP LLM03', cls: 'border-[#9A6DD7]/30 bg-[#312442] text-[#9A6DD7]' },
                          { label: 'MITRE AML.T0053', cls: 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]' },
                        ].map((badge) => (
                          <span
                            key={badge.label}
                            className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${badge.cls}`}
                          >
                            {badge.label}
                          </span>
                        ))}
                      </div>

                      <div data-stage-reveal className="studio-well rounded-xl p-3.5">
                        <div className="flex items-center justify-between gap-2 border-b border-white/[0.07] pb-2.5">
                          <span className="inline-flex items-center gap-1.5 font-sans text-xs font-semibold text-[#E6E6E5]">
                            <Terminal className="h-3.5 w-3.5 text-[#4DAB9A]" />
                            Scoped Multi-Cloud CLI remediation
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
                            ) : copyFailed ? (
                              <>
                                <Copy className="h-3 w-3 text-[#FF7369]" />
                                <span className="text-[#FF7369]">Copy failed</span>
                              </>
                            ) : (
                              <>
                                <Copy className="h-3 w-3 text-[#9B9A97]" />
                                <span>Copy CLI</span>
                              </>
                            )}
                          </button>
                        </div>
                        <pre className="mt-3 overflow-x-auto font-mono text-[11.5px] leading-relaxed text-[#E6E6E5]">
                          {REMEDIATION_SNIPPET}
                        </pre>
                      </div>

                      <div
                        data-stage-reveal
                        className="rounded-xl border border-[#4DAB9A]/25 bg-[#1B2522] px-3.5 py-2.5 font-sans text-xs text-[#E6E6E5]"
                      >
                        Control breaches map directly to copyable Azure CLI, AWS CLI, and gcloud fixes—with governance workflow tracking.
                      </div>
                    </div>
                  )}
                </div>

                {/* Bottom Studio Action Row */}
                <div className="relative z-10 mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.07] pt-3.5">
                  <span className="font-sans text-xs text-[#9B9A97]">
                    Zero sidecars · Zero write scopes
                  </span>
                  <button
                    type="button"
                    onClick={() => onEnterStudio?.(currentPhase.targetTab)}
                    className="landing-cta-primary inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold"
                  >
                    <span>Open in Live Studio</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
