import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import {
  ArrowLeft,
  ArrowLeftRight,
  ArrowRight,
  CheckCircle2,
  Compass,
  Cpu,
  Eye,
  Maximize2,
  Minimize2,
  Sparkles,
  X,
} from 'lucide-react'
import { useMotion } from '../../motion/MotionProvider'

function findMultiAgentWorkload(workloads = []) {
  return (
    workloads.find((w) => w?.is_multi_agent) ||
    workloads.find((w) => String(w?.name || '').includes('ops-triage')) ||
    workloads.find((w) => w?.is_agent) ||
    workloads[0] ||
    null
  )
}

function findSingleAgentWorkload(workloads = []) {
  return (
    workloads.find((w) => w?.is_agent && !w?.is_multi_agent) ||
    workloads.find((w) => String(w?.name || '').includes('refund')) ||
    findMultiAgentWorkload(workloads)
  )
}

function findStealthWorkload(workloads = []) {
  return (
    workloads.find((w) => w?.workload_kind === 'STEALTH_SHADOW_LLM') ||
    workloads.find(
      (w) => w?.app_insights_enabled === false && w?.workload_kind !== 'NATIVE_MODEL_SERVICE'
    ) ||
    workloads.find((w) => String(w?.name || '').includes('stealth')) ||
    workloads.find((w) => w?.is_shadow_ai) ||
    workloads[0] ||
    null
  )
}

function buildTourStops() {
  return [
    {
      id: 'reader-scope',
      stepNumber: 1,
      shortTitle: 'Reader RBAC Scope',
      sectionBadge: 'Step 1 · Identity & Telemetry Bar',
      title: 'Zero-Trust Reader Scope & 4-Pipeline Telemetry Bar',
      defaultDock: 'right',
      scrollToTop: true,
      selectors: ['[data-tour="scopes-strip"]'],
      fallbackSelectors: [],
      summary:
        'Authenticates strictly via a dedicated Entra ID Service Principal holding only Azure’s built-in Reader role—inventoring managed AI, Shadow AI, and autonomous agents with zero write permissions or secret key access.',
      lookFor: [
        'Reader SP · */read · DataActions: [] proves read-only control-plane access (role GUID acdd72a7-3385-48ef-bd42-f606fba81ae7).',
        'Live pipeline counters (ARM, OTel, App Logs, VNet :443) show how many live Azure assets each collector stage surfaced.',
      ],
      underTheHood:
        'In Azure RBAC, Microsoft.OperationalInsights/workspaces/query/read is a control-plane Action covered by Reader (*/read), whereas secret app settings (POST listApplicationSettings) and storage blobs (DataActions) stay blocked.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('overview')
      },
      actions: (ctx) => [
        {
          id: 'toggle-rbac',
          label: ctx.rbacOpen ? 'Hide Reader RBAC proof' : 'Inspect live Reader RBAC proof',
          tone: 'mint',
          onClick: () => ctx.toggleRbacModal(),
        },
      ],
    },
    {
      id: 'triage-drift',
      stepNumber: 2,
      shortTitle: 'Risky vs Safe & Drift',
      sectionBadge: 'Step 2 · Executive Triage',
      title: 'Risky vs. Safe Triage & Scan-to-Scan Posture Drift',
      defaultDock: 'right',
      scrollToTop: false,
      selectors: ['[data-tour="triage-table"]'],
      fallbackSelectors: ['[data-tour="kpi-row"]'],
      summary:
        'Ranks risky multi-agent crews and external Shadow AI apps separately from your compliant Managed Identity baseline, while tracking posture regressions across scans.',
      lookFor: [
        'DISCOVERY & LOG SCOPE badges show which exact pipelines caught each workload—including Telemetry OFF → VNet Caught.',
        'Posture Drift compares consecutive snapshots in local SQLite (scan_history.sqlite3) to surface new shadow egress, tools, or RBAC changes.',
        'Filter pills (Risky, Agents, Caught via App / Network Logs) slice the inventory live; clicking any row opens its telemetry X-Ray.',
      ],
      underTheHood:
        'Each completed crawl persists a typed PostureSummary snapshot into SQLite and diffs consecutive runs deterministically without requiring an external database.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('overview')
      },
      actions: (ctx) => [
        {
          id: 'jump-top-xray',
          label: 'Inspect top risky crew in X-Ray →',
          tone: 'apricot',
          onClick: () => ctx.goToStep(2),
        },
      ],
    },
    {
      id: 'xray-otel',
      stepNumber: 3,
      shortTitle: 'Agent Handoffs & OTel',
      sectionBadge: 'Step 3 · Agent & Log X-Ray',
      title: 'Multi-Agent Handoffs & OpenTelemetry GenAI Span X-Ray',
      defaultDock: 'left',
      scrollToTop: false,
      selectors: ['[data-tour="xray-chain"]', '[data-tour="xray-otel-spans"]'],
      fallbackSelectors: ['[data-tour="xray-right-pane"]'],
      summary:
        'Reconstructs multi-agent orchestration chains, tool arguments, model endpoints, and runaway retry loops directly from live Application Insights OpenTelemetry spans.',
      lookFor: [
        'Agent Execution Chain traces PlannerAgent → SqlAnalystAgent → ShellExecutorAgent, exposing run_sql_query and exec_shell_diagnostic tools plus privileged RBAC roles.',
        'OpenTelemetry GenAI span timeline groups invoke_agent, chat, and execute_tool spans by conversation and flags Runaway loop retries with millisecond latency bars.',
      ],
      underTheHood:
        'Stage 2 mines AppDependencies and AppRequests for OpenTelemetry GenAI semantic attributes (gen_ai.operation.name, gen_ai.agent.name, gen_ai.tool.name) grouped by OperationId to separate single LLM calls from multi-agent crews.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        const target = findMultiAgentWorkload(ctx.workloads)
        ctx.openXray(target?.id, 'proof')
      },
      actions: (ctx) => {
        const multi = findMultiAgentWorkload(ctx.workloads)
        const single = findSingleAgentWorkload(ctx.workloads)
        return [
          multi && {
            id: 'xray-multi',
            label: 'Multi-agent crew (ops-triage)',
            tone: 'apricot',
            active: ctx.selectedId === multi.id && ctx.xraySubTab === 'proof',
            onClick: () => ctx.openXray(multi.id, 'proof'),
          },
          single &&
            single.id !== multi?.id && {
              id: 'xray-single',
              label: 'Single agent (support-refund)',
              tone: 'sky',
              active: ctx.selectedId === single.id && ctx.xraySubTab === 'proof',
              onClick: () => ctx.openXray(single.id, 'proof'),
            },
        ].filter(Boolean)
      },
    },
    {
      id: 'xray-logs-flows',
      stepNumber: 4,
      shortTitle: 'App Logs & VNet :443',
      sectionBadge: 'Step 4 · Network & Console Correlation',
      title: 'Console Log Captures & VNet Port-443 TLS SNI Flows',
      defaultDock: 'left',
      scrollToTop: false,
      selectors: ['[data-tour="xray-app-logs"]', '[data-tour="xray-vnet-flows"]'],
      fallbackSelectors: ['[data-tour="xray-right-pane"]'],
      summary:
        'Correlates container and App Service console logs with network-layer outbound port-443 TLS SNI flows to verify external AI egress independently of SDK instrumentation.',
      lookFor: [
        'Application & Console Log Captures surfaces live records from ContainerAppConsoleLogs_CL, AppServiceConsoleLogs, AppDependencies, and AzureDiagnostics.',
        'VNet port-443 TLS SNI flows lists source IPs, resolved external AI gateway IPs (api.groq.com:443), and exact TX/RX byte volumes.',
      ],
      underTheHood:
        'Stage 3 resolves external AI gateway IPs (api.groq.com, api.openai.com) and queries NTANetAnalytics VNet Flow Logs (DestPort == 443, FlowType == "ExternalPublic") alongside NETFLOW_EGRESS TLS SNI records.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        const target = findMultiAgentWorkload(ctx.workloads)
        ctx.openXray(target?.id, 'proof')
      },
      actions: () => [],
    },
    {
      id: 'stealth-raw-json',
      stepNumber: 5,
      shortTitle: 'Stealth AI & Raw JSON',
      sectionBadge: 'Step 5 · Telemetry Blindspot Proof',
      title: 'Stealth Shadow AI (App Insights OFF) & Raw Azure Evidence JSON',
      defaultDock: 'left',
      scrollToTop: false,
      selectors: [
        '[data-tour="xray-verdict"]',
        '[data-tour="xray-subtabs"]',
        '[data-tour="xray-raw-json"]',
      ],
      fallbackSelectors: ['[data-tour="xray-right-pane"]'],
      summary:
        'Even when a container disables Application Insights (DISABLE_APP_INSIGHTS=true) and opens raw HTTPS sockets, Stage 1 + Stage 3 catch it via VNet egress and preserve the unmodified Azure JSON payload.',
      lookFor: [
        'Verdict badge App Insights OFF → Caught via VNet Flow flags the observability blindspot as CRITICAL.',
        'Raw Azure Evidence JSON exposes unmodified ARM compute metadata, env-var names (DISABLE_APP_INSIGHTS, GROQ_API_KEY—never secret values), and port-443 records to api.groq.com.',
      ],
      underTheHood:
        'Reader cannot call POST listApplicationSettings to read secret values, so Stage 1 inspects control-plane env-var names for missing APPLICATIONINSIGHTS_CONNECTION_STRING and pairs that gap with Stage 3 port-443 egress.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        const stealth = findStealthWorkload(ctx.workloads)
        ctx.openXray(stealth?.id, 'raw')
      },
      actions: (ctx) => {
        const stealth = findStealthWorkload(ctx.workloads)
        if (!stealth) return []
        return [
          {
            id: 'subtab-raw',
            label: 'Raw Azure Evidence JSON',
            tone: 'sky',
            active: ctx.xraySubTab === 'raw',
            onClick: () => ctx.openXray(stealth.id, 'raw'),
          },
          {
            id: 'subtab-findings',
            label: 'Workload Rules & CLI Fixes',
            tone: 'apricot',
            active: ctx.xraySubTab === 'findings',
            onClick: () => ctx.openXray(stealth.id, 'findings'),
          },
        ]
      },
    },
    {
      id: 'mitre-owasp-matrix',
      stepNumber: 6,
      shortTitle: 'MITRE & OWASP Matrix',
      sectionBadge: 'Step 6 · Compliance & CLI Fixes',
      title: '5-State OWASP & MITRE Matrix + Copyable Azure CLI Remediation',
      defaultDock: 'left',
      scrollToTop: false,
      selectors: ['[data-tour="benchmark-matrix-split"]'],
      fallbackSelectors: [],
      summary:
        'Evaluates every discovered workload across 19 controls spanning OWASP Agentic Top 10 (2026), OWASP LLM Top 10 (2025), and MITRE ATLAS—backing each cell with observed proof and a 1-click Azure CLI fix.',
      lookFor: [
        'Five honest evaluation states (FAIL, WARN, NO LOGS, PASS, N/A) prevent false passes when telemetry is disabled or non-agent rules do not apply.',
        'Clicking any cell updates Selected Cell Proof on the right with What it checks, What broke, and a copyable az CLI remediation command.',
      ],
      underTheHood:
        'Binary pass/fail tables hide blindspots: a container with Application Insights turned off has unverifiable prompts (NO LOGS, not PASS), while single-turn non-agent apps cannot trigger agent-handoff failures (N/A).',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        const multi = findMultiAgentWorkload(ctx.workloads)
        ctx.openBenchmarks(multi?.id, 'ALL')
      },
      actions: (ctx) => {
        const multi = findMultiAgentWorkload(ctx.workloads)
        const stealth = findStealthWorkload(ctx.workloads)
        return [
          multi && {
            id: 'focus-fail-cell',
            label: 'Focus FAIL breach (ASI02)',
            tone: 'rose',
            onClick: () => ctx.focusBenchmarkCell(multi.id, 'ASI02'),
          },
          stealth && {
            id: 'focus-nologs-cell',
            label: 'Focus NO LOGS blindspot (LLM01)',
            tone: 'apricot',
            onClick: () => ctx.focusBenchmarkCell(stealth.id, 'LLM01'),
          },
        ].filter(Boolean)
      },
    },
    {
      id: 'blast-radius-topology',
      stepNumber: 7,
      shortTitle: 'Blast-Radius Topology',
      sectionBadge: 'Step 7 · Causal Graph',
      title: 'Interactive 4-Column Blast-Radius Topology',
      defaultDock: 'left',
      scrollToTop: false,
      selectors: ['[data-tour="topology-canvas"]'],
      fallbackSelectors: [],
      summary:
        'Traces end-to-end causal blast radius from your Azure subscription to Container Apps and App Services, cooperating sub-agents, downstream SQL/shell tools, external model endpoints, and privileged RBAC roles.',
      lookFor: [
        'Four causal columns flow left-to-right: 01 Azure scope → 02 Compute & model services → 03 Autonomous agents → 04 Tools, external egress & RBAC.',
        'Animated dashed edges mark risky shadow egress and unapproved tool chains; click any node to inspect lateral impact on the right or drag nodes directly.',
      ],
      underTheHood:
        'The graph compiler merges ARM RBAC bindings, OpenTelemetry handoff edges, and VNet port-443 egress targets into one deduplicated DAG so reviewers see privilege and data-exfiltration paths together.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        const multi = findMultiAgentWorkload(ctx.workloads)
        ctx.openTopology(multi?.id)
      },
      actions: () => [],
    },
    {
      id: 'live-test-loop',
      stepNumber: 8,
      shortTitle: '26 Live Scenarios & Scan',
      sectionBadge: 'Step 8 · Live Verification Loop',
      title: 'Live 26-Scenario Adversarial Test Runner & Re-Crawl Loop',
      defaultDock: 'left',
      scrollToTop: true,
      selectors: ['[data-tour="live-actions"]'],
      fallbackSelectors: [],
      summary:
        'Fire real benign and adversarial HTTP traffic against the deployed Azure AI workloads, then trigger a fresh Reader Service Principal crawl to watch spans, compliance findings, and drift update live.',
      lookFor: [
        'Run test cases opens 26 live scenarios (TC-01–TC-26): indirect prompt injection, PII lookup, unapproved instant refund, multi-agent SQL/shell retry loop, NDA Groq egress, and stealth bot egress.',
        'Crawl Azure live (POST /api/scan) re-queries ARM Resource Graph, Log Analytics OpenTelemetry, and VNet Flow Logs and writes a new drift snapshot.',
      ],
      underTheHood:
        'The Target Lab Plane (5 Azure apps) and Connector Plane (Reader-only SP) remain strictly isolated—running scenarios exercises real cloud endpoints, and re-crawling verifies live telemetry ingestion.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('overview')
      },
      actions: (ctx) => [
        {
          id: 'open-test-runner',
          label: ctx.simulateOpen ? 'Test Runner Open' : 'Open 26-Scenario Test Runner',
          tone: 'lavender',
          onClick: () => ctx.openSimulate(),
        },
        {
          id: 'run-live-crawl',
          label: ctx.scanning ? 'Crawling Azure…' : 'Crawl Azure live',
          tone: 'mint',
          disabled: ctx.scanning,
          onClick: () => ctx.triggerScan(),
        },
      ],
    },
  ]
}

const ACTION_TONE_CLASSES = {
  mint: 'border-[#4DAB9A]/35 bg-[#1F352E] text-[#4DAB9A] hover:bg-[#254038]',
  apricot: 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFA344] hover:bg-[#4A3222]',
  sky: 'border-[#529CCA]/35 bg-[#1E3244] text-[#529CCA] hover:bg-[#243B50]',
  lavender: 'border-[#9A6DD7]/35 bg-[#312442] text-[#9A6DD7] hover:bg-[#3A2B4F]',
  rose: 'border-[#FF7369]/35 bg-[#3D2222] text-[#FF7369] hover:bg-[#492929]',
}

export default function GuidedWalkthrough({
  open,
  stepIndex,
  onStepChange,
  onClose,
  posture,
  selectedId,
  xraySubTab,
  rbacOpen,
  simulateOpen,
  overlaySuppressed = false,
  scanning = false,
  onNavigateTab,
  onOpenXray,
  onOpenBenchmarks,
  onFocusBenchmarkCell,
  onOpenTopology,
  onToggleRbacModal,
  onOpenSimulate,
  onCloseOverlays,
  onTriggerScan,
}) {
  const maskId = useId().replace(/:/g, '')
  const { prefersReducedMotion } = useMotion()
  const [minimized, setMinimized] = useState(false)
  const [dockOverride, setDockOverride] = useState(null)
  const [cutoutRect, setCutoutRect] = useState(null)
  const [viewportSize, setViewportSize] = useState(() => ({
    width: typeof window !== 'undefined' ? window.innerWidth : 1280,
    height: typeof window !== 'undefined' ? window.innerHeight : 800,
  }))
  const lastEnteredStepRef = useRef(null)

  const stops = useMemo(() => buildTourStops(), [])
  const safeIndex = Math.max(0, Math.min(stops.length - 1, stepIndex || 0))
  const currentStop = stops[safeIndex]
  const dockSide = dockOverride || currentStop.defaultDock || 'right'

  const workloads = posture?.workloads || []

  const tourContext = useMemo(
    () => ({
      workloads,
      selectedId,
      xraySubTab,
      rbacOpen,
      simulateOpen,
      scanning,
      navigateTab: (tab) => onNavigateTab?.(tab),
      openXray: (id, sub) => onOpenXray?.(id, sub),
      openBenchmarks: (id, fw) => onOpenBenchmarks?.(id, fw),
      focusBenchmarkCell: (workloadId, controlId) =>
        onFocusBenchmarkCell?.(workloadId, controlId),
      openTopology: (id) => onOpenTopology?.(id),
      toggleRbacModal: () => onToggleRbacModal?.(),
      openSimulate: () => onOpenSimulate?.(),
      closeOverlays: () => onCloseOverlays?.(),
      triggerScan: () => onTriggerScan?.(),
      goToStep: (idx) => onStepChange?.(idx),
    }),
    [
      workloads,
      selectedId,
      xraySubTab,
      rbacOpen,
      simulateOpen,
      scanning,
      onNavigateTab,
      onOpenXray,
      onOpenBenchmarks,
      onFocusBenchmarkCell,
      onOpenTopology,
      onToggleRbacModal,
      onOpenSimulate,
      onCloseOverlays,
      onTriggerScan,
      onStepChange,
    ]
  )

  const findMatchedElements = useCallback((stop) => {
    if (typeof document === 'undefined' || !stop) return []
    const gather = (selectorList) => {
      const nodes = []
      for (const sel of selectorList || []) {
        document.querySelectorAll(sel).forEach((el) => {
          const r = el.getBoundingClientRect()
          if (r.width > 0 && r.height > 0) nodes.push(el)
        })
      }
      return nodes
    }
    const primary = gather(stop.selectors)
    if (primary.length > 0) return primary
    return gather(stop.fallbackSelectors)
  }, [])

  const measureCutout = useCallback(() => {
    if (!open || !currentStop || typeof window === 'undefined') {
      setCutoutRect(null)
      return
    }
    setViewportSize({ width: window.innerWidth, height: window.innerHeight })
    const els = findMatchedElements(currentStop)
    if (els.length === 0) {
      setCutoutRect(null)
      return
    }

    let minLeft = Infinity
    let minTop = Infinity
    let maxRight = -Infinity
    let maxBottom = -Infinity

    for (const el of els) {
      const r = el.getBoundingClientRect()
      if (r.width <= 0 || r.height <= 0) continue
      minLeft = Math.min(minLeft, r.left)
      minTop = Math.min(minTop, r.top)
      maxRight = Math.max(maxRight, r.right)
      maxBottom = Math.max(maxBottom, r.bottom)
    }

    if (!Number.isFinite(minLeft)) {
      setCutoutRect(null)
      return
    }

    const pad = 10
    const left = Math.max(8, minLeft - pad)
    const top = Math.max(8, minTop - pad)
    const right = Math.min(window.innerWidth - 8, maxRight + pad)
    const bottom = Math.min(window.innerHeight - 8, maxBottom + pad)

    if (right <= left || bottom <= top) {
      setCutoutRect(null)
      return
    }

    setCutoutRect({
      x: Math.round(left),
      y: Math.round(top),
      width: Math.round(right - left),
      height: Math.round(bottom - top),
    })
  }, [open, currentStop, findMatchedElements])

  // Trigger stop onEnter when opened or step changes
  useEffect(() => {
    if (!open) {
      lastEnteredStepRef.current = null
      return
    }
    if (lastEnteredStepRef.current === safeIndex) return
    lastEnteredStepRef.current = safeIndex
    setDockOverride(null)
    setMinimized(false)
    currentStop?.onEnter?.(tourContext)
  }, [open, safeIndex, currentStop, tourContext])

  // Smooth scroll target into view when step changes
  useEffect(() => {
    if (!open || !currentStop || typeof window === 'undefined') return undefined
    const scrollBehavior = prefersReducedMotion ? 'auto' : 'smooth'

    const timer = window.setTimeout(() => {
      if (currentStop.scrollToTop) {
        window.scrollTo({ top: 0, behavior: scrollBehavior })
        return
      }
      const els = findMatchedElements(currentStop)
      if (els.length === 0) return
      const firstRect = els[0].getBoundingClientRect()
      if (firstRect.top < 118 || firstRect.top > window.innerHeight - 160) {
        const targetTop = Math.max(0, window.scrollY + firstRect.top - 118)
        window.scrollTo({ top: targetTop, behavior: scrollBehavior })
      }
    }, 60)

    return () => window.clearTimeout(timer)
  }, [open, safeIndex, currentStop, findMatchedElements, prefersReducedMotion])

  // Keep spotlight bounding box synchronized on scroll, resize, and DOM layout shifts
  useEffect(() => {
    if (!open || typeof window === 'undefined') {
      setCutoutRect(null)
      return undefined
    }

    let rafId = null
    const scheduleMeasure = () => {
      if (rafId !== null) window.cancelAnimationFrame(rafId)
      rafId = window.requestAnimationFrame(() => {
        rafId = null
        measureCutout()
      })
    }

    scheduleMeasure()
    const t1 = window.setTimeout(scheduleMeasure, 80)
    const t2 = window.setTimeout(scheduleMeasure, 240)
    const t3 = window.setTimeout(scheduleMeasure, 480)

    window.addEventListener('scroll', scheduleMeasure, { capture: true, passive: true })
    window.addEventListener('resize', scheduleMeasure, { passive: true })

    let ro = null
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(scheduleMeasure)
      ro.observe(document.body)
      for (const el of findMatchedElements(currentStop)) {
        ro.observe(el)
      }
    }

    return () => {
      if (rafId !== null) window.cancelAnimationFrame(rafId)
      window.clearTimeout(t1)
      window.clearTimeout(t2)
      window.clearTimeout(t3)
      window.removeEventListener('scroll', scheduleMeasure, { capture: true })
      window.removeEventListener('resize', scheduleMeasure)
      if (ro) ro.disconnect()
    }
  }, [open, safeIndex, currentStop, selectedId, xraySubTab, posture, measureCutout, findMatchedElements])

  // Keyboard navigation: ArrowLeft / ArrowRight / Escape
  useEffect(() => {
    if (!open) return undefined
    const onKeyDown = (e) => {
      const target = e.target
      if (
        target instanceof Element &&
        (['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName) ||
          target.closest('[contenteditable="true"]'))
      ) {
        return
      }
      if (e.key === 'ArrowRight') {
        e.preventDefault()
        if (safeIndex < stops.length - 1) onStepChange?.(safeIndex + 1)
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault()
        if (safeIndex > 0) onStepChange?.(safeIndex - 1)
      } else if (e.key === 'Escape' && !overlaySuppressed) {
        e.preventDefault()
        onClose?.()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, safeIndex, stops.length, overlaySuppressed, onStepChange, onClose])

  if (!open || !currentStop) return null

  const quickActions = currentStop.actions ? currentStop.actions(tourContext) : []
  const dockPositionClass = dockSide === 'left' ? 'left-5' : 'right-5'
  const isLastStep = safeIndex === stops.length - 1

  return (
    <>
      {/* Click-through SVG Spotlight Backdrop + Highlight Ring */}
      <div
        aria-hidden="true"
        className={`pointer-events-none fixed inset-0 z-[60] transition-opacity duration-200 ${
          overlaySuppressed ? 'opacity-0' : 'opacity-100'
        }`}
      >
        <svg
          width={viewportSize.width}
          height={viewportSize.height}
          className="block h-full w-full"
        >
          <defs>
            <mask id={maskId}>
              <rect x="0" y="0" width="100%" height="100%" fill="white" />
              {cutoutRect && (
                <rect
                  x={cutoutRect.x}
                  y={cutoutRect.y}
                  width={cutoutRect.width}
                  height={cutoutRect.height}
                  rx="18"
                  ry="18"
                  fill="black"
                />
              )}
            </mask>
          </defs>
          <rect
            x="0"
            y="0"
            width="100%"
            height="100%"
            fill="rgba(10, 10, 10, 0.66)"
            mask={`url(#${maskId})`}
          />
        </svg>

        {cutoutRect && (
          <div
            className="fixed rounded-[18px] border-2 border-[#FFA344]/85 shadow-[0_0_0_4px_rgba(255,163,68,0.16),0_0_28px_rgba(255,163,68,0.24)] transition-all duration-200"
            style={{
              left: `${cutoutRect.x}px`,
              top: `${cutoutRect.y}px`,
              width: `${cutoutRect.width}px`,
              height: `${cutoutRect.height}px`,
            }}
          />
        )}
      </div>

      {/* Interactive Floating Guide Card */}
      <aside
        aria-label="Interactive architecture and evidence tour"
        className={`pointer-events-auto fixed bottom-5 ${dockPositionClass} z-[70] w-[calc(100vw-2.5rem)] max-w-[400px]`}
      >
        {minimized ? (
          <div className="studio-dock flex items-center justify-between gap-2.5 rounded-2xl border border-[#FFA344]/30 px-3.5 py-2.5 shadow-2xl">
            <div className="flex min-w-0 items-center gap-2">
              <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-[#FFA344]/35 bg-[#3F2A1D] px-2 py-0.5 font-mono text-[10.5px] font-semibold text-[#FFA344] tabular-nums">
                <Compass className="h-3 w-3" />
                {currentStop.stepNumber}/{stops.length}
              </span>
              <span className="truncate text-xs font-semibold text-[#F0F0EF]">
                {currentStop.shortTitle}
              </span>
            </div>

            <div className="flex shrink-0 items-center gap-1.5">
              <button
                type="button"
                onClick={() => setMinimized(false)}
                className="inline-flex items-center gap-1 rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2 py-1 text-[11px] font-semibold text-[#E6E6E5] hover:bg-[#3A3A39]"
                aria-label="Expand walkthrough card"
              >
                <Maximize2 className="h-3 w-3" />
                <span>Expand</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  isLastStep ? onClose?.() : onStepChange?.(safeIndex + 1)
                }
                className="inline-flex items-center gap-1 rounded-lg bg-[#E6E6E5] px-2.5 py-1 text-[11px] font-semibold text-[#191919] hover:bg-[#F2F2F0]"
              >
                <span>{isLastStep ? 'Done' : 'Next →'}</span>
              </button>
            </div>
          </div>
        ) : (
          <div className="studio-dock flex max-h-[calc(100vh-6.5rem)] flex-col overflow-hidden rounded-2xl border border-white/[0.12] shadow-2xl">
            {/* Header Strip */}
            <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] bg-[#252525]/90 px-4 py-2.5">
              <div className="flex min-w-0 items-center gap-2">
                <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-[#FFA344]/35 bg-[#3F2A1D] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#FFA344] tabular-nums">
                  <Compass className="h-3 w-3" />
                  STOP {currentStop.stepNumber} OF {stops.length}
                </span>
                <span className="truncate text-[11px] font-medium text-[#9B9A97]">
                  {currentStop.sectionBadge}
                </span>
              </div>

              <div className="flex shrink-0 items-center gap-1">
                <button
                  type="button"
                  onClick={() => setDockOverride(dockSide === 'left' ? 'right' : 'left')}
                  title={`Dock card on ${dockSide === 'left' ? 'right' : 'left'}`}
                  aria-label="Swap card dock side"
                  className="rounded-lg border border-white/[0.08] bg-[#2F2F2F] p-1 text-[#9B9A97] transition hover:text-[#E6E6E5]"
                >
                  <ArrowLeftRight className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => setMinimized(true)}
                  title="Minimize guide"
                  aria-label="Minimize guide"
                  className="rounded-lg border border-white/[0.08] bg-[#2F2F2F] p-1 text-[#9B9A97] transition hover:text-[#E6E6E5]"
                >
                  <Minimize2 className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={onClose}
                  title="Close guided tour"
                  aria-label="Close guided tour"
                  className="rounded-lg border border-white/[0.08] bg-[#2F2F2F] p-1 text-[#9B9A97] transition hover:text-[#E6E6E5]"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            {/* Clickable 8-Stop Jump Bar */}
            <div className="grid grid-cols-8 gap-1 border-b border-white/[0.07] bg-[#191919]/80 px-4 py-2">
              {stops.map((s, idx) => {
                const isCurrent = idx === safeIndex
                const isVisited = idx < safeIndex
                return (
                  <button
                    key={s.id}
                    type="button"
                    title={`${s.stepNumber}. ${s.shortTitle}`}
                    onClick={() => onStepChange?.(idx)}
                    className={`group flex flex-col items-center gap-1 rounded-md py-1 transition ${
                      isCurrent
                        ? 'bg-[#2B211B] text-[#FFA344]'
                        : 'text-[#9B9A97] hover:bg-[#252525] hover:text-[#E6E6E5]'
                    }`}
                  >
                    <span
                      className={`h-1.5 w-full rounded-full transition ${
                        isCurrent
                          ? 'bg-[#FFA344]'
                          : isVisited
                            ? 'bg-[#4DAB9A]/70'
                            : 'bg-white/[0.12] group-hover:bg-white/[0.25]'
                      }`}
                    />
                    <span className="font-mono text-[9.5px] font-semibold tabular-nums">
                      {s.stepNumber}
                    </span>
                  </button>
                )
              })}
            </div>

            {/* Scrollable Body */}
            <div className="space-y-3 overflow-y-auto px-4 py-3.5">
              <div>
                <h2 className="text-sm font-semibold leading-snug text-[#F0F0EF]">
                  {currentStop.title}
                </h2>
                <p className="mt-1.5 text-xs leading-relaxed text-[#E6E6E5]/90">
                  {currentStop.summary}
                </p>
              </div>

              {/* What to look for */}
              <div className="rounded-xl border border-white/[0.08] bg-[#202020]/90 p-3">
                <div className="flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-wide text-[#FFA344]">
                  <Eye className="h-3.5 w-3.5" />
                  <span>What to look for on screen</span>
                </div>
                <ul className="mt-2 space-y-1.5">
                  {currentStop.lookFor.map((item, idx) => (
                    <li
                      key={idx}
                      className="flex items-start gap-2 text-[11.5px] leading-snug text-[#E6E6E5]"
                    >
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#4DAB9A]" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* How it works under the hood */}
              <div className="studio-well rounded-xl p-3">
                <div className="flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-wide text-[#529CCA]">
                  <Cpu className="h-3.5 w-3.5" />
                  <span>How it works under the hood</span>
                </div>
                <p className="mt-1.5 text-[11.5px] leading-relaxed text-[#9B9A97]">
                  {currentStop.underTheHood}
                </p>
              </div>

              {/* Live Interactive Actions */}
              {quickActions.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  {quickActions.map((act) => (
                    <button
                      key={act.id}
                      type="button"
                      disabled={act.disabled}
                      onClick={act.onClick}
                      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold transition disabled:opacity-50 ${
                        ACTION_TONE_CLASSES[act.tone] || ACTION_TONE_CLASSES.apricot
                      } ${act.active ? 'ring-1 ring-white/40' : ''}`}
                    >
                      <Sparkles className="h-3 w-3 shrink-0" />
                      <span>{act.label}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Footer Controls */}
            <div className="flex items-center justify-between gap-2 border-t border-white/[0.08] bg-[#191919]/90 px-4 py-2.5">
              <button
                type="button"
                disabled={safeIndex === 0}
                onClick={() => onStepChange?.(safeIndex - 1)}
                className="inline-flex items-center gap-1 rounded-lg border border-white/[0.10] bg-[#252525] px-2.5 py-1.5 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#303030] disabled:opacity-40"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                <span>Back</span>
              </button>

              <span className="hidden font-mono text-[10px] text-[#6E6D6A] sm:inline">
                ← / → · Esc
              </span>

              {isLastStep ? (
                <button
                  type="button"
                  onClick={onClose}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#4DAB9A] px-3.5 py-1.5 text-xs font-semibold text-[#111917] transition hover:brightness-110"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>Finish tour</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => onStepChange?.(safeIndex + 1)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#E6E6E5] px-3.5 py-1.5 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0]"
                >
                  <span>Next stop</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>
        )}
      </aside>
    </>
  )
}
