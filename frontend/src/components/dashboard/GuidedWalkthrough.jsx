import React, {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Clock,
  Compass,
  Cpu,
  Eye,
  GripHorizontal,
  Layers,
  LocateFixed,
  Maximize2,
  Minimize2,
  Sparkles,
  X,
} from 'lucide-react'
import { useMotion } from '../../motion/MotionProvider'

const MASCOTS = {
  discover: {
    src: '/media/mascot-discover.png',
    alt: 'Cloud discovery guide mascot',
    badgeTone: 'border-[#FFA344]/35 bg-[#2E2118]',
  },
  agents: {
    src: '/media/mascot-agents.png',
    alt: 'Agent execution guide mascot',
    badgeTone: 'border-[#9A6DD7]/35 bg-[#261E33]',
  },
  shadow: {
    src: '/media/mascot-shadow.png',
    alt: 'Shadow traffic hunter mascot',
    badgeTone: 'border-[#FFA344]/35 bg-[#292019]',
  },
  guard: {
    src: '/media/mascot-guard.png',
    alt: 'Compliance guardrail mascot',
    badgeTone: 'border-[#4DAB9A]/35 bg-[#192B26]',
  },
}

const DEFAULT_CARD_WIDTH = 364
const DEFAULT_CARD_MAX_HEIGHT = 560
const WELCOME_CARD_WIDTH = 368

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

function buildAllStops() {
  return [
    {
      id: 'overview-triage',
      quick: true,
      mascot: 'discover',
      shortTitle: 'Overview Triage',
      sectionBadge: 'Step 1 of 5: Overview',
      title: 'Triage Risky, Shadow & Drifting AI Across Clouds',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="cross-cloud-overview"]', '[data-tour="kpi-row"]'],
      fallbackSelectors: ['[data-tour="triage-table"]', 'main'],
      summary:
        'Start from one compact summary across Azure, AWS, and GCP. Risky workloads, Shadow AI, observability gaps, and shift-left shortcuts sit above the fold so you act immediately.',
      lookFor: [
        'Use the cloud switcher and single-line Scopes disclosure to verify read-only access without cluttering triage.',
        'Jump straight into Code & IaC or Registry & Passports from the shift-left strip.',
      ],
      underTheHood:
        'Cloud adapters normalize inventory, OpenTelemetry traces, audit logs, and port-443 egress into one model stored locally in SQLite for scan-to-scan drift.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('overview')
      },
      actions: (ctx) => [
        {
          id: 'toggle-rbac',
          label: ctx.rbacOpen ? 'Hide Reader proof' : 'Inspect Reader proof',
          tone: 'mint',
          onClick: () => ctx.toggleRbacModal(),
        },
        {
          id: 'open-code-next',
          label: 'Open Code & IaC',
          tone: 'apricot',
          onClick: () => ctx.goToStep(1),
        },
      ],
    },
    {
      id: 'code-iac',
      quick: true,
      mascot: 'agents',
      shortTitle: 'Code & IaC',
      sectionBadge: 'Step 2 of 5: Left of Chain',
      title: 'Trace Repos, MCP Servers & CI/CD Findings (CICD1 to CICD7)',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="lineage-stepper"]', '[data-tour="code-repos"]', '[data-tour="code-cicd-panel"]'],
      fallbackSelectors: ['main'],
      summary:
        'See what engineers declared before deployment. Scanned GitHub, GitLab, and Bitbucket repos surface AI SDKs, Terraform/Bicep resources, MCP server manifests, and pipeline risks.',
      lookFor: [
        'Click any repository card to filter Terraform/IaC declarations and CI/CD findings together.',
        'MCP manifest badges flag discovered tool definitions while keeping secret values scrubbed.',
        'CI/CD rules CICD1 through CICD7 carry plain-language titles and copyable remediation guidance.',
      ],
      underTheHood:
        'Source scanning runs read-only against configured SCM repos and links declared resources directly to live cloud workloads using deterministic name, tag, and endpoint matching.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('code')
      },
      actions: (ctx) => [
        {
          id: 'jump-drift-step',
          label: 'Inspect IaC drift diff',
          tone: 'apricot',
          onClick: () => ctx.goToStep(2),
        },
      ],
    },
    {
      id: 'iac-drift',
      quick: true,
      mascot: 'shadow',
      shortTitle: 'IaC Drift Diff',
      sectionBadge: 'Step 3 of 5: Declared vs Live',
      title: 'Inline IaC Drift Diff: Declared Template vs Live Cloud',
      preferredSide: 'below-right',
      scrollToTop: false,
      selectors: ['[data-tour="iac-drift-diff"]', '[data-tour="iac-table"]'],
      fallbackSelectors: ['[data-tour="code-cicd-panel"]', 'main'],
      summary:
        'No hidden hover tooltips. Expand any drifted Terraform or Bicep row inline to compare the declared configuration against live cloud posture side by side.',
      lookFor: [
        'Spot mismatches such as local auth disabled in code but enabled live, or public network access enabled after deploy.',
        'Click View in registry on a matched row to open that exact asset in Registry & Passports.',
      ],
      underTheHood:
        'Reconciliation compares parsed IaC attributes against the latest read-only cloud snapshot and classifies each resource as Matched, Drifted, Planned (not deployed), or External.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('code')
      },
      actions: (ctx) => [
        {
          id: 'jump-registry-step',
          label: 'Go to Registry approval',
          tone: 'sky',
          onClick: () => ctx.goToStep(3),
        },
      ],
    },
    {
      id: 'registry-approval',
      quick: true,
      mascot: 'guard',
      shortTitle: 'Registry Approval',
      sectionBadge: 'Step 4 of 5: Right of Chain',
      title: 'Approve, Waive & Inherit Ownership in the Unified Registry',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="unified-registry"]', '[data-tour="registry-queue"]'],
      fallbackSelectors: ['main'],
      summary:
        'Work one prioritized governance queue covering Needs Approval, Shadow AI, Coverage Gaps, Drift, Not Deployed, and External Code-Only assets.',
      lookFor: [
        'Assets inherit owner suggestions from repository CODEOWNERS and cloud tags so triage starts pre-assigned.',
        'Separation of duties and audit history track who approved, waived, or re-approved each asset after drift.',
        'In Demo mode, actions stay clearly labeled as read-only while letting you inspect every workflow state.',
      ],
      underTheHood:
        'Governance transitions validate owner presence and write append-only audit events so every approval decision stays defensible for security reviews.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('registry')
      },
      actions: (ctx) => [
        {
          id: 'jump-passport-step',
          label: 'See AI Passport export',
          tone: 'mint',
          onClick: () => ctx.goToStep(4),
        },
      ],
    },
    {
      id: 'passport-export',
      quick: true,
      mascot: 'discover',
      shortTitle: 'AI Passport Export',
      sectionBadge: 'Step 5 of 5: Proof & Audit',
      title: 'Cloud-Neutral AI Passport & Redacted Exports',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="passport-export"]'],
      fallbackSelectors: ['main'],
      summary:
        'Close the loop with one AI Passport per workload uniting ownership, models, permissions, lineage, IaC drift status, observability, and benchmark controls.',
      lookFor: [
        'Export as Print to PDF, Markdown, JSON, or CycloneDX AI-BOM in one click.',
        'Exports are redacted: no raw prompts, secret values, or environment values are ever included.',
        'Use Jump to Code & IaC on any drifted card to return straight to its source declaration.',
      ],
      underTheHood:
        'Passports combine normalized cloud adapter records with CI/CD and registry lineage into a single schema safe to share with risk, audit, and platform teams.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('registry')
      },
      actions: () => [],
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

function overlapArea(a, b) {
  if (!a || !b) return 0
  const ox = Math.max(0, Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x))
  const oy = Math.max(0, Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y))
  return ox * oy
}

function inflateRect(r, gap) {
  return {
    x: r.x - gap,
    y: r.y - gap,
    width: r.width + gap * 2,
    height: r.height + gap * 2,
  }
}

function clampCardPos(x, y, cardW, cardH, vw, vh) {
  const pad = 16
  const topSafe = 78
  const minX = pad
  const maxX = Math.max(pad, vw - cardW - pad)
  const minY = topSafe
  const maxY = Math.max(topSafe, vh - cardH - pad)
  return {
    x: Math.round(Math.min(maxX, Math.max(minX, x))),
    y: Math.round(Math.min(maxY, Math.max(minY, y))),
  }
}

function solveCardPosition(cutout, cardW, cardH, vw, vh, preferredSide = 'right', prevPos = null) {
  const fallback = clampCardPos(
    preferredSide.includes('left') ? 16 : vw - cardW - 16,
    vh - cardH - 16,
    cardW,
    cardH,
    vw,
    vh
  )
  if (!cutout) return fallback

  const gap = 16
  const avoid = inflateRect(cutout, 12)

  const rawCandidates = [
    {
      tag: 'left',
      x: cutout.x - gap - cardW,
      y: cutout.y + cutout.height - cardH,
    },
    {
      tag: 'left',
      x: cutout.x - gap - cardW,
      y: cutout.y,
    },
    {
      tag: 'right',
      x: cutout.x + cutout.width + gap,
      y: cutout.y,
    },
    {
      tag: 'right',
      x: cutout.x + cutout.width + gap,
      y: cutout.y + cutout.height - cardH,
    },
    {
      tag: 'below-left',
      x: 16,
      y: cutout.y + cutout.height + gap,
    },
    {
      tag: 'below-right',
      x: vw - cardW - 16,
      y: cutout.y + cutout.height + gap,
    },
    {
      tag: 'above-left',
      x: 16,
      y: cutout.y - gap - cardH,
    },
    {
      tag: 'above-right',
      x: vw - cardW - 16,
      y: cutout.y - gap - cardH,
    },
    { tag: 'bottom-left', x: 16, y: vh - cardH - 16 },
    { tag: 'bottom-right', x: vw - cardW - 16, y: vh - cardH - 16 },
    { tag: 'top-left', x: 16, y: 78 },
    { tag: 'top-right', x: vw - cardW - 16, y: 78 },
  ]

  let best = null
  for (const cand of rawCandidates) {
    const pos = clampCardPos(cand.x, cand.y, cardW, cardH, vw, vh)
    const rect = { x: pos.x, y: pos.y, width: cardW, height: cardH }
    const rawOv = overlapArea(rect, cutout)
    const paddedOv = overlapArea(rect, avoid)
    const prefPenalty = cand.tag === preferredSide ? 0 : 1
    const dist = prevPos
      ? Math.hypot(pos.x - prevPos.x, pos.y - prevPos.y)
      : 0

    if (
      !best ||
      rawOv < best.rawOv - 1 ||
      (Math.abs(rawOv - best.rawOv) <= 1 && paddedOv < best.paddedOv - 1) ||
      (Math.abs(rawOv - best.rawOv) <= 1 &&
        Math.abs(paddedOv - best.paddedOv) <= 1 &&
        (prefPenalty < best.prefPenalty ||
          (prefPenalty === best.prefPenalty && dist < best.dist)))
    ) {
      best = { pos, rawOv, paddedOv, prefPenalty, dist }
    }
  }

  return best ? best.pos : fallback
}

export default function GuidedWalkthrough({
  stage = 'closed', // 'closed' | 'welcome' | 'active'
  tourMode = 'quick', // 'quick' | 'full'
  stepIndex = 0,
  onStepChange,
  onStartTour,
  onChangeTourMode,
  onDismissWelcome,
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
  const [benchmarkTargetMode, setBenchmarkTargetMode] = useState('matrix') // 'matrix' | 'proof'
  const [cardWidth, setCardWidth] = useState(DEFAULT_CARD_WIDTH)
  const [cardMaxHeight, setCardMaxHeight] = useState(DEFAULT_CARD_MAX_HEIGHT)
  const [manualPos, setManualPos] = useState(null)
  const [isInteracting, setIsInteracting] = useState(false)
  const [solvedCutout, setSolvedCutout] = useState(null)
  const [cardSize, setCardSize] = useState({ width: DEFAULT_CARD_WIDTH, height: 390 })
  const [viewportSize, setViewportSize] = useState(() => ({
    width: typeof window !== 'undefined' ? window.innerWidth : 1280,
    height: typeof window !== 'undefined' ? window.innerHeight : 800,
  }))

  const cardRef = useRef(null)
  const maskRectRef = useRef(null)
  const ringRef = useRef(null)
  const targetRectRef = useRef(null)
  const currentRectRef = useRef(null)
  const isStepGlidingRef = useRef(false)
  const lastEnteredStopKeyRef = useRef(null)
  const lastRenderedPosRef = useRef(null)
  const dragSessionRef = useRef(null)
  const resizeSessionRef = useRef(null)
  const spotlightRafRef = useRef(null)
  const spotlightLastTsRef = useRef(0)

  const isOpen = stage === 'active'
  const isWelcome = stage === 'welcome'

  const isOpenRef = useRef(isOpen)
  const prefersReducedMotionRef = useRef(prefersReducedMotion)
  isOpenRef.current = isOpen
  prefersReducedMotionRef.current = prefersReducedMotion

  const allStops = useMemo(() => buildAllStops(), [])
  const stops = allStops

  const safeIndex = Math.max(0, Math.min(stops.length - 1, stepIndex || 0))
  const currentStop = isOpen ? stops[safeIndex] : null
  const workloads = posture?.workloads || []

  const jumpToStopId = useCallback(
    (stopId) => {
      const idxInCurrent = stops.findIndex((s) => s.id === stopId)
      if (idxInCurrent >= 0) {
        onStepChange?.(idxInCurrent)
        return
      }
      const idxInAll = allStops.findIndex((s) => s.id === stopId)
      if (idxInAll >= 0) {
        onChangeTourMode?.('full')
        onStepChange?.(idxInAll)
      }
    },
    [stops, allStops, onStepChange, onChangeTourMode]
  )

  const tourContext = useMemo(
    () => ({
      workloads,
      selectedId,
      xraySubTab,
      rbacOpen,
      simulateOpen,
      scanning,
      benchmarkTargetMode,
      setBenchmarkTargetMode,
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
      jumpToStopId,
    }),
    [
      workloads,
      selectedId,
      xraySubTab,
      rbacOpen,
      simulateOpen,
      scanning,
      benchmarkTargetMode,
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
      jumpToStopId,
    ]
  )

  const resolveSelectors = useCallback(
    (stop) => {
      if (!stop) return []
      return typeof stop.getSelectors === 'function'
        ? stop.getSelectors(tourContext)
        : stop.selectors || []
    },
    [tourContext]
  )

  const findMatchedElements = useCallback(
    (stop) => {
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
      const primary = gather(resolveSelectors(stop))
      if (primary.length > 0) return primary
      return gather(stop.fallbackSelectors)
    },
    [resolveSelectors]
  )

  const applySpotlightRect = useCallback((r) => {
    if (maskRectRef.current) {
      if (r) {
        maskRectRef.current.setAttribute('x', r.x.toFixed(1))
        maskRectRef.current.setAttribute('y', r.y.toFixed(1))
        maskRectRef.current.setAttribute('width', Math.max(0, r.width).toFixed(1))
        maskRectRef.current.setAttribute('height', Math.max(0, r.height).toFixed(1))
      } else {
        maskRectRef.current.setAttribute('width', '0')
        maskRectRef.current.setAttribute('height', '0')
      }
    }
    if (ringRef.current) {
      if (r) {
        ringRef.current.style.opacity = '1'
        ringRef.current.style.transform = `translate3d(${r.x.toFixed(1)}px, ${r.y.toFixed(1)}px, 0)`
        ringRef.current.style.width = `${Math.max(0, r.width).toFixed(1)}px`
        ringRef.current.style.height = `${Math.max(0, r.height).toFixed(1)}px`
      } else {
        ringRef.current.style.opacity = '0'
      }
    }
  }, [])

  const stopSpotlightLoop = useCallback(() => {
    if (spotlightRafRef.current !== null && typeof window !== 'undefined') {
      window.cancelAnimationFrame(spotlightRafRef.current)
      spotlightRafRef.current = null
    }
  }, [])

  // Converging rAF exponential damper: halts cleanly once target rect delta < 0.5px (zero idle drain)
  const wakeSpotlightLoop = useCallback(() => {
    if (!isOpenRef.current || typeof window === 'undefined') return
    if (spotlightRafRef.current !== null) return
    spotlightLastTsRef.current = performance.now()

    const tick = (now) => {
      spotlightRafRef.current = null
      if (!isOpenRef.current) return

      const dt = Math.min(0.05, Math.max(0.001, (now - spotlightLastTsRef.current) / 1000))
      spotlightLastTsRef.current = now

      const target = targetRectRef.current
      if (!target) {
        currentRectRef.current = null
        applySpotlightRect(null)
        return
      }

      if (prefersReducedMotionRef.current || !currentRectRef.current) {
        currentRectRef.current = { ...target }
        applySpotlightRect(currentRectRef.current)
        return
      }

      const cur = currentRectRef.current
      const lambda = isStepGlidingRef.current ? 13 : 32
      const alpha = 1 - Math.exp(-lambda * dt)
      const next = {
        x: cur.x + (target.x - cur.x) * alpha,
        y: cur.y + (target.y - cur.y) * alpha,
        width: cur.width + (target.width - cur.width) * alpha,
        height: cur.height + (target.height - cur.height) * alpha,
      }

      const converged =
        Math.abs(target.x - next.x) < 0.5 &&
        Math.abs(target.y - next.y) < 0.5 &&
        Math.abs(target.width - next.width) < 0.5 &&
        Math.abs(target.height - next.height) < 0.5

      if (converged) {
        currentRectRef.current = { ...target }
        applySpotlightRect(currentRectRef.current)
        return
      }

      currentRectRef.current = next
      applySpotlightRect(next)
      spotlightRafRef.current = window.requestAnimationFrame(tick)
    }

    spotlightRafRef.current = window.requestAnimationFrame(tick)
  }, [applySpotlightRect])

  const measureTargetBox = useCallback(() => {
    if (!isOpen || !currentStop || typeof window === 'undefined') {
      targetRectRef.current = null
      setSolvedCutout(null)
      wakeSpotlightLoop()
      return
    }
    const vw = window.innerWidth
    const vh = window.innerHeight
    setViewportSize((prev) =>
      prev.width === vw && prev.height === vh ? prev : { width: vw, height: vh }
    )

    const els = findMatchedElements(currentStop)
    if (els.length === 0) {
      targetRectRef.current = null
      setSolvedCutout(null)
      wakeSpotlightLoop()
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
      targetRectRef.current = null
      setSolvedCutout(null)
      wakeSpotlightLoop()
      return
    }

    const pad = 10
    const left = Math.max(8, minLeft - pad)
    const top = Math.max(8, minTop - pad)
    const right = Math.min(vw - 8, maxRight + pad)
    const bottom = Math.min(vh - 8, maxBottom + pad)

    if (right <= left || bottom <= top) {
      targetRectRef.current = null
      setSolvedCutout(null)
      wakeSpotlightLoop()
      return
    }

    const nextRect = {
      x: Math.round(left),
      y: Math.round(top),
      width: Math.round(right - left),
      height: Math.round(bottom - top),
    }

    targetRectRef.current = nextRect
    wakeSpotlightLoop()
    setSolvedCutout((prev) => {
      if (
        prev &&
        Math.abs(prev.x - nextRect.x) <= 2 &&
        Math.abs(prev.y - nextRect.y) <= 2 &&
        Math.abs(prev.width - nextRect.width) <= 2 &&
        Math.abs(prev.height - nextRect.height) <= 2
      ) {
        return prev
      }
      return nextRect
    })
  }, [isOpen, currentStop, findMatchedElements, wakeSpotlightLoop])

  // Enter stop logic when tour opens or stop changes
  useEffect(() => {
    if (!isOpen || !currentStop) {
      lastEnteredStopKeyRef.current = null
      return
    }
    const stopKey = `${tourMode}:${currentStop.id}`
    if (lastEnteredStopKeyRef.current === stopKey) return
    lastEnteredStopKeyRef.current = stopKey
    isStepGlidingRef.current = true
    setMinimized(false)
    currentStop.onEnter?.(tourContext)

    const t = window.setTimeout(() => {
      isStepGlidingRef.current = false
    }, 650)
    return () => window.clearTimeout(t)
  }, [isOpen, tourMode, currentStop, tourContext])

  // Trigger spotlight glide when stop's internal target mode toggles (e.g. matrix <-> proof)
  useEffect(() => {
    if (!isOpen) return undefined
    isStepGlidingRef.current = true
    const t = window.setTimeout(() => {
      isStepGlidingRef.current = false
    }, 600)
    return () => window.clearTimeout(t)
  }, [isOpen, benchmarkTargetMode, xraySubTab, selectedId])

  // Smooth scroll target into view on step transition
  useEffect(() => {
    if (!isOpen || !currentStop || typeof window === 'undefined') return undefined
    const scrollBehavior = prefersReducedMotion ? 'auto' : 'smooth'

    const timer = window.setTimeout(() => {
      if (currentStop.scrollToTop) {
        window.scrollTo({ top: 0, behavior: scrollBehavior })
        return
      }
      const els = findMatchedElements(currentStop)
      if (els.length === 0) return
      const firstRect = els[0].getBoundingClientRect()
      if (
        currentStop.scrollPinTop
          ? Math.abs(firstRect.top - 108) > 14
          : firstRect.top < 112 || firstRect.top > window.innerHeight - 160
      ) {
        const targetTop = Math.max(0, window.scrollY + firstRect.top - 108)
        window.scrollTo({ top: targetTop, behavior: scrollBehavior })
      }
    }, 60)

    return () => window.clearTimeout(timer)
  }, [isOpen, safeIndex, tourMode, currentStop, findMatchedElements, prefersReducedMotion])

  // Track DOM layout & scroll to keep targetRectRef accurate
  useEffect(() => {
    if (!isOpen || typeof window === 'undefined') {
      targetRectRef.current = null
      currentRectRef.current = null
      setSolvedCutout(null)
      return undefined
    }

    let rafId = null
    const scheduleMeasure = () => {
      if (rafId !== null) window.cancelAnimationFrame(rafId)
      rafId = window.requestAnimationFrame(() => {
        rafId = null
        measureTargetBox()
      })
    }

    scheduleMeasure()
    const t1 = window.setTimeout(scheduleMeasure, 50)
    const t2 = window.setTimeout(scheduleMeasure, 180)
    const t3 = window.setTimeout(scheduleMeasure, 400)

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
  }, [
    isOpen,
    safeIndex,
    tourMode,
    currentStop,
    selectedId,
    xraySubTab,
    benchmarkTargetMode,
    posture,
    measureTargetBox,
    findMatchedElements,
  ])

  // Ensure spotlight loop wakes cleanly on open/reduced-motion change and stops on close/unmount
  useEffect(() => {
    if (!isOpen) {
      stopSpotlightLoop()
      return undefined
    }
    wakeSpotlightLoop()
    return () => stopSpotlightLoop()
  }, [isOpen, prefersReducedMotion, wakeSpotlightLoop, stopSpotlightLoop])

  // Track viewport size cleanly even in welcome stage
  useEffect(() => {
    if (stage === 'closed' || typeof window === 'undefined') return undefined
    const onResize = () => {
      setViewportSize({ width: window.innerWidth, height: window.innerHeight })
    }
    onResize()
    window.addEventListener('resize', onResize, { passive: true })
    return () => window.removeEventListener('resize', onResize)
  }, [stage])

  // Measure rendered floating card size for accurate 2D non-overlapping placement
  useLayoutEffect(() => {
    if (stage === 'closed' || !cardRef.current) return undefined
    const el = cardRef.current
    const updateSize = () => {
      const r = el.getBoundingClientRect()
      if (r.width > 0 && r.height > 0) {
        setCardSize((prev) =>
          Math.abs(prev.width - r.width) <= 2 && Math.abs(prev.height - r.height) <= 2
            ? prev
            : { width: Math.round(r.width), height: Math.round(r.height) }
        )
      }
    }
    updateSize()
    if (typeof ResizeObserver === 'undefined') return undefined
    const ro = new ResizeObserver(updateSize)
    ro.observe(el)
    return () => ro.disconnect()
  }, [stage, safeIndex, tourMode, minimized, cardWidth, cardMaxHeight, benchmarkTargetMode])

  // Auto-snap card out of overlap if user had dragged it and then switched stops
  useEffect(() => {
    if (!isOpen || !manualPos || !solvedCutout) return
    const curRect = {
      x: manualPos.x,
      y: manualPos.y,
      width: cardSize.width,
      height: cardSize.height,
    }
    if (overlapArea(curRect, inflateRect(solvedCutout, 8)) > 0) {
      setManualPos(null)
    }
  }, [isOpen, safeIndex, benchmarkTargetMode, solvedCutout, manualPos, cardSize.width, cardSize.height])

  // Clear manualPos when stage closes
  useEffect(() => {
    if (stage === 'closed') {
      setManualPos(null)
      setMinimized(false)
    }
  }, [stage])

  // Keyboard navigation
  useEffect(() => {
    if (stage === 'closed') return undefined
    const onKeyDown = (e) => {
      const target = e.target
      if (
        target instanceof Element &&
        (['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName) ||
          target.closest('[contenteditable="true"]'))
      ) {
        return
      }
      if (isOpen) {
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
      } else if (isWelcome && e.key === 'Escape' && !overlaySuppressed) {
        e.preventDefault()
        onDismissWelcome?.()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [
    stage,
    isOpen,
    isWelcome,
    safeIndex,
    stops.length,
    overlaySuppressed,
    onStepChange,
    onClose,
    onDismissWelcome,
  ])

  const effectiveCardWidth = isWelcome
    ? Math.min(WELCOME_CARD_WIDTH, Math.max(296, viewportSize.width - 24))
    : minimized
      ? Math.min(312, Math.max(260, viewportSize.width - 24))
      : Math.min(cardWidth, Math.max(296, viewportSize.width - 24))

  const effectiveCardMaxHeight = Math.min(
    cardMaxHeight,
    Math.max(250, viewportSize.height - 32)
  )

  const resolvedPos = useMemo(() => {
    if (stage === 'closed') return { x: 16, y: 80 }
    if (manualPos) {
      return clampCardPos(
        manualPos.x,
        manualPos.y,
        cardSize.width || effectiveCardWidth,
        cardSize.height || 360,
        viewportSize.width,
        viewportSize.height
      )
    }
    if (isWelcome) {
      return clampCardPos(
        viewportSize.width - effectiveCardWidth - 24,
        viewportSize.height - (cardSize.height || 280) - 24,
        effectiveCardWidth,
        cardSize.height || 280,
        viewportSize.width,
        viewportSize.height
      )
    }
    const prefSide = currentStop
      ? typeof currentStop.getPreferredSide === 'function'
        ? currentStop.getPreferredSide(tourContext)
        : currentStop.preferredSide || 'right'
      : 'right'

    return solveCardPosition(
      solvedCutout,
      cardSize.width || effectiveCardWidth,
      cardSize.height || 390,
      viewportSize.width,
      viewportSize.height,
      prefSide,
      lastRenderedPosRef.current
    )
  }, [
    stage,
    manualPos,
    isWelcome,
    currentStop,
    tourContext,
    solvedCutout,
    cardSize.width,
    cardSize.height,
    effectiveCardWidth,
    viewportSize.width,
    viewportSize.height,
  ])

  useEffect(() => {
    lastRenderedPosRef.current = resolvedPos
  }, [resolvedPos])

  // Pointer-capture drag-to-move
  const handleDragPointerDown = (e) => {
    if (e.button !== 0) return
    if (e.target instanceof Element && e.target.closest('button')) return
    e.preventDefault()
    e.currentTarget.setPointerCapture(e.pointerId)
    setIsInteracting(true)
    dragSessionRef.current = {
      pointerId: e.pointerId,
      startX: e.clientX,
      startY: e.clientY,
      originX: resolvedPos.x,
      originY: resolvedPos.y,
    }
  }

  const handleDragPointerMove = (e) => {
    const sess = dragSessionRef.current
    if (!sess || sess.pointerId !== e.pointerId) return
    const dx = e.clientX - sess.startX
    const dy = e.clientY - sess.startY
    const pad = 12
    const maxX = Math.max(pad, viewportSize.width - (cardSize.width || effectiveCardWidth) - pad)
    const maxY = Math.max(pad, viewportSize.height - Math.min(cardSize.height || 220, 140) - pad)
    setManualPos({
      x: Math.round(Math.min(maxX, Math.max(pad, sess.originX + dx))),
      y: Math.round(Math.min(maxY, Math.max(pad, sess.originY + dy))),
    })
  }

  const handleDragPointerUp = (e) => {
    const sess = dragSessionRef.current
    if (!sess || sess.pointerId !== e.pointerId) return
    dragSessionRef.current = null
    setIsInteracting(false)
    try {
      e.currentTarget.releasePointerCapture(e.pointerId)
    } catch {
      // Ignore if pointer already released
    }
  }

  // Pointer-capture drag-to-resize (edges & corners)
  const handleResizePointerDown = (edge, e) => {
    if (e.button !== 0) return
    e.preventDefault()
    e.stopPropagation()
    e.currentTarget.setPointerCapture(e.pointerId)
    setIsInteracting(true)
    resizeSessionRef.current = {
      pointerId: e.pointerId,
      edge,
      startX: e.clientX,
      startY: e.clientY,
      originW: cardSize.width || effectiveCardWidth,
      originH: cardSize.height || effectiveCardMaxHeight,
      originX: resolvedPos.x,
      originY: resolvedPos.y,
    }
  }

  const handleResizePointerMove = (e) => {
    const sess = resizeSessionRef.current
    if (!sess || sess.pointerId !== e.pointerId) return
    const dx = e.clientX - sess.startX
    const dy = e.clientY - sess.startY
    const minW = 300
    const maxW = Math.min(540, viewportSize.width - 24)
    const minH = 250
    const maxH = Math.max(minH, viewportSize.height - 32)

    if (sess.edge === 'e' || sess.edge === 'se') {
      const nextW = Math.round(Math.min(maxW, Math.max(minW, sess.originW + dx)))
      setCardWidth(nextW)
    }
    if (sess.edge === 'sw') {
      const nextW = Math.round(Math.min(maxW, Math.max(minW, sess.originW - dx)))
      const appliedDx = sess.originW - nextW
      setCardWidth(nextW)
      setManualPos({
        x: Math.round(Math.max(12, sess.originX + appliedDx)),
        y: sess.originY,
      })
    }
    if (sess.edge === 's' || sess.edge === 'se' || sess.edge === 'sw') {
      const nextH = Math.round(Math.min(maxH, Math.max(minH, sess.originH + dy)))
      setCardMaxHeight(nextH)
    }
  }

  const handleResizePointerUp = (e) => {
    const sess = resizeSessionRef.current
    if (!sess || sess.pointerId !== e.pointerId) return
    resizeSessionRef.current = null
    setIsInteracting(false)
    try {
      e.currentTarget.releasePointerCapture(e.pointerId)
    } catch {
      // Ignore if pointer already released
    }
  }

  if (stage === 'closed') return null

  const cardTransition =
    isInteracting || prefersReducedMotion
      ? 'none'
      : 'transform 520ms cubic-bezier(0.22, 1, 0.36, 1)'

  // Welcome Prompt Card (First Visit Auto-Open)
  if (isWelcome) {
    return (
      <aside
        ref={cardRef}
        aria-label="Interactive studio tour welcome"
        style={{
          top: 0,
          left: 0,
          width: `${effectiveCardWidth}px`,
          transform: `translate3d(${resolvedPos.x}px, ${resolvedPos.y}px, 0)`,
          transition: cardTransition,
        }}
        className="pointer-events-auto fixed z-[70]"
      >
        <div className="studio-dock tour-card-border-glow overflow-hidden rounded-2xl border border-white/[0.12] shadow-2xl">
          {/* Draggable header handle */}
          <div
            onPointerDown={handleDragPointerDown}
            onPointerMove={handleDragPointerMove}
            onPointerUp={handleDragPointerUp}
            onPointerCancel={handleDragPointerUp}
            className="flex cursor-grab items-center justify-between gap-2 border-b border-white/[0.08] bg-[#252525]/92 px-3.5 py-2 select-none active:cursor-grabbing"
          >
            <div className="flex items-center gap-2">
              <GripHorizontal className="h-3.5 w-3.5 text-[#6E6D6A]" />
              <span className="inline-flex items-center gap-1 rounded-full border border-[#FFA344]/35 bg-[#3F2A1D] px-2 py-0.5 text-[10px] font-semibold text-[#FFA344]">
                <Sparkles className="h-2.5 w-2.5" />
                Studio Guide
              </span>
            </div>

            <button
              type="button"
              onClick={onDismissWelcome}
              aria-label="Dismiss guide prompt"
              className="rounded-lg border border-white/[0.08] bg-[#2F2F2F] p-1 text-[#9B9A97] transition hover:text-[#E6E6E5]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="p-4">
            <div className="flex items-start gap-3">
              <div className="relative flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl border border-[#FFA344]/35 bg-gradient-to-br from-[#2E2118] via-[#222026] to-[#1A2623] p-1.5 shadow-inner">
                <img
                  src={MASCOTS.agents.src}
                  alt={MASCOTS.agents.alt}
                  className="tour-mascot-float h-full w-full object-contain drop-shadow-[0_6px_12px_rgba(0,0,0,0.45)]"
                />
              </div>

              <div className="min-w-0 flex-1">
                <h2 className="text-sm font-semibold leading-snug text-[#F0F0EF]">
                  Take the 5-stop walkthrough
                </h2>
                <p className="mt-1 text-[11.5px] leading-relaxed text-[#9B9A97]">
                  Follow the full chain from Overview triage to Code &amp; IaC, inline drift diffs, Registry approval, and redacted AI Passport exports.
                </p>
              </div>
            </div>

            {/* Miniature 4-mascot squad preview */}
            <div className="studio-well mt-3 flex items-center justify-between gap-2 rounded-xl px-2.5 py-1.5">
              <span className="text-[10.5px] font-medium text-[#9B9A97]">
                Your 4 security guides
              </span>
              <div className="flex items-center gap-1.5">
                {Object.entries(MASCOTS).map(([key, m]) => (
                  <span
                    key={key}
                    className={`flex h-6 w-6 items-center justify-center rounded-lg border p-0.5 ${m.badgeTone}`}
                  >
                    <img src={m.src} alt={m.alt} className="h-full w-full object-contain" />
                  </span>
                ))}
              </div>
            </div>

            <div className="mt-3.5 grid grid-cols-1 gap-2">
              <button
                type="button"
                onClick={() => onStartTour?.('full', 0)}
                className="flex w-full items-center justify-between rounded-xl bg-[#FFA344] px-3.5 py-2 text-xs font-semibold text-[#191919] transition hover:brightness-110"
              >
                <span className="inline-flex items-center gap-1.5">
                  <Clock className="h-3.5 w-3.5" />
                  <span>Start 5-stop tour</span>
                </span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            <button
              type="button"
              onClick={onDismissWelcome}
              className="mt-2.5 w-full text-center text-[11px] font-medium text-[#6E6D6A] transition hover:text-[#9B9A97]"
            >
              No thanks, I’ll explore on my own
            </button>
          </div>
        </div>
      </aside>
    )
  }

  // Active Tour Mode (Spotlight + Moving Gradient Ring + Movable & Resizable Guide Card)
  if (!currentStop) return null

  const quickActions = currentStop.actions ? currentStop.actions(tourContext) : []
  const isLastStep = safeIndex === stops.length - 1
  const mascot = MASCOTS[currentStop.mascot] || MASCOTS.discover

  return (
    <>
      {/* Click-through SVG Spotlight Backdrop + Moving OKLCH Gradient Ring */}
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
              <rect
                ref={maskRectRef}
                x="0"
                y="0"
                width="0"
                height="0"
                rx="18"
                ry="18"
                fill="black"
              />
            </mask>
          </defs>
          <rect
            x="0"
            y="0"
            width="100%"
            height="100%"
            fill="rgba(10, 10, 10, 0.64)"
            mask={`url(#${maskId})`}
          />
        </svg>

        <div ref={ringRef} className="tour-spotlight-ring opacity-0" />
      </div>

      {/* Movable & Resizable Mascot Guide Card */}
      <aside
        ref={cardRef}
        aria-label="Interactive architecture and evidence tour"
        style={{
          top: 0,
          left: 0,
          width: `${effectiveCardWidth}px`,
          transform: `translate3d(${resolvedPos.x}px, ${resolvedPos.y}px, 0)`,
          transition: cardTransition,
        }}
        className="pointer-events-auto fixed z-[70]"
      >
        {minimized ? (
          <div
            onPointerDown={handleDragPointerDown}
            onPointerMove={handleDragPointerMove}
            onPointerUp={handleDragPointerUp}
            onPointerCancel={handleDragPointerUp}
            className="studio-dock tour-card-border-glow flex cursor-grab items-center justify-between gap-2 rounded-2xl border border-white/[0.12] px-3 py-2 shadow-2xl select-none active:cursor-grabbing"
          >
            <div className="flex min-w-0 items-center gap-2">
              <span
                className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border p-0.5 ${mascot.badgeTone}`}
              >
                <img src={mascot.src} alt={mascot.alt} className="h-full w-full object-contain" />
              </span>
              <span className="shrink-0 font-mono text-[10.5px] font-semibold text-[#FFA344] tabular-nums">
                {safeIndex + 1}/{stops.length}
              </span>
              <span className="truncate text-xs font-semibold text-[#F0F0EF]">
                {currentStop.shortTitle}
              </span>
            </div>

            <div className="flex shrink-0 items-center gap-1">
              <button
                type="button"
                onClick={() => setMinimized(false)}
                className="inline-flex items-center gap-1 rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2 py-1 text-[11px] font-semibold text-[#E6E6E5] hover:bg-[#3A3A39]"
                aria-label="Expand walkthrough card"
              >
                <Maximize2 className="h-3 w-3" />
              </button>
              <button
                type="button"
                onClick={() => (isLastStep ? onClose?.() : onStepChange?.(safeIndex + 1))}
                className="inline-flex items-center gap-1 rounded-lg bg-[#E6E6E5] px-2.5 py-1 text-[11px] font-semibold text-[#191919] hover:bg-[#F2F2F0]"
              >
                <span>{isLastStep ? 'Done' : 'Next →'}</span>
              </button>
            </div>
          </div>
        ) : (
          <div
            style={{ maxHeight: `${effectiveCardMaxHeight}px` }}
            className="studio-dock tour-card-border-glow relative flex flex-col overflow-hidden rounded-2xl border border-white/[0.12] shadow-2xl"
          >
            {/* Draggable Header Strip */}
            <div
              onPointerDown={handleDragPointerDown}
              onPointerMove={handleDragPointerMove}
              onPointerUp={handleDragPointerUp}
              onPointerCancel={handleDragPointerUp}
              title="Drag to move guide card"
              className="flex shrink-0 cursor-grab items-center justify-between gap-2 border-b border-white/[0.08] bg-[#252525]/92 px-3.5 py-2 select-none active:cursor-grabbing"
            >
              <div className="flex min-w-0 items-center gap-1.5">
                <GripHorizontal className="h-3.5 w-3.5 shrink-0 text-[#6E6D6A]" />
                <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-[#FFA344]/35 bg-[#3F2A1D] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#FFA344] tabular-nums">
                  <Compass className="h-2.5 w-2.5" />
                  {safeIndex + 1}/{stops.length}
                </span>

                <span className="truncate text-[11px] font-medium text-[#9B9A97]">
                  {currentStop.shortTitle}
                </span>
              </div>

              <div className="flex shrink-0 items-center gap-1">
                {manualPos && (
                  <button
                    type="button"
                    onClick={() => setManualPos(null)}
                    title="Auto-dock away from highlight"
                    aria-label="Snap card back to non-overlapping dock"
                    className="rounded-lg border border-[#4DAB9A]/30 bg-[#1F352E] p-1 text-[#4DAB9A] transition hover:brightness-110"
                  >
                    <LocateFixed className="h-3 w-3" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setMinimized(true)}
                  title="Minimize guide"
                  aria-label="Minimize guide"
                  className="rounded-lg border border-white/[0.08] bg-[#2F2F2F] p-1 text-[#9B9A97] transition hover:text-[#E6E6E5]"
                >
                  <Minimize2 className="h-3 w-3" />
                </button>
                <button
                  type="button"
                  onClick={onClose}
                  title="Close guided tour"
                  aria-label="Close guided tour"
                  className="rounded-lg border border-white/[0.08] bg-[#2F2F2F] p-1 text-[#9B9A97] transition hover:text-[#E6E6E5]"
                >
                  <X className="h-3 w-3" />
                </button>
              </div>
            </div>

            {/* Clickable Stop Jump Bar */}
            <div
              style={{
                gridTemplateColumns: `repeat(${Math.min(Math.max(stops.length, 1), 6)}, minmax(0, 1fr))`,
              }}
              className="grid shrink-0 gap-1 border-b border-white/[0.07] bg-[#191919]/85 px-3.5 py-1.5"
            >
              {stops.map((s, idx) => {
                const isCurrent = idx === safeIndex
                const isVisited = idx < safeIndex
                return (
                  <button
                    key={s.id}
                    type="button"
                    title={`${idx + 1}. ${s.shortTitle}`}
                    onClick={() => onStepChange?.(idx)}
                    className={`group flex flex-col items-center gap-0.5 rounded-md py-0.5 transition ${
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
                    <span className="font-mono text-[9px] font-semibold tabular-nums">
                      {idx + 1}
                    </span>
                  </button>
                )
              })}
            </div>

            {/* Scrollable Body with Miniature Mascot Narrator */}
            <div className="min-h-0 flex-1 max-h-[52vh] overflow-y-auto py-2.5 pl-3.5 pr-1">
              <div className="space-y-2 pr-2.5 pb-1">
              <div className="flex items-start gap-2.5">
                <div
                  className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border p-1 ${mascot.badgeTone}`}
                >
                  <img
                    src={mascot.src}
                    alt={mascot.alt}
                    className="tour-mascot-float h-full w-full object-contain drop-shadow-[0_4px_8px_rgba(0,0,0,0.45)]"
                  />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-[10px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                    {currentStop.sectionBadge}
                  </div>
                  <h2 className="mt-0.5 text-[12.5px] font-semibold leading-snug text-[#F0F0EF]">
                    {currentStop.title}
                  </h2>
                </div>
              </div>

              <p className="text-[11px] leading-relaxed text-[#E6E6E5]/90">
                {currentStop.summary}
              </p>

              {/* What to look for */}
              <div className="rounded-xl border border-white/[0.08] bg-[#202020]/90 p-2">
                <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wide text-[#FFA344]">
                  <Eye className="h-3 w-3" />
                  <span>What to look for</span>
                </div>
                <ul className="mt-1 space-y-1">
                  {currentStop.lookFor.map((item, idx) => (
                    <li
                      key={idx}
                      className="flex items-start gap-1.5 text-[10.5px] leading-snug text-[#E6E6E5]"
                    >
                      <CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-[#4DAB9A]" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* How it works under the hood */}
              <div className="studio-well rounded-xl p-2">
                <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wide text-[#529CCA]">
                  <Cpu className="h-3 w-3" />
                  <span>Under the hood</span>
                </div>
                <p className="mt-1 text-[10.5px] leading-relaxed text-[#9B9A97]">
                  {currentStop.underTheHood}
                </p>
              </div>

              {/* Live Interactive Actions */}
              {quickActions.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  {quickActions.map((act) => (
                    <button
                      key={act.id}
                      type="button"
                      disabled={act.disabled}
                      onClick={act.onClick}
                      className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[10.5px] font-semibold transition disabled:opacity-50 ${
                        ACTION_TONE_CLASSES[act.tone] || ACTION_TONE_CLASSES.apricot
                      } ${act.active ? 'ring-1 ring-white/40' : ''}`}
                    >
                      <Sparkles className="h-2.5 w-2.5 shrink-0" />
                      <span>{act.label}</span>
                    </button>
                  ))}
                </div>
              )}
              </div>
            </div>

            {/* Footer Controls */}
            <div className="flex shrink-0 items-center justify-between gap-2 border-t border-white/[0.08] bg-[#191919]/92 px-3.5 py-2">
              <button
                type="button"
                disabled={safeIndex === 0}
                onClick={() => onStepChange?.(safeIndex - 1)}
                className="inline-flex items-center gap-1 rounded-lg border border-white/[0.10] bg-[#252525] px-2.5 py-1 text-[11.5px] font-semibold text-[#E6E6E5] transition hover:bg-[#303030] disabled:opacity-40"
              >
                <ArrowLeft className="h-3 w-3" />
                <span>Back</span>
              </button>

              <span className="hidden font-mono text-[9.5px] text-[#9B9A97] sm:inline">
                Drag · Resize · ←/→
              </span>

              {isLastStep ? (
                <button
                  type="button"
                  onClick={onClose}
                  className="inline-flex items-center gap-1 rounded-lg bg-[#4DAB9A] px-3 py-1 text-[11.5px] font-semibold text-[#111917] transition hover:brightness-110"
                >
                  <CheckCircle2 className="h-3 w-3" />
                  <span>Finish tour</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => onStepChange?.(safeIndex + 1)}
                  className="inline-flex items-center gap-1 rounded-lg bg-[#E6E6E5] px-3 py-1 text-[11.5px] font-semibold text-[#191919] transition hover:bg-[#F2F2F0]"
                >
                  <span>Next</span>
                  <ArrowRight className="h-3 w-3" />
                </button>
              )}
            </div>

            {/* Edge & Corner Pointer-Capture Resize Handles */}
            <div
              role="presentation"
              aria-hidden="true"
              onPointerDown={(e) => handleResizePointerDown('e', e)}
              onPointerMove={handleResizePointerMove}
              onPointerUp={handleResizePointerUp}
              onPointerCancel={handleResizePointerUp}
              className="absolute top-10 right-0 bottom-4 w-1.5 cursor-ew-resize"
            />
            <div
              role="presentation"
              aria-hidden="true"
              onPointerDown={(e) => handleResizePointerDown('s', e)}
              onPointerMove={handleResizePointerMove}
              onPointerUp={handleResizePointerUp}
              onPointerCancel={handleResizePointerUp}
              className="absolute right-4 bottom-0 left-4 h-1.5 cursor-ns-resize"
            />
            <div
              role="presentation"
              aria-hidden="true"
              onPointerDown={(e) => handleResizePointerDown('sw', e)}
              onPointerMove={handleResizePointerMove}
              onPointerUp={handleResizePointerUp}
              onPointerCancel={handleResizePointerUp}
              className="absolute bottom-0 left-0 h-4 w-4 cursor-nesw-resize"
            />
            <div
              role="presentation"
              aria-hidden="true"
              title="Drag corner to resize"
              onPointerDown={(e) => handleResizePointerDown('se', e)}
              onPointerMove={handleResizePointerMove}
              onPointerUp={handleResizePointerUp}
              onPointerCancel={handleResizePointerUp}
              className="absolute right-0 bottom-0 flex h-4 w-4 cursor-nwse-resize items-end justify-end p-1 text-[#6E6D6A] hover:text-[#FFA344]"
            >
              <svg viewBox="0 0 8 8" className="h-2.5 w-2.5 fill-current">
                <path d="M7 1L1 7h1.6L7 2.6V1zm0 3.2L4.2 7H7V4.2z" />
              </svg>
            </div>
          </div>
        )}
      </aside>
    </>
  )
}
