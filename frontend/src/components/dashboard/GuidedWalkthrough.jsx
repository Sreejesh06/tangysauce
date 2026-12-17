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
      id: 'reader-scope',
      quick: true,
      mascot: 'discover',
      shortTitle: 'Reader RBAC Scope',
      sectionBadge: 'Identity & Telemetry Bar',
      title: 'Zero-Trust Reader Scope & 4-Pipeline Telemetry Bar',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="scopes-strip"]'],
      fallbackSelectors: [],
      summary:
        'Connects strictly via an Entra ID Service Principal holding only Azure’s built-in Reader role—inventoring managed AI, Shadow AI, and agents with zero write scopes.',
      lookFor: [
        'Reader SP · */read · DataActions: [] proves control-plane-only access (role GUID acdd72a7-3385-48ef-bd42-f606fba81ae7).',
        'Live counters (ARM, OTel, App Logs, VNet :443) show how many live Azure assets each pipeline surfaced.',
      ],
      underTheHood:
        'Microsoft.OperationalInsights/workspaces/query/read is a control-plane Action covered by Reader (*/read), while secret app settings and storage blobs stay blocked.',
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
      id: 'cross-cloud-overview',
      quick: true,
      mascot: 'discover',
      shortTitle: 'Three Clouds, One Model',
      sectionBadge: 'Cross-Cloud Overview',
      title: 'Azure, AWS and GCP Compared on One Normalised Model',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="cross-cloud-overview"]'],
      fallbackSelectors: [],
      summary:
        'Every cloud is normalised through the same adapter layer, so workloads, agents, shadow AI, risk, observability and governance line up side by side.',
      lookFor: [
        'The comparison matrix shows the same columns for each cloud; click a cloud badge to open its detailed posture tab.',
        'Observability counts only signals that are verifiably on. Silent and unknown signals count as gaps.',
      ],
      underTheHood:
        'Per-cloud adapters (Azure, AWS, GCP) feed one CommonAssetRecord. Adding a cloud means adding one adapter, not editing the pipeline.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('overview')
      },
      actions: () => [],
    },
    {
      id: 'triage-drift',
      quick: false,
      mascot: 'discover',
      shortTitle: 'Risky vs Safe & Drift',
      sectionBadge: 'Executive Triage',
      title: 'Risky vs. Safe Triage & Scan-to-Scan Posture Drift',
      preferredSide: 'below-right',
      scrollToTop: false,
      scrollPinTop: true,
      selectors: [
        '[data-tour="triage-header"]',
        '[data-tour="triage-thead"]',
        '[data-tour="triage-group-risky"]',
      ],
      fallbackSelectors: ['[data-tour="triage-table"]'],
      summary:
        'Ranks risky multi-agent crews and external Shadow AI apps separately from your compliant Managed Identity baseline, while tracking posture drift across scans.',
      lookFor: [
        'DISCOVERY & LOG SCOPE badges reveal which pipeline flagged each workload—including Telemetry OFF → VNet Caught.',
        'Posture Drift compares consecutive snapshots stored in local SQLite (scan_history.sqlite3) for new shadow egress or tool changes.',
      ],
      underTheHood:
        'Each crawl persists a typed PostureSummary snapshot in SQLite and diffs consecutive runs deterministically without needing an external database.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('overview')
      },
      actions: (ctx) => [
        {
          id: 'jump-top-xray',
          label: 'Inspect top risky crew in X-Ray →',
          tone: 'apricot',
          onClick: () => ctx.jumpToStopId('xray-otel'),
        },
      ],
    },
    {
      id: 'xray-otel',
      quick: true,
      mascot: 'agents',
      shortTitle: 'Agent Handoffs & OTel',
      sectionBadge: 'Agent & Log X-Ray',
      title: 'Multi-Agent Handoffs & OpenTelemetry GenAI Span X-Ray',
      preferredSide: 'left',
      scrollToTop: false,
      selectors: ['[data-tour="xray-chain"]', '[data-tour="xray-otel-spans"]'],
      fallbackSelectors: ['[data-tour="xray-right-pane"]'],
      summary:
        'Reconstructs multi-agent orchestration chains, tool arguments, model endpoints, and runaway retry loops directly from Application Insights OpenTelemetry spans.',
      lookFor: [
        'Agent Execution Chain maps PlannerAgent → SqlAnalystAgent → ShellExecutorAgent plus privileged Managed Identity roles.',
        'OpenTelemetry GenAI span timeline groups invoke_agent, chat, and execute_tool spans and flags Runaway loop retries.',
      ],
      underTheHood:
        'Stage 2 mines AppDependencies and AppRequests for gen_ai.* semantic spans grouped by OperationId to distinguish plain LLM calls from multi-agent crews.',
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
            label: 'Multi-agent (ops-triage)',
            tone: 'apricot',
            active: ctx.selectedId === multi.id && ctx.xraySubTab === 'proof',
            onClick: () => ctx.openXray(multi.id, 'proof'),
          },
          single &&
            single.id !== multi?.id && {
              id: 'xray-single',
              label: 'Single agent (refund)',
              tone: 'sky',
              active: ctx.selectedId === single.id && ctx.xraySubTab === 'proof',
              onClick: () => ctx.openXray(single.id, 'proof'),
            },
        ].filter(Boolean)
      },
    },
    {
      id: 'xray-logs-flows',
      quick: false,
      mascot: 'shadow',
      shortTitle: 'App Logs & VNet :443',
      sectionBadge: 'Network & Console Correlation',
      title: 'Console Log Captures & VNet Port-443 TLS SNI Flows',
      preferredSide: 'left',
      scrollToTop: false,
      selectors: ['[data-tour="xray-app-logs"]', '[data-tour="xray-vnet-flows"]'],
      fallbackSelectors: ['[data-tour="xray-right-pane"]'],
      summary:
        'Correlates container and App Service console logs with network-layer outbound port-443 TLS SNI flows to verify external AI egress independently of SDK instrumentation.',
      lookFor: [
        'Application & Console Log Captures surfaces live records from ContainerAppConsoleLogs_CL, AppServiceConsoleLogs, and AzureDiagnostics.',
        'VNet port-443 TLS SNI flows lists source IPs, resolved external AI gateway IPs (api.groq.com:443), and TX/RX byte volumes.',
      ],
      underTheHood:
        'Stage 3 resolves external AI gateway IPs (api.groq.com, api.openai.com) and queries NTANetAnalytics VNet Flow Logs (DestPort == 443) alongside NETFLOW_EGRESS SNI logs.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        const target = findMultiAgentWorkload(ctx.workloads)
        ctx.openXray(target?.id, 'proof')
      },
      actions: () => [],
    },
    {
      id: 'stealth-raw-json',
      quick: true,
      mascot: 'shadow',
      shortTitle: 'Stealth AI & Raw JSON',
      sectionBadge: 'Telemetry Blindspot Proof',
      title: 'Stealth Shadow AI (App Insights OFF) & Raw Azure Evidence JSON',
      preferredSide: 'left',
      scrollToTop: false,
      selectors: [
        '[data-tour="xray-verdict"]',
        '[data-tour="xray-subtabs"]',
        '[data-tour="xray-raw-json"]',
      ],
      fallbackSelectors: ['[data-tour="xray-right-pane"]'],
      summary:
        'Even when a container disables Application Insights (DISABLE_APP_INSIGHTS=true) and opens raw HTTPS sockets, Stage 1 + Stage 3 catch it via VNet egress and preserve raw Azure JSON.',
      lookFor: [
        'App Insights OFF → Caught via VNet Flow flags the observability blindspot as CRITICAL.',
        'Raw Azure Evidence JSON exposes unmodified ARM metadata, env-var names (DISABLE_APP_INSIGHTS, GROQ_API_KEY), and port-443 records.',
      ],
      underTheHood:
        'Reader inspects control-plane env-var names (never secret values) to spot missing APPLICATIONINSIGHTS_CONNECTION_STRING and pairs that gap with Stage 3 port-443 egress.',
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
            label: 'Raw Cloud Evidence JSON',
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
      quick: true,
      mascot: 'guard',
      shortTitle: 'MITRE & OWASP Matrix',
      sectionBadge: 'Compliance & CLI Fixes',
      title: '5-State OWASP & MITRE Matrix + Copyable Azure CLI Remediation',
      getPreferredSide: (ctx) =>
        ctx.benchmarkTargetMode === 'proof' ? 'left' : 'right',
      scrollToTop: false,
      getSelectors: (ctx) =>
        ctx.benchmarkTargetMode === 'proof'
          ? ['[data-tour="benchmark-proof-card"]']
          : ['[data-tour="benchmark-matrix-card"]'],
      fallbackSelectors: ['[data-tour="benchmark-matrix-split"]'],
      summary:
        'Evaluates every workload across 32 controls spanning OWASP Agentic Top 10 (2026), OWASP LLM Top 10 (2026), and MITRE ATLAS—backing each cell with observed proof and a 1-click Azure CLI fix.',
      lookFor: [
        'Five honest states (FAIL, WARN, NO LOGS, PASS, N/A) avoid false passes when telemetry is off or agent-only rules do not apply.',
        'Click any cell to inspect What it checks, What broke, and a copyable az CLI remediation command in Selected Cell Proof.',
      ],
      underTheHood:
        'Binary tables create false confidence: containers with disabled logging have unverifiable prompts (NO LOGS, never PASS), while non-agent apps mark agent-handoff rules N/A.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.setBenchmarkTargetMode('matrix')
        const multi = findMultiAgentWorkload(ctx.workloads)
        ctx.openBenchmarks(multi?.id, 'ALL')
      },
      actions: (ctx) => {
        const multi = findMultiAgentWorkload(ctx.workloads)
        const stealth = findStealthWorkload(ctx.workloads)
        return [
          ctx.benchmarkTargetMode === 'proof' && {
            id: 'focus-matrix-view',
            label: 'Highlight Matrix',
            tone: 'sky',
            onClick: () => ctx.setBenchmarkTargetMode('matrix'),
          },
          multi && {
            id: 'focus-fail-cell',
            label: 'Focus FAIL breach (ASI02)',
            tone: 'rose',
            onClick: () => {
              ctx.setBenchmarkTargetMode('proof')
              ctx.focusBenchmarkCell(multi.id, 'ASI02')
            },
          },
          stealth && {
            id: 'focus-nologs-cell',
            label: 'Focus NO LOGS blindspot (LLM01)',
            tone: 'apricot',
            onClick: () => {
              ctx.setBenchmarkTargetMode('proof')
              ctx.focusBenchmarkCell(stealth.id, 'LLM01')
            },
          },
        ].filter(Boolean)
      },
    },
    {
      id: 'blast-radius-topology',
      quick: false,
      mascot: 'agents',
      shortTitle: 'Blast-Radius Topology',
      sectionBadge: 'Causal Graph',
      title: 'Cross-Cloud Causal Graph (with classic blast-radius view)',
      preferredSide: 'right',
      scrollToTop: false,
      selectors: ['[data-tour="topology-graph-stage"]'],
      fallbackSelectors: ['[data-tour="topology-canvas"]', '[data-tour="causal-graph-view"]'],
      summary:
        'Traces causal blast radius from your Azure subscription to Container Apps and App Services, cooperating sub-agents, SQL/shell tools, external hosts, and privileged RBAC roles.',
      lookFor: [
        'Four causal columns flow left-to-right: 01 Azure scope → 02 Compute & model services → 03 Autonomous agents → 04 Tools, egress & RBAC.',
        'Animated dashed edges mark risky shadow egress and tool chains; drag nodes or click any node to inspect lateral impact.',
      ],
      underTheHood:
        'The graph compiler merges ARM RBAC bindings, OpenTelemetry handoff edges, and VNet port-443 egress targets into a single deduplicated DAG.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        const multi = findMultiAgentWorkload(ctx.workloads)
        ctx.openTopology(multi?.id)
      },
      actions: () => [],
    },
    {
      id: 'observability-coverage',
      quick: false,
      mascot: 'guard',
      shortTitle: 'Observability Coverage',
      sectionBadge: 'Can We See It?',
      title: 'Observability Coverage: On, Silent, Off or Unknown',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="observability-view"]'],
      fallbackSelectors: [],
      summary:
        'For each workload and each cloud: application telemetry, audit logs, network flow, DNS, model invocation logging, usage metrics and guardrail logging.',
      lookFor: [
        'Silent means deployed but nothing seen, which is not the same as safe. Unknown means it could not be read.',
        'Hover a cell for the note and the fix hint.',
      ],
      underTheHood:
        'States are derived from existing collectors; missing data is always reported as unknown, never as on.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('observability')
      },
      actions: () => [],
    },
    {
      id: 'workflow-lifecycle',
      quick: false,
      mascot: 'guard',
      shortTitle: 'Governance Workflow',
      sectionBadge: 'Lifecycle & Remediation',
      title: 'Governance Lifecycle, Remediation Path and Scan Pipeline',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="workflow-view"]'],
      fallbackSelectors: [],
      summary:
        'Move each workload from discovered to verified with owners, approvals and an audit trail; follow the advice, plan, dry-run, confirm and verify steps; see how complete the last scan was.',
      lookFor: [
        'Cards show the 72-hour ownership SLA; the buttons show only transitions allowed from the current state.',
        'The remediation tab never executes anything: it reports whether the server has execution enabled.',
      ],
      underTheHood:
        'An append-only event log records who moved what and why; approval needs an owner and verification needs an evidence note.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('workflow')
      },
      actions: () => [],
    },
    {
      id: 'passport-export',
      quick: true,
      mascot: 'discover',
      shortTitle: 'AI Passport & Export',
      sectionBadge: 'Final AI Passport',
      title: 'Cloud-Neutral AI Passport with Export',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="passport-export"]'],
      fallbackSelectors: [],
      summary:
        'One passport per AI workload with 17 sections: ownership, model, permissions, data, cost, risk, classification evidence, network, observability, controls, lineage and cloud-specific facts.',
      lookFor: [
        'Export as a printable page (Print to PDF), Markdown or JSON, or as a CycloneDX AI-BOM for the cloud.',
        'Exports are redacted: no prompts, secret values or environment values.',
      ],
      underTheHood:
        'The first 11 sections are unchanged for existing consumers; sections 12-17 are additive and built through the cloud adapters.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('registry')
      },
      actions: () => [],
    },
    {
      id: 'live-test-loop',
      quick: false,
      mascot: 'guard',
      shortTitle: 'Live Scenarios & Scan',
      sectionBadge: 'Live Verification Loop',
      title: 'Live Adversarial Scenario Runner & Re-Crawl Loop',
      preferredSide: 'below-left',
      scrollToTop: true,
      selectors: ['[data-tour="live-actions"]'],
      fallbackSelectors: [],
      summary:
        'Fire real benign and adversarial HTTP traffic against deployed Azure AI workloads, then trigger a fresh Reader crawl to watch spans, findings, and drift update live.',
      lookFor: [
        'Run test cases opens the scenario runner (TC-01+): indirect prompt injection, PII lookup, instant refund, SQL/shell retry loop, Foundry agent tool calls, and stealth bot egress.',
        'Crawl Azure live (POST /api/scan) re-queries ARM, Log Analytics OpenTelemetry, PolicyInsights, and VNet Flow Logs and writes a new drift snapshot.',
      ],
      underTheHood:
        'The Target Lab Plane (live Azure apps) and Connector Plane (Reader-only SP) remain isolated—running scenarios exercises real endpoints and re-crawling proves live ingestion.',
      onEnter: (ctx) => {
        ctx.closeOverlays()
        ctx.navigateTab('overview')
      },
      actions: (ctx) => [
        {
          id: 'open-test-runner',
          label: ctx.simulateOpen ? 'Test Runner Open' : 'Open Scenario Test Runner',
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
  const quickStopsCount = useMemo(() => allStops.filter((s) => s.quick).length, [allStops])
  const fullStopsCount = allStops.length
  const stops = useMemo(
    () => (tourMode === 'quick' ? allStops.filter((s) => s.quick) : allStops),
    [allStops, tourMode]
  )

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
                  Hi! May I guide you through this studio?
                </h2>
                <p className="mt-1 text-[11.5px] leading-relaxed text-[#9B9A97]">
                  Take a smooth 1-minute highlight reel ({quickStopsCount} stops) or a {fullStopsCount}-stop deep-dive showing how we catch autonomous agents and stealth Shadow AI across clouds with read-only access.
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
                onClick={() => onStartTour?.('quick', 0)}
                className="flex w-full items-center justify-between rounded-xl bg-[#FFA344] px-3.5 py-2 text-xs font-semibold text-[#191919] transition hover:brightness-110"
              >
                <span className="inline-flex items-center gap-1.5">
                  <Clock className="h-3.5 w-3.5" />
                  <span>Quick 1-Min Tour ({quickStopsCount} key stops)</span>
                </span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>

              <button
                type="button"
                onClick={() => onStartTour?.('full', 0)}
                className="flex w-full items-center justify-between rounded-xl border border-white/[0.12] bg-[#2B2B2A] px-3.5 py-2 text-xs font-semibold text-[#F0F0EF] transition hover:bg-[#343433]"
              >
                <span className="inline-flex items-center gap-1.5">
                  <Layers className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>Full Walkthrough ({fullStopsCount} stops)</span>
                </span>
                <ArrowRight className="h-3.5 w-3.5 text-[#9B9A97]" />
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

                {/* Quick vs Full Mode Switch */}
                <div className="studio-well inline-flex shrink-0 items-center rounded-lg p-0.5 text-[10px]">
                  <button
                    type="button"
                    onClick={() => {
                      const nextList = allStops.filter((s) => s.quick)
                      const nextIdx = nextList.findIndex((s) => s.id === currentStop.id)
                      onChangeTourMode?.('quick', nextIdx >= 0 ? nextIdx : 0)
                    }}
                    className={`rounded-md px-1.5 py-0.5 font-semibold transition ${
                      tourMode === 'quick'
                        ? 'bg-[#343433] text-[#FFA344]'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    1-Min ({quickStopsCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const nextIdx = allStops.findIndex((s) => s.id === currentStop.id)
                      onChangeTourMode?.('full', nextIdx >= 0 ? nextIdx : 0)
                    }}
                    className={`rounded-md px-1.5 py-0.5 font-semibold transition ${
                      tourMode === 'full'
                        ? 'bg-[#343433] text-[#529CCA]'
                        : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                    }`}
                  >
                    Full ({fullStopsCount})
                  </button>
                </div>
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

              <span className="hidden font-mono text-[9.5px] text-[#6E6D6A] sm:inline">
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
