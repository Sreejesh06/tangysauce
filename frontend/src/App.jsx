import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  ChevronDown,
  ChevronUp,
  Clock,
  Cloud,
  ClipboardCheck,
  GitBranch,
  Layers,
  LayoutDashboard,
  Loader2,
  Lock,
  Network,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Zap,
} from 'lucide-react'
import { MotionProvider, CustomCursor, AmbientBackground } from './motion/MotionProvider'
import { LottieSignal } from './components/shared/CardArtworks'
import { TabErrorBoundary, useApi } from './components/shared/ui'
import { TangyWordmark } from './components/landing/TangyMascotEmblem'
import { filterPostureByCloud, summarizeLogScopes } from './utils/postureAdapter'
import LandingPage from './components/landing/LandingPage'
import CausalGraphView from './components/dashboard/CausalGraphView'
import CrossCloudOverview from './components/dashboard/CrossCloudOverview'
import ObservabilityView from './components/dashboard/ObservabilityView'
import WorkflowView from './components/dashboard/WorkflowView'
import TriageOverview from './components/dashboard/TriageOverview'
import RegistryPassportsView from './components/dashboard/RegistryPassportsView'
import AzureSurfaceView from './components/dashboard/AzureSurfaceView'
import GCPSurfaceView from './components/dashboard/GCPSurfaceView'
import AWSSurfaceView from './components/dashboard/AWSSurfaceView'
import BenchmarkMatrixView from './components/dashboard/BenchmarkMatrixView'
import BehaviorXrayView from './components/dashboard/BehaviorXrayView'
import LiveTrafficDrawer from './components/dashboard/LiveTrafficDrawer'
import ConnectAzureModal from './components/dashboard/ConnectAzureModal'
import IntegrationsSetupDrawer from './components/dashboard/IntegrationsSetupDrawer'
import CodeCicdPanel from './components/dashboard/CodeCicdPanel'
import { CommandPalette, RbacProofModal } from './components/dashboard/CommandPaletteAndModals'
import GuidedWalkthrough from './components/dashboard/GuidedWalkthrough'

const VALID_TABS = [
  'overview',
  'registry',
  'surface',
  'gcp',
  'aws',
  'benchmarks',
  'xray',
  'topology',
  'observability',
  'workflow',
  'code',
]

const NAV_GROUPS = [
  {
    id: 'overview',
    label: 'Overview',
    icon: LayoutDashboard,
    defaultTab: 'overview',
    tabs: [{ id: 'overview', label: 'Overview' }],
  },
  {
    id: 'code',
    label: 'Code & IaC',
    icon: GitBranch,
    defaultTab: 'code',
    tabs: [{ id: 'code', label: 'Code & IaC' }],
  },
  {
    id: 'registry',
    label: 'Registry & Passports',
    icon: ClipboardCheck,
    defaultTab: 'registry',
    tabs: [{ id: 'registry', label: 'Registry & Passports' }],
  },
  {
    id: 'evidence',
    label: 'Evidence & Graph',
    icon: Network,
    defaultTab: 'xray',
    tabs: [
      { id: 'xray', label: 'X-Ray' },
      { id: 'topology', label: 'Causal Graph' },
      { id: 'observability', label: 'Observability' },
      { id: 'benchmarks', label: 'MITRE & OWASP' },
    ],
  },
  {
    id: 'posture',
    label: 'Cloud Posture',
    icon: Layers,
    defaultTab: 'workflow',
    tabs: [
      { id: 'workflow', label: 'Workflow' },
      { id: 'surface', label: 'Azure' },
      { id: 'gcp', label: 'GCP' },
      { id: 'aws', label: 'AWS' },
    ],
  },
]

const TAB_LABELS = {
  overview: 'Overview',
  code: 'Code & IaC',
  registry: 'Registry & Passports',
  xray: 'Agent & Log X-Ray',
  topology: 'Causal Graph',
  observability: 'Observability',
  benchmarks: 'MITRE & OWASP',
  workflow: 'Workflow',
  surface: 'Azure Posture',
  gcp: 'GCP Posture',
  aws: 'AWS Posture',
}

function getActiveNavGroup(tabId) {
  return NAV_GROUPS.find((g) => g.tabs.some((t) => t.id === tabId)) || NAV_GROUPS[0]
}

function readInitialMode() {
  if (typeof window === 'undefined') return 'landing'
  const params = new URLSearchParams(window.location.search)
  const view = params.get('view')
  if (
    params.get('tour') === '1' ||
    view === 'studio' ||
    view === 'dashboard' ||
    VALID_TABS.includes(params.get('tab')) ||
    Boolean(params.get('asset') || params.get('entry'))
  ) {
    return 'dashboard'
  }
  return 'landing'
}

function readInitialTab() {
  if (typeof window === 'undefined') return 'overview'
  const params = new URLSearchParams(window.location.search)
  const tab = params.get('tab')
  if (VALID_TABS.includes(tab)) return tab
  if (params.get('asset') || params.get('entry')) return 'registry'
  return 'overview'
}

function readInitialDeepLink() {
  if (typeof window === 'undefined') return { asset: '', entry: '' }
  const params = new URLSearchParams(window.location.search)
  return {
    asset: params.get('asset') || '',
    entry: params.get('entry') || '',
  }
}

function readInitialTourStage() {
  if (typeof window === 'undefined') return 'closed'
  const params = new URLSearchParams(window.location.search)
  if (params.get('tour') === '1') return 'active'
  return 'closed'
}

function readInitialTourMode() {
  if (typeof window === 'undefined') return 'full'
  const params = new URLSearchParams(window.location.search)
  return params.get('tour_mode') === 'quick' ? 'quick' : 'full'
}

function formatShortTime(iso) {
  if (!iso) return null
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return null
  return dt.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export default function App() {
  const [mode, setMode] = useState(readInitialMode)
  const [activeTab, setActiveTab] = useState(readInitialTab)
  const [posture, setPosture] = useState(null)
  const [drift, setDrift] = useState(null)
  const [runtimeMode, setRuntimeMode] = useState('live')
  const [switchingMode, setSwitchingMode] = useState(false)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [selectedId, setSelectedId] = useState('')
  const [deepLink, setDeepLink] = useState(readInitialDeepLink)
  const [codeRepoFilter, setCodeRepoFilter] = useState('')
  const [registryAssetFilter, setRegistryAssetFilter] = useState(() => readInitialDeepLink().asset)
  const [scopesExpanded, setScopesExpanded] = useState(false)
  const [xraySubTab, setXraySubTab] = useState('proof')
  const [benchmarkFocusFramework, setBenchmarkFocusFramework] = useState('ALL')
  const [scanning, setScanning] = useState(false)
  const [banner, setBanner] = useState('')
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [rbacOpen, setRbacOpen] = useState(false)
  const [connectOpen, setConnectOpen] = useState(false)
  const [integrationsOpen, setIntegrationsOpen] = useState(false)
  const [integrationsTab, setIntegrationsTab] = useState('scm')
  const [cicdRefreshNonce, setCicdRefreshNonce] = useState(0)
  const [simulateOpen, setSimulateOpen] = useState(false)
  const [surfaceSection, setSurfaceSection] = useState('ALL')
  const [gcpSection, setGcpSection] = useState('ALL')
  const [awsSection, setAwsSection] = useState('ALL')
  const [cloudFilter, setCloudFilter] = useState('all')
  const [tourStage, setTourStage] = useState(readInitialTourStage)
  const [tourMode, setTourMode] = useState(readInitialTourMode)
  const [tourStep, setTourStep] = useState(0)
  const [benchmarkCellRequest, setBenchmarkCellRequest] = useState(null)

  const tourOpen = tourStage === 'active'
  const rescanSchedule = useApi(
    mode === 'dashboard' ? '/api/rescan/schedule' : null,
    [posture?.scanned_at, runtimeMode, mode]
  )

  // Sync URL cleanly via history.replaceState
  useEffect(() => {
    if (typeof window === 'undefined') return
    const url = new URL(window.location.href)
    if (mode === 'landing') {
      url.searchParams.delete('view')
      url.searchParams.delete('tab')
    } else {
      url.searchParams.delete('view')
      url.searchParams.set('tab', activeTab)
    }
    if (tourStage === 'active' && mode === 'dashboard') {
      url.searchParams.set('tour', '1')
    } else {
      url.searchParams.delete('tour')
    }
    const nextUrl = `${url.pathname}${url.search}${url.hash}`
    const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`
    if (nextUrl !== currentUrl) {
      window.history.replaceState(null, '', nextUrl)
    }
  }, [mode, activeTab, tourStage])

  const fetchDrift = useCallback(async () => {
    try {
      const res = await fetch('/api/drift')
      if (!res.ok) return
      const data = await res.json()
      setDrift(data)
    } catch {
      // Drift tracking is supplementary; ignore transient errors
    }
  }, [])

  const fetchRuntimeMode = useCallback(async () => {
    try {
      const res = await fetch('/api/mode')
      if (!res.ok) return 'live'
      const data = await res.json()
      const next = data?.mode === 'demo' ? 'demo' : 'live'
      setRuntimeMode(next)
      return next
    } catch {
      return 'live'
    }
  }, [])

  const reconcileSelectedId = useCallback((workloads) => {
    const list = Array.isArray(workloads) ? workloads : []
    setSelectedId((prev) => {
      if (prev && list.some((w) => w.id === prev)) return prev
      return list[0]?.id || ''
    })
  }, [])

  const fetchLivePosture = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      await fetchRuntimeMode()
      const res = await fetch('/api/posture')
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setPosture(data)
      reconcileSelectedId(data?.workloads)
      fetchDrift()
    } catch (err) {
      setLoadError(`Unable to reach cloud connector (${err.message}).`)
    } finally {
      setLoading(false)
    }
  }, [fetchDrift, fetchRuntimeMode, reconcileSelectedId])

  useEffect(() => {
    fetchLivePosture()
  }, [fetchLivePosture])

  // Global Cmd+K / Ctrl+K shortcut for Command Palette
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  const handleToggleMode = useCallback(
    async (targetMode) => {
      const nextMode = targetMode === 'demo' ? 'demo' : 'live'
      setSwitchingMode(true)
      setBanner('')
      setLoadError('')
      try {
        const res = await fetch('/api/mode', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode: nextMode }),
        })
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        setRuntimeMode(nextMode)
        setSelectedId('')
        await fetchLivePosture()
        setBanner(
          nextMode === 'demo'
            ? 'Demo Replay active ($0.00/day · replaying captured multi-cloud telemetry).'
            : 'Switched to Live multi-cloud crawl mode.'
        )
      } catch (err) {
        setBanner(`Mode switch error: ${err.message}`)
      } finally {
        setSwitchingMode(false)
      }
    },
    [fetchLivePosture]
  )

  const handleScan = useCallback(async () => {
    setScanning(true)
    setBanner('')
    setLoadError('')
    try {
      const activeMode = await fetchRuntimeMode()
      const res = await fetch('/api/scan', { method: 'POST' })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setPosture(data)
      reconcileSelectedId(data?.workloads)
      fetchDrift()
      setBanner(
        activeMode === 'demo'
          ? `Demo replay completed from captured cloud logs (${data.total_workloads} AI assets, $0.00 cloud cost).`
          : `Live cloud crawl completed (${data.total_workloads} AI assets verified with read-only identities).`
      )
    } catch (err) {
      setBanner(`Cloud crawl error: ${err.message}`)
    } finally {
      setScanning(false)
    }
  }, [fetchDrift, fetchRuntimeMode, reconcileSelectedId])

  const handleEnterStudio = useCallback((tab = 'overview', workloadId = null) => {
    const nextTab = VALID_TABS.includes(tab) ? tab : 'overview'
    if (workloadId) setSelectedId(workloadId)
    if (nextTab === 'xray') setXraySubTab('proof')
    setActiveTab(nextTab)
    setMode('dashboard')
  }, [])

  const handleOpenBenchmarks = useCallback(
    (workloadId = null, frameworkKey = 'ALL') => {
      if (workloadId) {
        const match = (posture?.workloads || []).find(
          (w) => w.id === workloadId || w.name === workloadId
        )
        if (match) setSelectedId(match.id)
      }
      setBenchmarkFocusFramework(frameworkKey || 'ALL')
      setActiveTab('benchmarks')
      setMode('dashboard')
    },
    [posture]
  )

  const handleOpenXray = useCallback(
    (workloadIdOrName, subTab = 'proof') => {
      if (workloadIdOrName) {
        const needle = String(workloadIdOrName).toLowerCase()
        const list = posture?.workloads || []
        const match =
          list.find((w) => w.id === workloadIdOrName || w.name === workloadIdOrName) ||
          list.find(
            (w) =>
              String(w.name || '').toLowerCase().startsWith(needle) ||
              String(w.id || '').toLowerCase().includes(needle)
          )
        if (match) setSelectedId(match.id)
      }
      setXraySubTab(subTab)
      setActiveTab('xray')
      setMode('dashboard')
    },
    [posture]
  )

  const handleDismissWelcome = useCallback(() => {
    setTourStage('closed')
  }, [])

  const handleStartTour = useCallback((nextMode = 'full', stepIndex = 0) => {
    setTourMode(nextMode === 'quick' ? 'quick' : 'full')
    setMode('dashboard')
    setTourStep(stepIndex)
    setTourStage('active')
  }, [])

  const handleChangeTourMode = useCallback((nextMode, nextIndex = 0) => {
    setTourMode(nextMode === 'quick' ? 'quick' : 'full')
    if (typeof nextIndex === 'number') {
      setTourStep(nextIndex)
    }
  }, [])

  const handleCloseTour = useCallback(() => {
    setTourStage('closed')
  }, [])

  const handleCloseOverlays = useCallback(() => {
    setRbacOpen(false)
    setConnectOpen(false)
    setIntegrationsOpen(false)
    setSimulateOpen(false)
    setPaletteOpen(false)
  }, [])

  const handleOpenIntegrations = useCallback((tab = 'scm') => {
    setIntegrationsTab(tab || 'scm')
    setIntegrationsOpen(true)
  }, [])

  const handleOpenSurface = useCallback((sectionKey = 'ALL') => {
    setSurfaceSection(sectionKey || 'ALL')
    setActiveTab('surface')
    setMode('dashboard')
  }, [])

  const handleOpenGcpSurface = useCallback((sectionKey = 'ALL') => {
    setGcpSection(sectionKey || 'ALL')
    setActiveTab('gcp')
    setMode('dashboard')
  }, [])

  const handleOpenAwsSurface = useCallback((sectionKey = 'ALL') => {
    setAwsSection(sectionKey || 'ALL')
    setActiveTab('aws')
    setMode('dashboard')
  }, [])

  const handleFocusBenchmarkCell = useCallback((workloadId, controlId) => {
    if (workloadId) setSelectedId(workloadId)
    setBenchmarkFocusFramework('ALL')
    setActiveTab('benchmarks')
    setMode('dashboard')
    setBenchmarkCellRequest({ workloadId, controlId, nonce: Date.now() })
  }, [])

  const filteredPosture = useMemo(
    () => filterPostureByCloud(posture, cloudFilter),
    [posture, cloudFilter]
  )

  // Keep selectedId aligned whenever cloud filter or workload list changes
  useEffect(() => {
    const list = filteredPosture?.workloads || []
    if (list.length === 0) {
      if (selectedId && !(posture?.workloads || []).some((w) => w.id === selectedId)) {
        setSelectedId('')
      }
      return
    }
    if (!selectedId || !list.some((w) => w.id === selectedId)) {
      setSelectedId(list[0].id)
    }
  }, [filteredPosture, posture, selectedId])

  const selectedWorkload = useMemo(
    () =>
      (filteredPosture?.workloads || []).find((w) => w.id === selectedId) ||
      filteredPosture?.workloads?.[0] ||
      (posture?.workloads || []).find((w) => w.id === selectedId) ||
      posture?.workloads?.[0] ||
      null,
    [filteredPosture, posture, selectedId]
  )

  const scopeChannelCounts = useMemo(() => {
    const workloads = filteredPosture?.workloads || []
    let otelCount = 0
    let appLogCount = 0
    let vnetCount = 0
    for (const w of workloads) {
      const { badges } = summarizeLogScopes(w)
      if (badges.includes('OTel Spans')) otelCount += 1
      if (badges.includes('App / Console Logs')) appLogCount += 1
      if (
        badges.includes('VNet :443 Flow') ||
        badges.includes('VPC / Egress :443') ||
        badges.includes('VPC Flow / DNS') ||
        badges.includes('CloudTrail')
      ) {
        vnetCount += 1
      }
    }
    return { otelCount, appLogCount, vnetCount }
  }, [filteredPosture])

  const readerVerified = Boolean(posture?.identity?.is_least_privilege_reader)
  const shellMaxW = ['topology', 'observability', 'workflow', 'overview', 'code'].includes(activeTab)
    ? 'max-w-[1480px]'
    : 'max-w-[1360px]'
  const scannedTime = formatShortTime(posture?.scanned_at)
  const activeNavGroup = getActiveNavGroup(activeTab)
  const activeTabLabel = TAB_LABELS[activeTab] || activeTab
  const schedule = rescanSchedule.data || null
  const scheduleEnabled = Boolean(schedule?.enabled)
  const scheduleNextTime = formatShortTime(schedule?.next_run_at)
  const scheduleTooltip = schedule
    ? schedule.enabled
      ? `Scheduled rescan every ${schedule.interval_minutes}m${scheduleNextTime ? ` · next ${scheduleNextTime}` : ''}${schedule.last_status ? ` · last: ${schedule.last_status}` : ''}${schedule.last_error ? ` · error: ${schedule.last_error}` : ''}`
      : 'Scheduled background rescans are off (set AISPM_RESCAN_INTERVAL_MINUTES to enable).'
    : 'Checking rescan schedule…'

  return (
    <MotionProvider mode={mode}>
      <CustomCursor />
      <AmbientBackground variant={mode} />

      {mode === 'landing' ? (
        <LandingPage
          posture={posture}
          onEnterStudio={handleEnterStudio}
          onOpenConnectAzure={() => setConnectOpen(true)}
          onTriggerScan={handleScan}
          scanning={scanning}
        />
      ) : (
        <div
          className={`relative z-10 min-h-screen ${
            tourOpen ? 'pb-96' : 'pb-14'
          } text-[#E6E6E5]`}
        >
          {/* Compact 2-Row Floating Studio Dock Header */}
          <header className="sticky top-0 z-30 px-4 pt-2.5 sm:px-7">
            <div className="landing-edge-fade-top pointer-events-none absolute inset-x-0 top-0 h-20" />
            <div
              className={`studio-dock relative mx-auto flex ${shellMaxW} flex-col gap-1.5 rounded-2xl px-3.5 py-2 transition-[max-width] duration-300`}
            >
              {/* Row 1: Brand + Cover on left; compact actions on right */}
              <div className="flex flex-nowrap items-center justify-between gap-2 overflow-x-auto no-scrollbar">
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setMode('landing')}
                    className="inline-flex shrink-0 items-center rounded-xl border border-transparent px-1 py-0.5 transition hover:border-white/[0.08] hover:bg-white/[0.03]"
                    aria-label="TangySauce cover"
                  >
                    <TangyWordmark size="sm" />
                  </button>

                  <button
                    type="button"
                    onClick={() => setMode('landing')}
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-white/[0.10] bg-[#2F2F2F] px-2 py-0.5 text-[11px] font-medium text-[#E6E6E5] transition hover:bg-[#3A3A39]"
                  >
                    <span>Cover</span>
                  </button>
                </div>

                <div
                  data-tour="live-actions"
                  className="flex shrink-0 flex-nowrap items-center gap-1.5"
                >
                  <button
                    type="button"
                    onClick={() => setPaletteOpen(true)}
                    data-cursor-label="Command palette"
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-1 text-[11px] text-[#9B9A97] transition hover:border-white/[0.14] hover:text-[#E6E6E5]"
                  >
                    <Search className="h-3 w-3" />
                    <kbd className="font-mono text-[10px]">⌘K</kbd>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      if (tourStage === 'active') handleCloseTour()
                      else handleStartTour('full', 0)
                    }}
                    data-cursor-label="Interactive walkthrough"
                    data-cursor-tone="apricot"
                    className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border px-2 py-1 text-[11px] font-semibold transition ${
                      tourStage !== 'closed'
                        ? 'border-[#FFA344]/50 bg-[#3F2A1D] text-[#FFA344]'
                        : 'border-[#FFA344]/35 bg-[#2B211B] text-[#FFA344] hover:bg-[#36281F]'
                    }`}
                  >
                    <img
                      src="/media/mascot-agents.png"
                      alt=""
                      className="h-3.5 w-3.5 shrink-0 object-contain"
                    />
                    <span>
                      {tourStage === 'active'
                        ? `Tour · ${tourStep + 1}/5`
                        : 'Guided tour'}
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleToggleMode(runtimeMode === 'demo' ? 'live' : 'demo')}
                    disabled={switchingMode}
                    title="Switch between offline Demo Replay ($0/day) and Live multi-cloud crawl"
                    className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border px-2 py-1 text-[11px] font-semibold transition disabled:opacity-50 ${
                      runtimeMode === 'demo'
                        ? 'border-[#FFA344]/40 bg-[#2B211B] text-[#FFA344] hover:bg-[#36281F]'
                        : 'border-[#4DAB9A]/30 bg-[#1B2825] text-[#4DAB9A] hover:bg-[#1F352E]'
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        runtimeMode === 'demo' ? 'bg-[#FFA344]' : 'bg-[#4DAB9A]'
                      }`}
                    />
                    <span>{runtimeMode === 'demo' ? 'Demo · $0/day' : 'Live'}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setConnectOpen(true)}
                    className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-white/[0.10] bg-[#252525] px-2 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:border-white/[0.18] hover:bg-[#2F2F2F]"
                  >
                    <Cloud className="h-3 w-3 text-[#529CCA]" />
                    <span>Connect cloud</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleOpenIntegrations('scm')}
                    className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-white/[0.10] bg-[#252525] px-2 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:border-white/[0.18] hover:bg-[#2F2F2F]"
                  >
                    <SlidersHorizontal className="h-3 w-3 text-[#4DAB9A]" />
                    <span>Integrations</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setSimulateOpen(true)}
                    className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39]"
                  >
                    <Zap className="h-3 w-3 text-[#9A6DD7]" />
                    <span>Test cases</span>
                  </button>

                  <button
                    type="button"
                    onClick={handleScan}
                    disabled={scanning}
                    className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg bg-[#E6E6E5] px-2.5 py-1 text-[11px] font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3 w-3 ${scanning ? 'animate-spin' : ''}`} />
                    <span>
                      {scanning
                        ? runtimeMode === 'demo'
                          ? 'Replaying…'
                          : 'Scanning…'
                        : runtimeMode === 'demo'
                          ? 'Replay'
                          : 'Rescan'}
                    </span>
                  </button>
                </div>
              </div>

              {/* Row 2: 5 Closed User-Job Primary Navigation Items */}
              <nav
                aria-label="Primary studio navigation"
                className="studio-well mobile-safe-scroll flex flex-nowrap items-center gap-1 rounded-xl p-1"
              >
                {NAV_GROUPS.map((group) => {
                  const Icon = group.icon
                  const isActive = activeNavGroup.id === group.id
                  return (
                    <button
                      key={group.id}
                      type="button"
                      onClick={() => {
                        if (group.tabs.some((t) => t.id === activeTab)) return
                        if (group.defaultTab === 'xray') setXraySubTab('proof')
                        setActiveTab(group.defaultTab)
                      }}
                      className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-[12px] font-semibold transition ${
                        isActive
                          ? 'bg-[#343433] text-[#F0F0EF] shadow-sm'
                          : 'text-[#9B9A97] hover:bg-white/[0.04] hover:text-[#E6E6E5]'
                      }`}
                    >
                      <Icon
                        className={`h-3.5 w-3.5 shrink-0 ${
                          isActive ? 'text-[#FFA344]' : 'text-[#9B9A97]'
                        }`}
                      />
                      <span>{group.label}</span>
                    </button>
                  )
                })}
              </nav>

              {/* Contextual sub-switcher when a grouped job (Evidence & Graph / Cloud Posture) is active */}
              {activeNavGroup.tabs.length > 1 && (
                <div
                  role="tablist"
                  aria-label={`${activeNavGroup.label} views`}
                  className="mobile-safe-scroll flex flex-nowrap items-center gap-1 px-0.5 pt-0.5"
                >
                  {activeNavGroup.tabs.map((tab) => {
                    const active = activeTab === tab.id
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => {
                          if (tab.id === 'xray') setXraySubTab('proof')
                          setActiveTab(tab.id)
                        }}
                        className={`shrink-0 whitespace-nowrap rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                          active
                            ? 'border-[#FFA344]/40 bg-[#2B211B] text-[#FFA344]'
                            : 'border-white/[0.06] bg-[#1F1F1E] text-[#9B9A97] hover:border-white/[0.14] hover:text-[#E6E6E5]'
                        }`}
                      >
                        {tab.label}
                      </button>
                    )
                  })}
                </div>
              )}
            </div>
          </header>

          {/* Compact Single-Line Cloud Filter & Scope Disclosure Pill */}
          {posture && (
            <div
              className={`mx-auto ${shellMaxW} px-4 pt-2.5 sm:px-7 transition-[max-width] duration-300`}
            >
              <div
                data-tour="scopes-strip"
                className="flex flex-wrap items-center justify-between gap-2 text-[11px]"
              >
                <div className="flex flex-wrap items-center gap-2">
                  {/* Cloud Switcher */}
                  <div className="inline-flex shrink-0 items-center gap-0.5 rounded-lg border border-white/[0.08] bg-[#191919] p-0.5">
                    {[
                      { key: 'all', label: 'All' },
                      { key: 'azure', label: 'Azure' },
                      { key: 'aws', label: 'AWS' },
                      { key: 'gcp', label: 'GCP' },
                    ].map((c) => (
                      <button
                        key={c.key}
                        type="button"
                        onClick={() => setCloudFilter(c.key)}
                        className={`whitespace-nowrap rounded-md px-2.5 py-0.5 text-[10.5px] font-semibold transition ${
                          cloudFilter === c.key
                            ? 'bg-[#343433] text-[#F0F0EF]'
                            : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                        }`}
                      >
                        {c.label}
                      </button>
                    ))}
                  </div>

                  {/* Single-Line Scope & RBAC Disclosure Pill */}
                  <button
                    type="button"
                    onClick={() => setScopesExpanded((v) => !v)}
                    aria-expanded={scopesExpanded}
                    className="studio-well inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1 text-[11px] font-medium text-[#E6E6E5] transition hover:border-white/[0.16]"
                  >
                    <Lock className={`h-3 w-3 shrink-0 ${readerVerified ? 'text-[#4DAB9A]' : 'text-[#FFA344]'}`} />
                    <span className={readerVerified ? 'text-[#4DAB9A]' : 'text-[#FFA344]'}>
                      {readerVerified ? 'Reader verified' : 'Reader pending'}
                    </span>
                    <span className="text-[#9B9A97] tabular-nums">
                      · {filteredPosture?.total_workloads ?? 0} assets
                    </span>
                    {scopesExpanded ? (
                      <ChevronUp className="h-3 w-3 text-[#9B9A97]" />
                    ) : (
                      <ChevronDown className="h-3 w-3 text-[#9B9A97]" />
                    )}
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {/* Scheduled Rescan Pill (GET /api/rescan/schedule) */}
                  {schedule && (
                    <button
                      type="button"
                      onClick={() => handleEnterStudio('workflow')}
                      title={scheduleTooltip}
                      className={`studio-well inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2 py-1 text-[11px] font-medium transition tabular-nums ${
                        schedule.last_error
                          ? 'border-[#FF7369]/30 text-[#FF7369] hover:border-[#FF7369]/50'
                          : scheduleEnabled
                            ? 'border-[#4DAB9A]/30 text-[#4DAB9A] hover:border-[#4DAB9A]/50'
                            : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                      }`}
                    >
                      <Clock className="h-3 w-3 shrink-0" />
                      <span>
                        {scheduleEnabled
                          ? `Rescan ${schedule.interval_minutes}m${scheduleNextTime ? ` · ${scheduleNextTime}` : ''}`
                          : 'Manual'}
                      </span>
                    </button>
                  )}

                  {scannedTime && (
                    <div className="studio-well inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2 py-1 text-[11px] font-medium text-[#9B9A97] tabular-nums">
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          runtimeMode === 'demo' ? 'bg-[#FFA344]' : 'bg-[#4DAB9A]'
                        }`}
                      />
                      <span>
                        {runtimeMode === 'demo' ? `Replayed · ${scannedTime}` : `Crawled · ${scannedTime}`}
                      </span>
                    </div>
                  )}
                </div>
              </div>

              {scopesExpanded && (
                <div className="studio-well mt-2 flex flex-wrap items-center gap-1.5 rounded-xl px-3 py-2 text-[11px]">
                  {posture.subscription_id && (
                    <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-[#529CCA]/25 bg-[#1E3244]/75 px-2 py-0.5 font-medium text-[#E6E6E5]">
                      <span className="h-1.5 w-1.5 rounded-full bg-[#529CCA]" />
                      <span className="font-mono text-[10.5px] text-[#529CCA]">
                        Sub {posture.subscription_id.slice(0, 8)}…
                      </span>
                      {posture.resource_group && (
                        <>
                          <span className="text-[#9B9A97]">·</span>
                          <span>
                            {posture.resource_group}
                            {posture.location ? ` (${posture.location})` : ''}
                          </span>
                        </>
                      )}
                    </span>
                  )}

                  {posture?.gcp_posture?.enabled && (
                    <button
                      type="button"
                      onClick={() => handleOpenGcpSurface('ALL')}
                      className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 font-medium text-[#4DAB9A] transition hover:bg-[#254138]"
                    >
                      <span className="h-1.5 w-1.5 rounded-full bg-[#4DAB9A]" />
                      <span className="font-mono text-[10.5px]">
                        GCP {(posture.gcp_posture.project_ids || [])[0] || 'project'}
                      </span>
                    </button>
                  )}

                  {posture?.aws_posture?.enabled && (
                    <button
                      type="button"
                      onClick={() => handleOpenAwsSurface('ALL')}
                      className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-[#FFA344]/30 bg-[#3F2A1D] px-2 py-0.5 font-medium text-[#FFA344] transition hover:bg-[#4A3322]"
                    >
                      <span className="h-1.5 w-1.5 rounded-full bg-[#FFA344]" />
                      <span className="font-mono text-[10.5px]">
                        AWS {posture.aws_posture.account_id || 'account'}
                      </span>
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={() => setRbacOpen(true)}
                    className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-[#4DAB9A]/25 bg-[#1B2825] px-2 py-0.5 text-[#4DAB9A] transition hover:bg-[#1F352E]"
                  >
                    <Lock className="h-3 w-3 shrink-0" />
                    <span className="font-mono text-[10.5px]">
                      {(posture.identity?.actions || ['*/read']).join(', ')} · DataActions: []
                    </span>
                    <span className="underline">RBAC proof</span>
                  </button>

                  <span className="shrink-0 whitespace-nowrap rounded-md border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-medium text-[#E6E6E5] tabular-nums">
                    Inventory ({filteredPosture?.total_workloads ?? 0})
                  </span>
                  <span className="shrink-0 whitespace-nowrap rounded-md border border-[#529CCA]/25 bg-[#1E3244] px-2 py-0.5 font-medium text-[#529CCA] tabular-nums">
                    OTel ({scopeChannelCounts.otelCount})
                  </span>
                  <span className="shrink-0 whitespace-nowrap rounded-md border border-[#FFA344]/25 bg-[#3F2A1D] px-2 py-0.5 font-medium text-[#FFA344] tabular-nums">
                    App Logs ({scopeChannelCounts.appLogCount})
                  </span>
                  <span
                    title="Workloads corroborated via VNet/VPC Flow Logs, DNS, or CloudTrail"
                    className="shrink-0 whitespace-nowrap rounded-md border border-[#9A6DD7]/25 bg-[#312442] px-2 py-0.5 font-medium text-[#C8A8F8] tabular-nums"
                  >
                    Net / Audit ({scopeChannelCounts.vnetCount})
                  </span>
                </div>
              )}
            </div>
          )}

          {banner && (
            <div
              className={`mx-auto ${shellMaxW} px-4 pt-3 sm:px-7 transition-[max-width] duration-300`}
            >
              <div className="flex items-center justify-between gap-3 rounded-xl border border-[#529CCA]/25 bg-[#1B252E] px-3.5 py-2 text-xs text-[#E6E6E5]">
                <span>{banner}</span>
                <button
                  type="button"
                  onClick={() => setBanner('')}
                  className="font-medium text-[#529CCA] hover:underline"
                >
                  Dismiss
                </button>
              </div>
            </div>
          )}

          <main
            className={`mx-auto ${shellMaxW} px-4 py-5 sm:px-7 transition-[max-width] duration-300`}
          >
            <TabErrorBoundary key={activeTab} label={activeTabLabel}>
              {!posture && loading ? (
                <div className="mx-auto my-12 max-w-xl rounded-2xl border border-white/[0.08] bg-[#202020] p-8 text-center">
                  <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-[#FFA344]/25 bg-[#2B211B]">
                    <LottieSignal src="/lottie/radar-pulse.json" size={32} />
                  </div>
                  <h2 className="mt-4 text-base font-semibold text-[#F0F0EF]">
                    Connecting to Multi-Cloud AI Posture Connector
                  </h2>
                  <p className="mt-1.5 flex items-center justify-center gap-2 text-xs text-[#9B9A97]">
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-[#FFA344]" />
                    <span>
                      Collecting read-only inventory, OpenTelemetry traces, audit logs, and network egress…
                    </span>
                  </p>
                </div>
              ) : !posture && loadError ? (
                <div className="mx-auto my-12 max-w-xl rounded-2xl border border-[#FF7369]/25 bg-[#2A1D1E] p-6 text-center">
                  <h2 className="text-sm font-semibold text-[#FF7369]">
                    Cloud connector unreachable
                  </h2>
                  <p className="mt-1 text-xs text-[#E6E6E5]">{loadError}</p>
                  <div className="mt-4 flex flex-wrap justify-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleToggleMode('demo')}
                      disabled={switchingMode}
                      className="rounded-xl bg-[#FFA344] px-4 py-2 text-xs font-semibold text-[#191919] hover:bg-[#FFB566] disabled:opacity-50"
                    >
                      {switchingMode
                        ? 'Loading Demo Replay…'
                        : 'Load Demo Replay ($0/day Captured Telemetry)'}
                    </button>
                    <button
                      type="button"
                      onClick={fetchLivePosture}
                      className="rounded-xl border border-white/[0.12] bg-[#2F2F2F] px-4 py-2 text-xs font-semibold text-[#E6E6E5] hover:bg-[#3A3A39]"
                    >
                      Retry live crawl
                    </button>
                    <button
                      type="button"
                      onClick={() => setConnectOpen(true)}
                      className="rounded-xl border border-[#529CCA]/35 bg-[#1E3244] px-4 py-2 text-xs font-semibold text-[#529CCA] hover:bg-[#253D52]"
                    >
                      Cloud Setup Guide
                    </button>
                  </div>
                </div>
              ) : activeTab === 'overview' ? (
                <>
                  <CrossCloudOverview
                    posture={posture}
                    cloudFilter={cloudFilter}
                    onChangeCloudFilter={setCloudFilter}
                    onOpenTab={(tab) => handleEnterStudio(tab)}
                    onSelectWorkload={(id) => handleOpenXray(id, 'proof')}
                  />
                  <TriageOverview
                    posture={filteredPosture}
                    drift={drift}
                    cloudFilter={cloudFilter}
                    onChangeCloudFilter={setCloudFilter}
                    onOpenXray={(id) => handleOpenXray(id, 'proof')}
                    onOpenBenchmarks={handleOpenBenchmarks}
                    onOpenSurface={handleOpenSurface}
                    onOpenGcpSurface={handleOpenGcpSurface}
                    onOpenAwsSurface={handleOpenAwsSurface}
                    onOpenTab={(tab) => handleEnterStudio(tab)}
                  />
                </>
              ) : activeTab === 'observability' ? (
                <ObservabilityView
                  posture={posture}
                  cloudFilter={cloudFilter}
                  onChangeCloudFilter={setCloudFilter}
                  onSelectWorkload={(id) => handleOpenXray(id, 'proof')}
                />
              ) : activeTab === 'workflow' ? (
                <WorkflowView
                  posture={posture}
                  cloudFilter={cloudFilter}
                  onChangeCloudFilter={setCloudFilter}
                  selectedId={selectedWorkload?.id}
                  onSelectWorkload={setSelectedId}
                />
              ) : activeTab === 'registry' ? (
                <RegistryPassportsView
                  posture={posture}
                  selectedId={selectedWorkload?.id}
                  onSelectWorkload={setSelectedId}
                  runtimeMode={runtimeMode}
                  cloudFilter={cloudFilter}
                  onChangeCloudFilter={setCloudFilter}
                  initialAssetId={registryAssetFilter || deepLink.asset}
                  initialEntryId={deepLink.entry}
                  onClearInitialAssetId={() => setRegistryAssetFilter('')}
                  onClearDeepLink={() => {
                    setRegistryAssetFilter('')
                    setDeepLink({ asset: '', entry: '' })
                  }}
                  onOpenCodeRepo={(repoName) => {
                    setCodeRepoFilter(repoName || '')
                    setActiveTab('code')
                  }}
                />
              ) : activeTab === 'surface' ? (
                <AzureSurfaceView
                  posture={posture}
                  initialSection={surfaceSection}
                  onOpenConnectAzure={() => setConnectOpen(true)}
                  onOpenXray={(id) => handleOpenXray(id, 'proof')}
                />
              ) : activeTab === 'gcp' ? (
                <GCPSurfaceView
                  posture={posture}
                  initialSection={gcpSection}
                  onOpenConnectCloud={() => setConnectOpen(true)}
                  onOpenXray={(id) => handleOpenXray(id, 'proof')}
                />
              ) : activeTab === 'aws' ? (
                <AWSSurfaceView
                  posture={posture}
                  initialSection={awsSection}
                  onOpenConnectCloud={() => setConnectOpen(true)}
                  onOpenXray={(id) => handleOpenXray(id, 'proof')}
                />
              ) : activeTab === 'code' ? (
                <CodeCicdPanel
                  runtimeMode={runtimeMode}
                  refreshNonce={cicdRefreshNonce}
                  externalCloudFilter={cloudFilter}
                  initialRepoFilter={codeRepoFilter}
                  onClearInitialRepoFilter={() => setCodeRepoFilter('')}
                  onOpenIntegrations={handleOpenIntegrations}
                  onSwitchMode={handleToggleMode}
                  onSelectWorkload={(id) => handleOpenXray(id, 'proof')}
                  onOpenWorkload={(id) => handleOpenXray(id, 'proof')}
                  onOpenRegistryAsset={(assetId) => {
                    setRegistryAssetFilter(assetId || '')
                    setActiveTab('registry')
                  }}
                />
              ) : activeTab === 'benchmarks' ? (
                <BenchmarkMatrixView
                  posture={filteredPosture}
                  selectedId={selectedWorkload?.id}
                  initialFramework={benchmarkFocusFramework}
                  focusCellRequest={benchmarkCellRequest}
                  onSelectWorkload={setSelectedId}
                  onOpenXray={(id) => handleOpenXray(id, 'proof')}
                />
              ) : activeTab === 'xray' ? (
                <BehaviorXrayView
                  posture={filteredPosture}
                  selectedId={selectedWorkload?.id}
                  onSelect={setSelectedId}
                  initialSubTab={xraySubTab}
                  onSubTabChange={setXraySubTab}
                  onOpenBenchmarks={(id) => handleOpenBenchmarks(id)}
                  onOpenTopology={() => handleEnterStudio('topology')}
                />
              ) : (
                <CausalGraphView
                  posture={filteredPosture}
                  selectedWorkload={selectedWorkload}
                  onSelectWorkload={setSelectedId}
                  onOpenXray={(id) => handleOpenXray(id || selectedWorkload?.id, 'proof')}
                  onOpenBenchmarks={(id) => handleOpenBenchmarks(id || selectedWorkload?.id)}
                />
              )}
            </TabErrorBoundary>
          </main>
        </div>
      )}

      <LiveTrafficDrawer
        open={simulateOpen}
        onClose={() => setSimulateOpen(false)}
        onScan={handleScan}
        scanning={scanning}
        isDemo={runtimeMode === 'demo'}
        onInspectWorkload={(hint) => {
          const list = posture?.workloads || []
          const needle = String(hint || '').toLowerCase()
          const match =
            list.find((w) => w.id === hint || w.name === hint) ||
            list.find(
              (w) =>
                String(w.name || '').toLowerCase().startsWith(needle) ||
                String(w.name || '').toLowerCase().includes(needle) ||
                String(w.id || '').toLowerCase().includes(needle)
            ) ||
            selectedWorkload ||
            list[0]
          if (match) {
            setCloudFilter('all')
            handleOpenXray(match.id, 'proof')
            setSimulateOpen(false)
          }
        }}
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        posture={posture}
        onNavigateTab={(tab) => {
          if (tab === 'xray') setXraySubTab('proof')
          setActiveTab(tab)
          setMode('dashboard')
        }}
        onOpenOverviewCover={() => setMode('landing')}
        onSelectWorkload={(id) => handleOpenXray(id, 'proof')}
        onOpenBenchmarks={handleOpenBenchmarks}
        onOpenRbacProof={() => setRbacOpen(true)}
        onOpenConnectAzure={() => setConnectOpen(true)}
        onOpenIntegrations={handleOpenIntegrations}
        onOpenSimulate={() => setSimulateOpen(true)}
        onStartTour={() => handleStartTour('full', 0)}
        onScan={handleScan}
      />

      <RbacProofModal
        open={rbacOpen}
        onClose={() => setRbacOpen(false)}
        identity={posture?.identity}
        awsIdentity={posture?.aws_posture?.auth || posture?.aws_identity}
        gcpIdentity={posture?.gcp_posture?.auth || posture?.gcp_identity}
        foundryPosture={posture?.foundry_posture}
        purviewAi={posture?.purview_ai || posture?.security_ops_posture?.purview_ai}
        powerPlatform={posture?.security_ops_posture?.power_platform}
        onOpenConnectAzure={() => setConnectOpen(true)}
      />

      <ConnectAzureModal
        open={connectOpen}
        onClose={() => setConnectOpen(false)}
        runtimeMode={runtimeMode}
        posture={posture}
        onSwitchMode={handleToggleMode}
        onRunScan={handleScan}
        switchingMode={switchingMode}
        scanning={scanning}
      />

      <IntegrationsSetupDrawer
        open={integrationsOpen}
        onClose={() => setIntegrationsOpen(false)}
        initialTab={integrationsTab}
        runtimeMode={runtimeMode}
        onSwitchMode={handleToggleMode}
        onScmScanStarted={() => {
          setCicdRefreshNonce((n) => n + 1)
          fetchLivePosture()
        }}
        onConfigSaved={() => {
          setCicdRefreshNonce((n) => n + 1)
        }}
      />

      <GuidedWalkthrough
        stage={mode === 'dashboard' && posture ? tourStage : 'closed'}
        tourMode={tourMode}
        stepIndex={tourStep}
        onStepChange={setTourStep}
        onStartTour={handleStartTour}
        onChangeTourMode={handleChangeTourMode}
        onDismissWelcome={handleDismissWelcome}
        onClose={handleCloseTour}
        posture={posture}
        selectedId={selectedWorkload?.id}
        xraySubTab={xraySubTab}
        rbacOpen={rbacOpen}
        simulateOpen={simulateOpen}
        overlaySuppressed={rbacOpen || connectOpen || integrationsOpen || simulateOpen || paletteOpen}
        scanning={scanning}
        onNavigateTab={(tab) => handleEnterStudio(tab)}
        onOpenXray={handleOpenXray}
        onOpenBenchmarks={handleOpenBenchmarks}
        onFocusBenchmarkCell={handleFocusBenchmarkCell}
        onOpenTopology={(id) => handleEnterStudio('topology', id)}
        onToggleRbacModal={() => setRbacOpen((v) => !v)}
        onOpenSimulate={() => setSimulateOpen(true)}
        onCloseOverlays={handleCloseOverlays}
        onTriggerScan={handleScan}
      />
    </MotionProvider>
  )
}
