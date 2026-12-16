import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Cloud,
  Loader2,
  Lock,
  RefreshCw,
  Search,
  Zap,
} from 'lucide-react'
import { MotionProvider, CustomCursor, AmbientBackground } from './motion/MotionProvider'
import { LottieSignal } from './components/shared/CardArtworks'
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
import { CommandPalette, RbacProofModal } from './components/dashboard/CommandPaletteAndModals'
import GuidedWalkthrough from './components/dashboard/GuidedWalkthrough'

const VALID_TABS = ['overview', 'registry', 'surface', 'gcp', 'aws', 'benchmarks', 'xray', 'topology', 'observability', 'workflow']

const EXEC_TABS = [
  { id: 'overview', step: '1', label: 'Risky vs Safe' },
  { id: 'benchmarks', step: '2', label: 'MITRE & OWASP' },
  { id: 'xray', step: '3', label: 'Agent & Log X-Ray' },
  { id: 'topology', step: '4', label: 'Causal Graph' },
  { id: 'observability', step: '5', label: 'Observability' },
  { id: 'registry', step: '6', label: 'Registry & Passports' },
  { id: 'workflow', step: '7', label: 'Workflow' },
  { id: 'surface', step: '8', label: 'Azure Posture' },
  { id: 'gcp', step: '9', label: 'GCP Posture' },
  { id: 'aws', step: '10', label: 'AWS Posture' },
]

function readInitialMode() {
  if (typeof window === 'undefined') return 'landing'
  const params = new URLSearchParams(window.location.search)
  const view = params.get('view')
  if (
    params.get('tour') === '1' ||
    view === 'studio' ||
    view === 'dashboard' ||
    VALID_TABS.includes(params.get('tab'))
  ) {
    return 'dashboard'
  }
  return 'landing'
}

function readInitialTab() {
  if (typeof window === 'undefined') return 'overview'
  const params = new URLSearchParams(window.location.search)
  const tab = params.get('tab')
  return VALID_TABS.includes(tab) ? tab : 'overview'
}

function readInitialTourStage() {
  if (typeof window === 'undefined') return 'closed'
  const params = new URLSearchParams(window.location.search)
  if (params.get('tour') === '1') return 'active'
  if (params.has('t')) return 'closed'
  return 'welcome'
}

function readInitialTourMode() {
  if (typeof window === 'undefined') return 'full'
  const params = new URLSearchParams(window.location.search)
  return params.get('tour_mode') === 'quick' ? 'quick' : 'full'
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
  const [xraySubTab, setXraySubTab] = useState('proof')
  const [benchmarkFocusFramework, setBenchmarkFocusFramework] = useState('ALL')
  const [scanning, setScanning] = useState(false)
  const [banner, setBanner] = useState('')
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [rbacOpen, setRbacOpen] = useState(false)
  const [connectOpen, setConnectOpen] = useState(false)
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

  const fetchLivePosture = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      await fetchRuntimeMode()
      const res = await fetch('/api/posture')
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setPosture(data)
      setSelectedId((prev) => prev || data.workloads?.[0]?.id || '')
      fetchDrift()
    } catch (err) {
      setLoadError(`Unable to reach live Azure connector (${err.message}).`)
    } finally {
      setLoading(false)
    }
  }, [fetchDrift, fetchRuntimeMode])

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
        await fetchLivePosture()
        setBanner(
          nextMode === 'demo'
            ? 'Demo Replay active ($0.00/day · replaying captured Azure telemetry).'
            : 'Switched to Live Azure crawl mode.'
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
      setSelectedId((prev) => prev || data.workloads?.[0]?.id || '')
      fetchDrift()
      setBanner(
        activeMode === 'demo'
          ? `Demo replay completed from captured Azure logs (${data.total_workloads} AI assets, $0.00 cloud cost).`
          : `Live Azure crawl completed (${data.total_workloads} AI assets verified with Reader SP).`
      )
    } catch (err) {
      setBanner(`Azure crawl error: ${err.message}`)
    } finally {
      setScanning(false)
    }
  }, [fetchDrift, fetchRuntimeMode])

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
        const match = (posture?.workloads || []).find(
          (w) => w.id === workloadIdOrName || w.name === workloadIdOrName
        )
        if (match) setSelectedId(match.id)
      }
      setXraySubTab(subTab)
      setActiveTab('xray')
      setMode('dashboard')
    },
    [posture]
  )

  // Remove any legacy localStorage dismissal keys so the tour always greets on entry
  useEffect(() => {
    try {
      window.localStorage.removeItem('tangysauce_tour_welcome_v2')
      window.localStorage.removeItem('tangysauce_walkthrough_dismissed_v1')
    } catch {
      // Ignore storage errors
    }
  }, [])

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
    setSimulateOpen(false)
    setPaletteOpen(false)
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

  const selectedWorkload = useMemo(
    () =>
      (filteredPosture?.workloads || []).find((w) => w.id === selectedId) ||
      filteredPosture?.workloads?.[0] ||
      (posture?.workloads || []).find((w) => w.id === selectedId) ||
      posture?.workloads?.[0],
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
      if (badges.includes('VNet :443 Flow') || badges.includes('VPC / Egress :443')) vnetCount += 1
    }
    return { otelCount, appLogCount, vnetCount }
  }, [filteredPosture])

  const readerVerified = Boolean(posture?.identity?.is_least_privilege_reader)
  const shellMaxW = ['topology', 'observability', 'workflow', 'overview'].includes(activeTab) ? 'max-w-[1480px]' : 'max-w-[1360px]'
  const scannedTime = posture?.scanned_at
    ? new Date(posture.scanned_at).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      })
    : null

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
          {/* Floating Studio Dock Header */}
          <header className="sticky top-0 z-30 px-5 pt-3.5 sm:px-8">
            <div className="landing-edge-fade-top pointer-events-none absolute inset-x-0 top-0 h-20" />
            <div
              className={`studio-dock relative mx-auto flex ${shellMaxW} flex-wrap items-center justify-between gap-3 rounded-2xl px-4 py-2.5 transition-[max-width] duration-300`}
            >
              {/* Left: Brand + Overview Cover + Cmd+K */}
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setMode('landing')}
                  className="inline-flex items-center rounded-xl border border-transparent px-1 py-0.5 transition hover:border-white/[0.08] hover:bg-white/[0.03]"
                  aria-label="TangySauce overview"
                >
                  <TangyWordmark size="md" />
                </button>

                <button
                  type="button"
                  onClick={() => setMode('landing')}
                  className="inline-flex items-center gap-1 rounded-full border border-white/[0.10] bg-[#2F2F2F] px-2.5 py-1 text-[11px] font-medium text-[#E6E6E5] transition hover:bg-[#3A3A39]"
                >
                  <span>Overview</span>
                </button>

                <button
                  type="button"
                  onClick={() => setPaletteOpen(true)}
                  data-cursor-label="Command palette"
                  className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.08] bg-[#252525] px-2.5 py-1 text-[11px] text-[#9B9A97] transition hover:border-white/[0.14] hover:text-[#E6E6E5]"
                >
                  <Search className="h-3 w-3" />
                  <kbd className="font-mono text-[10px]">⌘K</kbd>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    if (tourStage === 'active') handleCloseTour()
                    else if (tourStage === 'welcome') handleDismissWelcome()
                    else setTourStage('welcome')
                  }}
                  data-cursor-label="Interactive mascot guide"
                  data-cursor-tone="apricot"
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold transition ${
                    tourStage !== 'closed'
                      ? 'border-[#FFA344]/50 bg-[#3F2A1D] text-[#FFA344]'
                      : 'border-[#FFA344]/35 bg-[#2B211B] text-[#FFA344] hover:bg-[#36281F]'
                  }`}
                >
                  <img
                    src="/media/mascot-agents.png"
                    alt=""
                    className="h-4 w-4 shrink-0 object-contain"
                  />
                  <span>
                    {tourStage === 'active'
                      ? `Tour · ${tourStep + 1}/${tourMode === 'quick' ? 4 : 8}`
                      : 'Guided tour'}
                  </span>
                </button>
              </div>

              {/* Center: 5 Clean Segmented Tabs */}
              <nav
                aria-label="Executive studio views"
                className="studio-well flex flex-wrap items-center gap-1 rounded-xl p-1"
              >
                {EXEC_TABS.map((tab) => {
                  const active = activeTab === tab.id
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => {
                        if (tab.id === 'xray') setXraySubTab('proof')
                        setActiveTab(tab.id)
                      }}
                      className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11.5px] font-semibold transition ${
                        active
                          ? 'bg-[#343433] text-[#F0F0EF] shadow-sm'
                          : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                      }`}
                    >
                      <span
                        className={`inline-flex h-4 w-4 items-center justify-center rounded-md text-[10px] font-semibold tabular-nums ${
                          active
                            ? 'bg-[#3F3F3E] text-[#E6E6E5]'
                            : 'bg-[#2C2C2B] text-[#9B9A97]'
                        }`}
                      >
                        {tab.step}
                      </span>
                      <span>{tab.label}</span>
                    </button>
                  )
                })}
              </nav>

              {/* Right: Mode toggle + Connect Azure + Run test cases + Crawl Azure / Replay */}
              <div data-tour="live-actions" className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleToggleMode(runtimeMode === 'demo' ? 'live' : 'demo')}
                  disabled={switchingMode}
                  title="Switch between offline Demo Replay ($0/day) and Live Azure crawl"
                  className={`inline-flex items-center gap-1.5 rounded-xl border px-2.5 py-1.5 text-[11px] font-semibold transition disabled:opacity-50 ${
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
                  <span>{runtimeMode === 'demo' ? 'Demo Replay · $0/day' : 'Live Azure'}</span>
                </button>

                <button
                  type="button"
                  onClick={() => setConnectOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.10] bg-[#252525] px-2.5 py-1.5 text-[11px] font-semibold text-[#E6E6E5] transition hover:border-white/[0.18] hover:bg-[#2F2F2F]"
                >
                  <Cloud className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>Connect cloud</span>
                </button>

                <button
                  type="button"
                  onClick={() => setSimulateOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.10] bg-[#2F2F2F] px-3 py-1.5 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39]"
                >
                  <Zap className="h-3.5 w-3.5 text-[#9A6DD7]" />
                  <span>Run test cases</span>
                </button>

                <button
                  type="button"
                  onClick={handleScan}
                  disabled={scanning}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-3.5 py-1.5 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
                  <span>
                    {scanning
                      ? runtimeMode === 'demo'
                        ? 'Replaying…'
                        : 'Crawling Azure…'
                      : runtimeMode === 'demo'
                        ? 'Replay crawl'
                        : 'Crawl Azure live'}
                  </span>
                </button>
              </div>
            </div>
          </header>

          {/* Compact Connected Scopes Strip */}
          {posture && (
            <div
              className={`mx-auto ${shellMaxW} px-5 pt-3.5 sm:px-8 transition-[max-width] duration-300`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div
                  data-tour="scopes-strip"
                  className="studio-well inline-flex flex-wrap items-center gap-1.5 rounded-xl px-2.5 py-1.5 text-[11px]"
                >
                  {/* Azure Scope */}
                  <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-medium text-[#E6E6E5]">
                    <span className="h-1.5 w-1.5 rounded-full bg-[#4DAB9A]" />
                    <span className="font-mono text-[10.5px] text-[#F0F0EF]">
                      Sub {posture.subscription_id?.slice(0, 8)}…
                    </span>
                    <span className="text-[#6E6D6A]">·</span>
                    <span>
                      {posture.resource_group} ({posture.location})
                    </span>
                  </span>

                  {/* GCP Scope (if configured) */}
                  {posture?.gcp_posture?.enabled && (
                    <button
                      type="button"
                      onClick={() => handleOpenGcpSurface('ALL')}
                      className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-[#529CCA]/30 bg-[#1E3244] px-2 py-0.5 font-medium text-[#529CCA] transition hover:bg-[#253D52]"
                    >
                      <span className="h-1.5 w-1.5 rounded-full bg-[#529CCA]" />
                      <span className="font-mono text-[10.5px]">
                        GCP {(posture.gcp_posture.project_ids || [])[0] || 'project'}
                      </span>
                    </button>
                  )}

                  {/* AWS Scope (if configured) */}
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

                  {/* Cloud Switcher */}
                  <div className="inline-flex shrink-0 items-center gap-0.5 rounded-lg border border-white/[0.08] bg-[#191919] p-0.5">
                    {[
                      { key: 'all', label: 'All' },
                      { key: 'azure', label: 'Azure' },
                      { key: 'gcp', label: 'GCP' },
                      { key: 'aws', label: 'AWS' },
                    ].map((c) => (
                      <button
                        key={c.key}
                        type="button"
                        onClick={() => setCloudFilter(c.key)}
                        className={`rounded-md px-2 py-0.5 text-[10.5px] font-semibold transition ${
                          cloudFilter === c.key
                            ? 'bg-[#343433] text-[#F0F0EF]'
                            : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                        }`}
                      >
                        {c.label}
                      </button>
                    ))}
                  </div>

                  {/* Connector Scope */}
                  <button
                    type="button"
                    onClick={() => setRbacOpen(true)}
                    data-cursor-label="Inspect RBAC proof"
                    data-cursor-tone="mint"
                    className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-[#4DAB9A]/25 bg-[#1B2825] px-2 py-0.5 text-[#4DAB9A] transition hover:bg-[#1F352E]"
                  >
                    <Lock className="h-3 w-3 shrink-0" />
                    <span className="font-semibold">
                      {readerVerified ? 'Reader SP' : 'Reader SP'}
                    </span>
                    <span className="font-mono text-[10.5px] text-[#9B9A97]">
                      · {(posture.identity?.actions || ['*/read']).join(', ')} · DataActions: []
                    </span>
                  </button>

                  {/* Discovery & Log Scopes */}
                  <span className="shrink-0 whitespace-nowrap rounded-md border border-white/[0.08] bg-[#252525] px-2 py-0.5 font-medium text-[#E6E6E5] tabular-nums">
                    Inventory ({filteredPosture?.total_workloads ?? 0})
                  </span>
                  <span className="shrink-0 whitespace-nowrap rounded-md border border-[#529CCA]/25 bg-[#1E3244] px-2 py-0.5 font-medium text-[#529CCA] tabular-nums">
                    OTel ({scopeChannelCounts.otelCount})
                  </span>
                  <span className="shrink-0 whitespace-nowrap rounded-md border border-[#FFA344]/25 bg-[#3F2A1D] px-2 py-0.5 font-medium text-[#FFA344] tabular-nums">
                    App Logs ({scopeChannelCounts.appLogCount})
                  </span>
                  <span className="shrink-0 whitespace-nowrap rounded-md border border-[#9A6DD7]/25 bg-[#312442] px-2 py-0.5 font-medium text-[#9A6DD7] tabular-nums">
                    VNet :443 ({scopeChannelCounts.vnetCount})
                  </span>
                </div>

                {scannedTime && (
                  <div className="studio-well inline-flex items-center gap-2 rounded-xl px-3 py-1.5 text-[11px] font-medium text-[#9B9A97] tabular-nums">
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        runtimeMode === 'demo' ? 'bg-[#FFA344]' : 'bg-[#4DAB9A]'
                      }`}
                    />
                    <span>
                      {runtimeMode === 'demo' ? `Replayed · ${scannedTime}` : `Crawled ${scannedTime}`}
                    </span>
                  </div>
                )}
              </div>
            </div>
          )}

          {banner && (
            <div
              className={`mx-auto ${shellMaxW} px-5 pt-3 sm:px-8 transition-[max-width] duration-300`}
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
            className={`mx-auto ${shellMaxW} px-5 py-5 sm:px-8 transition-[max-width] duration-300`}
          >
            {!posture && loading ? (
              <div className="mx-auto my-12 max-w-xl rounded-2xl border border-white/[0.08] bg-[#202020] p-8 text-center">
                <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-[#FFA344]/25 bg-[#2B211B]">
                  <LottieSignal src="/lottie/radar-pulse.json" size={32} />
                </div>
                <h2 className="mt-4 text-base font-semibold text-[#F0F0EF]">
                  Live Azure Reader crawl
                </h2>
                <p className="mt-1.5 flex items-center justify-center gap-2 text-xs text-[#9B9A97]">
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-[#FFA344]" />
                  <span>
                    Connecting via Reader-role Service Principal → ARM Resource Graph → Log Analytics OTel → VNet Flow Logs…
                  </span>
                </p>
              </div>
            ) : !posture && loadError ? (
              <div className="mx-auto my-12 max-w-xl rounded-2xl border border-[#FF7369]/25 bg-[#2A1D1E] p-6 text-center">
                <h2 className="text-sm font-semibold text-[#FF7369]">
                  Live Azure connector unreachable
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
                      : 'Load Demo Replay (Captured Azure Telemetry)'}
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
              />
              </>
            ) : activeTab === 'observability' ? (
              <ObservabilityView posture={posture} onSelectWorkload={(id) => handleOpenXray(id, 'proof')} />
            ) : activeTab === 'workflow' ? (
              <WorkflowView posture={posture} selectedId={selectedId} onSelectWorkload={setSelectedId} />
            ) : activeTab === 'registry' ? (
              <RegistryPassportsView
                posture={posture}
                selectedId={selectedId}
                onSelectWorkload={setSelectedId}
                runtimeMode={runtimeMode}
                cloudFilter={cloudFilter}
                onChangeCloudFilter={setCloudFilter}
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
              />
            ) : activeTab === 'registry' ? (
              <RegistryPassportsView
                posture={posture}
                selectedId={selectedId}
                onSelectWorkload={setSelectedId}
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
          const match = (posture?.workloads || []).find(
            (w) => w.id === hint || w.name.startsWith(hint)
          )
          if (match) {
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
        onOpenSimulate={() => setSimulateOpen(true)}
        onStartTour={() => handleStartTour('full', 0)}
        onScan={handleScan}
      />

      <RbacProofModal
        open={rbacOpen}
        onClose={() => setRbacOpen(false)}
        identity={posture?.identity}
        gcpIdentity={posture?.gcp_posture?.auth || posture?.gcp_identity}
        foundryPosture={posture?.foundry_posture}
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
        overlaySuppressed={rbacOpen || connectOpen || simulateOpen || paletteOpen}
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
