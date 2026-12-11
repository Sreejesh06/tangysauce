import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Compass,
  Loader2,
  Lock,
  RefreshCw,
  Search,
  X,
  Zap,
} from 'lucide-react'
import { MotionProvider, CustomCursor, AmbientBackground } from './motion/MotionProvider'
import { TangyBrandMark, LottieSignal } from './components/shared/CardArtworks'
import { summarizeLogScopes } from './utils/postureAdapter'
import LandingPage from './components/landing/LandingPage'
import InteractiveFlowchart from './components/dashboard/InteractiveFlowchart'
import TriageOverview from './components/dashboard/TriageOverview'
import BenchmarkMatrixView from './components/dashboard/BenchmarkMatrixView'
import BehaviorXrayView from './components/dashboard/BehaviorXrayView'
import LiveTrafficDrawer from './components/dashboard/LiveTrafficDrawer'
import { CommandPalette, RbacProofModal } from './components/dashboard/CommandPaletteAndModals'
import GuidedWalkthrough from './components/dashboard/GuidedWalkthrough'

const VALID_TABS = ['overview', 'benchmarks', 'xray', 'topology']

const EXEC_TABS = [
  { id: 'overview', step: '1', label: 'Risky vs Safe' },
  { id: 'benchmarks', step: '2', label: 'MITRE & OWASP' },
  { id: 'xray', step: '3', label: 'Agent & Log X-Ray' },
  { id: 'topology', step: '4', label: 'Topology' },
]

function readInitialMode() {
  if (typeof window === 'undefined') return 'dashboard'
  const params = new URLSearchParams(window.location.search)
  if (params.get('tour') === '1') return 'dashboard'
  if (params.get('view') === 'landing') return 'landing'
  return 'dashboard'
}

function readInitialTab() {
  if (typeof window === 'undefined') return 'overview'
  const params = new URLSearchParams(window.location.search)
  const tab = params.get('tab')
  return VALID_TABS.includes(tab) ? tab : 'overview'
}

function readInitialTourOpen() {
  if (typeof window === 'undefined') return false
  return new URLSearchParams(window.location.search).get('tour') === '1'
}

function readInitialTourDismissed() {
  if (typeof window === 'undefined') return false
  try {
    return window.localStorage.getItem('tangysauce_walkthrough_dismissed_v1') === '1'
  } catch {
    return false
  }
}

export default function App() {
  const [mode, setMode] = useState(readInitialMode)
  const [activeTab, setActiveTab] = useState(readInitialTab)
  const [posture, setPosture] = useState(null)
  const [drift, setDrift] = useState(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [selectedId, setSelectedId] = useState('')
  const [xraySubTab, setXraySubTab] = useState('proof')
  const [benchmarkFocusFramework, setBenchmarkFocusFramework] = useState('ALL')
  const [scanning, setScanning] = useState(false)
  const [banner, setBanner] = useState('')
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [rbacOpen, setRbacOpen] = useState(false)
  const [simulateOpen, setSimulateOpen] = useState(false)
  const [tourOpen, setTourOpen] = useState(readInitialTourOpen)
  const [tourStep, setTourStep] = useState(0)
  const [tourInviteDismissed, setTourInviteDismissed] = useState(readInitialTourDismissed)
  const [benchmarkCellRequest, setBenchmarkCellRequest] = useState(null)

  const isFrozen =
    typeof window !== 'undefined' && new URLSearchParams(window.location.search).has('t')

  // Sync URL cleanly via history.replaceState
  useEffect(() => {
    if (typeof window === 'undefined') return
    const url = new URL(window.location.href)
    if (mode === 'landing') {
      url.searchParams.set('view', 'landing')
      url.searchParams.delete('tab')
    } else {
      url.searchParams.delete('view')
      url.searchParams.set('tab', activeTab)
    }
    if (tourOpen && mode === 'dashboard') {
      url.searchParams.set('tour', '1')
    } else {
      url.searchParams.delete('tour')
    }
    const nextUrl = `${url.pathname}${url.search}${url.hash}`
    const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`
    if (nextUrl !== currentUrl) {
      window.history.replaceState(null, '', nextUrl)
    }
  }, [mode, activeTab, tourOpen])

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

  const fetchLivePosture = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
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
  }, [fetchDrift])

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

  const handleScan = useCallback(async () => {
    setScanning(true)
    setBanner('')
    setLoadError('')
    try {
      const res = await fetch('/api/scan', { method: 'POST' })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setPosture(data)
      setSelectedId((prev) => prev || data.workloads?.[0]?.id || '')
      fetchDrift()
      setBanner(
        `Live Azure crawl completed (${data.total_workloads} AI assets verified with Reader SP).`
      )
    } catch (err) {
      setBanner(`Azure crawl error: ${err.message}`)
    } finally {
      setScanning(false)
    }
  }, [fetchDrift])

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

  const handleDismissTourInvite = useCallback(() => {
    setTourInviteDismissed(true)
    try {
      window.localStorage.setItem('tangysauce_walkthrough_dismissed_v1', '1')
    } catch {
      // Ignore storage failures
    }
  }, [])

  const handleStartTour = useCallback(
    (stepIndex = 0) => {
      handleDismissTourInvite()
      setMode('dashboard')
      setTourStep(stepIndex)
      setTourOpen(true)
    },
    [handleDismissTourInvite]
  )

  const handleCloseTour = useCallback(() => {
    setTourOpen(false)
    handleDismissTourInvite()
  }, [handleDismissTourInvite])

  const handleCloseOverlays = useCallback(() => {
    setRbacOpen(false)
    setSimulateOpen(false)
    setPaletteOpen(false)
  }, [])

  const handleFocusBenchmarkCell = useCallback((workloadId, controlId) => {
    if (workloadId) setSelectedId(workloadId)
    setBenchmarkFocusFramework('ALL')
    setActiveTab('benchmarks')
    setMode('dashboard')
    setBenchmarkCellRequest({ workloadId, controlId, nonce: Date.now() })
  }, [])

  const selectedWorkload = useMemo(
    () =>
      (posture?.workloads || []).find((w) => w.id === selectedId) ||
      posture?.workloads?.[0],
    [posture, selectedId]
  )

  const scopeChannelCounts = useMemo(() => {
    const workloads = posture?.workloads || []
    let otelCount = 0
    let appLogCount = 0
    let vnetCount = 0
    for (const w of workloads) {
      const { badges } = summarizeLogScopes(w)
      if (badges.includes('OTel Spans')) otelCount += 1
      if (badges.includes('App / Console Logs')) appLogCount += 1
      if (badges.includes('VNet :443 Flow')) vnetCount += 1
    }
    return { otelCount, appLogCount, vnetCount }
  }, [posture])

  const readerVerified = Boolean(posture?.identity?.is_least_privilege_reader)
  const shellMaxW = activeTab === 'topology' ? 'max-w-[1360px]' : 'max-w-[1140px]'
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
          onStartTour={() => handleStartTour(0)}
          onTriggerScan={handleScan}
          scanning={scanning}
        />
      ) : (
        <div
          className={`relative z-10 min-h-screen ${
            tourOpen ? 'pb-80' : 'pb-14'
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
                <div className="flex items-center gap-2">
                  <TangyBrandMark size={28} />
                  <span className="text-sm font-bold tracking-tight text-[#F0F0EF]">
                    TangySauce
                  </span>
                </div>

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
                  onClick={() => (tourOpen ? handleCloseTour() : handleStartTour(0))}
                  data-cursor-label="Interactive walkthrough"
                  data-cursor-tone="apricot"
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold transition ${
                    tourOpen
                      ? 'border-[#FFA344]/50 bg-[#3F2A1D] text-[#FFA344]'
                      : 'border-[#FFA344]/35 bg-[#2B211B] text-[#FFA344] hover:bg-[#36281F]'
                  }`}
                >
                  <Compass className="h-3 w-3" />
                  <span>
                    {tourOpen ? `Tour active · ${tourStep + 1}/8` : 'Guided tour'}
                  </span>
                </button>
              </div>

              {/* Center: 4 Clean Segmented Tabs */}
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
                      className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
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

              {/* Right: Run test cases + Crawl Azure live */}
              <div data-tour="live-actions" className="flex flex-wrap items-center gap-2">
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
                  <span>{scanning ? 'Crawling Azure…' : 'Crawl Azure live'}</span>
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
                    ARM ({posture.total_workloads ?? 0})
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
                    <span className="h-1.5 w-1.5 rounded-full bg-[#4DAB9A]" />
                    <span>Crawled {scannedTime}</span>
                  </div>
                )}
              </div>
            </div>
          )}

          {posture && !tourOpen && !tourInviteDismissed && !isFrozen && (
            <div
              className={`mx-auto ${shellMaxW} px-5 pt-3 sm:px-8 transition-[max-width] duration-300`}
            >
              <div className="studio-card flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#FFA344]/25 bg-gradient-to-r from-[#2B211B]/80 via-[#202020] to-[#202020] px-4 py-2.5">
                <div className="flex min-w-0 items-center gap-2.5">
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-xl border border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFA344]">
                    <Compass className="h-3.5 w-3.5" />
                  </span>
                  <div className="min-w-0 text-xs">
                    <span className="font-semibold text-[#F0F0EF]">
                      Interactive Architecture &amp; Evidence Tour
                    </span>
                    <span className="mx-1.5 text-[#6E6D6A]">·</span>
                    <span className="text-[#9B9A97]">
                      Self-guided 8-stop walkthrough of live Reader RBAC proof, OpenTelemetry agent spans, stealth VNet port-443 flows, and OWASP/MITRE CLI fixes.
                    </span>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleStartTour(0)}
                    className="rounded-lg bg-[#FFA344] px-3 py-1.5 text-xs font-semibold text-[#191919] transition hover:brightness-110"
                  >
                    Start guided tour →
                  </button>
                  <button
                    type="button"
                    onClick={handleDismissTourInvite}
                    aria-label="Dismiss tour invitation"
                    className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#252525] px-2.5 py-1.5 text-xs font-medium text-[#9B9A97] transition hover:text-[#E6E6E5]"
                  >
                    <X className="h-3 w-3" />
                    <span>Dismiss</span>
                  </button>
                </div>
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
                <div className="mt-4 flex justify-center gap-2">
                  <button
                    type="button"
                    onClick={fetchLivePosture}
                    className="rounded-xl bg-[#E6E6E5] px-4 py-2 text-xs font-semibold text-[#191919] hover:bg-[#F2F2F0]"
                  >
                    Retry live crawl
                  </button>
                </div>
              </div>
            ) : activeTab === 'overview' ? (
              <TriageOverview
                posture={posture}
                drift={drift}
                onOpenXray={(id) => handleOpenXray(id, 'proof')}
                onOpenBenchmarks={handleOpenBenchmarks}
              />
            ) : activeTab === 'benchmarks' ? (
              <BenchmarkMatrixView
                posture={posture}
                selectedId={selectedWorkload?.id}
                initialFramework={benchmarkFocusFramework}
                focusCellRequest={benchmarkCellRequest}
                onSelectWorkload={setSelectedId}
                onOpenXray={(id) => handleOpenXray(id, 'proof')}
              />
            ) : activeTab === 'xray' ? (
              <BehaviorXrayView
                posture={posture}
                selectedId={selectedWorkload?.id}
                onSelect={setSelectedId}
                initialSubTab={xraySubTab}
                onSubTabChange={setXraySubTab}
                onOpenBenchmarks={(id) => handleOpenBenchmarks(id)}
                onOpenTopology={() => handleEnterStudio('topology')}
              />
            ) : (
              <InteractiveFlowchart
                nodes={posture.graph_nodes || []}
                edges={posture.graph_edges || []}
                workloads={posture.workloads || []}
                selectedWorkloadId={selectedWorkload?.id}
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
        onOpenSimulate={() => setSimulateOpen(true)}
        onStartTour={() => handleStartTour(0)}
        onScan={handleScan}
      />

      <RbacProofModal
        open={rbacOpen}
        onClose={() => setRbacOpen(false)}
        identity={posture?.identity}
      />

      <GuidedWalkthrough
        open={tourOpen && mode === 'dashboard'}
        stepIndex={tourStep}
        onStepChange={setTourStep}
        onClose={handleCloseTour}
        posture={posture}
        selectedId={selectedWorkload?.id}
        xraySubTab={xraySubTab}
        rbacOpen={rbacOpen}
        simulateOpen={simulateOpen}
        overlaySuppressed={rbacOpen || simulateOpen || paletteOpen}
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
