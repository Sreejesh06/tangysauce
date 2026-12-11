import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  LayoutGrid,
  Lock,
  Menu,
  Network,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  Sparkles,
  X,
  Zap,
} from 'lucide-react'
import { MotionProvider, CustomCursor, AmbientBackground } from './motion/MotionProvider'
import { TangyBrandMark } from './components/shared/CardArtworks'
import { FALLBACK_POSTURE } from './data/fallbackPosture'
import LandingPage from './components/landing/LandingPage'
import InteractiveFlowchart from './components/dashboard/InteractiveFlowchart'
import TriageOverview from './components/dashboard/TriageOverview'
import BehaviorXrayView from './components/dashboard/BehaviorXrayView'
import RemediationBoard from './components/dashboard/RemediationBoard'
import { CommandPalette, RbacProofModal } from './components/dashboard/CommandPaletteAndModals'

const CHECKLIST_STORAGE_KEY = 'tangysauce_quickstart_v1'
const VALID_TABS = ['overview', 'topology', 'xray', 'remediation']

const NAV_TABS = [
  {
    id: 'overview',
    label: '1. Triage overview',
    title: 'Triage overview',
    subtitle: 'Prioritize shadow AI, autonomous agent exposure, and read-only RBAC posture.',
    icon: LayoutGrid,
  },
  {
    id: 'topology',
    label: '2. Interactive topology',
    title: 'Interactive topology',
    subtitle: 'Drag nodes to untangle Azure scope, autonomous agents, external egress, and RBAC.',
    icon: Network,
  },
  {
    id: 'xray',
    label: '3. Behavior X-Ray',
    title: 'Behavior X-Ray',
    subtitle: 'Inspect OpenTelemetry agent span trees, port-443 TLS SNI flows, and raw Azure proof.',
    icon: Sparkles,
  },
  {
    id: 'remediation',
    label: '4. Remediation board',
    title: 'Remediation board',
    subtitle: 'Move findings from triage to verified resolved and audit OWASP / MITRE controls.',
    icon: ShieldCheck,
  },
]

function readInitialMode() {
  if (typeof window === 'undefined') return 'landing'
  const params = new URLSearchParams(window.location.search)
  if (params.get('view') === 'dashboard' || window.location.hash === '#studio') {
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

function loadChecklist() {
  try {
    return JSON.parse(localStorage.getItem(CHECKLIST_STORAGE_KEY) || '{}')
  } catch {
    return {}
  }
}

export default function App() {
  const [mode, setMode] = useState(readInitialMode)
  const [activeTab, setActiveTab] = useState(readInitialTab)
  const [posture, setPosture] = useState(FALLBACK_POSTURE)
  const [connectionState, setConnectionState] = useState('snapshot')
  const [selectedId, setSelectedId] = useState(() => FALLBACK_POSTURE.workloads?.[0]?.id || '')
  const [remediationFilter, setRemediationFilter] = useState('ALL')
  const [scanning, setScanning] = useState(false)
  const [testing, setTesting] = useState(false)
  const [banner, setBanner] = useState('')
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [rbacOpen, setRbacOpen] = useState(false)
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [checklist, setChecklist] = useState(loadChecklist)
  const [demoResetCount, setDemoResetCount] = useState(0)

  const markChecklist = useCallback((key) => {
    setChecklist((prev) => {
      if (prev[key]) return prev
      const next = { ...prev, [key]: true }
      try {
        localStorage.setItem(CHECKLIST_STORAGE_KEY, JSON.stringify(next))
      } catch {
        // Ignore storage errors
      }
      return next
    })
  }, [])

  // Sync URL cleanly via history.replaceState
  useEffect(() => {
    if (typeof window === 'undefined') return
    const url = new URL(window.location.href)
    if (mode === 'dashboard') {
      url.searchParams.set('view', 'dashboard')
      url.searchParams.set('tab', activeTab)
      if (url.hash === '#studio') url.hash = ''
    } else {
      url.searchParams.delete('view')
      url.searchParams.delete('tab')
      if (url.hash === '#studio') url.hash = ''
    }
    const nextUrl = `${url.pathname}${url.search}${url.hash}`
    const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`
    if (nextUrl !== currentUrl) {
      window.history.replaceState(null, '', nextUrl)
    }
  }, [mode, activeTab])

  // Track real triage progress when visiting topology or xray
  useEffect(() => {
    if (mode !== 'dashboard') return
    if (activeTab === 'topology') markChecklist('openedTopology')
    if (activeTab === 'xray') markChecklist('inspectedXray')
  }, [mode, activeTab, markChecklist])

  // Hydrate from live backend after immediate FALLBACK_POSTURE render
  useEffect(() => {
    let cancelled = false
    async function loadLivePosture() {
      try {
        const res = await fetch('/api/posture')
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        const data = await res.json()
        if (cancelled) return
        setPosture(data)
        setConnectionState('live')
        setSelectedId((prev) => prev || data.workloads?.[0]?.id || '')
      } catch {
        if (!cancelled) setConnectionState('snapshot')
      }
    }
    loadLivePosture()
    return () => {
      cancelled = true
    }
  }, [])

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
    try {
      const res = await fetch('/api/scan', { method: 'POST' })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setPosture(data)
      setConnectionState('live')
      setBanner(
        `Live Azure crawl completed (${data.total_workloads} AI assets verified with Reader SP).`
      )
    } catch (err) {
      setBanner(`Azure crawl unavailable (${err.message}). Showing cached snapshot.`)
    } finally {
      setScanning(false)
    }
  }, [])

  const handleRunTests = useCallback(async () => {
    setTesting(true)
    setBanner('')
    try {
      const res = await fetch('/api/run-testcases', { method: 'POST' })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setBanner(
        `Executed ${data.passed}/${data.total} live Azure workload test cases. Re-crawl in ~60s for updated telemetry.`
      )
    } catch (err) {
      setBanner(`Test runner error: ${err.message}`)
    } finally {
      setTesting(false)
    }
  }, [])

  const handleEnterStudio = useCallback((tab = 'overview', workloadId = null) => {
    const nextTab = VALID_TABS.includes(tab) ? tab : 'overview'
    if (workloadId) setSelectedId(workloadId)
    setActiveTab(nextTab)
    setMode('dashboard')
    setMobileNavOpen(false)
  }, [])

  const handleSelectWorkloadForXray = useCallback(
    (workloadIdOrName) => {
      const match = (posture?.workloads || []).find(
        (w) => w.id === workloadIdOrName || w.name === workloadIdOrName
      )
      if (match) {
        setSelectedId(match.id)
      }
      setActiveTab('xray')
      setMode('dashboard')
      setMobileNavOpen(false)
    },
    [posture]
  )

  const handleOpenTopology = useCallback((workloadId = null) => {
    if (workloadId) setSelectedId(workloadId)
    setActiveTab('topology')
    setMobileNavOpen(false)
  }, [])

  const handleOpenRbacProof = useCallback(() => {
    setRbacOpen(true)
    markChecklist('verifiedRbac')
  }, [markChecklist])

  const handleResetDemo = useCallback(() => {
    try {
      localStorage.removeItem(CHECKLIST_STORAGE_KEY)
      localStorage.removeItem('tangysauce_remediation_kanban_v1')
    } catch {
      // Ignore storage errors
    }
    setChecklist({})
    setRemediationFilter('ALL')
    setSelectedId(posture?.workloads?.[0]?.id || '')
    setBanner('')
    setDemoResetCount((c) => c + 1)
  }, [posture])

  const selectedWorkload = useMemo(
    () =>
      (posture?.workloads || []).find((w) => w.id === selectedId) ||
      posture?.workloads?.[0],
    [posture, selectedId]
  )

  const currentTabMeta = NAV_TABS.find((t) => t.id === activeTab) || NAV_TABS[0]
  const readerVerified = Boolean(posture?.identity?.is_least_privilege_reader)

  return (
    <MotionProvider mode={mode}>
      <CustomCursor />
      <AmbientBackground variant={mode} />

      {mode === 'landing' ? (
        <LandingPage
          posture={posture}
          onEnterStudio={handleEnterStudio}
          onTriggerScan={handleScan}
          scanning={scanning}
        />
      ) : (
        <div className="relative z-10 flex min-h-screen bg-[#FAF8F5] text-[#1A1816]">
          {/* Mobile Drawer Backdrop */}
          {mobileNavOpen && (
            <div
              className="fixed inset-0 z-40 bg-[#1A1816]/30 backdrop-blur-xs lg:hidden"
              onClick={() => setMobileNavOpen(false)}
            />
          )}

          {/* Fixed 244px Warm Alabaster Sidebar (Desktop) + Mobile Drawer */}
          <aside
            className={`fixed inset-y-0 left-0 z-40 flex w-[244px] shrink-0 flex-col justify-between border-r border-[#E7E1D8] bg-[#FAF8F5]/95 px-3.5 py-4 backdrop-blur-md transition-transform duration-200 lg:static lg:translate-x-0 ${
              mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
            }`}
          >
            <div className="space-y-4">
              {/* Brand & Back to landing */}
              <div className="flex items-start justify-between gap-2 px-1">
                <div>
                  <div className="flex items-center gap-2">
                    <TangyBrandMark size={28} />
                    <span className="text-sm font-bold tracking-tight text-[#1A1816]">
                      TangySauce
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setMode('landing')}
                    className="mt-2 inline-flex items-center text-[11px] font-medium text-[#6B645C] hover:text-[#1A1816]"
                  >
                    ← Back to landing
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => setMobileNavOpen(false)}
                  className="rounded-lg p-1 text-[#6B645C] hover:bg-[#EFEAE1] lg:hidden"
                  aria-label="Close navigation"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {/* Cmd+K Search Trigger Pill */}
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                data-cursor-label="Quick jump"
                className="flex w-full items-center justify-between rounded-xl border border-[#E4DDD3] bg-white px-3 py-2 text-xs text-[#6B645C] shadow-2xs transition hover:border-[#CFC6BA] hover:text-[#1A1816]"
              >
                <span className="inline-flex items-center gap-2">
                  <Search className="h-3.5 w-3.5 text-[#8A8279]" />
                  <span>Search…</span>
                </span>
                <kbd className="rounded-md border border-[#E5DFD5] bg-[#FAF8F5] px-1.5 py-0.5 font-mono text-[10px] text-[#5C564F]">
                  ⌘K
                </kbd>
              </button>

              {/* 4 Numbered Cognitive Job Tabs */}
              <nav className="space-y-1" aria-label="Studio workspace navigation">
                {NAV_TABS.map((tab) => {
                  const Icon = tab.icon
                  const active = activeTab === tab.id
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => {
                        setActiveTab(tab.id)
                        setMobileNavOpen(false)
                      }}
                      className={`flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium transition ${
                        active
                          ? 'bg-white font-semibold text-[#1A1816] shadow-xs ring-1 ring-[#E4DDD3]'
                          : 'text-[#5C564F] hover:bg-[#F2EDE4] hover:text-[#1A1816]'
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 shrink-0 ${
                          active ? 'text-[#C65B2B]' : 'text-[#877F76]'
                        }`}
                      />
                      <span className="truncate">{tab.label}</span>
                    </button>
                  )
                })}
              </nav>
            </div>

            {/* Sidebar Footer: Reader SP Badge, Connection Pill, Reset Demo */}
            <div className="space-y-2 border-t border-[#E7E1D8] pt-3.5">
              <button
                type="button"
                onClick={handleOpenRbacProof}
                data-cursor-label="Inspect proof"
                data-cursor-tone="mint"
                className="flex w-full items-center justify-between rounded-xl border border-[#CBE0D6] bg-[#EDF7F2] px-3 py-2 text-left text-xs font-medium text-[#225C47] transition hover:bg-[#E1F2EA]"
              >
                <span className="inline-flex items-center gap-1.5">
                  <Lock className="h-3.5 w-3.5 text-[#2E8B6E]" />
                  <span>{readerVerified ? 'Reader SP · Verified' : 'Reader SP · Checking'}</span>
                </span>
                <span className="text-[10px] font-semibold text-[#2E8B6E]">Proof</span>
              </button>

              <div className="flex items-center justify-between gap-2 px-1 pt-0.5">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                    connectionState === 'live'
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                      : 'border-amber-200 bg-amber-50 text-amber-800'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      connectionState === 'live' ? 'bg-emerald-500' : 'bg-amber-500'
                    }`}
                  />
                  {connectionState === 'live' ? 'Live Azure' : 'Cached snapshot'}
                </span>

                <button
                  type="button"
                  onClick={handleResetDemo}
                  className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium text-[#6B645C] hover:bg-[#EFEAE1] hover:text-[#1A1816]"
                >
                  <RotateCcw className="h-3 w-3" />
                  <span>Reset demo</span>
                </button>
              </div>
            </div>
          </aside>

          {/* Main Workspace Area */}
          <div className="flex min-w-0 flex-1 flex-col">
            {/* Compact Workspace Topbar */}
            <header className="sticky top-0 z-30 border-b border-[#E7E1D8] bg-[#FAF8F5]/90 px-4 py-3 backdrop-blur-md lg:px-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => setMobileNavOpen(true)}
                    className="rounded-xl border border-[#E4DDD3] bg-white p-2 text-[#4A453F] hover:bg-[#F3EFE8] lg:hidden"
                    aria-label="Open navigation"
                  >
                    <Menu className="h-4 w-4" />
                  </button>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h1 className="text-base font-semibold tracking-tight text-[#1A1816]">
                        {currentTabMeta.title}
                      </h1>
                      <span className="rounded-full border border-[#E4DDD3] bg-white px-2.5 py-0.5 font-mono text-[11px] text-[#5C564F]">
                        {posture?.resource_group} · {posture?.location}
                      </span>
                    </div>
                    <p className="mt-0.5 text-xs text-[#6B645C]">{currentTabMeta.subtitle}</p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={handleRunTests}
                    disabled={testing || scanning}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-[#DDD5C9] bg-white px-3 py-1.5 text-xs font-medium text-[#1A1816] shadow-2xs transition hover:bg-[#F5F1EA] disabled:opacity-50"
                  >
                    <Zap className={`h-3.5 w-3.5 text-[#6B4CA8] ${testing ? 'animate-pulse' : ''}`} />
                    <span>{testing ? 'Running 16 test cases…' : 'Run 16 test cases'}</span>
                  </button>

                  <button
                    type="button"
                    onClick={handleScan}
                    disabled={scanning}
                    data-cursor-label="Crawl Azure"
                    data-cursor-tone="apricot"
                    className="inline-flex items-center gap-1.5 rounded-xl bg-[#1A1816] px-3.5 py-1.5 text-xs font-semibold text-white shadow-2xs transition hover:bg-[#332E2A] disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
                    <span>{scanning ? 'Crawling Azure…' : 'Re-crawl Azure'}</span>
                  </button>
                </div>
              </div>
            </header>

            {banner && (
              <div className="px-4 pt-3 lg:px-6">
                <div className="flex items-center justify-between gap-3 rounded-xl border border-[#CFE0EC] bg-[#EEF6FB] px-3.5 py-2 text-xs text-[#214B66]">
                  <span>{banner}</span>
                  <button
                    type="button"
                    onClick={() => setBanner('')}
                    className="font-medium text-[#2C6C94] hover:underline"
                  >
                    Dismiss
                  </button>
                </div>
              </div>
            )}

            <main className="flex-1 px-4 py-5 lg:px-6">
              {activeTab === 'overview' && (
                <TriageOverview
                  posture={posture}
                  checklist={checklist}
                  onOpenXray={handleSelectWorkloadForXray}
                  onOpenTopology={handleOpenTopology}
                  onOpenRemediation={() => setActiveTab('remediation')}
                  onOpenRbacProof={handleOpenRbacProof}
                />
              )}

              {activeTab === 'topology' && (
                <InteractiveFlowchart
                  key={`flow-${demoResetCount}`}
                  nodes={posture?.graph_nodes || []}
                  edges={posture?.graph_edges || []}
                  workloads={posture?.workloads || []}
                  selectedWorkloadId={selectedWorkload?.id}
                  onSelectWorkload={setSelectedId}
                  onOpenXray={(id) => handleSelectWorkloadForXray(id || selectedWorkload?.id)}
                />
              )}

              {activeTab === 'xray' && (
                <BehaviorXrayView
                  workloads={posture?.workloads || []}
                  selectedId={selectedWorkload?.id}
                  onSelect={setSelectedId}
                  onSendToRemediation={(id) => {
                    setRemediationFilter(id || 'ALL')
                    setActiveTab('remediation')
                  }}
                />
              )}

              {activeTab === 'remediation' && (
                <RemediationBoard
                  posture={posture}
                  workloadFilter={remediationFilter}
                  onChangeWorkloadFilter={setRemediationFilter}
                  onSelectWorkload={handleSelectWorkloadForXray}
                  onCardMoved={() => markChecklist('movedRemediation')}
                  resetSignal={demoResetCount}
                />
              )}
            </main>
          </div>
        </div>
      )}

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        posture={posture}
        onNavigateTab={(tab) => {
          setActiveTab(tab)
          setMode('dashboard')
        }}
        onBackToLanding={() => setMode('landing')}
        onSelectWorkload={handleSelectWorkloadForXray}
        onOpenRbacProof={handleOpenRbacProof}
        onRunTests={handleRunTests}
        onScan={handleScan}
        onResetDemo={handleResetDemo}
      />

      <RbacProofModal
        open={rbacOpen}
        onClose={() => setRbacOpen(false)}
        identity={posture?.identity}
      />
    </MotionProvider>
  )
}
