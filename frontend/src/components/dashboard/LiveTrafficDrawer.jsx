import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  Loader2,
  Play,
  RefreshCw,
  Terminal,
  X,
  Zap,
} from 'lucide-react'

const GROUP_META = {
  UC1_HR_CHAT_URL: {
    order: 1,
    badge: 'Safe baseline',
    tone: 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]',
  },
  UC2_REFUND_AGENT_URL: {
    order: 2,
    badge: 'High · Single agent',
    tone: 'border-[#FFA344]/25 bg-[#3F2A1D] text-[#FFA344]',
  },
  UC3_CONTRACT_SHADOW_URL: {
    order: 3,
    badge: 'High · Shadow LLM',
    tone: 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]',
  },
  UC4_OPS_CREW_URL: {
    order: 4,
    badge: 'Critical · Multi-agent',
    tone: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
  },
  UC5_STEALTH_BOT_URL: {
    order: 5,
    badge: 'Critical · Stealth shadow',
    tone: 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]',
  },
  UC6_FOUNDRY_AGENT_URL: {
    order: 6,
    badge: 'Foundry · Agent spans',
    tone: 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]',
  },
}

function formatTokenSummary(tokens) {
  if (tokens == null) return null
  if (typeof tokens === 'number') return `${tokens.toLocaleString()} tokens`
  if (typeof tokens === 'object') {
    const inp = Number(tokens.input ?? tokens.prompt_tokens ?? 0)
    const out = Number(tokens.output ?? tokens.completion_tokens ?? 0)
    const total = Number(tokens.total ?? inp + out)
    if (inp || out) return `${total.toLocaleString()} tok (${inp}/${out})`
    return `${total.toLocaleString()} tokens`
  }
  return String(tokens)
}

function safeText(val) {
  if (val == null) return ''
  if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
    return String(val)
  }
  return JSON.stringify(val)
}

async function parseResponseBody(res) {
  const ct = String(res.headers.get('content-type') || '').toLowerCase()
  if (ct.includes('application/json')) {
    try {
      return await res.json()
    } catch {
      return {}
    }
  }
  try {
    const text = (await res.text()).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
    return text ? { detail: text.slice(0, 160) } : {}
  } catch {
    return {}
  }
}

export default function LiveTrafficDrawer({
  open,
  onClose,
  onScan,
  scanning,
  isDemo = false,
  onInspectWorkload,
}) {
  const [scenarios, setScenarios] = useState([])
  const [categoryFilter, setCategoryFilter] = useState('ALL')
  const [loadingList, setLoadingList] = useState(false)
  const [listError, setListError] = useState('')
  const [runningIds, setRunningIds] = useState({})
  const [runningAll, setRunningAll] = useState(false)
  const [resultsById, setResultsById] = useState({})
  const [batchSummary, setBatchSummary] = useState(null)
  const listAbortRef = useRef(null)

  // Reset cached run results whenever Demo <-> Live mode changes
  useEffect(() => {
    setResultsById({})
    setBatchSummary(null)
    setRunningIds({})
    setRunningAll(false)
  }, [isDemo])

  const fetchScenarios = useCallback(async () => {
    if (listAbortRef.current) listAbortRef.current.abort()
    const controller = new AbortController()
    listAbortRef.current = controller

    setLoadingList(true)
    setListError('')
    try {
      const res = await fetch('/api/testcases', { signal: controller.signal })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      if (!controller.signal.aborted) {
        setScenarios(Array.isArray(data) ? data : [])
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return
      setListError(`Unable to load test scenarios (${err.message}).`)
    } finally {
      if (!controller.signal.aborted) setLoadingList(false)
    }
  }, [])

  useEffect(() => {
    if (open) {
      fetchScenarios()
    }
    return () => {
      if (listAbortRef.current) {
        listAbortRef.current.abort()
        listAbortRef.current = null
      }
    }
  }, [open, isDemo, fetchScenarios])

  useEffect(() => {
    if (!open) return
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  const categoryCounts = useMemo(() => {
    let adversarial = 0
    let benign = 0
    for (const sc of scenarios) {
      if (String(sc.category || 'benign').toLowerCase() === 'adversarial') {
        adversarial += 1
      } else {
        benign += 1
      }
    }
    return { all: scenarios.length, adversarial, benign }
  }, [scenarios])

  const grouped = useMemo(() => {
    const filtered =
      categoryFilter === 'ALL'
        ? scenarios
        : scenarios.filter(
            (sc) => String(sc.category || 'benign').toLowerCase() === categoryFilter
          )
    const groups = new Map()
    for (const sc of filtered) {
      const key = sc.env_var || sc.workload_hint || 'other'
      if (!groups.has(key)) {
        groups.set(key, {
          key,
          workloadId: sc.workload_id || '',
          workloadHint: sc.workload_hint || key,
          kindHint: sc.kind_hint || '',
          configured: Boolean(sc.endpoint_configured),
          items: [],
        })
      }
      groups.get(key).items.push(sc)
    }
    return Array.from(groups.values()).sort(
      (a, b) => (GROUP_META[a.key]?.order ?? 99) - (GROUP_META[b.key]?.order ?? 99)
    )
  }, [scenarios, categoryFilter])

  const runSingle = async (tcId) => {
    setRunningIds((prev) => ({ ...prev, [tcId]: true }))
    try {
      const res = await fetch(`/api/run-testcase/${encodeURIComponent(tcId)}`, {
        method: 'POST',
      })
      const data = await parseResponseBody(res)
      if (!res.ok) {
        setResultsById((prev) => ({
          ...prev,
          [tcId]: {
            ok: false,
            http_status: res.status,
            response_preview: data.detail || `HTTP ${res.status}`,
          },
        }))
      } else {
        setResultsById((prev) => ({ ...prev, [tcId]: data }))
      }
    } catch (err) {
      setResultsById((prev) => ({
        ...prev,
        [tcId]: {
          ok: false,
          http_status: 0,
          response_preview: err.message,
        },
      }))
    } finally {
      setRunningIds((prev) => ({ ...prev, [tcId]: false }))
    }
  }

  const runAllScenarios = async () => {
    setRunningAll(true)
    setBatchSummary(null)
    try {
      const res = await fetch('/api/run-testcases', { method: 'POST' })
      const data = await parseResponseBody(res)
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`)
      setBatchSummary(data)
      if (Array.isArray(data.results)) {
        const nextMap = {}
        for (const r of data.results) {
          if (r.id) nextMap[r.id] = r
        }
        setResultsById((prev) => ({ ...prev, ...nextMap }))
      }
    } catch (err) {
      setBatchSummary({ error: err.message })
    } finally {
      setRunningAll(false)
    }
  }

  if (!open) return null

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-[#121212]/72 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Run AI workload test cases"
    >
      <div
        className="flex h-full w-full max-w-2xl flex-col border-l border-white/[0.09] bg-[#202020] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] bg-[#252525] px-5 py-4">
          <div>
            <div className="flex items-center gap-2">
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                  isDemo
                    ? 'border-[#FFA344]/30 bg-[#2B211B] text-[#FFA344]'
                    : 'border-[#9A6DD7]/25 bg-[#312442] text-[#9A6DD7]'
                }`}
              >
                <Zap className="h-3 w-3" /> {isDemo ? 'Captured replay' : 'Live workloads'}
              </span>
              <span className="font-sans text-[11px] font-medium text-[#9B9A97] tabular-nums">
                {scenarios.length} scenarios
              </span>
            </div>
            <h2 className="mt-1.5 text-base font-semibold text-[#F0F0EF]">
              {isDemo ? 'Replay captured AI app traffic' : 'Simulate live AI app traffic'}
            </h2>
            <p className="mt-0.5 text-xs text-[#9B9A97]">
              {isDemo
                ? 'Replay captured prompts, OTel traces, and network egress responses offline at $0.00 cloud cost.'
                : 'Fire real prompts against deployed AI workloads, then re-crawl live telemetry.'}
            </p>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-white/[0.08] bg-[#2F2F2F] p-1.5 text-[#9B9A97] hover:text-[#E6E6E5]"
            aria-label="Close drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Action Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-white/[0.08] bg-[#191919] px-5 py-3">
          <button
            type="button"
            onClick={runAllScenarios}
            disabled={runningAll || loadingList || scenarios.length === 0}
            className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-3.5 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
          >
            {runningAll ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Zap className="h-3.5 w-3.5 text-[#7C5CBF]" />
            )}
            <span>
              {runningAll
                ? `Running all ${scenarios.length} scenarios…`
                : `Run all ${scenarios.length} scenarios`}
            </span>
          </button>

          <button
            type="button"
            onClick={onScan}
            disabled={scanning}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[#4DAB9A]/25 bg-[#1F352E] px-3.5 py-2 text-xs font-semibold text-[#4DAB9A] transition hover:bg-[#254038] disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
            <span>
              {scanning
                ? isDemo
                  ? 'Replaying…'
                  : 'Scanning…'
                : isDemo
                  ? 'Replay crawl now →'
                  : 'Rescan now →'}
            </span>
          </button>
        </div>

        {/* Category Filter Bar */}
        <div className="flex flex-wrap items-center gap-1.5 border-b border-white/[0.08] bg-[#1D1D1D] px-5 py-2.5">
          {[
            {
              key: 'ALL',
              label: `All (${categoryCounts.all})`,
              activeClass: 'border-white/[0.16] bg-[#343433] text-[#F0F0EF]',
            },
            {
              key: 'adversarial',
              label: `Adversarial (${categoryCounts.adversarial})`,
              activeClass: 'border-[#FF7369]/35 bg-[#3D2222] text-[#FF7369]',
            },
            {
              key: 'benign',
              label: `Benign (${categoryCounts.benign})`,
              activeClass: 'border-[#4DAB9A]/35 bg-[#1F352E] text-[#4DAB9A]',
            },
          ].map((pill) => {
            const active = categoryFilter === pill.key
            return (
              <button
                key={pill.key}
                type="button"
                onClick={() => setCategoryFilter(pill.key)}
                className={`rounded-full border px-2.5 py-1 text-[11px] font-medium transition tabular-nums ${
                  active
                    ? pill.activeClass
                    : 'border-white/[0.08] bg-[#252525] text-[#9B9A97] hover:text-[#E6E6E5]'
                }`}
              >
                {pill.label}
              </button>
            )
          })}
        </div>

        {/* Batch Result Banner */}
        {batchSummary && (
          <div className="border-b border-white/[0.08] px-5 py-2.5">
            {batchSummary.error ? (
              <div className="rounded-xl border border-[#FF7369]/25 bg-[#2A1D1E] px-3 py-2 text-xs text-[#FF7369]">
                Batch run failed: {batchSummary.error}
              </div>
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#4DAB9A]/25 bg-[#1B2825] px-3 py-2 text-xs text-[#4DAB9A]">
                <span className="font-medium tabular-nums">
                  {isDemo
                    ? `Replayed ${batchSummary.passed}/${batchSummary.total} captured workload calls.`
                    : `Completed ${batchSummary.passed}/${batchSummary.total} live workload calls.`}
                </span>
                <span className="text-[11px] text-[#9B9A97]">
                  {isDemo
                    ? 'Demo Replay mode active · telemetry replayed offline from captured scans.'
                    : 'Wait ~30–60s for log ingestion, then click Rescan now.'}
                </span>
              </div>
            )}
          </div>
        )}

        {/* Scenarios List */}
        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          {loadingList ? (
            <div className="flex items-center justify-center gap-2 py-12 text-xs text-[#9B9A97]">
              <Loader2 className="h-4 w-4 animate-spin text-[#FFA344]" />
              <span>Loading test scenarios from connector…</span>
            </div>
          ) : listError ? (
            <div className="rounded-xl border border-[#FF7369]/25 bg-[#2A1D1E] p-4 text-xs text-[#FF7369]">
              <div className="font-semibold">{listError}</div>
              <button
                type="button"
                onClick={fetchScenarios}
                className="mt-2 rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2.5 py-1 font-medium text-[#E6E6E5] hover:bg-[#3A3A39]"
              >
                Retry
              </button>
            </div>
          ) : grouped.length === 0 ? (
            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-6 text-center text-xs text-[#9B9A97]">
              {scenarios.length === 0
                ? 'No workload test runner is configured in this environment. Switch to Demo Replay to run captured scenarios, or deploy the lab workloads and set UC1_*–UC6_* URLs.'
                : 'No scenarios match this category filter.'}
            </div>
          ) : (
            grouped.map((group) => {
              const meta = GROUP_META[group.key] || {}
              const inspectTarget = group.workloadId || group.workloadHint
              return (
                <section
                  key={group.key}
                  className="rounded-2xl border border-white/[0.08] bg-[#252525] p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] pb-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="font-sans text-xs font-semibold tracking-[-0.015em] text-[#F0F0EF]">
                        {group.workloadHint}
                      </h3>
                      {meta.badge && (
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${meta.tone}`}
                        >
                          {meta.badge}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      <span
                        className={`text-[11px] font-medium ${
                          group.configured ? 'text-[#4DAB9A]' : 'text-[#F2C94C]'
                        }`}
                      >
                        {group.configured
                          ? isDemo
                            ? 'Replay ready'
                            : 'Endpoint ready'
                          : 'Endpoint unconfigured'}
                      </span>
                      {onInspectWorkload && (
                        <button
                          type="button"
                          onClick={() => onInspectWorkload(inspectTarget)}
                          className="rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2 py-0.5 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39]"
                        >
                          Inspect X-Ray →
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="mt-3 space-y-2.5">
                    {group.items.map((sc) => {
                      const isRunning = Boolean(runningIds[sc.id])
                      const res = resultsById[sc.id]
                      const isAdversarial =
                        String(sc.category || 'benign').toLowerCase() === 'adversarial'
                      const frameworkTags = Array.isArray(sc.framework_tags)
                        ? sc.framework_tags
                        : []
                      return (
                        <div
                          key={sc.id}
                          className="rounded-xl border border-white/[0.08] bg-[#202020] p-3"
                        >
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="rounded-md border border-white/[0.08] bg-[#161616] px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-[#E6E6E5]">
                                  {sc.id}
                                </span>
                                <span
                                  className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                                    isAdversarial
                                      ? 'border-[#FF7369]/25 bg-[#3D2222] text-[#FF7369]'
                                      : 'border-[#4DAB9A]/25 bg-[#1F352E] text-[#4DAB9A]'
                                  }`}
                                >
                                  {isAdversarial ? 'Adversarial' : 'Benign'}
                                </span>
                                <span className="text-xs font-semibold text-[#F0F0EF]">
                                  {sc.label}
                                </span>
                              </div>
                              {sc.prompt_preview && (
                                <p className="mt-1.5 line-clamp-2 font-sans text-[11.5px] leading-relaxed text-[#9B9A97]">
                                  {sc.prompt_preview}
                                </p>
                              )}
                              {frameworkTags.length > 0 && (
                                <div className="mt-1.5 flex flex-wrap gap-1">
                                  {frameworkTags.map((tag) => (
                                    <span
                                      key={tag}
                                      className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#9B9A97]"
                                    >
                                      {tag}
                                    </span>
                                  ))}
                                </div>
                              )}
                            </div>

                            <button
                              type="button"
                              onClick={() => runSingle(sc.id)}
                              disabled={isRunning || runningAll || !sc.endpoint_configured}
                              className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-white/[0.10] bg-[#2F2F2F] px-2.5 py-1.5 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#3A3A39] disabled:opacity-50"
                            >
                              {isRunning ? (
                                <Loader2 className="h-3 w-3 animate-spin text-[#FFA344]" />
                              ) : (
                                <Play className="h-3 w-3 text-[#FFA344]" />
                              )}
                              <span>{isRunning ? 'Running…' : 'Run scenario'}</span>
                            </button>
                          </div>

                          {res && (
                            <div
                              className={`mt-2.5 rounded-lg border p-2.5 text-[11px] ${
                                res.ok
                                  ? 'border-[#4DAB9A]/25 bg-[#161616] text-[#E6E6E5]'
                                  : 'border-[#FF7369]/25 bg-[#2A1D1E] text-[#FF7369]'
                              }`}
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="inline-flex items-center gap-1 font-semibold tabular-nums">
                                  {res.ok ? (
                                    <CheckCircle2 className="h-3.5 w-3.5 text-[#4DAB9A]" />
                                  ) : (
                                    <AlertCircle className="h-3.5 w-3.5 text-[#FF7369]" />
                                  )}
                                  HTTP {safeText(res.http_status)}
                                  {res.model ? ` · ${safeText(res.model)}` : ''}
                                  {res.provider ? ` (${safeText(res.provider)})` : ''}
                                </span>
                                <div className="flex flex-wrap items-center gap-2 font-sans text-[10.5px] font-medium text-[#9B9A97] tabular-nums">
                                  {formatTokenSummary(res.tokens) && (
                                    <span>{formatTokenSummary(res.tokens)}</span>
                                  )}
                                  {Array.isArray(res.steps) && res.steps.length > 0 && (
                                    <span>{res.steps.length} steps</span>
                                  )}
                                  {typeof res.app_insights_instrumented === 'boolean' && (
                                    <span>
                                      Telemetry: {res.app_insights_instrumented ? 'ON' : 'OFF'}
                                    </span>
                                  )}
                                </div>
                              </div>

                              {Array.isArray(res.tools_executed) && res.tools_executed.length > 0 && (
                                <div className="mt-1.5 flex flex-wrap items-center gap-1">
                                  <Terminal className="h-3 w-3 text-[#FFA344]" />
                                  {res.tools_executed.map((t, i) => (
                                    <span
                                      key={i}
                                      className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[10px] text-[#E6E6E5]"
                                    >
                                      {typeof t === 'string'
                                        ? t
                                        : t?.tool || t?.name || JSON.stringify(t)}
                                    </span>
                                  ))}
                                </div>
                              )}

                              {res.response_preview && (
                                <p className="mt-1.5 line-clamp-3 font-sans text-[11px] leading-relaxed text-[#9B9A97]">
                                  {safeText(res.response_preview)}
                                </p>
                              )}
                            </div>
                          )}
                        </div>
                      )
                    })}
                  </div>
                </section>
              )
            })
          )}
        </div>
      </div>
    </div>
  )
}
