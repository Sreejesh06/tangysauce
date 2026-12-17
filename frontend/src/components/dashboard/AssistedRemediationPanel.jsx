import React, { useEffect, useMemo, useRef, useState } from 'react'
import { Check, Copy, Loader2, ShieldAlert, Sparkles, Terminal } from 'lucide-react'
import { getWorkloadCloud } from '../../utils/postureAdapter'

const FINDING_TYPE_META = {
  VERIFIED_MISCONFIG: {
    label: 'Verified Config',
    tone: 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]',
  },
  OBSERVED_EVENT: {
    label: 'Observed Event',
    tone: 'border-[#FF7369]/30 bg-[#3D2222] text-[#FF7369]',
  },
  RISK_INDICATOR: {
    label: 'Risk Indicator',
    tone: 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]',
  },
}

function inferCloud({ cloud, workload, workloadId, ruleId, remediationKind, copilotData }) {
  if (copilotData) {
    if ((copilotData.aws_cli || copilotData.aws_policy) && !copilotData.azure_cli && !copilotData.bicep_patch) {
      return 'aws'
    }
    if ((copilotData.gcp_cli || copilotData.gcp_policy) && !copilotData.azure_cli && !copilotData.bicep_patch) {
      return 'gcp'
    }
  }
  const explicit = String(cloud || '').trim().toLowerCase()
  if (explicit === 'aws' || explicit === 'gcp' || explicit === 'azure') return explicit
  if (workload) return getWorkloadCloud(workload)

  const kind = String(remediationKind || '').toUpperCase()
  if (kind.includes('AWS')) return 'aws'
  if (kind.includes('GCLOUD') || kind.includes('GCP')) return 'gcp'

  const rid = String(ruleId || '').trim().toUpperCase()
  if (/^A\d/.test(rid)) return 'aws'
  if (/^G\d/.test(rid) || rid === 'R11-SCC-ACTIVE-FINDING') return 'gcp'

  const wid = String(workloadId || '').trim().toLowerCase()
  if (wid.startsWith('aws-') || wid.startsWith('aws:') || wid.startsWith('arn:aws:')) return 'aws'
  if (wid.startsWith('gcp-') || wid.startsWith('gcp:') || wid.includes('.googleapis.com')) return 'gcp'
  return 'azure'
}

function getSnippetTabs(effectiveCloud, copilotData) {
  let base
  if (effectiveCloud === 'aws') {
    base = [
      { key: 'aws_cli', label: 'AWS CLI' },
      { key: 'aws_policy', label: 'AWS Policy' },
    ]
    if (copilotData?.code_guardrail) {
      base.push({ key: 'code_guardrail', label: 'Python Guardrail' })
    }
  } else if (effectiveCloud === 'gcp') {
    base = [
      { key: 'gcp_cli', label: 'gcloud CLI' },
      { key: 'gcp_policy', label: 'GCP Policy' },
    ]
    if (copilotData?.code_guardrail) {
      base.push({ key: 'code_guardrail', label: 'Python Guardrail' })
    }
  } else {
    base = [
      { key: 'azure_cli', label: 'Azure CLI' },
      { key: 'bicep_patch', label: 'Bicep IaC' },
      { key: 'code_guardrail', label: 'Python Guardrail' },
    ]
  }

  // Defensive check: if response carries non-empty snippets under other cloud keys, expose them too
  if (copilotData) {
    const extraCandidates = [
      { key: 'aws_cli', label: 'AWS CLI' },
      { key: 'aws_policy', label: 'AWS Policy' },
      { key: 'gcp_cli', label: 'gcloud CLI' },
      { key: 'gcp_policy', label: 'GCP Policy' },
      { key: 'azure_cli', label: 'Azure CLI' },
      { key: 'bicep_patch', label: 'Bicep IaC' },
      { key: 'code_guardrail', label: 'Python Guardrail' },
    ]
    const keys = new Set(base.map((t) => t.key))
    for (const cand of extraCandidates) {
      if (!keys.has(cand.key) && copilotData[cand.key]) {
        base.push(cand)
        keys.add(cand.key)
      }
    }
  }
  return base
}

/**
 * Renders the evidence classification pill (`Verified Config` | `Observed Event` | `Risk Indicator`).
 */
export function FindingTypeBadge({ findingType }) {
  const meta = FINDING_TYPE_META[findingType] || FINDING_TYPE_META.RISK_INDICATOR
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${meta.tone}`}
    >
      {meta.label}
    </span>
  )
}

/**
 * Shared Tier 1 Advisory + Tier 2 Context-Grounded Copilot Remediation Drawer (`POST /api/remediate`).
 */
export default function AssistedRemediationPanel({
  workloadId,
  workload = null,
  cloud = '',
  ruleId = '',
  controlId = '',
  remediationCli = '',
  remediationKind = 'AZURE_CLI',
  passed = false,
  compact = false,
}) {
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [copilotData, setCopilotData] = useState(null)
  const [activeTab, setActiveTab] = useState('')
  const [copiedKey, setCopiedKey] = useState('')
  const copyTimerRef = useRef(null)
  const abortRef = useRef(null)

  const effectiveCloud = useMemo(
    () => inferCloud({ cloud, workload, workloadId, ruleId, remediationKind, copilotData }),
    [cloud, workload, workloadId, ruleId, remediationKind, copilotData]
  )

  const snippetTabs = useMemo(
    () => getSnippetTabs(effectiveCloud, copilotData),
    [effectiveCloud, copilotData]
  )

  useEffect(() => {
    if (abortRef.current) {
      abortRef.current.abort()
      abortRef.current = null
    }
    setCopilotData(null)
    setError('')
    setLoading(false)
    setActiveTab('')
  }, [workloadId, ruleId, controlId, cloud])

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        window.clearTimeout(copyTimerRef.current)
        copyTimerRef.current = null
      }
      if (abortRef.current) {
        abortRef.current.abort()
        abortRef.current = null
      }
    }
  }, [])

  const handleCopy = async (key, value) => {
    if (!value || !navigator.clipboard?.writeText) return
    try {
      await navigator.clipboard.writeText(value)
      setCopiedKey(key)
      if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current)
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedKey('')
        copyTimerRef.current = null
      }, 1500)
    } catch {
      // Clipboard API blocked or unavailable; avoid falsely showing "Copied"
    }
  }

  const handleSynthesize = async () => {
    if (!workloadId || loading) return
    if (abortRef.current) abortRef.current.abort()
    const controller = new AbortController()
    abortRef.current = controller

    setLoading(true)
    setError('')
    try {
      const res = await fetch('/api/remediate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          workload_id: workloadId,
          rule_id: ruleId || '',
          control_id: controlId || '',
        }),
      })
      if (!res.ok) {
        let detail = `HTTP ${res.status}`
        try {
          const ct = String(res.headers.get('content-type') || '').toLowerCase()
          if (ct.includes('application/json')) {
            const errBody = await res.json()
            if (errBody?.detail) detail = String(errBody.detail)
          }
        } catch {
          // Keep HTTP status fallback
        }
        throw new Error(detail)
      }
      const data = await res.json()
      if (controller.signal.aborted) return

      setCopilotData(data)
      const nextCloud = inferCloud({
        cloud,
        workload,
        workloadId,
        ruleId,
        remediationKind,
        copilotData: data,
      })
      const nextTabs = getSnippetTabs(nextCloud, data)
      const firstPopulated = nextTabs.find((t) => Boolean(data?.[t.key]))
      setActiveTab(firstPopulated?.key || nextTabs[0]?.key || '')
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return
      setError(`Unable to synthesize assisted patch (${err.message}).`)
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }

  const tier1Header =
    remediationKind === 'CODE_GUARDRAIL'
      ? 'Tier 1 · Suggested Code / Policy Fix'
      : effectiveCloud === 'aws'
        ? 'Tier 1 · Suggested AWS CLI'
        : effectiveCloud === 'gcp'
          ? 'Tier 1 · Suggested gcloud CLI'
          : 'Tier 1 · Suggested Azure CLI'

  const synthActionLabel =
    effectiveCloud === 'aws'
      ? 'Tier 2 Fix (AWS CLI + Policy)'
      : effectiveCloud === 'gcp'
        ? 'Tier 2 Fix (gcloud CLI + Policy)'
        : 'Tier 2 Fix (CLI + Bicep + Code)'

  if (!remediationCli && passed) {
    return null
  }

  const resolvedTabKey =
    snippetTabs.some((t) => t.key === activeTab)
      ? activeTab
      : snippetTabs.find((t) => Boolean(copilotData?.[t.key]))?.key || snippetTabs[0]?.key || ''
  const activeSnippet = copilotData && resolvedTabKey ? copilotData[resolvedTabKey] || '' : ''

  return (
    <div className="space-y-2">
      {remediationCli && remediationKind !== 'NONE' && (
        <div className="space-y-1.5 rounded-lg border border-white/[0.08] bg-[#202020] p-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <Terminal className="h-3 w-3 shrink-0 text-[#529CCA]" />
              <span className="text-[10px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                {tier1Header}
              </span>
              <span className="rounded border border-white/[0.08] bg-[#161616] px-1.5 py-0.5 text-[9.5px] font-medium text-[#9B9A97]">
                Advisory · Not auto-executed
              </span>
            </div>
            <button
              type="button"
              onClick={() => handleCopy('tier1', remediationCli)}
              className="inline-flex shrink-0 items-center gap-1 rounded-md border border-white/[0.08] bg-[#2F2F2F] px-2 py-0.5 text-[10.5px] font-medium text-[#E6E6E5] hover:bg-[#3A3A39]"
            >
              {copiedKey === 'tier1' ? (
                <>
                  <Check className="h-3 w-3 text-[#4DAB9A]" /> Copied
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" /> Copy
                </>
              )}
            </button>
          </div>
          <div className="break-all font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
            {remediationCli}
          </div>
        </div>
      )}

      {!passed && workloadId && (
        <div className="space-y-2">
          <button
            type="button"
            onClick={handleSynthesize}
            disabled={loading}
            className={`inline-flex items-center justify-center gap-1.5 rounded-lg border border-[#9A6DD7]/30 bg-[#251E2E] px-2.5 py-1.5 text-[11px] font-semibold text-[#C8A8F8] transition hover:bg-[#312442] disabled:opacity-60 ${
              compact ? '' : 'w-full'
            }`}
          >
            {loading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Sparkles className="h-3.5 w-3.5" />
            )}
            <span>
              {loading
                ? 'Synthesizing from Security Graph…'
                : copilotData
                  ? `Regenerate ${synthActionLabel}`
                  : `Synthesize ${synthActionLabel}`}
            </span>
          </button>

          {error && (
            <div className="rounded-lg border border-[#FF7369]/25 bg-[#3D2222] px-2.5 py-1.5 text-[11px] text-[#FF7369]">
              {error}
            </div>
          )}

          {copilotData && (
            <div className="space-y-2 rounded-xl border border-[#9A6DD7]/25 bg-[#1B1821] p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-1.5">
                <span className="inline-flex items-center gap-1 rounded border border-[#9A6DD7]/30 bg-[#312442] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#C8A8F8]">
                  <Sparkles className="h-2.5 w-2.5" />
                  {copilotData.tier === 'TIER_2_ASSISTED_COPILOT'
                    ? `Tier 2 Copilot · ${copilotData.model}`
                    : 'Tier 1 Structured Fallback'}
                </span>
                <span className="inline-flex items-center gap-1 rounded border border-[#F2C94C]/25 bg-[#3B2E1D] px-1.5 py-0.5 text-[9.5px] font-semibold text-[#F2C94C]">
                  <ShieldAlert className="h-2.5 w-2.5" />
                  Human Review Required
                </span>
              </div>

              {copilotData.rationale && (
                <p className="text-[11px] leading-relaxed text-[#E6E6E5]">
                  {copilotData.rationale}
                </p>
              )}

              <div className="flex flex-wrap gap-1 rounded-lg bg-[#141218] p-1">
                {snippetTabs.map((t) => {
                  const active = resolvedTabKey === t.key
                  const hasContent = Boolean(copilotData?.[t.key])
                  return (
                    <button
                      key={t.key}
                      type="button"
                      onClick={() => setActiveTab(t.key)}
                      className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-[10.5px] font-semibold transition ${
                        active
                          ? 'bg-[#343433] text-[#F0F0EF]'
                          : hasContent
                            ? 'text-[#9B9A97] hover:text-[#E6E6E5]'
                            : 'text-[#6E6D6A] hover:text-[#9B9A97]'
                      }`}
                    >
                      <span>{t.label}</span>
                    </button>
                  )
                })}
              </div>

              <div className="relative rounded-lg border border-white/[0.08] bg-[#141414] p-2.5">
                <button
                  type="button"
                  onClick={() => handleCopy(`tier2-${resolvedTabKey}`, activeSnippet)}
                  disabled={!activeSnippet}
                  className="mb-1.5 inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 text-[10px] font-medium text-[#E6E6E5] hover:bg-[#343433] disabled:opacity-40"
                >
                  {copiedKey === `tier2-${resolvedTabKey}` ? (
                    <>
                      <Check className="h-2.5 w-2.5 text-[#4DAB9A]" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-2.5 w-2.5" /> Copy snippet
                    </>
                  )}
                </button>
                <pre className="max-h-[180px] overflow-auto whitespace-pre-wrap break-words font-mono text-[10.5px] leading-relaxed text-[#E6E6E5]">
                  {activeSnippet || '# No snippet emitted for this layer.'}
                </pre>
              </div>

              {copilotData.verification_step && (
                <p className="text-[10.5px] leading-snug text-[#9B9A97]">
                  Verify: {copilotData.verification_step}
                </p>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
