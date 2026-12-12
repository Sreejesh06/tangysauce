import React, { useEffect, useState } from 'react'
import { Check, Copy, Loader2, ShieldAlert, Sparkles, Terminal } from 'lucide-react'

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

const SNIPPET_TABS = [
  { key: 'azure_cli', label: 'Azure CLI' },
  { key: 'bicep_patch', label: 'Bicep IaC' },
  { key: 'code_guardrail', label: 'Python Guardrail' },
]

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
  const [activeTab, setActiveTab] = useState('azure_cli')
  const [copiedKey, setCopiedKey] = useState('')

  useEffect(() => {
    setCopilotData(null)
    setError('')
    setLoading(false)
    setActiveTab('azure_cli')
  }, [workloadId, ruleId, controlId])

  const handleCopy = (key, value) => {
    if (!value) return
    navigator.clipboard?.writeText(value)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(''), 1500)
  }

  const handleSynthesize = async () => {
    if (!workloadId || loading) return
    setLoading(true)
    setError('')
    try {
      const res = await fetch('/api/remediate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workload_id: workloadId,
          rule_id: ruleId || '',
          control_id: controlId || '',
        }),
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setCopilotData(data)
      if (!data.azure_cli && data.code_guardrail) {
        setActiveTab('code_guardrail')
      } else {
        setActiveTab('azure_cli')
      }
    } catch (err) {
      setError(`Unable to synthesize assisted patch (${err.message}).`)
    } finally {
      setLoading(false)
    }
  }

  const tier1Header =
    remediationKind === 'CODE_GUARDRAIL'
      ? 'Tier 1 · Suggested Code / Policy Fix'
      : 'Tier 1 · Suggested Azure CLI'

  if (!remediationCli && passed) {
    return null
  }

  const activeSnippet = copilotData ? copilotData[activeTab] || '' : ''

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
                  ? 'Regenerate Tier 2 Fix (CLI + Bicep + Code)'
                  : 'Synthesize Tier 2 Fix (CLI + Bicep + Code)'}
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
                {SNIPPET_TABS.map((t) => {
                  const active = activeTab === t.key
                  return (
                    <button
                      key={t.key}
                      type="button"
                      onClick={() => setActiveTab(t.key)}
                      className={`rounded-md px-2 py-1 text-[10.5px] font-semibold transition ${
                        active
                          ? 'bg-[#343433] text-[#F0F0EF]'
                          : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                      }`}
                    >
                      {t.label}
                    </button>
                  )
                })}
              </div>

              <div className="relative rounded-lg border border-white/[0.08] bg-[#141414] p-2.5">
                <button
                  type="button"
                  onClick={() => handleCopy(`tier2-${activeTab}`, activeSnippet)}
                  className="mb-1.5 inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 text-[10px] font-medium text-[#E6E6E5] hover:bg-[#343433]"
                >
                  {copiedKey === `tier2-${activeTab}` ? (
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
