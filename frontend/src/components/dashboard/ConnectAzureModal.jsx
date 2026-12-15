import React, { useEffect, useState } from 'react'
import {
  Check,
  CheckCircle2,
  Cloud,
  Copy,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react'

const STEP_1_CMD =
  'az ad sp create-for-rbac --name sp-aispm-readonly --role Reader --scopes /subscriptions/<SUBSCRIPTION_ID>'

const STEP_2_ENV = `# .env (Read-Only Connector Plane)
CONNECTOR_TENANT_ID=<TENANT_ID>
CONNECTOR_CLIENT_ID=<APP_ID>
CONNECTOR_CLIENT_SECRET=<PASSWORD>
CONNECTOR_SUBSCRIPTION_ID=<SUBSCRIPTION_ID>`

const STEP_3_CLI = `pip install azure-aispm
aispm verify-identity
aispm scan --fail-on CRITICAL
aispm serve --open-browser`

function CopyButton({ id, text, copiedId, onCopy }) {
  const copied = copiedId === id
  return (
    <button
      type="button"
      onClick={() => onCopy(id, text)}
      className="inline-flex items-center gap-1 rounded-lg border border-white/[0.10] bg-[#252525] px-2 py-1 text-[10.5px] font-semibold text-[#E6E6E5] transition hover:border-white/[0.20] hover:bg-[#2F2F2F]"
    >
      {copied ? (
        <>
          <Check className="h-3 w-3 text-[#4DAB9A]" />
          <span className="text-[#4DAB9A]">Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3 w-3" />
          <span>Copy</span>
        </>
      )}
    </button>
  )
}

export default function ConnectAzureModal({
  open,
  onClose,
  runtimeMode = 'live',
  posture = null,
  onSwitchMode,
  onRunScan,
  switchingMode = false,
  scanning = false,
}) {
  const [copiedId, setCopiedId] = useState('')

  useEffect(() => {
    if (!open) return
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null

  const handleCopy = (id, text) => {
    navigator.clipboard?.writeText(text)
    setCopiedId(id)
    window.setTimeout(() => setCopiedId(''), 1800)
  }

  const identity = posture?.identity || null
  const readerOk = Boolean(identity?.is_least_privilege_reader)
  const dataplaneEnabled = Boolean(posture?.foundry_posture?.dataplane_opt_in_enabled)

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#121212]/75 p-4 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Connect your Azure subscription"
    >
      <div
        className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-white/[0.10] bg-[#202020] p-5 shadow-2xl sm:p-6"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] pb-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#4DAB9A]/30 bg-[#1F352E]">
              <Cloud className="h-5 w-5 text-[#4DAB9A]" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1 rounded-full border border-[#4DAB9A]/25 bg-[#1F352E] px-2 py-0.5 text-[10.5px] font-semibold text-[#4DAB9A]">
                  <Lock className="h-3 w-3" /> Read-Only Onboarding
                </span>
                <span className="font-mono text-[10.5px] text-[#9B9A97]">
                  Actions: [&quot;*/read&quot;] · DataActions: []
                </span>
              </div>
              <h2 className="mt-1.5 text-base font-semibold text-[#F0F0EF]">
                Connect your Azure subscription
              </h2>
              <p className="mt-0.5 text-xs text-[#9B9A97]">
                Audit Microsoft Foundry, Azure ML, Cognitive Services, Policy compliance, and VNet egress with zero write permissions.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-white/[0.08] bg-[#252525] p-1.5 text-[#9B9A97] hover:text-[#E6E6E5]"
            aria-label="Close modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Current Runtime Connection Status */}
        <div className="mt-4 rounded-xl border border-white/[0.08] bg-[#161616] p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs">
              <span
                className={`h-2 w-2 rounded-full ${
                  runtimeMode === 'demo' ? 'bg-[#FFA344]' : 'bg-[#4DAB9A]'
                }`}
              />
              <span className="font-semibold text-[#F0F0EF]">
                {runtimeMode === 'demo' ? 'Active mode: Demo Replay ($0/day)' : 'Active mode: Live Azure'}
              </span>
              {posture?.subscription_id && (
                <span className="font-mono text-[11px] text-[#9B9A97]">
                  · Sub {posture.subscription_id}
                </span>
              )}
            </div>

            {identity && (
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10.5px] font-semibold ${
                  readerOk
                    ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                    : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                }`}
              >
                <CheckCircle2 className="h-3 w-3" />
                {readerOk ? 'Reader SP Verified' : 'Identity Check Pending'}
              </span>
            )}
          </div>

          <p className="mt-1.5 text-[11px] text-[#9B9A97]">
            {runtimeMode === 'demo'
              ? 'Studio is replaying captured Azure telemetry offline. Switch to Live Azure to crawl your subscription using CONNECTOR_* credentials.'
              : 'Studio queries ARM Resource Graph, PolicyInsights, Activity Logs, Log Analytics, and VNet Flow Logs using ClientSecretCredential.'}
          </p>

          {(onSwitchMode || onRunScan) && (
            <div className="mt-3 flex flex-wrap items-center gap-2">
              {onSwitchMode && (
                <button
                  type="button"
                  disabled={switchingMode}
                  onClick={() => onSwitchMode(runtimeMode === 'demo' ? 'live' : 'demo')}
                  className="rounded-lg border border-white/[0.12] bg-[#252525] px-3 py-1.5 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-50"
                >
                  {switchingMode
                    ? 'Switching…'
                    : runtimeMode === 'demo'
                      ? 'Switch to Live Azure'
                      : 'Switch to Demo Replay ($0/day)'}
                </button>
              )}
              {onRunScan && (
                <button
                  type="button"
                  disabled={scanning}
                  onClick={onRunScan}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#E6E6E5] px-3 py-1.5 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
                  <span>
                    {scanning
                      ? 'Running crawl…'
                      : runtimeMode === 'demo'
                        ? 'Run Demo Replay Scan'
                        : 'Crawl Live Subscription'}
                  </span>
                </button>
              )}
            </div>
          )}
        </div>

        {/* 3-Step Self-Hosted / Local Setup */}
        <div className="mt-4 space-y-3">
          <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                <KeyRound className="h-3.5 w-3.5 text-[#FFA344]" />
                <span>1. Create a scoped Reader Service Principal</span>
              </div>
              <CopyButton id="step1" text={STEP_1_CMD} copiedId={copiedId} onCopy={handleCopy} />
            </div>
            <p className="mt-1 text-[11px] text-[#9B9A97]">
              Uses Azure built-in <code className="text-[#E6E6E5]">Reader</code> role (
              <code className="text-[#E6E6E5]">acdd72a7-3385-48ef-bd42-f606fba81ae7</code>) so secrets, storage blobs, and write operations remain blocked.
            </p>
            <pre className="mt-2 whitespace-pre-wrap break-all rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
              {STEP_1_CMD}
            </pre>
          </div>

          <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                <ShieldCheck className="h-3.5 w-3.5 text-[#529CCA]" />
                <span>2. Set isolated CONNECTOR_* credentials (no az login fallback)</span>
              </div>
              <CopyButton id="step2" text={STEP_2_ENV} copiedId={copiedId} onCopy={handleCopy} />
            </div>
            <p className="mt-1 text-[11px] text-[#9B9A97]">
              Or run <code className="text-[#E6E6E5]">aispm init --subscription-id &lt;SUBSCRIPTION_ID&gt;</code> to generate a starter <code className="text-[#E6E6E5]">.env</code>.
            </p>
            <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
              {STEP_2_ENV}
            </pre>
          </div>

          <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                <Terminal className="h-3.5 w-3.5 text-[#4DAB9A]" />
                <span>3. Verify Reader boundary and launch Studio or CI gate</span>
              </div>
              <CopyButton id="step3" text={STEP_3_CLI} copiedId={copiedId} onCopy={handleCopy} />
            </div>
            <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
              {STEP_3_CLI}
            </pre>
          </div>
        </div>

        {/* Optional Foundry Data-Plane Note */}
        <div className="mt-4 rounded-xl border border-[#529CCA]/25 bg-[#1B252E] p-3 text-[11px] leading-relaxed text-[#E6E6E5]">
          <span className="font-semibold text-[#529CCA]">Optional Foundry Agent Data-Plane:</span>{' '}
          By default, strict <code className="text-[#F0F0EF]">Reader</code> mode inventories Microsoft Foundry accounts and projects with{' '}
          <code className="text-[#F0F0EF]">DataActions: []</code>. Listing Foundry project agents requires a data-plane role (such as{' '}
          <code className="text-[#F0F0EF]">Azure AI User</code>) and explicit opt-in via{' '}
          <code className="text-[#F0F0EF]">CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1</code> (currently{' '}
          <span className="font-mono font-semibold text-[#F0F0EF]">
            {dataplaneEnabled ? 'enabled' : 'disabled by default'}
          </span>
          ).
        </div>
      </div>
    </div>
  )
}
