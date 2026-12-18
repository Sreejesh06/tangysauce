import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  FileSpreadsheet,
  FileText,
  History,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
  Upload,
  X,
} from 'lucide-react'
import { CloudBadge, StatusPill } from '../shared/ui'
import {
  RECONCILIATION_STATUS_ORDER,
  formatDeclaredStatus,
  formatMatchTier,
  formatReconciliationStatus,
  getReconciliationBadgeStyle,
} from '../../utils/postureAdapter'

const MAX_IMPORT_BYTES = 5 * 1024 * 1024
const PREVIEW_PAGE_SIZE = 100

const INITIAL_MANUAL_FORM = {
  name: '',
  owner: '',
  team: '',
  platform: '',
  cloud: '',
  account_ref: '',
  resource_id: '',
  declared_status: 'approved',
  business_purpose: '',
}

const DECLARED_STATUS_OPTIONS = [
  { value: '', label: 'Unspecified' },
  { value: 'approved', label: 'Approved' },
  { value: 'active', label: 'Active' },
  { value: 'planned', label: 'Planned' },
  { value: 'under_review', label: 'Under review' },
  { value: 'rejected', label: 'Rejected' },
  { value: 'retired', label: 'Retired' },
]

const CLOUD_OPTIONS = [
  { value: '', label: 'Off-cloud / SaaS / On-prem' },
  { value: 'azure', label: 'Azure' },
  { value: 'aws', label: 'AWS' },
  { value: 'gcp', label: 'GCP' },
]

async function extractErrorDetail(res) {
  let raw = ''
  try {
    raw = await res.text()
  } catch {
    return `HTTP ${res.status}`
  }
  const trimmed = String(raw || '').trim()
  if (trimmed) {
    try {
      const parsed = JSON.parse(trimmed)
      if (typeof parsed?.detail === 'string' && parsed.detail.trim()) return parsed.detail.trim()
      if (Array.isArray(parsed?.detail) && parsed.detail.length > 0) {
        const joined = parsed.detail
          .map((item) => (typeof item === 'string' ? item : item?.msg || JSON.stringify(item)))
          .filter(Boolean)
          .join('; ')
        if (joined) return joined
      }
      if (typeof parsed?.error === 'string' && parsed.error.trim()) return parsed.error.trim()
      if (typeof parsed?.message === 'string' && parsed.message.trim()) return parsed.message.trim()
    } catch {
      return trimmed.slice(0, 260)
    }
  }
  return `HTTP ${res.status}`
}

function formatByteSize(bytes) {
  const num = Number(bytes) || 0
  if (num >= 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(2)} MB`
  if (num >= 1024) return `${(num / 1024).toFixed(1)} KB`
  return `${num} B`
}

function formatTimestamp(iso) {
  if (!iso) return '—'
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return String(iso)
  try {
    return new Date(ms).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    })
  } catch {
    return String(iso)
  }
}

function detectFormatFromContent(text, fallback = 'csv') {
  const trimmed = String(text || '').trim()
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json'
  return fallback
}

function buildAdminHeaders(adminToken) {
  const headers = { 'Content-Type': 'application/json' }
  const token = String(adminToken || '').trim()
  if (token) {
    headers['X-Registry-Admin-Token'] = token
  }
  return headers
}

export default function RegistryImportDrawer({
  open,
  initialTab = 'import',
  onClose,
  adminToken = '',
  onAdminTokenChange,
  onMutated,
  runtimeMode,
}) {
  const [activeTab, setActiveTab] = useState(initialTab)
  const [actor, setActor] = useState('studio-reviewer')
  const [showToken, setShowToken] = useState(false)
  const [tokenPrompted, setTokenPrompted] = useState(false)

  // Import state
  const [format, setFormat] = useState('csv')
  const [filename, setFilename] = useState('')
  const [content, setContent] = useState('')
  const [fileSizeBytes, setFileSizeBytes] = useState(0)
  const [importError, setImportError] = useState('')
  const [importSuccess, setImportSuccess] = useState('')
  const [previewBusy, setPreviewBusy] = useState(false)
  const [commitBusy, setCommitBusy] = useState(false)
  const [preview, setPreview] = useState(null)
  const [rowFilter, setRowFilter] = useState('ALL')
  const [visibleRowLimit, setVisibleRowLimit] = useState(PREVIEW_PAGE_SIZE)
  const fileInputRef = useRef(null)
  const tokenInputRef = useRef(null)

  // Manual entry state
  const [manualForm, setManualForm] = useState(INITIAL_MANUAL_FORM)
  const [manualBusy, setManualBusy] = useState(false)
  const [manualError, setManualError] = useState('')
  const [manualSuccess, setManualSuccess] = useState('')

  // Past imports (batches) state
  const [batches, setBatches] = useState([])
  const [batchesLoading, setBatchesLoading] = useState(false)
  const [batchesError, setBatchesError] = useState('')
  const [batchesFeedback, setBatchesFeedback] = useState('')
  const [confirmRollbackBatch, setConfirmRollbackBatch] = useState(null)
  const [rollbackBusyId, setRollbackBusyId] = useState('')
  const batchesAbortRef = useRef(null)

  useEffect(() => {
    if (open) {
      setActiveTab(initialTab || 'import')
      setTokenPrompted(false)
    }
  }, [open, initialTab])

  useEffect(() => {
    if (!open) return
    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        if (confirmRollbackBatch) {
          setConfirmRollbackBatch(null)
        } else {
          onClose?.()
        }
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, confirmRollbackBatch, onClose])

  const fetchBatches = useCallback(async () => {
    if (batchesAbortRef.current) batchesAbortRef.current.abort()
    const controller = new AbortController()
    batchesAbortRef.current = controller
    setBatchesLoading(true)
    setBatchesError('')
    try {
      const res = await fetch('/api/registry/import/batches', { signal: controller.signal })
      if (!res.ok) {
        const msg = await extractErrorDetail(res)
        throw new Error(msg)
      }
      const data = await res.json()
      if (!controller.signal.aborted) {
        setBatches(Array.isArray(data?.batches) ? data.batches : [])
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return
      setBatchesError(err?.message || 'Unable to load past imports.')
    } finally {
      if (!controller.signal.aborted) setBatchesLoading(false)
    }
  }, [])

  useEffect(() => {
    if (open) {
      fetchBatches()
    }
    return () => {
      if (batchesAbortRef.current) {
        batchesAbortRef.current.abort()
        batchesAbortRef.current = null
      }
    }
  }, [open, fetchBatches])

  const handleFileSelected = (event) => {
    const file = event.target.files?.[0]
    if (!file) return

    setImportError('')
    setImportSuccess('')

    const lowerName = String(file.name || '').toLowerCase()
    if (!lowerName.endsWith('.csv') && !lowerName.endsWith('.json')) {
      setImportError('Only .csv and .json files are supported.')
      if (fileInputRef.current) fileInputRef.current.value = ''
      return
    }

    if (file.size > MAX_IMPORT_BYTES) {
      setImportError(
        `File exceeds the 5 MB limit (${formatByteSize(file.size)}). Split the register into smaller files before importing.`
      )
      if (fileInputRef.current) fileInputRef.current.value = ''
      return
    }

    const reader = new FileReader()
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : ''
      const detectedFmt = lowerName.endsWith('.json') ? 'json' : 'csv'
      setFormat(detectedFmt)
      setFilename(file.name)
      setContent(text)
      setFileSizeBytes(file.size)
      setPreview(null)
    }
    reader.onerror = () => {
      setImportError('Could not read the selected file.')
    }
    reader.readAsText(file)
  }

  const handlePasteChange = (value) => {
    setContent(value)
    setImportError('')
    setImportSuccess('')
    const byteLen = new Blob([value]).size
    setFileSizeBytes(byteLen)
    if (!filename) {
      const inferred = detectFormatFromContent(value, format)
      setFormat(inferred)
    }
  }

  const handlePreview = async () => {
    setImportError('')
    setImportSuccess('')

    const raw = String(content || '')
    if (!raw.trim()) {
      setImportError('Select a .csv or .json file or paste register content before previewing.')
      return
    }
    const byteLen = new Blob([raw]).size
    if (byteLen > MAX_IMPORT_BYTES) {
      setImportError(
        `Import content exceeds the 5 MB limit (${formatByteSize(byteLen)}). Reduce file size and try again.`
      )
      return
    }

    const resolvedFormat = format === 'json' ? 'json' : 'csv'
    const resolvedFilename =
      filename.trim() || (resolvedFormat === 'json' ? 'pasted-register.json' : 'pasted-register.csv')

    setPreviewBusy(true)
    try {
      const res = await fetch('/api/registry/import/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          format: resolvedFormat,
          filename: resolvedFilename,
          content: raw,
          actor: actor.trim() || 'studio-reviewer',
        }),
      })
      if (!res.ok) {
        const msg = await extractErrorDetail(res)
        setImportError(msg)
        return
      }
      const data = await res.json()
      setPreview(data)
      setRowFilter('ALL')
      setVisibleRowLimit(PREVIEW_PAGE_SIZE)
    } catch (err) {
      setImportError(err?.message || 'Import preview failed.')
    } finally {
      setPreviewBusy(false)
    }
  }

  const handleDiscardPreview = () => {
    setPreview(null)
    setImportError('')
    setRowFilter('ALL')
    setVisibleRowLimit(PREVIEW_PAGE_SIZE)
  }

  const handleCommit = async () => {
    if (!preview?.batch_id) return
    setCommitBusy(true)
    setImportError('')
    setImportSuccess('')
    try {
      const res = await fetch(
        `/api/registry/import/${encodeURIComponent(preview.batch_id)}/commit`,
        {
          method: 'POST',
          headers: buildAdminHeaders(adminToken),
          body: JSON.stringify({ actor: actor.trim() || 'studio-reviewer' }),
        }
      )
      if (!res.ok) {
        const msg = await extractErrorDetail(res)
        setImportError(msg)
        if (res.status === 403) {
          setTokenPrompted(true)
          tokenInputRef.current?.focus()
        }
        return
      }
      const data = await res.json()
      const committedCount = data?.accepted_count ?? preview.accepted_count ?? 0
      setImportSuccess(
        `Committed ${committedCount} register ${committedCount === 1 ? 'entry' : 'entries'} from ${preview.filename || filename || 'import'}.`
      )
      setPreview(null)
      setContent('')
      setFilename('')
      setFileSizeBytes(0)
      if (fileInputRef.current) fileInputRef.current.value = ''
      await fetchBatches()
      await onMutated?.({ type: 'commit', batch_id: data?.batch_id })
    } catch (err) {
      setImportError(err?.message || 'Commit failed.')
    } finally {
      setCommitBusy(false)
    }
  }

  const handleConfirmRollback = async () => {
    const batch = confirmRollbackBatch
    if (!batch?.batch_id) return
    setRollbackBusyId(batch.batch_id)
    setBatchesError('')
    setBatchesFeedback('')
    try {
      const res = await fetch(
        `/api/registry/import/${encodeURIComponent(batch.batch_id)}/rollback`,
        {
          method: 'POST',
          headers: buildAdminHeaders(adminToken),
          body: JSON.stringify({ actor: actor.trim() || 'studio-reviewer' }),
        }
      )
      if (!res.ok) {
        const msg = await extractErrorDetail(res)
        setConfirmRollbackBatch(null)
        setBatchesError(msg)
        if (res.status === 403) {
          setTokenPrompted(true)
          tokenInputRef.current?.focus()
        }
        return
      }
      const data = await res.json()
      const removed = data?.deactivated_count ?? batch.accepted_count ?? 0
      setConfirmRollbackBatch(null)
      setBatchesFeedback(
        `Rolled back ${batch.filename || batch.batch_id} (${removed} ${removed === 1 ? 'entry' : 'entries'} removed).`
      )
      await fetchBatches()
      await onMutated?.({ type: 'rollback', batch_id: batch.batch_id })
    } catch (err) {
      setBatchesError(err?.message || 'Rollback failed.')
    } finally {
      setRollbackBusyId('')
    }
  }

  const handleManualSubmit = async (e) => {
    e.preventDefault()
    setManualError('')
    setManualSuccess('')

    const trimmedName = manualForm.name.trim()
    if (!trimmedName) {
      setManualError('Tool or system name is required.')
      return
    }

    setManualBusy(true)
    try {
      const payload = {
        name: trimmedName,
        owner: manualForm.owner.trim(),
        team: manualForm.team.trim(),
        platform: manualForm.platform.trim(),
        cloud: manualForm.cloud,
        account_ref: manualForm.account_ref.trim(),
        resource_id: manualForm.resource_id.trim(),
        declared_status: manualForm.declared_status,
        business_purpose: manualForm.business_purpose.trim(),
        actor: actor.trim() || 'studio-reviewer',
      }
      const res = await fetch('/api/registry/entries', {
        method: 'POST',
        headers: buildAdminHeaders(adminToken),
        body: JSON.stringify(payload),
      })
      if (!res.ok) {
        const msg = await extractErrorDetail(res)
        setManualError(msg)
        if (res.status === 403) {
          setTokenPrompted(true)
          tokenInputRef.current?.focus()
        }
        return
      }
      const created = await res.json()
      const createdName = created?.entry?.name || created?.name || trimmedName
      setManualSuccess(`Added "${createdName}" to the AI register.`)
      setManualForm(INITIAL_MANUAL_FORM)
      await onMutated?.({ type: 'manual_add' })
    } catch (err) {
      setManualError(err?.message || 'Failed to add AI tool.')
    } finally {
      setManualBusy(false)
    }
  }

  const previewRows = useMemo(
    () => (Array.isArray(preview?.rows) ? preview.rows : []),
    [preview]
  )

  const filteredPreviewRows = useMemo(() => {
    if (rowFilter === 'ISSUES') {
      return previewRows.filter(
        (r) => (r.errors?.length || 0) > 0 || (r.warnings?.length || 0) > 0
      )
    }
    if (rowFilter === 'ACCEPTED') {
      return previewRows.filter((r) => !(r.errors?.length > 0))
    }
    return previewRows
  }, [previewRows, rowFilter])

  const issueRowCount = useMemo(
    () =>
      previewRows.filter(
        (r) => (r.errors?.length || 0) > 0 || (r.warnings?.length || 0) > 0
      ).length,
    [previewRows]
  )

  const mappingEntries = useMemo(
    () => Object.entries(preview?.column_mapping || {}),
    [preview]
  )

  const unknownColumns = useMemo(
    () => (Array.isArray(preview?.unknown_columns) ? preview.unknown_columns : []),
    [preview]
  )

  const previewSummaryEntries = useMemo(() => {
    const raw = preview?.summary && typeof preview.summary === 'object' ? preview.summary : {}
    const ordered = RECONCILIATION_STATUS_ORDER.filter((st) => (raw[st] ?? 0) > 0).map((st) => [
      st,
      raw[st],
    ])
    const extras = Object.entries(raw).filter(
      ([st, count]) => !RECONCILIATION_STATUS_ORDER.includes(st) && Number(count) > 0
    )
    return [...ordered, ...extras]
  }, [preview])

  const committedBatchCount = useMemo(
    () => batches.filter((b) => b.status === 'committed').length,
    [batches]
  )

  if (!open) return null

  const drawerContent = (
    <div
      className="fixed inset-0 z-[100] flex justify-end bg-[#121212]/72 backdrop-blur-sm"
      onClick={() => {
        if (!confirmRollbackBatch) onClose?.()
      }}
      role="dialog"
      aria-modal="true"
      aria-label="AI Register Import and Manual Entry"
    >
      <div
        className="relative flex h-full w-full max-w-3xl flex-col border-l border-white/[0.09] bg-[#202020] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] bg-[#252525] px-5 py-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1 rounded-full border border-[#529CCA]/30 bg-[#1E3244] px-2.5 py-0.5 text-[11px] font-semibold text-[#529CCA]">
                <FileSpreadsheet className="h-3 w-3" />
                <span>AI Register</span>
              </span>
              {runtimeMode === 'demo' && (
                <span className="rounded-full border border-[#4DAB9A]/30 bg-[#1F352E] px-2 py-0.5 text-[10.5px] font-medium text-[#4DAB9A]">
                  Demo mode (no token required)
                </span>
              )}
            </div>
            <h2 className="mt-1.5 text-base font-semibold text-[#F0F0EF]">
              Import customer register &amp; manage off-cloud AI
            </h2>
            <p className="mt-0.5 text-xs text-[#9B9A97]">
              Records and labels only — never modifies cloud resources. Unknown columns are discarded and never stored.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-white/[0.08] bg-[#2F2F2F] p-1.5 text-[#9B9A97] transition hover:text-[#E6E6E5]"
            aria-label="Close register drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#191919] px-5 py-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {[
              { key: 'import', label: 'Import CSV / JSON', icon: Upload },
              { key: 'manual', label: 'Add AI tool', icon: Plus },
              {
                key: 'batches',
                label: `Past imports (${batches.length})`,
                icon: History,
              },
            ].map((tab) => {
              const Icon = tab.icon
              const active = activeTab === tab.key
              return (
                <button
                  key={tab.key}
                  type="button"
                  onClick={() => {
                    setActiveTab(tab.key)
                    if (tab.key === 'batches') fetchBatches()
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                    active
                      ? 'border-white/[0.16] bg-[#343433] text-[#F0F0EF]'
                      : 'border-transparent bg-transparent text-[#9B9A97] hover:bg-[#252525] hover:text-[#E6E6E5]'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{tab.label}</span>
                </button>
              )
            })}
          </div>

          {committedBatchCount > 0 && (
            <span className="font-mono text-[10.5px] text-[#9B9A97] tabular-nums">
              {committedBatchCount} active {committedBatchCount === 1 ? 'batch' : 'batches'}
            </span>
          )}
        </div>

        {/* Session Admin Token & Actor Bar */}
        <div
          className={`flex flex-wrap items-center gap-2.5 border-b px-5 py-2.5 ${
            tokenPrompted
              ? 'border-[#FFA344]/40 bg-[#2B211B]'
              : 'border-white/[0.08] bg-[#1D1D1D]'
          }`}
        >
          <div className="flex min-w-[220px] flex-1 items-center gap-2">
            <KeyRound
              className={`h-3.5 w-3.5 shrink-0 ${
                tokenPrompted ? 'text-[#FFA344]' : adminToken ? 'text-[#4DAB9A]' : 'text-[#9B9A97]'
              }`}
            />
            <div className="relative flex-1">
              <input
                ref={tokenInputRef}
                type={showToken ? 'text' : 'password'}
                value={adminToken}
                onChange={(e) => {
                  setTokenPrompted(false)
                  onAdminTokenChange?.(e.target.value)
                }}
                placeholder="Registry admin token (kept in session only)"
                aria-label="Registry admin token"
                autoComplete="off"
                className="w-full rounded-lg border border-white/[0.10] bg-[#141414] py-1 pr-14 pl-2.5 font-mono text-[11px] text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
              />
              <div className="absolute top-1/2 right-1.5 flex -translate-y-1/2 items-center gap-1">
                {adminToken && (
                  <button
                    type="button"
                    onClick={() => onAdminTokenChange?.('')}
                    className="rounded p-0.5 text-[#9B9A97] hover:text-[#E6E6E5]"
                    title="Clear session token"
                    aria-label="Clear session token"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setShowToken((v) => !v)}
                  className="rounded p-0.5 text-[#9B9A97] hover:text-[#E6E6E5]"
                  title={showToken ? 'Hide token' : 'Show token'}
                  aria-label={showToken ? 'Hide token' : 'Show token'}
                >
                  {showToken ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                </button>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <label htmlFor="registry-actor-input" className="text-[11px] text-[#9B9A97]">
              Actor
            </label>
            <input
              id="registry-actor-input"
              type="text"
              value={actor}
              onChange={(e) => setActor(e.target.value)}
              placeholder="studio-reviewer"
              className="w-36 rounded-lg border border-white/[0.10] bg-[#141414] px-2.5 py-1 text-[11px] text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
            />
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto px-5 py-4">
          {/* TAB 1: IMPORT CSV / JSON */}
          {activeTab === 'import' && (
            <div className="space-y-4">
              {importError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-xl border border-[#FF7369]/35 bg-[#2A1D1E] px-3.5 py-2.5 text-xs text-[#FF7369]"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span className="break-words">{importError}</span>
                </div>
              )}

              {importSuccess && (
                <div className="flex items-start justify-between gap-2 rounded-xl border border-[#4DAB9A]/35 bg-[#1F352E] px-3.5 py-2.5 text-xs text-[#4DAB9A]">
                  <span className="inline-flex items-center gap-2">
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                    <span>{importSuccess}</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => setImportSuccess('')}
                    className="text-[#4DAB9A]/80 hover:text-[#4DAB9A]"
                    aria-label="Dismiss success banner"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}

              {!preview ? (
                <div className="space-y-4">
                  {/* File Drop / Picker Card */}
                  <div className="studio-well rounded-xl p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h3 className="text-xs font-semibold text-[#F0F0EF]">
                          1. Choose a .csv or .json register file
                        </h3>
                        <p className="mt-0.5 text-[11px] text-[#9B9A97]">
                          Supports CSV (comma or semicolon, UTF-8), JSON array / <code className="text-[#E6E6E5]">{'{entries}'}</code>, or CycloneDX AI-BOM. Max 5 MB, 20,000 rows.
                        </p>
                      </div>
                      <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[#529CCA]/35 bg-[#1E3244] px-3 py-1.5 text-xs font-semibold text-[#529CCA] transition hover:bg-[#253D52]">
                        <Upload className="h-3.5 w-3.5" />
                        <span>Select file</span>
                        <input
                          ref={fileInputRef}
                          type="file"
                          accept=".csv,.json,text/csv,application/json"
                          onChange={handleFileSelected}
                          className="sr-only"
                        />
                      </label>
                    </div>

                    {filename && (
                      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.08] bg-[#191919] px-3 py-2 text-xs">
                        <span className="inline-flex items-center gap-2 text-[#E6E6E5]">
                          <FileText className="h-3.5 w-3.5 text-[#529CCA]" />
                          <span className="font-mono">{filename}</span>
                          <span className="text-[11px] text-[#9B9A97]">
                            ({formatByteSize(fileSizeBytes)})
                          </span>
                        </span>
                        <button
                          type="button"
                          onClick={() => {
                            setFilename('')
                            setContent('')
                            setFileSizeBytes(0)
                            if (fileInputRef.current) fileInputRef.current.value = ''
                          }}
                          className="inline-flex items-center gap-1 text-[11px] text-[#9B9A97] hover:text-[#FF7369]"
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>Clear</span>
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Paste Area */}
                  <div className="studio-well space-y-2.5 rounded-xl p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-xs font-semibold text-[#F0F0EF]">
                        2. Or paste CSV / JSON text directly
                      </h3>
                      <div className="flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#141414] p-0.5">
                        {['csv', 'json'].map((fmt) => (
                          <button
                            key={fmt}
                            type="button"
                            onClick={() => setFormat(fmt)}
                            className={`rounded-md px-2.5 py-1 font-mono text-[10.5px] font-semibold uppercase transition ${
                              format === fmt
                                ? 'bg-[#343433] text-[#F0F0EF]'
                                : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                            }`}
                          >
                            {fmt}
                          </button>
                        ))}
                      </div>
                    </div>

                    <textarea
                      value={content}
                      onChange={(e) => handlePasteChange(e.target.value)}
                      rows={10}
                      spellCheck={false}
                      placeholder={
                        format === 'json'
                          ? '[\n  {"name": "HR Assistant", "cloud": "azure", "owner": "hr-ai@company.com", "status": "approved"}\n]'
                          : 'name,cloud,account_ref,owner,team,status,model\nHR Assistant,azure,sub-123,hr-ai@company.com,PeopleOps,approved,gpt-4o'
                      }
                      aria-label="Paste CSV or JSON register text"
                      className="w-full rounded-xl border border-white/[0.10] bg-[#141414] p-3 font-mono text-[11.5px] leading-relaxed text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
                    />

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <span className="font-mono text-[11px] text-[#9B9A97] tabular-nums">
                        {fileSizeBytes > 0
                          ? `${formatByteSize(fileSizeBytes)} / 5.00 MB max`
                          : 'Preview validates rows without saving anything active.'}
                      </span>

                      <button
                        type="button"
                        onClick={handlePreview}
                        disabled={previewBusy || !content.trim()}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-4 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
                      >
                        {previewBusy ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <FileSpreadsheet className="h-3.5 w-3.5" />
                        )}
                        <span>{previewBusy ? 'Analyzing…' : 'Preview import'}</span>
                      </button>
                    </div>
                  </div>
                </div>
              ) : (
                /* PREVIEW RESULT */
                <div className="space-y-4">
                  {/* Preview KPI strip */}
                  <div className="grid grid-cols-3 gap-2.5">
                    <div className="rounded-xl border border-white/[0.08] bg-[#191919] p-3">
                      <div className="text-[11px] text-[#9B9A97]">Total rows</div>
                      <div className="mt-1 font-display text-2xl font-semibold text-[#F0F0EF] tabular-nums">
                        {preview.row_count ?? previewRows.length}
                      </div>
                    </div>
                    <div className="rounded-xl border border-[#4DAB9A]/30 bg-[#1F352E]/60 p-3">
                      <div className="text-[11px] text-[#4DAB9A]">Accepted</div>
                      <div className="mt-1 font-display text-2xl font-semibold text-[#4DAB9A] tabular-nums">
                        {preview.accepted_count ?? 0}
                      </div>
                    </div>
                    <div
                      className={`rounded-xl border p-3 ${
                        (preview.rejected_count ?? 0) > 0
                          ? 'border-[#FF7369]/35 bg-[#3D2222]/60'
                          : 'border-white/[0.08] bg-[#191919]'
                      }`}
                    >
                      <div
                        className={`text-[11px] ${
                          (preview.rejected_count ?? 0) > 0 ? 'text-[#FF7369]' : 'text-[#9B9A97]'
                        }`}
                      >
                        Rejected
                      </div>
                      <div
                        className={`mt-1 font-display text-2xl font-semibold tabular-nums ${
                          (preview.rejected_count ?? 0) > 0 ? 'text-[#FF7369]' : 'text-[#F0F0EF]'
                        }`}
                      >
                        {preview.rejected_count ?? 0}
                      </div>
                    </div>
                  </div>

                  {/* Predicted reconciliation summary */}
                  {previewSummaryEntries.length > 0 && (
                    <div className="studio-well rounded-xl p-3.5">
                      <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                        Predicted reconciliation outcomes
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {previewSummaryEntries.map(([st, count]) => (
                          <span
                            key={st}
                            className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[10.5px] font-semibold tabular-nums ${getReconciliationBadgeStyle(st)}`}
                          >
                            <span>{formatReconciliationStatus(st)}</span>
                            <span>{count}</span>
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Column mapping + Ignored columns */}
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div className="studio-well rounded-xl p-3.5">
                      <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                        Column mapping ({mappingEntries.length})
                      </div>
                      {mappingEntries.length === 0 ? (
                        <p className="text-xs text-[#6E6D6A]">No column headers mapped.</p>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {mappingEntries.map(([src, target]) => (
                            <span
                              key={src}
                              className="inline-flex items-center gap-1 rounded-md border border-white/[0.08] bg-[#191919] px-2 py-0.5 font-mono text-[10.5px]"
                            >
                              <span className="text-[#9B9A97]">{src}</span>
                              <span className="text-[#6E6D6A]">→</span>
                              <span className="text-[#529CCA]">{target}</span>
                            </span>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="studio-well rounded-xl p-3.5">
                      <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-[#9B9A97]">
                        Ignored columns ({unknownColumns.length})
                      </div>
                      {unknownColumns.length === 0 ? (
                        <p className="text-xs text-[#6E6D6A]">
                          All columns matched known register fields.
                        </p>
                      ) : (
                        <>
                          <p className="mb-2 text-[11px] text-[#9B9A97]">
                            Values from unknown columns are discarded and never stored.
                          </p>
                          <div className="flex flex-wrap gap-1.5">
                            {unknownColumns.map((colName) => (
                              <span
                                key={colName}
                                className="rounded-md border border-[#FFA344]/30 bg-[#3F2A1D]/60 px-2 py-0.5 font-mono text-[10.5px] text-[#FFA344]"
                              >
                                {colName}
                              </span>
                            ))}
                          </div>
                        </>
                      )}
                    </div>
                  </div>

                  {/* Per-row preview table */}
                  <div className="studio-well rounded-xl p-3.5">
                    <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div className="text-xs font-semibold text-[#F0F0EF]">
                        Row preview ({filteredPreviewRows.length})
                      </div>
                      <div className="flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#141414] p-0.5">
                        {[
                          { key: 'ALL', label: `All (${previewRows.length})` },
                          { key: 'ISSUES', label: `Errors / Warnings (${issueRowCount})` },
                          { key: 'ACCEPTED', label: `Accepted (${preview.accepted_count ?? 0})` },
                        ].map((f) => (
                          <button
                            key={f.key}
                            type="button"
                            onClick={() => {
                              setRowFilter(f.key)
                              setVisibleRowLimit(PREVIEW_PAGE_SIZE)
                            }}
                            className={`rounded-md px-2 py-1 text-[10.5px] font-semibold transition tabular-nums ${
                              rowFilter === f.key
                                ? 'bg-[#343433] text-[#F0F0EF]'
                                : 'text-[#9B9A97] hover:text-[#E6E6E5]'
                            }`}
                          >
                            {f.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    {filteredPreviewRows.length === 0 ? (
                      <p className="py-4 text-center text-xs text-[#6E6D6A]">
                        No rows match this filter.
                      </p>
                    ) : (
                      <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                        {filteredPreviewRows.slice(0, visibleRowLimit).map((r, idx) => {
                          const entry = r.entry || {}
                          const hasErrors = Array.isArray(r.errors) && r.errors.length > 0
                          const hasWarnings = Array.isArray(r.warnings) && r.warnings.length > 0
                          return (
                            <div
                              key={`${r.row ?? idx}-${entry.name || idx}`}
                              className={`rounded-lg border p-2.5 text-xs ${
                                hasErrors
                                  ? 'border-[#FF7369]/35 bg-[#2A1D1E]/70'
                                  : hasWarnings
                                    ? 'border-[#F2C94C]/30 bg-[#2B251A]/70'
                                    : 'border-white/[0.07] bg-[#191919]'
                              }`}
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex min-w-0 flex-wrap items-center gap-2">
                                  <span className="font-mono text-[10.5px] text-[#6E6D6A] tabular-nums">
                                    #{r.row ?? idx + 1}
                                  </span>
                                  <span className="truncate font-semibold text-[#F0F0EF]">
                                    {entry.name || <em className="text-[#FF7369]">(missing name)</em>}
                                  </span>
                                  {entry.cloud ? (
                                    <CloudBadge cloud={entry.cloud} />
                                  ) : entry.platform || !hasErrors ? (
                                    <span className="rounded border border-white/[0.10] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] text-[#9B9A97]">
                                      {entry.platform || 'Off-cloud'}
                                    </span>
                                  ) : null}
                                </div>

                                <div className="flex flex-wrap items-center gap-1.5">
                                  {hasErrors ? (
                                    <span className="rounded-md border border-[#FF7369]/35 bg-[#3D2222] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FF7369]">
                                      Rejected
                                    </span>
                                  ) : (
                                    <>
                                      {r.reconciliation_status && (
                                        <span
                                          className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${getReconciliationBadgeStyle(r.reconciliation_status)}`}
                                        >
                                          {formatReconciliationStatus(r.reconciliation_status)}
                                        </span>
                                      )}
                                      {r.match_tier != null && (
                                        <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] text-[#9B9A97]">
                                          {formatMatchTier(r.match_tier)}
                                        </span>
                                      )}
                                    </>
                                  )}
                                </div>
                              </div>

                              <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-[#9B9A97]">
                                {entry.owner && <span>Owner: {entry.owner}</span>}
                                {entry.team && <span>Team: {entry.team}</span>}
                                {entry.account_ref && (
                                  <span className="font-mono">Account: {entry.account_ref}</span>
                                )}
                                {entry.declared_status && (
                                  <span>Status: {formatDeclaredStatus(entry.declared_status)}</span>
                                )}
                                {!hasErrors && r.matched_asset_id && (
                                  <span className="font-mono text-[#529CCA]">
                                    Matches: {r.matched_asset_id}
                                  </span>
                                )}
                              </div>

                              {hasErrors && (
                                <ul className="mt-1.5 space-y-0.5 text-[11px] text-[#FF7369]">
                                  {r.errors.map((errMsg, errIdx) => (
                                    <li key={errIdx}>Error: {errMsg}</li>
                                  ))}
                                </ul>
                              )}
                              {hasWarnings && (
                                <ul className="mt-1 space-y-0.5 text-[11px] text-[#F2C94C]">
                                  {r.warnings.map((warnMsg, warnIdx) => (
                                    <li key={warnIdx}>Warning: {warnMsg}</li>
                                  ))}
                                </ul>
                              )}
                            </div>
                          )
                        })}

                        {filteredPreviewRows.length > visibleRowLimit && (
                          <button
                            type="button"
                            onClick={() => setVisibleRowLimit((n) => n + PREVIEW_PAGE_SIZE)}
                            className="w-full rounded-lg border border-white/[0.10] bg-[#252525] py-1.5 text-xs font-semibold text-[#E6E6E5] hover:bg-[#2F2F2F]"
                          >
                            Show more rows ({filteredPreviewRows.length - visibleRowLimit} remaining)
                          </button>
                        )}
                      </div>
                    )}
                  </div>

                  {/* Commit / Discard Actions */}
                  <div className="flex flex-wrap items-center justify-between gap-2.5 border-t border-white/[0.08] pt-3">
                    <button
                      type="button"
                      onClick={handleDiscardPreview}
                      disabled={commitBusy}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.12] bg-[#252525] px-3.5 py-2 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-50"
                    >
                      <X className="h-3.5 w-3.5" />
                      <span>Discard</span>
                    </button>

                    <button
                      type="button"
                      onClick={handleCommit}
                      disabled={commitBusy || (preview.accepted_count ?? 0) === 0}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-[#4DAB9A] px-4 py-2 text-xs font-semibold text-[#141414] transition hover:bg-[#5DC0AE] disabled:opacity-50"
                    >
                      {commitBusy ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      )}
                      <span>
                        {commitBusy
                          ? 'Committing…'
                          : `Commit ${preview.accepted_count ?? 0} ${
                              preview.accepted_count === 1 ? 'entry' : 'entries'
                            }`}
                      </span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 2: ADD AI TOOL (MANUAL ENTRY) */}
          {activeTab === 'manual' && (
            <form onSubmit={handleManualSubmit} className="space-y-4">
              {manualError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-xl border border-[#FF7369]/35 bg-[#2A1D1E] px-3.5 py-2.5 text-xs text-[#FF7369]"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span className="break-words">{manualError}</span>
                </div>
              )}

              {manualSuccess && (
                <div className="flex items-start justify-between gap-2 rounded-xl border border-[#4DAB9A]/35 bg-[#1F352E] px-3.5 py-2.5 text-xs text-[#4DAB9A]">
                  <span className="inline-flex items-center gap-2">
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                    <span>{manualSuccess}</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => setManualSuccess('')}
                    className="text-[#4DAB9A]/80 hover:text-[#4DAB9A]"
                    aria-label="Dismiss message"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}

              <div className="studio-well space-y-3.5 rounded-xl p-4">
                <div>
                  <h3 className="text-xs font-semibold text-[#F0F0EF]">
                    Add an AI tool or off-cloud system
                  </h3>
                  <p className="mt-0.5 text-[11px] text-[#9B9A97]">
                    Record SaaS, on-prem, or planned cloud AI tools by hand. Leave Cloud as Off-cloud so scans never mark it retired.
                  </p>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="sm:col-span-2">
                    <label className="mb-1 block text-[11px] font-medium text-[#E6E6E5]">
                      Name <span className="text-[#FF7369]">*</span>
                    </label>
                    <input
                      type="text"
                      required
                      value={manualForm.name}
                      onChange={(e) =>
                        setManualForm((prev) => ({ ...prev, name: e.target.value }))
                      }
                      placeholder="e.g. ChatGPT Enterprise — Legal Team"
                      className="w-full rounded-lg border border-white/[0.10] bg-[#141414] px-3 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-[#9B9A97]">
                      Owner
                    </label>
                    <input
                      type="text"
                      value={manualForm.owner}
                      onChange={(e) =>
                        setManualForm((prev) => ({ ...prev, owner: e.target.value }))
                      }
                      placeholder="owner@company.com"
                      className="w-full rounded-lg border border-white/[0.10] bg-[#141414] px-3 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-[#9B9A97]">
                      Team
                    </label>
                    <input
                      type="text"
                      value={manualForm.team}
                      onChange={(e) =>
                        setManualForm((prev) => ({ ...prev, team: e.target.value }))
                      }
                      placeholder="Legal, Support, Platform"
                      className="w-full rounded-lg border border-white/[0.10] bg-[#141414] px-3 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-[#9B9A97]">
                      Platform / Vendor
                    </label>
                    <input
                      type="text"
                      value={manualForm.platform}
                      onChange={(e) =>
                        setManualForm((prev) => ({ ...prev, platform: e.target.value }))
                      }
                      placeholder="ChatGPT Enterprise, Claude, On-prem"
                      className="w-full rounded-lg border border-white/[0.10] bg-[#141414] px-3 py-1.5 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-[#9B9A97]">
                      Cloud
                    </label>
                    <select
                      value={manualForm.cloud}
                      onChange={(e) =>
                        setManualForm((prev) => ({ ...prev, cloud: e.target.value }))
                      }
                      className="w-full rounded-lg border border-white/[0.10] bg-[#141414] px-3 py-1.5 text-xs text-[#E6E6E5] focus:border-[#529CCA]/60 focus:outline-none"
                    >
                      {CLOUD_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-[#9B9A97]">
                      Account / Subscription / Project
                    </label>
                    <input
                      type="text"
                      value={manualForm.account_ref}
                      onChange={(e) =>
                        setManualForm((prev) => ({ ...prev, account_ref: e.target.value }))
                      }
                      placeholder="Subscription ID, AWS account, or GCP project"
                      className="w-full rounded-lg border border-white/[0.10] bg-[#141414] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-[#9B9A97]">
                      Status
                    </label>
                    <select
                      value={manualForm.declared_status}
                      onChange={(e) =>
                        setManualForm((prev) => ({
                          ...prev,
                          declared_status: e.target.value,
                        }))
                      }
                      className="w-full rounded-lg border border-white/[0.10] bg-[#141414] px-3 py-1.5 text-xs text-[#E6E6E5] focus:border-[#529CCA]/60 focus:outline-none"
                    >
                      {DECLARED_STATUS_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="sm:col-span-2">
                    <label className="mb-1 block text-[11px] font-medium text-[#9B9A97]">
                      Resource ID (optional)
                    </label>
                    <input
                      type="text"
                      value={manualForm.resource_id}
                      onChange={(e) =>
                        setManualForm((prev) => ({ ...prev, resource_id: e.target.value }))
                      }
                      placeholder="ARM ID, AWS ARN, or GCP resource name"
                      className="w-full rounded-lg border border-white/[0.10] bg-[#141414] px-3 py-1.5 font-mono text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
                    />
                  </div>

                  <div className="sm:col-span-2">
                    <label className="mb-1 block text-[11px] font-medium text-[#9B9A97]">
                      Business purpose
                    </label>
                    <textarea
                      rows={3}
                      maxLength={2000}
                      value={manualForm.business_purpose}
                      onChange={(e) =>
                        setManualForm((prev) => ({
                          ...prev,
                          business_purpose: e.target.value,
                        }))
                      }
                      placeholder="Summarize the intended use case and data handled (no prompts or secrets)."
                      className="w-full rounded-lg border border-white/[0.10] bg-[#141414] px-3 py-2 text-xs text-[#E6E6E5] placeholder-[#6E6D6A] focus:border-[#529CCA]/60 focus:outline-none"
                    />
                  </div>
                </div>

                <div className="flex items-center justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      setManualForm(INITIAL_MANUAL_FORM)
                      setManualError('')
                      setManualSuccess('')
                    }}
                    disabled={manualBusy}
                    className="rounded-xl border border-white/[0.12] bg-[#252525] px-3.5 py-2 text-xs font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-50"
                  >
                    Reset
                  </button>
                  <button
                    type="submit"
                    disabled={manualBusy || !manualForm.name.trim()}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-[#E6E6E5] px-4 py-2 text-xs font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
                  >
                    {manualBusy ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Plus className="h-3.5 w-3.5" />
                    )}
                    <span>{manualBusy ? 'Saving…' : 'Add AI tool'}</span>
                  </button>
                </div>
              </div>
            </form>
          )}

          {/* TAB 3: PAST IMPORTS */}
          {activeTab === 'batches' && (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-semibold text-[#F0F0EF]">Import history</h3>
                  <p className="text-[11px] text-[#9B9A97]">
                    Rolling back a committed batch deactivates the entries it added and removes links made by that batch.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={fetchBatches}
                  disabled={batchesLoading}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.12] bg-[#252525] px-2.5 py-1.5 text-[11px] font-semibold text-[#E6E6E5] hover:bg-[#2F2F2F] disabled:opacity-50"
                >
                  <RefreshCw className={`h-3 w-3 ${batchesLoading ? 'animate-spin' : ''}`} />
                  <span>Refresh</span>
                </button>
              </div>

              {batchesError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-xl border border-[#FF7369]/35 bg-[#2A1D1E] px-3.5 py-2.5 text-xs text-[#FF7369]"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span className="break-words">{batchesError}</span>
                </div>
              )}

              {batchesFeedback && (
                <div className="flex items-center justify-between gap-2 rounded-xl border border-[#4DAB9A]/35 bg-[#1F352E] px-3.5 py-2.5 text-xs text-[#4DAB9A]">
                  <span className="inline-flex items-center gap-2">
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                    <span>{batchesFeedback}</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => setBatchesFeedback('')}
                    aria-label="Dismiss rollback feedback"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}

              {batchesLoading && batches.length === 0 ? (
                <div className="studio-well flex items-center justify-center gap-2 rounded-xl p-8 text-xs text-[#9B9A97]">
                  <Loader2 className="h-4 w-4 animate-spin text-[#529CCA]" />
                  <span>Loading import batches…</span>
                </div>
              ) : batches.length === 0 ? (
                <div className="studio-well rounded-xl p-8 text-center text-xs text-[#9B9A97]">
                  No register imports recorded yet.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {batches.map((b) => {
                    const isCommitted = b.status === 'committed'
                    const isBusy = rollbackBusyId === b.batch_id
                    const statusTone =
                      b.status === 'committed'
                        ? 'ok'
                        : b.status === 'rolled_back'
                          ? 'disabled'
                          : 'pending'
                    return (
                      <div
                        key={b.batch_id}
                        className="studio-well flex flex-wrap items-center justify-between gap-3 rounded-xl p-3.5"
                      >
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="truncate font-mono text-xs font-semibold text-[#F0F0EF]">
                              {b.filename || b.source || b.batch_id}
                            </span>
                            <StatusPill state={statusTone} label={b.status || 'unknown'} />
                          </div>
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-[#9B9A97] tabular-nums">
                            <span>{b.accepted_count ?? 0} accepted</span>
                            <span>{b.rejected_count ?? 0} rejected</span>
                            <span>{b.row_count ?? 0} total rows</span>
                            {b.actor && <span>by {b.actor}</span>}
                            <span>{formatTimestamp(b.created_at)}</span>
                          </div>
                        </div>

                        {isCommitted && (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => setConfirmRollbackBatch(b)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-[#FF7369]/35 bg-[#3D2222] px-3 py-1.5 text-xs font-semibold text-[#FF7369] transition hover:bg-[#4A2727] disabled:opacity-50"
                          >
                            {isBusy ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <RotateCcw className="h-3.5 w-3.5" />
                            )}
                            <span>Roll back</span>
                          </button>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Rollback Confirmation Dialog Overlay */}
        {confirmRollbackBatch && (
          <div
            className="absolute inset-0 z-20 flex items-center justify-center bg-[#121212]/80 p-5 backdrop-blur-xs"
            role="alertdialog"
            aria-modal="true"
            aria-labelledby="rollback-confirm-title"
          >
            <div className="w-full max-w-md rounded-2xl border border-[#FF7369]/35 bg-[#202020] p-5 shadow-2xl">
              <div className="flex items-start gap-3">
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[#FF7369]/35 bg-[#3D2222] text-[#FF7369]">
                  <RotateCcw className="h-4 w-4" />
                </span>
                <div className="min-w-0 flex-1">
                  <h3 id="rollback-confirm-title" className="text-sm font-semibold text-[#F0F0EF]">
                    Roll back import batch?
                  </h3>
                  <p className="mt-1.5 text-xs text-[#E6E6E5]">
                    This removes the {confirmRollbackBatch.accepted_count ?? 0} entries this import added.
                  </p>
                  <p className="mt-1 font-mono text-[11px] text-[#9B9A97]">
                    {confirmRollbackBatch.filename || confirmRollbackBatch.batch_id}
                  </p>
                </div>
              </div>

              <div className="mt-5 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmRollbackBatch(null)}
                  disabled={Boolean(rollbackBusyId)}
                  className="rounded-lg border border-white/[0.12] bg-[#252525] px-3.5 py-1.5 text-xs font-semibold text-[#E6E6E5] hover:bg-[#2F2F2F] disabled:opacity-50"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleConfirmRollback}
                  disabled={Boolean(rollbackBusyId)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#FF7369] px-3.5 py-1.5 text-xs font-semibold text-[#141414] transition hover:bg-[#FF8A80] disabled:opacity-50"
                >
                  {rollbackBusyId ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RotateCcw className="h-3.5 w-3.5" />
                  )}
                  <span>Confirm roll back</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )

  return typeof document !== 'undefined'
    ? createPortal(drawerContent, document.body)
    : drawerContent
}
