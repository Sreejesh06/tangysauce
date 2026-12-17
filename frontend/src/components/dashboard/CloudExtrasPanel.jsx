import React from 'react'
import { FileCode2, Gauge, Plug, ShieldAlert, Wallet } from 'lucide-react'
import { SectionCard, StatusPill } from '../shared/ui'
import { formatEnumLabel } from '../../utils/postureAdapter'

const count = (v) => (Array.isArray(v) ? v.length : typeof v === 'number' ? v : 0)
const scalars = (obj) => Object.entries(obj || {}).filter(([, v]) => ['string', 'number', 'boolean'].includes(typeof v))

function formatScalar(v) {
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (typeof v === 'string' && /^[a-z0-9]+_[a-z0-9_]+$/i.test(v)) return formatEnumLabel(v)
  return String(v)
}

function KeyVals({ obj, empty }) {
  const rows = scalars(obj)
  if (!rows.length) return <p className="text-xs text-[#6E6D6A]">{empty}</p>
  return (
    <dl className="space-y-1.5">
      {rows.map(([k, v]) => (
        <div key={k} className="flex justify-between gap-3 text-xs">
          <dt className="text-[#9B9A97]">{formatEnumLabel(k)}</dt>
          <dd className="text-right font-mono text-[#E6E6E5]">{formatScalar(v)}</dd>
        </div>
      ))}
    </dl>
  )
}

/* Harmonised extras shown under the AWS and GCP posture tabs: same four cards for both clouds, honest when data is absent. */
export default function CloudExtrasPanel({ cloud, data }) {
  if (!data) return null
  const iac = data.iac || {}
  const managed = count(iac.managed)
  const unmanaged = count(iac.unmanaged)
  const unverified = count(iac.unverified)
  const unmanagedList = Array.isArray(iac.unmanaged) ? iac.unmanaged : []
  const hasIac = managed + unmanaged + unverified > 0 || iac.declared_count != null
  const findings = Array.isArray(data.enforcement_findings) ? data.enforcement_findings : []
  const metrics = data.metrics || {}
  const metricSeries = count(metrics.series) || Object.keys(metrics.by_workload || {}).length
  const integrations = data.integrations || {}

  return (
    <div className="space-y-4" data-testid={`${cloud}-extras`}>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <SectionCard
          title="Infrastructure-as-code cross-check"
          icon={FileCode2}
          right={!hasIac && <StatusPill state="unknown" label="No IaC scanned" />}
        >
          {hasIac ? (
            <div className="space-y-2 text-xs">
              <div className="flex flex-wrap gap-2">
                <StatusPill state="on" label={`${managed} managed`} />
                <StatusPill state={unmanaged ? 'off' : 'on'} label={`${unmanaged} unmanaged`} />
                <StatusPill state="unknown" label={`${unverified} unverified`} />
              </div>
              <p className="text-[#9B9A97]">
                Unmanaged = running AI resource with no matching declaration. Unverified = declared with an interpolated name, so it is never called shadow.
              </p>
              {unmanagedList.length > 0 && (
                <p className="text-[#E6E6E5]">
                  Unmanaged:{' '}
                  {unmanagedList
                    .map((u) => (typeof u === 'object' && u ? u.name || u.id || String(u) : String(u)))
                    .slice(0, 8)
                    .join(', ')}
                </p>
              )}
            </div>
          ) : (
            <p className="text-xs text-[#6E6D6A]">
              Set the IaC paths for this cloud to compare running resources with Terraform declarations (names only are read).
            </p>
          )}
        </SectionCard>

        <SectionCard
          title="Enforcement findings"
          icon={ShieldAlert}
          right={<StatusPill state={findings.length ? 'off' : 'on'} label={`${findings.length}`} />}
        >
          {findings.length ? (
            <ul className="space-y-1.5">
              {findings.slice(0, 8).map((f, i) => (
                <li key={i} className="text-xs text-[#E6E6E5]">
                  <span className="font-mono text-[#FFA344]">{f.rule || f.rule_id}</span>{' '}
                  {f.title || f.summary || f.detail || ''}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-[#6E6D6A]">No account/project-level enforcement gaps in this scan.</p>
          )}
        </SectionCard>

        {cloud === 'gcp' && (
          <SectionCard title="Billing budget" icon={Wallet}>
            <KeyVals
              obj={data.billing}
              empty="Billing data not collected (Cloud Billing API disabled or not permitted)."
            />
          </SectionCard>
        )}

        <SectionCard
          title="Usage metrics"
          icon={Gauge}
          right={
            <StatusPill
              state={metricSeries ? 'on' : 'silent'}
              label={metricSeries ? `${metricSeries} series` : 'None'}
            />
          }
        >
          {metricSeries ? (
            <p className="text-xs text-[#E6E6E5]">
              Aggregates only (total, median, max): no request content is read.
            </p>
          ) : (
            <p className="text-xs text-[#6E6D6A]">
              No usage metrics were returned. This means no traffic or no access, not that the workload is unused.
            </p>
          )}
        </SectionCard>

        <SectionCard title="CNAPP / SIEM & telemetry assurance" icon={Plug} className="lg:col-span-2">
          {Object.keys(integrations).length ? (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <KeyVals obj={integrations} empty="" />
              {Array.isArray(integrations.telemetry_assurance) && integrations.telemetry_assurance.length > 0 && (
                <ul className="space-y-1">
                  {integrations.telemetry_assurance.slice(0, 8).map((t, i) => (
                    <li key={i} className="flex items-center justify-between gap-2 text-xs">
                      <span className="text-[#E6E6E5]">{formatEnumLabel(t.control || t.name || t.check)}</span>
                      <StatusPill
                        state={t.state === 'verified' ? 'on' : t.state === 'not_deployed' ? 'off' : 'unknown'}
                        label={formatEnumLabel(t.state || 'unknown')}
                      />
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : (
            <p className="text-xs text-[#6E6D6A]">
              No CNAPP/SIEM adapter configured: alert webhook and cross-checks stand by in dry-run.
            </p>
          )}
        </SectionCard>
      </div>
    </div>
  )
}
