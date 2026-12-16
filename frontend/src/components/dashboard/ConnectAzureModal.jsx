import React, { useEffect, useState } from 'react'
import {
  AlertTriangle,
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

const AZURE_STEP_1_CMD =
  'az ad sp create-for-rbac --name sp-aispm-readonly --role Reader --scopes /subscriptions/<SUBSCRIPTION_ID>'

const AZURE_STEP_2_ENV = `# .env (Read-Only Azure Connector Plane)
CONNECTOR_TENANT_ID=<TENANT_ID>
CONNECTOR_CLIENT_ID=<APP_ID>
CONNECTOR_CLIENT_SECRET=<PASSWORD>
CONNECTOR_CLIENT_SECRET_EXPIRES=<ISO_EXPIRY_DATE>
CONNECTOR_SUBSCRIPTION_ID=<SUBSCRIPTION_ID>`

const AZURE_STEP_3_CLI = `pip install azure-aispm
aispm verify-identity --cloud azure
aispm scan --cloud azure --fail-on CRITICAL
aispm serve --open-browser`

const GCP_STEP_1_CMD = `gcloud iam service-accounts create sa-aispm-reader --project=<GCP_PROJECT_ID>
# Grant read-only roles (asset, aiplatform, discoveryengine, run, compute.network, logging, apikeys, orgpolicy)
gcloud iam service-accounts keys list --iam-account=sa-aispm-reader@<GCP_PROJECT_ID>.iam.gserviceaccount.com --managed-by=user`

const GCP_STEP_2_CMD = `gcloud iam workload-identity-pools create aispm-entra-pool --location=global --project=<GCP_PROJECT_ID>
gcloud iam workload-identity-pools providers create-oidc entra-oidc --location=global --workload-identity-pool=aispm-entra-pool --issuer-uri="https://sts.windows.net/<ENTRA_TENANT_ID>/" --allowed-audiences="api://<ENTRA_CLIENT_ID>" --attribute-mapping="google.subject=assertion.sub"`

const GCP_STEP_3_ENV = `# .env (Keyless Entra -> GCP Workload Identity Federation)
GCP_PROJECT_IDS=<GCP_PROJECT_ID>
GCP_WIF_AUDIENCE=//iam.googleapis.com/projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/aispm-entra-pool/providers/entra-oidc
GCP_READER_SA=sa-aispm-reader@<GCP_PROJECT_ID>.iam.gserviceaccount.com
GCP_AUTH_MODE=wif_entra

aispm verify-identity --cloud all
aispm scan --cloud all --fail-on CRITICAL`

const FALLBACK_ABOVE_READER_BOUNDARIES = [
  {
    surface: 'Copilot Studio / Power Platform / Agent 365',
    cloud: 'azure',
    required_permission: 'Power Platform / M365 Admin API',
    reader_boundary: 'Outside ARM Reader scope; not queried by Reader SP.',
  },
  {
    surface: 'Microsoft Purview DSPM for AI (data-plane)',
    cloud: 'azure',
    required_permission: 'Purview Data Reader',
    reader_boundary: 'ARM Microsoft.Purview/accounts posture is read; data-plane DSPM classification is not.',
  },
  {
    surface: 'GKE Pod & Container Runtime Inspection',
    cloud: 'gcp',
    required_permission: 'In-cluster Kubernetes RBAC',
    reader_boundary: 'Control-plane GKE clusters are inventoried via Cloud Asset Inventory; pods require k8s RBAC.',
  },
  {
    surface: 'Gemini for Google Workspace',
    cloud: 'gcp',
    required_permission: 'Google Workspace Admin SDK',
    reader_boundary: 'Outside GCP IAM Viewer scope; requires Workspace domain delegation.',
  },
]

const AWS_STEP_1_CFN = `# aispm-reader-role.yaml  (read-only; no write actions, no S3 object reads)
AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  AispmPrincipalArn: { Type: String, Description: ARN of the principal/account that runs the connector }
  ExternalId: { Type: String, NoEcho: true, MinLength: 16, Description: Secret shared with the connector (confused-deputy protection) }
Resources:
  AispmReaderRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: AISPMReader
      MaxSessionDuration: 3600
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: { AWS: !Ref AispmPrincipalArn }
            Action: sts:AssumeRole
            Condition: { StringEquals: { 'sts:ExternalId': !Ref ExternalId } }
      Policies:
        - PolicyName: AispmReadOnlyDiscovery
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Resource: '*'
                Action:
                  - lambda:ListFunctions
                  - lambda:ListTags
                  - lambda:GetFunctionUrlConfig
                  - bedrock:List*
                  - bedrock:Get*
                  - sagemaker:List*
                  - sagemaker:Describe*
                  - bedrock-agentcore:List*
                  - bedrock-agentcore:Get*
                  - sagemaker:Search
                  - sagemaker:QueryLineage
                  - comprehend:List*
                  - comprehend:Describe*
                  - rekognition:Describe*
                  - rekognition:List*
                  - textract:List*
                  - textract:Get*
                  - transcribe:List*
                  - translate:List*
                  - polly:List*
                  - lex:List*
                  - lex:Describe*
                  - kendra:List*
                  - kendra:Describe*
                  - personalize:List*
                  - personalize:Describe*
                  - frauddetector:Get*
                  - frauddetector:Describe*
                  - ec2:Describe*
                  - ecs:List*
                  - ecs:Describe*
                  - eks:List*
                  - eks:Describe*
                  - s3:ListAllMyBuckets
                  - s3:GetBucketLocation
                  - s3:GetBucketEncryption
                  - s3:GetBucketTagging
                  - logs:DescribeLogGroups
                  - logs:FilterLogEvents
                  - cloudtrail:DescribeTrails
                  - cloudtrail:GetTrailStatus
                  - cloudtrail:LookupEvents
                  - route53resolver:List*
                  - network-firewall:List*
                  - network-firewall:Describe*
                  - iam:GetRole
                  - iam:ListAttachedRolePolicies
                  - iam:SimulatePrincipalPolicy
                  - sts:GetCallerIdentity`

const AWS_STEP_2_CMD = `aws cloudformation deploy --stack-name aispm-reader --template-file aispm-reader-role.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides AispmPrincipalArn=<CONNECTOR_PRINCIPAL_ARN> ExternalId=<RANDOM_16+_CHAR_SECRET>`

const AWS_STEP_3_ENV = `# .env (STS AssumeRole: no access keys are stored)
AWS_REGIONS=us-east-1,us-west-2
AWS_ROLE_ARN=arn:aws:iam::<TARGET_ACCOUNT_ID>:role/AISPMReader
AWS_EXTERNAL_ID=<RANDOM_16+_CHAR_SECRET>
# Optional: AWS_PROFILE=<sso-profile>   (IAM Identity Center / SSO)

aispm verify-identity --cloud aws
aispm scan --cloud aws --fail-on CRITICAL`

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
  const [cloudTab, setCloudTab] = useState('azure')
  const [capabilities, setCapabilities] = useState(null)

  useEffect(() => {
    if (!open) return
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  useEffect(() => {
    if (!open) return
    let cancelled = false
    fetch('/api/capabilities')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled && data) setCapabilities(data)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [open])

  if (!open) return null

  const aboveReaderBoundaries =
    Array.isArray(capabilities?.out_of_scope_above_reader) &&
    capabilities.out_of_scope_above_reader.length > 0
      ? capabilities.out_of_scope_above_reader
      : FALLBACK_ABOVE_READER_BOUNDARIES

  const handleCopy = (id, text) => {
    navigator.clipboard?.writeText(text)
    setCopiedId(id)
    window.setTimeout(() => setCopiedId(''), 1800)
  }

  const azId = posture?.identity || null
  const azReaderOk = Boolean(azId?.is_least_privilege_reader)
  const dataplaneEnabled = Boolean(posture?.foundry_posture?.dataplane_opt_in_enabled)
  const secretExpiresAt = azId?.secret_expires_at || null
  const secretDays = typeof azId?.secret_days_remaining === 'number' ? azId.secret_days_remaining : null

  const gcpAuth = posture?.gcp_posture?.auth || posture?.gcp_identity || null
  const gcpEnabled = Boolean(posture?.gcp_posture?.enabled)
  const gcpZeroKeys = (gcpAuth?.user_managed_sa_keys_count ?? 0) === 0
  const gcpReaderOk = Boolean(gcpAuth?.is_least_privilege_reader && gcpAuth?.zero_write_permissions_verified)

  const awsAuth = posture?.aws_posture?.auth || posture?.aws_identity || null
  const awsEnabled = Boolean(posture?.aws_posture?.enabled)
  const awsReaderOk = Boolean(awsAuth?.is_least_privilege_reader && awsAuth?.zero_write_permissions_verified)
  const awsStaticKeys = Boolean(awsAuth?.uses_static_keys)

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#121212]/75 p-4 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Connect cloud"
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
                  <Lock className="h-3 w-3" /> Read-Only Multi-Cloud Onboarding
                </span>
                <span className="font-mono text-[10.5px] text-[#9B9A97]">
                  Azure Reader · GCP Keyless WIF · AWS AssumeRole
                </span>
              </div>
              <h2 className="mt-1.5 text-base font-semibold text-[#F0F0EF]">
                Connect cloud
              </h2>
              <p className="mt-0.5 text-xs text-[#9B9A97]">
                Audit Azure (Foundry, AML models/jobs, Cognitive, Purview/Bot/Logic/Databricks/Synapse/ACI, APIM AI policies, Defender/Sentinel, Cost, Policy, VNet/NSGs), GCP (Vertex, Discovery Engine, Cloud Run/Functions, Container Analysis CVEs, Billing, GKE control plane, Audit Logs), and AWS (Bedrock, SageMaker, Lambda, CloudTrail, VPC Flow Logs) with zero write permissions.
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

        {/* Live Multi-Cloud Auth Status */}
        <div className="mt-4 rounded-xl border border-white/[0.08] bg-[#161616] p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs">
              <span
                className={`h-2 w-2 rounded-full ${
                  runtimeMode === 'demo' ? 'bg-[#FFA344]' : 'bg-[#4DAB9A]'
                }`}
              />
              <span className="font-semibold text-[#F0F0EF]">
                {runtimeMode === 'demo' ? 'Active mode: Demo Replay ($0/day)' : 'Active mode: Live Multi-Cloud'}
              </span>
            </div>

            {(onSwitchMode || onRunScan) && (
              <div className="flex flex-wrap items-center gap-2">
                {onSwitchMode && (
                  <button
                    type="button"
                    disabled={switchingMode}
                    onClick={() => onSwitchMode(runtimeMode === 'demo' ? 'live' : 'demo')}
                    className="rounded-lg border border-white/[0.12] bg-[#252525] px-2.5 py-1 text-[11px] font-semibold text-[#E6E6E5] transition hover:bg-[#2F2F2F] disabled:opacity-50"
                  >
                    {switchingMode
                      ? 'Switching…'
                      : runtimeMode === 'demo'
                        ? 'Switch to Live'
                        : 'Switch to Demo ($0/day)'}
                  </button>
                )}
                {onRunScan && (
                  <button
                    type="button"
                    disabled={scanning}
                    onClick={onRunScan}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-[#E6E6E5] px-2.5 py-1 text-[11px] font-semibold text-[#191919] transition hover:bg-[#F2F2F0] disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3 w-3 ${scanning ? 'animate-spin' : ''}`} />
                    <span>{scanning ? 'Crawling…' : runtimeMode === 'demo' ? 'Replay Scan' : 'Crawl Now'}</span>
                  </button>
                )}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {/* Azure Auth Card */}
            <div className="rounded-lg border border-white/[0.08] bg-[#202020] p-2.5 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[#F0F0EF]">Azure Identity</span>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                    azReaderOk
                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                      : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                  }`}
                >
                  <CheckCircle2 className="h-3 w-3" />
                  {azReaderOk ? 'Reader Verified' : 'Pending'}
                </span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-[#9B9A97]">
                Sub: {posture?.subscription_id?.slice(0, 13) || '—'}… · {azId?.credential_type || 'client_secret'}
              </div>
              <div className="mt-1 font-mono text-[10px]">
                {secretExpiresAt ? (
                  <span className={secretDays !== null && secretDays <= 30 ? 'text-[#FFA344]' : 'text-[#4DAB9A]'}>
                    Secret expires: {secretExpiresAt.slice(0, 10)}
                    {secretDays !== null ? ` (${secretDays}d left)` : ''}
                  </span>
                ) : (
                  <span className="text-[#9B9A97]">Secret expiry: not set</span>
                )}
              </div>
            </div>

            {/* GCP Auth Card */}
            <div className="rounded-lg border border-white/[0.08] bg-[#202020] p-2.5 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[#F0F0EF]">GCP WIF Identity</span>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                    gcpEnabled && gcpReaderOk
                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                      : gcpEnabled
                        ? 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                        : 'border-white/[0.12] bg-[#252525] text-[#9B9A97]'
                  }`}
                >
                  <CheckCircle2 className="h-3 w-3" />
                  {gcpEnabled ? (gcpReaderOk ? 'WIF Verified' : 'Check Pending') : 'Not Configured'}
                </span>
              </div>
              <div className="mt-1 truncate font-mono text-[10px] text-[#9B9A97]">
                {gcpAuth?.reader_sa || 'Set GCP_PROJECT_IDS + GCP_READER_SA'}
              </div>
              <div className="mt-1 font-mono text-[10px] text-[#4DAB9A]">
                {gcpEnabled
                  ? `${gcpAuth?.auth_mode || 'wif_entra'} · ${gcpZeroKeys ? '0 SA keys (keyless)' : `${gcpAuth?.user_managed_sa_keys_count} SA keys!`}`
                  : 'Zero SA JSON keys required'}
              </div>
            </div>

            {/* AWS Auth Card */}
            <div className="rounded-lg border border-white/[0.08] bg-[#202020] p-2.5 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[#F0F0EF]">AWS STS Identity</span>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                    awsEnabled && awsReaderOk
                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                      : awsEnabled
                        ? 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                        : 'border-white/[0.12] bg-[#252525] text-[#9B9A97]'
                  }`}
                >
                  <CheckCircle2 className="h-3 w-3" />
                  {awsEnabled ? (awsReaderOk ? 'Read-Only Verified' : 'Check Pending') : 'Not Configured'}
                </span>
              </div>
              <div className="mt-1 truncate font-mono text-[10px] text-[#9B9A97]">
                {awsAuth?.caller_arn || 'Set AWS_REGIONS (+ AWS_ROLE_ARN and AWS_EXTERNAL_ID)'}
              </div>
              <div className={`mt-1 font-mono text-[10px] ${awsStaticKeys ? 'text-[#FFA344]' : 'text-[#4DAB9A]'}`}>
                {awsEnabled
                  ? `${awsAuth?.credential_type || 'default chain'} · ${awsStaticKeys ? 'static keys detected, prefer SSO/AssumeRole' : 'no static keys'}`
                  : 'STS AssumeRole + ExternalId, no stored keys'}
              </div>
            </div>
          </div>

          {azId?.recommended_auth_note && (
            <div className="flex items-start gap-2 rounded-lg border border-[#529CCA]/25 bg-[#1B252E] px-2.5 py-2 text-[10.5px] text-[#E6E6E5]">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#529CCA]" />
              <span>{azId.recommended_auth_note}</span>
            </div>
          )}
        </div>

        {/* Cloud Onboarding Tabs */}
        <div className="studio-well mt-4 inline-flex items-center gap-1 rounded-xl p-1">
          <button
            type="button"
            onClick={() => setCloudTab('azure')}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              cloudTab === 'azure' ? 'bg-[#343433] text-[#F0F0EF]' : 'text-[#9B9A97] hover:text-[#E6E6E5]'
            }`}
          >
            Azure (Reader SP)
          </button>
          <button
            type="button"
            onClick={() => setCloudTab('gcp')}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              cloudTab === 'gcp' ? 'bg-[#343433] text-[#F0F0EF]' : 'text-[#9B9A97] hover:text-[#E6E6E5]'
            }`}
          >
            GCP (Keyless Entra WIF)
          </button>
          <button
            type="button"
            onClick={() => setCloudTab('aws')}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              cloudTab === 'aws' ? 'bg-[#343433] text-[#F0F0EF]' : 'text-[#9B9A97] hover:text-[#E6E6E5]'
            }`}
          >
            AWS (AssumeRole)
          </button>
        </div>

        {/* Tab 1: Azure Setup */}
        {cloudTab === 'azure' && (
          <div className="mt-3 space-y-3">
            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <KeyRound className="h-3.5 w-3.5 text-[#FFA344]" />
                  <span>1. Create a scoped Reader Service Principal</span>
                </div>
                <CopyButton id="az1" text={AZURE_STEP_1_CMD} copiedId={copiedId} onCopy={handleCopy} />
              </div>
              <p className="mt-1 text-[11px] text-[#9B9A97]">
                Uses Azure built-in <code className="text-[#E6E6E5]">Reader</code> role (
                <code className="text-[#E6E6E5]">acdd72a7-3385-48ef-bd42-f606fba81ae7</code>) so secrets, storage blobs, and write operations remain blocked.
              </p>
              <pre className="mt-2 whitespace-pre-wrap break-all rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                {AZURE_STEP_1_CMD}
              </pre>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <ShieldCheck className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>2. Set isolated CONNECTOR_* credentials (no az login fallback)</span>
                </div>
                <CopyButton id="az2" text={AZURE_STEP_2_ENV} copiedId={copiedId} onCopy={handleCopy} />
              </div>
              <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                {AZURE_STEP_2_ENV}
              </pre>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <Terminal className="h-3.5 w-3.5 text-[#4DAB9A]" />
                  <span>3. Verify Reader boundary and launch Studio or CI gate</span>
                </div>
                <CopyButton id="az3" text={AZURE_STEP_3_CLI} copiedId={copiedId} onCopy={handleCopy} />
              </div>
              <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                {AZURE_STEP_3_CLI}
              </pre>
            </div>

            <div className="rounded-xl border border-[#529CCA]/25 bg-[#1B252E] p-3 text-[11px] leading-relaxed text-[#E6E6E5]">
              <span className="font-semibold text-[#529CCA]">Optional Foundry Agent Data-Plane:</span>{' '}
              Default <code className="text-[#F0F0EF]">Reader</code> mode inventories Foundry accounts and projects with{' '}
              <code className="text-[#F0F0EF]">DataActions: []</code>. Listing Foundry agents requires explicit opt-in via{' '}
              <code className="text-[#F0F0EF]">CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1</code> (currently{' '}
              <span className="font-mono font-semibold text-[#F0F0EF]">
                {dataplaneEnabled ? 'enabled' : 'disabled by default'}
              </span>
              ).
            </div>
          </div>
        )}

        {/* Tab 2: GCP Keyless WIF Setup */}
        {cloudTab === 'gcp' && (
          <div className="mt-3 space-y-3">
            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <KeyRound className="h-3.5 w-3.5 text-[#4DAB9A]" />
                  <span>1. Create read-only GCP Service Account (zero SA keys)</span>
                </div>
                <CopyButton id="gcp1" text={GCP_STEP_1_CMD} copiedId={copiedId} onCopy={handleCopy} />
              </div>
              <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                {GCP_STEP_1_CMD}
              </pre>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <ShieldCheck className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>2. Configure Workload Identity Federation trusting Entra ID</span>
                </div>
                <CopyButton id="gcp2" text={GCP_STEP_2_CMD} copiedId={copiedId} onCopy={handleCopy} />
              </div>
              <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                {GCP_STEP_2_CMD}
              </pre>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <Terminal className="h-3.5 w-3.5 text-[#FFA344]" />
                  <span>3. Export GCP WIF variables and run multi-cloud verification</span>
                </div>
                <CopyButton id="gcp3" text={GCP_STEP_3_ENV} copiedId={copiedId} onCopy={handleCopy} />
              </div>
              <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                {GCP_STEP_3_ENV}
              </pre>
            </div>

            <div className="rounded-xl border border-[#4DAB9A]/25 bg-[#1B2825] p-3 text-[11px] leading-relaxed text-[#E6E6E5]">
              <span className="font-semibold text-[#4DAB9A]">Zero-Key Guarantee:</span>{' '}
              The connector exchanges short-lived Entra OIDC tokens via Google STS (<code className="text-[#F0F0EF]">sts.googleapis.com</code>) to impersonate <code className="text-[#F0F0EF]">sa-aispm-reader</code> — never creating or storing GCP Service Account JSON keys, and verifying zero write permissions via <code className="text-[#F0F0EF]">testIamPermissions</code>.
            </div>
          </div>
        )}

        {/* Tab 3: AWS STS AssumeRole Setup */}
        {cloudTab === 'aws' && (
          <div className="mt-3 space-y-3">
            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <KeyRound className="h-3.5 w-3.5 text-[#FFA344]" />
                  <span>1. Create the read-only role (CloudFormation)</span>
                </div>
                <CopyButton id="aws1" text={AWS_STEP_1_CFN} copiedId={copiedId} onCopy={handleCopy} />
              </div>
              <pre className="mt-2 max-h-64 overflow-y-auto whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                {AWS_STEP_1_CFN}
              </pre>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <ShieldCheck className="h-3.5 w-3.5 text-[#529CCA]" />
                  <span>2. Deploy it in the target account with a secret ExternalId</span>
                </div>
                <CopyButton id="aws2" text={AWS_STEP_2_CMD} copiedId={copiedId} onCopy={handleCopy} />
              </div>
              <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                {AWS_STEP_2_CMD}
              </pre>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#252525] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#F0F0EF]">
                  <Terminal className="h-3.5 w-3.5 text-[#FFA344]" />
                  <span>3. Point the connector at the role and verify</span>
                </div>
                <CopyButton id="aws3" text={AWS_STEP_3_ENV} copiedId={copiedId} onCopy={handleCopy} />
              </div>
              <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#141414] p-2.5 font-mono text-[11px] leading-relaxed text-[#E6E6E5]">
                {AWS_STEP_3_ENV}
              </pre>
            </div>

            <div className="rounded-xl border border-[#4DAB9A]/25 bg-[#1B2825] p-3 text-[11px] leading-relaxed text-[#E6E6E5]">
              <span className="font-semibold text-[#4DAB9A]">Read-only guarantee:</span>{' '}
              The connector assumes this role via STS with a required ExternalId, never creates or stores access keys, reads S3 metadata only
              (never objects), records environment variable <em>names</em> but never values, and proves zero write permissions with{' '}
              <code className="text-[#F0F0EF]">iam:SimulatePrincipalPolicy</code>. If a permission is missing, that surface is reported as
              partial coverage, never as clean.
            </div>
          </div>
        )}

        {/* Explicit Above-Reader Boundaries */}
        <div className="mt-4 rounded-xl border border-[#FFA344]/25 bg-[#241E19] p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-[#FFA344]">
              <Lock className="h-3.5 w-3.5" />
              <span>Explicit Above-Reader Boundaries (Not Queried Without Elevated Roles)</span>
            </div>
            <span className="font-mono text-[10px] text-[#9B9A97]">
              {capabilities?.out_of_scope_above_reader ? 'Live /api/capabilities' : 'Reader boundary spec'}
            </span>
          </div>
          <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
            {aboveReaderBoundaries.map((item, idx) => (
              <div
                key={item.surface || idx}
                className="rounded-lg border border-white/[0.06] bg-[#161616] p-2.5 text-[11px]"
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span className="font-semibold text-[#F0F0EF]">{item.surface}</span>
                  <span className="rounded border border-white/[0.08] bg-[#252525] px-1.5 py-0.5 font-mono text-[9.5px] uppercase text-[#9B9A97]">
                    {item.cloud || 'multi'}
                  </span>
                </div>
                <div className="mt-1 font-mono text-[10px] text-[#FFA344]">
                  Requires: {item.required_permission}
                </div>
                <p className="mt-0.5 text-[10.5px] leading-snug text-[#9B9A97]">
                  {item.reader_boundary}
                </p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
