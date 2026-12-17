import React, { useEffect, useRef, useState } from 'react'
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
import { CloudBadge, StatusPill } from '../shared/ui'
import { formatEnumLabel } from '../../utils/postureAdapter'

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
    surface: 'Microsoft Copilot Studio, Power Platform & Agent 365 (Opt-In)',
    cloud: 'azure',
    opt_in_env_var: 'CONNECTOR_ENABLE_POWER_PLATFORM',
    required_permission:
      'Power Platform reader, per-environment Dataverse read-only app user, and Graph CopilotPackages.Read.All / AgentIdentity.Read.All',
    reader_boundary:
      'Above ARM Reader (DataActions: []); disabled by default and enabled via CONNECTOR_ENABLE_POWER_PLATFORM=1. Power Automate admin flows remain unsupported.',
  },
  {
    surface: 'Microsoft Purview DSPM for AI & AI Interaction Audit (Opt-In)',
    cloud: 'azure',
    opt_in_env_var: 'CONNECTOR_ENABLE_PURVIEW_AI',
    required_permission:
      'Graph AuditLogsQuery.Read.All, InformationProtectionPolicy.Read.All, SecurityAlert.Read.All; optional Purview Data Reader',
    reader_boundary:
      'ARM Reader discovers Microsoft.Purview/accounts posture only. AI interaction audit, sensitivity labels, and DLP alerts require CONNECTOR_ENABLE_PURVIEW_AI=1.',
  },
  {
    surface: 'GKE Pod & In-Cluster Workload Inspection',
    cloud: 'gcp',
    required_permission: 'In-cluster Kubernetes RBAC (pods/deployments viewer)',
    reader_boundary:
      'Cloud Asset Inventory Viewer discovers GKE control-plane clusters only; pod specs require in-cluster k8s RBAC.',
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
        Version: '2010-10-17'
        Statement:
          - Effect: Allow
            Principal: { AWS: !Ref AispmPrincipalArn }
            Action: sts:AssumeRole
            Condition: { StringEquals: { 'sts:ExternalId': !Ref ExternalId } }
      Policies:
        - PolicyName: AispmReadOnlyDiscovery
          PolicyDocument:
            Version: '2010-10-17'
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

const AWS_STEP_2_CMD = `aws cloudformation deploy --stack-name aispm-reader --template-file aispm-reader-role.yaml \\
  --capabilities CAPABILITY_NAMED_IAM \\
  --parameter-overrides AispmPrincipalArn=<CONNECTOR_PRINCIPAL_ARN> ExternalId=<RANDOM_16+_CHAR_SECRET>`

const AWS_STEP_3_ENV = `# .env (STS AssumeRole: no access keys are stored)
AWS_REGIONS=us-east-1,us-west-2
AWS_ROLE_ARN=arn:aws:iam::<TARGET_ACCOUNT_ID>:role/AISPMReader
AWS_EXTERNAL_ID=<RANDOM_16+_CHAR_SECRET>
# Optional: AWS_PROFILE=<sso-profile>   (IAM Identity Center / SSO)

aispm verify-identity --cloud aws
aispm scan --cloud aws --fail-on CRITICAL`

const CREDENTIAL_LABELS = {
  assume_role_external_id: 'AssumeRole External ID',
  assume_role: 'STS AssumeRole',
  client_secret: 'Client Secret SP',
  managed_identity: 'Managed Identity',
  wif_entra: 'Keyless Entra WIF',
  default_chain: 'Default Credential Chain',
  'default chain': 'Default Credential Chain',
}

function formatCredentialLabel(raw) {
  if (!raw) return 'Read-Only Identity'
  const key = String(raw).trim().toLowerCase()
  return CREDENTIAL_LABELS[key] || formatEnumLabel(raw)
}

function formatCompactIdentifier(value, maxLen = 28) {
  const s = String(value || '').trim()
  if (!s) return '—'
  if (s.length <= maxLen) return s
  // For AWS ARNs, prefer showing account + role/resource tail cleanly
  if (s.startsWith('arn:aws:')) {
    const parts = s.split(':')
    const acct = parts[4] || ''
    const resource = parts.slice(5).join(':')
    const tail = resource.split('/').slice(-2).join('/')
    const compact = acct ? `${acct} · ${tail}` : tail
    if (compact.length <= maxLen + 6) return compact
  }
  const head = Math.max(6, Math.floor((maxLen - 1) * 0.55))
  const tail = Math.max(4, maxLen - 1 - head)
  return `${s.slice(0, head)}…${s.slice(-tail)}`
}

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
  const copyTimerRef = useRef(null)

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
    const controller = new AbortController()
    fetch('/api/capabilities', { signal: controller.signal })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!controller.signal.aborted && data) setCapabilities(data)
      })
      .catch(() => {})
    return () => {
      controller.abort()
    }
  }, [open, runtimeMode, posture?.scanned_at])

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        window.clearTimeout(copyTimerRef.current)
        copyTimerRef.current = null
      }
    }
  }, [])

  if (!open) return null

  const aboveReaderBoundaries =
    Array.isArray(capabilities?.out_of_scope_above_reader) &&
    capabilities.out_of_scope_above_reader.length > 0
      ? capabilities.out_of_scope_above_reader
      : FALLBACK_ABOVE_READER_BOUNDARIES

  const handleCopy = async (id, text) => {
    if (!text || !navigator.clipboard?.writeText) return
    try {
      await navigator.clipboard.writeText(text)
      setCopiedId(id)
      if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current)
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedId('')
        copyTimerRef.current = null
      }, 1800)
    } catch {
      // Clipboard API unavailable; do not show false confirmation
    }
  }

  const azId = posture?.identity || null
  const azReaderOk = Boolean(azId?.is_least_privilege_reader)
  const foundryEnabled = Boolean(posture?.foundry_posture?.dataplane_opt_in_enabled)
  const purviewSummary = posture?.purview_ai || posture?.security_ops_posture?.purview_ai || {}
  const purviewEnabled = Boolean(
    purviewSummary?.status &&
      !['disabled_by_default', 'disabled'].includes(String(purviewSummary.status).toLowerCase())
  )
  const ppSummary = posture?.security_ops_posture?.power_platform || {}
  const ppEnabled = Boolean(
    ppSummary?.status &&
      !['disabled_by_default', 'disabled'].includes(String(ppSummary.status).toLowerCase())
  )

  const optionalDataplanes =
    Array.isArray(capabilities?.optional_dataplanes) && capabilities.optional_dataplanes.length > 0
      ? capabilities.optional_dataplanes
      : [
          {
            name: 'Microsoft Foundry Agent Service Data Plane',
            env_var: 'CONNECTOR_ENABLE_FOUNDRY_DATAPLANE',
            enabled: foundryEnabled,
            scope: 'https://ai.azure.com/.default',
            rbac_tradeoff_note:
              'Inventories Foundry accounts/projects under Reader by default; listing agents requires CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1.',
          },
          {
            name: 'Microsoft Purview DSPM for AI & AI Interaction Audit',
            env_var: 'CONNECTOR_ENABLE_PURVIEW_AI',
            enabled: purviewEnabled,
            scope: 'Microsoft Graph AuditLogsQuery.Read.All, InformationProtectionPolicy.Read.All, SecurityAlert.Read.All',
            rbac_tradeoff_note:
              'Opt-in read-only Graph audit log search, sensitivity label lookup, Purview DLP/Insider Risk alerts, and Data Map datasources.',
          },
          {
            name: 'Microsoft Power Platform, Copilot Studio & Agent 365',
            env_var: 'CONNECTOR_ENABLE_POWER_PLATFORM',
            enabled: ppEnabled,
            scopes: [
              'https://api.powerplatform.com/.default',
              '{dataverse_url}/.default',
              'https://graph.microsoft.com/.default',
            ],
            rbac_tradeoff_note:
              'Opt-in Power Platform reader, per-environment Dataverse read-only app user, and Graph Copilot/Agent identity read scopes.',
          },
        ]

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
        className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-white/[0.10] bg-[#202020] p-5 shadow-2xl sm:p-6"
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
                  Azure Reader · AWS AssumeRole · GCP Keyless WIF
                </span>
              </div>
              <h2 className="mt-1.5 text-base font-semibold text-[#F0F0EF]">
                Connect cloud
              </h2>
              <p className="mt-0.5 text-xs text-[#9B9A97]">
                Audit Azure (Foundry, AML, Cognitive, Purview AI, Power Platform, DNS, Defender), AWS (Bedrock, SageMaker, Lambda, ECS/EKS/EC2, CloudTrail, VPC Flow), and GCP (Vertex, Discovery Engine, Cloud Run, SCC, Audit Logs) with zero write permissions.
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

        {/* Live Multi-Cloud Auth Status — Clean 3-column grid */}
        <div className="mt-4 space-y-3 rounded-xl border border-white/[0.08] bg-[#161616] p-3.5">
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

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            {/* Azure Auth Card */}
            <div
              onClick={() => setCloudTab('azure')}
              className={`cursor-pointer rounded-lg border p-2.5 text-[11px] transition ${
                cloudTab === 'azure'
                  ? 'border-[#529CCA]/45 bg-[#22272D]'
                  : 'border-white/[0.08] bg-[#202020] hover:border-white/[0.16]'
              }`}
            >
              <div className="flex items-center justify-between gap-1.5">
                <div className="flex items-center gap-1.5">
                  <CloudBadge cloud="azure" />
                  <span className="font-semibold text-[#F0F0EF]">Identity</span>
                </div>
                <span
                  className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[9.5px] font-semibold ${
                    azReaderOk
                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                      : 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                  }`}
                >
                  <CheckCircle2 className="h-2.5 w-2.5" />
                  {azReaderOk ? 'Verified' : 'Pending'}
                </span>
              </div>
              <div
                title={posture?.subscription_id || 'Subscription not set'}
                className="mt-1.5 truncate font-mono text-[10px] text-[#E6E6E5]"
              >
                Sub {formatCompactIdentifier(posture?.subscription_id, 18)}
              </div>
              <div className="mt-0.5 truncate text-[10px] text-[#9B9A97]">
                {formatCredentialLabel(azId?.credential_type || 'client_secret')}
              </div>
              <div className="mt-1 font-mono text-[10px]">
                {secretExpiresAt ? (
                  <span className={secretDays !== null && secretDays <= 30 ? 'text-[#FFA344]' : 'text-[#4DAB9A]'}>
                    Expires {secretExpiresAt.slice(0, 10)}
                    {secretDays !== null ? ` (${secretDays}d)` : ''}
                  </span>
                ) : (
                  <span className="text-[#9B9A97]">Secret expiry not set</span>
                )}
              </div>
            </div>

            {/* AWS Auth Card */}
            <div
              onClick={() => setCloudTab('aws')}
              className={`cursor-pointer rounded-lg border p-2.5 text-[11px] transition ${
                cloudTab === 'aws'
                  ? 'border-[#FFA344]/45 bg-[#2A221C]'
                  : 'border-white/[0.08] bg-[#202020] hover:border-white/[0.16]'
              }`}
            >
              <div className="flex items-center justify-between gap-1.5">
                <div className="flex items-center gap-1.5">
                  <CloudBadge cloud="aws" />
                  <span className="font-semibold text-[#F0F0EF]">STS</span>
                </div>
                <span
                  className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[9.5px] font-semibold ${
                    awsEnabled && awsReaderOk
                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                      : awsEnabled
                        ? 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                        : 'border-white/[0.12] bg-[#252525] text-[#9B9A97]'
                  }`}
                >
                  <CheckCircle2 className="h-2.5 w-2.5" />
                  {awsEnabled ? (awsReaderOk ? 'Read-Only' : 'Pending') : 'Unconfigured'}
                </span>
              </div>
              <div
                title={awsAuth?.caller_arn || 'Set AWS_REGIONS, AWS_ROLE_ARN, AWS_EXTERNAL_ID'}
                className="mt-1.5 truncate font-mono text-[10px] text-[#E6E6E5]"
              >
                {awsAuth?.caller_arn
                  ? formatCompactIdentifier(awsAuth.caller_arn, 24)
                  : 'Set AWS_ROLE_ARN'}
              </div>
              <div className="mt-0.5 truncate text-[10px] text-[#9B9A97]">
                {awsEnabled
                  ? formatCredentialLabel(awsAuth?.credential_type || awsAuth?.auth_mode || 'assume_role_external_id')
                  : 'AssumeRole External ID'}
              </div>
              <div className={`mt-1 font-mono text-[10px] ${awsStaticKeys ? 'text-[#FFA344]' : 'text-[#4DAB9A]'}`}>
                {awsEnabled
                  ? awsStaticKeys
                    ? 'Static keys detected'
                    : 'No static access keys'
                  : 'No stored access keys'}
              </div>
            </div>

            {/* GCP Auth Card */}
            <div
              onClick={() => setCloudTab('gcp')}
              className={`cursor-pointer rounded-lg border p-2.5 text-[11px] transition ${
                cloudTab === 'gcp'
                  ? 'border-[#4DAB9A]/45 bg-[#1D2824]'
                  : 'border-white/[0.08] bg-[#202020] hover:border-white/[0.16]'
              }`}
            >
              <div className="flex items-center justify-between gap-1.5">
                <div className="flex items-center gap-1.5">
                  <CloudBadge cloud="gcp" />
                  <span className="font-semibold text-[#F0F0EF]">WIF</span>
                </div>
                <span
                  className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[9.5px] font-semibold ${
                    gcpEnabled && gcpReaderOk
                      ? 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]'
                      : gcpEnabled
                        ? 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]'
                        : 'border-white/[0.12] bg-[#252525] text-[#9B9A97]'
                  }`}
                >
                  <CheckCircle2 className="h-2.5 w-2.5" />
                  {gcpEnabled ? (gcpReaderOk ? 'Verified' : 'Pending') : 'Unconfigured'}
                </span>
              </div>
              <div
                title={gcpAuth?.reader_sa || 'Set GCP_PROJECT_IDS + GCP_READER_SA'}
                className="mt-1.5 truncate font-mono text-[10px] text-[#E6E6E5]"
              >
                {gcpAuth?.reader_sa
                  ? formatCompactIdentifier(gcpAuth.reader_sa, 24)
                  : 'Set GCP_READER_SA'}
              </div>
              <div className="mt-0.5 truncate text-[10px] text-[#9B9A97]">
                {formatCredentialLabel(gcpAuth?.auth_mode || 'wif_entra')}
              </div>
              <div className="mt-1 font-mono text-[10px] text-[#4DAB9A]">
                {gcpEnabled
                  ? gcpZeroKeys
                    ? '0 SA keys (keyless)'
                    : `${gcpAuth?.user_managed_sa_keys_count} SA keys!`
                  : 'Zero SA JSON keys'}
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
            onClick={() => setCloudTab('aws')}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              cloudTab === 'aws' ? 'bg-[#343433] text-[#F0F0EF]' : 'text-[#9B9A97] hover:text-[#E6E6E5]'
            }`}
          >
            AWS (AssumeRole)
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

            {/* Opt-In Data-Plane Connectors (Foundry + Purview + Power Platform) */}
            <div className="rounded-xl border border-[#529CCA]/25 bg-[#1B252E] p-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[#529CCA]">
                  Optional Azure Data-Plane Connectors (Disabled by Default)
                </span>
                <span className="font-mono text-[10px] text-[#9B9A97]">
                  Preserves DataActions: [] until opted in
                </span>
              </div>
              <div className="space-y-2">
                {optionalDataplanes.map((dp, idx) => {
                  const scopeText = Array.isArray(dp.scopes)
                    ? dp.scopes.join(', ')
                    : dp.scope || ''
                  return (
                    <div
                      key={dp.env_var || dp.name || idx}
                      className="rounded-lg border border-white/[0.08] bg-[#151D24] p-2.5 text-[11px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[#F0F0EF]">{dp.name}</span>
                        <div className="flex items-center gap-1.5">
                          {dp.env_var && (
                            <code className="rounded border border-white/[0.08] bg-[#202020] px-1.5 py-0.5 font-mono text-[9.5px] text-[#E6E6E5]">
                              {dp.env_var}=1
                            </code>
                          )}
                          <StatusPill
                            state={dp.enabled ? 'on' : 'not_applicable'}
                            label={dp.enabled ? 'enabled' : 'opt-in off'}
                          />
                        </div>
                      </div>
                      {scopeText && (
                        <div className="mt-1 break-all font-mono text-[10px] text-[#529CCA]">
                          Scope: {scopeText}
                        </div>
                      )}
                      {dp.rbac_tradeoff_note && (
                        <p className="mt-1 text-[10.5px] leading-snug text-[#9B9A97]">
                          {dp.rbac_tradeoff_note}
                        </p>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          </div>
        )}

        {/* Tab 2: AWS STS AssumeRole Setup */}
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
                  <span>2. Deploy it in the target account with a secret External ID</span>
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
              The connector assumes this role via STS with a required External ID, never creates or stores access keys, reads S3 metadata only
              (never objects), records environment variable <em>names</em> but never values, and proves zero write permissions with{' '}
              <code className="text-[#F0F0EF]">iam:SimulatePrincipalPolicy</code>. If a permission is missing, that surface is reported as
              partial coverage, never as clean.
            </div>
          </div>
        )}

        {/* Tab 3: GCP Keyless WIF Setup */}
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

        {/* Explicit Above-Reader Boundaries */}
        <div className="mt-4 rounded-xl border border-[#FFA344]/25 bg-[#241E19] p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-[#FFA344]">
              <Lock className="h-3.5 w-3.5" />
              <span>Explicit Above-Reader Boundaries (Opt-In or Out-of-Scope)</span>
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
                  <CloudBadge cloud={item.cloud || 'azure'} />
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
