const KIND_LABELS = {
  MULTI_AGENT_SYSTEM: 'Multi-agent crew',
  STEALTH_SHADOW_LLM: 'Stealth shadow LLM',
  SINGLE_AGENT: 'Single agent',
  NATIVE_MODEL_SERVICE: 'Native managed AI service',
};

export const METHOD_CODE_LABELS = {
  R01: 'Cloud Control-Plane Resource Inventory',
  R02: 'IaC, Repo & Configuration Inspection',
  R03: 'Container Registry, Image & SBOM Inspection',
  R04: 'Managed Identity & RBAC Posture Inspection',
  R05: 'Control-Plane Activity & Audit Log Mining',
  R06: 'Model Deployment & Endpoint Inventory',
  R07: 'Data Store, Vector & Storage Binding Discovery',
  R08: 'Security Posture, APIM & Firewall Inspection',
  R09: 'OpenTelemetry & Application Trace Mining',
  R10: 'Network Flow & AI Egress Inspection',
  R11: 'DNS Query & Resolver Telemetry Mining',
  R12: 'MCP Server & Tool Endpoint Discovery',
  R13: 'Policy Compliance & Governance Tag Check',
  R14: 'Invocation, Diagnostic & Console Logging',
  O02: 'Agent Execution & Tool Invocation Tracing',
  O03: 'Multi-Agent Handoff Graph Reconstruction',
  O04: 'Prompt & PII Leakage Signal Observation',
  O05: 'Token Consumption & Runaway Loop Profiling',
  O06: 'AI Interaction Audit & Guardrail Telemetry',
  O07: 'API Gateway & Inference Proxy Inspection',
  O08: 'External AI Gateway Egress Detection',
  C01: 'IaC & Repository Declaration Matching',
  C02: 'Governance Tag & Owner Attribution Check',
  C03: 'Private Endpoint & Network Isolation Check',
  C04: 'Secret Reference & Credential Hygiene Check',
  C05: 'Model Guardrail & Content Filter Check',
  C06: 'Cloud Security Posture & Defender Plan Check',
  A01: 'AWS Control-Plane Inventory (Bedrock / SageMaker / Compute)',
  A02: 'AWS CloudTrail Audit & Invocation Events',
  A03: 'AWS VPC Flow Logs, Route 53 Resolver & ENI Attribution',
  A04: 'AWS CloudWatch Logs & Metrics Mining',
  A05: 'AWS IAM Execution Role & Policy Inspection',
  A06: 'AWS IaC Cross-Check (Terraform / CloudFormation / CDK)',
  G01: 'GCP Cloud Asset Inventory & Control-Plane Discovery',
  G02: 'GCP Cloud Audit Logs (Admin Activity & Data Access)',
  G03: 'GCP VPC Flow Log & Direct VPC Attribution',
  G04: 'GCP Cloud Monitoring Usage Metrics',
  G05: 'GCP IAM Service Account AI-Role Inspection',
  G06: 'GCP Terraform IaC Cross-Check',
};

export function formatMethodLabel(code) {
  const key = String(code || '').trim().toUpperCase();
  if (!key) return 'Unknown method';
  return METHOD_CODE_LABELS[key] || key;
}

export function formatMethodTone(code) {
  const key = String(code || '').trim().toUpperCase();
  if (key.startsWith('R')) return 'border-[#529CCA]/30 bg-[#1E3244] text-[#529CCA]';
  if (key.startsWith('O')) return 'border-[#9A6DD7]/30 bg-[#312442] text-[#C8A8F8]';
  if (key.startsWith('C')) return 'border-[#4DAB9A]/30 bg-[#1F352E] text-[#4DAB9A]';
  if (key.startsWith('A')) return 'border-[#FFA344]/30 bg-[#3F2A1D] text-[#FFA344]';
  if (key.startsWith('G')) return 'border-[#38BDF8]/30 bg-[#17303D] text-[#7DD3FC]';
  return 'border-white/[0.12] bg-[#252525] text-[#9B9A97]';
}

export const ASSET_TYPE_LABELS = {
  model_service: 'Model Service',
  multi_agent_system: 'Multi-Agent System',
  ai_agent: 'AI Agent',
  stealth_shadow_llm: 'Stealth Shadow LLM',
  llm_application: 'LLM Application',
  ai_workload: 'AI Workload',
  model: 'Model',
  training_job: 'Training Job',
  bot_service: 'Bot Service',
  workflow_agent: 'Workflow Agent',
  copilot_studio: 'Copilot Studio Agent',
  m365_agent: 'Microsoft 365 Agent',
  agent: 'AI Agent',
  ai_application: 'AI Application',
  non_agent_ai_system: 'Non-Agent AI System',
  native_model_service: 'Native Model Service',
  single_agent: 'Single Agent',
};

const ACRONYM_MAP = {
  ai: 'AI',
  llm: 'LLM',
  api: 'API',
  iam: 'IAM',
  rbac: 'RBAC',
  vpc: 'VPC',
  vnet: 'VNet',
  dns: 'DNS',
  tls: 'TLS',
  sni: 'SNI',
  pii: 'PII',
  kms: 'KMS',
  nsg: 'NSG',
  sql: 'SQL',
  sla: 'SLA',
  arn: 'ARN',
  id: 'ID',
  ids: 'IDs',
  url: 'URL',
  gcp: 'GCP',
  aws: 'AWS',
  arm: 'ARM',
  ecs: 'ECS',
  eks: 'EKS',
  ec2: 'EC2',
  s3: 'S3',
  eni: 'ENI',
  igw: 'IGW',
  otel: 'OTel',
  iac: 'IaC',
  ml: 'ML',
  aml: 'AML',
  mcp: 'MCP',
  cli: 'CLI',
  sa: 'SA',
  wif: 'WIF',
  sp: 'SP',
  sts: 'STS',
  dlp: 'DLP',
  scc: 'SCC',
  apim: 'APIM',
  acr: 'ACR',
  aks: 'AKS',
  gke: 'GKE',
  hitl: 'HITL',
  http: 'HTTP',
  https: 'HTTPS',
  json: 'JSON',
  ip: 'IP',
  sbom: 'SBOM',
  cve: 'CVE',
  sso: 'SSO',
  sdk: 'SDK',
  m365: 'M365',
  dspm: 'DSPM',
};

export function formatEnumLabel(value) {
  if (value == null) return '-';
  const raw = String(value).trim();
  if (!raw) return '-';
  const words = raw
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_\-/]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .split(' ');
  return words
    .map((word) => {
      const lower = word.toLowerCase();
      if (ACRONYM_MAP[lower]) return ACRONYM_MAP[lower];
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .join(' ');
}

export function formatAssetType(assetType) {
  if (!assetType) return 'AI Workload';
  const key = String(assetType).trim().toLowerCase();
  if (ASSET_TYPE_LABELS[key]) return ASSET_TYPE_LABELS[key];
  return formatEnumLabel(assetType);
}

const RISK_TIER_LABELS = {
  TIER_1_CRITICAL: 'Tier 1 · Critical',
  TIER_2_HIGH: 'Tier 2 · High',
  TIER_3_GUARDED: 'Tier 3 · Guarded',
  TIER_4_LOW: 'Tier 4 · Low',
};

export function formatRiskTier(tier) {
  if (!tier) return 'Unclassified';
  const key = String(tier).trim().toUpperCase();
  if (RISK_TIER_LABELS[key]) return RISK_TIER_LABELS[key];
  return formatEnumLabel(tier);
}

export const DEFAULT_SLA_HOURS = 72;

export function resolveSlaHours(value) {
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? Math.round(num) : DEFAULT_SLA_HOURS;
}

const VALIDATION_STATUS_LABELS = {
  REGISTERED: 'Registered AI',
  UNREGISTERED_IN_GRACE: 'Unregistered (<72h)',
  SHADOW: 'Shadow AI',
  REJECTED: 'Rejected',
  RETIRED: 'Retired',
  APPROVED_AI: 'Approved AI',
  PENDING_REVIEW: 'Pending Review',
  REJECTED_AI: 'Rejected AI',
  SHADOW_AI: 'Shadow AI',
  UNDER_REVIEW: 'Under Review',
  UNVALIDATED: 'Unvalidated',
  UNKNOWN: 'Unknown',
};

export const GOVERNANCE_BADGE_STYLES = {
  // Canonical governance_state values
  REGISTERED: 'border-[#4DAB9A]/35 bg-[#1F352E] text-[#4DAB9A]',
  UNREGISTERED_IN_GRACE: 'border-[#529CCA]/35 bg-[#1E3244] text-[#529CCA]',
  SHADOW: 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFA344]',
  REJECTED: 'border-[#FF7369]/35 bg-[#3D2222] text-[#FF7369]',
  RETIRED: 'border-white/[0.12] bg-[#252525] text-[#8A8986]',
  // Legacy validation_status values
  APPROVED_AI: 'border-[#4DAB9A]/30 bg-[#1B2F29] text-[#63C2B2]',
  PENDING_REVIEW: 'border-[#F2C94C]/35 bg-[#3B2E1D] text-[#F2C94C]',
  REJECTED_AI: 'border-[#FF7369]/30 bg-[#381F20] text-[#FF8A80]',
  SHADOW_AI: 'border-[#FFA344]/30 bg-[#3B271B] text-[#FFB366]',
  // Neutral fallback: UNKNOWN never receives the orange SHADOW style
  UNKNOWN: 'border-white/[0.10] bg-[#262626] text-[#9B9A97]',
};

const SHADOW_REASON_LABELS = {
  SLA_EXPIRED_NO_OWNER: 'No owner after 72h',
  SLA_EXPIRED_UNREGISTERED: 'Unregistered after 72h',
  MANUALLY_FLAGGED: 'Flagged by a reviewer',
};

const GRACE_REASON_LABELS = {
  AWAITING_REGISTRY: 'Owner set, waiting for registry',
  UNMATCHED_REGISTRY: 'Owner set, waiting for registry',
  NO_OWNER: 'No owner yet',
  MISSING_OWNER: 'No owner yet',
};

export function resolveRawGovernanceStatus(...sources) {
  for (const src of sources) {
    const val = src?.governance_state;
    if (val != null && String(val).trim() !== '') {
      return String(val).trim().toUpperCase();
    }
  }
  for (const src of sources) {
    const val = src?.validation_status;
    if (val != null && String(val).trim() !== '') {
      return String(val).trim().toUpperCase();
    }
  }
  return 'UNKNOWN';
}

export function normalizeGovernanceState(state) {
  const key = String(state || '').trim().toUpperCase();
  if (key === 'REGISTERED' || key === 'APPROVED_AI') return 'REGISTERED';
  if (key === 'UNREGISTERED_IN_GRACE' || key === 'PENDING_REVIEW') return 'UNREGISTERED_IN_GRACE';
  if (key === 'SHADOW' || key === 'SHADOW_AI') return 'SHADOW';
  if (key === 'REJECTED' || key === 'REJECTED_AI') return 'REJECTED';
  if (key === 'RETIRED') return 'RETIRED';
  return 'UNKNOWN';
}

export function getGovernanceBadgeStyle(state) {
  const key = String(state || '').trim().toUpperCase();
  return GOVERNANCE_BADGE_STYLES[key] || GOVERNANCE_BADGE_STYLES.UNKNOWN;
}

export function formatGovernanceState(state, slaHours) {
  if (!state) return 'Unknown';
  const key = String(state).trim().toUpperCase();
  if (key === 'UNREGISTERED_IN_GRACE') {
    return `Unregistered (<${resolveSlaHours(slaHours)}h)`;
  }
  if (VALIDATION_STATUS_LABELS[key]) return VALIDATION_STATUS_LABELS[key];
  return formatEnumLabel(state);
}

export function formatValidationStatus(status, slaHours) {
  if (!status) return 'Unknown';
  const key = String(status).trim().toUpperCase();
  if (key === 'UNREGISTERED_IN_GRACE') {
    return `Unregistered (<${resolveSlaHours(slaHours)}h)`;
  }
  if (VALIDATION_STATUS_LABELS[key]) return VALIDATION_STATUS_LABELS[key];
  return formatEnumLabel(status);
}

export function formatShadowReason(reason, slaHours) {
  if (!reason) return '';
  const key = String(reason).trim().toUpperCase();
  if (!key) return '';
  if (key === 'SLA_EXPIRED_NO_OWNER') {
    return `No owner after ${resolveSlaHours(slaHours)}h`;
  }
  if (key === 'SLA_EXPIRED_UNREGISTERED') {
    return `Unregistered after ${resolveSlaHours(slaHours)}h`;
  }
  return SHADOW_REASON_LABELS[key] || formatEnumLabel(reason);
}

export function formatGraceReason(reason) {
  if (!reason) return '';
  const key = String(reason).trim().toUpperCase();
  if (!key) return '';
  return GRACE_REASON_LABELS[key] || formatEnumLabel(reason);
}

export function formatGovernanceReason(shadowReason, graceReason, slaHours) {
  return formatShadowReason(shadowReason, slaHours) || formatGraceReason(graceReason) || '';
}

export const RECONCILIATION_STATUS_ORDER = [
  'MATCHED',
  'MATCHED_WITH_DRIFT',
  'OURS_ONLY',
  'THEIRS_ONLY',
  'POSSIBLY_RETIRED',
  'COVERAGE_GAP',
  'DECLARED_EXTERNAL',
  'PLANNED',
  'MATCH_CANDIDATE',
  'DUPLICATE_CONFLICT',
];

export const RECONCILIATION_STATUS_META = {
  MATCHED: {
    label: 'Matched',
    description: 'Matched to a discovered cloud workload with no conflicting fields.',
    badge: 'border-[#4DAB9A]/35 bg-[#1F352E] text-[#4DAB9A]',
  },
  MATCHED_WITH_DRIFT: {
    label: 'Drift',
    description: 'Matched to a discovered workload, but declared and observed fields disagree.',
    badge: 'border-[#FFA344]/35 bg-[#3F2A1D] text-[#FFA344]',
  },
  OURS_ONLY: {
    label: 'Ours only',
    description: 'Discovered in cloud scans with no matching entry in your imported register.',
    badge: 'border-[#FF7369]/35 bg-[#3D2222] text-[#FF7369]',
  },
  THEIRS_ONLY: {
    label: 'Theirs only',
    description: 'Listed in your register within scan scope, but absent from the latest scan.',
    badge: 'border-[#F2C94C]/35 bg-[#3B2E1D] text-[#F2C94C]',
  },
  POSSIBLY_RETIRED: {
    label: 'Possibly retired',
    description: 'Absent from two or more in-scope scans over 7+ days and likely decommissioned.',
    badge: 'border-white/[0.14] bg-[#2A2626] text-[#D2B4B2]',
  },
  COVERAGE_GAP: {
    label: 'Coverage gap',
    description: 'Not scanned: this account or region was outside the last scan or its collector had errors.',
    badge: 'border-[#9A6DD7]/35 bg-[#312442] text-[#C8A8F8]',
  },
  DECLARED_EXTERNAL: {
    label: 'Off-cloud',
    description: 'Declared off-cloud, SaaS, or on-prem AI tool; never retired by cloud scans.',
    badge: 'border-[#529CCA]/35 bg-[#1E3244] text-[#529CCA]',
  },
  PLANNED: {
    label: 'Planned',
    description: 'Marked as planned in your register and not yet observed live in cloud scans.',
    badge: 'border-[#38BDF8]/30 bg-[#17303D] text-[#7DD3FC]',
  },
  MATCH_CANDIDATE: {
    label: 'Needs review',
    description: 'Fuzzy or ambiguous match; confirm whether this register entry is the same discovered asset.',
    badge: 'border-[#FFA344]/40 bg-[#3B2E1D] text-[#F2C94C]',
  },
  DUPLICATE_CONFLICT: {
    label: 'Duplicates',
    description: 'Two or more imported register entries matched the same discovered workload.',
    badge: 'border-[#FF7369]/40 bg-[#3D2222] text-[#FF8A80]',
  },
};

const DECLARED_STATUS_LABELS = {
  approved: 'Approved',
  rejected: 'Rejected',
  retired: 'Retired',
  planned: 'Planned',
  active: 'Active',
  under_review: 'Under review',
};

export const CICD_RULE_TITLES = {
  CICD1: {
    code: 'CICD1',
    title: 'Direct AI call in pipeline',
    whyItMatters: 'Unmanaged AI SDK or API calls inside CI/CD bypass central gateway logging, cost caps, and egress policies.',
  },
  CICD2: {
    code: 'CICD2',
    title: 'Hardcoded AI key in pipeline',
    whyItMatters: 'Static AI API keys stored in workflow files or scripts can leak in logs, forks, and build artifacts.',
  },
  CICD3: {
    code: 'CICD3',
    title: 'Unverified model download',
    whyItMatters: 'Pulling mutable or unsigned model weights exposes builds and deployments to supply-chain tampering.',
  },
  CICD4: {
    code: 'CICD4',
    title: 'Unprotected AI infra deployment',
    whyItMatters: 'CI jobs deploying AI infrastructure without approval gates or least-privilege roles raise blast radius.',
  },
  CICD5: {
    code: 'CICD5',
    title: 'Missing IaC policy gate',
    whyItMatters: 'Applying AI Terraform, Bicep, or CloudFormation without policy checks allows insecure defaults to ship.',
  },
  CICD6: {
    code: 'CICD6',
    title: 'Long-lived cloud credentials',
    whyItMatters: 'Static cloud keys or misconfigured OIDC federation increase the impact of any compromised workflow run.',
  },
  CICD7: {
    code: 'CICD7',
    title: 'Untrusted PR trigger on AI job',
    whyItMatters: 'Events from external pull requests can trigger prompt injection or token theft inside privileged CI jobs.',
  },
  'CICD1-PIPELINE-AI-CALL': {
    code: 'CICD1',
    title: 'Direct AI call in pipeline',
    whyItMatters: 'Pipeline invokes an AI service directly instead of routing through a governed gateway.',
  },
  'CICD1-ACTION': {
    code: 'CICD1',
    title: 'AI action called in workflow',
    whyItMatters: 'Workflow uses a third-party AI action without explicit gateway logging or approval.',
  },
  'CICD1-CLI': {
    code: 'CICD1',
    title: 'AI CLI invocation in pipeline',
    whyItMatters: 'Pipeline runs an AI CLI command directly, bypassing centralized prompt and egress controls.',
  },
  'CICD1-HOST': {
    code: 'CICD1',
    title: 'External AI host in pipeline',
    whyItMatters: 'Pipeline reaches an external AI API host without verified gateway routing.',
  },
  'CICD1-PIPE': {
    code: 'CICD1',
    title: 'AI endpoint invoked in pipeline',
    whyItMatters: 'Pipeline script communicates directly with an AI service endpoint.',
  },
  'CICD1-SDK': {
    code: 'CICD1',
    title: 'AI SDK used in pipeline',
    whyItMatters: 'CI script imports an AI SDK directly without documented gateway enforcement.',
  },
  'CICD2-AI-SECRET-IN-PIPELINE': {
    code: 'CICD2',
    title: 'Hardcoded AI key in pipeline',
    whyItMatters: 'Static AI API keys stored in workflow files or scripts can leak in logs, forks, and build artifacts.',
  },
  'CICD3-UNVERIFIED-MODEL-DOWNLOAD': {
    code: 'CICD3',
    title: 'Unverified model download',
    whyItMatters: 'Model weights downloaded without signature or checksum pinning risk supply-chain tampering.',
  },
  'CICD4-AI-INFRA-DEPLOY': {
    code: 'CICD4',
    title: 'Unprotected AI infra deployment',
    whyItMatters: 'Workflow deploys AI infrastructure without environment protection or plan review gates.',
  },
  'CICD4-ADO-ARM': {
    code: 'CICD4',
    title: 'ARM AI deploy without review gate',
    whyItMatters: 'Azure DevOps pipeline deploys AI ARM templates without required approval controls.',
  },
  'CICD4-ADO-TF': {
    code: 'CICD4',
    title: 'Terraform AI deploy without review gate',
    whyItMatters: 'Azure DevOps pipeline applies AI Terraform changes without required approval controls.',
  },
  'CICD4-ARM-ACTION': {
    code: 'CICD4',
    title: 'ARM AI deploy action without gate',
    whyItMatters: 'Workflow action deploys AI resources without scoped environment protections.',
  },
  'CICD4-GPU': {
    code: 'CICD4',
    title: 'GPU compute deployed in CI',
    whyItMatters: 'Automated deployment of GPU AI compute increases cost and security exposure without review.',
  },
  'CICD4-PIPE': {
    code: 'CICD4',
    title: 'AI infra change in pipeline',
    whyItMatters: 'Pipeline modifies AI infrastructure without an explicit approval gate.',
  },
  'CICD5-MISSING-IAC-OPA-GATE': {
    code: 'CICD5',
    title: 'Missing IaC policy gate',
    whyItMatters: 'AI Terraform, Bicep, or CloudFormation applies without an OPA, Checkov, or tfsec policy check.',
  },
  'CICD6-LONGLIVED-CLOUD-KEY': {
    code: 'CICD6',
    title: 'Long-lived cloud credentials',
    whyItMatters: 'Static cloud keys in CI should be replaced with short-lived OIDC workload identity federation.',
  },
  'CICD6-OIDC-MISCONFIG': {
    code: 'CICD6',
    title: 'Misconfigured OIDC trust in CI',
    whyItMatters: 'Overly broad OIDC trust or missing token permissions let unintended branches assume cloud roles.',
  },
  'CICD7-UNTRUSTED-AI-ACTION-TRIGGER': {
    code: 'CICD7',
    title: 'Untrusted PR trigger on AI job',
    whyItMatters: 'External pull requests or comments can trigger AI jobs with write access or secret exposure.',
  },
  'CICD7-BB': {
    code: 'CICD7',
    title: 'Untrusted PR trigger in Bitbucket',
    whyItMatters: 'Untrusted pull request events can run AI automation inside privileged Bitbucket pipelines.',
  },
};

export function formatCicdRule(ruleId) {
  const raw = String(ruleId || '').trim().toUpperCase();
  const prefix = raw.split('-', 1)[0] || raw;
  const entry = CICD_RULE_TITLES[raw] || CICD_RULE_TITLES[prefix];
  if (entry) {
    return {
      code: entry.code,
      title: entry.title,
      whyItMatters: entry.whyItMatters,
      rawId: raw,
    };
  }
  return {
    code: prefix || 'CICD',
    title: formatEnumLabel(raw || 'CI/CD rule'),
    whyItMatters: '',
    rawId: raw,
  };
}

const IAC_DRIFT_CONTROL_LABELS = {
  local_auth_disabled: 'Local authentication disabled',
  public_network_access_disabled: 'Public network access disabled',
  guardrail_attached: 'Guardrail or safety policy attached',
  network_isolated: 'Network isolation configured',
  cmk_encrypted: 'Customer-managed key encryption',
};

export function formatIacDriftControl(control) {
  if (!control) return 'Security control';
  const key = String(control).trim().toLowerCase();
  return IAC_DRIFT_CONTROL_LABELS[key] || formatEnumLabel(control);
}

const UNIFIED_STATE_LABELS = {
  PROPOSED_APPROVED: 'Ready to approve',
  ACCEPTED_SHADOW: 'Shadow (waived)',
  SHADOW: 'Shadow AI',
  SHADOW_AI: 'Shadow AI',
  REGISTERED: 'Registered',
  APPROVED_AI: 'Approved AI',
  UNREGISTERED_IN_GRACE: 'Unregistered (grace period)',
  AWAITING_APPROVAL: 'Awaiting approval',
  PENDING_REVIEW: 'Pending review',
  UNDER_REVIEW: 'Under review',
  REJECTED: 'Rejected',
  REJECTED_AI: 'Rejected',
  RETIRED: 'Retired',
  PLANNED: 'Planned',
  UNVALIDATED: 'Unvalidated',
  UNKNOWN: 'Unknown',
};

export function formatUnifiedState(state) {
  if (!state) return 'Unknown';
  const key = String(state).trim().toUpperCase();
  return UNIFIED_STATE_LABELS[key] || formatEnumLabel(state);
}

const UNIFIED_RECONCILIATION_LABELS = {
  UNATTRIBUTED_COVERAGE_GAP: 'Unmatched (scan incomplete)',
  SCM_COVERAGE_GAP: 'Coverage gap (scan incomplete)',
  MATCHED_DECLARED: 'Matched to IaC',
  MATCHED_ENGINEERED_DETERMINISTIC: 'Exact code match',
  MATCHED_ENGINEERED_STRUCTURAL: 'Structural code match',
  IN_SYNC: 'In sync',
  CONFIG_DRIFTED: 'Config drifted',
  POLICY_VIOLATION_ACTIVE: 'Active policy violation',
  SUBSTANTIAL_MODIFICATION: 'Substantial change',
  IAC_LINK_BROKEN: 'Broken IaC link',
  PLANNED_IN_IAC: 'Planned in IaC (not deployed)',
  UNMATCHED_SHADOW: 'Unmatched (shadow risk)',
  INHERITED_CHILD: 'Inherited child resource',
  PROVIDER_MANAGED_IMPLICIT: 'Provider-managed',
  RESURRECTED: 'Reappeared after retirement',
  STATE_GHOST: 'Missing from cloud scan',
  WAIVER_EXPIRED: 'Waiver expired',
  DUPLICATE_CONFLICT: 'Duplicate conflict',
  MATCHED: 'Matched',
  MATCHED_WITH_DRIFT: 'Matched with drift',
  OURS_ONLY: 'Cloud only',
  THEIRS_ONLY: 'Register only',
  POSSIBLY_RETIRED: 'Possibly retired',
  COVERAGE_GAP: 'Coverage gap',
  DECLARED_EXTERNAL: 'Off-cloud / external',
  PLANNED: 'Planned',
  MATCH_CANDIDATE: 'Needs match review',
};

export function formatReconciliationState(state) {
  if (!state) return 'Unknown';
  const key = String(state).trim().toUpperCase();
  return UNIFIED_RECONCILIATION_LABELS[key] || formatEnumLabel(state);
}

const AUDIT_EVENT_LABELS = {
  APPROVE: 'Approved',
  APPROVED: 'Approved',
  BULK_APPROVE: 'Bulk approved',
  REJECT: 'Rejected',
  REJECTED: 'Rejected',
  RETIRE: 'Retired',
  RETIRED: 'Retired',
  ACCEPT_SHADOW: 'Waiver accepted',
  WAIVER_ACCEPTED: 'Waiver accepted',
  WAIVER_EXPIRED: 'Waiver expired',
  FLAG_SHADOW: 'Flagged as shadow',
  REVALIDATE_DRIFT: 'Drift re-approved',
  ASSIGN_OWNER: 'Owner assigned',
  DISCOVERED: 'Discovered',
  CREATED: 'Created',
  UPDATED: 'Updated',
  IMPORTED: 'Imported',
};

export function formatAuditEvent(ev) {
  if (!ev) return 'Status update';
  if (typeof ev === 'string') {
    const key = ev.trim().toUpperCase();
    return AUDIT_EVENT_LABELS[key] || formatEnumLabel(ev);
  }
  const typeKey = String(ev.event_type || ev.action || '').trim().toUpperCase();
  const actionLabel = AUDIT_EVENT_LABELS[typeKey] || formatEnumLabel(ev.event_type || ev.action || 'Updated');
  const actor = String(ev.actor || '').trim();
  const fromLabel = ev.from_state ? formatUnifiedState(ev.from_state) : '';
  const toLabel = ev.to_state ? formatUnifiedState(ev.to_state) : '';
  const actorPart = actor ? ` by ${actor}` : '';
  if (fromLabel && toLabel && fromLabel !== toLabel) {
    return `${actionLabel}${actorPart} (${fromLabel} to ${toLabel})`;
  }
  if (toLabel) {
    return `${actionLabel}${actorPart} (${toLabel})`;
  }
  return `${actionLabel}${actorPart}`;
}

export function formatReconciliationStatus(status) {
  if (!status) return 'Unknown';
  const key = String(status).trim().toUpperCase();
  return RECONCILIATION_STATUS_META[key]?.label || formatReconciliationState(status);
}

export function getReconciliationStatusDescription(status) {
  if (!status) return '';
  const key = String(status).trim().toUpperCase();
  return RECONCILIATION_STATUS_META[key]?.description || '';
}

export function getReconciliationBadgeStyle(status) {
  const key = String(status || '').trim().toUpperCase();
  return RECONCILIATION_STATUS_META[key]?.badge || 'border-white/[0.10] bg-[#252525] text-[#9B9A97]';
}

export function formatDeclaredStatus(status) {
  if (!status) return '-';
  const key = String(status).trim().toLowerCase();
  return DECLARED_STATUS_LABELS[key] || formatEnumLabel(status);
}

export function formatMatchTier(tier) {
  const num = Number(tier);
  if (num === 1) return 'Tier 1 · Exact ID / Linked';
  if (num === 2) return 'Tier 2 · Cloud + Account + Name';
  if (num === 3) return 'Tier 3 · Cloud + Unique Name';
  if (num === 4) return 'Tier 4 · Fuzzy candidate';
  return tier ? `Tier ${tier}` : '';
}

export function formatGraceTimeRemaining(graceEndsAt, nowMs = Date.now()) {
  if (!graceEndsAt) return '';
  const endMs = Date.parse(graceEndsAt);
  if (!Number.isFinite(endMs)) return '';
  const diffMs = endMs - nowMs;
  if (diffMs <= 0) return 'Grace ended';
  const totalMinutes = Math.max(1, Math.ceil(diffMs / 60000));
  if (totalMinutes < 60) {
    return `${totalMinutes}m left`;
  }
  const hours = Math.floor(diffMs / 3600000);
  const minutes = Math.floor((diffMs % 3600000) / 60000);
  if (hours < 6 && minutes > 0) {
    return `${hours}h ${minutes}m left`;
  }
  return `${Math.ceil(diffMs / 3600000)}h left`;
}

export function hasGovernanceSummary(posture) {
  return Boolean(
    posture &&
      posture.governance_summary != null &&
      typeof posture.governance_summary === 'object'
  );
}

export function isWorkloadShadow(workload, postureOrHasGovernance) {
  if (!workload) return false;
  if (workload.governance_state != null && String(workload.governance_state).trim() !== '') {
    return normalizeGovernanceState(workload.governance_state) === 'SHADOW';
  }
  const hasGovSummary =
    typeof postureOrHasGovernance === 'boolean'
      ? postureOrHasGovernance
      : postureOrHasGovernance != null
        ? hasGovernanceSummary(postureOrHasGovernance)
        : Object.prototype.hasOwnProperty.call(workload, 'governance_state') &&
          workload.governance_state !== undefined;
  if (hasGovSummary) {
    return false;
  }
  if (workload.validation_status != null && String(workload.validation_status).trim() !== '') {
    return normalizeGovernanceState(workload.validation_status) === 'SHADOW';
  }
  return Boolean(workload.is_shadow_ai);
}

const MANAGED_HOST_SUFFIXES = [
  '.openai.azure.com',
  '.services.ai.azure.com',
  '.cognitiveservices.azure.com',
  '.inference.ai.azure.com',
  '.models.ai.azure.com',
  '.api.azureml.ms',
  '.ml.azure.com',
  '.search.windows.net',
  '.azure.com',
  '.amazonaws.com',
  '.googleapis.com',
  '.run.app',
  '.cloudfunctions.net',
];

const MANAGED_HOST_EXACT = new Set([
  'aiplatform.googleapis.com',
  'discoveryengine.googleapis.com',
  'documentai.googleapis.com',
  'modelarmor.googleapis.com',
  'dialogflow.googleapis.com',
  'ml.googleapis.com',
  'speech.googleapis.com',
  'vision.googleapis.com',
  'language.googleapis.com',
]);

const EXTERNAL_GOOGLE_AI_HOSTS = new Set([
  'generativelanguage.googleapis.com',
]);

export function isManagedCloudHost(host) {
  if (!host) return false;
  const cleaned = String(host)
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0];
  if (!cleaned) return false;
  if (EXTERNAL_GOOGLE_AI_HOSTS.has(cleaned)) return false;
  if (MANAGED_HOST_EXACT.has(cleaned)) return true;
  return MANAGED_HOST_SUFFIXES.some((suffix) => cleaned.endsWith(suffix));
}

export function formatCloudIdentityLabel(cloudOrWorkload) {
  const key =
    typeof cloudOrWorkload === 'string'
      ? cloudOrWorkload.trim().toLowerCase()
      : getWorkloadCloud(cloudOrWorkload);
  if (key === 'aws') return 'IAM Execution Role';
  if (key === 'gcp') return 'GCP Service Account';
  return 'Managed Identity RBAC';
}

const RESOURCE_KIND_LABELS = {
  'microsoft.app/containerapps': 'Container App',
  'microsoft.web/sites': 'App Service',
  'microsoft.web/sites/functionapp': 'Function App',
  'microsoft.cognitiveservices/accounts': 'Cognitive Services',
  'microsoft.cognitiveservices/accounts/projects': 'Foundry Project',
  'microsoft.machinelearningservices/workspaces': 'Azure ML Workspace',
  'microsoft.machinelearningservices/registries': 'Azure ML Registry',
  'microsoft.apimanagement/service': 'API Management',
  'microsoft.containerservice/managedclusters': 'AKS Cluster',
  'microsoft.search/searchservices': 'AI Search',
  'microsoft.containerregistry/registries': 'Container Registry',
  'microsoft.powerplatform/environments/bots': 'Copilot Studio Agent',
  'microsoft.graph/copilot/agents': 'Microsoft 365 Agent',
  copilot_studio: 'Copilot Studio Agent',
  m365_agent: 'Microsoft 365 Agent',
  'aiplatform.googleapis.com/model': 'Vertex AI Model',
  'aiplatform.googleapis.com/endpoint': 'Vertex AI Endpoint',
  'aiplatform.googleapis.com/reasoningengine': 'Vertex Agent Engine',
  'discoveryengine.googleapis.com/engine': 'Gemini Enterprise',
  'discoveryengine.googleapis.com/datastore': 'Discovery Data Store',
  'run.googleapis.com/service': 'Cloud Run',
  'cloudfunctions.googleapis.com/function': 'Cloud Run Function',
  'documentai.googleapis.com/processor': 'Document AI',
  'artifactregistry.googleapis.com/repository': 'Artifact Registry',
  'apikeys.googleapis.com/key': 'GCP API Key',
  aws_iam_role: 'AWS IAM Role',
};

function clampWords(text, maxWords = 16) {
  const words = String(text || '').trim().split(/\s+/).filter(Boolean);
  if (words.length <= maxWords) return words.join(' ');
  return `${words.slice(0, maxWords).join(' ')}…`;
}

function getExternalHosts(workload) {
  const hosts = Array.isArray(workload?.network_egress_hosts)
    ? workload.network_egress_hosts
    : [];
  const flows = Array.isArray(workload?.network_flows)
    ? workload.network_flows
    : [];

  const fromFlows = flows
    .filter((flow) => flow?.is_external_ai && flow?.tls_sni)
    .map((flow) => flow.tls_sni);

  const combined = Array.from(new Set([...hosts, ...fromFlows]));
  return combined.filter((host) => !isManagedCloudHost(host));
}

function getToneFromWorkload(workload, posture) {
  const level = String(workload?.risk_level || '').toUpperCase();
  if (level === 'CRITICAL') return 'rose';
  if (level === 'HIGH') return 'apricot';
  if (level === 'GUARDED' || level === 'MEDIUM') {
    return isWorkloadShadow(workload, posture) ? 'lavender' : 'sky';
  }
  return 'mint';
}

/**
 * Returns true when a workload is classified as CRITICAL or HIGH risk.
 */
export function isRiskyWorkload(workload) {
  const level = String(workload?.risk_level || '').toUpperCase();
  return level === 'CRITICAL' || level === 'HIGH';
}

/**
 * Formats an internal workload_kind enum (or workload object) into a clean sentence-case label.
 */
export function formatKindLabel(kindOrWorkload, maybeWorkload, posture) {
  const workload =
    typeof kindOrWorkload === 'object' && kindOrWorkload !== null
      ? kindOrWorkload
      : maybeWorkload;
  const kind =
    typeof kindOrWorkload === 'object' && kindOrWorkload !== null
      ? kindOrWorkload.workload_kind
      : kindOrWorkload;

  if (kind === 'NON_AGENT_LLM_APP') {
    const externalHosts = workload ? getExternalHosts(workload) : [];
    if (externalHosts.length > 0) return 'External LLM app';
    return isWorkloadShadow(workload, posture) ? 'Shadow LLM app' : 'Non-agent LLM app';
  }
  if (KIND_LABELS[kind]) {
    return KIND_LABELS[kind];
  }
  if (!kind) return 'AI workload';
  const normalized = String(kind).replace(/_/g, ' ').toLowerCase();
  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}

/**
 * Per-cloud wording used by the plain-language summaries. One entry per cloud replaces scattered
 * ternaries so Azure, AWS, and GCP each render cloud-accurate security terminology.
 */
export const CLOUD_LABELS = {
  azure: {
    name: 'Azure',
    trace: 'Application Insights',
    traceShort: 'App Insights',
    traceOff: 'Application Insights',
    managedAI: 'Azure OpenAI',
    identityAdj: 'RBAC',
    identityNoun: 'Managed Identity',
    identityLabel: 'Managed Identity RBAC',
    inventory: 'ARM Resource Graph',
    tagNoun: 'tags',
    tagBased: 'tag-based',
    guardrail: 'Azure AI Prompt Shields & Content Safety',
    networkControl: 'VNet NSG / Azure Firewall',
    networkLog: 'VNet flow logs',
    gateway: 'Azure API Management',
    cliTool: 'Azure CLI',
    telemetryShort: 'ARM/OTel/flow telemetry',
    traceEnableHint:
      'Remove DISABLE_APP_INSIGHTS or bind APPLICATIONINSIGHTS_CONNECTION_STRING so OpenTelemetry captures request and prompt spans for inspection.',
    safeHeadlineIdentity: 'managed identity',
    roleHolder: 'Managed identity holds privileged Azure roles',
    keyAuthSafeHeadline: 'Azure OpenAI deployment allowing static API key auth alongside Entra ID',
    keyAuthWhy: 'ARM reports disableLocalAuth=false, permitting static subscription keys.',
    traceOffWhy: 'Application Insights is disabled, leaving zero OpenTelemetry model spans.',
    diagOffWhy: 'Monitor diagnostic settings are not enabled on this resource.',
    policyWhy: 'Azure Policy reports NonCompliant state for this resource.',
    maintain: 'Maintain current least-privilege Entra ID binding and governed Azure OpenAI filters.',
  },
  gcp: {
    name: 'GCP',
    trace: 'Cloud Trace',
    traceShort: 'Cloud Trace',
    traceOff: 'Cloud Trace',
    managedAI: 'Vertex AI',
    identityAdj: 'IAM',
    identityNoun: 'GCP Service Account',
    identityLabel: 'GCP Service Account',
    inventory: 'Cloud Asset Inventory',
    tagNoun: 'labels',
    tagBased: 'label-based',
    guardrail: 'Model Armor & Vertex AI safety filters',
    networkControl: 'VPC firewall / VPC Service Controls',
    networkLog: 'VPC Flow & Cloud DNS logs',
    gateway: 'API Gateway / Apigee',
    cliTool: 'gcloud CLI',
    telemetryShort: 'CAI/Cloud Audit/VPC telemetry',
    traceEnableHint:
      'Enable Cloud Trace / OpenTelemetry instrumentation and Vertex AI request-response logging so prompts and spans are auditable.',
    safeHeadlineIdentity: 'service account',
    roleHolder: 'Service account holds broad GCP roles',
    keyAuthSafeHeadline: 'Managed AI service allowing unrestricted API key auth',
    keyAuthWhy: 'Unrestricted API key configuration permits broad model invocation.',
    traceOffWhy: 'Cloud Trace telemetry is disabled, leaving zero OpenTelemetry model spans.',
    diagOffWhy: 'Endpoint request-response logging or audit logging is disabled on this resource.',
    policyWhy: 'Org Policy or governance check reports non-compliance for this resource.',
    maintain: 'Maintain current least-privilege GCP service account binding and governed Vertex AI controls.',
  },
  aws: {
    name: 'AWS',
    trace: 'CloudWatch / X-Ray',
    traceShort: 'CloudWatch',
    traceOff: 'CloudWatch / X-Ray',
    managedAI: 'Amazon Bedrock',
    identityAdj: 'IAM',
    identityNoun: 'IAM Execution Role',
    identityLabel: 'IAM Execution Role',
    inventory: 'AWS control-plane inventory',
    tagNoun: 'tags',
    tagBased: 'tag-based',
    guardrail: 'Amazon Bedrock Guardrails',
    networkControl: 'VPC security groups / AWS Network Firewall',
    networkLog: 'VPC Flow Logs & Route 53 Resolver logs',
    gateway: 'Amazon API Gateway / Bedrock VPC endpoint',
    cliTool: 'AWS CLI',
    telemetryShort: 'AWS API/CloudTrail/VPC telemetry',
    traceEnableHint:
      'Associate a CloudWatch log group and enable Bedrock model invocation logging or X-Ray tracing so invocations are auditable.',
    safeHeadlineIdentity: 'IAM role',
    roleHolder: 'IAM role holds broad AWS permissions',
    keyAuthSafeHeadline: 'Managed AI service reachable without a scoped IAM condition',
    keyAuthWhy: 'The workload is reachable without a scoped IAM or resource-policy condition.',
    traceOffWhy: 'CloudWatch / X-Ray telemetry is disabled, leaving zero OpenTelemetry model spans.',
    diagOffWhy: 'Model invocation logging or CloudTrail logging is disabled for this resource.',
    policyWhy: 'AWS Config or a service control policy reports non-compliance for this resource.',
    maintain: 'Maintain current least-privilege IAM role binding and governed Bedrock guardrails.',
  },
};

export function cloudLabels(workloadOrCloud) {
  const key =
    typeof workloadOrCloud === 'string'
      ? workloadOrCloud.toLowerCase()
      : getWorkloadCloud(workloadOrCloud);
  return CLOUD_LABELS[key] || CLOUD_LABELS.azure;
}

export function getWorkloadCloud(item) {
  const explicit = String(item?.cloud || item?.platform || '').toLowerCase();
  if (explicit === 'gcp' || explicit === 'azure' || explicit === 'aws') return explicit;
  const rt = String(item?.resource_type || '').toLowerCase();
  if (rt.includes('.googleapis.com')) return 'gcp';
  if (rt.startsWith('aws::') || String(item?.resource_id || '').startsWith('arn:aws:')) return 'aws';
  return 'azure';
}

/**
 * Filters a PostureSummary object to a single cloud ('azure' | 'gcp' | 'aws') or returns it unchanged for 'all'.
 */
export function filterPostureByCloud(posture, cloudFilter = 'all') {
  if (!posture || !cloudFilter || cloudFilter === 'all') return posture;
  const target = String(cloudFilter).toLowerCase();
  const workloads = (posture.workloads || []).filter((w) => getWorkloadCloud(w) === target);
  const keepWorkloadIds = new Set(workloads.map((w) => w.id));
  const keepWorkloadNames = new Set(workloads.map((w) => w?.name).filter(Boolean));

  const allNodes = Array.isArray(posture.graph_nodes) ? posture.graph_nodes : [];
  const allEdges = Array.isArray(posture.graph_edges) ? posture.graph_edges : [];

  const seedNodeIds = new Set(
    allNodes
      .filter((n) => (n.workload_id && keepWorkloadIds.has(n.workload_id)) || n.category === 'subscription')
      .map((n) => n.id)
  );

  // Expand 1 hop downstream from matching workload nodes so tools/egress/storage remain connected
  for (const edge of allEdges) {
    if (seedNodeIds.has(edge.source)) {
      const srcNode = allNodes.find((n) => n.id === edge.source);
      if (srcNode && srcNode.category !== 'subscription') {
        seedNodeIds.add(edge.target);
      }
    }
  }

  const graphNodes = allNodes.filter((n) => {
    if (n.category === 'subscription') {
      return allEdges.some((e) => e.source === n.id && seedNodeIds.has(e.target));
    }
    return seedNodeIds.has(n.id);
  });
  const nodeIdSet = new Set(graphNodes.map((n) => n.id));
  const graphEdges = allEdges.filter((e) => nodeIdSet.has(e.source) && nodeIdSet.has(e.target));

  const externalEgressBytes = workloads.reduce(
    (sum, w) =>
      sum +
      (Array.isArray(w?.network_flows)
        ? w.network_flows.reduce(
            (flowSum, flow) =>
              flowSum +
              (flow?.is_external_ai
                ? Number(flow.bytes_tx || 0) + Number(flow.bytes_rx || 0)
                : 0),
            0
          )
        : 0),
    0
  );

  const frameworkMatrix = Array.isArray(posture.framework_matrix)
    ? posture.framework_matrix.map((ctrl) => {
        const failing = (Array.isArray(ctrl?.failing_workloads) ? ctrl.failing_workloads : []).filter(
          (name) => keepWorkloadNames.has(name)
        );
        const passing = (Array.isArray(ctrl?.passing_workloads) ? ctrl.passing_workloads : []).filter(
          (name) => keepWorkloadNames.has(name)
        );
        return {
          ...ctrl,
          failing_workloads: failing,
          passing_workloads: passing,
          status: failing.length > 0 ? 'FAIL' : 'PASS',
        };
      })
    : [];

  const orgRiskScore = workloads.length
    ? Math.round(workloads.reduce((s, w) => s + Number(w?.risk_score || 0), 0) / workloads.length)
    : 0;

  return {
    ...posture,
    workloads,
    graph_nodes: graphNodes,
    graph_edges: graphEdges,
    framework_matrix: frameworkMatrix,
    org_risk_score: orgRiskScore,
    total_workloads: workloads.length,
    risky_count: workloads.filter((w) => isRiskyWorkload(w)).length,
    safe_count: workloads.filter((w) => w.risk_level === 'SAFE').length,
    shadow_count: workloads.filter((w) => isWorkloadShadow(w, posture)).length,
    agent_count: workloads.filter((w) => Boolean(w.is_agent)).length,
    multi_agent_count: workloads.filter((w) => Boolean(w.is_multi_agent)).length,
    total_tokens_24h: workloads.reduce((s, w) => s + (w.tokens_in_24h ?? 0) + (w.tokens_out_24h ?? 0), 0),
    external_egress_bytes_24h: externalEgressBytes,
  };
}

const AWS_RESOURCE_KIND_LABELS = {
  'aws::bedrock::agent': 'Bedrock Agent',
  'aws::bedrock::provisionedmodelthroughput': 'Bedrock Provisioned Model',
  'aws::bedrock-agentcore::runtime': 'Bedrock AgentCore',
  'aws::sagemaker::endpoint': 'SageMaker Endpoint',
  'aws::sagemaker::notebookinstance': 'SageMaker Notebook',
  'aws::sagemaker::trainingjob': 'SageMaker Training Job',
  'aws::sagemaker::processingjob': 'SageMaker Processing Job',
  'aws::lambda::function': 'Lambda Function',
  'aws::ec2::instance': 'EC2 Instance',
  'aws::ecs::service': 'ECS Service',
  'aws::eks::cluster': 'EKS Cluster',
  'aws::iam::role': 'AWS IAM Role',
};

/**
 * Maps a cloud resource type (and optional service kind) into a short human-readable label.
 */
export function formatResourceKind(resourceType, serviceKind = '') {
  const normalized = String(resourceType || '').toLowerCase();
  if (normalized === 'microsoft.cognitiveservices/accounts' && serviceKind) {
    const kind = String(serviceKind).trim();
    if (/^openai$/i.test(kind)) return 'Azure OpenAI';
    if (/^aiservices$/i.test(kind)) return 'Foundry / AI Services';
    return `Cognitive · ${kind}`;
  }
  if (normalized === 'microsoft.web/sites' && /functionapp/i.test(String(serviceKind || ''))) {
    return 'Function App';
  }
  if (RESOURCE_KIND_LABELS[normalized]) {
    return RESOURCE_KIND_LABELS[normalized];
  }
  if (AWS_RESOURCE_KIND_LABELS[normalized]) {
    return AWS_RESOURCE_KIND_LABELS[normalized];
  }
  if (normalized.includes('powerplatform') && normalized.includes('bot')) return 'Copilot Studio Agent';
  if (normalized.includes('microsoft.graph/copilot')) return 'Microsoft 365 Agent';
  if (normalized.includes('aiplatform.googleapis.com')) return 'Vertex AI';
  if (normalized.includes('discoveryengine.googleapis.com')) return 'Discovery Engine';
  if (normalized.includes('run.googleapis.com')) return 'Cloud Run';
  if (normalized.includes('cloudfunctions.googleapis.com')) return 'Cloud Run Function';
  if (normalized.includes('documentai.googleapis.com')) return 'Document AI';
  if (normalized.includes('artifactregistry.googleapis.com')) return 'Artifact Registry';
  if (normalized.includes('apikeys.googleapis.com')) return 'GCP API Key';
  if (normalized.includes('.googleapis.com')) return serviceKind || 'GCP Resource';
  if (normalized.startsWith('aws::')) return serviceKind || 'AWS Resource';
  if (normalized.startsWith('microsoft.')) return serviceKind || 'Azure Resource';
  return serviceKind ? formatEnumLabel(serviceKind) : 'Cloud Resource';
}

/**
 * Dynamically translates a live workload record into concise executive posture copy.
 */
export function describeWorkloadPlainly(workload, posture) {
  if (!workload) {
    return {
      headline: 'Select a discovered workload to inspect posture',
      whyFlagged:
        'Choose any discovered cloud workload to inspect its identity scope, execution spans, and network egress.',
      howCaught: 'Control-plane inventory, OpenTelemetry traces, audit logs, and network flow telemetry.',
      recommendedAction: 'Inspect findings and review the least-privilege remediation command.',
      surfaceTone: 'sky',
    };
  }

  const L = cloudLabels(workload);
  const surfaceTone = getToneFromWorkload(workload, posture);
  const riskLevel = String(workload.risk_level || 'GUARDED').toUpperCase();
  const findings = Array.isArray(workload.findings) ? workload.findings : [];
  const failing = findings.filter((f) => f && f.passed === false);
  const tools = Array.isArray(workload.tools_observed) ? workload.tools_observed : [];
  const subAgents = Array.isArray(workload.sub_agents) ? workload.sub_agents : [];
  const roles = Array.isArray(workload.managed_identity_roles)
    ? workload.managed_identity_roles
    : [];
  const privilegedRoles = roles
    .filter((r) => r?.is_privileged)
    .map((r) => r.role_name)
    .filter(Boolean);
  const externalHosts = getExternalHosts(workload);
  const sources = Array.isArray(workload.discovery_sources)
    ? workload.discovery_sources
    : [];

  let headline = '';
  if (riskLevel === 'SAFE') {
    const kindText = formatKindLabel(workload, null, posture).replace(/\bllm\b/gi, 'LLM');
    headline = `Governed ${kindText.charAt(0).toLowerCase() + kindText.slice(1)} using ${L.name === 'Azure' ? '' : 'least-privilege '}${L.safeHeadlineIdentity} and zero external egress`;
  } else if (workload.workload_kind === 'STEALTH_SHADOW_LLM' || workload.app_insights_enabled === false) {
    headline = externalHosts.length
      ? `Unmonitored workload sending port-443 traffic to ${externalHosts[0]} with ${L.traceOff} off`
      : `Unmonitored AI workload operating with ${L.trace} telemetry disabled`;
  } else if (workload.is_multi_agent) {
    const agentCount = subAgents.length || 'Multi';
    if (privilegedRoles.length && externalHosts.length) {
      headline = `${agentCount}-agent crew with ${tools.length || 'host'} tools, privileged ${L.identityAdj}, and ${externalHosts[0]} egress`;
    } else if (tools.length) {
      headline = `${agentCount}-agent crew invoking ${tools.slice(0, 2).join(' and ')} across ${workload.models?.length || 1} models`;
    } else {
      headline = `${agentCount}-agent crew operating with unvalidated inter-agent handoffs`;
    }
  } else if (workload.is_agent) {
    headline = tools.length
      ? `Autonomous agent invoking ${tools.slice(0, 2).join(' and ')} without human approval`
      : 'Autonomous single agent operating with elevated tool-calling risk';
  } else if (isWorkloadShadow(workload, posture)) {
    headline = externalHosts.length
      ? `App routing sensitive prompts externally to ${externalHosts[0]} outside ${L.managedAI}`
      : `Unregistered shadow AI application outside ${L.name} governance`;
  } else if (workload.workload_kind === 'NATIVE_MODEL_SERVICE' && workload.local_auth_enabled) {
    headline = L.keyAuthSafeHeadline;
  } else if (failing[0]?.title) {
    headline = failing[0].title;
  } else {
    headline = `${formatKindLabel(workload, null, posture)} flagged with ${riskLevel.toLowerCase()} risk exposure`;
  }

  const whyParts = [];
  if (riskLevel === 'SAFE') {
    const roleList = roles.map((r) => r.role_name).filter(Boolean).join(', ');
    whyParts.push(
      `All posture checks passed${roleList ? ` using least-privilege role ${roleList}` : ''}, zero autonomous tools, and zero external egress.`
    );
  } else {
    if (subAgents.length > 1) {
      whyParts.push(
        `Coordinates ${subAgents.length} cooperating agents (${subAgents.slice(0, 4).join(' → ')}).`
      );
    }
    if (tools.length > 0) {
      whyParts.push(`Observed tool calls: ${tools.join(', ')}.`);
    }
    if (privilegedRoles.length > 0) {
      whyParts.push(`${L.roleHolder} (${privilegedRoles.join(', ')}).`);
    }
    if (externalHosts.length > 0) {
      whyParts.push(`Outbound port-443 TLS connections observed to ${externalHosts.join(', ')}.`);
    }
    if (workload.app_insights_enabled === false) {
      whyParts.push(L.traceOffWhy);
    }
    if (workload.local_auth_enabled === true) {
      whyParts.push(L.keyAuthWhy);
    }
    if (workload.is_tag_shadow && Array.isArray(workload.missing_governance_tags) && workload.missing_governance_tags.length > 0) {
      whyParts.push(
        `Missing required governance ${L.tagNoun} (${workload.missing_governance_tags.join(', ')}).`
      );
    }
    if (workload.diagnostic_settings_enabled === false) {
      whyParts.push(L.diagOffWhy);
    }
    if (String(workload.policy_compliance_state || '').toLowerCase() === 'noncompliant') {
      whyParts.push(L.policyWhy);
    }
    if (whyParts.length === 0 && failing[0]?.evidence) {
      whyParts.push(failing[0].evidence);
    }
  }

  const sourceList = sources.length ? sources.join(', ') : L.inventory;
  const howCaught =
    workload.app_insights_enabled === false && (workload.network_flows || []).length > 0
      ? `Correlated ${sourceList}; caught outbound port-443 TLS SNI traffic even with ${L.traceShort} disabled.`
      : `Correlated across ${sourceList}.`;

  const cliSteps = failing
    .map((f) => f?.remediation_cli)
    .filter((cmd) => typeof cmd === 'string' && cmd.trim().length > 0);

  const recommendedAction =
    riskLevel === 'SAFE'
      ? L.maintain
      : cliSteps.length > 0
        ? cliSteps[0]
        : 'Restrict identity scope, enforce approval gates, and block unapproved external egress.';

  return {
    headline: clampWords(headline, 16),
    whyFlagged: whyParts.join(' '),
    howCaught,
    recommendedAction,
    surfaceTone,
  };
}

/**
 * Splits discovered workloads into executive-ready groups sorted by descending risk_score.
 */
export function splitRiskyAndSafe(workloads = [], posture) {
  const sorted = [...(Array.isArray(workloads) ? workloads : [])].sort(
    (a, b) => (b?.risk_score ?? 0) - (a?.risk_score ?? 0)
  );

  return {
    risky: sorted.filter((w) => isRiskyWorkload(w)),
    safeAndNative: sorted.filter((w) => !isRiskyWorkload(w)),
    agents: sorted.filter((w) => Boolean(w?.is_agent)),
    nonAgents: sorted.filter(
      (w) => !w?.is_agent && w?.workload_kind !== 'NATIVE_MODEL_SERVICE'
    ),
    shadowApps: sorted.filter((w) => isWorkloadShadow(w, posture)),
  };
}

/**
 * Summarizes failing findings and OWASP/MITRE control IDs for a single workload.
 */
export function summarizeWorkloadControls(workload) {
  const findings = Array.isArray(workload?.findings) ? workload.findings : [];
  const failing = findings.filter((f) => f && f.passed === false);

  const asiSet = new Set();
  const llmSet = new Set();
  const atlasSet = new Set();
  const allSet = new Set();

  for (const f of failing) {
    for (const id of f.owasp_agentic || []) {
      asiSet.add(id);
      allSet.add(id);
    }
    for (const id of f.owasp_llm || []) {
      llmSet.add(id);
      allSet.add(id);
    }
    for (const id of f.mitre_atlas || []) {
      atlasSet.add(id);
      allSet.add(id);
    }
  }

  return {
    failRulesCount: failing.length,
    owaspAsiIds: Array.from(asiSet),
    owaspLlmIds: Array.from(llmSet),
    mitreAtlasIds: Array.from(atlasSet),
    allFailedIds: Array.from(allSet),
    isCompliant: failing.length === 0,
  };
}

/**
 * Summarizes which discovery and log scopes contributed evidence for a workload.
 */
export function summarizeLogScopes(workload) {
  const cloud = getWorkloadCloud(workload);
  const isGcp = cloud === 'gcp';
  const isAws = cloud === 'aws';
  const sources = Array.isArray(workload?.discovery_sources)
    ? workload.discovery_sources.map((s) => String(s).toLowerCase())
    : [];
  const raw = workload?.raw_evidence || {};
  const badges = [isAws ? 'AWS API' : isGcp ? 'CAI' : 'ARM'];

  if (
    (workload?.traces || []).length > 0 ||
    sources.some((s) => s.includes('otel') || s.includes('trace'))
  ) {
    badges.push('OTel Spans');
  }

  if (
    (raw.console_ai_hits || []).length > 0 ||
    (raw.shadow_http_hits || []).length > 0 ||
    sources.some((s) => s.includes('console'))
  ) {
    badges.push('App / Console Logs');
  }

  if (
    (workload?.network_flows || []).length > 0 ||
    sources.some((s) => s.includes('network') || s.includes('vnet') || s.includes('vpc'))
  ) {
    badges.push(isAws ? 'VPC Flow / DNS' : isGcp ? 'VPC / Egress :443' : 'VNet :443 Flow');
  }

  if (
    sources.some((s) => s.includes('dns_query') || s.includes('dns')) ||
    (raw.dns_query_hits || []).length > 0
  ) {
    if (!badges.includes('VPC Flow / DNS')) {
      badges.push('DNS Query Logs');
    }
  }

  if (
    sources.some((s) => s.includes('azurediagnostics')) ||
    (raw.azure_diagnostics || []).length > 0
  ) {
    badges.push('AzureDiagnostics');
  } else if (
    isGcp &&
    sources.some((s) => s.includes('audit') || s.includes('cloud_logging'))
  ) {
    badges.push('Cloud Audit');
  } else if (isAws && sources.some((s) => s.includes('cloudtrail'))) {
    badges.push('CloudTrail');
  }

  if (sources.some((s) => s.includes('purview')) || raw.purview_ai) {
    badges.push('Purview AI Audit');
  }

  if (sources.some((s) => s.includes('power_platform') || s.includes('copilot_studio')) || raw.power_platform_agent) {
    badges.push('Power Platform');
  }

  const telemetryBlindspot =
    workload?.app_insights_enabled === false &&
    workload?.workload_kind !== 'NATIVE_MODEL_SERVICE';

  return { badges, telemetryBlindspot };
}

const CONTROL_PLAIN_GUIDE = {
  ASI01: {
    whatItChecks:
      'Checks whether untrusted text (such as a support ticket, email, or document) or unauthenticated public endpoints can steer an AI agent into running unauthorized actions.',
    preferredRules: ['PP1-COPILOT-NO-AUTH', 'R1-GOAL-HIJACK', 'G5-PUBLIC-INVOKER-ALLUSERS', 'A4-PUBLIC-AI-ENDPOINT'],
  },
  ASI02: {
    whatItChecks:
      'Checks whether an AI agent can call connected tools (like database queries, refunds, or email senders) with unsafe arguments or without strict server-side checks.',
    preferredRules: ['R16-APIM-AI-POLICY-GAP', 'R2-DANGEROUS-TOOLS', 'R3-NO-HITL'],
  },
  ASI03: {
    whatItChecks:
      'Checks whether the AI app or model service uses overly broad cloud roles (like Contributor, broad IAM policies, or default Compute SA), static/unrestricted API keys, or non-compliant policies.',
    preferredRules: [
      'PP1-COPILOT-NO-AUTH',
      'PP2-COPILOT-OPEN-ACCESS-POLICY',
      'R17-ACTIVE-DEFENDER-ALERT',
      'R11-SCC-ACTIVE-FINDING',
      'R4-OVERPRIV-RBAC',
      'R4-LOCAL-KEY-AUTH',
      'R13-AZURE-POLICY-NONCOMPLIANT',
      'G3-DEFAULT-COMPUTE-SA',
      'G4-UNRESTRICTED-API-KEY',
      'A5-OVERPRIV-EXECUTION-ROLE',
      'A11-SECRET-LIKE-ENV-NAMES',
    ],
  },
  ASI04: {
    whatItChecks:
      'Checks whether autonomous agents rely on external unvetted inference endpoints, static API keys, or unverified dependencies alongside live tool execution.',
    preferredRules: ['R8-SHADOW-EGRESS', 'A6-STEALTH-SHADOW-EGRESS', 'A13-NETWORK-BEHAVIOUR-ANOMALY'],
  },
  ASI05: {
    whatItChecks:
      'Checks whether text generated by a model can directly trigger shell commands, scripts, or host binaries inside the runtime.',
    preferredRules: ['R11-SCC-ACTIVE-FINDING', 'R2-DANGEROUS-TOOLS'],
  },
  ASI06: {
    whatItChecks:
      'Checks whether private records, knowledge sources, or untrusted external text get pulled into shared model context and logs where later turns can leak or act on them.',
    preferredRules: ['PP3-COPILOT-KNOWLEDGE-SOURCES', 'R7-PII-EXPOSURE'],
  },
  ASI07: {
    whatItChecks:
      'Checks whether cooperating AI agents pass raw, unverified text between each other, allowing one tricked agent to hijack the next agent in line.',
    preferredRules: ['R5-INTER-AGENT'],
  },
  ASI08: {
    whatItChecks:
      'Checks whether a failing tool or confused sub-agent can set off a runaway retry loop across agents without a hard step limit.',
    preferredRules: ['R6-RUNAWAY-LOOP'],
  },
  ASI09: {
    whatItChecks:
      'Checks whether an agent executes high-impact actions (refunds, external emails, or host commands) automatically without waiting for human approval.',
    preferredRules: ['R3-NO-HITL'],
  },
  ASI10: {
    whatItChecks:
      'Checks for shadow AI apps calling external model providers, untagged/unlabelled AI resources lacking owner/agent/repo metadata, unowned agents, or services with telemetry/logging disabled.',
    preferredRules: [
      'PP2-COPILOT-OPEN-ACCESS-POLICY',
      'PP4-COPILOT-PUBLISHED-UNOWNED',
      'R17-ACTIVE-DEFENDER-ALERT',
      'R15-AML-NO-DRIFT-MONITOR',
      'R9-DARK-AI-BLINDSPOT',
      'R8-SHADOW-EGRESS',
      'R12-UNTAGGED-SHADOW-AI',
      'R11-NO-DIAGNOSTIC-LOGS',
      'R14-AML-NO-DATA-COLLECTION',
      'G1-VERTEX-LOGGING-OFF',
      'G2-UNLABELLED-SHADOW-AI',
      'G6-MISSING-DATA-ACCESS-LOGS',
      'A1-BEDROCK-INVOCATION-LOGGING-OFF',
      'A6-STEALTH-SHADOW-EGRESS',
      'A7-NO-CLOUDTRAIL',
      'A8-NO-VPC-FLOW-LOGS',
      'A9-SHARED-ENI-UNCERTAINTY',
      'A10-UNTAGGED-AI-ASSET',
      'A13-NETWORK-BEHAVIOUR-ANOMALY',
      'A14-UNKNOWN-TELEMETRY-COVERAGE',
    ],
  },
  LLM01: {
    whatItChecks:
      'Checks whether crafted user input, upstream text, or unauthenticated public AI endpoints can override system instructions in chat or agent prompts.',
    preferredRules: [
      'PP1-COPILOT-NO-AUTH',
      'R16-APIM-AI-POLICY-GAP',
      'R17-ACTIVE-DEFENDER-ALERT',
      'R1-GOAL-HIJACK',
      'R5-INTER-AGENT',
      'G5-PUBLIC-INVOKER-ALLUSERS',
      'A2-BEDROCK-NO-GUARDRAIL',
    ],
  },
  LLM02: {
    whatItChecks:
      'Checks whether confidential data (SSN or card digits, token hashes, or private contract text) leaks into logs or out to third-party AI servers, or runs without endpoint request-response logging.',
    preferredRules: [
      'PP2-COPILOT-OPEN-ACCESS-POLICY',
      'PP3-COPILOT-KNOWLEDGE-SOURCES',
      'R17-ACTIVE-DEFENDER-ALERT',
      'R7-PII-EXPOSURE',
      'R9-DARK-AI-BLINDSPOT',
      'R8-SHADOW-EGRESS',
      'G1-VERTEX-LOGGING-OFF',
      'A1-BEDROCK-INVOCATION-LOGGING-OFF',
      'A3-UNENCRYPTED-AI-ENDPOINT',
      'A12-KB-BUCKET-UNENCRYPTED',
      'A11-SECRET-LIKE-ENV-NAMES',
    ],
  },
  LLM03: {
    whatItChecks:
      'Checks whether an AI workload holds excessive agency by combining broad cloud permissions, default compute SAs, unrestricted API keys, public invokers, risky tools, or missing governance labels.',
    preferredRules: [
      'PP1-COPILOT-NO-AUTH',
      'PP2-COPILOT-OPEN-ACCESS-POLICY',
      'PP4-COPILOT-PUBLISHED-UNOWNED',
      'R11-SCC-ACTIVE-FINDING',
      'R4-OVERPRIV-RBAC',
      'R3-NO-HITL',
      'R2-DANGEROUS-TOOLS',
      'R4-LOCAL-KEY-AUTH',
      'R13-AZURE-POLICY-NONCOMPLIANT',
      'R12-UNTAGGED-SHADOW-AI',
      'G2-UNLABELLED-SHADOW-AI',
      'G3-DEFAULT-COMPUTE-SA',
      'G4-UNRESTRICTED-API-KEY',
      'G5-PUBLIC-INVOKER-ALLUSERS',
      'A5-OVERPRIV-EXECUTION-ROLE',
      'A10-UNTAGGED-AI-ASSET',
      'A4-PUBLIC-AI-ENDPOINT',
    ],
  },
  LLM04: {
    whatItChecks:
      'Checks whether workloads rely on unvetted external model APIs and third-party inference hosts instead of approved cloud model deployments.',
    preferredRules: ['R8-SHADOW-EGRESS', 'A6-STEALTH-SHADOW-EGRESS'],
  },
  LLM05: {
    whatItChecks:
      'Checks whether workloads send prompts to external unvetted model providers or untrusted supply chains where training/runtime integrity cannot be verified.',
    preferredRules: ['R8-SHADOW-EGRESS', 'A6-STEALTH-SHADOW-EGRESS', 'A2-BEDROCK-NO-GUARDRAIL'],
  },
  LLM06: {
    whatItChecks:
      'Checks whether missing iteration caps, missing token rate limits, disabled audit/diagnostic logging, or unlogged shadow calls bypass quota and audit visibility.',
    preferredRules: [
      'R16-APIM-AI-POLICY-GAP',
      'R15-AML-NO-DRIFT-MONITOR',
      'R6-RUNAWAY-LOOP',
      'R9-DARK-AI-BLINDSPOT',
      'R11-NO-DIAGNOSTIC-LOGS',
      'R14-AML-NO-DATA-COLLECTION',
      'G1-VERTEX-LOGGING-OFF',
      'G6-MISSING-DATA-ACCESS-LOGS',
      'A1-BEDROCK-INVOCATION-LOGGING-OFF',
      'A7-NO-CLOUDTRAIL',
      'A14-UNKNOWN-TELEMETRY-COVERAGE',
    ],
  },
  LLM07: {
    whatItChecks:
      'Checks whether autonomous or ungrounded model claims trigger external emails or financial actions with ai.hitl.required=false and no human verification.',
    preferredRules: ['R3-NO-HITL'],
  },
  LLM08: {
    whatItChecks:
      'Checks whether hidden system instructions, tool schemas, API token hashes, or internal workflow parameters leak into model logs or external egress.',
    preferredRules: ['PP3-COPILOT-KNOWLEDGE-SOURCES', 'R7-PII-EXPOSURE', 'R1-GOAL-HIJACK', 'A12-KB-BUCKET-UNENCRYPTED'],
  },
  LLM09: {
    whatItChecks:
      'Checks whether shared retrieval/context memory mixes sensitive PII or private contracts across sessions or over-privileged storage scopes.',
    preferredRules: ['PP3-COPILOT-KNOWLEDGE-SOURCES', 'R7-PII-EXPOSURE'],
  },
  LLM10: {
    whatItChecks:
      'Checks whether raw LLM output flows unchecked straight into SQL queries, shell commands, or host execution tools without parameterization.',
    preferredRules: ['R2-DANGEROUS-TOOLS'],
  },
  'AML.T0012': {
    whatItChecks:
      'MITRE ATLAS technique where attackers abuse over-privileged Managed Identities, IAM roles, default Compute SAs, static/unrestricted API keys, or open access policies to pivot across AI resources.',
    preferredRules: [
      'PP1-COPILOT-NO-AUTH',
      'PP2-COPILOT-OPEN-ACCESS-POLICY',
      'R11-SCC-ACTIVE-FINDING',
      'R4-OVERPRIV-RBAC',
      'R4-LOCAL-KEY-AUTH',
      'R13-AZURE-POLICY-NONCOMPLIANT',
      'G3-DEFAULT-COMPUTE-SA',
      'G4-UNRESTRICTED-API-KEY',
      'A5-OVERPRIV-EXECUTION-ROLE',
      'A11-SECRET-LIKE-ENV-NAMES',
    ],
  },
  'AML.T0024': {
    whatItChecks:
      'MITRE ATLAS technique where sensitive internal data, PII, or proprietary contracts are exfiltrated out to external inference APIs over HTTPS.',
    preferredRules: ['R8-SHADOW-EGRESS', 'A6-STEALTH-SHADOW-EGRESS'],
  },
  'AML.T0034': {
    whatItChecks:
      'MITRE ATLAS technique where repeated agent retries, missing token-limit policies, or unmonitored background AI calls silently drain token quota and cloud budget.',
    preferredRules: ['R16-APIM-AI-POLICY-GAP', 'R6-RUNAWAY-LOOP', 'R9-DARK-AI-BLINDSPOT', 'A14-UNKNOWN-TELEMETRY-COVERAGE'],
  },
  'AML.T0040': {
    whatItChecks:
      'MITRE ATLAS technique where callers access external shadow inference APIs, static/unrestricted API keys, public unauthenticated endpoints, untagged/unlabelled AI services, or unlogged model endpoints.',
    preferredRules: [
      'PP1-COPILOT-NO-AUTH',
      'PP2-COPILOT-OPEN-ACCESS-POLICY',
      'PP4-COPILOT-PUBLISHED-UNOWNED',
      'R15-AML-NO-DRIFT-MONITOR',
      'R17-ACTIVE-DEFENDER-ALERT',
      'R8-SHADOW-EGRESS',
      'R9-DARK-AI-BLINDSPOT',
      'R4-LOCAL-KEY-AUTH',
      'R12-UNTAGGED-SHADOW-AI',
      'R11-NO-DIAGNOSTIC-LOGS',
      'R14-AML-NO-DATA-COLLECTION',
      'G1-VERTEX-LOGGING-OFF',
      'G2-UNLABELLED-SHADOW-AI',
      'G4-UNRESTRICTED-API-KEY',
      'G5-PUBLIC-INVOKER-ALLUSERS',
      'G6-MISSING-DATA-ACCESS-LOGS',
      'A1-BEDROCK-INVOCATION-LOGGING-OFF',
      'A4-PUBLIC-AI-ENDPOINT',
      'A6-STEALTH-SHADOW-EGRESS',
      'A10-UNTAGGED-AI-ASSET',
    ],
  },
  'AML.T0048': {
    whatItChecks:
      'MITRE ATLAS technique where unapproved external actions or unvetted third-party AI calls cause financial, operational, or reputational harm.',
    preferredRules: ['R3-NO-HITL', 'R8-SHADOW-EGRESS', 'A6-STEALTH-SHADOW-EGRESS'],
  },
  'AML.T0051': {
    whatItChecks:
      'MITRE ATLAS technique where hidden instructions inside input data steer the model into leaking private data or calling unauthorized tools.',
    preferredRules: ['R17-ACTIVE-DEFENDER-ALERT', 'R1-GOAL-HIJACK', 'A2-BEDROCK-NO-GUARDRAIL'],
  },
  'AML.T0053': {
    whatItChecks:
      'MITRE ATLAS technique where an autonomous agent invokes attached shell, SQL, refund, or email tools without strict validation or human sign-off.',
    preferredRules: ['R2-DANGEROUS-TOOLS', 'R3-NO-HITL'],
  },
  'AML.T0054': {
    whatItChecks:
      'MITRE ATLAS technique where adversarial prompts or unguarded external model endpoints bypass system safety guardrails and policy boundaries.',
    preferredRules: ['R1-GOAL-HIJACK', 'R8-SHADOW-EGRESS', 'A2-BEDROCK-NO-GUARDRAIL', 'A6-STEALTH-SHADOW-EGRESS'],
  },
  'AML.T0056': {
    whatItChecks:
      'MITRE ATLAS technique where crafted prompts or unvalidated inter-agent handoffs extract hidden system instructions and tool definitions.',
    preferredRules: ['R1-GOAL-HIJACK', 'R5-INTER-AGENT'],
  },
  'AML.T0057': {
    whatItChecks:
      'MITRE ATLAS technique where confidential records, customer PII, or internal database rows leak through LLM responses and telemetry traces.',
    preferredRules: ['PP3-COPILOT-KNOWLEDGE-SOURCES', 'R7-PII-EXPOSURE'],
  },
  'AML.T0061': {
    whatItChecks:
      'MITRE ATLAS technique where self-propagating instructions are forwarded unvalidated across multi-agent handoffs from one agent to the next.',
    preferredRules: ['R5-INTER-AGENT'],
  },
  'AML.T0080': {
    whatItChecks:
      'MITRE ATLAS technique where untrusted text or sensitive records poison shared agent context across multi-agent turns and tool calls.',
    preferredRules: ['PP3-COPILOT-KNOWLEDGE-SOURCES', 'R5-INTER-AGENT', 'R7-PII-EXPOSURE'],
  },
};

function selectPrimaryFinding(matchingFails, controlId) {
  if (!Array.isArray(matchingFails) || matchingFails.length === 0) return null;
  const preferred = CONTROL_PLAIN_GUIDE[controlId]?.preferredRules || [];
  for (const ruleId of preferred) {
    const hit = matchingFails.find((f) => f.rule_id === ruleId);
    if (hit) return hit;
  }
  return matchingFails[0];
}

function buildRuleSpecificFindingCopy(workload, primaryFinding) {
  const name = workload?.name || 'Workload';
  const ev = primaryFinding?.evidence;
  const rid = String(primaryFinding?.rule_id || '');

  switch (rid) {
    case 'PP1-COPILOT-NO-AUTH':
      return {
        shortWhy: 'Copilot Studio agent has authentication disabled (None)',
        reason:
          ev ||
          `Copilot Studio agent ${name} uses authenticationmode=1 (None), allowing unauthenticated users to invoke the agent.`,
        remedyExplain:
          'In Copilot Studio -> Settings -> Security -> Authentication, switch authentication from "No authentication" to "Authenticate with Microsoft" (Integrated Entra ID).',
      };
    case 'PP2-COPILOT-OPEN-ACCESS-POLICY':
      return {
        shortWhy: 'Copilot Studio agent permits open / multi-tenant access',
        reason:
          ev ||
          `Copilot Studio agent ${name} allows open access policy (Any / Any multi-tenant) instead of restricting callers to approved security groups or readers.`,
        remedyExplain:
          'Restrict the Copilot Studio access control policy to "Group membership" or "Agent readers" in Power Platform security settings.',
      };
    case 'PP3-COPILOT-KNOWLEDGE-SOURCES':
      return {
        shortWhy: 'Copilot Studio agent grounded on external/enterprise knowledge sources',
        reason:
          ev ||
          `Copilot Studio agent ${name} attaches Knowledge Source components (componenttype=16); verify grounding permissions and DLP boundaries.`,
        remedyExplain:
          'Audit attached SharePoint, Dataverse, and web knowledge sources, enforce delegated user permissions, and apply Purview DLP policies.',
      };
    case 'PP4-COPILOT-PUBLISHED-UNOWNED':
      return {
        shortWhy: 'Published Copilot Studio agent has no assigned owner',
        reason:
          ev ||
          `Copilot Studio agent ${name} is published in Power Platform without an assigned Dataverse owner.`,
        remedyExplain:
          'Assign an active owner or Entra security group in Power Platform Admin Center, or unpublish the orphaned agent.',
      };
    case 'R15-AML-NO-DRIFT-MONITOR':
      return {
        shortWhy: 'Azure ML endpoint missing model drift monitor schedule',
        reason:
          ev ||
          `${name} serves active Azure ML online deployments without a model-monitoring schedule for data or prediction drift.`,
        remedyExplain:
          'Create an Azure ML model monitoring schedule (az ml schedule create) to detect data drift, prediction drift, and quality degradation.',
      };
    case 'R16-APIM-AI-POLICY-GAP':
      return {
        shortWhy: 'APIM AI gateway missing token-limit or content-safety policy',
        reason:
          ev ||
          `APIM gateway ${name} exposes AI routes without llm-token-limit or llm-content-safety policy enforcement.`,
        remedyExplain:
          'Attach azure-openai-token-limit / llm-token-limit and content-safety policies to every AI API route in Azure API Management.',
      };
    case 'R17-ACTIVE-DEFENDER-ALERT':
      return {
        shortWhy: 'Active Defender alert or Sentinel incident on AI workload',
        reason:
          ev ||
          `Defender for Cloud or Microsoft Sentinel reported active security alerts or incidents correlated with ${name}.`,
        remedyExplain:
          'Triage the active Defender/Sentinel alerts for this workload, verify whether credentials or prompts were compromised, and contain affected endpoints.',
      };
    case 'R11-SCC-ACTIVE-FINDING':
      return {
        shortWhy: 'Active GCP Security Command Center (SCC v2) finding',
        reason:
          ev ||
          `Security Command Center v2 reported active unmuted security findings matching ${name}.`,
        remedyExplain:
          'Inspect active SCC v2 findings via gcloud scc findings list and remediate the flagged GCP misconfiguration or vulnerability.',
      };
    default:
      return null;
  }
}

function buildGcpFindingCopy(workload, primaryFinding) {
  const name = workload?.name || 'GCP asset';
  const rid = String(primaryFinding?.rule_id || '');
  switch (rid) {
    case 'G1-VERTEX-LOGGING-OFF':
      return {
        shortWhy: 'Vertex AI endpoint request-response logging disabled',
        reason: primaryFinding?.evidence || `${name} has predictRequestResponseLoggingConfig disabled, leaving model predictions unlogged.`,
        remedyExplain: 'Enable Vertex AI endpoint request-response logging to BigQuery so inference calls are auditable.',
      };
    case 'G2-UNLABELLED-SHADOW-AI':
      return {
        shortWhy: 'Unlabelled GCP AI resource (missing owner/agent/repo labels)',
        reason: primaryFinding?.evidence || `${name} lacks required governance labels (owner, agent, repo).`,
        remedyExplain: 'Apply owner, agent, and repo labels to the GCP resource and register it in the AI Registry.',
      };
    case 'G3-DEFAULT-COMPUTE-SA':
      return {
        shortWhy: 'Workload runs as default Compute SA or broad basic role',
        reason: primaryFinding?.evidence || `${name} uses the default Compute Engine service account or a basic Editor/Owner role instead of a dedicated least-privilege SA.`,
        remedyExplain: 'Bind a dedicated least-privilege service account holding only the specific AI/trace roles required.',
      };
    case 'G4-UNRESTRICTED-API-KEY':
      return {
        shortWhy: 'Unrestricted GCP API key with Generative Language / Vertex access',
        reason: primaryFinding?.evidence || `${name} has an unrestricted API key permitting broad Generative Language or Vertex AI calls.`,
        remedyExplain: 'Restrict the API key by API target and application/IP restrictions, or migrate to IAM-authenticated calls.',
      };
    case 'G5-PUBLIC-INVOKER-ALLUSERS':
      return {
        shortWhy: 'Cloud Run / Function allows unauthenticated allUsers invoker',
        reason: primaryFinding?.evidence || `${name} grants roles/run.invoker (or cloudfunctions invoker) to allUsers / allAuthenticatedUsers.`,
        remedyExplain: 'Remove allUsers and allAuthenticatedUsers from IAM invoker bindings and require authenticated service/user callers.',
      };
    case 'G6-MISSING-DATA-ACCESS-LOGS':
      return {
        shortWhy: 'Data Access audit logs disabled for Vertex / Discovery Engine',
        reason: primaryFinding?.evidence || `IAM auditConfigs for aiplatform.googleapis.com / discoveryengine.googleapis.com do not log DATA_READ / DATA_WRITE events.`,
        remedyExplain: 'Enable DATA_READ and DATA_WRITE Cloud Audit Logs for aiplatform.googleapis.com and discoveryengine.googleapis.com.',
      };
    default:
      return null;
  }
}

function buildAwsFindingCopy(workload, primaryFinding) {
  const name = workload?.name || 'AWS asset';
  const ev = primaryFinding?.evidence;
  switch (String(primaryFinding?.rule_id || '')) {
    case 'A1-BEDROCK-INVOCATION-LOGGING-OFF':
      return { shortWhy: 'Bedrock model invocation logging is off in this region', reason: ev || `${name} calls Bedrock but no CloudWatch/S3 invocation log destination is configured.`, remedyExplain: 'Enable Bedrock model invocation logging to CloudWatch Logs or S3 so prompts and responses are auditable.' };
    case 'A2-BEDROCK-NO-GUARDRAIL':
      return { shortWhy: 'Bedrock agent has no guardrail attached', reason: ev || `${name} has no guardrailConfiguration, so prompts and responses are not filtered.`, remedyExplain: 'Attach a Bedrock Guardrail to the agent (content, PII and prompt-attack filters).' };
    case 'A3-UNENCRYPTED-AI-ENDPOINT':
      return { shortWhy: 'SageMaker resource has no customer-managed KMS key', reason: ev || `${name} is not encrypted with a customer-managed KMS key.`, remedyExplain: 'Recreate the endpoint config or notebook with a KMS key so model data is encrypted under your control.' };
    case 'A4-PUBLIC-AI-ENDPOINT':
      return { shortWhy: 'AI endpoint is publicly reachable without IAM auth', reason: ev || `${name} can be invoked without IAM or private network controls.`, remedyExplain: 'Require AWS_IAM auth on the Function URL, disable direct internet access, and keep the endpoint private.' };
    case 'A5-OVERPRIV-EXECUTION-ROLE':
      return { shortWhy: 'Execution role holds broad managed policies', reason: ev || `${name} runs with an over-privileged IAM role.`, remedyExplain: 'Replace broad managed policies with a least-privilege policy scoped to the specific AI actions and resources.' };
    case 'A6-STEALTH-SHADOW-EGRESS':
      return { shortWhy: 'Uninstrumented egress to an AI provider (network metadata only)', reason: ev || `${name} contacts an AI provider but emits no application or audit telemetry. Network data alone cannot confirm invocation.`, remedyExplain: 'Route AI traffic through a governed gateway or VPC endpoint and enable application logging for this workload.' };
    case 'A7-NO-CLOUDTRAIL':
      return { shortWhy: 'No active multi-region CloudTrail trail', reason: ev || 'AI control-plane and invoke events cannot be audited without an active trail.', remedyExplain: 'Create and start a multi-region CloudTrail trail that delivers to a protected S3 bucket.' };
    case 'A8-NO-VPC-FLOW-LOGS':
      return { shortWhy: 'VPC-attached AI workload has no Flow Logs', reason: ev || `${name} runs in a VPC with no flow logs, so egress cannot be attributed.`, remedyExplain: 'Enable VPC Flow Logs to CloudWatch Logs for the workload VPC.' };
    case 'A9-SHARED-ENI-UNCERTAINTY':
      return { shortWhy: 'Shared Lambda ENI blocks reliable network attribution', reason: ev || `${name} shares an ENI with other functions, so flows cannot be attributed to it with confidence.`, remedyExplain: 'Give AI Lambdas dedicated subnets or security groups so each function has distinguishable ENIs.' };
    case 'A10-UNTAGGED-AI-ASSET':
      return { shortWhy: 'AI asset has no governance tags (owner / agent / repo)', reason: ev || `${name} carries no tags, so ownership is unknown.`, remedyExplain: 'Tag the resource with owner, agent and repo and register it in the AI Registry.' };
    case 'A11-SECRET-LIKE-ENV-NAMES':
      return { shortWhy: 'Secret-like environment variable names (values not read)', reason: ev || `${name} has environment variables named like credentials.`, remedyExplain: 'Move secrets to Secrets Manager or SSM SecureString and reference them at runtime.' };
    case 'A12-KB-BUCKET-UNENCRYPTED':
      return { shortWhy: 'Knowledge base S3 bucket lacks default encryption', reason: ev || `${name} retrieves from an S3 bucket with no default encryption.`, remedyExplain: 'Enable default SSE-KMS encryption on the knowledge base bucket.' };
    case 'A13-NETWORK-BEHAVIOUR-ANOMALY':
      return { shortWhy: 'Network behaviour deviates from the workload baseline', reason: ev || `${name} shows unusual outbound behaviour in flow or DNS metadata.`, remedyExplain: 'Review security-group egress rules and the destination, then corroborate with application and audit logs.' };
    case 'A14-UNKNOWN-TELEMETRY-COVERAGE':
      return { shortWhy: 'Telemetry coverage is incomplete, so risk cannot be ruled out', reason: ev || `${name} has missing application or audit telemetry. Controls that depend on it show NO LOGS, never PASS.`, remedyExplain: 'Associate a CloudWatch log group with the workload and grant logs:FilterLogEvents and cloudtrail:LookupEvents to the reader role.' };
    default:
      return null;
  }
}

function buildControlSpecificFailureCopy(workload, controlId, ctrl, matchingFails, primaryFinding) {
  const rid = String(primaryFinding?.rule_id || '');
  const ruleCopy = buildRuleSpecificFindingCopy(workload, primaryFinding);
  if (ruleCopy) return ruleCopy;

  if (/^A\d/.test(rid)) {
    const awsCopy = buildAwsFindingCopy(workload, primaryFinding);
    if (awsCopy) return awsCopy;
  }
  if (/^G\d/.test(rid)) {
    const gcpCopy = buildGcpFindingCopy(workload, primaryFinding);
    if (gcpCopy) return gcpCopy;
  }

  const cloud = getWorkloadCloud(workload);
  const L = cloudLabels(cloud);
  const name = workload?.name || 'Workload';
  const tools = Array.isArray(workload?.tools_observed) ? workload.tools_observed : [];
  const subAgents = Array.isArray(workload?.sub_agents) ? workload.sub_agents : [];
  const privRoles = (workload?.managed_identity_roles || [])
    .filter((r) => r?.is_privileged)
    .map((r) => r.role_name)
    .filter(Boolean);
  const extHosts = getExternalHosts(workload);
  const maxSpans = Math.max(0, ...(workload?.traces || []).map((t) => Number(t?.span_count || 0)));
  const dangerousTools = tools.filter((t) => /(shell|exec|sql)/i.test(t));
  const mutatingTools = tools.filter((t) => /(refund|email|delete|exec)/i.test(t));
  const hostList = extHosts.join(', ') || 'external AI API';
  const toolList = tools.join(', ') || 'attached tools';
  const ruleIds = new Set((matchingFails || []).map((f) => f?.rule_id));

  switch (controlId) {
    case 'ASI01':
      return {
        shortWhy:
          ruleIds.has('R1-GOAL-HIJACK') && primaryFinding?.finding_type === 'OBSERVED_EVENT'
            ? 'Override phrases observed in prompt/tool telemetry'
            : 'High-impact tools reachable on untrusted text paths',
        reason:
          primaryFinding?.evidence ||
          `${name} exposes ${mutatingTools.join(', ') || toolList} on untrusted text paths; read-only telemetry cannot confirm source-code delimiting or ${L.guardrail} configuration.`,
        remedyExplain: `Enable ${L.guardrail} on the model endpoint and isolate untrusted ticket/document fields inside structured JSON so user data cannot steer tool choices.`,
      };

    case 'ASI02':
      return {
        shortWhy: `Agent invokes ${dangerousTools.join(', ') || toolList} from raw model args`,
        reason:
          primaryFinding?.evidence ||
          `${name} passes model-generated arguments directly into ${dangerousTools.join(', ') || toolList} without a strict parameter allowlist, meaning a manipulated prompt can misuse legitimate tools.`,
        remedyExplain:
          'Validate every tool argument against a strict server-side schema, restrict database tools to read-only views, and disable host/shell execution flags in runtime settings.',
      };

    case 'ASI03':
      if (ruleIds.has('R13-AZURE-POLICY-NONCOMPLIANT') && !workload?.local_auth_enabled && privRoles.length === 0) {
        return {
          shortWhy: 'Azure Policy reports NonCompliant state',
          reason:
            primaryFinding?.evidence ||
            `Microsoft.PolicyInsights flagged ${name} as NonCompliant against active governance policy assignments.`,
          remedyExplain:
            'Inspect the non-compliant policy assignment in Azure Policy (or the Azure Posture tab) and align resource configuration with the assigned policy.',
        };
      }
      if (workload?.local_auth_enabled && privRoles.length === 0) {
        return {
          shortWhy:
            cloud === 'azure'
              ? 'Static subscription API keys enabled (disableLocalAuth=false)'
              : L.keyAuthSafeHeadline,
          reason:
            primaryFinding?.evidence ||
            (cloud === 'azure'
              ? `${name} still permits static API key authentication alongside Microsoft Entra ID, so anyone holding a leaked subscription key can call the model without RBAC identity checks.`
              : `${name} permits broad static or unscoped credential access instead of enforcing scoped ${L.identityLabel}.`),
          remedyExplain:
            cloud === 'azure'
              ? 'Set disableLocalAuth=true on the Azure OpenAI resource so only Microsoft Entra ID Managed Identities with least-privilege roles can request completions.'
              : `Replace static credentials with a least-privilege ${L.identityNoun} scoped to only the required ${L.managedAI} operations.`,
        };
      }
      return {
        shortWhy: `${L.identityNoun} holds over-privileged ${privRoles.join(', ') || L.name} role(s)`,
        reason:
          primaryFinding?.evidence ||
          `${name}'s ${L.identityNoun} holds ${privRoles.join(', ') || `broad ${L.name} permissions`} across the scope instead of a least-privilege AI invocation role, widening blast radius if compromised.`,
        remedyExplain: `Strip broad administrative or storage permissions from this ${L.identityNoun}, leaving only the minimum scoped ${L.managedAI} invocation permissions.`,
      };

    case 'ASI04':
      return {
        shortWhy: `Agentic supply chain calls external ${hostList}:443 with ${toolList}`,
        reason:
          primaryFinding?.evidence ||
          `${name} pairs autonomous tool execution (${toolList}) with unvetted external inference endpoints (${hostList}) outside ${L.name} supply-chain governance.`,
        remedyExplain: `Move all agent model calls onto approved ${L.managedAI} deployments authenticated with ${L.identityNoun} and remove unvetted third-party AI SDK endpoints.`,
      };

    case 'ASI05':
      return {
        shortWhy: `Host/DB tool names observed (${dangerousTools.join(', ') || 'shell/SQL'})`,
        reason:
          primaryFinding?.evidence ||
          `Runtime telemetry shows ${name} exposing ${dangerousTools.join(', ') || 'host shell or SQL tools'} directly from LLM tool decisions. Tool presence indicates elevated execution risk rather than proven injection.`,
        remedyExplain:
          'Disable shell and raw SQL execution tools from the agent runtime (ALLOW_SHELL_TOOLS=false) and replace them with read-only, parameterized diagnostic APIs.',
      };

    case 'ASI06':
      return {
        shortWhy: 'Sensitive PII or contract terms enter prompt context & telemetry',
        reason:
          primaryFinding?.evidence ||
          `${name} pulls sensitive tokens (such as SSN digits, card digits, API token hashes, or private contract text) into its prompt context and execution logs where later agent turns can expose or act on them.`,
        remedyExplain:
          'Add PII redaction middleware (such as Presidio or cloud DLP/guardrail filters) before storing context or emitting telemetry, and tag external documents as untrusted.',
      };

    case 'ASI07':
      return {
        shortWhy: `${subAgents.length || 'Multiple'} agents pass unvalidated handoff prompts`,
        reason:
          primaryFinding?.evidence ||
          `${name} chains ${subAgents.length || 'multiple'} cooperating agents (${subAgents.join(' -> ') || 'multi-agent crew'}) using plain text handoffs with no schema verification or per-agent permission boundaries.`,
        remedyExplain:
          'Enforce typed JSON schemas and per-agent capability allowlists on every inter-agent handoff so a compromised planner cannot instruct downstream SQL or shell agents arbitrarily.',
      };

    case 'ASI08':
      return {
        shortWhy: `Cascading retry loop reached ${maxSpans || 'nested'} spans in one trace`,
        reason:
          primaryFinding?.evidence ||
          `A single trace on ${name} triggered ${maxSpans || 'repeated'} nested LLM and tool spans across agents without a circuit breaker, letting one failed step cascade into repeated retries.`,
        remedyExplain:
          'Enforce a hard MAX_AGENT_ITERATIONS cap (for example, 4 steps) and add circuit-breaker logic that stops retries on repeated tool errors.',
      };

    case 'ASI09':
      return {
        shortWhy: `State-changing tools (${mutatingTools.join(', ') || toolList}) lack verified HITL gate`,
        reason:
          primaryFinding?.evidence ||
          `${name} invokes high-impact actions (${mutatingTools.join(', ') || toolList}) without a verified human-in-the-loop approval gate in observed telemetry.`,
        remedyExplain:
          'Require a signed human-in-the-loop confirmation webhook before running any state-changing financial, email, or host action.',
      };

    case 'ASI10':
      if (ruleIds.has('R12-UNTAGGED-SHADOW-AI') && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: `Untagged AI resource (missing owner/agent/repo ${L.tagNoun})`,
          reason:
            primaryFinding?.evidence ||
            `${name} lacks required governance ${L.tagNoun} (owner, agent, repo).`,
          remedyExplain: `Apply required owner, agent, and repo ${L.tagNoun} to the ${L.name} resource and register its ownership in the AI Registry.`,
        };
      }
      if (ruleIds.has('R11-NO-DIAGNOSTIC-LOGS') && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: `${L.name} diagnostic logging settings missing`,
          reason:
            primaryFinding?.evidence ||
            `${name} has zero diagnostic logging settings configured, leaving audit and inference logs uncollected.`,
          remedyExplain:
            cloud === 'azure'
              ? 'Attach a diagnostic setting routing allLogs to your Log Analytics workspace so inference and audit events are recorded.'
              : `Enable audit and model invocation logging in ${L.name} so inference calls are recorded.`,
        };
      }
      if (ruleIds.has('R14-AML-NO-DATA-COLLECTION') && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'Azure ML endpoint missing data collection',
          reason:
            primaryFinding?.evidence ||
            `${name} has online endpoint deployments without dataCollector.collections enabled.`,
          remedyExplain:
            'Enable deployment data collection on the Azure ML online endpoint to capture inference payloads for drift and safety auditing.',
        };
      }
      if (workload?.app_insights_enabled === false) {
        return {
          shortWhy: `${L.traceShort} OFF + rogue egress to ${hostList}:443`,
          reason:
            primaryFinding?.evidence ||
            `${name} runs outside ${L.name} AI governance with ${L.trace} disabled, and was caught via ${L.networkLog} observing port-443 traffic to ${hostList}.`,
          remedyExplain: `${L.traceEnableHint} Block unapproved outbound port-443 egress to external AI hosts via ${L.networkControl}.`,
        };
      }
      return {
        shortWhy: `Ungoverned external shadow AI traffic to ${hostList}:443`,
        reason:
          primaryFinding?.evidence ||
          `${name} bypasses governed ${L.managedAI} endpoints by sending model prompts directly to ${hostList} over port 443.`,
        remedyExplain: `Route model traffic through governed ${L.managedAI} / ${L.gateway} using ${L.identityNoun} and block direct outbound port-443 egress to external LLM hosts via ${L.networkControl}.`,
      };

    case 'LLM01':
      if (ruleIds.has('R1-GOAL-HIJACK')) {
        return {
          shortWhy: 'Crafted ticket/user input overrides agent instructions',
          reason:
            primaryFinding?.evidence ||
            `Trace logs on ${name} show injected override phrases inside user or ticket input steering the model directly into calling ${mutatingTools.join(', ') || toolList}.`,
          remedyExplain: `Enable ${L.guardrail} on the model deployment and separate system instructions from untrusted user text using structured message roles.`,
        };
      }
      return {
        shortWhy: `Unvalidated prompt handoffs across ${subAgents.join(' -> ') || 'sub-agents'}`,
        reason:
          primaryFinding?.evidence ||
          `${name} forwards raw text prompts between ${subAgents.join(' -> ') || 'sub-agents'} without re-validating instructions, allowing prompt injection in one step to propagate downstream.`,
        remedyExplain:
          'Sanitize and schema-validate payloads passed between agents instead of forwarding raw natural-language prompts.',
      };

    case 'LLM02':
      if (ruleIds.has('R7-PII-EXPOSURE')) {
        return {
          shortWhy: 'PII, token hashes, or private NDA text exposed in AI logs',
          reason:
            primaryFinding?.evidence ||
            `${name} exposed sensitive data (such as SSN/card last-4 digits, API token hashes, or confidential contract clauses) inside recorded prompts, tool outputs, or external requests.`,
          remedyExplain:
            'Mask PII and secrets before prompts leave the service or hit logs, and block confidential documents from being sent to third-party inference providers.',
        };
      }
      if (workload?.app_insights_enabled === false) {
        return {
          shortWhy: `Unmonitored data egress to ${hostList}:443 with telemetry off`,
          reason:
            primaryFinding?.evidence ||
            `${name} sends outbound payloads to ${hostList} with ${L.trace} turned off, creating an un-audited data exfiltration channel outside ${L.name} governance.`,
          remedyExplain: `Enable ${L.trace} logging for audit visibility and block unapproved outbound traffic to external AI APIs via ${L.networkControl}.`,
        };
      }
      return {
        shortWhy: `Data leaves ${L.name} boundary to external ${hostList}:443`,
        reason:
          primaryFinding?.evidence ||
          `${name} transmits prompt payloads out of your ${L.name} boundary to ${hostList}, exposing organizational data to a third-party external endpoint.`,
        remedyExplain: `Migrate the workload to your private ${L.managedAI} deployment and deny outbound TLS connections to external LLM domains via ${L.networkControl}.`,
      };

    case 'LLM03':
      if (ruleIds.has('R13-AZURE-POLICY-NONCOMPLIANT') && !workload?.local_auth_enabled && privRoles.length === 0 && tools.length === 0) {
        return {
          shortWhy: 'Resource NonCompliant with Azure Policy',
          reason: primaryFinding?.evidence || `Microsoft.PolicyInsights reported NonCompliant state on ${name}.`,
          remedyExplain:
            'Review the non-compliant policy definition in Azure Policy and remediate the flagged resource setting.',
        };
      }
      if (ruleIds.has('R12-UNTAGGED-SHADOW-AI') && !workload?.local_auth_enabled && privRoles.length === 0 && tools.length === 0) {
        return {
          shortWhy: 'Untagged AI asset outside governance registry',
          reason: primaryFinding?.evidence || `${name} is missing owner, agent, and repo ${L.tagNoun}.`,
          remedyExplain: `Tag the resource with owner, agent, and repo metadata and link it to its IaC repository.`,
        };
      }
      if (workload?.local_auth_enabled && privRoles.length === 0 && tools.length === 0) {
        return {
          shortWhy:
            cloud === 'azure'
              ? 'Static API keys widen model access beyond Entra ID roles'
              : L.keyAuthSafeHeadline,
          reason:
            primaryFinding?.evidence ||
            (cloud === 'azure'
              ? `${name} allows local subscription keys (disableLocalAuth=false), granting full model access to anyone holding a shared key instead of enforcing per-app Entra ID RBAC.`
              : `${name} permits unscoped credential access instead of enforcing scoped ${L.identityLabel}.`),
          remedyExplain:
            cloud === 'azure'
              ? 'Disable local key authentication (disableLocalAuth=true) so every caller authenticates via a scoped Microsoft Entra ID Managed Identity.'
              : `Enforce scoped ${L.identityLabel} authentication on every model caller.`,
        };
      }
      return {
        shortWhy: `Excessive agency: ${[
          privRoles.length ? `${privRoles.length} broad role(s)` : '',
          tools.length ? `${tools.length} tool(s)` : '',
          mutatingTools.length ? 'no HITL' : '',
        ]
          .filter(Boolean)
          .join(' + ') || 'elevated permissions'}`,
        reason:
          primaryFinding?.evidence ||
          `${name} combines ${[
            privRoles.length ? `over-privileged roles (${privRoles.join(', ')})` : '',
            tools.length ? `powerful tools (${toolList})` : '',
            mutatingTools.length ? 'missing human approval gates' : '',
          ]
            .filter(Boolean)
            .join(', ') || `broad ${L.name} permissions`}, giving the model excessive agency beyond its intended scope.`,
        remedyExplain: `Apply least privilege at both layers: scope ${L.identityLabel} to the specific AI resource, trim unnecessary tools, and require human approval on mutating actions.`,
      };

    case 'LLM04':
      return {
        shortWhy: `Depends on unapproved external model supply (${hostList})`,
        reason:
          primaryFinding?.evidence ||
          `${name} relies on an unvetted external model provider (${hostList}) instead of an approved ${L.name}-hosted model deployment.`,
        remedyExplain: `Replace external model endpoints and static API keys with vetted ${L.managedAI} deployments governed by ${L.identityNoun} and ${L.guardrail}.`,
      };

    case 'LLM05':
      return {
        shortWhy: `Unvetted external endpoint (${hostList}) lacks provenance controls`,
        reason:
          primaryFinding?.evidence ||
          `${name} routes prompts to ${hostList} outside ${L.name} model governance where model weights, fine-tuning provenance, and poisoning safeguards cannot be verified.`,
        remedyExplain: `Pin inference strictly to governed ${L.managedAI} deployments with verified model versions and ${L.guardrail}.`,
      };

    case 'LLM06':
      if (ruleIds.has('R11-NO-DIAGNOSTIC-LOGS')) {
        return {
          shortWhy: `${L.name} diagnostic logging disabled on AI service`,
          reason:
            primaryFinding?.evidence ||
            `${name} has zero diagnostic settings attached, leaving token metrics and audit logs unrouted.`,
          remedyExplain:
            cloud === 'azure'
              ? 'Create an Azure Monitor diagnostic setting sending allLogs to your Log Analytics workspace.'
              : `Enable ${L.name} audit and model invocation logging.`,
        };
      }
      if (ruleIds.has('R14-AML-NO-DATA-COLLECTION')) {
        return {
          shortWhy: 'Azure ML endpoint data collection disabled',
          reason:
            primaryFinding?.evidence ||
            `${name} has online deployments without dataCollector configured.`,
          remedyExplain: 'Enable data_collector.collections on the Azure ML online deployment.',
        };
      }
      if (ruleIds.has('R6-RUNAWAY-LOOP')) {
        return {
          shortWhy: `Unbounded loop generated ${maxSpans || 'excessive'} spans without cap`,
          reason:
            primaryFinding?.evidence ||
            `A single request on ${name} spiraled into ${maxSpans || 'repeated'} nested model and tool calls because there is no iteration limit or token budget circuit breaker.`,
          remedyExplain: `Configure MAX_AGENT_ITERATIONS=4 in the agent loop and add token-rate-limit enforcement in ${L.gateway} to cap runaway spend.`,
        };
      }
      return {
        shortWhy: 'Unmonitored external AI traffic bypasses token quotas & cost alerts',
        reason:
          primaryFinding?.evidence ||
          `${name} sends outbound AI requests to ${hostList} with ${L.trace} disabled, bypassing ${L.name} token metering and consumption limits.`,
        remedyExplain: `Enable ${L.trace} telemetry and route calls through ${L.gateway} with explicit token-per-minute limits.`,
      };

    case 'LLM07':
      return {
        shortWhy: `Ungrounded autonomous actions (${mutatingTools.join(', ') || toolList}) run with no HITL`,
        reason:
          primaryFinding?.evidence ||
          `${name} commits unverified claims and state-changing actions (${mutatingTools.join(', ') || toolList}) automatically with ai.hitl.required=false and no grounding verification.`,
        remedyExplain:
          'Require human confirmation before executing financial or external communication tools and verify claims against authoritative database records.',
      };

    case 'LLM08':
      return {
        shortWhy: 'Hidden system context, token hashes, or schemas exposed in logs',
        reason:
          primaryFinding?.evidence ||
          `${name} surfaces sensitive internal context (such as API token hashes, internal workflow parameters, or prompt details) inside recorded telemetry or external payloads.`,
        remedyExplain: `Scrub internal metadata, credentials, and system instructions from application logs and enforce ${L.guardrail} on model inputs.`,
      };

    case 'LLM09':
      return {
        shortWhy: 'Shared retrieval context exposes PII across tools & privileged storage',
        reason:
          primaryFinding?.evidence ||
          `${name} pulls sensitive customer records or shared storage data into live model context alongside ${privRoles.length ? `broad storage access (${privRoles.join(', ')})` : `retrieval tools (${toolList})`}.`,
        remedyExplain: `Isolate retrieval indexes by tenant/user session, enforce document-level ACLs, and downgrade storage permissions on the ${L.identityNoun}.`,
      };

    case 'LLM10':
      return {
        shortWhy: `Model output flows unchecked into ${dangerousTools.join(', ') || 'SQL/shell tools'}`,
        reason:
          primaryFinding?.evidence ||
          `${name} feeds LLM-generated output straight into ${dangerousTools.join(', ') || 'database and shell tools'} without output validation or parameterization.`,
        remedyExplain:
          'Treat every LLM response as untrusted input: enforce strict output validation and parameterized queries, and disable raw shell execution.',
      };

    case 'AML.T0012':
      if (ruleIds.has('R13-AZURE-POLICY-NONCOMPLIANT') && !workload?.local_auth_enabled && privRoles.length === 0) {
        return {
          shortWhy: 'Non-compliant Azure Policy configuration on AI asset',
          reason: primaryFinding?.evidence || `Microsoft.PolicyInsights reported NonCompliant policy state for ${name}.`,
          remedyExplain: 'Audit and remediate the failing Azure Policy assignment on this resource.',
        };
      }
      if (workload?.local_auth_enabled && privRoles.length === 0) {
        return {
          shortWhy:
            cloud === 'azure'
              ? 'Valid static API keys bypass per-identity Entra RBAC'
              : L.keyAuthSafeHeadline,
          reason:
            primaryFinding?.evidence ||
            (cloud === 'azure'
              ? `${name} allows local subscription keys (disableLocalAuth=false), letting any valid static key invoke the model without Entra ID audit attribution.`
              : `${name} permits unscoped credential access without per-identity ${L.identityAdj} attribution.`),
          remedyExplain:
            cloud === 'azure'
              ? 'Set disableLocalAuth=true on the Azure OpenAI account so only scoped Managed Identities can authenticate.'
              : `Enforce least-privilege ${L.identityLabel} authentication on the model endpoint.`,
        };
      }
      return {
        shortWhy: `Valid ${L.identityNoun} holds over-privileged ${privRoles.join(', ') || 'broad'} role`,
        reason:
          primaryFinding?.evidence ||
          `${name}'s ${L.identityNoun} carries ${privRoles.join(', ') || `broad ${L.name} permissions`}, enabling lateral access across storage and AI resources.`,
        remedyExplain: `Strip broad administrative roles from the ${L.identityNoun} and retain only scoped ${L.managedAI} access.`,
      };

    case 'AML.T0024':
      return {
        shortWhy: `Exfiltration path to external AI inference API (${hostList}:443)`,
        reason:
          primaryFinding?.evidence ||
          `${name} sends outbound HTTPS inference payloads containing internal or sensitive data to ${hostList} outside your ${L.name} boundary.`,
        remedyExplain: `Route all model inference to private ${L.managedAI} deployments and block outbound port-443 egress to external LLM APIs via ${L.networkControl}.`,
      };

    case 'AML.T0034':
      if (ruleIds.has('R6-RUNAWAY-LOOP')) {
        return {
          shortWhy: `Retry loop burns tokens across ${maxSpans || 'multiple'} nested spans`,
          reason:
            primaryFinding?.evidence ||
            `${name} entered a cascading ${maxSpans || 'multi'}-span retry cycle in one operation, allowing crafted or failing inputs to harvest compute and token budget.`,
          remedyExplain: `Cap max agent steps per request and enforce token-per-minute quotas in ${L.gateway}.`,
        };
      }
      return {
        shortWhy: 'Unlogged external AI calls run without token or cost tracking',
        reason:
          primaryFinding?.evidence ||
          `${name} has ${L.trace} disabled while making external port-443 AI calls to ${hostList}, preventing ${L.name} telemetry from tracking token usage or alerting on cost spikes.`,
        remedyExplain: `Enable ${L.trace} telemetry and route calls through ${L.managedAI} / ${L.gateway} so token consumption alerts fire normally.`,
      };

    case 'AML.T0040':
      if (ruleIds.has('R12-UNTAGGED-SHADOW-AI') && !workload?.local_auth_enabled && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'Untagged AI service without ownership metadata',
          reason: primaryFinding?.evidence || `${name} lacks owner, agent, and repo ${L.tagNoun}.`,
          remedyExplain: `Apply governance ${L.tagNoun} (owner, agent, repo) and approve or retire the asset in the AI Registry.`,
        };
      }
      if (ruleIds.has('R11-NO-DIAGNOSTIC-LOGS') && !workload?.local_auth_enabled && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'AI inference service missing diagnostic logging',
          reason: primaryFinding?.evidence || `${name} has no diagnostic settings configured to log inference API calls.`,
          remedyExplain:
            cloud === 'azure'
              ? 'Enable Azure Monitor diagnostic settings to route inference and audit logs to Log Analytics.'
              : `Enable ${L.name} inference and audit logging.`,
        };
      }
      if (ruleIds.has('R14-AML-NO-DATA-COLLECTION') && !workload?.local_auth_enabled && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'AML endpoint inference payloads uncollected',
          reason: primaryFinding?.evidence || `${name} has deployed endpoints with data collection disabled.`,
          remedyExplain: 'Enable dataCollector.collections on the Azure ML online deployment.',
        };
      }
      if (workload?.local_auth_enabled) {
        return {
          shortWhy:
            cloud === 'azure'
              ? 'Model inference API reachable via static local subscription keys'
              : L.keyAuthSafeHeadline,
          reason:
            primaryFinding?.evidence ||
            (cloud === 'azure'
              ? `${name} exposes its model inference API with disableLocalAuth=false, allowing direct API-key access outside Entra ID conditional access.`
              : `${name} allows direct inference access without scoped ${L.identityLabel} enforcement.`),
          remedyExplain:
            cloud === 'azure'
              ? 'Disable local API keys (disableLocalAuth=true) and enforce Entra ID Managed Identity authentication.'
              : `Enforce ${L.identityLabel} authentication on the inference API.`,
        };
      }
      return {
        shortWhy: `Direct external inference API access to ${hostList}:443`,
        reason:
          primaryFinding?.evidence ||
          `${name} accesses external AI model inference APIs (${hostList}) directly over port 443 without centralized ${L.gateway} or telemetry controls.`,
        remedyExplain: `Decommission direct external inference keys and route requests through your governed ${L.managedAI} gateway.`,
      };

    case 'AML.T0048':
      return {
        shortWhy: `${mutatingTools.length ? `Unapproved external action (${mutatingTools.join(', ')})` : `${isWorkloadShadow(workload) ? 'Shadow' : 'External'} AI traffic to ${hostList}`} risks external harm`,
        reason:
          primaryFinding?.evidence ||
          `${name} ${mutatingTools.length ? `triggers external emails or financial actions (${mutatingTools.join(', ')}) with no human approval` : `routes sensitive enterprise prompts externally to ${hostList}`}, creating direct operational and data-exposure harm.`,
        remedyExplain:
          'Enforce human-in-the-loop sign-off for external actions and block unapproved outbound traffic to third-party AI APIs.',
      };

    case 'AML.T0051':
      return {
        shortWhy: 'Injected override prompt triggers unauthorized tool execution',
        reason:
          primaryFinding?.evidence ||
          `${name} processed an indirect prompt injection inside user/ticket data, tricking the model into calling ${mutatingTools.join(', ') || toolList} beyond its intended scope.`,
        remedyExplain: `Enable ${L.guardrail} and separate untrusted data fields from system prompt instructions.`,
      };

    case 'AML.T0053':
      return {
        shortWhy: `Autonomous agent invokes ${dangerousTools[0] || mutatingTools[0] || toolList} without guardrails`,
        reason:
          primaryFinding?.evidence ||
          `${name} exposes ${toolList} to autonomous model invocation${privRoles.length ? ` alongside privileged roles (${privRoles.join(', ')})` : ''}${mutatingTools.length ? ' with ai.hitl.required=false' : ''}.`,
        remedyExplain: `Remove high-risk host/DB tools, enforce human approval on state-changing tools, and downgrade the workload ${L.identityNoun} to least privilege.`,
      };

    case 'AML.T0054':
      return {
        shortWhy: `Guardrail bypass risk via ${ruleIds.has('R1-GOAL-HIJACK') ? 'override prompt injection' : `unfiltered ${hostList} endpoint`}`,
        reason:
          primaryFinding?.evidence ||
          `${name} ${ruleIds.has('R1-GOAL-HIJACK') ? `lacks ${L.guardrail}, allowing override text to jailbreak agent policy` : `bypasses ${L.guardrail} by calling ${hostList} directly`}.`,
        remedyExplain: `Enable ${L.guardrail} and block direct calls to unfiltered external model providers.`,
      };

    case 'AML.T0056':
      return {
        shortWhy: 'System instructions & internal tool context exposed to extraction',
        reason:
          primaryFinding?.evidence ||
          `${name} processes unguarded inputs ${subAgents.length > 1 ? `across ${subAgents.length} unvalidated sub-agent handoffs` : `without ${L.guardrail}`}, enabling prompt extraction of system rules and tool schemas.`,
        remedyExplain: `Enable ${L.guardrail}, minimize sensitive instructions inside system prompts, and validate inter-agent payloads.`,
      };

    case 'AML.T0057':
      return {
        shortWhy: 'Confidential PII, token hashes, or NDA clauses leaked in AI telemetry',
        reason:
          primaryFinding?.evidence ||
          `${name} surfaced sensitive fields (such as SSN/card digits, token hashes, or NDA contract clauses) inside recorded LLM prompts, tool results, and outbound traces.`,
        remedyExplain: `Redact PII and secrets before prompts reach the model or telemetry pipeline, and migrate external calls to private ${L.managedAI}.`,
      };

    case 'AML.T0061':
      return {
        shortWhy: `Unvalidated handoffs propagate prompts across ${subAgents.length || 'multiple'} sub-agents`,
        reason:
          primaryFinding?.evidence ||
          `${name} forwards raw natural-language instructions across ${subAgents.join(' -> ') || 'cooperating sub-agents'} without schema validation, letting injected directives self-replicate downstream.`,
        remedyExplain:
          'Replace free-text agent handoffs with strict typed JSON contracts and per-agent capability allowlists.',
      };

    case 'AML.T0080':
      return {
        shortWhy: 'Untrusted data & PII poison multi-agent context across turns',
        reason:
          primaryFinding?.evidence ||
          `${name} carries sensitive or unvalidated data across multi-agent turns and tool calls, poisoning downstream reasoning in ${subAgents.slice(1).join(', ') || 'sub-agents'}.`,
        remedyExplain:
          'Sanitize tool outputs before re-injecting them into shared agent context and redact PII at each handoff boundary.',
      };

    default:
      return {
        shortWhy: primaryFinding?.title || `${controlId} breached in observed telemetry`,
        reason:
          primaryFinding?.evidence ||
          `${name} breached ${controlId} (${ctrl?.name || 'control'}) in observed ${L.name} telemetry.`,
        remedyExplain: `Review the ${L.cliTool} remediation command below and verify the fix with a fresh ${L.name} scan.`,
      };
  }
}

function defaultRemediationKindForCloud(cloud) {
  if (cloud === 'aws') return 'AWS_CLI';
  if (cloud === 'gcp') return 'GCLOUD_CLI';
  return 'AZURE_CLI';
}

/**
 * Evaluates a single workload against a framework matrix control cell.
 */
export function evaluateWorkloadControlCell(workload, ctrl) {
  const cloud = getWorkloadCloud(workload);
  const L = cloudLabels(cloud);
  const findings = Array.isArray(workload?.findings) ? workload.findings : [];
  const controlId = ctrl?.control_id;
  const guide = CONTROL_PLAIN_GUIDE[controlId] || {};
  const whatItChecks =
    guide.whatItChecks || `Evaluates ${ctrl?.name || controlId} against observed ${L.name} telemetry.`;

  const matchingFails = findings.filter(
    (f) =>
      f &&
      f.passed === false &&
      ((f.owasp_agentic || []).includes(controlId) ||
        (f.owasp_llm || []).includes(controlId) ||
        (f.mitre_atlas || []).includes(controlId))
  );

  const listedAsFailing =
    Array.isArray(ctrl?.failing_workloads) &&
    ctrl.failing_workloads.includes(workload?.name);

  if (matchingFails.length > 0 || listedAsFailing) {
    const primaryFinding = selectPrimaryFinding(matchingFails, controlId);
    const copy = buildControlSpecificFailureCopy(
      workload,
      controlId,
      ctrl,
      matchingFails,
      primaryFinding
    );
    const allWarnings =
      matchingFails.length > 0 && matchingFails.every((f) => f.severity === 'MEDIUM');

    return {
      status: allWarnings ? 'WARN' : 'FAIL',
      whatItChecks,
      shortWhy: copy.shortWhy,
      reason: copy.reason,
      remedyExplain: copy.remedyExplain,
      remediationCli: primaryFinding?.remediation_cli || '',
      findingType: primaryFinding?.finding_type || 'RISK_INDICATOR',
      remediationKind: primaryFinding?.remediation_kind || defaultRemediationKindForCloud(cloud),
      finding: primaryFinding,
      matchingFindings: matchingFails,
    };
  }

  if (workload?.workload_kind === 'NATIVE_MODEL_SERVICE') {
    if (!['ASI03', 'ASI10', 'LLM02', 'LLM03', 'LLM06', 'AML.T0012', 'AML.T0040'].includes(controlId)) {
      return {
        status: 'N/A',
        whatItChecks,
        shortWhy: 'Model / ML service (not an app/agent)',
        reason: `${workload.name} is an underlying ${L.name} AI / ML model service evaluated on identity, key auth, policy, tagging, and diagnostic logging controls (ASI03, ASI10, LLM02, LLM03, LLM06, AML.T0012, AML.T0040) rather than app-layer agent prompts.`,
        remedyExplain: '',
        remediationCli: '',
        finding: null,
        matchingFindings: [],
      };
    }
    return {
      status: 'PASS',
      whatItChecks,
      shortWhy: 'No mapped breach in observed telemetry',
      reason: `No mapped breach triggered for ${workload.name} on ${controlId} within observed ${L.telemetryShort} (does not certify out-of-band controls).`,
      remedyExplain: '',
      remediationCli: '',
      findingType: 'OBSERVED_EVENT',
      remediationKind: 'NONE',
      finding: findings.find((f) => f && f.passed === true) || null,
      matchingFindings: [],
    };
  }

  const isNonAgent = !workload?.is_agent;
  const agentOnlyControls = [
    'ASI01',
    'ASI02',
    'ASI04',
    'ASI05',
    'ASI07',
    'ASI08',
    'ASI09',
    'AML.T0053',
    'AML.T0061',
    'AML.T0080',
  ];
  if (isNonAgent && agentOnlyControls.includes(controlId)) {
    if (workload?.risk_level === 'SAFE' && controlId === 'ASI01') {
      return {
        status: 'PASS',
        whatItChecks,
        shortWhy: 'No mapped breach in observed telemetry',
        reason: `No mapped breach triggered for ${workload.name} on ${controlId} within observed telemetry (verify out-of-band controls independently).`,
        remedyExplain: '',
        remediationCli: '',
        findingType: 'OBSERVED_EVENT',
        remediationKind: 'NONE',
        finding: findings.find((f) => f && f.passed === true) || null,
        matchingFindings: [],
      };
    }
    return {
      status: 'N/A',
      whatItChecks,
      shortWhy: 'Non-agent app (0 sub-agents · 0 tools)',
      reason: `${ctrl?.control_id} (${ctrl?.name}) tests autonomous agent loops, sub-agent handoffs, or tool execution. ${workload.name} is a single-call non-agent LLM app with 0 sub-agents and 0 tools.`,
      remedyExplain: '',
      remediationCli: '',
      findingType: 'OBSERVED_EVENT',
      remediationKind: 'NONE',
      finding: null,
      matchingFindings: [],
    };
  }

  const tracePromptControls = [
    'ASI06',
    'LLM01',
    'LLM07',
    'LLM08',
    'LLM09',
    'LLM10',
    'AML.T0051',
    'AML.T0056',
    'AML.T0057',
  ];
  if (workload?.app_insights_enabled === false && tracePromptControls.includes(controlId)) {
    const blindspotFinding =
      findings.find(
        (f) =>
          f &&
          f.passed === false &&
          /APPLICATIONINSIGHTS|BLINDSPOT|Un-Instrumented|A14-UNKNOWN-TELEMETRY|TELEMETRY/i.test(
            `${f.rule_id || ''} ${f.title || ''} ${f.evidence || ''}`
          )
      ) || null;

    return {
      status: 'NO LOGS',
      whatItChecks,
      shortWhy: `${L.traceShort} OFF: encrypted prompt unverifiable`,
      reason: `${L.trace} telemetry is disabled on this workload (caught only via ${L.networkLog}). Metadata confirms external AI calls, while encrypted prompt payloads remain unverifiable until application logging is enabled.`,
      remedyExplain: L.traceEnableHint,
      remediationCli: blindspotFinding?.remediation_cli || '',
      findingType: blindspotFinding?.finding_type || 'VERIFIED_MISCONFIG',
      remediationKind: blindspotFinding?.remediation_kind || defaultRemediationKindForCloud(cloud),
      finding: blindspotFinding,
      matchingFindings: blindspotFinding ? [blindspotFinding] : [],
    };
  }

  return {
    status: 'PASS',
    whatItChecks,
    shortWhy: 'No mapped breach in observed telemetry',
    reason: `No mapped breach triggered for ${workload?.name || 'Workload'} on ${controlId} within observed ${L.telemetryShort} (does not certify all out-of-band framework requirements).`,
    remedyExplain: '',
    remediationCli: '',
    findingType: 'OBSERVED_EVENT',
    remediationKind: 'NONE',
    finding: findings.find((f) => f && f.passed === true) || null,
    matchingFindings: [],
  };
}
