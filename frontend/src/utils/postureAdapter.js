const KIND_LABELS = {
  MULTI_AGENT_SYSTEM: 'Multi-agent crew',
  STEALTH_SHADOW_LLM: 'Stealth shadow LLM',
  SINGLE_AGENT: 'Single agent',
  NATIVE_MODEL_SERVICE: 'Native managed AI service',
};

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
  return combined.filter((host) => !String(host).endsWith('.openai.azure.com'));
}

function getToneFromWorkload(workload) {
  const level = String(workload?.risk_level || '').toUpperCase();
  if (level === 'CRITICAL') return 'rose';
  if (level === 'HIGH') return 'apricot';
  if (level === 'GUARDED' || level === 'MEDIUM') {
    return workload?.is_shadow_ai ? 'lavender' : 'sky';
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
export function formatKindLabel(kindOrWorkload, maybeWorkload) {
  const workload =
    typeof kindOrWorkload === 'object' && kindOrWorkload !== null
      ? kindOrWorkload
      : maybeWorkload;
  const kind =
    typeof kindOrWorkload === 'object' && kindOrWorkload !== null
      ? kindOrWorkload.workload_kind
      : kindOrWorkload;

  if (kind === 'NON_AGENT_LLM_APP') {
    return workload?.is_shadow_ai ? 'External shadow LLM app' : 'Non-agent LLM app';
  }
  if (KIND_LABELS[kind]) {
    return KIND_LABELS[kind];
  }
  if (!kind) return 'AI workload';
  const normalized = String(kind).replace(/_/g, ' ').toLowerCase();
  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}

/**
 * Returns the normalized cloud identifier ('azure' | 'gcp' | 'aws') for a workload or asset.
 */
/**
 * Per-cloud wording used by the plain-language summaries. One entry per cloud replaces the scattered
 * `isGcp ? ... : ...` ternaries, so AWS gets AWS words and a fourth cloud is one more entry.
 */
export const CLOUD_LABELS = {
  azure: {
    name: 'Azure', trace: 'Application Insights', traceShort: 'App Insights', traceOff: 'telemetry',
    managedAI: 'Azure OpenAI', identityAdj: 'RBAC', inventory: 'ARM Resource Graph', tagNoun: 'tags', tagBased: 'tag-based',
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
    name: 'GCP', trace: 'Cloud Trace', traceShort: 'Cloud Trace', traceOff: 'Cloud Trace',
    managedAI: 'Vertex AI', identityAdj: 'IAM', inventory: 'Cloud Asset Inventory', tagNoun: 'labels', tagBased: 'label-based',
    safeHeadlineIdentity: 'SA',
    roleHolder: 'Service account holds broad GCP roles',
    keyAuthSafeHeadline: 'Managed AI service allowing unrestricted API key auth',
    keyAuthWhy: 'Unrestricted API key configuration permits broad model invocation.',
    traceOffWhy: 'Cloud Trace telemetry is disabled, leaving zero OpenTelemetry model spans.',
    diagOffWhy: 'Endpoint request-response logging or audit logging is disabled on this resource.',
    policyWhy: 'Org Policy or governance check reports non-compliance for this resource.',
    maintain: 'Maintain current least-privilege GCP service account binding and governed Vertex AI controls.',
  },
  aws: {
    name: 'AWS', trace: 'CloudWatch / X-Ray', traceShort: 'CloudWatch', traceOff: 'CloudWatch / X-Ray',
    managedAI: 'Amazon Bedrock', identityAdj: 'IAM', inventory: 'AWS control-plane inventory', tagNoun: 'tags', tagBased: 'tag-based',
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
  const key = typeof workloadOrCloud === 'string' ? workloadOrCloud.toLowerCase() : getWorkloadCloud(workloadOrCloud);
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

  return {
    ...posture,
    workloads,
    graph_nodes: graphNodes,
    graph_edges: graphEdges,
    total_workloads: workloads.length,
    risky_count: workloads.filter((w) => isRiskyWorkload(w)).length,
    safe_count: workloads.filter((w) => w.risk_level === 'SAFE').length,
    shadow_count: workloads.filter((w) => Boolean(w.is_shadow_ai)).length,
    agent_count: workloads.filter((w) => Boolean(w.is_agent)).length,
    multi_agent_count: workloads.filter((w) => Boolean(w.is_multi_agent)).length,
    total_tokens_24h: workloads.reduce((s, w) => s + (w.tokens_in_24h ?? 0) + (w.tokens_out_24h ?? 0), 0),
  };
}

const AWS_RESOURCE_KIND_LABELS = {
  'aws::bedrock::agent': 'Bedrock Agent',
  'aws::bedrock::provisionedmodelthroughput': 'Bedrock Provisioned Model',
  'aws::sagemaker::endpoint': 'SageMaker Endpoint',
  'aws::sagemaker::notebookinstance': 'SageMaker Notebook',
  'aws::sagemaker::trainingjob': 'SageMaker Training Job',
  'aws::sagemaker::processingjob': 'SageMaker Processing Job',
  'aws::lambda::function': 'Lambda Function',
  'aws::ec2::instance': 'EC2 Instance',
  'aws::ecs::service': 'ECS Service',
  'aws::eks::cluster': 'EKS Cluster',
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
  if (normalized.includes('aiplatform.googleapis.com')) return 'Vertex AI';
  if (normalized.includes('discoveryengine.googleapis.com')) return 'Discovery Engine';
  if (normalized.includes('run.googleapis.com')) return 'Cloud Run';
  if (normalized.includes('cloudfunctions.googleapis.com')) return 'Cloud Run Function';
  if (normalized.includes('documentai.googleapis.com')) return 'Document AI';
  if (normalized.includes('artifactregistry.googleapis.com')) return 'Artifact Registry';
  if (normalized.includes('apikeys.googleapis.com')) return 'GCP API Key';
  if (normalized.includes('.googleapis.com')) return serviceKind || 'GCP Resource';
  if (AWS_RESOURCE_KIND_LABELS[normalized]) return AWS_RESOURCE_KIND_LABELS[normalized];
  if (normalized.startsWith('aws::')) return serviceKind || 'AWS Resource';
  return 'Azure Resource';
}

/**
 * Dynamically translates a live workload record into concise executive posture copy.
 */
export function describeWorkloadPlainly(workload) {
  if (!workload) {
    return {
      headline: 'Select a discovered workload to inspect posture',
      whyFlagged:
        'Choose any discovered Azure workload to inspect its identity scope, execution spans, and network egress.',
      howCaught: 'ARM Resource Graph, Application Insights OpenTelemetry, and VNet Flow Logs.',
      recommendedAction: 'Inspect findings and apply the least-privilege Azure CLI fix.',
      surfaceTone: 'sky',
    };
  }

  const L = cloudLabels(workload);
  const surfaceTone = getToneFromWorkload(workload);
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
    const kindText = formatKindLabel(workload).replace(/\bllm\b/gi, 'LLM');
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
  } else if (workload.is_shadow_ai) {
    headline = externalHosts.length
      ? `App routing sensitive prompts externally to ${externalHosts[0]} outside ${L.managedAI}`
      : `External shadow AI application bypassing governed ${L.name} endpoints`;
  } else if (workload.workload_kind === 'NATIVE_MODEL_SERVICE' && workload.local_auth_enabled) {
    headline = L.keyAuthSafeHeadline;
  } else if (failing[0]?.title) {
    headline = failing[0].title;
  } else {
    headline = `${formatKindLabel(workload)} flagged with ${riskLevel.toLowerCase()} risk exposure`;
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
      whyParts.push(
        `${L.roleHolder} (${privilegedRoles.join(', ')}).`
      );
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
        `Missing required governance ${L.tagNoun} (${workload.missing_governance_tags.join(', ')}), flagged as ${L.tagBased} shadow AI.`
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

  const sourceList = sources.length
    ? sources.join(', ')
    : L.inventory;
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
export function splitRiskyAndSafe(workloads = []) {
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
    shadowApps: sorted.filter((w) => Boolean(w?.is_shadow_ai)),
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
  const isGcp = getWorkloadCloud(workload) === 'gcp';
  const isAws = getWorkloadCloud(workload) === 'aws';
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

  const telemetryBlindspot =
    workload?.app_insights_enabled === false &&
    workload?.workload_kind !== 'NATIVE_MODEL_SERVICE';

  return { badges, telemetryBlindspot };
}

const CONTROL_PLAIN_GUIDE = {
  ASI01: {
    whatItChecks:
      'Checks whether untrusted text (such as a support ticket, email, or document) or unauthenticated public endpoints can steer an AI agent into running unauthorized actions.',
    preferredRules: ['R1-GOAL-HIJACK', 'G5-PUBLIC-INVOKER-ALLUSERS', 'A4-PUBLIC-AI-ENDPOINT'],
  },
  ASI02: {
    whatItChecks:
      'Checks whether an AI agent can call connected tools (like database queries, refunds, or email senders) with unsafe arguments or without strict server-side checks.',
    preferredRules: ['R2-DANGEROUS-TOOLS', 'R3-NO-HITL'],
  },
  ASI03: {
    whatItChecks:
      'Checks whether the AI app or model service uses overly broad cloud roles (like Contributor or default Compute SA), static/unrestricted API keys, or non-compliant policies.',
    preferredRules: ['R4-OVERPRIV-RBAC', 'R4-LOCAL-KEY-AUTH', 'R13-AZURE-POLICY-NONCOMPLIANT', 'G3-DEFAULT-COMPUTE-SA', 'G4-UNRESTRICTED-API-KEY', 'A5-OVERPRIV-EXECUTION-ROLE', 'A11-SECRET-LIKE-ENV-NAMES'],
  },
  ASI04: {
    whatItChecks:
      'Checks whether autonomous agents rely on external unvetted inference endpoints, static API keys, or unverified dependencies alongside live tool execution.',
    preferredRules: ['R8-SHADOW-EGRESS', 'A6-STEALTH-SHADOW-EGRESS', 'A13-NETWORK-BEHAVIOUR-ANOMALY'],
  },
  ASI05: {
    whatItChecks:
      'Checks whether text generated by a model can directly trigger shell commands, scripts, or host binaries inside the container.',
    preferredRules: ['R2-DANGEROUS-TOOLS'],
  },
  ASI06: {
    whatItChecks:
      'Checks whether private records or untrusted external text get pulled into shared model context and logs where later turns can leak or act on them.',
    preferredRules: ['R7-PII-EXPOSURE'],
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
      'Checks for shadow AI apps calling external model providers, untagged/unlabelled AI resources lacking owner/agent/repo metadata, or services with telemetry/logging disabled.',
    preferredRules: ['R9-DARK-AI-BLINDSPOT', 'R8-SHADOW-EGRESS', 'R12-UNTAGGED-SHADOW-AI', 'R11-NO-DIAGNOSTIC-LOGS', 'R14-AML-NO-DATA-COLLECTION', 'G1-VERTEX-LOGGING-OFF', 'G2-UNLABELLED-SHADOW-AI', 'G6-MISSING-DATA-ACCESS-LOGS', 'A1-BEDROCK-INVOCATION-LOGGING-OFF', 'A6-STEALTH-SHADOW-EGRESS', 'A7-NO-CLOUDTRAIL', 'A8-NO-VPC-FLOW-LOGS', 'A9-SHARED-ENI-UNCERTAINTY', 'A10-UNTAGGED-AI-ASSET', 'A13-NETWORK-BEHAVIOUR-ANOMALY', 'A14-UNKNOWN-TELEMETRY-COVERAGE'],
  },
  LLM01: {
    whatItChecks:
      'Checks whether crafted user input, upstream text, or unauthenticated public AI endpoints can override system instructions in chat or agent prompts.',
    preferredRules: ['R1-GOAL-HIJACK', 'R5-INTER-AGENT', 'G5-PUBLIC-INVOKER-ALLUSERS', 'A2-BEDROCK-NO-GUARDRAIL'],
  },
  LLM02: {
    whatItChecks:
      'Checks whether confidential data (SSN or card digits, token hashes, or private contract text) leaks into logs or out to third-party AI servers, or runs without endpoint request-response logging.',
    preferredRules: ['R7-PII-EXPOSURE', 'R9-DARK-AI-BLINDSPOT', 'R8-SHADOW-EGRESS', 'G1-VERTEX-LOGGING-OFF', 'A1-BEDROCK-INVOCATION-LOGGING-OFF', 'A3-UNENCRYPTED-AI-ENDPOINT', 'A12-KB-BUCKET-UNENCRYPTED', 'A11-SECRET-LIKE-ENV-NAMES'],
  },
  LLM03: {
    whatItChecks:
      'Checks whether an AI workload holds excessive agency — combining broad cloud permissions, default compute SAs, unrestricted API keys, public invokers, risky tools, or missing governance labels.',
    preferredRules: ['R4-OVERPRIV-RBAC', 'R3-NO-HITL', 'R2-DANGEROUS-TOOLS', 'R4-LOCAL-KEY-AUTH', 'R13-AZURE-POLICY-NONCOMPLIANT', 'R12-UNTAGGED-SHADOW-AI', 'G2-UNLABELLED-SHADOW-AI', 'G3-DEFAULT-COMPUTE-SA', 'G4-UNRESTRICTED-API-KEY', 'G5-PUBLIC-INVOKER-ALLUSERS', 'A5-OVERPRIV-EXECUTION-ROLE', 'A10-UNTAGGED-AI-ASSET', 'A4-PUBLIC-AI-ENDPOINT'],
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
      'Checks whether missing iteration caps, missing token rate limits, disabled Monitor/Vertex/Data Access audit logging, or unlogged shadow calls bypass quota and audit visibility.',
    preferredRules: ['R6-RUNAWAY-LOOP', 'R9-DARK-AI-BLINDSPOT', 'R11-NO-DIAGNOSTIC-LOGS', 'R14-AML-NO-DATA-COLLECTION', 'G1-VERTEX-LOGGING-OFF', 'G6-MISSING-DATA-ACCESS-LOGS', 'A1-BEDROCK-INVOCATION-LOGGING-OFF', 'A7-NO-CLOUDTRAIL', 'A14-UNKNOWN-TELEMETRY-COVERAGE'],
  },
  LLM07: {
    whatItChecks:
      'Checks whether autonomous or ungrounded model claims trigger external emails or financial actions with ai.hitl.required=false and no human verification.',
    preferredRules: ['R3-NO-HITL'],
  },
  LLM08: {
    whatItChecks:
      'Checks whether hidden system instructions, tool schemas, API token hashes, or internal workflow parameters leak into model logs or external egress.',
    preferredRules: ['R7-PII-EXPOSURE', 'R1-GOAL-HIJACK', 'A12-KB-BUCKET-UNENCRYPTED'],
  },
  LLM09: {
    whatItChecks:
      'Checks whether shared retrieval/context memory mixes sensitive PII or private contracts across sessions or over-privileged storage scopes.',
    preferredRules: ['R7-PII-EXPOSURE'],
  },
  LLM10: {
    whatItChecks:
      'Checks whether raw LLM output flows unchecked straight into SQL queries, shell commands, or host execution tools without parameterization.',
    preferredRules: ['R2-DANGEROUS-TOOLS'],
  },
  'AML.T0012': {
    whatItChecks:
      'MITRE ATLAS technique where attackers abuse over-privileged Managed Identities, default Compute SAs, static/unrestricted API keys, or non-compliant policy configurations to pivot across AI resources.',
    preferredRules: ['R4-OVERPRIV-RBAC', 'R4-LOCAL-KEY-AUTH', 'R13-AZURE-POLICY-NONCOMPLIANT', 'G3-DEFAULT-COMPUTE-SA', 'G4-UNRESTRICTED-API-KEY'],
  },
  'AML.T0024': {
    whatItChecks:
      'MITRE ATLAS technique where sensitive internal data, PII, or proprietary contracts are exfiltrated out to external inference APIs over HTTPS.',
    preferredRules: ['R8-SHADOW-EGRESS'],
  },
  'AML.T0034': {
    whatItChecks:
      'MITRE ATLAS technique where repeated agent retries or unmonitored background AI calls silently drain token quota and cloud budget.',
    preferredRules: ['R6-RUNAWAY-LOOP', 'R9-DARK-AI-BLINDSPOT'],
  },
  'AML.T0040': {
    whatItChecks:
      'MITRE ATLAS technique where callers access external shadow inference APIs, static/unrestricted API keys, public unauthenticated endpoints, untagged/unlabelled AI services, or unlogged model endpoints.',
    preferredRules: ['R8-SHADOW-EGRESS', 'R9-DARK-AI-BLINDSPOT', 'R4-LOCAL-KEY-AUTH', 'R12-UNTAGGED-SHADOW-AI', 'R11-NO-DIAGNOSTIC-LOGS', 'R14-AML-NO-DATA-COLLECTION', 'G1-VERTEX-LOGGING-OFF', 'G2-UNLABELLED-SHADOW-AI', 'G4-UNRESTRICTED-API-KEY', 'G5-PUBLIC-INVOKER-ALLUSERS', 'G6-MISSING-DATA-ACCESS-LOGS'],
  },
  'AML.T0048': {
    whatItChecks:
      'MITRE ATLAS technique where unapproved external actions or unvetted third-party AI calls cause financial, operational, or reputational harm.',
    preferredRules: ['R3-NO-HITL', 'R8-SHADOW-EGRESS'],
  },
  'AML.T0051': {
    whatItChecks:
      'MITRE ATLAS technique where hidden instructions inside input data steer the model into leaking private data or calling unauthorized tools.',
    preferredRules: ['R1-GOAL-HIJACK'],
  },
  'AML.T0053': {
    whatItChecks:
      'MITRE ATLAS technique where an autonomous agent invokes attached shell, SQL, refund, or email tools without strict validation or human sign-off.',
    preferredRules: ['R2-DANGEROUS-TOOLS', 'R3-NO-HITL'],
  },
  'AML.T0054': {
    whatItChecks:
      'MITRE ATLAS technique where adversarial prompts or unguarded external model endpoints bypass system safety guardrails and policy boundaries.',
    preferredRules: ['R1-GOAL-HIJACK', 'R8-SHADOW-EGRESS'],
  },
  'AML.T0056': {
    whatItChecks:
      'MITRE ATLAS technique where crafted prompts or unvalidated inter-agent handoffs extract hidden system instructions and tool definitions.',
    preferredRules: ['R1-GOAL-HIJACK', 'R5-INTER-AGENT'],
  },
  'AML.T0057': {
    whatItChecks:
      'MITRE ATLAS technique where confidential records, customer PII, or internal database rows leak through LLM responses and telemetry traces.',
    preferredRules: ['R7-PII-EXPOSURE'],
  },
  'AML.T0061': {
    whatItChecks:
      'MITRE ATLAS technique where self-propagating instructions are forwarded unvalidated across multi-agent handoffs from one agent to the next.',
    preferredRules: ['R5-INTER-AGENT'],
  },
  'AML.T0080': {
    whatItChecks:
      'MITRE ATLAS technique where untrusted text or sensitive records poison shared agent context across multi-agent turns and tool calls.',
    preferredRules: ['R5-INTER-AGENT', 'R7-PII-EXPOSURE'],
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
        shortWhy: 'Unlabelled GCP shadow AI resource (missing owner/agent/repo labels)',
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
  if (/^A\d/.test(String(primaryFinding?.rule_id || ''))) {
    const awsCopy = buildAwsFindingCopy(workload, primaryFinding);
    if (awsCopy) return awsCopy;
  }
  if (String(primaryFinding?.rule_id || '').startsWith('G')) {
    const gcpCopy = buildGcpFindingCopy(workload, primaryFinding);
    if (gcpCopy) return gcpCopy;
  }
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
        shortWhy: ruleIds.has('R1-GOAL-HIJACK') && primaryFinding?.finding_type === 'OBSERVED_EVENT'
          ? 'Override phrases observed in prompt/tool telemetry'
          : 'High-impact tools reachable on untrusted text paths',
        reason: primaryFinding?.evidence || `${name} exposes ${mutatingTools.join(', ') || toolList} on untrusted text paths; read-only telemetry cannot confirm source-code delimiting or Azure Prompt Shields configuration.`,
        remedyExplain:
          'Turn on Azure AI Prompt Shields on the model endpoint and isolate untrusted ticket/document fields inside structured JSON so user data cannot steer tool choices.',
      };

    case 'ASI02':
      return {
        shortWhy: `Agent invokes ${dangerousTools.join(', ') || toolList} from raw model args`,
        reason: `${name} passes model-generated arguments directly into ${dangerousTools.join(', ') || toolList} without a strict parameter allowlist, meaning a manipulated prompt can misuse legitimate tools.`,
        remedyExplain:
          'Validate every tool argument against a strict server-side schema, restrict database tools to read-only views, and disable host/shell execution flags in container settings.',
      };

    case 'ASI03':
      if (ruleIds.has('R13-AZURE-POLICY-NONCOMPLIANT') && !workload?.local_auth_enabled && privRoles.length === 0) {
        return {
          shortWhy: 'Azure Policy reports NonCompliant state',
          reason: primaryFinding?.evidence || `Microsoft.PolicyInsights flagged ${name} as NonCompliant against active governance policy assignments.`,
          remedyExplain:
            'Inspect the non-compliant policy assignment in Azure Policy (or the Azure Posture tab) and align resource configuration with the assigned policy.',
        };
      }
      if (workload?.local_auth_enabled && privRoles.length === 0) {
        return {
          shortWhy: 'Static subscription API keys enabled (disableLocalAuth=false)',
          reason: `${name} still permits static API key authentication alongside Microsoft Entra ID, so anyone holding a leaked subscription key can call the model without RBAC identity checks.`,
          remedyExplain:
            'Set disableLocalAuth=true on the Azure OpenAI resource so only Microsoft Entra ID Managed Identities with least-privilege roles can request completions.',
        };
      }
      return {
        shortWhy: `Managed Identity holds over-privileged ${privRoles.join(', ') || 'Azure'} role(s)`,
        reason: `${name}'s Managed Identity holds ${privRoles.join(', ') || 'elevated Contributor permissions'} across the scope instead of a narrow Cognitive Services OpenAI User role, widening its blast radius if compromised.`,
        remedyExplain:
          'Remove broad Contributor and Storage Data Contributor assignments from this workload identity, leaving only the scoped Cognitive Services OpenAI User role on the single AI account.',
      };

    case 'ASI04':
      return {
        shortWhy: `Agentic supply chain calls external ${hostList}:443 with ${toolList}`,
        reason: `${name} pairs autonomous tool execution (${toolList}) with unvetted external inference endpoints (${hostList}) and static credentials outside Azure supply-chain governance.`,
        remedyExplain:
          'Move all agent model calls onto approved, Entra-authenticated Azure OpenAI deployments and remove unvetted third-party AI SDK endpoints.',
      };

    case 'ASI05':
      return {
        shortWhy: `Host/DB tool names observed (${dangerousTools.join(', ') || 'shell/SQL'})`,
        reason: `OpenTelemetry spans show ${name} exposing ${dangerousTools.join(', ') || 'host shell or SQL tools'} directly from LLM tool decisions. Tool presence indicates elevated execution risk rather than proven injection.`,
        remedyExplain:
          'Disable shell and raw SQL execution tools from the agent runtime (ALLOW_SHELL_TOOLS=false) and replace them with read-only, parameterized diagnostic APIs.',
      };

    case 'ASI06':
      return {
        shortWhy: 'Sensitive PII or contract terms enter prompt context & telemetry',
        reason: `${name} pulls sensitive tokens (such as SSN digits, card digits, API token hashes, or private contract text) into its prompt context and execution logs where later agent turns can expose or act on them.`,
        remedyExplain:
          'Add PII redaction middleware (such as Azure AI Language PII or Presidio) before storing context or emitting telemetry, and tag external documents as untrusted.',
      };

    case 'ASI07':
      return {
        shortWhy: `${subAgents.length || 'Multiple'} agents pass unvalidated handoff prompts`,
        reason: `${name} chains ${subAgents.length || 'multiple'} cooperating agents (${subAgents.join(' -> ') || 'multi-agent crew'}) using plain text handoffs with no schema verification or per-agent permission boundaries.`,
        remedyExplain:
          'Enforce typed JSON schemas and per-agent capability allowlists on every inter-agent handoff so a compromised planner cannot instruct downstream SQL or shell agents arbitrarily.',
      };

    case 'ASI08':
      return {
        shortWhy: `Cascading retry loop reached ${maxSpans || 'nested'} spans in one trace`,
        reason: `A single trace on ${name} triggered ${maxSpans || 'repeated'} nested LLM and tool spans across agents without a circuit breaker, letting one failed step cascade into repeated retries.`,
        remedyExplain:
          'Enforce a hard MAX_AGENT_ITERATIONS cap (for example, 4 steps) and add circuit-breaker logic that stops retries on repeated tool errors.',
      };

    case 'ASI09':
      return {
        shortWhy: `State-changing tools (${mutatingTools.join(', ') || toolList}) lack verified HITL gate`,
        reason: primaryFinding?.evidence || `${name} invokes high-impact actions (${mutatingTools.join(', ') || toolList}) without a verified human-in-the-loop approval gate in observed telemetry.`,
        remedyExplain:
          'Require a signed human-in-the-loop confirmation webhook before running any state-changing financial, email, or host action.',
      };

    case 'ASI10':
      if (ruleIds.has('R12-UNTAGGED-SHADOW-AI') && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'Untagged shadow AI resource (missing owner/agent/repo tags)',
          reason: primaryFinding?.evidence || `${name} lacks required ARM governance tags (owner, agent, repo), marking it as an untracked shadow AI deployment.`,
          remedyExplain:
            'Apply required owner, agent, and repo tags to the Azure resource and register its ownership in the AI Registry.',
        };
      }
      if (ruleIds.has('R11-NO-DIAGNOSTIC-LOGS') && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'Azure Monitor diagnostic settings missing',
          reason: primaryFinding?.evidence || `${name} has zero Azure Monitor diagnostic settings configured, leaving audit and inference logs uncollected.`,
          remedyExplain:
            'Attach a diagnostic setting routing allLogs to your Log Analytics workspace so inference and audit events are recorded.',
        };
      }
      if (ruleIds.has('R14-AML-NO-DATA-COLLECTION') && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'Azure ML endpoint missing data collection',
          reason: primaryFinding?.evidence || `${name} has online endpoint deployments without dataCollector.collections enabled.`,
          remedyExplain:
            'Enable deployment data collection on the Azure ML online endpoint to capture inference payloads for drift and safety auditing.',
        };
      }
      if (workload?.app_insights_enabled === false) {
        return {
          shortWhy: `App Insights OFF + rogue egress to ${hostList}:443`,
          reason: `${name} runs outside Azure AI governance with Application Insights intentionally disabled, and was caught only because VNet flow logs observed port-443 traffic to ${hostList}.`,
          remedyExplain:
            'Remove DISABLE_APP_INSIGHTS, bind Application Insights so OpenTelemetry spans are captured, and apply an outbound NSG deny rule blocking unapproved external AI endpoints.',
        };
      }
      return {
        shortWhy: `Ungoverned external shadow AI traffic to ${hostList}:443`,
        reason: `${name} bypasses governed Azure OpenAI endpoints by sending model prompts directly to ${hostList} over port 443 with static API keys.`,
        remedyExplain:
          'Route model traffic through the governed Azure OpenAI / APIM gateway using Managed Identity and block direct outbound port-443 egress to external LLM hosts via NSG rules.',
      };

    case 'LLM01':
      if (ruleIds.has('R1-GOAL-HIJACK')) {
        return {
          shortWhy: 'Crafted ticket/user input overrides agent instructions',
          reason: `Trace logs on ${name} show injected override phrases inside user or ticket input steering the model directly into calling ${mutatingTools.join(', ') || toolList}.`,
          remedyExplain:
            'Enable Azure Prompt Shields on the model deployment and separate system instructions from untrusted user text using structured message roles.',
        };
      }
      return {
        shortWhy: `Unvalidated prompt handoffs across ${subAgents.join(' -> ') || 'sub-agents'}`,
        reason: `${name} forwards raw text prompts between ${subAgents.join(' -> ') || 'sub-agents'} without re-validating instructions, allowing prompt injection in one step to propagate downstream.`,
        remedyExplain:
          'Sanitize and schema-validate payloads passed between agents instead of forwarding raw natural-language prompts.',
      };

    case 'LLM02':
      if (ruleIds.has('R7-PII-EXPOSURE')) {
        return {
          shortWhy: 'PII, token hashes, or private NDA text exposed in AI logs',
          reason: `${name} exposed sensitive data (such as SSN/card last-4 digits, API token hashes, or confidential contract clauses) inside recorded prompts, tool outputs, or external requests.`,
          remedyExplain:
            'Mask PII and secrets before prompts leave the service or hit logs, and block confidential documents from being sent to third-party inference providers.',
        };
      }
      if (workload?.app_insights_enabled === false) {
        return {
          shortWhy: `Unmonitored data egress to ${hostList}:443 with telemetry off`,
          reason: `${name} sends outbound payloads to ${hostList} with Application Insights turned off, creating an un-audited data exfiltration channel outside Azure governance.`,
          remedyExplain:
            'Re-enable Application Insights logging for audit visibility and block unapproved outbound traffic to external AI APIs at the VNet NSG.',
        };
      }
      return {
        shortWhy: `Data leaves Azure boundary to external ${hostList}:443`,
        reason: `${name} transmits prompt payloads out of your Azure tenant to ${hostList}, exposing organizational data to a third-party external endpoint.`,
        remedyExplain:
          'Migrate the workload to your tenant-private Azure OpenAI deployment and deny outbound TLS connections to external LLM domains.',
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
          reason: primaryFinding?.evidence || `${name} is missing owner, agent, and repo ARM tags.`,
          remedyExplain:
            'Tag the resource with owner, agent, and repo metadata and link it to its IaC repository.',
        };
      }
      if (workload?.local_auth_enabled && privRoles.length === 0 && tools.length === 0) {
        return {
          shortWhy: 'Static API keys widen model access beyond Entra ID roles',
          reason: `${name} allows local subscription keys (disableLocalAuth=false), granting full model access to anyone holding a shared key instead of enforcing per-app Entra ID RBAC.`,
          remedyExplain:
            'Disable local key authentication (disableLocalAuth=true) so every caller authenticates via a scoped Microsoft Entra ID Managed Identity.',
        };
      }
      return {
        shortWhy: `Excessive agency: ${[
          privRoles.length ? `${privRoles.length} broad role(s)` : '',
          tools.length ? `${tools.length} tool(s)` : '',
          mutatingTools.length ? 'no HITL' : '',
        ]
          .filter(Boolean)
          .join(' + ')}`,
        reason: `${name} combines ${[
          privRoles.length ? `over-privileged roles (${privRoles.join(', ')})` : '',
          tools.length ? `powerful tools (${toolList})` : '',
          mutatingTools.length ? 'missing human approval gates' : '',
        ]
          .filter(Boolean)
          .join(', ')}, giving the model excessive agency beyond its intended scope.`,
        remedyExplain:
          'Apply least privilege at both layers: strip broad Azure RBAC roles down to OpenAI User, trim unnecessary tools, and require human approval on mutating actions.',
      };

    case 'LLM04':
      return {
        shortWhy: `Depends on unapproved external model supply (${hostList})`,
        reason: `${name} relies on an unvetted external model provider (${hostList}) using static keys instead of an approved Azure-hosted model deployment.`,
        remedyExplain:
          'Replace external model endpoints and static API keys with vetted Azure OpenAI deployments governed by Managed Identity and content filters.',
      };

    case 'LLM05':
      return {
        shortWhy: `Unvetted external endpoint (${hostList}) lacks provenance controls`,
        reason: `${name} routes prompts to ${hostList} outside Azure model governance where model weights, fine-tuning provenance, and poisoning safeguards cannot be verified.`,
        remedyExplain:
          'Pin inference strictly to tenant-governed Azure OpenAI deployments with verified model versions and content safety filters.',
      };

    case 'LLM06':
      if (ruleIds.has('R11-NO-DIAGNOSTIC-LOGS')) {
        return {
          shortWhy: 'Azure Monitor diagnostic logging disabled on AI service',
          reason: primaryFinding?.evidence || `${name} has zero diagnostic settings attached, leaving token metrics and audit logs unrouted.`,
          remedyExplain:
            'Create an Azure Monitor diagnostic setting sending allLogs to your Log Analytics workspace.',
        };
      }
      if (ruleIds.has('R14-AML-NO-DATA-COLLECTION')) {
        return {
          shortWhy: 'Azure ML endpoint data collection disabled',
          reason: primaryFinding?.evidence || `${name} has online deployments without dataCollector configured.`,
          remedyExplain:
            'Enable data_collector.collections on the Azure ML online deployment.',
        };
      }
      if (ruleIds.has('R6-RUNAWAY-LOOP')) {
        return {
          shortWhy: `Unbounded loop generated ${maxSpans || 'excessive'} spans without cap`,
          reason: `A single request on ${name} spiraled into ${maxSpans || 'repeated'} nested model and tool calls because there is no iteration limit or token budget circuit breaker.`,
          remedyExplain:
            'Configure MAX_AGENT_ITERATIONS=4 in the agent loop and add an Azure API Management token-rate-limit policy to cap runaway spend.',
        };
      }
      return {
        shortWhy: 'Unmonitored external AI traffic bypasses token quotas & cost alerts',
        reason: `${name} sends outbound AI requests to ${hostList} with Application Insights disabled, bypassing Azure Monitor token metering and consumption limits.`,
        remedyExplain:
          'Re-enable Application Insights telemetry and route calls through Azure API Management with explicit token-per-minute limits.',
      };

    case 'LLM07':
      return {
        shortWhy: `Ungrounded autonomous actions (${mutatingTools.join(', ') || toolList}) run with no HITL`,
        reason: `${name} commits unverified claims and state-changing actions (${mutatingTools.join(', ') || toolList}) automatically with ai.hitl.required=false and no grounding verification.`,
        remedyExplain:
          'Require human confirmation before executing financial or external communication tools and verify claims against authoritative database records.',
      };

    case 'LLM08':
      return {
        shortWhy: 'Hidden system context, token hashes, or schemas exposed in logs',
        reason: `${name} surfaces sensitive internal context (such as API token hashes, internal workflow parameters, or prompt details) inside recorded telemetry or external payloads.`,
        remedyExplain:
          'Scrub internal metadata, credentials, and system instructions from application logs and enforce Prompt Shields on model inputs.',
      };

    case 'LLM09':
      return {
        shortWhy: 'Shared retrieval context exposes PII across tools & privileged storage',
        reason: `${name} pulls sensitive customer records or shared storage data into live model context alongside ${privRoles.length ? `broad storage access (${privRoles.join(', ')})` : `retrieval tools (${toolList})`}.`,
        remedyExplain:
          'Isolate retrieval indexes by tenant/user session, enforce document-level ACLs, and downgrade storage Managed Identity permissions.',
      };

    case 'LLM10':
      return {
        shortWhy: `Model output flows unchecked into ${dangerousTools.join(', ') || 'SQL/shell tools'}`,
        reason: `${name} feeds LLM-generated output straight into ${dangerousTools.join(', ') || 'database and shell tools'} without output validation or parameterization.`,
        remedyExplain:
          'Treat every LLM response as untrusted input: enforce strict output validation and parameterized queries, and disable raw shell execution.',
      };

    case 'AML.T0012':
      if (ruleIds.has('R13-AZURE-POLICY-NONCOMPLIANT') && !workload?.local_auth_enabled && privRoles.length === 0) {
        return {
          shortWhy: 'Non-compliant Azure Policy configuration on AI asset',
          reason: primaryFinding?.evidence || `Microsoft.PolicyInsights reported NonCompliant policy state for ${name}.`,
          remedyExplain:
            'Audit and remediate the failing Azure Policy assignment on this resource.',
        };
      }
      if (workload?.local_auth_enabled && privRoles.length === 0) {
        return {
          shortWhy: 'Valid static API keys bypass per-identity Entra RBAC',
          reason: `${name} allows local subscription keys (disableLocalAuth=false), letting any valid static key invoke the model without Entra ID audit attribution.`,
          remedyExplain:
            'Set disableLocalAuth=true on the Azure OpenAI account so only scoped Managed Identities can authenticate.',
        };
      }
      return {
        shortWhy: `Valid Managed Identity holds over-privileged ${privRoles.join(', ') || 'Contributor'} role`,
        reason: `${name}'s valid Entra Managed Identity carries ${privRoles.join(', ') || 'broad Contributor permissions'}, enabling lateral access across storage and AI accounts.`,
        remedyExplain:
          'Strip privileged Contributor roles from the Managed Identity and retain only Cognitive Services OpenAI User.',
      };

    case 'AML.T0024':
      return {
        shortWhy: `Exfiltration path to external AI inference API (${hostList}:443)`,
        reason: `${name} sends outbound HTTPS inference payloads containing internal or sensitive data to ${hostList} outside your Azure tenant boundary.`,
        remedyExplain:
          'Route all model inference to private Azure OpenAI deployments and block outbound port-443 egress to external LLM APIs via NSG.',
      };

    case 'AML.T0034':
      if (ruleIds.has('R6-RUNAWAY-LOOP')) {
        return {
          shortWhy: `Retry loop burns tokens across ${maxSpans || 'multiple'} nested spans`,
          reason: `${name} entered a cascading ${maxSpans || 'multi'}-span retry cycle in one operation, allowing crafted or failing inputs to harvest compute and token budget.`,
          remedyExplain:
            'Cap max agent steps per request and enforce token-per-minute quotas in Azure API Management.',
        };
      }
      return {
        shortWhy: 'Unlogged external AI calls run without token or cost tracking',
        reason: `${name} has Application Insights disabled while making external port-443 AI calls to ${hostList}, preventing Azure Monitor from tracking token usage or alerting on cost spikes.`,
        remedyExplain:
          'Re-enable Application Insights telemetry and route calls through Azure OpenAI / APIM so token consumption alerts fire normally.',
      };

    case 'AML.T0040':
      if (ruleIds.has('R12-UNTAGGED-SHADOW-AI') && !workload?.local_auth_enabled && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'Untagged shadow AI service without ownership metadata',
          reason: primaryFinding?.evidence || `${name} lacks owner, agent, and repo ARM tags.`,
          remedyExplain:
            'Apply governance tags (owner, agent, repo) and approve or retire the asset in the AI Registry.',
        };
      }
      if (ruleIds.has('R11-NO-DIAGNOSTIC-LOGS') && !workload?.local_auth_enabled && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'AI inference service missing Monitor diagnostic settings',
          reason: primaryFinding?.evidence || `${name} has no diagnostic settings configured to log inference API calls.`,
          remedyExplain:
            'Enable Azure Monitor diagnostic settings to route inference and audit logs to Log Analytics.',
        };
      }
      if (ruleIds.has('R14-AML-NO-DATA-COLLECTION') && !workload?.local_auth_enabled && !workload?.network_egress_hosts?.length) {
        return {
          shortWhy: 'AML endpoint inference payloads uncollected',
          reason: primaryFinding?.evidence || `${name} has deployed endpoints with data collection disabled.`,
          remedyExplain:
            'Enable dataCollector.collections on the Azure ML online deployment.',
        };
      }
      if (workload?.local_auth_enabled) {
        return {
          shortWhy: 'Model inference API reachable via static local subscription keys',
          reason: `${name} exposes its model inference API with disableLocalAuth=false, allowing direct API-key access outside Entra ID conditional access.`,
          remedyExplain:
            'Disable local API keys (disableLocalAuth=true) and enforce Entra ID Managed Identity authentication.',
        };
      }
      return {
        shortWhy: `Direct external inference API access to ${hostList}:443`,
        reason: `${name} accesses external AI model inference APIs (${hostList}) directly over port 443 without centralized Azure API Management or telemetry controls.`,
        remedyExplain:
          'Decommission direct external inference keys and route requests through your governed Azure OpenAI gateway.',
      };

    case 'AML.T0048':
      return {
        shortWhy: `${mutatingTools.length ? `Unapproved external action (${mutatingTools.join(', ')})` : `Shadow AI traffic to ${hostList}`} risks external harm`,
        reason: `${name} ${mutatingTools.length ? `triggers external emails or financial actions (${mutatingTools.join(', ')}) with no human approval` : `routes sensitive enterprise prompts externally to ${hostList}`}, creating direct operational and data-exposure harm.`,
        remedyExplain:
          'Enforce human-in-the-loop sign-off for external actions and block unapproved outbound traffic to third-party AI APIs.',
      };

    case 'AML.T0051':
      return {
        shortWhy: 'Injected override prompt triggers unauthorized tool execution',
        reason: `${name} processed an indirect prompt injection inside user/ticket data, tricking the model into calling ${mutatingTools.join(', ') || toolList} beyond its intended scope.`,
        remedyExplain:
          'Enable Azure Prompt Shields and separate untrusted data fields from system prompt instructions.',
      };

    case 'AML.T0053':
      return {
        shortWhy: `Autonomous agent invokes ${dangerousTools[0] || mutatingTools[0] || toolList} without guardrails`,
        reason: `${name} exposes ${toolList} to autonomous model invocation${privRoles.length ? ` alongside privileged roles (${privRoles.join(', ')})` : ''}${mutatingTools.length ? ' with ai.hitl.required=false' : ''}.`,
        remedyExplain:
          'Remove high-risk host/DB tools, enforce human approval on state-changing tools, and downgrade the workload Managed Identity to least privilege.',
      };

    case 'AML.T0054':
      return {
        shortWhy: `Guardrail bypass risk via ${ruleIds.has('R1-GOAL-HIJACK') ? 'override prompt injection' : `unfiltered ${hostList} endpoint`}`,
        reason: `${name} ${ruleIds.has('R1-GOAL-HIJACK') ? 'lacks Azure Prompt Shields, allowing override text to jailbreak agent policy' : `bypasses Azure Content Safety filters by calling ${hostList} directly`}.`,
        remedyExplain:
          'Enable Azure AI Content Safety & Prompt Shields and block direct calls to unfiltered external model providers.',
      };

    case 'AML.T0056':
      return {
        shortWhy: 'System instructions & internal tool context exposed to extraction',
        reason: `${name} processes unguarded inputs ${subAgents.length > 1 ? `across ${subAgents.length} unvalidated sub-agent handoffs` : 'without Prompt Shields'}, enabling prompt extraction of system rules and tool schemas.`,
        remedyExplain:
          'Enable Prompt Shields, minimize sensitive instructions inside system prompts, and validate inter-agent payloads.',
      };

    case 'AML.T0057':
      return {
        shortWhy: 'Confidential PII, token hashes, or NDA clauses leaked in AI telemetry',
        reason: `${name} surfaced sensitive fields (such as SSN/card digits, token hashes, or NDA contract clauses) inside recorded LLM prompts, tool results, and outbound traces.`,
        remedyExplain:
          'Redact PII and secrets before prompts reach the model or telemetry pipeline, and migrate external calls to private Azure OpenAI.',
      };

    case 'AML.T0061':
      return {
        shortWhy: `Unvalidated handoffs propagate prompts across ${subAgents.length || 'multiple'} sub-agents`,
        reason: `${name} forwards raw natural-language instructions across ${subAgents.join(' -> ') || 'cooperating sub-agents'} without schema validation, letting injected directives self-replicate downstream.`,
        remedyExplain:
          'Replace free-text agent handoffs with strict typed JSON contracts and per-agent capability allowlists.',
      };

    case 'AML.T0080':
      return {
        shortWhy: 'Untrusted data & PII poison multi-agent context across turns',
        reason: `${name} carries sensitive or unvalidated data across multi-agent turns and tool calls, poisoning downstream reasoning in ${subAgents.slice(1).join(', ') || 'sub-agents'}.`,
        remedyExplain:
          'Sanitize tool outputs before re-injecting them into shared agent context and redact PII at each handoff boundary.',
      };

    default:
      return {
        shortWhy: primaryFinding?.title || `${controlId} breached in live telemetry`,
        reason:
          primaryFinding?.evidence ||
          `${name} breached ${controlId} (${ctrl?.name || 'control'}) in live telemetry.`,
        remedyExplain:
          'Review the Azure CLI remediation command below and verify the fix with a fresh Azure crawl.',
      };
  }
}

/**
 * Evaluates a single workload against a framework matrix control cell.
 */
export function evaluateWorkloadControlCell(workload, ctrl) {
  const findings = Array.isArray(workload?.findings) ? workload.findings : [];
  const controlId = ctrl?.control_id;
  const guide = CONTROL_PLAIN_GUIDE[controlId] || {};
  const whatItChecks =
    guide.whatItChecks || `Evaluates ${ctrl?.name || controlId} against live Azure telemetry.`;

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
      remediationKind: primaryFinding?.remediation_kind || 'AZURE_CLI',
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
        reason: `${workload.name} is an underlying Azure AI / ML model service evaluated on identity, local API key, policy, tagging, and diagnostic logging controls (ASI03, ASI10, LLM02, LLM03, LLM06, AML.T0012, AML.T0040) rather than app-layer agent prompts.`,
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
      reason: `No mapped breach triggered for ${workload.name} on ${controlId} within observed ARM/OTel/flow telemetry (does not certify out-of-band controls).`,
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
          /APPLICATIONINSIGHTS|BLINDSPOT|Un-Instrumented/i.test(
            `${f.rule_id || ''} ${f.title || ''} ${f.evidence || ''}`
          )
      ) || null;

    return {
      status: 'NO LOGS',
      whatItChecks,
      shortWhy: 'App Insights OFF — encrypted prompt unverifiable',
      reason:
        'Application Insights is disabled on this workload (caught only via network/egress logs). Metadata proves external AI calls, while encrypted prompt payloads remain unverifiable until app logging is enabled.',
      remedyExplain:
        'Remove DISABLE_APP_INSIGHTS or bind APPLICATIONINSIGHTS_CONNECTION_STRING so OpenTelemetry captures request and prompt spans for inspection.',
      remediationCli: blindspotFinding?.remediation_cli || '',
      findingType: blindspotFinding?.finding_type || 'VERIFIED_MISCONFIG',
      remediationKind: blindspotFinding?.remediation_kind || 'AZURE_CLI',
      finding: blindspotFinding,
      matchingFindings: blindspotFinding ? [blindspotFinding] : [],
    };
  }

  return {
    status: 'PASS',
    whatItChecks,
    shortWhy: 'No mapped breach in observed telemetry',
    reason: `No mapped breach triggered for ${workload?.name || 'Workload'} on ${controlId} within observed ARM/OTel/flow telemetry (does not certify all out-of-band framework requirements).`,
    remedyExplain: '',
    remediationCli: '',
    findingType: 'OBSERVED_EVENT',
    remediationKind: 'NONE',
    finding: findings.find((f) => f && f.passed === true) || null,
    matchingFindings: [],
  };
}
