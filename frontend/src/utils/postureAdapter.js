const KIND_LABELS = {
  MULTI_AGENT_SYSTEM: 'Multi-agent crew',
  STEALTH_SHADOW_LLM: 'Stealth shadow LLM',
  SINGLE_AGENT: 'Single agent',
  NATIVE_MODEL_SERVICE: 'Native Azure OpenAI service',
};

const RESOURCE_KIND_LABELS = {
  'microsoft.app/containerapps': 'Container App',
  'microsoft.web/sites': 'App Service',
  'microsoft.cognitiveservices/accounts': 'Azure OpenAI',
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
 * Maps an Azure ARM resource type string into a short human-readable service label.
 */
export function formatResourceKind(resourceType) {
  const normalized = String(resourceType || '').toLowerCase();
  return RESOURCE_KIND_LABELS[normalized] || 'Azure Resource';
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
    headline = `Governed ${kindText.charAt(0).toLowerCase() + kindText.slice(1)} using managed identity and zero external egress`;
  } else if (workload.workload_kind === 'STEALTH_SHADOW_LLM' || workload.app_insights_enabled === false) {
    headline = externalHosts.length
      ? `Unmonitored workload sending port-443 traffic to ${externalHosts[0]} with telemetry off`
      : 'Unmonitored AI workload operating with Application Insights telemetry disabled';
  } else if (workload.is_multi_agent) {
    const agentCount = subAgents.length || 'Multi';
    if (privilegedRoles.length && externalHosts.length) {
      headline = `${agentCount}-agent crew with ${tools.length || 'host'} tools, privileged RBAC, and ${externalHosts[0]} egress`;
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
      ? `App routing sensitive prompts externally to ${externalHosts[0]} outside Azure OpenAI`
      : 'External shadow AI application bypassing governed Azure endpoints';
  } else if (workload.workload_kind === 'NATIVE_MODEL_SERVICE' && workload.local_auth_enabled) {
    headline = 'Azure OpenAI deployment allowing static API key auth alongside Entra ID';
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
      whyParts.push(`Managed identity holds privileged Azure roles (${privilegedRoles.join(', ')}).`);
    }
    if (externalHosts.length > 0) {
      whyParts.push(`Outbound port-443 TLS connections observed to ${externalHosts.join(', ')}.`);
    }
    if (workload.app_insights_enabled === false) {
      whyParts.push('Application Insights is disabled, leaving zero OpenTelemetry model spans.');
    }
    if (workload.local_auth_enabled === true) {
      whyParts.push('ARM reports disableLocalAuth=false, permitting static subscription keys.');
    }
    if (whyParts.length === 0 && failing[0]?.evidence) {
      whyParts.push(failing[0].evidence);
    }
  }

  const sourceList = sources.length ? sources.join(', ') : 'ARM Resource Graph';
  const howCaught =
    workload.app_insights_enabled === false && (workload.network_flows || []).length > 0
      ? `Correlated ${sourceList}; caught outbound port-443 TLS SNI traffic even with App Insights disabled.`
      : `Correlated across ${sourceList}.`;

  const cliSteps = failing
    .map((f) => f?.remediation_cli)
    .filter((cmd) => typeof cmd === 'string' && cmd.trim().length > 0);

  const recommendedAction =
    riskLevel === 'SAFE'
      ? 'Maintain current least-privilege Entra ID binding and governed Azure OpenAI filters.'
      : cliSteps.length > 0
        ? cliSteps[0]
        : 'Restrict managed identity scope, enforce approval gates, and block unapproved external egress.';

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
  const sources = Array.isArray(workload?.discovery_sources)
    ? workload.discovery_sources.map((s) => String(s).toLowerCase())
    : [];
  const raw = workload?.raw_evidence || {};
  const badges = ['ARM'];

  if (
    (workload?.traces || []).length > 0 ||
    sources.some((s) => s.includes('otel'))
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
    sources.some((s) => s.includes('network') || s.includes('vnet'))
  ) {
    badges.push('VNet :443 Flow');
  }

  if (
    sources.some((s) => s.includes('azurediagnostics')) ||
    (raw.azure_diagnostics || []).length > 0
  ) {
    badges.push('AzureDiagnostics');
  }

  const telemetryBlindspot =
    workload?.app_insights_enabled === false &&
    workload?.workload_kind !== 'NATIVE_MODEL_SERVICE';

  return { badges, telemetryBlindspot };
}

const CONTROL_PLAIN_GUIDE = {
  ASI01: {
    whatItChecks:
      'Checks whether untrusted text (such as a support ticket, email, or document) can trick an AI agent into ignoring its instructions and running actions for an attacker.',
    preferredRules: ['R1-GOAL-HIJACK'],
  },
  ASI02: {
    whatItChecks:
      'Checks whether an AI agent can call connected tools (like database queries, refunds, or email senders) with unsafe arguments or without strict server-side checks.',
    preferredRules: ['R2-DANGEROUS-TOOLS', 'R3-NO-HITL'],
  },
  ASI03: {
    whatItChecks:
      'Checks whether the AI app or model service uses overly broad Azure roles (like Contributor) or static API keys instead of a tightly scoped identity.',
    preferredRules: ['R4-OVERPRIV-RBAC', 'R4-LOCAL-KEY-AUTH'],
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
      'Checks for shadow AI apps calling external model providers outside Azure OpenAI or hiding from monitoring by disabling application telemetry.',
    preferredRules: ['R9-DARK-AI-BLINDSPOT', 'R8-SHADOW-EGRESS'],
  },
  LLM01: {
    whatItChecks:
      'Checks whether crafted user input or upstream text can override system instructions in chat or agent prompts.',
    preferredRules: ['R1-GOAL-HIJACK', 'R5-INTER-AGENT'],
  },
  LLM02: {
    whatItChecks:
      'Checks whether confidential data (SSN or card digits, token hashes, or private contract text) leaks into logs or out to third-party AI servers.',
    preferredRules: ['R7-PII-EXPOSURE', 'R9-DARK-AI-BLINDSPOT', 'R8-SHADOW-EGRESS'],
  },
  LLM03: {
    whatItChecks:
      'Checks whether workloads rely on unvetted external model APIs and third-party inference hosts instead of approved Azure model deployments.',
    preferredRules: ['R8-SHADOW-EGRESS'],
  },
  LLM05: {
    whatItChecks:
      'Checks whether raw LLM output is fed straight into SQL queries, shell commands, or downstream APIs without parameterization or escaping.',
    preferredRules: ['R2-DANGEROUS-TOOLS'],
  },
  LLM06: {
    whatItChecks:
      'Checks whether an AI workload has more power than it needs — combining broad cloud permissions, risky tools, static keys, or unapproved actions.',
    preferredRules: ['R4-OVERPRIV-RBAC', 'R3-NO-HITL', 'R2-DANGEROUS-TOOLS', 'R4-LOCAL-KEY-AUTH'],
  },
  LLM10: {
    whatItChecks:
      'Checks whether missing iteration caps or missing token rate limits let a request spin in costly LLM/tool loops.',
    preferredRules: ['R6-RUNAWAY-LOOP'],
  },
  'AML.T0034': {
    whatItChecks:
      'MITRE ATLAS tactic where repeated agent retries or unmonitored background AI calls silently drain token quota and cloud budget.',
    preferredRules: ['R6-RUNAWAY-LOOP', 'R9-DARK-AI-BLINDSPOT'],
  },
  'AML.T0048': {
    whatItChecks:
      'MITRE ATLAS tactic where autonomous agents exchange unverified messages across sub-agents or external AI endpoints outside governance boundaries.',
    preferredRules: ['R5-INTER-AGENT', 'R8-SHADOW-EGRESS'],
  },
  'AML.T0051': {
    whatItChecks:
      'MITRE ATLAS tactic where hidden instructions inside input data steer the model into leaking private data or calling unauthorized tools.',
    preferredRules: ['R1-GOAL-HIJACK', 'R7-PII-EXPOSURE'],
  },
  'AML.T0061': {
    whatItChecks:
      "MITRE ATLAS tactic where an attacker uses an agent's attached tools and cloud roles to read records, change state, or run commands.",
    preferredRules: ['R2-DANGEROUS-TOOLS', 'R3-NO-HITL', 'R4-OVERPRIV-RBAC'],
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

function buildControlSpecificFailureCopy(workload, controlId, ctrl, matchingFails, primaryFinding) {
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
        shortWhy: 'Untrusted ticket text steers agent tools without Prompt Shields',
        reason: `${name} feeds raw user or ticket text straight into its tool-calling loop (${mutatingTools.join(', ') || toolList}) with no delimiter or Azure Prompt Shields check, letting injected commands redirect what the agent decides to do.`,
        remedyExplain:
          'Turn on Azure AI Prompt Shields on the model endpoint and isolate untrusted ticket/document fields inside structured JSON so instructions in user data cannot hijack the agent goal.',
      };

    case 'ASI02':
      return {
        shortWhy: `Agent invokes ${dangerousTools.join(', ') || toolList} from raw model args`,
        reason: `${name} passes model-generated arguments directly into ${dangerousTools.join(', ') || toolList} without a strict parameter allowlist, meaning a manipulated prompt can misuse legitimate tools.`,
        remedyExplain:
          'Validate every tool argument against a strict server-side schema, restrict database tools to read-only views, and disable host/shell execution flags in container settings.',
      };

    case 'ASI03':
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

    case 'ASI05':
      return {
        shortWhy: `Model reasoning triggers host/DB execution (${dangerousTools.join(', ') || 'shell/SQL'})`,
        reason: `OpenTelemetry spans show ${name} executing ${dangerousTools.join(', ') || 'host shell or SQL commands'} directly from LLM tool decisions, creating an unexpected code-execution path inside the container.`,
        remedyExplain:
          'Remove shell and raw SQL execution tools from the agent runtime (set ALLOW_SHELL_TOOLS=false) and replace them with read-only, parameterized diagnostic APIs.',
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
        shortWhy: `State-changing tools (${mutatingTools.join(', ') || toolList}) run with no HITL`,
        reason: `${name} executes high-impact actions (${mutatingTools.join(', ') || toolList}) automatically with ai.hitl.required=false, trusting the model to send refunds, external emails, or host commands without human sign-off.`,
        remedyExplain:
          'Require an explicit human-in-the-loop approval step or webhook confirmation before running any state-changing financial, email, or host action.',
      };

    case 'ASI10':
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
      return {
        shortWhy: `Depends on unapproved external model supply (${hostList})`,
        reason: `${name} relies on an unvetted external model provider (${hostList}) using static keys instead of an approved Azure-hosted model deployment.`,
        remedyExplain:
          'Replace external model endpoints and static API keys with vetted Azure OpenAI deployments governed by Managed Identity and content filters.',
      };

    case 'LLM05':
      return {
        shortWhy: `Model output flows unchecked into ${dangerousTools.join(', ') || 'SQL/shell tools'}`,
        reason: `${name} feeds LLM-generated output straight into ${dangerousTools.join(', ') || 'database and shell tools'} without output escaping or parameterization.`,
        remedyExplain:
          'Treat every LLM response as untrusted input: enforce strict output validation and parameterized queries, and disable raw shell execution.',
      };

    case 'LLM06':
      if (workload?.local_auth_enabled && privRoles.length === 0 && tools.length === 0) {
        return {
          shortWhy: 'Static API keys widen model access beyond Entra ID roles',
          reason: `${name} allows local subscription keys (disableLocalAuth=false), granting full model access to anyone holding a shared key instead of enforcing per-app Entra ID RBAC.`,
          remedyExplain:
            'Disable local key authentication (disableLocalAuth=true) so every caller authenticates via a scoped Microsoft Entra ID Managed Identity.',
        };
      }
      return {
        shortWhy: `Excessive permissions: ${[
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
          .join(', ')}, giving the model far more authority than its task requires.`,
        remedyExplain:
          'Apply least privilege at both layers: strip broad Azure RBAC roles down to OpenAI User, trim unnecessary tools, and require human approval on mutating actions.',
      };

    case 'LLM10':
      return {
        shortWhy: `Unbounded loop generated ${maxSpans || 'excessive'} spans without cap`,
        reason: `A single request on ${name} spiraled into ${maxSpans || 'repeated'} nested model and tool calls because there is no iteration limit or token budget circuit breaker.`,
        remedyExplain:
          'Configure MAX_AGENT_ITERATIONS=4 in the agent loop and add an Azure API Management token-rate-limit policy to cap runaway spend.',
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

    case 'AML.T0048':
      return {
        shortWhy: `Agent crew routes messages across ${subAgents.length || 'multiple'} agents & ${hostList}`,
        reason: `${name} passes unverified autonomous messages across ${subAgents.join(' -> ') || 'cooperating agents'}${extHosts.length ? ` and sends external requests to ${hostList}` : ''}, crossing governance boundaries.`,
        remedyExplain:
          'Keep all inter-agent communication inside typed, schema-validated contracts and block outbound agent calls to external LLM endpoints.',
      };

    case 'AML.T0051':
      if (ruleIds.has('R1-GOAL-HIJACK')) {
        return {
          shortWhy: 'Injected override prompt triggers unauthorized tool execution',
          reason: `${name} processed an indirect prompt injection inside user/ticket data, tricking the model into calling ${mutatingTools.join(', ') || toolList} beyond its intended scope.`,
          remedyExplain:
            'Enable Azure Prompt Shields and separate untrusted data fields from system prompt instructions.',
        };
      }
      return {
        shortWhy: 'Confidential data pulled into prompt context & logged during inference',
        reason: `${name} surfaced sensitive fields (such as PII tokens or NDA contract text) inside prompt and log records, creating an exfiltration target via prompt manipulation.`,
        remedyExplain:
          'Redact PII and sensitive terms before prompts reach the model or telemetry pipeline, and migrate external calls to private Azure OpenAI.',
      };

    case 'AML.T0061':
      return {
        shortWhy: `Abusable agent tools (${dangerousTools[0] || mutatingTools[0] || toolList}) exposed`,
        reason: `${name} exposes ${toolList} to autonomous model control${privRoles.length ? ` alongside privileged roles (${privRoles.join(', ')})` : ''}${mutatingTools.length ? ' without human confirmation' : ''}, enabling direct tool abuse.`,
        remedyExplain:
          'Remove high-risk host/DB tools, enforce human approval on state-changing tools, and downgrade the workload Managed Identity to least privilege.',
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
      finding: primaryFinding,
      matchingFindings: matchingFails,
    };
  }

  if (workload?.workload_kind === 'NATIVE_MODEL_SERVICE') {
    if (!['ASI03', 'LLM06'].includes(controlId)) {
      return {
        status: 'N/A',
        whatItChecks,
        shortWhy: 'Model endpoint (not an app/agent)',
        reason: `${workload.name} is the underlying Azure OpenAI model deployment endpoint, evaluated on identity and local API key controls (ASI03, LLM06) rather than app-layer agent prompts.`,
        remedyExplain: '',
        remediationCli: '',
        finding: null,
        matchingFindings: [],
      };
    }
    return {
      status: 'PASS',
      whatItChecks,
      shortWhy: 'Verified compliant in live telemetry',
      reason: `${workload.name} passes ${controlId} (${ctrl?.name || 'control'}) with zero violations observed.`,
      remedyExplain: '',
      remediationCli: '',
      finding: findings.find((f) => f && f.passed === true) || null,
      matchingFindings: [],
    };
  }

  const isNonAgent = !workload?.is_agent;
  const agentOnlyControls = [
    'ASI01',
    'ASI02',
    'ASI05',
    'ASI07',
    'ASI08',
    'ASI09',
    'AML.T0048',
    'AML.T0061',
  ];
  if (isNonAgent && agentOnlyControls.includes(controlId)) {
    if (workload?.risk_level === 'SAFE' && controlId === 'ASI01') {
      return {
        status: 'PASS',
        whatItChecks,
        shortWhy: 'Verified compliant in live telemetry',
        reason: `${workload.name} passes ${controlId} (${ctrl?.name || 'control'}) with zero violations observed.`,
        remedyExplain: '',
        remediationCli: '',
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
      finding: null,
      matchingFindings: [],
    };
  }

  const tracePromptControls = ['LLM01', 'ASI06', 'AML.T0051'];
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
        'Application Insights is disabled on this workload (caught only via VNet port-443 flow logs). Network headers prove external AI traffic, but encrypted prompt payloads cannot be verified until app logging is enabled.',
      remedyExplain:
        'Remove the DISABLE_APP_INSIGHTS flag and configure APPLICATIONINSIGHTS_CONNECTION_STRING so OpenTelemetry captures request and prompt spans for inspection.',
      remediationCli: blindspotFinding?.remediation_cli || '',
      finding: blindspotFinding,
      matchingFindings: blindspotFinding ? [blindspotFinding] : [],
    };
  }

  return {
    status: 'PASS',
    whatItChecks,
    shortWhy: 'Verified compliant in live telemetry',
    reason: `${workload?.name || 'Workload'} passes ${controlId} (${ctrl?.name || 'control'}) with zero violations observed.`,
    remedyExplain: '',
    remediationCli: '',
    finding: findings.find((f) => f && f.passed === true) || null,
    matchingFindings: [],
  };
}
